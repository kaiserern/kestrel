"""Rules made in the dashboard or proposed by the AI analyst.

A rule is a few literal pieces of text that must all be in one log line. No regular expressions: a slow
pattern would hold up every server's logs. A rule does nothing until an administrator turns it on.
"""
from __future__ import annotations

import re
import time

import psycopg

from ..store import Store
from .audit import log_action

# no CRITICAL: those alerts skip the per-minute limit, and one bad rule could then flood the channels
SEVERITIES = ("HIGH", "MEDIUM", "LOW")
MAX_ENABLED = 100
MAX_PROPOSED = 50
CACHE_SEC = 5  # another manager notices a change this late
TEST_HOURS = (24, 1)
TEST_TIMEOUT = "15s"
MOVES = {"enable": ("enabled", ["proposed", "disabled"]), "disable": ("disabled", ["enabled"]),
         "reject": ("rejected", ["proposed", "disabled"])}

_cache: dict = {"store": None, "until": 0.0, "rules": []}

def _words(raw, limit: int) -> list[str]:
    raw = raw if isinstance(raw, list) else str(raw or "").splitlines()
    out: list[str] = []
    for item in raw:
        word = str(item or "").strip().lower()
        if word and word not in out:
            out.append(word)
    if len(out) > limit or any(not 3 <= len(w) <= 200 or not w.isprintable() for w in out):
        raise ValueError(f"Use at most {limit} pieces of text, each 3 to 200 characters on its own line")
    return out

def clean(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    title = " ".join(str(raw.get("title") or "").replace("\x00", " ").split())[:160]
    if not title:
        raise ValueError("The rule needs a name")
    words = _words(raw.get("words"), 6)
    if not words or max(map(len, words)) < 5:
        raise ValueError("At least one piece of text must be 5 characters or longer")
    severity = str(raw.get("severity") or "").strip().upper()
    severity = "HIGH" if severity == "CRITICAL" else severity if severity in SEVERITIES else "MEDIUM"
    category = str(raw.get("category") or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9_-]{0,40}", category):
        raise ValueError("Unknown log type")
    return {"title": title, "severity": severity, "category": category, "words": words,
            "exclude": _words(raw.get("exclude"), 10)}

def back_test(store: Store, rule: dict) -> tuple[int, int]:
    """(matching lines, hours looked at) in the recent logs; hours is 0 when even one hour took too long."""
    sql = ("SELECT count(*) AS n FROM events WHERE ts > now() - %s * interval '1 hour' AND (%s::text = '' OR category = %s)"
           + " AND strpos(lower(raw), %s) > 0" * len(rule["words"])
           + " AND strpos(lower(raw), %s) = 0" * len(rule["exclude"]))
    for hours in TEST_HOURS:
        try:
            with store.conn() as c, c.transaction():
                c.execute("SET TRANSACTION READ ONLY")
                c.execute(f"SET LOCAL statement_timeout = '{TEST_TIMEOUT}'")
                row = c.execute(sql, (hours, rule["category"], rule["category"], *rule["words"], *rule["exclude"])).fetchone()
                return int(row["n"]), hours
        except psycopg.errors.QueryCanceled:
            continue
    return 0, 0

def propose(store: Store, raw, actor: str, ip: str = "", case_id: int | None = None, run_id: int | None = None) -> dict:
    rule = clean(raw)
    if store.scalar("SELECT count(*) FROM custom_rules WHERE category = %s AND words @> %s::text[] AND words <@ %s::text[] "
                    "AND exclude @> %s::text[] AND exclude <@ %s::text[]",
                    (rule["category"], rule["words"], rule["words"], rule["exclude"], rule["exclude"])):
        raise ValueError("This rule already exists or was turned down before")
    if store.scalar("SELECT count(*) FROM custom_rules WHERE status = 'proposed'") >= MAX_PROPOSED:
        raise ValueError("Too many proposed rules are waiting; decide on those first")
    hits, hours = back_test(store, rule)
    row = store.insert(
        "INSERT INTO custom_rules(created_by, title, severity, category, words, exclude, case_id, run_id, test_hits, test_hours) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (actor[:64], rule["title"], rule["severity"], rule["category"], rule["words"], rule["exclude"],
         case_id, run_id, hits, hours))
    log_action(store, "rule.propose", actor=actor, ip=ip, object=f"rule/{row['id']}", detail={"title": rule["title"]})
    return row

def decide(store: Store, rule_id: int, verb: str, actor: str, ip: str = "") -> None:
    if verb == "test":
        rule = store.query_one("SELECT * FROM custom_rules WHERE id = %s", (rule_id,))
        if not rule:
            raise ValueError("This rule no longer exists")
        store.execute("UPDATE custom_rules SET test_hits = %s, test_hours = %s WHERE id = %s",
                      (*back_test(store, rule), rule_id))
        return
    status, before = MOVES[verb]
    if verb == "enable" and store.scalar("SELECT count(*) FROM custom_rules WHERE status = 'enabled'") >= MAX_ENABLED:
        raise ValueError("Too many rules are on; turn one off first")
    if not store.execute("UPDATE custom_rules SET status = %s, decided_by = %s, decided_at = now() "
                         "WHERE id = %s AND status = ANY(%s)", (status, actor[:64], rule_id, before)):
        raise ValueError("Someone else already changed this rule")
    _cache["until"] = 0.0
    log_action(store, "rule." + verb, actor=actor, ip=ip, object=f"rule/{rule_id}")

def listing(store: Store) -> list[dict]:
    return store.query(
        "SELECT r.*, (SELECT count(*) FROM alerts a WHERE a.rule_source = 'custom' AND a.template_key = 'rule:custom-' || r.id "
        "AND a.ts > now() - interval '7 days') AS alerts_7d FROM custom_rules r WHERE r.status <> 'rejected' "
        "ORDER BY array_position(ARRAY['proposed','enabled','disabled'], r.status), r.id DESC")

def enabled(store: Store) -> list[dict]:
    if _cache["store"] is not store or time.monotonic() >= _cache["until"]:
        rules = store.query("SELECT id, title, severity, category, words, exclude FROM custom_rules "
                            "WHERE status = 'enabled' ORDER BY id")
        _cache.update(store=store, rules=rules, until=time.monotonic() + CACHE_SEC)
    return _cache["rules"]

def match(rules: list[dict], agent_id: str, item: dict) -> list[dict]:
    # ponytail: every rule is tried on every line; build one Aho-Corasick set if 100 rules ever show up in the CPU
    if not rules:
        return []
    raw = str(item.get("raw") or "")
    low = raw.lower()
    out = []
    for r in rules:
        if r["category"] and r["category"] != item.get("category"):
            continue
        if not all(w in low for w in r["words"]) or any(w in low for w in r["exclude"]):
            continue
        entity = str(item.get("entity_id") or "")[:200]
        out.append({
            "ts": item.get("ts"), "agent_id": agent_id, "tier": "rule", "severity": r["severity"], "rule_source": "custom",
            "rule_level": r["severity"].lower(), "rule_tags": "", "rule_product": "",
            "category": item.get("category") or "", "source": item.get("source") or "", "surface": item.get("surface") or "",
            "entity_id": entity, "template_key": f"rule:custom-{r['id']}",
            "dedupe_key": f"{agent_id}|rule|custom-{r['id']}|{entity}", "title": r["title"],
            "description": "The line contains: " + ", ".join(r["words"]), "syntax_evidence": raw[:200],
            "event_score": item.get("event_score"), "entity_score": item.get("entity_score"), "raw": raw,
        })
    return out
