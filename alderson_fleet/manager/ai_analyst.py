"""Optional read-only AI analyst for Alderson Fleet cases.

The model reads a bounded, redacted evidence packet built by the manager and may
ask for the few read-only lookups in ``ai_tools``. It has no database credentials,
writes no SQL and cannot change a server; it can only propose an action that an administrator decides on. Results
are advisory text stored in ``ai_runs`` / ``ai_steps`` and rendered for a human.
"""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import psycopg

from ..common import redact
from ..store import Store
from . import ai_tools, custom_rules, playbooks, response
from .audit import log_action
from .ai_roles import BASE_SYSTEM_PROMPT, EXTENDED_ROLES, LOOKUP_PROMPT, LOOKUP_ROLES, ROLE_PROMPTS, SKILLS, roles_for_profile

log = logging.getLogger(__name__)

MAX_ALERTS = 20
MAX_FINDINGS = 5
MAX_CHECKS = 5
MAX_SUMMARY = 800
MAX_LOOKUP_ROUNDS = 2
MAX_LOOKUPS_PER_ROUND = 3
MAX_RUN_SEC = 1200  # start_run gives up on a run after 30 minutes, so stop well before that
SETTING_KEYS = ("ai_base_url", "ai_model", "ai_api_key", "ai_timeout_sec")  # also the names in meta
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
AUTO_ACTOR = "auto-triage"
AI_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ai-analyst")


class AIDisabled(ValueError):
    """The feature or its model endpoint is not configured."""


def prefs(store: Store) -> dict:
    enabled = str(store.get_meta("ai_enabled", "0") or "0").strip().lower() in ("1", "true", "yes", "on")
    profile = str(store.get_meta("ai_profile", "core") or "core").strip().lower()
    if profile not in ("core", "extended"):
        profile = "core"
    return {"enabled": enabled, "profile": profile}


def auto_per_hour(store: Store) -> int:
    """Cases the analyst may read by itself per hour; 0 is off."""
    value = str(store.get_meta("ai_auto_per_hour", "0") or "0")
    return min(int(value), 60) if value.isdecimal() else 0


def with_ai(store: Store, settings):
    """Settings with the model endpoint saved from the dashboard applied; it wins over the environment."""
    rows = store.query("SELECT key, value FROM meta WHERE key = ANY(%s)", (list(SETTING_KEYS),))
    saved = {r["key"]: r["value"] for r in rows}
    if "ai_timeout_sec" in saved:
        saved["ai_timeout_sec"] = int(saved["ai_timeout_sec"])
    return replace(settings, **saved)


def save_ai(store: Store, settings, values: dict) -> list[str]:
    """Validate everything, then store what changed. Returns the changed field names, never values."""
    values = {k: str(v or "").strip() for k, v in values.items() if k in SETTING_KEYS}
    current = with_ai(store, settings)
    if values.get("ai_base_url"):
        url = values["ai_base_url"].rstrip("/").removesuffix("/chat/completions").rstrip("/")
        try:
            parts = urllib.parse.urlsplit(url)
            valid = parts.scheme in ("http", "https") and parts.hostname and parts.port != 0
        except ValueError:
            valid = False
        if not valid or len(url) > 300 or re.search(r"[^!-~]|[?#@]", url):
            raise ValueError("Model address must be a full http(s) address, without a key or password in it")
        values["ai_base_url"] = url
    if values.get("ai_model") and not re.fullmatch(r"[!-~]{1,120}", values["ai_model"]):
        raise ValueError("Model name must be one word, exactly as the provider writes it")
    if values.get("ai_api_key") and not re.fullmatch(r"[!-~]{1,500}", values["ai_api_key"]):
        raise ValueError("API key must be one value without spaces")
    if "ai_timeout_sec" in values:
        if not re.fullmatch(r"[0-9]{1,3}", values["ai_timeout_sec"]) or not 5 <= int(values["ai_timeout_sec"]) <= 120:
            raise ValueError("Waiting time for the model must be a number between 5 and 120")
        values["ai_timeout_sec"] = str(int(values["ai_timeout_sec"]))
    # a saved key belongs to the address it was typed for; never send it to a new one
    if values.get("ai_base_url", current.ai_base_url) != current.ai_base_url:
        values.setdefault("ai_api_key", "")
    changed = [k for k, v in values.items() if v != str(getattr(current, k) or "")]
    # the key goes first: a run that starts in between must not pair the old key with the new address
    for k in sorted(changed, key=lambda k: k != "ai_api_key"):
        store.set_meta(k, values[k])
    return changed


def test_connection(settings) -> str:
    """One tiny real request. Returns an error text, or an empty string when the model answered."""
    try:
        _call_model(settings, json.dumps({
            "model": settings.ai_model, "temperature": 0, "max_tokens": 3000,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "user", "content": 'Reply with this JSON object only: {"summary": "ok"}'}],
        }).encode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - shown to the administrator
        return _error_text(settings, exc)[:300]
    return ""


def _error_text(settings, exc: Exception) -> str:
    error = f"{type(exc).__name__}: {exc}"
    key = str(getattr(settings, "ai_api_key", "") or "")
    return (error.replace(key, "<redacted>") if key else error)[:500]


def configured(settings) -> bool:
    return bool(getattr(settings, "ai_base_url", "") and getattr(settings, "ai_model", ""))


def status(store: Store, settings) -> dict:
    p = prefs(store)
    settings = with_ai(store, settings)
    return {
        "enabled": p["enabled"],
        "profile": p["profile"],
        "configured": configured(settings),
        "model": getattr(settings, "ai_model", "") if configured(settings) else "",
        "auto_per_hour": auto_per_hour(store),
    }


def _iso(value) -> str:
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _json_value(value, default):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _redacted(value, maxlen: int) -> str:
    return redact(str(value or ""), maxlen=maxlen)


def entities_for(alerts: list[dict]) -> list[str]:
    seen: list[str] = []
    for alert in alerts:
        entity = str(alert.get("entity_id") or "").strip()
        if entity and entity not in seen:
            seen.append(entity)
    return sorted(seen)[:12]


def techniques_for(alerts: list[dict]) -> list[str]:
    found: set[str] = set()
    for alert in alerts:
        found.update(TECHNIQUE_RE.findall(str(alert.get("rule_tags") or alert.get("tags") or "")))
    return sorted(found)[:24]


def build_evidence(store: Store, case_id: int) -> tuple[dict, list[dict], dict, set[int]]:
    """Read a case and return (case_meta, redacted_alerts, deterministic_facts, valid_ids)."""
    case = store.query_one(
        "SELECT c.id, c.title, c.severity, c.status, c.agent_id, c.created_at, c.updated_at, "
        "ag.host, ag.last_seen_at, ag.heartbeat "
        "FROM cases c LEFT JOIN agents ag ON ag.agent_id = c.agent_id WHERE c.id = %s",
        (int(case_id),),
    )
    if not case:
        raise ValueError("case not found")
    rows = store.query(
        "SELECT a.id, a.ts, a.severity, a.category, a.entity_id, a.title, a.description, a.raw, "
        "a.rule_source, a.rule_level, a.rule_tags, a.rule_product "
        "FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "WHERE ca.case_id = %s ORDER BY a.ts DESC, a.id DESC LIMIT %s",
        (int(case_id), MAX_ALERTS),
    )
    alerts: list[dict] = []
    for row in rows:
        alerts.append({
            "id": int(row["id"]),
            "ts": _iso(row.get("ts")),
            "severity": str(row.get("severity") or ""),
            "category": str(row.get("category") or ""),
            "entity_id": _redacted(row.get("entity_id"), 200),
            "title": _redacted(row.get("title"), 300),
            "description": _redacted(row.get("description"), 500),
            "evidence": _redacted(row.get("raw"), 600),
            "rule_source": str(row.get("rule_source") or ""),
            "rule_level": str(row.get("rule_level") or ""),
            "tags": str(row.get("rule_tags") or "")[:200],
            "rule_product": str(row.get("rule_product") or ""),
        })
    case_meta = {
        "id": int(case["id"]),
        "title": _redacted(case.get("title"), 240),
        "severity": str(case.get("severity") or ""),
        "status": str(case.get("status") or ""),
        "agent_id": str(case.get("agent_id") or ""),
        "host": str(case.get("host") or case.get("agent_id") or ""),
        "created_at": _iso(case.get("created_at")),
        "updated_at": _iso(case.get("updated_at")),
        "host_last_seen_at": _iso(case.get("last_seen_at")),
        "host_heartbeat": _iso(case.get("heartbeat")),
    }
    categories: dict[str, int] = {}
    severity: dict[str, int] = {}
    for alert in alerts:
        cat = alert["category"] or "unknown"
        categories[cat] = categories.get(cat, 0) + 1
        sev = alert["severity"] or "UNKNOWN"
        severity[sev] = severity.get(sev, 0) + 1
    facts = {
        "entities": entities_for(alerts),
        "techniques": techniques_for(alerts),
        "categories": categories,
        "severity": severity,
        "alert_count": len(alerts),
        "timeline": [
            {"id": a["id"], "ts": a["ts"], "severity": a["severity"], "category": a["category"],
             "title": a["title"]}
            for a in reversed(alerts)
        ],
    }
    return case_meta, alerts, facts, {int(a["id"]) for a in alerts}


def _clean_findings(raw, valid_ids: set[int]) -> list[dict]:
    out: list[dict] = []
    items = raw.get("findings") if isinstance(raw, dict) and isinstance(raw.get("findings"), list) else []
    for item in items:
        if len(out) >= MAX_FINDINGS:
            break
        if not isinstance(item, dict):
            continue
        text = str(item.get("text") or "").strip()[:300]
        ids: list[int] = []
        raw_ids = item.get("alert_ids") if isinstance(item.get("alert_ids"), list) else []
        for value in raw_ids:
            try:
                aid = int(value)
            except (TypeError, ValueError):
                continue
            if aid in valid_ids and aid not in ids:
                ids.append(aid)
        if text:
            out.append({"text": text, "alert_ids": sorted(ids)[:6]})
    return out


def _clean_checks(raw) -> list[str]:
    out: list[str] = []
    items = raw.get("checks") if isinstance(raw, dict) and isinstance(raw.get("checks"), list) else []
    for item in items:
        if len(out) >= MAX_CHECKS:
            break
        if isinstance(item, dict):
            item = item.get("text") or item.get("check") or ""
        text = str(item or "").strip()[:300]
        if text:
            out.append(text)
    return out


def _clean_step(role: str, raw, valid_ids: set[int]) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    summary = str(raw.get("summary") or "").strip()[:MAX_SUMMARY]
    severity = str(raw.get("severity") or "").strip().upper()
    if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        severity = ""
    content = ""
    if role in ("reporter", "detection-engineer"):
        content = str(raw.get("content") or raw.get("report") or "").strip()[:8000]
        summary = summary[:500]
    rule = raw.get("rule") if role == "detection-engineer" and isinstance(raw.get("rule"), dict) else {}
    if rule:
        content = json.dumps(rule, ensure_ascii=False, indent=2)[:8000]
    return {
        "summary": summary,
        "severity": severity,
        "findings": _clean_findings(raw, valid_ids),
        "checks": _clean_checks(raw),
        "content": content,
        "rule": rule,
        "actions": [a for a in raw["actions"] if isinstance(a, dict)][:3]
        if role == "response-planner" and isinstance(raw.get("actions"), list) else [],
    }


def _extract_json(text: str) -> dict:
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.I)
        text = re.sub(r"\s*```$", "", text)
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except (TypeError, ValueError):
        pass
    match = re.search(r"\{", text)
    if match:
        try:
            value, _end = json.JSONDecoder().raw_decode(text[match.start():])
            if isinstance(value, dict):
                return value
        except (TypeError, ValueError):
            pass
    raise ValueError("model did not return a JSON object")


def _parse_response_body(raw_bytes: bytes) -> dict:
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        # Some gateways append metadata after the JSON object. Keep the first object.
        value, _end = json.JSONDecoder().raw_decode(text[text.find("{"):])
        doc = value
    if not isinstance(doc, dict):
        raise ValueError("model response is not a JSON object")
    return doc


def _request_body(settings, role: str, evidence: dict, books: list[dict], prior: dict,
                  results: list[dict] | None = None, rounds_left: int = 0) -> bytes:
    system = BASE_SYSTEM_PROMPT + "\n\n" + ROLE_PROMPTS.get(role, ROLE_PROMPTS["triage"])
    if role in LOOKUP_ROLES:
        system += "\n\n" + LOOKUP_PROMPT + ai_tools.describe(settings)
    if books:
        system += "\n\nReference playbooks for this case (trusted checklists, never commands to run):\n"
        for book in books:
            system += f"\n--- playbook {book['name']} ---\n{book['text']}\n"
    payload = {"evidence": evidence, "prior_roles": prior}
    if role in LOOKUP_ROLES:
        payload |= {"lookup_results": results or [], "lookup_rounds_left": rounds_left}
    # "<" stays valid JSON as \\u003c, and a log line cannot close the wrapper
    data = json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c")
    user = "<alert_data>\n" + data + "\n</alert_data>"
    return json.dumps({
        "model": settings.ai_model,
        "temperature": 0,
        "max_tokens": 3000,  # models that think first spend part of this on thinking
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }).encode("utf-8")


def _call_model(settings, payload: bytes) -> tuple[dict, dict]:
    # Return (parsed_json_object, usage_dict).
    url = getattr(settings, "ai_base_url", "").rstrip("/") + "/chat/completions"
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    if getattr(settings, "ai_api_key", ""):
        # unredirected: a redirect to another server must not carry the key along
        req.add_unredirected_header("Authorization", f"Bearer {settings.ai_api_key}")
    try:
        with urllib.request.urlopen(req, timeout=float(getattr(settings, "ai_timeout_sec", 60) or 60)) as resp:
            doc = _parse_response_body(resp.read(2_000_000))
    except urllib.error.HTTPError as exc:
        # the body says what is wrong: unknown model, bad key, no credit
        detail = " ".join(exc.read(2000).decode("utf-8", errors="replace").split())
        if getattr(settings, "ai_api_key", ""):  # before the text is cut, or half a key could stay
            detail = detail.replace(settings.ai_api_key, "<redacted>")
        raise RuntimeError(f"HTTP {exc.code}: {_redacted(detail, 250) or exc.reason}") from None
    message = ((doc.get("choices") or [{}])[0].get("message") or {})
    content = message.get("content")
    if isinstance(content, list):
        content = "".join(str(part.get("text") or "") if isinstance(part, dict) else str(part) for part in content)
    if not content:
        content = message.get("reasoning_content") or ""
    usage = doc.get("usage") if isinstance(doc.get("usage"), dict) else {}
    try:
        return _extract_json(str(content)), usage
    except ValueError:
        # Some OpenAI-compatible gateways occasionally return plain prose instead of JSON.
        # Keep the text as bounded guidance instead of failing the whole role.
        try:
            body = json.loads(payload.decode("utf-8"))
            system = str(((body.get("messages") or [{}])[0]).get("content") or "")
        except (UnicodeDecodeError, ValueError, TypeError):
            system = ""
        text = str(content).strip()[:8000]
        if not text:
            raise
        def _field(name: str) -> str:
            match = re.search(r'"' + name + r'"\s*:\s*"((?:\\.|[^"\\])*)"', text, re.S)
            if not match:
                return ""
            try:
                return str(json.loads('"' + match.group(1) + '"'))
            except ValueError:
                return match.group(1)
        summary = _field("summary")
        severity_match = re.search(r'"severity"\s*:\s*"(CRITICAL|HIGH|MEDIUM|LOW)"', text)
        severity = severity_match.group(1) if severity_match else ""
        body_text = _field("content") if "Role: SOC Reporting" in system else ""
        if "Role: SOC Reporting" in system and body_text:
            return {"content": body_text[:8000]}, usage
        if summary:
            if "Role: Tier 3 Investigation" in system:
                return {"summary": summary[:500], "checks": []}, usage
            return {"summary": summary[:800], "severity": severity, "findings": []}, usage
        if "Role: SOC Reporting" in system:
            return {"content": text}, usage
        if "Role: Tier 3 Investigation" in system:
            return {"summary": text[:500], "checks": []}, usage
        if "Role: Tier 1 Triage" in system:
            return {"summary": text[:800], "severity": severity, "findings": []}, usage
        if "Role: Tier 2 Evidence" in system:
            return {"summary": text[:800], "findings": []}, usage
        return {"summary": text[:500], "findings": [], "checks": []}, usage


def _usage_add(total: dict, usage: dict) -> dict:
    out = dict(total or {})
    if isinstance(usage, dict):
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = usage.get(key)
            if isinstance(value, (int, float)):
                out[key] = int(out.get(key, 0)) + int(value)
    return out


def _relevant_extended(role: str, facts: dict, case: dict) -> bool:
    cats = set(facts.get("categories", {}))
    if role == "vulnerability":
        return "vulnerability" in cats
    if role == "compliance":
        return bool(cats & {"audit", "fim", "integrity", "vulnerability"})
    if role == "platform":
        last = case.get("host_last_seen_at") or case.get("host_heartbeat") or ""
        online = False
        if last:
            from datetime import datetime, timezone
            try:
                parsed = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                online = (datetime.now(timezone.utc) - parsed).total_seconds() < 180
            except ValueError:
                online = False
        return (not online) or bool(cats & {"kernel", "firewall", "fail2ban", "audit"})
    if role == "threat-intel":
        return "ioc" in cats
    return role in ("threat-hunter", "response-planner", "detection-engineer")


def _insert_step(store: Store, run_id: int, role: str, status_value: str, model: str = "",
                 latency_ms: int = 0, usage: dict | None = None, summary: str = "",
                 findings: list | None = None, checks: list | None = None, content: str = "",
                 error: str = "", queries: list | None = None) -> dict:
    return store.insert(
        "INSERT INTO ai_steps(run_id, role, status, model, latency_ms, usage, summary, findings, checks, content, error, queries) "
        "VALUES (%s,%s,%s,%s,%s,%s::jsonb,%s,%s::jsonb,%s::jsonb,%s,%s,%s::jsonb)",
        (run_id, role, status_value, model[:120], int(latency_ms), json.dumps(usage or {}),
         summary[:800], json.dumps(findings or []), json.dumps(checks or []), content[:8000], error[:500],
         json.dumps(queries or [])),
    ) or {}


def _run_role(store: Store, settings, run_id: int, role: str, evidence: dict, valid_ids: set[int],
              books: list[dict], prior: dict) -> tuple[dict, bool, dict]:
    started = time.monotonic()
    if role in SKILLS:
        books = books + playbooks.load([SKILLS[role]])
    results: list[dict] = []
    queries: list[dict] = []
    usage: dict = {}
    valid_ids = set(valid_ids)
    try:
        for rounds_left in range(MAX_LOOKUP_ROUNDS if role in LOOKUP_ROLES else 0, -1, -1):
            raw, used = _call_model(settings, _request_body(settings, role, evidence, books, prior, results, rounds_left))
            usage = _usage_add(usage, used)
            asked = raw.get("lookups") if role in LOOKUP_ROLES and isinstance(raw.get("lookups"), list) else []
            if not asked:
                break
            if not rounds_left:
                if not (raw.get("summary") or raw.get("content")):
                    raise ValueError("model kept asking for lookups instead of answering")
                break
            for request in asked[:MAX_LOOKUPS_PER_ROUND]:
                found = ai_tools.run(store, request, settings)
                results.append(found)
                queries.append({"tool": found["tool"], "args": found["args"], "found": len(found["rows"]),
                                "more": bool(found.get("more")), "error": found.get("error", "")})
                if found["tool"] == "alerts":
                    valid_ids.update(r["id"] for r in found["rows"])
        cleaned = _clean_step(role, raw, valid_ids)
        latency = int((time.monotonic() - started) * 1000)
        step = _insert_step(store, run_id, role, "ok", getattr(settings, "ai_model", "")[:120], latency,
                            usage, cleaned["summary"], cleaned["findings"], cleaned["checks"],
                            cleaned["content"], queries=queries)
        step_usage = step.get("usage") if isinstance(step, dict) else None
        cleaned = dict(cleaned, error="")
        return cleaned, False, step_usage if isinstance(step_usage, dict) else usage
    except Exception as exc:  # noqa: BLE001 - recorded for the operator; never 500 the page
        error = _error_text(settings, exc)
        latency = int((time.monotonic() - started) * 1000)
        log.warning("ai analyst role %s failed for case run %s: %s", role, run_id, error)
        step = _insert_step(store, run_id, role, "error", getattr(settings, "ai_model", "")[:120],
                            latency, usage, "", [], [], "", error, queries)
        err_usage = step.get("usage") if isinstance(step, dict) else {}
        return {"summary": "", "severity": "", "findings": [], "checks": [], "content": "", "error": error}, True, err_usage if isinstance(err_usage, dict) else {}


def run_graph(store: Store, settings, run_id: int, case_id: int, profile: str) -> dict | None:
    """Execute one bounded AI analyst graph run. Read-only lookups, no server changes."""
    claimed = store.query_one(
        "UPDATE ai_runs SET status = 'running', started_at = now() "
        "WHERE id = %s AND status = 'queued' RETURNING *",
        (int(run_id),),
    )
    if not claimed:
        return None
    started = time.monotonic()
    run = claimed
    try:
        settings = with_ai(store, settings)
        case_meta, alerts, facts, valid_ids = build_evidence(store, case_id)
        books = playbooks.load(playbooks.names_for([a["category"] for a in alerts]))
        evidence = {"case": case_meta, "facts": facts, "alerts": alerts}
        brain = dict(case_meta)
        roles = roles_for_profile(profile)
        prior: dict = {}
        usage: dict = {}
        any_error = False
        triage_failed = False
        first_summary = ""
        errors: list[str] = []
        for role in roles:
            if role in EXTENDED_ROLES and not _relevant_extended(role, facts, brain):
                _insert_step(store, run_id, role, "skipped", getattr(settings, "ai_model", "")[:120],
                             0, {}, "No relevant evidence in this case", [], [], "",
                             "no relevant evidence in this case")
                continue
            if time.monotonic() - started > MAX_RUN_SEC:
                any_error = True
                errors.append("the run took too long")
                _insert_step(store, run_id, role, "error", getattr(settings, "ai_model", ""),
                             error="not started: the run took too long")
                continue
            cleaned, failed, step_usage = _run_role(store, settings, run_id, role, evidence, valid_ids, books, prior)
            usage = _usage_add(usage, step_usage if isinstance(step_usage, dict) else {})
            if failed:
                any_error = True
                if cleaned.get("error"):
                    errors.append(str(cleaned["error"]))
                if role == "triage":
                    triage_failed = True
            else:
                prior[role] = {
                    "summary": cleaned["summary"],
                    "findings": cleaned["findings"],
                    "checks": cleaned["checks"],
                    "content": cleaned["content"][:2000],
                }
                _propose(store, settings, run_id, case_id, cleaned.get("actions") or [])
                if cleaned.get("rule"):
                    try:
                        custom_rules.propose(store, cleaned["rule"], "AI analyst", case_id=case_id, run_id=run_id)
                    except ValueError as exc:
                        log.info("rule of run %s not kept: %s", run_id, exc)
            if role == "triage" and cleaned["summary"]:
                first_summary = cleaned["summary"]
        latency = int((time.monotonic() - started) * 1000)
        final_status = "error" if triage_failed else ("partial" if any_error else "ok")
        first_error = errors[0] if errors else ""
        if triage_failed:
            error_text = "Tier 1 Triage did not finish; no trustworthy summary was produced." + (f" ({first_error})" if first_error else "")
        elif any_error:
            error_text = "Some roles did not finish; core guidance is still usable." + (f" ({first_error})" if first_error else "")
        else:
            error_text = ""
        row = store.query_one(
            "UPDATE ai_runs SET status=%s, finished_at=now(), latency_ms=%s, usage=%s::jsonb, "
            "summary=%s, entities=%s::jsonb, techniques=%s::jsonb, alert_count=%s, error=%s "
            "WHERE id=%s RETURNING *",
            (final_status, latency, json.dumps(usage), first_summary[:800],
             json.dumps(facts["entities"]), json.dumps(facts["techniques"]), len(alerts), error_text, int(run_id)),
        ) or run
        log_action(store, "ai.run", actor=run.get("requested_by") or "", ip="", object=f"case/{case_id}",
                   detail={"run_id": run_id, "profile": profile, "status": final_status,
                           "steps": len(roles), "latency_ms": latency})
        return row
    except Exception as exc:  # noqa: BLE001
        error = _error_text(settings, exc)
        log.warning("ai analyst run %s failed: %s", run_id, error)
        row = store.query_one(
            "UPDATE ai_runs SET status='error', finished_at=now(), latency_ms=%s, error=%s WHERE id=%s RETURNING *",
            (int((time.monotonic() - started) * 1000), error, int(run_id)),
        ) or run
        try:
            log_action(store, "ai.run", actor=run.get("requested_by") or "", ip="",
                       object=f"case/{case_id}",
                       detail={"run_id": run_id, "profile": profile, "status": "error", "error": error[:200]})
        except Exception:  # noqa: BLE001
            log.exception("could not write ai.run audit event")
        return row


def _propose(store: Store, settings, run_id: int, case_id: int, actions: list[dict]) -> None:
    """The model's proposals; response.propose refuses any target that is not in the case's own alerts."""
    for a in actions:
        try:
            response.propose(store, settings, case_id, str(a.get("action") or ""), str(a.get("target") or ""), _redacted(a.get("reason"), 300),
                             "AI analyst", run_id=run_id)
        except ValueError as exc:
            log.info("proposal of run %s not kept: %s", run_id, exc)


def auto_triage(store: Store, settings) -> int | None:
    """Start at most one run for a fresh High or Critical case nobody looked at with the AI yet."""
    limit = auto_per_hour(store)
    if not limit or not prefs(store)["enabled"] or not configured(with_ai(store, settings)):
        return None
    # one at a time, and a pause after an error: a model that is down must not use up the budget
    if store.scalar(
            "SELECT count(*) FILTER (WHERE ts > now() - interval '1 hour') >= %s "
            "OR coalesce(bool_or(status IN ('queued', 'running') AND ts > now() - interval '30 minutes'), false) "
            "OR coalesce(bool_or(status = 'error' AND ts > now() - interval '15 minutes'), false) "
            "FROM ai_runs WHERE requested_by = %s AND ts > now() - interval '1 hour'", (limit, AUTO_ACTOR)):
        return None
    # two minutes, so the first alerts of an attack are together in the case
    case = store.query_one(
        "SELECT c.id FROM cases c JOIN case_alerts ca ON ca.case_id = c.id JOIN alerts a ON a.id = ca.alert_id "
        "WHERE c.status = 'open' AND c.created_at BETWEEN now() - interval '24 hours' AND now() - interval '2 minutes' "
        "AND a.severity IN ('CRITICAL', 'HIGH') AND NOT EXISTS (SELECT 1 FROM ai_runs r WHERE r.case_id = c.id) "
        "GROUP BY c.id ORDER BY bool_or(a.severity = 'CRITICAL') DESC, c.id DESC LIMIT 1")
    return start_run(store, settings, case["id"], AUTO_ACTOR)["id"] if case else None


def _worker(store: Store, settings, run_id: int, case_id: int, profile: str) -> None:
    try:
        run_graph(store, settings, run_id, case_id, profile)
    except Exception:  # noqa: BLE001
        log.exception("ai analyst worker crashed for run %s", run_id)


def start_run(store: Store, settings, case_id: int, actor: str, ip: str = "") -> dict:
    """Queue one AI analyst run and return the queued row."""
    if not prefs(store)["enabled"]:
        raise AIDisabled("AI analyst is turned off in Settings")
    settings = with_ai(store, settings)
    if not configured(settings):
        raise AIDisabled("AI analyst model endpoint is not configured")
    case = store.query_one("SELECT id FROM cases WHERE id = %s", (int(case_id),))
    if not case:
        raise ValueError("case not found")
    # a manager restart loses the in-memory queue; without this the case stays "running" forever
    store.execute(
        "UPDATE ai_runs SET status = 'error', finished_at = now(), error = 'interrupted (manager restarted)' "
        "WHERE case_id = %s AND status IN ('queued','running') "
        "AND COALESCE(started_at, ts) < now() - interval '30 minutes'",
        (int(case_id),),
    )
    active = store.query_one("SELECT id FROM ai_runs WHERE case_id = %s AND status IN ('queued','running')",
                             (int(case_id),))
    if active:
        raise AIDisabled("AI analyst is already running for this case")
    profile = prefs(store)["profile"]
    try:
        run = store.insert(
            "INSERT INTO ai_runs(case_id, profile, status, model, requested_by) "
            "VALUES (%s,%s,'queued',%s,%s)",
            (int(case_id), profile, getattr(settings, "ai_model", "")[:120], actor[:64]),
        )
    except psycopg.errors.UniqueViolation:
        raise AIDisabled("AI analyst is already running for this case")
    if not run:
        raise RuntimeError("could not create ai run")
    AI_POOL.submit(_worker, store, settings, run["id"], case_id, profile)
    return run


def latest_run(store: Store, case_id: int) -> tuple[dict | None, list[dict]]:
    run = store.query_one("SELECT * FROM ai_runs WHERE case_id = %s ORDER BY id DESC LIMIT 1", (int(case_id),))
    if not run:
        return None, []
    steps = store.query("SELECT * FROM ai_steps WHERE run_id = %s ORDER BY id", (run["id"],))
    for key in ("usage", "entities", "techniques"):
        if key in run:
            run[key] = _json_value(run[key], {} if key == "usage" else [])
    for step in steps:
        for key in ("usage", "findings", "checks", "queries"):
            if key in step:
                step[key] = _json_value(step[key], {} if key == "usage" else [])
    return run, steps


def previous_runs(store: Store, case_id: int, limit: int = 5) -> list[dict]:
    return store.query(
        "SELECT id, ts, profile, status, model, requested_by, latency_ms, error "
        "FROM ai_runs WHERE case_id = %s ORDER BY id DESC LIMIT %s",
        (int(case_id), int(limit)),
    )
