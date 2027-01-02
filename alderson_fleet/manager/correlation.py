"""Small multi-stage correlation rules evaluated when a batch of events lands."""
from __future__ import annotations

import re
from datetime import timedelta

from ..store import Store

AUTH_FAIL_RE = re.compile(r"(?i)failed password|invalid user|authentication failure")
AUTH_OK_RE = re.compile(r"(?i)accepted (?:password|publickey)")
HTTP_LINE_RE = re.compile(r'"[A-Z]+ [^"]* HTTP/[0-9.]+"\s+(\d{3})')

# Written exactly like the partial indexes in migrations/008_events_daily.sql.
AUTH_FAILS = "category = 'auth' AND raw ~* 'failed password|invalid user|authentication failure'"
HTTP_4XX = "category = 'http' AND raw ~ '\" 4[0-9][0-9] '"
COUNT_CAP = 1000  # ponytail: a flood is reported as 1000; raise it if the exact number matters

def _before(store: Store, agent_id: str, events: list[dict], minutes: int, table: str, where: str) -> list[int]:
    """For each event: how many matching rows this server had in the minutes before it. One query."""
    if not events:
        return []
    times = [e["ts"] for e in events]
    rows = store.query(
        "SELECT (SELECT count(*) FROM (SELECT 1 FROM " + table + " x WHERE x.agent_id = %(agent)s "
        # the fixed range (computed here, not in SQL) lets the planner skip the other days; the
        # second one is the real window
        "AND x.ts BETWEEN %(first)s::timestamptz AND %(last)s::timestamptz "
        "AND x.ts BETWEEN u.ts - %(w)s * interval '1 minute' AND u.ts AND " + where + " LIMIT %(cap)s) c) AS n "
        "FROM unnest(%(ts)s::timestamptz[], %(entity)s::text[]) WITH ORDINALITY AS u(ts, entity, i) ORDER BY u.i",
        {"agent": agent_id, "first": min(times) - timedelta(minutes=minutes), "last": max(times), "w": minutes, "cap": COUNT_CAP,
         "ts": times, "entity": [e.get("entity_id") or "" for e in events]})
    return [int(r["n"]) for r in rows]

def correlate(store: Store, agent_id: str, events: list[dict]) -> list[dict]:
    """Correlation alerts for the stored events of one server, at most one per rule and target."""
    logins, pages, runs = [], [], []
    failed: dict[str, dict] = {}  # the last failed login per address
    for e in events:
        raw, category, entity = e.get("raw") or "", e.get("category") or "", e.get("entity_id") or ""
        if category == "auth" and entity and AUTH_OK_RE.search(raw):
            logins.append(e)
        elif category == "auth" and entity and AUTH_FAIL_RE.search(raw):
            failed[entity] = e
        elif category == "http" and entity:
            match = HTTP_LINE_RE.search(raw)
            if match and match.group(1).startswith(("2", "3")):
                pages.append({**e, "code": match.group(1)})
        elif category == "audit" and "execve" in raw.lower():
            runs.append(e)

    out: dict[str, dict] = {}

    def add(event: dict, rule: str, severity: str, entity: str, title: str, description: str, key: str) -> None:
        out.setdefault(key, {
            "rule": rule, "category": "correlation", "severity": severity, "entity_id": entity,
            "title": title, "description": description, "dedupe_key": key, "agent_id": agent_id, "ts": event["ts"],
        })

    same = "x.entity_id = u.entity AND "
    for e, fails in zip(logins, _before(store, agent_id, logins, 10, "events", same + AUTH_FAILS)):
        if fails >= 5:
            entity = e["entity_id"]
            add(e, "auth_brute_then_success", "HIGH", entity,
                f"Brute force then successful login from {entity}",
                f"{fails} failed login attempts for {entity} in the 10 minutes before a successful login. "
                "Check whether the account that logged in is legitimate.",
                f"{agent_id}|correlation|auth_brute_then_success|{entity}")
    tries = list(failed.values())
    for e, fails in zip(tries, _before(store, agent_id, tries, 5, "events", same + AUTH_FAILS)):
        if fails >= 8:
            entity = e["entity_id"]
            add(e, "auth_brute_force", "MEDIUM", entity,
                f"Password guessing from {entity}",
                f"{fails} failed login attempts for {entity} in 5 minutes. No successful login so far in these lines.",
                f"{agent_id}|correlation|auth_brute_force|{entity}")
    for e, probes in zip(pages, _before(store, agent_id, pages, 5, "events", same + HTTP_4XX)):
        if probes >= 10:
            entity = e["entity_id"]
            add(e, "http_probe_then_success", "MEDIUM", entity,
                f"HTTP probing then a successful response from {entity}",
                f"{probes} 4xx responses from {entity} in the 5 minutes before a {e['code']}xx response. "
                "Check which path was reached successfully.",
                f"{agent_id}|correlation|http_probe_then_success|{entity}")
    for e, changes in zip(runs, _before(store, agent_id, runs, 15, "fim_changes", "true")):
        if changes:
            add(e, "fim_then_exec", "MEDIUM", e.get("entity_id") or agent_id,
                f"File change then process execution on {agent_id}",
                f"{changes} file changes were recorded in the 15 minutes before this process ran. "
                "Compare the changed paths with the command that ran.",
                f"{agent_id}|correlation|fim_then_exec")
    return list(out.values())
