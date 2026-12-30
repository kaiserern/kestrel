"""Read-only lookups the AI analyst may ask for.

The model names a lookup and its filters in plain JSON; it never writes SQL. Every query runs in a
read-only transaction with a time limit, and every value is redacted before it leaves the manager.
"""
from __future__ import annotations

import json
import time

import psycopg

from ..common import redact
from ..store import Store, fmt_time
from . import archive

MAX_ROWS = 20
MAX_CHARS = 6000
MAX_HOURS = 720
MAX_ARCHIVE_HOURS = 366 * 24
TIMEOUT = "5s"

_HOST = "coalesce(g.host, x.agent_id) AS server"
_JOIN = "LEFT JOIN agents g ON g.agent_id = x.agent_id"
_ON_SERVER = "(%(server)s::text = '' OR x.agent_id = ANY(%(agents)s::text[]))"
_SEVERITY = "(%(severity)s::text = '' OR upper(x.severity) = %(severity)s)"
_CATEGORY = "(%(category)s::text = '' OR x.category = %(category)s)"
_TARGET = "(%(target)s::text = '' OR x.entity_id = %(target)s)"
_SINCE = "now() - %(hours)s * interval '1 hour'"


def _has(column: str) -> str:
    return f"(%(text)s::text = '' OR strpos(lower({column}), lower(%(text)s)) > 0)"


# name -> (what the model is told, needs a server, SQL)
TOOLS: dict[str, tuple[str, bool, str]] = {
    "alerts": (
        "alerts on any server; filters: server, target (IP, user or path), severity, category, text (in the title), hours",
        False,
        f"SELECT x.id, x.ts, {_HOST}, x.severity, x.category, x.entity_id AS target, x.title, x.status FROM alerts x {_JOIN} "
        f"WHERE x.ts > {_SINCE} AND {_ON_SERVER} AND {_TARGET} AND {_SEVERITY} AND {_CATEGORY} AND {_has('x.title')} "
        "ORDER BY x.ts DESC"),
    "events": (
        "original log lines; filters: server, target (IP or user), category (auth, http, audit, ...), text, hours; "
        "always name a server when you can",
        False,
        f"SELECT x.ts, {_HOST}, x.source, x.category, x.entity_id AS target, x.raw FROM events x {_JOIN} "
        f"WHERE x.ts > {_SINCE} AND {_ON_SERVER} AND {_TARGET} AND {_CATEGORY} AND {_has('x.raw')} ORDER BY x.ts DESC"),
    "ip_history": (
        "which servers an IPv4 address reached, per day and log type; filters: target (the address), server, hours",
        False,
        f"SELECT x.day, {_HOST}, x.category, x.hits, x.first_ts, x.last_ts FROM ip_activity x {_JOIN} "
        f"WHERE x.ip = %(target)s AND x.last_ts > {_SINCE} AND {_ON_SERVER} ORDER BY x.last_ts DESC"),
    "file_changes": (
        "files created, changed or deleted; filters: server, text (part of the path), hours",
        False,
        f"SELECT x.ts, {_HOST}, x.path, x.change, x.mode FROM fim_changes x {_JOIN} "
        f"WHERE x.ts > {_SINCE} AND {_ON_SERVER} AND {_has('x.path')} ORDER BY x.ts DESC"),
    "servers": (
        "monitored servers with OS and last contact; filters: text (part of the name)",
        False,
        "SELECT x.host AS server, x.os_family, x.os_version, x.agent_version, x.status, x.last_seen_at FROM agents x "
        f"WHERE {_has('x.host')} ORDER BY x.host"),
    "vulnerabilities": (
        "open CVEs on one server; filters: server (required), severity, text (package or CVE id)",
        True,
        "SELECT x.cve_id, x.package, x.installed_version, x.fixed_version, x.severity, x.cvss FROM vulns x "
        f"WHERE x.resolved_at IS NULL AND {_ON_SERVER} AND {_SEVERITY} AND {_has('x.package || chr(32) || x.cve_id')} "
        "ORDER BY x.cvss DESC NULLS LAST, x.cve_id"),
    "packages": (
        "installed packages on one server; filters: server (required), text (part of the name)",
        True,
        f"SELECT x.name, x.version, x.arch FROM inventory x WHERE {_ON_SERVER} AND {_has('x.name')} ORDER BY x.name"),
    "compliance": (
        "failed checks of the latest compliance scan on one server; filters: server (required), severity, text",
        True,
        "SELECT x.check_id, x.title, x.severity, x.evidence FROM sca_results x "
        "WHERE x.scan_id IN (SELECT DISTINCT ON (agent_id, policy_id) id FROM sca_scans WHERE agent_id = ANY(%(agents)s::text[]) "
        f"ORDER BY agent_id, policy_id, id DESC) AND x.result = 'fail' AND {_SEVERITY} AND {_has('x.title')} ORDER BY x.check_id"),
}


ARCHIVE = "log_archive"
ARCHIVE_TEXT = ("original log lines up to a year back, from the compressed archive; finds whole words, \"exact phrases\" "
                "and word* ; filters: text, target, server, category, hours (up to 8784)")

def describe(settings=None) -> str:
    tools = [(name, text) for name, (text, _server, _sql) in TOOLS.items()]
    if settings and archive.binary(settings):
        tools.append((ARCHIVE, ARCHIVE_TEXT))
    return "\n".join(f"- {name}: {text}" for name, text in tools)


def _clean_args(raw, max_hours: int = MAX_HOURS) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    args = {k: str(raw.get(k) or "").replace("\x00", "").strip()[:200]
            for k in ("server", "target", "severity", "category", "text")}
    args["severity"] = args["severity"].upper()
    args["category"] = args["category"].lower()
    try:
        args["hours"] = max(1, min(max_hours, int(raw.get("hours") or 24)))
    except (TypeError, ValueError, OverflowError):
        args["hours"] = 24
    return args


def _archive(store: Store, settings, args: dict, agents: list[str]) -> dict:
    now = int(time.time())
    target = args["target"].replace('"', "")
    text = f'"{target}" {args["text"]}' if target else args["text"]
    if not archive.parse_terms(text):
        return {"error": "this lookup needs text or a target"}
    found = archive.search(store, settings, text, now - args["hours"] * 3600, now + 1, agents, args["category"],
                           limit=MAX_ROWS)
    if found["error"]:
        return {"error": found["error"]}
    hosts = {r["agent_id"]: r["host"] for r in store.query("SELECT agent_id, host FROM agents")}
    return {"more": bool(found["next"]) or found["partial"], "rows": [
        {"ts": fmt_time(r["ts"], iso=True), "server": hosts.get(r["agent_id"], r["agent_id"]), "source": r["source"],
         "category": r["category"], "target": r["entity_id"], "raw": r["raw"]} for r in found["rows"]]}

def run(store: Store, request, settings=None) -> dict:
    """Run one lookup. Problems come back as text for the model, never as an exception."""
    request = request if isinstance(request, dict) else {}
    name = str(request.get("tool") or "")[:40]
    in_archive = name == ARCHIVE and settings is not None and bool(archive.binary(settings))
    args = _clean_args(request.get("args"), MAX_ARCHIVE_HOURS if in_archive else MAX_HOURS)
    out = {"tool": name, "args": {k: v for k, v in args.items() if v != ""}, "rows": []}
    if name not in TOOLS and not in_archive:
        return {**out, "error": "unknown lookup; use one of: " + ", ".join(TOOLS)}
    _text, needs_server, sql = TOOLS.get(name, ("", False, ""))
    if needs_server and not args["server"]:
        return {**out, "error": "this lookup needs a server name"}
    try:
        with store.conn() as c:
            c.execute("SET TRANSACTION READ ONLY")
            c.execute(f"SET LOCAL statement_timeout = '{TIMEOUT}'")
            agents = [r["agent_id"] for r in c.execute(
                "SELECT agent_id FROM agents WHERE agent_id = %(server)s OR lower(host) = lower(%(server)s)", args).fetchall()]
            if args["server"] and not agents:
                return {**out, "error": "no server with that name"}
            rows = [] if in_archive else c.execute(f"{sql} LIMIT {MAX_ROWS + 1}", {**args, "agents": agents}).fetchall()
    except psycopg.errors.QueryCanceled:
        return {**out, "error": "took too long; name one server or use fewer hours"}
    except psycopg.Error as exc:
        return {**out, "error": f"lookup failed: {type(exc).__name__}"}
    out["more"] = len(rows) > MAX_ROWS
    if in_archive:
        found = _archive(store, settings, args, agents)
        if "error" in found:
            return {**out, **found}
        rows, out["more"] = found["rows"], found["more"]
    out["rows"] = [{k: v if isinstance(v, (int, float)) else redact(str(v if v is not None else ""), maxlen=300)
                    for k, v in r.items()} for r in rows[:MAX_ROWS]]
    while len(json.dumps(out["rows"], ensure_ascii=False)) > MAX_CHARS:
        out["rows"].pop()
        out["more"] = True
    return out
