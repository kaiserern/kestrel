"""IP forensics: where an address was seen, when, and what it did, across all servers.

``ip_activity`` keeps one row per IP, server, day and log type, filled while events come in.
A search reads that small table; raw log lines are only read for the days it points to.
"""
from __future__ import annotations

import re
import time
from collections.abc import Iterable, Iterator

import psycopg

from ..common import USER_RE, all_ips, redact
from ..config import Settings
from ..store import WIB, Store, ts_to_dt
from .correlation import AUTH_FAIL_RE, AUTH_OK_RE
from .detection import load_content
from .response import LIVE_SQL

BACKFILL_STEP = 5000  # event ids per transaction
MAX_IPS_PER_LINE = 20
MAX_LINES = 200
MAX_LOGIN_LINES = 5000
SCAN_SECONDS = 12  # raw log reading stops here and the page says the result is partial


def valid_ip(text) -> bool:
    return isinstance(text, str) and all_ips(text) == [text]


# ------------------------------------------------------------------ filling the summary

def _upsert(c, events: Iterable[tuple]) -> None:
    """Add (agent_id, ts, category, raw) events to the summary, inside the caller's transaction."""
    totals: dict[tuple, list] = {}
    for agent_id, ts, category, raw in events:
        ts = ts_to_dt(ts)
        for ip in all_ips(raw)[:MAX_IPS_PER_LINE]:
            row = totals.setdefault((ip, agent_id, ts.astimezone(WIB).date(), category or ""), [0, ts, ts])
            row[0] += 1
            row[1], row[2] = min(row[1], ts), max(row[2], ts)
    if not totals:
        return
    # sorted: two writers always lock the rows in the same order, so they cannot deadlock
    rows = [(*key, *totals[key]) for key in sorted(totals)]
    c.execute(
        "INSERT INTO ip_activity AS a (ip, agent_id, day, category, hits, first_ts, last_ts) "
        "SELECT * FROM unnest(%s::text[], %s::text[], %s::date[], %s::text[], %s::bigint[], "
        "%s::timestamptz[], %s::timestamptz[]) "
        "ON CONFLICT (ip, agent_id, day, category) DO UPDATE SET hits = a.hits + EXCLUDED.hits, "
        "first_ts = LEAST(a.first_ts, EXCLUDED.first_ts), last_ts = GREATEST(a.last_ts, EXCLUDED.last_ts)",
        [list(col) for col in zip(*rows)],
    )


def add(store: Store, events: Iterable[tuple]) -> None:
    with store.conn() as c:
        _upsert(c, events)
        c.commit()


def backfill(store: Store, seconds: float = 8) -> int:
    """Add events stored before the upgrade, newest first. Returns the ids still to do."""
    stop = time.monotonic() + seconds
    left = int(store.get_meta("ip_backfill_next") or 0)
    while left > 0 and time.monotonic() < stop:
        with store.conn() as c:
            # the lock and the progress share the transaction: no batch is counted twice
            left = int(c.execute("SELECT value FROM meta WHERE key = 'ip_backfill_next' FOR UPDATE").fetchone()["value"])
            rows = c.execute(
                "SELECT agent_id, ts, category, raw FROM events WHERE id > %s AND id <= %s "
                "AND raw ~ '[0-9]+[.][0-9]+[.][0-9]+[.][0-9]'", (left - BACKFILL_STEP, left)).fetchall()
            _upsert(c, ((r["agent_id"], r["ts"], r["category"], r["raw"]) for r in rows))
            left = max(0, left - BACKFILL_STEP)
            c.execute("UPDATE meta SET value = %s WHERE key = 'ip_backfill_next'", (str(left),))
            c.commit()
    return left


# ------------------------------------------------------------------ reading

def summary(store: Store, settings: Settings, ip: str, days: int = 0) -> dict:
    """Everything the summary table, the alerts and the block history know about one address."""
    trail = store.query(
        "SELECT i.day, i.agent_id, coalesce(g.host, i.agent_id) AS host, i.category, i.hits, i.first_ts, i.last_ts "
        "FROM ip_activity i LEFT JOIN agents g ON g.agent_id = i.agent_id "
        "WHERE i.ip = %s AND (%s::int = 0 OR i.last_ts > now() - %s * interval '1 day') ORDER BY i.first_ts DESC",
        (ip, days, days))
    servers: dict[str, dict] = {}
    kinds: dict[str, int] = {}
    for r in trail:
        s = servers.setdefault(r["agent_id"], {"agent_id": r["agent_id"], "host": r["host"], "hits": 0, "kinds": {},
                                               "days": set(), "first_ts": r["first_ts"], "last_ts": r["last_ts"]})
        s["hits"] += r["hits"]
        s["days"].add(r["day"])
        s["kinds"][r["category"]] = s["kinds"].get(r["category"], 0) + r["hits"]
        s["first_ts"], s["last_ts"] = min(s["first_ts"], r["first_ts"]), max(s["last_ts"], r["last_ts"])
        kinds[r["category"]] = kinds.get(r["category"], 0) + r["hits"]
    since = "a.entity_id = %s AND (%s::int = 0 OR a.ts > now() - %s * interval '1 day')"
    return {
        "ip": ip, "trail": trail, "kinds": dict(sorted(kinds.items(), key=lambda kv: -kv[1])),
        "servers": sorted(servers.values(), key=lambda s: s["first_ts"]),  # the order in which they were reached
        "hits": sum(kinds.values()),
        "first_ts": min((r["first_ts"] for r in trail), default=None),
        "last_ts": max((r["last_ts"] for r in trail), default=None),
        "alert_count": store.scalar(f"SELECT count(*) FROM alerts a WHERE {since}", (ip, days, days)) or 0,
        "alerts": store.query(
            "SELECT a.id, a.ts, a.severity, a.status, a.title, a.case_id, a.agent_id, coalesce(g.host, a.agent_id) AS host "
            f"FROM alerts a LEFT JOIN agents g ON g.agent_id = a.agent_id WHERE {since} ORDER BY a.ts DESC LIMIT 100",
            (ip, days, days)),
        "ioc": ip in load_content(settings)["iocs"]["ips"],
        "blocks": store.query(
            f"SELECT r.id, r.ts, r.status, r.ttl_sec, r.actor, {LIVE_SQL} AS live, coalesce(g.host, r.agent_id) AS host FROM response_actions r "
            "LEFT JOIN agents g ON g.agent_id = r.agent_id WHERE r.action = 'block_ip' AND r.target = %s "
            "ORDER BY r.ts DESC LIMIT 20", (ip,)),
        "backfill": int(store.get_meta("ip_backfill_next") or 0),
    }


def _scan(store: Store, ip: str, windows: list[dict], limit: int, stop: float) -> Iterator[dict]:
    """Log lines that contain the address, newest window first. Raises QueryCanceled when time is up."""
    exact = r"(^|[^0-9A-Za-z_])" + re.escape(ip) + r"($|[^0-9A-Za-z_])"
    for w in windows:
        left = stop - time.monotonic()
        if left <= 0:
            raise psycopg.errors.QueryCanceled("time is up")
        with store.conn() as c:
            c.execute("SELECT set_config('statement_timeout', %s, true)", (str(max(1, int(left * 1000))),))
            rows = c.execute(
                "SELECT ts, source, category, raw FROM events WHERE agent_id = %s AND ts BETWEEN %s AND %s "
                "AND category = %s AND strpos(raw, %s) > 0 AND raw ~ %s ORDER BY ts DESC LIMIT %s",
                (w["agent_id"], w["first_ts"], w["last_ts"], w["category"], ip, exact, limit)).fetchall()
            c.commit()
        for r in rows:
            yield {**r, "host": w["host"], "agent_id": w["agent_id"]}
        limit -= len(rows)
        if limit <= 0:
            return


def details(store: Store, found: dict) -> dict:
    """Sign-ins and original log lines, read from the raw events."""
    stop = time.monotonic() + SCAN_SECONDS
    logins: dict[tuple, dict] = {}
    lines: list[dict] = []
    seen = 0
    partial = False
    try:
        for r in _scan(store, found["ip"], found["trail"], MAX_LINES, time.monotonic() + SCAN_SECONDS / 2):
            lines.append({**r, "raw": redact(r["raw"], maxlen=500)})
    except psycopg.errors.QueryCanceled:
        partial = True
    try:
        for r in _scan(store, found["ip"], [w for w in found["trail"] if w["category"] == "auth"], MAX_LOGIN_LINES, stop):
            seen += 1
            ok = bool(AUTH_OK_RE.search(r["raw"]))
            if not ok and not AUTH_FAIL_RE.search(r["raw"]):
                continue
            user = USER_RE.search(r["raw"])
            row = logins.setdefault((r["agent_id"], user.group(1) if user else "-"), {
                "host": r["host"], "agent_id": r["agent_id"], "user": user.group(1) if user else "-",
                "failed": 0, "ok": 0, "first_ts": r["ts"], "last_ts": r["ts"]})
            row["ok" if ok else "failed"] += 1
            row["first_ts"], row["last_ts"] = min(row["first_ts"], r["ts"]), max(row["last_ts"], r["ts"])
    except psycopg.errors.QueryCanceled:
        partial = True
    return {"lines": sorted(lines, key=lambda r: r["ts"], reverse=True),
            "logins": sorted(logins.values(), key=lambda r: (-r["ok"], -r["failed"])),
            "partial": partial or len(lines) >= MAX_LINES or seen >= MAX_LOGIN_LINES}
