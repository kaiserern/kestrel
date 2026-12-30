"""Hunts without a case, what the AI analyst costs, and the data for the period report."""
from __future__ import annotations

import json
import logging
import re
import time
from datetime import datetime

import psycopg

from .. import i18n
from ..store import WIB, Store, fmt_time, utcnow
from . import ai_analyst, notify
from .audit import log_action
from .response import ACTIONS

log = logging.getLogger(__name__)

HUNT_ACTOR = "scheduled-hunt"
HUNT_FROM_HOUR = 2  # WIB; the first pass after this hour starts the hunt of the day
MAX_CHART_ALERTS = 50_000

def prefs(store: Store) -> dict:
    return {"daily": store.get_meta("ai_hunt_daily", "0") == "1",
            "price_in": store.get_meta("ai_price_in", "") or "", "price_out": store.get_meta("ai_price_out", "") or ""}

def clean_price(value: str) -> str:
    value = value.strip().replace(",", ".")
    if value and not re.fullmatch(r"[0-9]{1,9}(\.[0-9]{1,4})?", value):
        raise ValueError("The price must be a plain number, like 0.15 or 2500")
    return value

# ------------------------------------------------------------------ hunting

def hunt_evidence(store: Store) -> tuple[dict, set[int]]:
    """The last day in short; the hunter looks up the rest itself."""
    text = ai_analyst._redacted
    rows = store.query(
        "SELECT a.id, a.ts, coalesce(g.host, a.agent_id) AS server, a.severity, a.category, a.entity_id, a.title "
        "FROM alerts a LEFT JOIN agents g ON g.agent_id = a.agent_id WHERE a.ts > now() - interval '24 hours' "
        "ORDER BY array_position(ARRAY['CRITICAL','HIGH','MEDIUM','LOW'], a.severity), a.id DESC LIMIT %s",
        (ai_analyst.MAX_ALERTS,))
    alerts = [{"id": r["id"], "ts": fmt_time(r["ts"], iso=True), "server": r["server"], "severity": r["severity"],
               "category": r["category"], "target": text(r["entity_id"], 200), "title": text(r["title"], 300)} for r in rows]
    earlier = store.query("SELECT ts, summary FROM ai_runs WHERE case_id IS NULL AND status = 'ok' ORDER BY id DESC LIMIT 5")
    return {
        "now": fmt_time(utcnow(), iso=True),
        "servers": store.scalar("SELECT count(*) FROM agents"),
        "log_types": store.query("SELECT category, count(*) AS alerts FROM alerts WHERE ts > now() - interval '7 days' "
                                 "GROUP BY category ORDER BY 2 DESC LIMIT 20"),
        "alerts_last_day": alerts,
        "earlier_hunts": [{"ts": fmt_time(r["ts"], iso=True), "summary": r["summary"]} for r in earlier],
    }, {r["id"] for r in rows}

def run_hunt(store: Store, settings, run_id: int) -> None:
    run = store.query_one("UPDATE ai_runs SET status = 'running', started_at = now() "
                          "WHERE id = %s AND status = 'queued' RETURNING *", (run_id,))
    if not run:
        return
    started = time.monotonic()
    found, failed, usage, count = {"summary": "", "findings": [], "error": ""}, True, {}, 0
    try:
        ready = ai_analyst.with_ai(store, settings)
        evidence, ids = hunt_evidence(store)
        count = len(ids)
        found, failed, usage = ai_analyst._run_role(store, ready, run_id, "hunt", evidence, ids, [], {})
    except Exception as exc:  # noqa: BLE001 - shown on the page
        log.exception("hunt %s failed", run_id)
        found["error"] = ai_analyst._error_text(settings, exc)
    status = "error" if failed else "ok"
    store.execute("UPDATE ai_runs SET status = %s, finished_at = now(), latency_ms = %s, usage = %s::jsonb, summary = %s, "
                  "alert_count = %s, error = %s WHERE id = %s",
                  (status, int((time.monotonic() - started) * 1000), json.dumps(usage), found["summary"], count,
                   found["error"], run_id))
    log_action(store, "ai.hunt", actor=run["requested_by"], object=f"hunt/{run_id}",
               detail={"status": status, "findings": len(found["findings"])})
    if run["requested_by"] == HUNT_ACTOR and found["findings"]:
        channels = notify.with_channels(store, settings)
        indonesian = notify.alert_language(channels) == "id"
        title = "Hasil hunting harian (dari AI, cek dulu buktinya)" if indonesian else "Daily hunt result (from AI, verify it first)"
        notify.notify_digest(channels, "\n".join([title, found["summary"], *("- " + f["text"] for f in found["findings"])]))

def start_hunt(store: Store, settings, actor: str) -> dict:
    ready = ai_analyst.with_ai(store, settings)
    if not ai_analyst.prefs(store)["enabled"] or not ai_analyst.configured(ready):
        raise ai_analyst.AIDisabled("Turn on the AI analyst in Settings first")
    store.execute("UPDATE ai_runs SET status = 'error', finished_at = now(), error = 'interrupted (manager restarted)' "
                  "WHERE case_id IS NULL AND status IN ('queued', 'running') "
                  "AND coalesce(started_at, ts) < now() - interval '30 minutes'")
    try:
        run = store.insert("INSERT INTO ai_runs(profile, status, model, requested_by) VALUES ('hunt', 'queued', %s, %s)",
                           (ready.ai_model[:120], actor[:64]))
    except psycopg.errors.UniqueViolation:
        raise ai_analyst.AIDisabled("A hunt is already running") from None
    ai_analyst.AI_POOL.submit(run_hunt, store, settings, run["id"])
    return run

def daily_hunt(store: Store, settings, now: datetime | None = None) -> int | None:
    """One hunt per WIB day when it is turned on; a failed one waits for the next day or the button."""
    now = (now or utcnow()).astimezone(WIB)
    if not prefs(store)["daily"] or now.hour < HUNT_FROM_HOUR:
        return None
    if store.scalar("SELECT count(*) FROM ai_runs WHERE requested_by = %s AND ts >= %s",
                    (HUNT_ACTOR, now.replace(hour=0, minute=0, second=0, microsecond=0))):
        return None
    try:
        return start_hunt(store, settings, HUNT_ACTOR)["id"]
    except ai_analyst.AIDisabled:
        return None

def hunts(store: Store, limit: int = 10) -> list[dict]:
    return store.query(
        "SELECT r.id, r.ts, r.status, r.requested_by, r.summary, r.error, coalesce(s.findings, '[]'::jsonb) AS findings, "
        "coalesce(s.checks, '[]'::jsonb) AS checks, coalesce(s.queries, '[]'::jsonb) AS queries "
        "FROM ai_runs r LEFT JOIN ai_steps s ON s.run_id = r.id WHERE r.case_id IS NULL ORDER BY r.id DESC LIMIT %s", (limit,))

# ------------------------------------------------------------------ usage

def usage(store: Store, days: int = 30) -> dict:
    row = store.query_one(
        "SELECT count(*) AS runs, count(*) FILTER (WHERE case_id IS NULL) AS hunts, "
        "coalesce(sum((usage->>'prompt_tokens')::bigint), 0)::bigint AS tokens_in, "
        "coalesce(sum((usage->>'completion_tokens')::bigint), 0)::bigint AS tokens_out "
        "FROM ai_runs WHERE ts > now() - %s * interval '1 day'", (days,))
    p = prefs(store)
    cost = None
    if p["price_in"] or p["price_out"]:
        cost = (row["tokens_in"] * float(p["price_in"] or 0) + row["tokens_out"] * float(p["price_out"] or 0)) / 1_000_000
    return {**row, "cost": "-" if cost is None else f"{cost:,.2f}"}

# ------------------------------------------------------------------ period report

def period(store: Store, days: int, lang: str) -> dict:
    """Everything the period report shows; the chart rows carry no log text."""
    since = "> now() - %s * interval '1 day'"
    host = "coalesce(g.host, x.agent_id, '') AS host"
    join = "LEFT JOIN agents g ON g.agent_id = x.agent_id"
    alerts = store.query(f"SELECT x.ts, x.severity, x.status, x.category, x.title, {host} FROM alerts x {join} "
                         f"WHERE x.ts {since} ORDER BY x.ts DESC LIMIT {MAX_CHART_ALERTS}", (days,))
    for row in alerts:
        row["category"] = notify.category_label(row["category"], lang)
        row["title"] = i18n.translate_text(row["title"], lang)
    totals = store.query_one(
        f"SELECT (SELECT count(*) FROM alerts WHERE ts {since}) AS alerts, "
        f"(SELECT count(*) FROM alerts WHERE ts {since} AND severity IN ('CRITICAL', 'HIGH')) AS serious, "
        f"(SELECT count(*) FROM cases WHERE created_at {since}) AS opened, "
        f"(SELECT count(*) FROM cases WHERE status = 'resolved' AND resolved_at {since}) AS closed, "
        "(SELECT count(*) FROM agents) AS servers", (days,) * 4)
    actions = store.query(f"SELECT x.ts, x.action, x.target, x.status, x.actor, x.decided_by, {host} FROM response_actions x {join} "
                          f"WHERE x.ts {since} ORDER BY x.ts DESC LIMIT 300", (days,))
    for row in actions:
        row["name"] = ACTIONS.get(row["action"], row["action"])
    return {
        "days": days, "alerts": alerts, "totals": totals, "actions": actions, "usage": usage(store, days),
        "cases": store.query(f"SELECT x.id, x.created_at AS ts, x.title, x.severity, x.status, x.alert_count, {host} "
                             f"FROM cases x {join} WHERE x.created_at {since} "
                             "ORDER BY array_position(ARRAY['CRITICAL','HIGH','MEDIUM','LOW'], x.severity), x.id DESC LIMIT 500", (days,)),
        "hunts": store.query(f"SELECT ts, summary FROM ai_runs WHERE case_id IS NULL AND status = 'ok' AND ts {since} "
                             "ORDER BY id DESC LIMIT 100", (days,)),
        "rules": store.query(f"SELECT decided_at AS ts, title, status, decided_by FROM custom_rules WHERE decided_at {since} "
                             "ORDER BY decided_at DESC LIMIT 200", (days,)),
    }
