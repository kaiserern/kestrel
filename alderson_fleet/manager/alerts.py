"""Alert creation: tier gate, dedupe/cooldown, rate limit, case attach, Telegram."""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from datetime import timedelta

from ..common import SECURITY_CATEGORIES, redact
from ..config import Settings
from ..store import Store, utcnow

CATEGORY_LABELS = {
    "auth": "Autentikasi",
    "http": "HTTP / web",
    "integrity": "Integritas file",
    "fim": "Integritas file",
    "vulnerability": "Vulnerabilitas",
    "audit": "Audit sistem",
    "firewall": "Firewall",
    "kernel": "Kernel",
    "docker": "Docker",
    "ids": "Network IDS",
    "runtime": "Proses runtime",
    "correlation": "Korelasi",
    "service": "Service",
}


def severity_for(tier: str, syntax_hit: bool = False) -> str:
    if tier == "auto_block":
        return "CRITICAL"
    if tier == "incident_page":
        return "HIGH" if not syntax_hit else "CRITICAL"
    return "MEDIUM"


def alert_eligible(event: dict, settings: Settings) -> bool:
    if event.get("tier") not in settings.alert_tiers:
        return False
    if event.get("category") in SECURITY_CATEGORIES or event.get("category") == "correlation":
        return True
    return bool(event.get("syntax_hit"))


def title_for(event: dict) -> str:
    label = CATEGORY_LABELS.get(event.get("category") or "", event.get("category") or "Event")
    entity = event.get("entity_id") or "-"
    evidence = (event.get("syntax_evidence") or "").strip()
    if event.get("category") == "correlation" and event.get("title"):
        return event["title"]
    if evidence:
        return f"{label}: {evidence[:80]} (entitas {entity})"
    template = (event.get("template_key") or "").strip()
    if template:
        return f"{label}: {template[:90]} (entitas {entity})"
    return f"{label} pada {entity}"


def _telegram(settings: Settings, text: str) -> None:
    if not (settings.telegram_token and settings.telegram_chat):
        return
    try:
        data = urllib.parse.urlencode({"chat_id": settings.telegram_chat, "text": text[:3900]}).encode()
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{settings.telegram_token}/sendMessage", data=data, method="POST"
        )
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass


def _attach_case(store: Store, agent_id: str, category: str, entity_id: str, severity: str, ts) -> int:
    title = f"[{category}] {entity_id or '-'}"[:200]
    row = store.query_one(
        "SELECT id FROM cases WHERE agent_id = %s AND title = %s AND status = 'open' ORDER BY id DESC LIMIT 1",
        (agent_id, title),
    )
    if row:
        case_id = row["id"]
        store.execute("UPDATE cases SET alert_count = alert_count + 1, updated_at = now() WHERE id = %s", (case_id,))
        return case_id
    created = store.insert(
        "INSERT INTO cases(ts, title, severity, status, agent_id, alert_count) VALUES (%s, %s, %s, 'open', %s, 1)",
        (ts, title, severity, agent_id),
    )
    return created["id"]


def create_alert(store: Store, settings: Settings, alert: dict) -> int | None:
    """Insert one alert unless cooldown or the per-minute cap suppresses it."""
    now = utcnow()
    dedupe_key = alert.get("dedupe_key") or ""
    if dedupe_key:
        state = store.query_one("SELECT last_alert_ts, suppressed FROM alert_state WHERE dedupe_key = %s", (dedupe_key,))
        if state and (now - state["last_alert_ts"]).total_seconds() < settings.cooldown_sec:
            store.execute(
                "UPDATE alert_state SET suppressed = suppressed + 1 WHERE dedupe_key = %s", (dedupe_key,)
            )
            return None
    recent = store.scalar("SELECT count(*) FROM alerts WHERE created_at > now() - interval '60 seconds'")
    if int(recent or 0) >= settings.max_alerts_per_min:
        if dedupe_key:
            store.execute(
                "INSERT INTO alert_state(dedupe_key, last_alert_ts, suppressed) VALUES (%s, now(), 1) "
                "ON CONFLICT (dedupe_key) DO UPDATE SET suppressed = alert_state.suppressed + 1",
                (dedupe_key,),
            )
        return None

    severity = alert.get("severity") or severity_for(alert.get("tier") or "incident_page")
    ts = alert.get("ts") or now
    case_id = _attach_case(store, alert["agent_id"], alert["category"], alert.get("entity_id") or "", severity, ts)
    if dedupe_key:
        store.execute(
            "INSERT INTO alert_state(dedupe_key, last_alert_ts) VALUES (%s, now()) "
            "ON CONFLICT (dedupe_key) DO UPDATE SET last_alert_ts = now()",
            (dedupe_key,),
        )
    row = store.insert(
        "INSERT INTO alerts(ts, agent_id, tier, severity, category, source, surface, entity_id, template_key, "
        "dedupe_key, title, description, syntax_evidence, event_score, entity_score, raw, status, case_id) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'new',%s)",
        (
            ts,
            alert["agent_id"],
            alert.get("tier") or "incident_page",
            severity,
            alert.get("category") or "",
            alert.get("source") or "",
            alert.get("surface") or "",
            alert.get("entity_id") or "",
            alert.get("template_key") or "",
            dedupe_key,
            alert.get("title") or title_for(alert),
            alert.get("description") or "",
            alert.get("syntax_evidence") or "",
            alert.get("event_score"),
            alert.get("entity_score"),
            redact(str(alert.get("raw") or ""), maxlen=2000),
            case_id,
        ),
    )
    alert_id = row["id"]
    store.execute(
        "INSERT INTO case_alerts(case_id, alert_id) VALUES (%s, %s) ON CONFLICT DO NOTHING", (case_id, alert_id)
    )
    if severity in ("HIGH", "CRITICAL"):
        _telegram(
            settings,
            f"[{severity}] {alert.get('title') or title_for(alert)}\nhost: {alert['agent_id']}\n{redact(str(alert.get('raw') or ''), 400)}",
        )
    return alert_id


def alert_from_event(store: Store, settings: Settings, agent_id: str, event: dict) -> dict | None:
    """Build the alert payload for an already-scored event, or None if not eligible."""
    if not alert_eligible(event, settings):
        return None
    severity = severity_for(event.get("tier") or "", bool(event.get("syntax_hit")))
    dedupe_key = f"{agent_id}|{event.get('category')}|{event.get('template_key')}|{event.get('entity_id')}"
    return {
        "ts": event.get("ts"),
        "agent_id": agent_id,
        "tier": event.get("tier") or "incident_page",
        "severity": severity,
        "category": event.get("category") or "",
        "source": event.get("source") or "",
        "surface": event.get("surface") or "",
        "entity_id": event.get("entity_id") or "",
        "template_key": event.get("template_key") or "",
        "dedupe_key": dedupe_key,
        "title": title_for(event),
        "description": (
            f"Tier {event.get('tier')}; event_score {event.get('event_score')}; entity_score {event.get('entity_score')}."
        ),
        "syntax_evidence": event.get("syntax_evidence") or "",
        "event_score": event.get("event_score"),
        "entity_score": event.get("entity_score"),
        "raw": event.get("raw") or "",
    }
