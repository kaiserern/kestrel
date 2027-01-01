"""Availability alerts: an agent stopped reporting, or one log source went silent."""
from __future__ import annotations

import json

from ..config import Settings
from ..store import Store, utcnow
from .alerts import create_alert


def observe_sources(store: Store, agent_id: str, sources: list[str]) -> None:
    clean = sorted({str(s or "").strip()[:200] for s in sources if str(s or "").strip()})
    if not clean:
        return
    with store.conn() as c:
        c.execute(
            "INSERT INTO source_health(agent_id, source, first_seen, last_seen, alert_ts) "
            "SELECT %s, s, now(), now(), NULL FROM unnest(%s::text[]) AS s "
            "ON CONFLICT (agent_id, source) DO UPDATE SET last_seen = now(), alert_ts = NULL, "
            # ponytail: an outage also stretches the learned pause (7 days at most); use a percentile if that hides too much
            "max_gap = LEAST(GREATEST(source_health.max_gap, now() - source_health.last_seen), interval '7 days')",
            (agent_id, clean),
        )
        c.commit()


def check_agents(store: Store, settings: Settings) -> dict:
    """Raise one alert when an active agent crosses the offline threshold."""
    stale = max(30, int(getattr(settings, "agent_stale_sec", 180) or 180))
    rows = store.query(
        "SELECT a.agent_id, a.host, a.last_seen_at, h.offline_since, h.alert_ts "
        "FROM agents a LEFT JOIN agent_health h ON h.agent_id = a.agent_id "
        "WHERE a.status = 'active'"
    )
    offline = alerts = 0
    now = utcnow()
    for r in rows:
        aid = r["agent_id"]
        seen = r.get("last_seen_at")
        is_offline = seen is not None and (now - seen).total_seconds() > stale
        if not is_offline:
            if r.get("offline_since") is not None:
                store.execute("UPDATE agent_health SET offline_since = NULL, alert_ts = NULL, online_since = now() "
                              "WHERE agent_id = %s", (aid,))
            continue
        offline += 1
        if r.get("offline_since") is None:
            store.execute(
                "INSERT INTO agent_health(agent_id, offline_since) VALUES (%s, %s) "
                "ON CONFLICT (agent_id) DO UPDATE SET offline_since = COALESCE(agent_health.offline_since, EXCLUDED.offline_since)",
                (aid, seen),
            )
        if r.get("alert_ts") is None:
            payload = {
                "ts": now, "agent_id": aid, "tier": "incident_page", "severity": "HIGH",
                "category": "availability", "source": "availability", "surface": "agent_online",
                "entity_id": f"host:{aid}", "template_key": "availability:agent_offline",
                "dedupe_key": f"global|agent_offline|{aid}",
                "title": f"Agent stopped reporting: {r.get('host') or aid}"[:200],
                "description": (f"No heartbeat from {r.get('host') or aid} since {seen} "
                                f"(threshold {stale}s). The host may be down or the agent was stopped."),
                "syntax_evidence": f"last_seen={seen}",
                "raw": json.dumps({"agent_id": aid, "host": r.get("host"), "last_seen": str(seen), "stale_sec": stale}),
            }
            if create_alert(store, settings, payload) is not None:
                alerts += 1
                store.execute("UPDATE agent_health SET alert_ts = now() WHERE agent_id = %s", (aid,))
    return {"offline": offline, "alerts": alerts}


def check_sources(store: Store, settings: Settings) -> dict:
    """Alert when a source that used to send events stops for too long."""
    minutes = max(1, int(getattr(settings, "source_silence_min", 30) or 30))
    import fnmatch
    skip = list(getattr(settings, "source_silence_skip", []) or [])
    rows = store.query(
        # Syslog senders have no agent row. A source seen only briefly was never regular, and an offline
        # agent (or one that just came back) has its own alert.
        "SELECT s.agent_id, s.source, s.last_seen, s.alert_ts, a.host "
        "FROM source_health s LEFT JOIN agents a ON a.agent_id = s.agent_id "
        "LEFT JOIN agent_health h ON h.agent_id = s.agent_id "
        "WHERE s.last_seen < now() - (%s * interval '1 minute') "
        "AND s.last_seen < now() - 2 * s.max_gap "
        "AND s.last_seen - s.first_seen >= (%s * interval '1 minute') "
        "AND (s.agent_id LIKE 'syslog-%%' OR (a.status = 'active' "
        "AND (a.last_seen_at IS NULL OR a.last_seen_at > now() - (%s * interval '1 second')) "
        "AND (h.online_since IS NULL OR h.online_since < now() - (%s * interval '1 minute'))))",
        (minutes, minutes, max(30, int(getattr(settings, "agent_stale_sec", 180) or 180)), minutes),
    )
    rows = [r for r in rows if not any(fnmatch.fnmatch(r["source"], pat) for pat in skip)]
    alerts = 0
    now = utcnow()
    for r in rows:
        if r.get("alert_ts") is not None:
            continue
        aid, source = r["agent_id"], r["source"]
        payload = {
            "ts": now, "agent_id": aid, "tier": "incident_page", "severity": "MEDIUM",
            "category": "availability", "source": "availability", "surface": "log_source",
            "entity_id": f"source:{source}", "template_key": "availability:source_silent",
            "dedupe_key": f"global|source_silent|{aid}|{source}",
            "title": f"Log source silent: {source} on {r.get('host') or aid}"[:200],
            "description": (f"{source} on {r.get('host') or aid} sent nothing for more than {minutes} minutes; "
                            f"last event at {r.get('last_seen')}. A stopped service or a cleared log can look like this."),
            "syntax_evidence": f"source={source} last_seen={r.get('last_seen')}",
            "raw": json.dumps({"agent_id": aid, "source": source, "last_seen": str(r.get("last_seen")), "minutes": minutes}),
        }
        if create_alert(store, settings, payload) is not None:
            alerts += 1
            store.execute("UPDATE source_health SET alert_ts = now() WHERE agent_id = %s AND source = %s",
                          (aid, source))
    return {"silent": len(rows), "alerts": alerts}
