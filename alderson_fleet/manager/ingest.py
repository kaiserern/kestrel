"""Batch ingestion: classify, score via sidecar, store, emit alerts."""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

import psycopg

from ..common import classify, clean_text
from ..config import Settings
from ..store import Store, ts_to_dt, utcnow
from .alerts import alert_from_event, create_alert
from .correlation import correlate
from .detection import detect_event
from .scoring import Sidecar

MAX_EVENTS_PER_BATCH = 2000
log = logging.getLogger(__name__)


def _normalize(raw_event: dict) -> dict | None:
    raw = clean_text(raw_event.get("raw") or "", maxlen=4000)
    source = str(raw_event.get("source") or "service")[:200]
    if not raw:
        return None
    ts = ts_to_dt(raw_event.get("ts")) or utcnow()
    if ts > utcnow():
        ts = utcnow()
    kind = str(raw_event.get("kind") or "")
    cls = classify(raw, source, kind=kind)
    return {
        "seq": int(raw_event.get("seq") or 0),
        "ts": ts,
        "source": source,
        "raw": raw,
        "kind": kind,
        "category": cls["category"],
        "surface": cls["surface"],
        "entity_id": cls["entity_id"],
    }


_SIDECAR_META_INTERVAL = 5.0
_sidecar_meta_ts = 0.0


def _sidecar_meta_due() -> bool:
    return (time.time() - _sidecar_meta_ts) >= _SIDECAR_META_INTERVAL


def _mark_sidecar_meta() -> None:
    global _sidecar_meta_ts
    _sidecar_meta_ts = time.time()


def ingest_events(store: Store, settings: Settings, sidecar: Sidecar, agent_id: str, raw_events: list[dict]) -> dict:
    events = [e for e in (_normalize(x) for x in raw_events[:MAX_EVENTS_PER_BATCH]) if e]
    if not events:
        return {"accepted": 0, "dup": 0, "max_seq": 0, "alerts": 0, "unscored": 0}

    seqs = [e["seq"] for e in events if e["seq"] > 0]
    existing: set[int] = set()
    if seqs:
        rows = store.query("SELECT seq FROM events WHERE agent_id = %s AND seq = ANY(%s::bigint[])", (agent_id, seqs))
        existing = {int(r["seq"]) for r in rows}
    fresh = [e for e in events if e["seq"] == 0 or e["seq"] not in existing]
    dup = len(events) - len(fresh)
    if not fresh:
        store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent_id,))
        return {"accepted": 0, "dup": dup, "max_seq": max(seqs or [0]), "alerts": 0, "unscored": 0}

    decisions: list[dict | None]
    try:
        decisions = sidecar.score_batch(Sidecar.request_items(fresh, settings.tenant))
    except Exception as exc:  # sidecar down: store as unscored, never drop the event
        decisions = [None] * len(fresh)
        store.set_meta("sidecar_last_error", f"{type(exc).__name__}: {str(exc)[:200]}")
        store.set_meta("sidecar_last_error_ts", str(time.time()))
        _mark_sidecar_meta()
    else:
        # Two meta writes per ingest request is pure overhead at fleet request rates.
        if _sidecar_meta_due():
            store.set_meta("sidecar_last_error", "")
            store.set_meta("sidecar_last_ok_ts", str(time.time()))
            _mark_sidecar_meta()

    cols = {
        "ts": [], "seq": [], "source": [], "surface": [], "category": [], "entity_id": [], "tier": [],
        "event_score": [], "entity_score": [], "syntax_hit": [], "syntax_evidence": [], "template_key": [],
        "raw": [], "alert_eligible": [],
    }
    scored_events: list[dict] = []
    unscored = 0
    for ev, dec in zip(fresh, decisions):
        tier = "unscored"
        es = ens = None
        syntax_hit = False
        evidence = template_key = ""
        if dec:
            tier = str(dec.get("tier") or "allow")
            es = dec.get("event_score")
            ens = dec.get("entity_score")
            syntax_hit = bool(dec.get("syntax_hit"))
            evidence = str(dec.get("syntax_evidence") or "")[:200]
            template_key = str(dec.get("template_key") or "")[:300]
        else:
            unscored += 1
        item = {
            **ev,
            "tier": tier,
            "event_score": es,
            "entity_score": ens,
            "syntax_hit": syntax_hit,
            "syntax_evidence": evidence,
            "template_key": template_key,
        }
        scored_events.append(item)
        cols["ts"].append(ev["ts"])
        cols["seq"].append(ev["seq"])
        cols["source"].append(ev["source"])
        cols["surface"].append(ev["surface"])
        cols["category"].append(ev["category"])
        cols["entity_id"].append(ev["entity_id"])
        cols["tier"].append(tier)
        cols["event_score"].append(es)
        cols["entity_score"].append(ens)
        cols["syntax_hit"].append(syntax_hit)
        cols["syntax_evidence"].append(evidence)
        cols["template_key"].append(template_key)
        cols["raw"].append(ev["raw"])
        cols["alert_eligible"].append(bool(dec))

    # Alerts before the INSERT: once the events are stored a retry counts as duplicate, so an
    # alert lost after that point is lost for good. A database outage here fails the request,
    # the agent sends the batch again and the cooldown drops the alerts already created.
    alerts_created = 0
    for item in scored_events:
        payload = alert_from_event(store, settings, agent_id, item)
        for alert in ([payload] if payload else []) + detect_event(settings, agent_id, {**item, "agent_id": agent_id}):
            try:
                alerts_created += create_alert(store, settings, alert) is not None
            except psycopg.DataError:  # this one alert can never be stored: do not block the batch
                log.exception("alert not stored (agent %s, seq %s)", agent_id, item["seq"])

    inserted_rows = store.query(
        "INSERT INTO events(agent_id, ts, seq, source, surface, category, entity_id, tier, event_score, entity_score, "
        "syntax_hit, syntax_evidence, template_key, raw, alert_eligible) "
        "SELECT %s, u.ts, u.seq, u.source, u.surface, u.category, u.entity_id, u.tier, u.event_score, u.entity_score, "
        "u.syntax_hit, u.syntax_evidence, u.template_key, u.raw, u.alert_eligible "
        "FROM unnest(%s::timestamptz[], %s::bigint[], %s::text[], %s::text[], %s::text[], %s::text[], %s::text[], "
        "%s::real[], %s::real[], %s::boolean[], %s::text[], %s::text[], %s::text[], %s::boolean[]) "
        "AS u(ts, seq, source, surface, category, entity_id, tier, event_score, entity_score, syntax_hit, "
        "syntax_evidence, template_key, raw, alert_eligible) "
        "ON CONFLICT (agent_id, seq) WHERE seq > 0 DO NOTHING RETURNING id, seq",
        (
            agent_id,
            cols["ts"], cols["seq"], cols["source"], cols["surface"], cols["category"], cols["entity_id"],
            cols["tier"], cols["event_score"], cols["entity_score"], cols["syntax_hit"], cols["syntax_evidence"],
            cols["template_key"], cols["raw"], cols["alert_eligible"],
        ),
    )
    inserted_seq = {int(r["seq"]) for r in inserted_rows if r["seq"]}
    accepted = len(inserted_rows)
    dup += len(fresh) - accepted

    # correlation counts stored events, this batch included, so it has to run after the INSERT
    for item in scored_events:
        if item["seq"] and int(item["seq"]) not in inserted_seq:
            continue  # raced with another request
        try:
            for corr in correlate(store, {**item, "agent_id": agent_id}):
                alert = {**corr, "agent_id": agent_id, "ts": item["ts"], "tier": "correlation"}
                alerts_created += create_alert(store, settings, alert) is not None
        except Exception:  # noqa: BLE001 - one failure must not drop the rest of the batch
            log.exception("correlation failed (agent %s, seq %s)", agent_id, item["seq"])

    store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent_id,))
    max_seq = max([int(i["seq"]) for i in scored_events] + list(existing or [0]))
    return {"accepted": accepted, "dup": dup, "max_seq": max_seq, "alerts": alerts_created, "unscored": unscored}
