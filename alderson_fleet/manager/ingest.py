"""Batch ingestion: classify, score via sidecar, store, emit alerts."""
from __future__ import annotations

import logging
import multiprocessing
import os
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone

import psycopg

from ..common import classify, clean_text
from ..config import Settings
from ..store import Store, ts_to_dt, utcnow
from . import custom_rules, ipforensics
from . import availability
from .alerts import alert_from_event, create_alert
from .correlation import correlate
from .detection import detect_event
from .scoring import Sidecar

MAX_EVENTS_PER_BATCH = 2000
# the lines auditd writes for one command or system call; they share one serial number
AUDIT_COMMAND_RECORDS = tuple(f"type={t} " for t in (
    "SYSCALL", "EXECVE", "PATH", "CWD", "PROCTITLE", "SOCKADDR", "BPRM_FCAPS", "EOE"))
log = logging.getLogger(__name__)
_DETECT_POOL: ProcessPoolExecutor | None = None
_DETECT_POOL_SIZE = 0


def _detect_worker(payload: tuple):
    """Run detection in a worker process; returns one list per event."""
    from ..config import Settings
    from .detection import detect_event
    ioc_file, agent_id, items = payload
    settings = Settings(ioc_file=ioc_file)
    if os.environ.get("ALDFLEET_RUST_DETECT", "0") in ("1", "true", "yes", "on"):
        try:
            from .rust_detect import detect_batch
            return detect_batch(settings, agent_id, items)
        except Exception:  # noqa: BLE001 - Rust is an accelerator; Python stays authoritative on failure
            log.exception("rust detection failed; falling back to Python for this batch")
    return [detect_event(settings, agent_id, item) for item in items]


def _detect_pool() -> tuple[ProcessPoolExecutor | None, int]:
    global _DETECT_POOL, _DETECT_POOL_SIZE
    try:
        workers = int(os.environ.get("ALDFLEET_DETECT_WORKERS", "0") or "0")
    except ValueError:
        workers = 0
    if workers <= 1:
        return None, 1
    if _DETECT_POOL is None or _DETECT_POOL_SIZE != workers:
        if _DETECT_POOL is not None:
            _DETECT_POOL.shutdown(wait=False, cancel_futures=True)
        _DETECT_POOL = ProcessPoolExecutor(
            max_workers=workers,
            mp_context=multiprocessing.get_context("spawn"),
        )
        _DETECT_POOL_SIZE = workers
    return _DETECT_POOL, workers


def _detect_batch(settings: Settings, agent_id: str, items: list[dict]) -> list[list[dict]]:
    """Evaluate rules/IoC for a batch; uses worker processes when enabled."""
    global _DETECT_POOL
    if not items:
        return []
    pool, workers = _detect_pool()
    if pool is None or len(items) < 64:
        return [detect_event(settings, agent_id, item) for item in items]
    ioc_file = getattr(settings, "ioc_file", "") or ""
    chunk_size = (len(items) + workers - 1) // workers
    chunks = [items[i : i + chunk_size] for i in range(0, len(items), chunk_size)]
    try:
        futures = [pool.submit(_detect_worker, (ioc_file, agent_id, chunk)) for chunk in chunks]
        out: list[list[dict]] = []
        for future in futures:
            out.extend(future.result())
        return out
    except Exception:  # worker died or pool unavailable: never drop events/alerts
        log.exception("parallel detection failed; falling back to in-process detection")
        if _DETECT_POOL is pool:  # a broken pool never recovers; the next batch starts a new one
            _DETECT_POOL = None
        pool.shutdown(wait=False)
        return [detect_event(settings, agent_id, item) for item in items]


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
        # A batch sent again has the same times, or later ones when the server's clock runs ahead (see
        # _normalize), so the days before it cannot hold a copy. The day of slack covers a slow retry.
        rows = store.query("SELECT seq FROM events WHERE agent_id = %s AND seq = ANY(%s::bigint[]) "
                           "AND ts >= %s::timestamptz",
                           (agent_id, seqs, min(e["ts"] for e in events) - timedelta(days=1)))
        existing = {int(r["seq"]) for r in rows}
    fresh = [e for e in events if e["seq"] == 0 or e["seq"] not in existing]
    dup = len(events) - len(fresh)
    if not fresh:
        store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent_id,))
        return {"accepted": 0, "dup": dup, "max_seq": max(seqs or [0]), "alerts": 0, "unscored": 0}

    mode = str(getattr(settings, "ingest_ml_mode", "all") or "all").lower()
    decisions: list[dict | None] = [None] * len(fresh)
    if mode == "all":
        score_indexes = list(range(len(fresh)))
    elif mode == "sample":
        every = max(1, int(getattr(settings, "ingest_ml_sample_every", 100) or 100))
        score_indexes = [i for i, e in enumerate(fresh) if (int(e["seq"]) % every == 0 if e["seq"] else i % every == 0)]
    else:
        score_indexes = []
    # auditd records every command, also the routine ones of Docker (runc). The model cannot tell them
    # apart, and each one would take a new entity in the worker's memory. Rules, IoCs and correlation
    # still check every line, and the command itself stays in audit_events.
    score_indexes = [i for i in score_indexes if not str(fresh[i]["raw"] or "").startswith(AUDIT_COMMAND_RECORDS)]
    if score_indexes:
        try:
            scored = sidecar.score_batch(Sidecar.request_items([fresh[i] for i in score_indexes], settings.tenant))
            for idx, decision in zip(score_indexes, scored):
                decisions[idx] = decision
        except Exception as exc:  # sidecar down: store as unscored, never drop the event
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
    detected_batches = _detect_batch(settings, agent_id, [{**item, "agent_id": agent_id} for item in scored_events])
    own_rules = custom_rules.enabled(store)
    keep_indexes: list[int] = []
    for idx, (item, detected) in enumerate(zip(scored_events, detected_batches)):
        payload = alert_from_event(store, settings, agent_id, item)
        kept_alert = False
        for alert in ([payload] if payload else []) + detected + custom_rules.match(own_rules, agent_id, item):
            try:
                if create_alert(store, settings, alert) is not None:
                    alerts_created += 1
                    kept_alert = True
            except psycopg.DataError:  # this one alert can never be stored: do not block the batch
                log.exception("alert not stored (agent %s, seq %s)", agent_id, item["seq"])
        # Routine audit raw lines (all execve records) are evaluated here and
        # then represented by audit_events; storing every raw line too doubles
        # event volume without adding detection power. Any line that produced
        # an alert is always kept as evidence.
        drop_audit_raw = (
            str(item.get("category") or "") == "audit"
            and not getattr(settings, "store_audit_raw", False)
            and not item.get("alert_eligible")
            and not kept_alert
        )
        if not drop_audit_raw:
            keep_indexes.append(idx)

    inserted_rows = store.query(
        "WITH added AS (INSERT INTO events(agent_id, ts, seq, source, surface, category, entity_id, tier, event_score, entity_score, "
        "syntax_hit, syntax_evidence, template_key, raw, alert_eligible) "
        "SELECT %s, u.ts, u.seq, u.source, u.surface, u.category, u.entity_id, u.tier, u.event_score, u.entity_score, "
        "u.syntax_hit, u.syntax_evidence, u.template_key, u.raw, u.alert_eligible "
        "FROM unnest(%s::timestamptz[], %s::bigint[], %s::text[], %s::text[], %s::text[], %s::text[], %s::text[], "
        "%s::real[], %s::real[], %s::boolean[], %s::text[], %s::text[], %s::text[], %s::boolean[]) "
        "AS u(ts, seq, source, surface, category, entity_id, tier, event_score, entity_score, syntax_hit, "
        "syntax_evidence, template_key, raw, alert_eligible) "
        # no conflict target: the unique index lives in each day's partition, not in the parent
        "ON CONFLICT DO NOTHING RETURNING id, seq, agent_id, ts), "
        "hours AS (INSERT INTO event_hours AS h (hour, agent_id, n) "
        "SELECT date_trunc('hour', ts, 'UTC'), agent_id, count(*) FROM added GROUP BY 1, 2 ORDER BY 1, 2 "
        "ON CONFLICT (hour, agent_id) DO UPDATE SET n = h.n + EXCLUDED.n) "
        "SELECT id, seq FROM added",
        (
            agent_id,
            [cols["ts"][i] for i in keep_indexes],
            [cols["seq"][i] for i in keep_indexes],
            [cols["source"][i] for i in keep_indexes],
            [cols["surface"][i] for i in keep_indexes],
            [cols["category"][i] for i in keep_indexes],
            [cols["entity_id"][i] for i in keep_indexes],
            [cols["tier"][i] for i in keep_indexes],
            [cols["event_score"][i] for i in keep_indexes],
            [cols["entity_score"][i] for i in keep_indexes],
            [cols["syntax_hit"][i] for i in keep_indexes],
            [cols["syntax_evidence"][i] for i in keep_indexes],
            [cols["template_key"][i] for i in keep_indexes],
            [cols["raw"][i] for i in keep_indexes],
            [cols["alert_eligible"][i] for i in keep_indexes],
        ),
    )
    inserted_seq = {int(r["seq"]) for r in inserted_rows if r["seq"]}
    accepted = len(inserted_rows)
    dup += len(keep_indexes) - accepted
    # Stored before by a parallel request. Audit lines left out on purpose are not in this set: they still count below.
    dup_seq = {int(scored_events[i]["seq"]) for i in keep_indexes} - inserted_seq - {0}
    try:
        availability.observe_sources(store, agent_id, [
            i["source"] for i in scored_events if int(i["seq"]) not in dup_seq
        ])
    except Exception:  # noqa: BLE001 - a source summary failure must not lose the batch
        log.exception("source health not updated (agent %s)", agent_id)
    try:
        ipforensics.add(store, (
            (agent_id, item["ts"], item["category"], item["raw"])
            for item in scored_events if int(item["seq"]) not in dup_seq))
    except Exception:  # noqa: BLE001 - the events are stored; only the IP summary misses this batch
        log.exception("IP summary not updated (agent %s)", agent_id)

    # correlation counts stored events, this batch included, so it has to run after the INSERT
    try:
        # pass every scored event: a routine audit raw line may be intentionally
        # not persisted, but it can still be the final step of a correlation chain.
        found = correlate(store, agent_id, scored_events)
    except Exception:  # noqa: BLE001 - the events are stored; only the correlation misses this batch
        log.exception("correlation failed (agent %s)", agent_id)
        found = []
    for corr in found:
        try:
            alerts_created += create_alert(store, settings, {**corr, "tier": "correlation"}) is not None
        except Exception:  # noqa: BLE001 - one failure must not drop the other alerts
            log.exception("correlation alert not stored (agent %s, %s)", agent_id, corr["rule"])

    store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent_id,))
    max_seq = max([int(i["seq"]) for i in scored_events] + list(existing or [0]))
    return {"accepted": accepted, "dup": dup, "max_seq": max_seq, "alerts": alerts_created, "unscored": unscored}
