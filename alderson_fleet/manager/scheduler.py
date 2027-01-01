"""In-process scheduler: the daily digest and the nightly retention purge.

Wazuh needs a cron job (or the indexer's job scheduler) for this. Here the
manager runs one small asyncio loop: every 30 seconds it asks
``due_jobs`` whether a job's time has passed today and whether it already ran.
Schedule times live in the ``meta`` table so an admin can change them from the
Settings page without touching the service, and are seeded from environment
defaults (``ALDFLEET_DIGEST_TIME`` / ``ALDFLEET_RETENTION_TIME``).
"""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime

from ..config import Settings
from ..store import Store, fmt_clock
from . import ai_analyst, availability, cluster, global_correlation, incidents, insights, ipforensics, response, threatintel
from .audit import log_action
from .maintenance import check_disk, ensure_partitions

CHECK_INTERVAL_SEC = 30
JOBS = ("digest", "retention")


def _validate_hhmm(value: str) -> str:
    try:
        hour, minute = (int(x) for x in str(value).strip().split(":"))
        if 0 <= hour < 24 and 0 <= minute < 60:
            return f"{hour:02d}:{minute:02d}"
    except Exception:  # noqa: BLE001
        pass
    raise ValueError("time must be HH:MM")


def _in_wib_and_utc(hhmm: str) -> str:
    """A server-clock HH:MM in both zones, so nobody has to know what TZ the container runs in."""
    try:
        hour, minute = _validate_hhmm(hhmm).split(":")
    except ValueError:
        return ""
    return fmt_clock(datetime.now().replace(hour=int(hour), minute=int(minute)).astimezone())


def schedule_config(store: Store, settings: Settings) -> dict:
    """Current schedule, meta overrides env defaults."""
    cfg = {
        "digest_enabled": store.get_meta("sched_digest_enabled", "1" if settings.digest_enabled else "0") == "1",
        "digest_time": store.get_meta("sched_digest_time", settings.digest_time) or settings.digest_time,
        "retention_enabled": store.get_meta(
            "sched_retention_enabled", "1" if settings.retention_schedule_enabled else "0"
        ) == "1",
        "retention_time": store.get_meta("sched_retention_time", settings.retention_schedule_time)
        or settings.retention_schedule_time,
        "last_digest_ts": store.get_meta("last_digest_ts"),
        "last_retention_ts": store.get_meta("last_retention_ts"),
    }
    cfg["digest_clock"] = _in_wib_and_utc(cfg["digest_time"])
    cfg["retention_clock"] = _in_wib_and_utc(cfg["retention_time"])
    return cfg


def save_schedule(store: Store, *, digest_enabled: bool, digest_time: str, retention_enabled: bool,
                  retention_time: str, actor: str = "", ip: str = "") -> dict:
    digest_time = _validate_hhmm(digest_time)
    retention_time = _validate_hhmm(retention_time)
    store.set_meta("sched_digest_enabled", "1" if digest_enabled else "0")
    store.set_meta("sched_digest_time", digest_time)
    store.set_meta("sched_retention_enabled", "1" if retention_enabled else "0")
    store.set_meta("sched_retention_time", retention_time)
    log_action(
        store, "schedule.update", actor=actor, ip=ip,
        detail={"digest_enabled": digest_enabled, "digest_time": digest_time,
                "retention_enabled": retention_enabled, "retention_time": retention_time},
    )
    return schedule_config(store, Settings(digest_time=digest_time, retention_schedule_time=retention_time))


def due_jobs(store: Store, settings: Settings, now: datetime | None = None) -> list[str]:
    """Jobs whose time has passed today and that have not run today yet (local time)."""
    now = now or datetime.now()
    cfg = schedule_config(store, settings)
    today = now.strftime("%Y-%m-%d")
    due: list[str] = []
    for job, enabled_key, time_key, day_key in (
        ("digest", "digest_enabled", "digest_time", "last_digest_day"),
        ("retention", "retention_enabled", "retention_time", "last_retention_day"),
    ):
        if not cfg[enabled_key]:
            continue
        try:
            hour, minute = (int(x) for x in cfg[time_key].split(":"))
        except Exception:  # noqa: BLE001 - bad stored value never blocks the loop
            continue
        if (now.hour, now.minute) >= (hour, minute) and store.get_meta(day_key) != today:
            due.append(job)
    return due


def run_job(store: Store, settings: Settings, job: str) -> dict:
    """Run one scheduled job and stamp the day so it does not repeat."""
    if job == "digest":
        from .maintenance import send_digest

        out = send_digest(store, settings)
        result = {"job": "digest", "sent": out.get("sent")}
    elif job == "retention":
        from .maintenance import run_retention

        result = {"job": "retention", "counts": run_retention(store, settings)}
    else:
        raise ValueError(f"unknown job: {job}")
    today = datetime.now().strftime("%Y-%m-%d")
    store.set_meta(f"last_{job}_ts", str(time.time()))
    store.set_meta(f"last_{job}_day", today)
    log_action(store, f"schedule.{job}", actor="scheduler", detail={"result": result.get("sent") or result.get("counts")})
    return result


def tick(store: Store, settings: Settings, node_id: str, now: datetime | None = None) -> list[str]:
    """One scheduler pass: only the manager holding the lease runs due jobs.

    With two managers on one database both call tick(); the lease in
    ``cluster_lease`` lets exactly one of them take or renew it, and the other
    returns [] without touching the jobs. If the leader dies, its lease expires
    after SCHEDULER_LEASE_SEC and the next tick on the standby takes over.
    """
    if not cluster.acquire_scheduler_lease(store, node_id):
        return []
    def attempt(name: str, fn, *args) -> bool:
        try:
            fn(*args)
            return True
        except Exception:  # noqa: BLE001 - one failing job must not stop the others
            logging.getLogger(__name__).exception("scheduled job %s failed", name)
            return False

    attempt("daily partitions", ensure_partitions, store)
    attempt("incidents", incidents.flush, store, settings)
    attempt("incident stories", incidents.refresh, store, settings)
    attempt("ip backfill", ipforensics.backfill, store)
    attempt("disk check", check_disk, store, settings)
    attempt("response actions", response.sweep, store)
    attempt("agent health", availability.check_agents, store, settings)
    attempt("source silence", availability.check_sources, store, settings)
    attempt("cross-server correlation", global_correlation.flush, store, settings)
    attempt("ioc feeds", threatintel.ensure_daily, store, settings)
    attempt("auto triage", ai_analyst.auto_triage, store, settings)
    attempt("daily hunt", insights.daily_hunt, store, settings)
    return [job for job in due_jobs(store, settings, now) if attempt(job, run_job, store, settings, job)]


async def scheduler_loop(store: Store, settings: Settings, node_id: str | None = None,
                         interval: int = CHECK_INTERVAL_SEC) -> None:
    """Run until cancelled. Never lets one bad run kill the loop."""
    node_id = node_id or cluster.node_identity(settings)
    while True:
        try:
            await asyncio.to_thread(tick, store, settings, node_id)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - keep the loop alive; errors stay in the log
            logging.getLogger(__name__).exception("scheduler tick failed")
        await asyncio.sleep(interval)
