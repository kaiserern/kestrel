"""Retention, backups, restore drill and the daily digest."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import time
from datetime import date, datetime, timedelta
from pathlib import Path

import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from ..config import Settings
from ..store import Store, fmt_time, utcnow


log = logging.getLogger(__name__)

DAYS_AHEAD = 3  # partitions made in advance, so a night without a scheduler changes nothing

def _partitions(store: Store) -> dict[str, date]:
    """The partitions of events and the UTC day each one ends before; events_default has none."""
    out = {}
    for r in store.query("SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
                         "WHERE i.inhparent = 'events'::regclass"):
        kind, _, day = r["relname"].rpartition("_")
        if kind in ("events_day", "events_until"):
            end = datetime.strptime(day, "%Y%m%d").date()
            out[r["relname"]] = end + timedelta(days=1) if kind == "events_day" else end
    return out

def ensure_partitions(store: Store, today: date | None = None) -> list[str]:
    """Add the missing days up to DAYS_AHEAD. Lines waiting in events_default move to their day."""
    today = today or utcnow().date()
    made = []
    day = max(_partitions(store).values(), default=today)
    while day <= today + timedelta(days=DAYS_AHEAD):
        name, start, end = f"events_day_{day:%Y%m%d}", f"{day} 00:00:00+00", f"{day + timedelta(days=1)} 00:00:00+00"
        with store.conn() as c:
            c.execute("SET LOCAL lock_timeout = '5s'")  # a long query must not make ingest queue behind this
            c.execute(f"CREATE TABLE {name} (LIKE events_default INCLUDING ALL)")
            c.execute("LOCK TABLE events_default IN ACCESS EXCLUSIVE MODE")
            c.execute(f"WITH moved AS (DELETE FROM events_default WHERE ts >= '{start}' AND ts < '{end}' RETURNING *) "
                      f"INSERT INTO {name} SELECT * FROM moved")
            c.execute(f"ALTER TABLE events ATTACH PARTITION {name} FOR VALUES FROM ('{start}') TO ('{end}')")
            c.commit()
        made.append(name)
        day += timedelta(days=1)
    return made

def drop_days(store: Store, before: date, archived: str | None) -> int:
    """Drop the partitions that end on or before a day, unless a line in them is not archived yet."""
    dropped = 0
    for name, end in sorted(_partitions(store).items()):
        if end > before:
            continue
        try:
            with store.conn() as c:
                c.execute("SET LOCAL lock_timeout = '5s'")
                c.execute(f"LOCK TABLE {name} IN SHARE MODE")  # no late line slips in between check and drop
                # ponytail: counts one whole day every night; use event_hours if that gets slow
                n, top = c.execute(f"SELECT count(*) AS n, max(id) AS top FROM {name}").fetchone().values()
                if archived is not None and top is not None and top > int(archived):
                    log.warning("%s kept: not everything in it is archived yet", name)
                    continue
                c.execute(f"DROP TABLE {name}")
                c.commit()
        except (psycopg.errors.LockNotAvailable, psycopg.errors.DeadlockDetected):
            log.warning("%s is in use; the next cleanup tries again", name)
            continue
        dropped += n
    return dropped

def events_24h(store: Store) -> int:
    """Events of the last 24 hours, counted per clock hour (the current one included)."""
    return int(store.scalar("SELECT coalesce(sum(n), 0) FROM event_hours WHERE hour > now() - interval '24 hours'") or 0)

def run_retention(store: Store, settings: Settings) -> dict:
    counts = {}
    archived = store.get_meta("archive_cursor")  # None: this manager has no log archive
    keep_from = (utcnow() - timedelta(days=settings.event_retention_days)).date()
    counts["events"] = drop_days(store, keep_from, archived)
    # Whole days go at once above, so a day stays until its last hour is old enough. Only the table
    # from before the daily partitions and the leftovers are cleaned line by line.
    mixed = ["events_default", *(p for p in _partitions(store) if p.startswith("events_until_"))]
    with store.conn() as c:
        for table in mixed:
            counts["events"] += c.execute(
                f"DELETE FROM {table} WHERE ts < now() - (%s * interval '1 day') "
                "AND (%s::bigint IS NULL OR id <= %s::bigint)",
                (settings.event_retention_days, archived, archived),
            ).rowcount
        c.execute("DELETE FROM event_hours WHERE hour < now() - (%s * interval '1 day')",
                  (settings.event_retention_days,))
        counts["fim_changes"] = c.execute(
            "DELETE FROM fim_changes WHERE ts < now() - (%s * interval '1 day')", (settings.fim_change_retention_days,)
        ).rowcount
        counts["alerts"] = c.execute(
            "DELETE FROM alerts WHERE ts < now() - (%s * interval '1 day')", (settings.alert_retention_days,)
        ).rowcount
        counts["ip_activity"] = c.execute(
            "DELETE FROM ip_activity WHERE last_ts < now() - (%s * interval '1 day')", (settings.event_retention_days,)
        ).rowcount
        counts["incidents"] = c.execute(
            "DELETE FROM incidents WHERE updated_at < now() - (%s * interval '1 day')", (settings.alert_retention_days,)
        ).rowcount
        counts["sca_scans"] = c.execute(
            "DELETE FROM sca_scans WHERE finished_at < now() - (%s * interval '1 day')", (settings.scan_retention_days,)
        ).rowcount
        counts["vuln_scans"] = c.execute(
            "DELETE FROM vuln_scans WHERE finished_at < now() - (%s * interval '1 day')", (settings.scan_retention_days,)
        ).rowcount
        counts["audit_log"] = c.execute(
            "DELETE FROM audit_log WHERE ts < now() - (%s * interval '1 day')", (settings.audit_retention_days,)
        ).rowcount
        counts["audit_events"] = c.execute(
            "DELETE FROM audit_events WHERE ts < now() - (%s * interval '1 day')",
            (getattr(settings, "audit_event_retention_days", 365),),
        ).rowcount
        counts["network_events"] = c.execute(
            "DELETE FROM network_events WHERE ts < now() - (%s * interval '1 day')",
            (getattr(settings, "audit_event_retention_days", 365),),
        ).rowcount
        counts["source_health"] = c.execute(
            "DELETE FROM source_health WHERE last_seen < now() - interval '30 days'"
        ).rowcount
        counts["host_posture"] = c.execute(
            "DELETE FROM host_posture WHERE active = false AND last_seen < now() - interval '30 days'"
        ).rowcount
        counts["sessions"] = c.execute("DELETE FROM sessions WHERE expires_at < now()").rowcount
        counts["enroll_tokens"] = c.execute(
            "DELETE FROM enroll_tokens WHERE expires_at < now() - interval '7 days'"
        ).rowcount
        # bookkeeping, not logs; kept as long as the alerts and the audit log it belongs to
        counts["alert_state"] = c.execute(
            "DELETE FROM alert_state WHERE last_alert_ts < now() - (%s * interval '1 day')", (settings.alert_retention_days,)
        ).rowcount
        counts["agent_tasks"] = c.execute(
            "DELETE FROM agent_tasks WHERE coalesce(finished_at, created_at) < now() - (%s * interval '1 day')",
            (settings.audit_retention_days,),
        ).rowcount
        c.commit()
    store.set_meta("last_retention_ts", str(time.time()))
    store.set_meta("last_retention_counts", json.dumps(counts))
    return counts


DISK_TEXT = {
    "en": "HostKestrel · disk {pct}% full\n{site}: {free:.1f} GB free of {total:.0f} GB on the manager disk.\n"
          "No logs are deleted automatically. Add storage or move old backups before it runs out.",
    "id": "HostKestrel · disk terisi {pct}%\n{site}: sisa {free:.1f} GB dari {total:.0f} GB di disk manager.\n"
          "Log gak dihapus otomatis. Tambah storage atau pindahin backup lama sebelum penuh.",
}


def check_disk(store: Store, settings: Settings) -> int:
    """Message the chat channels once when the disk passes 80% and once more at 90%. Returns the level."""
    from .notify import alert_language, email_ready, notify_digest, with_channels

    # ponytail: sees the manager's own volumes; a database on another disk needs its own check
    paths = [p for p in (settings.state_dir, settings.backup_dir, settings.archive_dir) if os.path.isdir(p)] or ["/"]
    disk = max(map(shutil.disk_usage, paths), key=lambda d: d.used / ((d.used + d.free) or 1))
    pct = 100 * disk.used / ((disk.used + disk.free) or 1)
    level = 90 if pct >= 90 else 80 if pct >= 80 else 0
    last = int(store.get_meta("disk_alert_level") or 0)
    if level == last or (level < last and pct >= last - 5):  # 5 points of slack, so 80% does not flap
        return last
    if level > last:
        st = with_channels(store, settings)
        sent = notify_digest(st, DISK_TEXT[alert_language(st)].format(
            pct=int(pct), site=settings.site, free=disk.free / 1e9, total=disk.total / 1e9))
        if not any(sent.values()) and (st.telegram_configured or st.teams_configured or email_ready(st)):
            return last  # every channel failed: try again on the next tick
    store.set_meta("disk_alert_level", str(level))
    return level


def _pg_bin(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    # newest version first; Debian/Ubuntu path, then PGDG packages on RHEL
    found_all = [*Path("/usr/lib/postgresql").glob(f"*/bin/{name}"), *Path("/usr").glob(f"pgsql-*/bin/{name}")]
    if found_all:
        return str(max(found_all, key=lambda p: int("".join(filter(str.isdigit, p.parts[-3])) or 0)))
    raise RuntimeError(f"{name} not found")


def backup_now(settings: Settings, keep: int = 7) -> dict:
    """pg_dump -Fc + sha256 + rotation; records meta.last_backup_ts in the DB."""
    from ..store import get_store

    backup_dir = Path(settings.backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dump_path = backup_dir / f"alderson-fleet-{stamp}.dump"
    dsn, env = _cli_dsn(settings.dsn)
    # Count and dump the same snapshot: the restore drill compares against these numbers,
    # and rows keep arriving while the dump runs.
    with psycopg.connect(settings.dsn) as snap:
        snap.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        snapshot = snap.execute("SELECT pg_export_snapshot()").fetchone()[0]
        counts = {t: snap.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in RESTORE_TABLES}
        subprocess.run(
            [_pg_bin("pg_dump"), "--format=custom", "--no-owner", f"--snapshot={snapshot}", "--dbname", dsn,
             "--file", str(dump_path)],
            check=True, capture_output=True, text=True, timeout=1800, env=env,
        )
    os.chmod(dump_path, 0o600)
    digest = hashlib.sha256(dump_path.read_bytes()).hexdigest()
    (backup_dir / (dump_path.name + ".sha256")).write_text(f"{digest}  {dump_path.name}\n")
    os.chmod(backup_dir / (dump_path.name + ".sha256"), 0o600)
    listing = subprocess.run(
        [_pg_bin("pg_restore"), "--list", str(dump_path)], check=True, capture_output=True, text=True, timeout=300
    )
    dumps = sorted(backup_dir.glob("alderson-fleet-*.dump"))
    pruned = []
    for old in dumps[:-keep] if len(dumps) > keep else []:
        old.unlink(missing_ok=True)
        Path(str(old) + ".sha256").unlink(missing_ok=True)
        pruned.append(old.name)
    store = get_store()
    store.set_meta("last_backup_ts", str(time.time()))
    store.set_meta("last_backup_file", str(dump_path))
    store.set_meta("last_backup_sha256", digest)
    store.set_meta("last_backup_counts", json.dumps({"file": str(dump_path), "counts": counts}))
    return {
        "file": str(dump_path),
        "sha256": digest,
        "bytes": dump_path.stat().st_size,
        "toc_entries": len(listing.stdout.splitlines()),
        "pruned": pruned,
    }


def _cli_dsn(dsn: str) -> tuple[str, dict]:
    """DSN without the password, plus an environment carrying it: arguments show up in ps."""
    parts = conninfo_to_dict(dsn)
    password = parts.pop("password", None)
    return make_conninfo(**parts), {**os.environ, **({"PGPASSWORD": password} if password else {})}

RESTORE_TABLES = ["agents", "events", "alerts", "cases", "sca_results", "fim_baseline", "vulns",
                  "inventory", "audit_log", "users"]


def _recorded_counts(store: Store, dump_path: str) -> dict:
    """Counts recorded when this exact dump was taken, or {} when unknown."""
    raw = store.get_meta("last_backup_counts")
    if not raw:
        return {}
    try:
        payload = json.loads(raw)
    except ValueError:
        return {}
    if str(payload.get("file") or "") != str(dump_path):
        return {}
    return {k: int(v) for k, v in (payload.get("counts") or {}).items()}


def restore_drill(settings: Settings, dump_path: str | None = None) -> dict:
    """Restore the newest dump into a scratch database and compare core row counts.

    The reference is the count recorded when that dump was taken; a dump with no
    recorded counts falls back to the live tables (only meaningful right after a backup).
    """
    from ..store import Store, get_store

    store = get_store()
    if not dump_path:
        dump_path = store.get_meta("last_backup_file") or ""
    if not dump_path or not Path(dump_path).exists():
        raise RuntimeError("backup dump not found")
    scratch = f"alderson_fleet_restore_{int(time.time())}"
    admin_dsn = make_conninfo(settings.dsn, dbname="postgres")
    with psycopg.connect(admin_dsn, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{scratch}"')
    scratch_dsn = make_conninfo(settings.dsn, dbname=scratch)
    cli_dsn, env = _cli_dsn(scratch_dsn)
    try:
        subprocess.run(
            [_pg_bin("pg_restore"), "--no-owner", "--dbname", cli_dsn, dump_path],
            check=True, capture_output=True, text=True, timeout=1800, env=env,
        )
        scratch_store = Store(scratch_dsn)
        tables = RESTORE_TABLES
        recorded = _recorded_counts(store, dump_path)
        compared = {}
        same = True
        for table in tables:
            live = int(store.scalar(f"SELECT count(*) FROM {table}") or 0)
            restored = int(scratch_store.scalar(f"SELECT count(*) FROM {table}") or 0)
            expected = int(recorded.get(table, live))
            compared[table] = {"live": live, "expected": expected, "restored": restored,
                               "match": expected == restored}
            same = same and expected == restored
        scratch_store.close()
    finally:
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)')
    store.set_meta("last_restore_drill_ts", str(time.time()))
    store.set_meta("last_restore_drill_ok", "1" if same else "0")
    return {"dump": dump_path, "match": same, "reference": "backup" if recorded else "live", "tables": compared}


DIGEST = {
    "en": {
        "title": "HostKestrel · daily digest",
        "servers": "Servers reporting in: {online} of {total}",
        "alerts": "Alerts in the last 24 hours: {alerts} ({critical} critical, {high} high)",
        "cases": "Open cases waiting for a decision: {n}",
        "events": "Events collected: {n}",
        "top": "What raised alerts: ",
        "audit": "Audit readiness",
        "framework": "{title}: {ok} pass, {fail} fail, {waiting} waiting for data",
        "backup": "Last backup: {hours:.1f} hours ago",
        "retention": "Keeping events for {days} days.",
    },
    "id": {
        "title": "HostKestrel · ringkasan harian",
        "servers": "Server aktif: {online} dari {total}",
        "alerts": "Alert 24 jam terakhir: {alerts} ({critical} kritis, {high} tinggi)",
        "cases": "Kasus terbuka yang nunggu keputusan: {n}",
        "events": "Event yang masuk: {n}",
        "top": "Pemicu alert terbanyak: ",
        "audit": "Kesiapan audit",
        "framework": "{title}: {ok} lulus, {fail} gagal, {waiting} menunggu data",
        "backup": "Backup terakhir: {hours:.1f} jam lalu",
        "retention": "Event disimpan selama {days} hari.",
    },
}


def daily_digest(store: Store, settings: Settings) -> str:
    """Plain-language summary of the last 24 hours (printed by CLI and sent to chat)."""
    since = "now() - interval '24 hours'"
    events = events_24h(store)
    alerts = int(store.scalar(f"SELECT count(*) FROM alerts WHERE ts > {since}") or 0)
    critical = int(store.scalar(f"SELECT count(*) FROM alerts WHERE ts > {since} AND severity = 'CRITICAL'") or 0)
    high = int(store.scalar(f"SELECT count(*) FROM alerts WHERE ts > {since} AND severity = 'HIGH'") or 0)
    cases_open = int(store.scalar("SELECT count(*) FROM cases WHERE status = 'open'") or 0)
    agents = store.query(
        "SELECT count(*) AS total, count(*) FILTER (WHERE last_seen_at > now() - (%s * interval '1 second')) AS online "
        "FROM agents WHERE status = 'active'",
        (settings.agent_stale_sec,),
    )[0]
    top = store.query(
        f"SELECT category, count(*) AS n FROM alerts WHERE ts > {since} GROUP BY category ORDER BY n DESC LIMIT 5"
    )
    from .compliance import posture
    from .notify import alert_language, category_label

    lang = alert_language(settings)
    t = DIGEST[lang]
    lines = [
        f"{t['title']} · {fmt_time(utcnow(), lang)}",
        f"{settings.site} / {settings.tenant}",
        "",
        t["servers"].format(online=agents["online"], total=agents["total"]),
        t["alerts"].format(alerts=alerts, critical=critical, high=high),
        t["cases"].format(n=cases_open),
        t["events"].format(n=events),
    ]
    if top:
        lines.append(t["top"] + ", ".join(f"{category_label(r['category'], lang)} {r['n']}" for r in top))
    lines += ["", t["audit"]]
    for fw in posture(store, settings)["frameworks"]:
        s = fw["summary"]
        lines.append("  " + t["framework"].format(title=fw["title"], ok=s.get("pass", 0), fail=s.get("fail", 0),
                                                  waiting=s.get("not_verified", 0)))
    last_backup = store.get_meta("last_backup_ts")
    if last_backup:
        lines.append(t["backup"].format(hours=(time.time() - float(last_backup)) / 3600))
    lines.append(t["retention"].format(days=settings.event_retention_days))
    return "\n".join(lines)


def send_digest(store: Store, settings: Settings) -> dict:
    """Send the digest to every configured chat channel."""
    from .notify import notify_digest, with_channels

    settings = with_channels(store, settings)  # the alert language is one of the saved preferences
    text = daily_digest(store, settings)
    sent = notify_digest(settings, text)
    return {"text": text, "sent": sent}
