"""Compressed log archive next to PostgreSQL, written by the ``alderson-logs`` binary.

Every stored event is copied into DIR/YYYY-MM-DD/<agent>.alog. Nothing here deletes logs, and
retention only removes events from PostgreSQL that are already in the archive.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import subprocess
import threading
import time
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import psycopg

from ..config import Settings
from ..store import WIB, Store, utcnow
from . import cluster

log = logging.getLogger(__name__)
BATCH = 50_000  # rows; held in memory by the binary
INTERVAL_SEC = 300
SEARCH_SEC = 15
LIVE_ROWS = 5000  # log lines per search taken from PostgreSQL because they are not archived yet
_searches = threading.BoundedSemaphore(2)  # each one uses a full core
MAX_WAIT_SEC = 3600  # small batches compress badly, so a quiet fleet is archived once an hour

CHECK_TEXT = {
    "en": "Alderson Fleet · log archive problem\n{site}: the check of {day} found {bad} damaged files and "
          "{missing} missing events. The events are still in the database; details are in the manager log.",
    "id": "Alderson Fleet · arsip log bermasalah\n{site}: hasil cek {day} nemu {bad} file rusak dan "
          "{missing} event yang kurang. Event-nya masih ada di database; detailnya di log manager.",
}


def binary(settings: Settings) -> str:
    return settings.archive_binary or shutil.which("alderson-logs") or ""


@contextmanager
def _locked(settings: Settings):
    """A connection of its own that holds the archive lock: one writer or reader at a time."""
    with psycopg.connect(settings.dsn, autocommit=True) as c:
        c.execute("SET timezone = 'UTC'")
        c.execute("SELECT pg_advisory_lock(hashtext('alderson_fleet_archive'))")
        yield c


def _run(settings: Settings, *args: str) -> subprocess.Popen:
    return subprocess.Popen(["nice", "-n", "10", binary(settings), *args], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def _append(c: psycopg.Connection, settings: Settings, after: int, to: int) -> dict:
    Path(settings.archive_dir).mkdir(parents=True, exist_ok=True)
    proc = _run(settings, "append", settings.archive_dir)
    try:
        cur = c.cursor()
        with cur.copy(
            "COPY (SELECT to_char(ts, 'YYYY-MM-DD'), floor(extract(epoch FROM ts))::bigint, id, agent_id, "
            f"to_json(e)::text FROM events e WHERE id > {int(after)} AND id <= {int(to)} ORDER BY id) TO STDOUT"
        ) as rows:
            for data in rows:
                proc.stdin.write(data)
    except BrokenPipeError:
        pass  # the binary stopped early; its message is below
    except BaseException:
        proc.kill()  # it writes only after reading everything, so nothing partial is archived
        proc.communicate()
        raise
    out, err = proc.communicate()
    if proc.returncode:
        raise RuntimeError(f"alderson-logs append: {err.decode(errors='replace')[:300]}")
    if err:
        log.error("log archive: %s", err.decode(errors="replace")[:1000])
    result = json.loads(out)
    if result["rows"] + result["skipped"] != cur.rowcount:
        raise RuntimeError(f"archived {result['rows'] + result['skipped']} of {cur.rowcount} rows")
    return result


def run_once(store: Store, settings: Settings, force: bool = False) -> int:
    """Archive what is ready; returns the number of events added.

    Ids are handed out before a transaction commits, so a lower id can appear after a higher one.
    Each pass notes the highest id; a later pass archives up to that note once every transaction
    that was open at that moment has ended.
    """
    added = 0
    with _locked(settings) as c:
        cursor = int(store.get_meta("archive_cursor") or 0)
        stats = json.loads(store.get_meta("archive_stats") or "{}")
        mark = json.loads(store.get_meta("archive_mark") or "null")
        if mark:
            still_open = c.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                "AND backend_type = 'client backend' AND pid <> pg_backend_pid() AND xact_start <= %s::timestamptz",
                (mark["at"],)).fetchone()[0]
            if still_open:
                return 0
        safe = mark["id"] if mark else 0
        due = force or safe - cursor >= BATCH or time.time() - float(stats.get("ts") or 0) >= MAX_WAIT_SEC
        while due and cursor < safe:
            # The end of a batch is saved first: after a crash the same batch is sent again and
            # the binary recognises it, so nothing is stored twice.
            to = int(store.get_meta("archive_to") or 0)
            if to <= cursor:
                to = c.execute("SELECT max(id) FROM (SELECT id FROM events WHERE id > %s AND id <= %s "
                               "ORDER BY id LIMIT %s) x", (cursor, safe, BATCH)).fetchone()[0]
                if to is None:  # only ids that were never used
                    cursor = safe
                    store.set_meta("archive_cursor", str(cursor))
                    break
                store.set_meta("archive_to", str(to))
            result = _append(c, settings, cursor, to)
            cursor = to
            store.set_meta("archive_cursor", str(cursor))
            added += result["rows"]
            for key in ("rows", "raw_bytes", "bytes"):
                stats[key] = stats.get(key, 0) + result[key]
            stats["ts"] = time.time()
            store.set_meta("archive_stats", json.dumps(stats))
        at, top = c.execute("SELECT clock_timestamp(), coalesce(max(id), 0) FROM events").fetchone()
        store.set_meta("archive_mark", json.dumps({"at": at.isoformat(), "id": top}))
    return added


def verify(store: Store, settings: Settings, day: str = "") -> dict:
    """Re-read the archive (one UTC day, or all of it) and compare it with PostgreSQL."""
    if day:
        date.fromisoformat(day)
    with _locked(settings) as c:
        out, err = b'{"files": 0, "rows": 0, "bytes": 0, "bad": [], "counts": {}}', b""
        if Path(settings.archive_dir).is_dir():
            proc = _run(settings, "verify", settings.archive_dir, *([day] if day else []))
            out, err = proc.communicate()
            if proc.returncode:
                raise RuntimeError(f"alderson-logs verify: {err.decode(errors='replace')[:300]}")
        result = json.loads(out)
        counts = result.pop("counts")
        where, params = "id <= %s", [int(store.get_meta("archive_cursor") or 0)]
        if day:
            where += " AND ts >= %s::timestamptz AND ts < %s::timestamptz + interval '1 day'"
            params += [day, day]
        missing = [
            {"day": d, "agent": agent, "events": n - counts.get(d, {}).get(agent, 0)}
            for d, agent, n in c.execute(
                f"SELECT to_char(ts, 'YYYY-MM-DD'), agent_id, count(*) FROM events WHERE {where} GROUP BY 1, 2",
                params)
            if n > counts.get(d, {}).get(agent, 0)
        ]
    result.update(day=day, missing=missing, ok=not result["bad"] and not missing, ts=time.time())
    if not result["ok"]:
        log.error("log archive check: %s", json.dumps({**result, "bad": result["bad"][:20], "missing": missing[:20]}))
    return result


def parse_terms(text: str) -> list[str]:
    """Words and "exact phrases"; a trailing * stands for the rest of a word."""
    found = [a or b for a, b in re.findall(r'"([^"]+)"|([^\s"]+)', text.replace("\x00", "")[:200])]
    return [t for t in (" ".join(f.split()) for f in found) if t.strip("*")][:10]

def wib_midnight(day: date) -> int:
    return int(datetime(day.year, day.month, day.day, tzinfo=WIB).timestamp())

def search(store: Store, settings: Settings, text: str, start: int, end: int, agents: list[str] = (),
           category: str = "", before: tuple[int, int] | None = None, limit: int = 50) -> dict:
    """Newest log lines with every term, from epoch second ``start`` up to ``end``.

    The archive answers for everything up to the archive cursor, PostgreSQL for what came after.
    The result has rows, next (pass it as ``before`` for older lines), partial, and error.
    """
    out = {"rows": [], "next": None, "partial": False, "error": ""}
    if not binary(settings):
        return {**out, "error": "Log search needs alderson-logs, which is not installed on this manager."}
    terms = parse_terms(text)
    before = min(before or (end, 0), (end, 0))
    if not _searches.acquire(timeout=5):
        return {**out, "error": "Two searches are already running. Try again in a moment."}
    try:
        with store.conn() as c:
            c.execute("SET TRANSACTION READ ONLY")
            c.execute(f"SET LOCAL statement_timeout = '{SEARCH_SEC}s'")
            # Read first: what is archived from here on is found twice and counted once.
            cursor = c.execute("SELECT value FROM meta WHERE key = 'archive_cursor'").fetchone()
            live = c.execute(
                "SELECT floor(extract(epoch FROM e.ts))::bigint AS at, to_json(e)::text AS event FROM events e "
                "WHERE e.id > %(cursor)s AND e.ts >= to_timestamp(%(start)s) AND e.ts < to_timestamp(%(before)s + 1) "
                "AND (%(agents)s::text[] = '{}' OR e.agent_id = ANY(%(agents)s::text[])) "
                "AND (%(category)s::text = '' OR e.category = %(category)s) "
                "AND NOT EXISTS (SELECT 1 FROM unnest(%(terms)s::text[]) t "
                "WHERE strpos(lower(coalesce(e.raw, '') || chr(10) || coalesce(e.entity_id, '')), t) = 0) "
                "ORDER BY e.ts DESC, e.id DESC LIMIT %(rows)s",
                {"cursor": int(cursor["value"]) if cursor else 0, "start": start, "before": before[0],
                 "agents": list(agents), "category": category, "rows": LIVE_ROWS,
                 "terms": [t.rstrip("*").lower() for t in terms]}).fetchall()
        capped = len(live) == LIVE_ROWS
        if capped:  # older lines were left out, so do not search past the last complete second
            start = live[-1]["at"] + 1
        days = []
        day = datetime.fromtimestamp(min(before[0], int(time.time()) + 86400), timezone.utc).date()
        while (last := int(datetime(day.year, day.month, day.day, tzinfo=timezone.utc).timestamp()) + 86399) >= start:
            if Path(settings.archive_dir, day.isoformat()).is_dir():
                days.append((day.isoformat(), last))
            day -= timedelta(days=1)
        query = json.dumps({"days": days, "from": start, "before": before, "agents": list(agents),
                            "category": category, "terms": terms, "limit": limit, "seconds": SEARCH_SEC})
        proc = _run(settings, "search", settings.archive_dir, query)
        try:
            raw, err = proc.communicate("".join(f"{r['at']}\t{r['event']}\n" for r in live).encode(), timeout=SEARCH_SEC * 3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        if proc.returncode:
            raise RuntimeError(f"alderson-logs search: {err.decode(errors='replace')[:300]}")
        found = json.loads(raw)
    except (psycopg.errors.QueryCanceled, subprocess.TimeoutExpired):
        return {**out, "error": "The search took too long. Choose one server or a shorter period."}
    except (psycopg.Error, OSError, RuntimeError, ValueError):
        log.exception("log search failed")
        return {**out, "error": "The search failed. Details are in the manager log."}
    finally:
        _searches.release()
    if found["unreadable"]:
        log.error("log search: %s unreadable parts in the archive, run archive-verify", found["unreadable"])
    stuck = False
    if capped and not found["next"]:
        stuck = (start, 0) >= tuple(before)  # one second holds more than LIVE_ROWS lines
        found["next"] = None if stuck else [start, 0]
    return {**out, "rows": found["rows"], "next": found["next"],
            "partial": found["timed_out"] or stuck or bool(found["unreadable"])}

def _index(settings: Settings) -> None:
    """Make the search index of files that have none, such as those written by 0.21."""
    with _locked(settings):
        if Path(settings.archive_dir).is_dir():
            _out, err = _run(settings, "index", settings.archive_dir).communicate()
            if err:
                log.warning("log archive index: %s", err.decode(errors="replace")[:1000])

def daily_check(store: Store, settings: Settings) -> None:
    """Check yesterday (UTC) once, and tell the chat channels when something is wrong."""
    yesterday = (utcnow().date() - timedelta(days=1)).isoformat()
    if utcnow().hour < 2:  # the last events of the day are archived up to an hour later
        return
    if json.loads(store.get_meta("archive_check") or "{}").get("day") == yesterday:
        return
    _index(settings)
    result = verify(store, settings, yesterday)
    if not result["ok"]:
        from .notify import alert_language, notify_digest, with_channels

        st = with_channels(store, settings)
        notify_digest(st, CHECK_TEXT[alert_language(st)].format(
            site=settings.site, day=yesterday, bad=len(result["bad"]),
            missing=sum(m["events"] for m in result["missing"])))
    store.set_meta("archive_check", json.dumps({k: result[k] for k in ("day", "ok", "ts", "rows")}))


def restore(settings: Settings, day: str, agent: str = "") -> int:
    """Load one archived day into the table events_restored, replacing what it held."""
    date.fromisoformat(day)
    with _locked(settings) as c, c.transaction():
        c.execute("DROP TABLE IF EXISTS events_restored")
        c.execute("CREATE TABLE events_restored (LIKE events)")
        c.execute("CREATE TEMP TABLE archive_lines (line text) ON COMMIT DROP")
        proc = _run(settings, "cat", settings.archive_dir, day, *([agent] if agent else []))
        proc.stdin.close()
        try:
            with c.cursor().copy("COPY archive_lines FROM STDIN") as rows:
                for line in proc.stdout:
                    rows.write_row((line.decode().rstrip("\n"),))
            err = proc.stderr.read()
        finally:
            proc.kill()
            proc.wait()
        if err:
            raise RuntimeError(f"alderson-logs cat: {err.decode(errors='replace')[:300]}")
        return c.execute(
            "INSERT INTO events_restored SELECT r.* FROM (SELECT DISTINCT line FROM archive_lines) l, "
            "json_populate_record(NULL::events_restored, l.line::json) r").rowcount


def status(store: Store, settings: Settings) -> dict:
    """For the Settings page."""
    return {
        "installed": bool(binary(settings)),
        "stats": json.loads(store.get_meta("archive_stats") or "{}"),
        "check": json.loads(store.get_meta("archive_check") or "{}"),
        "error": store.get_meta("archive_error") or "",
        "dir": settings.archive_dir,
    }


def _pass(store: Store, settings: Settings, node_id: str) -> None:
    # ponytail: with two managers the archive directory has to be shared storage
    if cluster.scheduler_leader(store) != node_id:
        return
    try:
        run_once(store, settings)
        daily_check(store, settings)
    except Exception as exc:
        store.set_meta("archive_error", f"{type(exc).__name__}: {str(exc)[:300]}")
        raise
    if store.get_meta("archive_error"):
        store.set_meta("archive_error", "")


async def archive_loop(store: Store, settings: Settings, node_id: str) -> None:
    if not binary(settings):
        log.info("alderson-logs is not installed: events stay in PostgreSQL only")
        return
    while True:
        await asyncio.sleep(INTERVAL_SEC)
        try:
            await asyncio.to_thread(_pass, store, settings, node_id)
        except Exception:  # noqa: BLE001 - keep the loop alive; the events are still in PostgreSQL
            log.exception("log archive failed")
