"""PostgreSQL store for Alderson Fleet (manager side).

One pool per process; helpers return dictionaries. The agent never imports this
module (it keeps its own SQLite spool).
"""
from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ts_to_dt(value) -> datetime | None:
    """Accept epoch seconds (int/float), ISO strings or datetimes."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    except (TypeError, ValueError):
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# ponytail: WIB has no daylight saving, so a fixed offset is exact; use zoneinfo if another zone is ever needed
WIB = timezone(timedelta(hours=7), "WIB")
_MONTHS = {
    "en": "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(),
    "id": "Jan Feb Mar Apr Mei Jun Jul Agu Sep Okt Nov Des".split(),
}


def fmt_clock(value) -> str:
    """'19:43 WIB (12:43 UTC)'"""
    dt = ts_to_dt(value)
    return f"{dt.astimezone(WIB):%H:%M} WIB ({dt.astimezone(timezone.utc):%H:%M} UTC)" if dt else ""


def fmt_time(value, lang: str = "en", iso: bool = False) -> str:
    """'30 Dec 2026, 19:43 WIB (12:43 UTC)'; the UTC date is added only when the day differs."""
    dt = ts_to_dt(value)
    if dt is None:
        return "" if value is None else str(value)
    wib, utc = dt.astimezone(WIB), dt.astimezone(timezone.utc)
    months = _MONTHS.get(lang, _MONTHS["en"])

    def day(d):
        return f"{d:%Y-%m-%d}" if iso else f"{d:%d} {months[d.month - 1]} {d.year}"
    utc_day = "" if wib.date() == utc.date() else day(utc) + ", "
    return f"{day(wib)}, {wib:%H:%M} WIB ({utc_day}{utc:%H:%M} UTC)"


def dt_to_ts(value) -> float | None:
    if isinstance(value, datetime):
        return value.timestamp()
    return None


class Store:
    def __init__(self, dsn: str):
        self.dsn = dsn
        try:
            pool_max = max(2, int(os.environ.get("ALDFLEET_DB_POOL_MAX", "16")))
        except ValueError:
            pool_max = 16
        self.pool = ConnectionPool(
            conninfo=dsn,
            min_size=1,
            max_size=pool_max,
            timeout=10,
            open=True,
            kwargs={"row_factory": dict_row, "autocommit": False},
        )
        self.pool.wait(timeout=10)

    def close(self) -> None:
        self.pool.close()

    @contextmanager
    def conn(self):
        with self.pool.connection() as c:
            yield c

    def migrate(self) -> list[str]:
        applied: list[str] = []
        with self.conn() as c:
            # Two managers can start at the same time against one database; the
            # session advisory lock makes only one of them apply the migrations.
            c.execute("SELECT pg_advisory_lock(hashtext('alderson_fleet_migrate'))")
            try:
                c.execute(
                    "CREATE TABLE IF NOT EXISTS schema_migrations ("
                    "version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
                )
                c.commit()
                done = {r["version"] for r in c.execute("SELECT version FROM schema_migrations").fetchall()}
                for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
                    if path.name in done:
                        continue
                    sql = path.read_text(encoding="utf-8")
                    c.execute(sql)
                    c.execute("INSERT INTO schema_migrations(version) VALUES (%s)", (path.name,))
                    c.commit()
                    applied.append(path.name)
            except Exception:
                c.rollback()  # else the unlock fails on the aborted transaction and hides this error
                raise
            finally:
                c.execute("SELECT pg_advisory_unlock(hashtext('alderson_fleet_migrate'))")
                c.commit()
        return applied

    # -- small helpers ------------------------------------------------------
    def query(self, sql: str, params=None) -> list[dict]:
        with self.conn() as c:
            rows = c.execute(sql, params or ()).fetchall()
            c.commit()
            return [dict(r) for r in rows]

    def query_one(self, sql: str, params=None) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def execute(self, sql: str, params=None) -> int:
        with self.conn() as c:
            cur = c.execute(sql, params or ())
            c.commit()
            return cur.rowcount

    def insert(self, sql: str, params=None) -> dict | None:
        with self.conn() as c:
            row = c.execute(sql + " RETURNING *", params or ()).fetchone()
            c.commit()
            return dict(row) if row else None

    def scalar(self, sql: str, params=None):
        row = self.query_one(sql, params)
        return next(iter(row.values())) if row else None

    # -- meta -------------------------------------------------------------
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.query_one("SELECT value FROM meta WHERE key = %s", (key,))
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        self.execute(
            "INSERT INTO meta(key, value) VALUES (%s, %s) "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            (key, str(value)),
        )


_store_lock = threading.Lock()
_store_instance: Store | None = None


def default_dsn() -> str:
    dsn = os.environ.get("ALDFLEET_PG_DSN")
    if dsn:
        return dsn
    env_local = Path(__file__).resolve().parent.parent / ".env.local"
    if env_local.exists():
        for line in env_local.read_text().splitlines():
            if line.startswith("ALDFLEET_PG_DSN="):
                return line.split("=", 1)[1].strip()
    raise RuntimeError("ALDFLEET_PG_DSN not configured")


def get_store(dsn: str | None = None) -> Store:
    global _store_instance
    with _store_lock:
        if _store_instance is None:
            _store_instance = Store(dsn or default_dsn())
        return _store_instance


def reset_store() -> None:
    global _store_instance
    with _store_lock:
        if _store_instance is not None:
            _store_instance.close()
        _store_instance = None
