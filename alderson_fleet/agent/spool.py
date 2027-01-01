"""Agent-side SQLite spool, local state and FIM baseline (thread-safe)."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SPOOL_SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_ts REAL NOT NULL,
    tries INTEGER NOT NULL DEFAULT 0,
    next_try REAL NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox(next_try, id);
CREATE TABLE IF NOT EXISTS state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fim (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    mode TEXT NOT NULL DEFAULT '',
    uid INTEGER NOT NULL DEFAULT 0,
    gid INTEGER NOT NULL DEFAULT 0,
    mtime REAL NOT NULL DEFAULT 0,
    ctime REAL NOT NULL DEFAULT 0
);
"""


class Spool:
    """One SQLite database shared by agent threads.

    Every thread gets its own connection (sqlite3 objects cannot cross threads);
    WAL plus busy_timeout keeps concurrent writers safe.
    """

    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._init_schema()

    def _init_schema(self) -> None:
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SPOOL_SCHEMA)
        if "ctime" not in {r[1] for r in conn.execute("PRAGMA table_info(fim)")}:  # spool from before 0.30.17
            conn.execute("ALTER TABLE fim ADD COLUMN ctime REAL NOT NULL DEFAULT 0")
        conn.close()

    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=15, isolation_level=None)
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=15000")
            c.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = c
        return c

    @property
    def db(self) -> sqlite3.Connection:
        return self.conn()

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    # -- state ------------------------------------------------------------
    def get_state(self, key: str, default=None):
        row = self.conn().execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def set_state(self, key: str, value) -> None:
        self.conn().execute(
            "INSERT INTO state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )

    # -- outbox -----------------------------------------------------------
    def enqueue(self, kind: str, payload: dict) -> int:
        cur = self.conn().execute(
            "INSERT INTO outbox(kind, payload, created_ts, next_try) VALUES (?, ?, ?, ?)",
            (kind, json.dumps(payload, ensure_ascii=False), time.time(), 0),
        )
        return int(cur.lastrowid)

    def pending_count(self) -> int:
        return int(self.conn().execute("SELECT count(*) FROM outbox").fetchone()[0])

    def due(self, limit: int = 20, prioritize: bool = False) -> list[dict]:
        # vuln chunks must arrive in order: hold them back while an earlier one is backing off
        now = time.time()
        order = ("CASE kind WHEN 'fim_baseline' THEN 0 WHEN 'fim_changes' THEN 0 ELSE 1 END, id"
                 if prioritize else "id")
        rows = self.conn().execute(
            "SELECT id, kind, payload, tries, last_error FROM outbox WHERE next_try <= ? AND NOT (kind = 'vulns' "
            "AND id > COALESCE((SELECT min(id) FROM outbox WHERE kind = 'vulns' AND next_try > ?), id)) "
            f"ORDER BY {order} LIMIT ?",
            (now, now, limit),
        ).fetchall()
        return [
            {"id": r[0], "kind": r[1], "payload": json.loads(r[2]), "tries": r[3], "last_error": r[4]}
            for r in rows
        ]

    def mark_done(self, item_id: int) -> None:
        self.conn().execute("DELETE FROM outbox WHERE id = ?", (item_id,))

    def drop_kind(self, kind: str) -> None:
        self.conn().execute("DELETE FROM outbox WHERE kind = ?", (kind,))

    def has_kind(self, kind: str) -> bool:
        return self.conn().execute("SELECT 1 FROM outbox WHERE kind = ? LIMIT 1", (kind,)).fetchone() is not None

    def mark_failed(self, item_id: int, error: str, backoff_cap: int = 300) -> None:
        row = self.conn().execute("SELECT tries FROM outbox WHERE id = ?", (item_id,)).fetchone()
        tries = (row[0] if row else 0) + 1
        delay = min(backoff_cap, 2 ** tries)
        self.conn().execute(
            "UPDATE outbox SET tries = ?, next_try = ?, last_error = ? WHERE id = ?",
            (tries, time.time() + delay, error[:400], item_id),
        )

    def is_full(self, max_bytes: int = 1024 ** 3) -> bool:
        """True when queued data reaches max_bytes: the caller stops reading logs, nothing is dropped.

        ponytail: fixed 1 GiB; make it a group setting if hosts need a longer manager outage.
        """
        c = self.conn()
        pages, free, size = (c.execute(f"PRAGMA {p}").fetchone()[0] for p in ("page_count", "freelist_count", "page_size"))
        return (pages - free) * size >= max_bytes

    # -- FIM baseline -----------------------------------------------------
    def fim_rows(self, path: str | None = None) -> dict[str, dict]:
        sql = "SELECT path, sha256, size, mode, uid, gid, mtime, ctime FROM fim"
        rows = self.conn().execute(*((sql,) if path is None else (sql + " WHERE path = ?", (path,)))).fetchall()
        return {
            r[0]: {"path": r[0], "sha256": r[1], "size": r[2], "mode": r[3], "uid": r[4], "gid": r[5], "mtime": r[6],
                   "ctime": r[7]}
            for r in rows
        }

    def fim_upsert(self, entry: dict) -> None:
        self.conn().execute(
            "INSERT INTO fim(path, sha256, size, mode, uid, gid, mtime, ctime) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256, size=excluded.size, mode=excluded.mode, "
            "uid=excluded.uid, gid=excluded.gid, mtime=excluded.mtime, ctime=excluded.ctime",
            (entry["path"], entry["sha256"], entry.get("size", 0), entry.get("mode", ""), entry.get("uid", 0),
             entry.get("gid", 0), entry.get("mtime", 0), entry.get("ctime", 0)),
        )

    def fim_upsert_many(self, entries: list[dict]) -> None:
        if not entries:
            return
        c = self.conn()
        c.execute("BEGIN")
        try:
            c.executemany(
                "INSERT INTO fim(path, sha256, size, mode, uid, gid, mtime, ctime) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256, size=excluded.size, mode=excluded.mode, "
                "uid=excluded.uid, gid=excluded.gid, mtime=excluded.mtime, ctime=excluded.ctime",
                [(e["path"], e["sha256"], e.get("size", 0), e.get("mode", ""), e.get("uid", 0),
                  e.get("gid", 0), e.get("mtime", 0), e.get("ctime", 0)) for e in entries],
            )
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise

    def fim_delete_many(self, paths: list[str]) -> None:
        if not paths:
            return
        c = self.conn()
        c.execute("BEGIN")
        try:
            c.executemany("DELETE FROM fim WHERE path = ?", [(p,) for p in paths])
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise

    def fim_delete(self, path: str) -> None:
        self.conn().execute("DELETE FROM fim WHERE path = ?", (path,))

    def fim_clear(self) -> None:
        self.conn().execute("DELETE FROM fim")

    def fim_all(self) -> list[dict]:
        return list(self.fim_rows().values())
