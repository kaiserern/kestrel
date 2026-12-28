"""Multi-manager (HA) support: node registry, heartbeat and the scheduler lease.

Several manager processes can share one PostgreSQL database and sit behind a
load balancer (see docs/install.md, "Two managers behind a load balancer"). The
HTTP/agent side is stateless — ingest is idempotent per ``(agent_id, seq)``,
sessions live in the database and alert creation takes an advisory lock — so
the only thing that must not run twice is the daily scheduler. Exactly one
manager holds the ``scheduler`` lease in ``cluster_lease``; the others skip the
check and take over automatically once the lease expires (leader dies or is
paused for longer than the TTL).
"""
from __future__ import annotations

import asyncio
import logging
import socket

from .. import __version__
from ..config import Settings
from ..store import Store

HEARTBEAT_SEC = 15
NODE_STALE_SEC = 45          # node shows offline after 3 missed heartbeats
SCHEDULER_LEASE_SEC = 90     # lease TTL; renewed every scheduler check (30 s)
SCHEDULER_LEASE_NAME = "scheduler"


def node_identity(settings: Settings) -> str:
    """Stable per-install node id (env ALDFLEET_NODE_ID or a file in the state dir)."""
    if settings.node_id:
        return settings.node_id
    path = settings.state_dir.rstrip("/") + "/node_id"
    try:
        existing = open(path, encoding="utf-8").read().strip()
        if existing:
            return existing
    except OSError:
        pass
    import secrets

    new_id = f"{socket.gethostname()}-{secrets.token_hex(4)}"
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(new_id + "\n")
    except OSError:
        pass
    return new_id


def register_node(store: Store, settings: Settings, node_id: str | None = None) -> dict:
    """Upsert this manager into manager_nodes and stamp started_at/last_seen_at."""
    node_id = node_id or node_identity(settings)
    row = store.insert(
        "INSERT INTO manager_nodes(node_id, hostname, url, version, started_at, last_seen_at, meta) "
        "VALUES (%s, %s, %s, %s, now(), now(), %s::jsonb) "
        "ON CONFLICT (node_id) DO UPDATE SET hostname = EXCLUDED.hostname, url = EXCLUDED.url, "
        "version = EXCLUDED.version, started_at = now(), last_seen_at = now(), meta = EXCLUDED.meta",
        (node_id, socket.gethostname(), settings.node_url or "", __version__, "{}"),
    )
    return row or {"node_id": node_id}


def heartbeat(store: Store, settings: Settings, node_id: str | None = None) -> None:
    node_id = node_id or node_identity(settings)
    changed = store.execute("UPDATE manager_nodes SET last_seen_at = now() WHERE node_id = %s", (node_id,))
    if changed == 0:
        register_node(store, settings, node_id)


def nodes(store: Store, settings: Settings | None = None) -> list[dict]:
    """Every registered manager with an ``online`` flag based on last_seen_at."""
    stale = int(getattr(settings, "node_stale_sec", NODE_STALE_SEC) or NODE_STALE_SEC)
    return store.query(
        "SELECT node_id, hostname, url, version, started_at, last_seen_at, "
        "(last_seen_at > now() - make_interval(secs => %s)) AS online "
        "FROM manager_nodes ORDER BY started_at ASC",
        (stale,),
    )


def acquire_scheduler_lease(store: Store, node_id: str, ttl_sec: int = SCHEDULER_LEASE_SEC) -> bool:
    """Atomically take or renew the scheduler lease; False if another node holds it."""
    changed = store.execute(
        "INSERT INTO cluster_lease(name, holder, expires_at, updated_at) "
        "VALUES (%s, %s, now() + make_interval(secs => %s), now()) "
        "ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at, "
        "updated_at = now() "
        "WHERE cluster_lease.holder = EXCLUDED.holder OR cluster_lease.expires_at < now()",
        (SCHEDULER_LEASE_NAME, node_id, ttl_sec),
    )
    return changed == 1


def release_scheduler_lease(store: Store, node_id: str) -> None:
    store.execute(
        "DELETE FROM cluster_lease WHERE name = %s AND holder = %s", (SCHEDULER_LEASE_NAME, node_id)
    )


def scheduler_leader(store: Store) -> str | None:
    row = store.query_one(
        "SELECT holder FROM cluster_lease WHERE name = %s AND expires_at > now()", (SCHEDULER_LEASE_NAME,)
    )
    return row["holder"] if row else None


async def heartbeat_loop(store: Store, settings: Settings, node_id: str | None = None,
                         interval: int = HEARTBEAT_SEC) -> None:
    """Keep this manager visible in manager_nodes; never kills the loop on error."""
    node_id = node_id or node_identity(settings)
    while True:
        try:
            await asyncio.to_thread(heartbeat, store, settings, node_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logging.getLogger(__name__).warning("manager heartbeat failed: %s", exc)
        await asyncio.sleep(interval)


def prune_old_nodes(store: Store, keep_hours: int = 24) -> int:
    """Drop registry rows that stopped reporting long ago (housekeeping)."""
    return store.execute(
        "DELETE FROM manager_nodes WHERE last_seen_at < now() - make_interval(hours => %s)", (keep_hours,)
    )
