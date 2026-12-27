"""Wazuh-API-compatible endpoint (subset) for Alderson Fleet.

Existing scripts and dashboards that talk to the Wazuh REST API (JWT from
``POST /security/user/authenticate``, then ``GET /agents`` and friends) can be
pointed at this API instead of rewriting the integration. It is a *subset*:
identity, manager info, agent inventory/summary, groups and the cluster view
(which is real here — the manager nodes registered in ``manager_nodes``). It is
not a full Wazuh API (no rules/decoders endpoints, no active-response API, no
``syscollector``); see docs/wazuh-api-compatibility.md for the endpoint list.

Run it on its own port (``ALDFLEET_WAZUH_API_PORT``, default disabled), usually
55000, next to the dashboard port. Auth uses the dashboard users: HTTP Basic to
``/security/user/authenticate`` returns an HS256 JWT valid for 15 minutes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import socket
import time

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from .. import __version__
from ..config import Settings
from ..store import Store
from . import cluster, security

TOKEN_TTL_SEC = 900
DEFAULT_LIMIT = 500
MAX_LIMIT = 1000


# --------------------------------------------------------------------------- JWT
def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue_token(secret: str, user: dict, ttl: int = TOKEN_TTL_SEC) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload = {"sub": user["username"], "uid": user["id"], "role": user["role"], "iat": now, "exp": now + ttl}
    head = _b64url(json.dumps(header, separators=(",", ":")).encode())
    body = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode()
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return f"{head}.{body}.{_b64url(sig)}"


def verify_token(secret: str, token: str) -> dict | None:
    try:
        head, body, sig = token.split(".")
        expected = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _unb64url(sig)):
            return None
        payload = json.loads(_unb64url(body))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:  # noqa: BLE001
        return None


def jwt_secret(store: Store, settings: Settings) -> str:
    """Configured secret, else one generated once and kept in the meta table."""
    if settings.wazuh_jwt_secret:
        return settings.wazuh_jwt_secret
    existing = store.get_meta("wazuh_jwt_secret")
    if existing:
        return existing
    store.execute(
        "INSERT INTO meta(key, value) VALUES ('wazuh_jwt_secret', %s) ON CONFLICT (key) DO NOTHING",
        (secrets.token_hex(32),),
    )
    return store.get_meta("wazuh_jwt_secret") or ""


# --------------------------------------------------------------------------- helpers
def ok(items, total: int | None = None, message: str = "All specified items were returned") -> dict:
    items = list(items)
    return {
        "data": {
            "affected_items": items,
            "total_affected_items": len(items) if total is None else total,
            "total_items": len(items) if total is None else total,
            "failed_items": [],
        },
        "message": message,
        "error": 0,
    }


def err(status: int, title: str, detail: str) -> JSONResponse:
    return JSONResponse({"title": title, "detail": detail, "code": status, "error": 1}, status_code=status)


def _iso(value) -> str | None:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _agent_item(row: dict, settings: Settings) -> dict:
    group = row.get("group_name") or "default"
    os_name = row.get("os_family") or "linux"
    return {
        "id": row["agent_id"],
        "name": row["host"],
        "ip": "any",
        "registerIP": "any",
        "status": row["wazuh_status"],
        "os": {"name": os_name, "version": row.get("os_version") or "", "platform": os_name},
        "version": row.get("agent_version") or "",
        "group": [group],
        "groups": [group],
        "node_name": socket.gethostname(),
        "manager": settings.tenant or "alderson-fleet",
        "dateAdd": _iso(row.get("enrolled_at")),
        "lastKeepAlive": _iso(row.get("last_seen_at")),
        "site": row.get("site") or "",
        "alderson_status": row.get("status") or "",
        "alderson_heartbeat": _iso(row.get("heartbeat")),
    }


_AGENT_SELECT = (
    "SELECT agent_id, host, site, group_name, os_family, os_version, agent_version, status, enrolled_at, "
    "last_seen_at, heartbeat, CASE WHEN status = 'revoked' THEN 'disconnected' "
    "WHEN heartbeat IS NULL THEN 'never_connected' "
    "WHEN heartbeat > now() - make_interval(secs => %s) THEN 'active' ELSE 'disconnected' END AS wazuh_status "
    "FROM agents "
)

_SORT_COLUMNS = {
    "id": "agent_id", "name": "host", "status": "wazuh_status", "dateAdd": "enrolled_at",
    "lastKeepAlive": "last_seen_at", "version": "agent_version", "group": "group_name",
}


# --------------------------------------------------------------------------- app
def create_wazuh_app(settings: Settings, store: Store) -> FastAPI:
    api = FastAPI(title="Alderson Fleet — Wazuh-compatible API", docs_url=None, redoc_url=None, openapi_url=None)

    def auth_user(authorization: str | None) -> dict | None:
        if not authorization or not authorization.lower().startswith("bearer "):
            return None
        payload = verify_token(jwt_secret(store, settings), authorization.split(" ", 1)[1].strip())
        if not payload:
            return None
        row = store.query_one("SELECT id, username, role, disabled FROM users WHERE id = %s", (payload.get("uid"),))
        if not row or row["disabled"]:
            return None
        return row

    def guard(authorization: str | None = Header(default=None)):
        user = auth_user(authorization)
        if not user:
            return None, err(401, "Unauthorized", "Invalid or expired token; authenticate at /security/user/authenticate")
        return user, None

    @api.get("/")
    def root():
        return {
            "data": {
                "title": "Alderson Fleet Wazuh-compatible API",
                "api_version": "v1",
                "hostname": socket.gethostname(),
                "version": __version__,
                "compatibility": "wazuh-api-subset",
            },
            "error": 0,
        }

    @api.post("/security/user/authenticate")
    def authenticate(request: Request, raw: bool = Query(default=False)):
        auth = request.headers.get("authorization") or ""
        if not auth.lower().startswith("basic "):
            return err(401, "Unauthorized", "Use HTTP Basic credentials of a dashboard user")
        try:
            username, password = base64.b64decode(auth.split(" ", 1)[1]).decode().split(":", 1)
        except Exception:  # noqa: BLE001
            return err(401, "Unauthorized", "Malformed Basic credentials")
        row = store.query_one(
            "SELECT id, username, password_hash, role, disabled FROM users WHERE username = %s",
            (username.strip().lower(),),
        )
        if not row or row["disabled"] or not security.verify_password(password, row["password_hash"]):
            return err(401, "Unauthorized", "Invalid credentials")
        token = issue_token(jwt_secret(store, settings), row)
        if raw:
            return PlainTextResponse(token)
        return {"data": {"token": token}, "error": 0}

    @api.get("/manager/info")
    def manager_info(authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        return ok([{
            "name": settings.tenant or "alderson-fleet",
            "hostname": socket.gethostname(),
            "type": "manager",
            "version": __version__,
            "api_version": "v1",
            "site": settings.site,
            "node_id": cluster.node_identity(settings),
        }], message="Manager information was returned")

    @api.get("/agents")
    def agents(
        authorization: str | None = Header(default=None),
        limit: int = Query(default=DEFAULT_LIMIT, ge=1),
        offset: int = Query(default=0, ge=0),
        status: str = Query(default=""),
        group: str = Query(default=""),
        search: str = Query(default=""),
        q: str = Query(default=""),
        sort: str = Query(default=""),
    ):
        user, failure = guard(authorization)
        if failure:
            return failure
        limit = min(limit, MAX_LIMIT)
        where: list[str] = []
        params: list = [settings.agent_stale_sec]
        if status:
            where.append("wazuh_status = %s")
            params.append(status)
        if group:
            where.append("group_name = %s")
            params.append(group)
        term = (search or q).strip()
        if term:
            where.append("(host ILIKE %s OR agent_id ILIKE %s)")
            params.extend([f"%{term}%", f"%{term}%"])
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        order = " ORDER BY host ASC, agent_id ASC"
        if sort:
            key = sort.lstrip("+-")
            col = _SORT_COLUMNS.get(key)
            if col:
                order = f" ORDER BY {col} {'DESC' if sort.startswith('-') else 'ASC'}"
        total = int(store.scalar(f"SELECT count(*) FROM ({_AGENT_SELECT}) t{clause}", tuple(params)) or 0)
        rows = store.query(
            f"SELECT * FROM ({_AGENT_SELECT}) t{clause}{order} LIMIT %s OFFSET %s",
            tuple(params + [limit, offset]),
        )
        return ok([_agent_item(r, settings) for r in rows], total=total, message="All specified agents were returned")

    @api.get("/agents/summary/status")
    def agents_summary_status(authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        rows = store.query(
            "SELECT wazuh_status, count(*) AS n FROM (" + _AGENT_SELECT + ") t GROUP BY wazuh_status",
            (settings.agent_stale_sec,),
        )
        counts = {r["wazuh_status"]: int(r["n"]) for r in rows}
        total = sum(counts.values())
        conn = {
            "active": counts.get("active", 0),
            "disconnected": counts.get("disconnected", 0),
            "never_connected": counts.get("never_connected", 0),
            "pending": counts.get("pending", 0),
            "total": total,
        }
        return ok([{"connection": conn, "configuration": dict(conn)}], message="Summary of agents by status was returned")

    @api.get("/agents/summary/os")
    def agents_summary_os(authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        rows = store.query("SELECT os_family, count(*) AS n FROM agents GROUP BY os_family ORDER BY n DESC")
        return ok([{"os": r["os_family"] or "unknown", "count": int(r["n"])} for r in rows],
                  message="Summary of agents by OS was returned")

    @api.get("/agents/outdated")
    def agents_outdated(authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        rows = store.query(
            "SELECT agent_id, host, agent_version FROM agents WHERE agent_version <> %s ORDER BY host",
            (__version__,),
        )
        items = [{"id": r["agent_id"], "name": r["host"], "version": r["agent_version"] or "unknown"} for r in rows]
        return ok(items, message="Outdated agents were returned")

    @api.get("/agents/groups")
    def agent_groups(authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        rows = store.query(
            "SELECT g.name, g.config, g.updated_at, count(a.agent_id) AS n FROM groups g "
            "LEFT JOIN agents a ON a.group_name = g.name GROUP BY g.name, g.config, g.updated_at ORDER BY g.name"
        )
        items = [
            {"name": r["name"], "count": int(r["n"]), "merged_summary": {"all": int(r["n"])},
             "config_summary": {k: (v if not isinstance(v, dict) else ",".join(v) if all(isinstance(x, str) for x in v.values()) else str(v))
                                for k, v in (r["config"] or {}).items()}}
            for r in rows
        ]
        return ok(items, message="All agent groups were returned")

    @api.get("/agents/groups/{group_id}")
    def agent_group(group_id: str, authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        row = store.query_one(
            "SELECT g.name, g.config, count(a.agent_id) AS n FROM groups g LEFT JOIN agents a "
            "ON a.group_name = g.name WHERE g.name = %s GROUP BY g.name, g.config", (group_id,)
        )
        if not row:
            return err(404, "Resource not found", f"Group {group_id} does not exist")
        item = {"name": row["name"], "count": int(row["n"]), "config": {"agent": row["config"] or {}}}
        return ok([item], message="The specified group was returned")

    @api.get("/agents/{agent_id}")
    def agent_detail(agent_id: str, authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        row = store.query_one(f"SELECT * FROM ({_AGENT_SELECT}) t WHERE agent_id = %s", (settings.agent_stale_sec, agent_id))
        if not row:
            return err(404, "Resource not found", f"Agent {agent_id} does not exist")
        return ok([_agent_item(row, settings)], message="All selected agents information was returned")

    @api.get("/cluster/status")
    def cluster_status(authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        return {"data": {"enabled": True, "running": True, "name": settings.tenant or "alderson-fleet"}, "error": 0}

    @api.get("/cluster/nodes")
    def cluster_nodes(authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        leader = cluster.scheduler_leader(store)
        items = []
        for n in cluster.nodes(store, settings):
            items.append({
                "name": n["node_id"],
                "type": "master" if n["node_id"] == leader else "worker",
                "version": n["version"],
                "ip": n["url"] or n["hostname"],
                "connection": "active" if n["online"] else "disconnected",
                "last_keep_alive": _iso(n["last_seen_at"]),
                "node_id": n["node_id"],
                "hostname": n["hostname"],
                "url": n["url"],
                "online": bool(n["online"]),
            })
        return ok(items, message="All cluster nodes were returned")

    @api.get("/cluster/health")
    def cluster_health(authorization: str | None = Header(default=None)):
        user, failure = guard(authorization)
        if failure:
            return failure
        rows = cluster.nodes(store, settings)
        online = [r for r in rows if r["online"]]
        return {
            "data": {
                "enabled": True,
                "running": bool(online),
                "cluster_name": settings.tenant or "alderson-fleet",
                "n_expected_managers": len(rows),
                "n_connected_managers": len(online),
                "n_active_managers": len(online),
                "n_passive_managers": max(0, len(rows) - len(online)),
                "last_sync_time": _iso(max((r["last_seen_at"] for r in online), default=None)),
            },
            "error": 0,
        }

    # Make sure an explicit status endpoint on the API itself exists for probes.
    @api.get("/healthz")
    def healthz():
        return {"status": "ok", "service": "alderson-fleet-wazuh-api", "version": __version__}

    return api


def make_wazuh_app() -> FastAPI:
    """Factory for uvicorn: reads settings/store from the environment."""
    from ..store import get_store

    settings = Settings.from_env()
    return create_wazuh_app(settings, get_store(settings.dsn or None))
