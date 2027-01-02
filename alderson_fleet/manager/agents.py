"""Agent lifecycle: enrollment tokens, identity, heartbeat, config, tasks."""
from __future__ import annotations

import hmac
import json
import re
import secrets
from datetime import timedelta

from ..config import Settings
from ..store import Store, utcnow
from .audit import log_action
from .security import token, token_hash

DEFAULT_GROUP_CONFIG = {
    "collect": {
        # Full VM log collection by default: every journald unit, every readable
        # text log under /var/log (recursive), and every Docker JSON log. Binary
        # journal/rotation files and compressed archives are skipped.
        "journald_units": ["*"],
        "files": ["/var/log/**/*"],
        "docker": True,
        "send_interval_sec": 5,
    },
    "fim": {
        "enabled": True,
        "paths": ["/etc", "/usr/bin", "/usr/sbin", "/root/.ssh", "/var/spool/cron",
                  "/home/*/.ssh/authorized_keys", "/var/www", "/usr/share/nginx/html", "/etc/nginx", "/etc/apache2",
                  "/opt", "/usr/local", "/srv", "/home", "/var/backups"],
        # Real-time inotify stays on security-critical trees; broad app/home trees rely on periodic full scan.
        "realtime_paths": ["/etc", "/usr/bin", "/usr/sbin", "/root/.ssh", "/var/spool/cron",
                           "/home/*/.ssh/authorized_keys", "/var/www", "/usr/share/nginx/html",
                           "/etc/nginx", "/etc/apache2"],
        "exclude": [
            "/etc/mtab", "/etc/resolv.conf", "/etc/ld.so.cache", "/etc/adjtime", "/etc/machine-id",
            "/etc/printcap", "/etc/aliases.db", "/etc/ssl/certs", "/etc/pki/ca-trust",
            "/var/www/**/node_modules", "/var/www/**/.git", "/var/www/**/vendor", "/var/www/**/cache", "/etc/nginx/ssl",
            "/home/**/node_modules", "/home/**/.git", "/home/**/.cache", "/home/**/.npm", "/home/**/.cargo",
            "/home/**/.rustup", "/home/**/.venv", "/home/**/venv", "/home/**/.local/share/pnpm",
            "/home/**/.local/share/Trash", "/opt/**/node_modules", "/opt/**/.git", "/opt/**/.venv",
            "/opt/**/venv", "/opt/**/target", "/opt/**/pnpm-store", "/opt/**/__pycache__",
            "/usr/local/**/node_modules", "/usr/local/**/.git", "/srv/**/node_modules", "/srv/**/.git",
            "/home/**/.local/share/containers", "/home/**/.docker", "/home/**/.gradle", "/home/**/.m2",
            "/home/**/go/pkg/mod", "/home/**/.vscode*", "/home/**/.local/share/Trash",
            "/opt/**/.next", "/opt/**/dist", "/opt/**/build", "/opt/**/coverage", "/opt/**/logs",
            "/opt/**/.docker", "/opt/**/.local/share/containers", "/opt/**/go/pkg/mod",
            "/usr/local/**/.next", "/usr/local/**/dist", "/usr/local/**/build",
            "/home/**/.codex/.tmp", "/home/**/.codex/sessions", "/home/**/.codex/log", "/home/**/.codex/cache",
            "/home/**/.claude/projects", "/home/**/.claude/debug", "/home/**/.claude/todos", "/home/**/.cursor",
            "/home/**/.config/Code", "/home/**/.config/Code - Insiders", "/home/**/.hermes/browser",
            "/home/**/.local/share/code", "/home/**/.next", "/home/**/dist", "/home/**/build",
            "/home/**/coverage", "/home/**/out", "/home/**/.turbo", "/home/**/.parcel-cache",
            "/home/**/target", "/home/**/releases", "/home/**/.local/state/*/releases",
            "/home/**/.local/state/9router-orchestrator", "/home/**/migrated-sg",
        ],
        "interval_sec": 900,
        "realtime": True,
        "max_file_bytes": 5242880,
    },
    "audit": {"enabled": True, "apply_rules": True, "execve": True, "fim_watch": True, "network": True, "interval_sec": 5},
    "posture": {"enabled": True, "interval_sec": 300},
    "sca": {"enabled": True, "policy": "auto", "interval_sec": 86400},
    "vuln": {"enabled": True, "interval_sec": 86400, "scanner": "trivy", "cpu_quota": "50%", "backend": "auto",
             "ignore_unfixed": False, "min_severity": ""},
    "active_response": {"enabled": False, "allowed_actions": ["block_ip"], "max_ttl_sec": 900},
}
GROUP_CONFIG_TEMPLATE = json.dumps(DEFAULT_GROUP_CONFIG)
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def ensure_default_group(store: Store) -> None:
    """Create the default group and give every group the sections it lacks; a section that is set stays as it is.

    A new database used to end up with only audit and posture, so its agents read no journal and no /var/log."""
    store.execute("INSERT INTO groups(name, config) VALUES ('default', '{}'::jsonb) ON CONFLICT (name) DO NOTHING")
    # config_rev makes the agents fetch the new settings
    store.execute(
        "WITH filled AS (UPDATE groups SET config = %s::jsonb || config, updated_at = now() "
        "WHERE NOT config ?& %s::text[] RETURNING name) "
        "UPDATE agents SET config_rev = config_rev + 1 WHERE group_name IN (SELECT name FROM filled)",
        (GROUP_CONFIG_TEMPLATE, list(DEFAULT_GROUP_CONFIG)),
    )

def create_enroll_token(store: Store, group_name: str = "default", created_by: str = "", ttl_hours: int = 24) -> dict:
    if group_name != "default" and not store.query_one("SELECT 1 AS x FROM groups WHERE name = %s", (group_name,)):
        raise ValueError(f"group {group_name} does not exist")
    raw = token(24)
    expires = utcnow() + timedelta(hours=ttl_hours)
    row = store.insert(
        "INSERT INTO enroll_tokens(token_hash, group_name, created_by, expires_at) VALUES (%s, %s, %s, %s)",
        (token_hash(raw), group_name, created_by, expires),
    )
    log_action(store, "enroll_token.create", actor=created_by, object=str(row["id"]), detail={"group": group_name})
    return {"id": row["id"], "token": raw, "expires_at": expires.isoformat(), "group": group_name}


def _slug(host: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-")
    return slug[:40] or "agent"


def enroll(store: Store, body: dict, settings: Settings, ip: str = "") -> dict:
    raw_token = str(body.get("token") or "")
    host = str(body.get("host") or "").strip()
    if not HOST_RE.match(host):
        raise ValueError("invalid host name")
    site = str(body.get("site") or settings.site)[:64]
    row = store.query_one(
        "SELECT id, group_name, expires_at, used_at FROM enroll_tokens WHERE token_hash = %s", (token_hash(raw_token),)
    )
    if not row or row["used_at"] is not None or row["expires_at"] <= utcnow():
        raise PermissionError("enrollment token is invalid or expired")
    agent_id = f"{_slug(host)}-{secrets.token_hex(3)}"
    secret = token(32)
    created = store.insert(
        "INSERT INTO agents(agent_id, host, site, group_name, os_family, os_version, agent_version, secret_hash, "
        "last_seen_at, heartbeat) VALUES (%s,%s,%s,%s,%s,%s,%s,%s, now(), now())",
        (
            agent_id,
            host,
            site,
            row["group_name"],
            str(body.get("os_family") or "")[:40],
            str(body.get("os_version") or "")[:120],
            str(body.get("agent_version") or "")[:32],
            token_hash(secret),
        ),
    )
    used = store.execute(
        "UPDATE enroll_tokens SET used_at = now(), used_by = %s WHERE id = %s AND used_at IS NULL",
        (agent_id, row["id"]),
    )
    if used != 1:
        store.execute("DELETE FROM agents WHERE agent_id = %s", (agent_id,))
        raise PermissionError("enrollment token has already been used")
    log_action(store, "agent.enroll", actor=agent_id, ip=ip, object=agent_id, detail={"host": host, "group": row["group_name"]})
    return {
        "agent_id": agent_id,
        "secret": secret,
        "group": row["group_name"],
        "config_rev": created["config_rev"],
        "manager_time": utcnow().isoformat(),
    }


def authenticate(store: Store, agent_id: str, secret: str) -> dict | None:
    if not agent_id or not secret:
        return None
    row = store.query_one(
        "SELECT agent_id, host, site, group_name, status, secret_hash, config_rev FROM agents WHERE agent_id = %s",
        (agent_id,),
    )
    if not row or row["status"] != "active":
        return None
    if not hmac.compare_digest(row["secret_hash"], token_hash(secret)):
        return None
    return {k: v for k, v in row.items() if k != "secret_hash"}


def heartbeat(store: Store, agent_id: str, body: dict) -> dict:
    store.execute(
        "UPDATE agents SET last_seen_at = now(), heartbeat = now(), agent_version = COALESCE(NULLIF(%s, ''), agent_version), "
        "os_family = COALESCE(NULLIF(%s, ''), os_family), os_version = COALESCE(NULLIF(%s, ''), os_version), "
        "last_boot_at = COALESCE(%s, last_boot_at) WHERE agent_id = %s",
        (
            str(body.get("agent_version") or "")[:32],
            str(body.get("os_family") or "")[:40],
            str(body.get("os_version") or "")[:120],
            body.get("boot_time"),
            agent_id,
        ),
    )
    row = store.query_one("SELECT config_rev, group_name FROM agents WHERE agent_id = %s", (agent_id,))
    pending = store.scalar(
        "SELECT count(*) FROM agent_tasks WHERE agent_id = %s AND status = 'pending'", (agent_id,)
    )
    return {"config_rev": row["config_rev"], "pending_tasks": int(pending or 0), "manager_time": utcnow().isoformat()}


def group_config(store: Store, agent_id: str) -> dict:
    row = store.query_one(
        "SELECT a.config_rev, a.group_name, g.config FROM agents a JOIN groups g ON g.name = a.group_name "
        "WHERE a.agent_id = %s",
        (agent_id,),
    )
    if not row:
        return {"config_rev": 0, "group": "default", "config": {}}
    return {"config_rev": row["config_rev"], "group": row["group_name"], "config": row["config"]}


def set_group_config(store: Store, group_name: str, config: dict, actor: str = "", ip: str = "") -> None:
    store.execute(
        "INSERT INTO groups(name, config, updated_at) VALUES (%s, %s::jsonb, now()) "
        "ON CONFLICT (name) DO UPDATE SET config = EXCLUDED.config, updated_at = now()",
        (group_name, json.dumps(config)),
    )
    store.execute("UPDATE agents SET config_rev = config_rev + 1 WHERE group_name = %s", (group_name,))
    log_action(store, "group.config", actor=actor, ip=ip, object=group_name, detail={"keys": sorted(config.keys())})


def create_task(store: Store, agent_id: str, task_type: str, payload: dict | None = None, created_by: str = "", ip: str = "") -> dict:
    row = store.insert(
        "INSERT INTO agent_tasks(agent_id, type, payload, created_by) VALUES (%s, %s, %s::jsonb, %s)",
        (agent_id, task_type, json.dumps(payload or {}), created_by),
    )
    log_action(store, "agent.task.create", actor=created_by, ip=ip, object=f"{agent_id}/{row['id']}", detail={"type": task_type})
    return row


def pending_tasks(store: Store, agent_id: str, limit: int = 20) -> list[dict]:
    """Return pending tasks and mark them delivered.

    A scan without a result after 2 h (agent died mid-run) is handed out again for a day.
    active_response is not, and it is not handed out at all after 10 minutes: a late block is worse than a missing one.
    """
    rows = store.query(
        "SELECT id, type, payload, created_at FROM agent_tasks WHERE agent_id = %s AND ((status = 'pending' "
        "AND (type <> 'active_response' OR created_at > now() - interval '10 minutes')) "
        "OR (status = 'delivered' AND type <> 'active_response' AND delivered_at < now() - interval '2 hours' "
        "AND created_at > now() - interval '1 day')) ORDER BY id LIMIT %s",
        (agent_id, limit),
    )
    if rows:
        ids = [r["id"] for r in rows]
        store.execute(
            "UPDATE agent_tasks SET status = 'delivered', delivered_at = now() WHERE id = ANY(%s::bigint[]) "
            "AND status IN ('pending', 'delivered')",
            (ids,),
        )
    return [
        {"id": r["id"], "type": r["type"], "payload": r["payload"], "created_at": r["created_at"].isoformat()}
        for r in rows
    ]


def finish_task(store: Store, agent_id: str, task_id: int, status: str, result: dict | None = None) -> bool:
    if status not in ("done", "failed"):
        status = "failed"
    count = store.execute(
        "UPDATE agent_tasks SET status = %s, finished_at = now(), result = %s::jsonb "
        "WHERE id = %s AND agent_id = %s AND status IN ('pending', 'delivered')",
        (status, json.dumps(result or {}), task_id, agent_id),
    )
    return count == 1


def revoke_agent(store: Store, agent_id: str, actor: str = "", ip: str = "") -> bool:
    count = store.execute("UPDATE agents SET status = 'revoked' WHERE agent_id = %s", (agent_id,))
    if count:
        log_action(store, "agent.revoke", actor=actor, ip=ip, object=agent_id)
    return count == 1


def rotate_secret(store: Store, agent_id: str, actor: str = "", ip: str = "") -> str:
    secret = token(32)
    count = store.execute("UPDATE agents SET secret_hash = %s WHERE agent_id = %s", (token_hash(secret), agent_id))
    if not count:
        raise ValueError("agent not found")
    log_action(store, "agent.rotate_secret", actor=actor, ip=ip, object=agent_id)
    return secret


def agent_inventory(store: Store, settings: Settings) -> list[dict]:
    """Agents with a derived online/offline status and last-seen age."""
    rows = store.query(
        "SELECT a.agent_id, a.host, a.site, a.group_name, a.os_family, a.os_version, a.agent_version, a.status, "
        "a.enrolled_at, a.last_seen_at, "
        "CASE WHEN a.status = 'revoked' THEN 'revoked' "
        "     WHEN a.last_seen_at IS NULL OR now() - a.last_seen_at > (%s * interval '1 second') THEN 'offline' "
        "     ELSE 'online' END AS derived_status "
        "FROM agents a ORDER BY a.host",
        (settings.agent_stale_sec,),
    )
    out = []
    for r in rows:
        seen = r["last_seen_at"]
        item = dict(r)
        item["last_seen_age_sec"] = (utcnow() - seen).total_seconds() if seen else None
        out.append(item)
    return out
