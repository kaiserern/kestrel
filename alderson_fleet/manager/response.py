"""Actions on a server: propose, approve, send, check, undo.

The AI analyst and analysts can only propose. An administrator approves every action,
and the limits are checked again at that moment.
"""
from __future__ import annotations

import ipaddress
import json
import re

from ..common import all_ips
from ..store import Store
from . import agents, notify
from .audit import log_action

PROPOSAL_MIN = 60  # an old proposal may no longer fit the situation
RESULT_MIN = 10    # also in agents.pending_tasks: a late block is worse than a missing one
MAX_PER_HOUR = 20
LIVE_SQL = ("(r.status IN ('executed', 'verified', 'unknown') AND "
            "coalesce(r.finished_at, r.sent_at, r.ts) + r.ttl_sec * interval '1 second' > now())")
LABELS = {
    "proposed": "waiting for approval", "rejected": "turned down", "expired": "expired, nobody decided",
    "dispatched": "sent to the server", "executed": "blocked, not checked", "verified": "blocked, checked on the server",
    "failed": "did not work", "unknown": "unclear, check the server", "rolling_back": "being undone",
    "rolled_back": "undone",
}


def clean_protected(text: str) -> str:
    out = []
    for item in filter(None, re.split(r"[\s,;]+", str(text or "").strip())):
        try:
            out.append(str(ipaddress.ip_network(item, strict=False)).removesuffix("/32"))
        except ValueError:
            raise ValueError(f"Not an IP address or range: {item[:60]}") from None
    return " ".join(dict.fromkeys(out))


def _is_protected(store: Store, settings, addr) -> bool:
    text = f"{store.get_meta('response_protected', '')} {notify.with_channels(store, settings).notify_group_exclude}"
    return any(addr in ipaddress.ip_network(n, strict=False) for n in text.split())


def _group(store: Store, agent_id: str) -> dict:
    return ((agents.group_config(store, agent_id) or {}).get("config") or {}).get("active_response") or {}


def allowed(store: Store, agent_id: str) -> bool:
    ar = _group(store, agent_id)
    return bool(ar.get("enabled")) and "block_ip" in (ar.get("allowed_actions") or [])


def check_block(store: Store, settings, agent_id: str, target: str, user_ip: str = "") -> tuple[str, int]:
    """Returns (address, longest allowed seconds). Raises ValueError with the reason when it may not be blocked."""
    if not store.query_one("SELECT 1 AS ok FROM agents WHERE agent_id = %s AND status <> 'revoked'", (agent_id,)):
        raise ValueError("This server is not enrolled")
    if not allowed(store, agent_id):
        raise ValueError("Blocking is turned off for this server's group")
    try:
        addr = ipaddress.ip_address(str(target).strip())
    except ValueError:
        raise ValueError("Not a valid IP address") from None
    if addr.version != 4 or not addr.is_global or addr.is_multicast:  # the agent's nft set is ipv4_addr
        raise ValueError("Only public IPv4 addresses can be blocked")
    if _is_protected(store, settings, addr):
        raise ValueError("This address is on the never-block list")
    if str(addr) == user_ip:
        raise ValueError("This is your own address")
    return str(addr), int(_group(store, agent_id).get("max_ttl_sec") or 900)


def _check_budget(store: Store) -> None:
    # ponytail: two approvals in the same instant can go one over; take a lock if this ever runs unattended
    if store.scalar("SELECT count(*) FROM response_actions WHERE action = 'block_ip' "
                    "AND decided_at > now() - interval '1 hour' AND status NOT IN ('rejected', 'expired')") >= MAX_PER_HOUR:
        raise ValueError(f"The limit of {MAX_PER_HOUR} blocks per hour is reached")


def _send(c, row: dict, action: str, user: str) -> None:
    """Queue the agent task in the transaction that changes the status, so neither exists without the other."""
    c.execute(
        "INSERT INTO agent_tasks(agent_id, type, payload, created_by) VALUES (%s, 'active_response', %s::jsonb, %s)",
        (row["agent_id"], json.dumps({"action": action, "target": row["target"], "ttl_sec": row["ttl_sec"],
                                      "response_action_id": row["id"]}), user))


def case_ips(store: Store, case_id: int) -> list[str]:
    """Public addresses that really occur in the case's alerts."""
    rows = store.query(
        "SELECT a.entity_id, a.title, a.description, a.raw FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "WHERE ca.case_id = %s ORDER BY a.id DESC LIMIT 200", (case_id,))
    found = dict.fromkeys(ip for r in rows for ip in all_ips(" ".join(str(v or "") for v in r.values())))
    return [ip for ip in found if ipaddress.ip_address(ip).is_global and not ipaddress.ip_address(ip).is_multicast]


def _busy(store: Store, agent_id: str) -> set[str]:
    return {r["target"] for r in store.query(
        "SELECT r.target FROM response_actions r WHERE r.agent_id = %s AND r.action = 'block_ip' "
        f"AND (r.status IN ('proposed', 'dispatched', 'rolling_back') OR {LIVE_SQL})", (agent_id,))}


def propose(store: Store, settings, case_id: int, target: str, reason: str, actor: str,
            run_id: int | None = None, ip: str = "") -> dict:
    case = store.query_one("SELECT agent_id FROM cases WHERE id = %s AND status = 'open'", (case_id,))
    if not case:
        raise ValueError("This case is not open")
    addr, ttl = check_block(store, settings, case["agent_id"], target)
    if addr not in case_ips(store, case_id):
        raise ValueError("This address is not in the alerts of this case")
    if addr in _busy(store, case["agent_id"]):
        raise ValueError("This address is already proposed or blocked")
    row = store.insert(
        "INSERT INTO response_actions(agent_id, action, target, ttl_sec, actor, status, case_id, run_id, reason) "
        "VALUES (%s, 'block_ip', %s, %s, %s, 'proposed', %s, %s, %s)",
        (case["agent_id"], addr, ttl, actor, case_id, run_id, str(reason or "").strip()[:500]))
    log_action(store, "response.propose", actor=actor, ip=ip, object=f"{case['agent_id']}/{addr}",
               detail={"id": row["id"], "case_id": case_id, "run_id": run_id})
    return row


def block_now(store: Store, settings, agent_id: str, target: str, ttl_sec: int, user: str, user_ip: str) -> None:
    """An administrator blocks from the server page: that is the approval."""
    addr, max_ttl = check_block(store, settings, agent_id, target, user_ip)
    _check_budget(store)
    with store.conn() as c:
        row = c.execute(
            "INSERT INTO response_actions(agent_id, action, target, ttl_sec, actor, status, decided_by, decided_at, sent_at) "
            "VALUES (%s, 'block_ip', %s, %s, %s, 'dispatched', %s, now(), now()) RETURNING *",
            (agent_id, addr, max(30, min(int(ttl_sec or 300), max_ttl)), user, user)).fetchone()
        _send(c, row, "block_ip", user)
        c.commit()
    log_action(store, "response.block_ip", actor=user, ip=user_ip, object=f"{agent_id}/{addr}",
               detail={"id": row["id"], "ttl": row["ttl_sec"]})


def decide(store: Store, settings, action_id: int, verb: str, user: str, user_ip: str) -> dict:
    """approve, reject or undo. The UPDATE checks the status itself, so a double click acts once."""
    row = store.query_one("SELECT * FROM response_actions WHERE id = %s", (action_id,))
    if not row:
        raise ValueError("This action does not exist")
    fresh = f"status = 'proposed' AND ts > now() - interval '{PROPOSAL_MIN} minutes'"
    if verb == "approve":
        _, max_ttl = check_block(store, settings, row["agent_id"], row["target"], user_ip)
        _check_budget(store)
        sql = ("UPDATE response_actions SET status = 'dispatched', ttl_sec = least(ttl_sec, %s), decided_by = %s, "
               f"decided_at = now(), sent_at = now() WHERE id = %s AND {fresh} RETURNING *")
        params, task = (max_ttl, user, action_id), "block_ip"
    elif verb == "reject":
        sql = ("UPDATE response_actions SET status = 'rejected', decided_by = %s, decided_at = now() "
               "WHERE id = %s AND status = 'proposed' RETURNING *")
        params, task = (user, action_id), ""
    elif verb == "undo":
        sql = ("UPDATE response_actions r SET status = 'rolling_back', sent_at = now() "
               f"WHERE r.id = %s AND r.action = 'block_ip' AND {LIVE_SQL} RETURNING *")
        params, task = (action_id,), "unblock_ip"
    else:
        raise ValueError("Unknown action")
    with store.conn() as c:
        done = c.execute(sql, params).fetchone()
        if done and task:
            _send(c, done, task, user)
        c.commit()
    if not done:
        raise ValueError("Too late: this action was already decided, has expired or is over")
    log_action(store, f"response.{verb}", actor=user, ip=user_ip, object=f"{row['agent_id']}/{row['target']}",
               detail={"id": action_id, "case_id": row["case_id"]})
    return done


def record_result(store: Store, agent_id: str, task_id: int, ok: bool, result: dict) -> None:
    """Store what the agent reported. An agent can only change its own actions, and never one nobody approved."""
    task = store.query_one("SELECT payload FROM agent_tasks WHERE id = %s AND agent_id = %s", (task_id, agent_id))
    sent = (task or {}).get("payload") or {}
    action_id = str(sent.get("response_action_id") or result.get("response_action_id") or "")
    if not action_id.isdecimal() or len(action_id) > 18:
        return
    if sent.get("action") == "unblock_ip":
        store.execute(
            "UPDATE response_actions SET status = %s, detail = %s "
            "WHERE id = %s AND agent_id = %s AND status IN ('rolling_back', 'unknown')",
            ("rolled_back" if ok else "unknown", json.dumps(result)[:2000], int(action_id), agent_id))
        return
    status = "failed" if not ok else "verified" if result.get("verified") is True else "executed"
    store.execute(
        "UPDATE response_actions SET status = %s, detail = %s, finished_at = now() "
        "WHERE id = %s AND agent_id = %s AND status IN ('pending', 'dispatched', 'unknown', 'failed')",
        (status, json.dumps(result)[:2000], int(action_id), agent_id))


def sweep(store: Store) -> None:
    """Close what nobody decided and what the server never answered."""
    store.execute("UPDATE response_actions SET status = 'expired' WHERE status = 'proposed' "
                  f"AND ts <= now() - interval '{PROPOSAL_MIN} minutes'")
    store.execute("UPDATE agent_tasks SET status = 'expired', finished_at = now() WHERE type = 'active_response' "
                  f"AND status = 'pending' AND created_at <= now() - interval '{RESULT_MIN} minutes'")
    store.execute(
        "WITH late AS (SELECT r.id, r.status = 'dispatched' AND EXISTS (SELECT 1 FROM agent_tasks t "
        "WHERE t.agent_id = r.agent_id AND t.type = 'active_response' AND t.status = 'expired' "
        "AND t.payload->>'response_action_id' = r.id::text) AS unsent FROM response_actions r "
        "WHERE r.status IN ('dispatched', 'rolling_back') "
        f"AND coalesce(r.sent_at, r.ts) <= now() - interval '{RESULT_MIN + 1} minutes') "
        "UPDATE response_actions r SET status = CASE WHEN late.unsent THEN 'failed' ELSE 'unknown' END, "
        "detail = CASE WHEN late.unsent THEN %s ELSE %s END FROM late WHERE r.id = late.id",
        (json.dumps({"error": "The server did not pick it up in time"}),
         json.dumps({"error": "The server did not answer"})))


def _error(detail) -> str:
    try:
        return str(json.loads(detail).get("error") or "")
    except (TypeError, ValueError, AttributeError):
        return ""


def for_case(store: Store, settings, case: dict) -> dict:
    rows = store.query(
        f"SELECT r.*, {LIVE_SQL} AS live FROM response_actions r WHERE r.case_id = %s ORDER BY r.id DESC LIMIT 50",
        (case["id"],))
    for r in rows:
        ended = r["status"] in ("executed", "verified") and not r["live"]
        r["label"] = "block is over" if ended else LABELS.get(r["status"], r["status"])
        r["error"] = _error(r["detail"])
    ips = case_ips(store, case["id"]) if case["status"] == "open" else []
    busy = _busy(store, case["agent_id"]) if ips else set()
    return {
        "rows": rows, "ips": bool(ips), "allowed": allowed(store, case["agent_id"]),
        "candidates": [ip for ip in ips if ip not in busy
                       and not _is_protected(store, settings, ipaddress.ip_address(ip))][:20],
    }
