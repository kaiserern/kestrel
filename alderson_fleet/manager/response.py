"""Actions on a server: propose, approve, send, check, undo.

The AI analyst and analysts can only propose. An administrator approves every action,
and the limits are checked again at that moment.
"""
from __future__ import annotations

import ipaddress
import json
import re

from ..agent.active import USER_NAME, can_move
from ..common import all_ips
from ..store import Store
from . import agents, notify
from .audit import log_action

PROPOSAL_MIN = 60  # an old proposal may no longer fit the situation
RESULT_MIN = 10    # also in agents.pending_tasks: a late block is worse than a missing one
MAX_PER_HOUR = {"block_ip": 20, "kill_process": 10, "quarantine_file": 10, "disable_user": 5, "isolate_host": 3}
UNDO = {"block_ip": "unblock_ip", "quarantine_file": "restore_file", "disable_user": "enable_user",
        "isolate_host": "release_host"}  # a stopped process cannot be brought back
ACTIONS = {"block_ip": "Block IP", "kill_process": "Stop process", "quarantine_file": "Quarantine file",
           "disable_user": "Disable user", "isolate_host": "Isolate server"}
PROCESS_RES = (re.compile(r'\bpid=(\d{1,7})\b[^\n]*?\bcomm="([^"\n]{1,15})"'),
               re.compile(r"(?:^|\s)([A-Za-z0-9_.-]{1,48})\[(\d{1,7})\]:"))
FILE_RE = re.compile(r"""(?:^|[\s"'=:(])(/[^\s"'<>|;:,()]+)""")
LOGIN_RE = re.compile(r"(?:session opened for user|Accepted [\w/-]+ for|Failed [\w/-]+ for|new user: name=|"
                      r'\bacct="|sudo(?:\[\d+\])?:)\s*(?!invalid user\b)([A-Za-z_][A-Za-z0-9_.-]{0,31})')
LIVE_SQL = ("(r.status IN ('executed', 'verified', 'unknown') AND "
            "r.action <> 'kill_process' AND (r.ttl_sec = 0 OR "
            "coalesce(r.finished_at, r.sent_at, r.ts) + r.ttl_sec * interval '1 second' > now()))")
LABELS = {
    "proposed": "waiting for approval", "rejected": "turned down", "expired": "expired, nobody decided",
    "dispatched": "sent to the server", "executed": "done, not checked", "verified": "done, checked on the server",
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


def allowed(store: Store, agent_id: str) -> list[str]:
    ar = _group(store, agent_id)
    return [a for a in ACTIONS if ar.get("enabled") and a in (ar.get("allowed_actions") or [])]


def check(store: Store, settings, agent_id: str, action: str, target: str, user_ip: str = "") -> tuple[str, int]:
    """Returns (target, longest allowed seconds; 0 = until undone). Raises ValueError with the reason when refused."""
    if not store.query_one("SELECT 1 AS ok FROM agents WHERE agent_id = %s AND status <> 'revoked'", (agent_id,)):
        raise ValueError("This server is not enrolled")
    if action not in allowed(store, agent_id):
        raise ValueError("This action is turned off for this server's group")
    ar, target = _group(store, agent_id), str(target).strip()
    if action == "isolate_host":
        return agent_id, max(60, min(int(ar.get("isolate_ttl_sec") or 3600), 86400))
    if action == "quarantine_file" and not can_move(target):
        raise ValueError("Files in this place are never moved")
    if action == "disable_user" and (not USER_NAME.fullmatch(target) or target == "root"
                                     or target in (ar.get("protected_users") or [])):
        raise ValueError("This user is never disabled")
    if action != "block_ip":
        return target, 0
    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError("Not a valid IP address") from None
    if addr.version != 4 or not addr.is_global or addr.is_multicast:  # the agent's nft set is ipv4_addr
        raise ValueError("Only public IPv4 addresses can be blocked")
    if _is_protected(store, settings, addr):
        raise ValueError("This address is on the never-block list")
    if str(addr) == user_ip:
        raise ValueError("This is your own address")
    return str(addr), int(ar.get("max_ttl_sec") or 900)


def _check_budget(store: Store, action: str) -> None:
    # ponytail: two approvals in the same instant can go one over; take a lock if this ever runs unattended
    if store.scalar("SELECT count(*) FROM response_actions WHERE action = %s "
                    "AND decided_at > now() - interval '1 hour' AND status NOT IN ('rejected', 'expired')", (action,)) >= MAX_PER_HOUR[action]:
        raise ValueError(f"The limit of {MAX_PER_HOUR[action]} per hour for this action is reached")


def _send(c, row: dict, action: str, user: str, extra: dict | None = None) -> None:
    """Queue the agent task in the transaction that changes the status, so neither exists without the other."""
    c.execute(
        "INSERT INTO agent_tasks(agent_id, type, payload, created_by) VALUES (%s, 'active_response', %s::jsonb, %s)",
        (row["agent_id"], json.dumps({"action": action, "target": row["target"], "ttl_sec": row["ttl_sec"],
                                      "response_action_id": row["id"], **(extra or {})}), user))


def targets(store: Store, case_id: int, agent_id: str) -> dict[str, dict[str, float]]:
    """What really occurs in the case's alerts, per action, with the time it was last seen."""
    rows = store.query(
        "SELECT extract(epoch FROM a.ts)::float8 AS at, a.entity_id, a.title, a.description, a.raw FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "WHERE ca.case_id = %s ORDER BY a.id DESC LIMIT 200", (case_id,))
    found: dict[str, dict[str, float]] = {a: {} for a in ACTIONS}
    for r in rows:
        at = r.pop("at")
        text = "\n".join(str(v or "") for v in r.values())
        for ip in all_ips(text):
            if ipaddress.ip_address(ip).is_global and not ipaddress.ip_address(ip).is_multicast:
                found["block_ip"].setdefault(ip, at)
        for pid, name in PROCESS_RES[0].findall(text) + [(p, n) for n, p in PROCESS_RES[1].findall(text)]:
            if int(pid) > 2:
                found["kill_process"].setdefault(f"{int(pid)} {name[:15]}", at)
        for path in FILE_RE.findall(text):
            if can_move(path.rstrip(".")):
                found["quarantine_file"].setdefault(path.rstrip("."), at)
        for name in LOGIN_RE.findall(text):
            if name != "root":
                found["disable_user"].setdefault(name, at)
        found["isolate_host"].setdefault(agent_id, at)
    return found


def _busy(store: Store, agent_id: str) -> set[tuple[str, str]]:
    return {(r["action"], r["target"]) for r in store.query(
        "SELECT r.action, r.target FROM response_actions r WHERE r.agent_id = %s "
        f"AND (r.status IN ('proposed', 'dispatched', 'rolling_back') OR {LIVE_SQL})", (agent_id,))}


def propose(store: Store, settings, case_id: int, action: str, target: str, reason: str, actor: str,
            run_id: int | None = None, ip: str = "") -> dict:
    case = store.query_one("SELECT agent_id FROM cases WHERE id = %s AND status = 'open'", (case_id,))
    if not case:
        raise ValueError("This case is not open")
    target, ttl = check(store, settings, case["agent_id"], action, target)
    if target not in targets(store, case_id, case["agent_id"])[action]:
        raise ValueError("This target is not in the alerts of this case")
    if (action, target) in _busy(store, case["agent_id"]):
        raise ValueError("This was already proposed or done")
    row = store.insert(
        "INSERT INTO response_actions(agent_id, action, target, ttl_sec, actor, status, case_id, run_id, reason) "
        "VALUES (%s, %s, %s, %s, %s, 'proposed', %s, %s, %s)",
        (case["agent_id"], action, target, ttl, actor, case_id, run_id, str(reason or "").strip()[:500]))
    log_action(store, "response.propose", actor=actor, ip=ip, object=f"{case['agent_id']}/{target}",
               detail={"id": row["id"], "action": action, "case_id": case_id, "run_id": run_id})
    return row


def block_now(store: Store, settings, agent_id: str, target: str, ttl_sec: int, user: str, user_ip: str) -> None:
    """An administrator blocks from the server page: that is the approval."""
    addr, max_ttl = check(store, settings, agent_id, "block_ip", target, user_ip)
    _check_budget(store, "block_ip")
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
    extra = {}
    if verb == "approve" and row["action"] in ACTIONS:
        _, max_ttl = check(store, settings, row["agent_id"], row["action"], row["target"], user_ip)
        _check_budget(store, row["action"])
        if row["action"] == "kill_process":  # a process that started after the alert is another one
            extra["before"] = targets(store, row["case_id"], row["agent_id"])["kill_process"].get(row["target"], 0)
        sql = ("UPDATE response_actions SET status = 'dispatched', ttl_sec = least(ttl_sec, %s), decided_by = %s, "
               f"decided_at = now(), sent_at = now() WHERE id = %s AND {fresh} RETURNING *")
        params, task = (max_ttl, user, action_id), row["action"]
    elif verb == "reject":
        sql = ("UPDATE response_actions SET status = 'rejected', decided_by = %s, decided_at = now() "
               "WHERE id = %s AND status = 'proposed' RETURNING *")
        params, task = (user, action_id), ""
    elif verb == "undo" and row["action"] in UNDO:
        sql = ("UPDATE response_actions r SET status = 'rolling_back', sent_at = now() "
               f"WHERE r.id = %s AND {LIVE_SQL} RETURNING *")
        params, task = (action_id,), UNDO[row["action"]]
    else:
        raise ValueError("Unknown action")
    with store.conn() as c:
        done = c.execute(sql, params).fetchone()
        if done and task:
            _send(c, done, task, user, extra)
        c.commit()
    if not done:
        raise ValueError("Too late: this action was already decided, has expired or is over")
    log_action(store, f"response.{verb}", actor=user, ip=user_ip, object=f"{row['agent_id']}/{row['target']}",
               detail={"id": action_id, "action": row["action"], "case_id": row["case_id"]})
    return done


def record_result(store: Store, agent_id: str, task_id: int, ok: bool, result: dict) -> None:
    """Store what the agent reported. An agent can only change its own actions, and never one nobody approved."""
    task = store.query_one("SELECT payload FROM agent_tasks WHERE id = %s AND agent_id = %s", (task_id, agent_id))
    sent = (task or {}).get("payload") or {}
    action_id = str(sent.get("response_action_id") or result.get("response_action_id") or "")
    if not action_id.isdecimal() or len(action_id) > 18:
        return
    if sent.get("action") in UNDO.values():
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
        r["name"] = ACTIONS.get(r["action"], r["action"])
        r["label"] = "stopped" if r["action"] == "kill_process" and r["status"] == "verified" else "time is up" if ended else LABELS.get(r["status"], r["status"])
        r["error"] = _error(r["detail"])
    on = allowed(store, case["agent_id"])
    found = targets(store, case["id"], case["agent_id"]) if case["status"] == "open" and case["agent_id"] else {}
    busy = _busy(store, case["agent_id"]) if on and found else set()
    keep = _group(store, case["agent_id"]).get("protected_users") or []
    choices = []
    for action in on:
        names = [t for t in found.get(action, {}) if (action, t) not in busy and t not in keep
                 and not (action == "block_ip" and _is_protected(store, settings, ipaddress.ip_address(t)))][:20]
        if names:
            choices.append({"action": action, "name": ACTIONS[action], "targets": names})
    return {"rows": rows, "open": bool(found.get("isolate_host")), "allowed": on, "choices": choices}
