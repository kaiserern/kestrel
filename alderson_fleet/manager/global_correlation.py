"""Cross-server correlation rules (one IP across many hosts, brute-force chains).

The per-agent rules live in ``correlation.py``; these run periodically over a
short recent event window so a single IP that touches twenty servers is visible
as one incident rather than twenty unrelated local alerts.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

from ..config import Settings
from ..store import Store, utcnow
from .alerts import create_alert

FAIL_RE = re.compile(r"(?:failed password|invalid user|authentication failure)[^\n]*?from\s+(?:(?:invalid user)\s+)?(?:user\s+)?(?:\S+\s+)?(?P<ip>(?:\d{1,3}\.){3}\d{1,3})", re.I)
FAIL_IP_RE = re.compile(r"from\s+((?:\d{1,3}\.){3}\d{1,3})", re.I)
FAIL_USER_RE = re.compile(r"for (?:invalid user )?(\S+)", re.I)
OK_RE = re.compile(r"accepted\s+(?:password|publickey)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})", re.I)
SUDO_RE = re.compile(r"sudo(?:\[\d+\])?:\s+([^:]+)\s*:.*?COMMAND=(.+)", re.I)
USERADD_RE = re.compile(r"\b(?:useradd|adduser)\b|new user:\s+name=", re.I)
CREATE_USER_RE = re.compile(r"(?:useradd|adduser)\s+(?:-\S+\s+)*([A-Za-z0-9_.-]+)", re.I)
WINDOW_MIN = 20


def _event_failures(row: dict) -> tuple[str, str] | None:
    raw = str(row.get("raw") or "")
    low = raw.lower()
    if not any(x in low for x in ("failed password", "invalid user", "authentication failure", "failed login")):
        return None
    ip = FAIL_IP_RE.search(raw)
    if not ip:
        return None
    user = FAIL_USER_RE.search(raw)
    return ip.group(1), (user.group(1) if user else "")


def evaluate(store: Store, settings: Settings) -> list[dict]:
    # Auth-only scan uses events(category, ts) and touches a handful of rows
    # (tens, not tens of thousands); account-creation commands come from the
    # parsed audit_events table instead of regex-scanning raw audit lines.
    rows = store.query(
        "SELECT agent_id, ts, category, raw FROM events "
        "WHERE ts > now() - (%s * interval '1 minute') AND category = 'auth' "
        "AND raw ~* 'failed password|invalid user|authentication failure|failed login|"
        "accepted (password|publickey)|sudo.*COMMAND=|useradd|adduser|new user:' "
        "ORDER BY ts DESC LIMIT 3000",
        (WINDOW_MIN,),
    )
    rows += store.query(
        "SELECT agent_id, ts, 'audit' AS category, (exe || ' ' || args) AS raw FROM audit_events "
        "WHERE ts > now() - (%s * interval '1 minute') "
        "AND (exe ~* '/(useradd|adduser)$' OR args ~* '(^|[[:space:]])(useradd|adduser)([[:space:]]|$)') "
        "ORDER BY ts DESC LIMIT 1000",
        (WINDOW_MIN,),
    )
    now = utcnow()
    failures: dict[str, list[dict]] = defaultdict(list)
    success: dict[str, list[dict]] = defaultdict(list)
    sudo: dict[tuple[str, str], list[dict]] = defaultdict(list)
    useradds: list[dict] = []
    for row in rows:
        raw = str(row.get("raw") or "")
        fail = _event_failures(row)
        if fail:
            ip, user = fail
            failures[ip].append({**row, "_user": user, "_ip": ip})
            continue
        ok = OK_RE.search(raw)
        if ok:
            success[ok.group("ip")].append({**row, "_user": ok.group("user"), "_ip": ok.group("ip")})
            continue
        su = SUDO_RE.search(raw)
        if su:
            sudo[(row["agent_id"], su.group(1).strip())].append({**row, "_command": su.group(2).strip()})
            continue
        if USERADD_RE.search(raw):
            m = CREATE_USER_RE.search(raw)
            useradds.append({**row, "_user": m.group(1) if m else ""})

    out: list[dict] = []
    for ip, fails in failures.items():
        servers = sorted({x["agent_id"] for x in fails})
        if len(servers) >= 3:
            payload = {
                "ts": now, "agent_id": servers[0], "tier": "correlation", "severity": "HIGH",
                "category": "correlation", "source": "correlation", "surface": "cross_server",
                "entity_id": ip, "template_key": "correlation:cross_ip_multi_server",
                "dedupe_key": f"global|cross|multi_server|{ip}",
                "title": f"Same IP failed logins on {len(servers)} servers: {ip}"[:200],
                "description": (f"{ip} produced {len(fails)} failed authentication events across {len(servers)} "
                                f"servers within {WINDOW_MIN} minutes: {', '.join(servers[:8])}. "
                                "This is consistent with one actor spraying credentials across the fleet."),
                "syntax_evidence": f"ip={ip} servers={len(servers)} failures={len(fails)}",
                "raw": json.dumps({"ip": ip, "servers": servers[:20], "failures": len(fails),
                                   "users": sorted({x["_user"] for x in fails if x["_user"]})[:20]})[:2000],
                "rule_level": "high", "rule_source": "correlation", "rule_tags": "T1110, T1078",
                "rule_product": "",
            }
            out.append(payload)
        # brute force -> success -> sudo -> useradd chain, scoped on each server
        if len(fails) >= 3:
            for ok in success.get(ip, []):
                user = ok.get("_user") or ""
                if not user:
                    continue
                ok_ts = ok["ts"]
                # sudo or user creation on that server after the successful login
                sudo_after = [s for s in sudo.get((ok["agent_id"], user), [])
                              if s["ts"] >= ok_ts and (s["ts"] - ok_ts).total_seconds() <= 3600
                              and re.search(r"\b(useradd|adduser)\b", s.get("_command", ""), re.I)]
                if not sudo_after:
                    continue
                add_after = [u for u in useradds if u["agent_id"] == ok["agent_id"]
                             and u["ts"] >= ok_ts and (u["ts"] - ok_ts).total_seconds() <= 3600]
                if not add_after:
                    continue
                payload = {
                    "ts": now, "agent_id": ok["agent_id"], "tier": "correlation", "severity": "CRITICAL",
                    "category": "correlation", "source": "correlation", "surface": "cross_server",
                    "entity_id": ip, "template_key": "correlation:brute_success_sudo_useradd",
                    "dedupe_key": f"global|cross|brute_chain|{ip}|{ok['agent_id']}",
                    "title": f"Brute force to new account chain from {ip} on {ok['agent_id']}"[:200],
                    "description": (f"{ip} had {len(fails)} failed logins, then a successful login as {user}, "
                                    f"followed by sudo useradd and a new account on {ok['agent_id']} within {WINDOW_MIN} minutes. "
                                    "Treat the host as compromised and review the new account."),
                    "syntax_evidence": f"ip={ip} user={user} fails={len(fails)} sudo={len(sudo_after)} useradd={len(add_after)}",
                    "raw": json.dumps({"ip": ip, "agent_id": ok["agent_id"], "user": user,
                                       "failures": len(fails), "sudo": sudo_after[0].get("raw"),
                                       "useradd": add_after[0].get("raw")})[:2000],
                    "rule_level": "critical", "rule_source": "correlation", "rule_tags": "T1110, T1078, T1136",
                    "rule_product": "",
                }
                out.append(payload)
    return out


def flush(store: Store, settings: Settings) -> dict:
    alerts = 0
    for payload in evaluate(store, settings):
        try:
            if create_alert(store, settings, payload) is not None:
                alerts += 1
        except Exception:  # noqa: BLE001
            continue
    return {"alerts": alerts}
