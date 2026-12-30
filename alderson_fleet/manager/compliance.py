"""Compliance posture: map SCA results + derived fleet controls to framework requirements."""
from __future__ import annotations

import csv
import fnmatch
import io
import json
import time
from pathlib import Path

import yaml

from ..config import Settings
from ..store import Store, utcnow

FRAMEWORKS_FILE = Path(__file__).resolve().parent.parent / "compliance" / "frameworks.yaml"
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def load_frameworks() -> dict:
    data = yaml.safe_load(FRAMEWORKS_FILE.read_text(encoding="utf-8"))
    return data.get("frameworks") or {}


# -- derived fleet controls ---------------------------------------------------

def _online_agents(store: Store, settings: Settings) -> list[dict]:
    return store.query(
        "SELECT agent_id, host, status, last_seen_at FROM agents WHERE status = 'active' ORDER BY host"
    )


def _is_online(row: dict, settings: Settings) -> bool:
    seen = row.get("last_seen_at")
    if not seen:
        return False
    return (utcnow() - seen).total_seconds() <= settings.agent_stale_sec


def _agent_coverage(store: Store, settings: Settings) -> dict:
    agents = _online_agents(store, settings)
    online = [a for a in agents if _is_online(a, settings)]
    if not agents:
        return {"name": "agent_coverage", "status": "fail", "detail": "no agent registered yet"}
    if len(online) == len(agents):
        return {"name": "agent_coverage", "status": "pass", "detail": f"{len(online)}/{len(agents)} agent online"}
    missing = [a["host"] for a in agents if not _is_online(a, settings)]
    return {
        "name": "agent_coverage",
        "status": "not_verified",
        "detail": f"{len(online)}/{len(agents)} agents online; not verified: {', '.join(missing[:5])}",
    }


def _freshness(store: Store, settings: Settings, *, table: str, columns: str, key: str, hours: int, label: str,
               where: str = "") -> dict:
    agents = _online_agents(store, settings)
    if not agents:
        return {"name": key, "status": "fail", "detail": "no agent yet"}
    stale = []
    fresh = 0
    for a in agents:
        if not _is_online(a, settings):
            stale.append(a["host"])
            continue
        row = store.query_one(
            f"SELECT max({columns}) AS last FROM {table} WHERE agent_id = %s {where}", (a["agent_id"],)
        )
        last = row["last"] if row else None
        if last is None or (utcnow() - last).total_seconds() > hours * 3600:
            stale.append(a["host"])
        else:
            fresh += 1
    if not stale:
        return {"name": key, "status": "pass", "detail": f"{fresh}/{len(agents)} hosts have fresh {label} data"}
    return {
        "name": key,
        "status": "not_verified",
        "detail": f"{fresh}/{len(agents)} hosts fresh; not verified: {', '.join(stale[:5])}",
    }


def _audit_logging(store: Store, settings: Settings) -> dict:
    n = int(store.scalar("SELECT count(*) FROM audit_log WHERE ts > now() - interval '24 hours'") or 0)
    if n > 0:
        return {"name": "audit_logging", "status": "pass", "detail": f"{n} audit entries in the last 24 hours"}
    return {"name": "audit_logging", "status": "not_verified", "detail": "no audit entry in the last 24 hours"}


def _event_retention_12m(store: Store, settings: Settings) -> dict:
    days = int(settings.event_retention_days)
    if days >= 365:
        return {"name": "event_retention_12m", "status": "pass", "detail": f"event retention {days} days"}
    return {
        "name": "event_retention_12m",
        "status": "fail",
        "detail": f"event retention {days} days; PCI DSS 10.5.1 asks for 12 months (most recent 3 months available)",
    }


def _backup_fresh(store: Store, settings: Settings) -> dict:
    raw = store.get_meta("last_backup_ts")
    if not raw:
        return {"name": "backup_fresh", "status": "not_verified", "detail": "no backup yet"}
    try:
        age_h = (time.time() - float(raw)) / 3600
    except (TypeError, ValueError):
        return {"name": "backup_fresh", "status": "not_verified", "detail": "backup timestamp unreadable"}
    if age_h <= settings.backup_stale_hours:
        return {"name": "backup_fresh", "status": "pass", "detail": f"last backup {age_h:.1f} hours ago"}
    return {
        "name": "backup_fresh",
        "status": "fail",
        "detail": f"last backup {age_h:.1f} hours ago (older than {settings.backup_stale_hours} hours)",
    }


DERIVED = {
    "agent_coverage": _agent_coverage,
    "sca_fresh": lambda s, cfg: _freshness(s, cfg, table="sca_scans", columns="finished_at", key="sca_fresh", hours=cfg.sca_stale_hours, label="SCA"),
    "vuln_fresh": lambda s, cfg: _freshness(s, cfg, table="vuln_scans", columns="finished_at", key="vuln_fresh", hours=cfg.vuln_stale_hours, label="scan vuln", where="AND error = ''"),
    "fim_fresh": lambda s, cfg: _freshness(s, cfg, table="fim_baseline", columns="last_seen", key="fim_fresh", hours=cfg.fim_stale_hours, label="FIM"),
    "audit_logging": _audit_logging,
    "event_retention_12m": _event_retention_12m,
    "backup_fresh": _backup_fresh,
}


# -- requirement aggregation --------------------------------------------------

def _json_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:
            return []
    return [str(v) for v in value or []]


def _latest_sca_rows(store: Store) -> list[dict]:
    return store.query(
        "WITH latest AS ("
        "  SELECT DISTINCT ON (agent_id, policy_id) id, agent_id, policy_id, finished_at"
        "  FROM sca_scans ORDER BY agent_id, policy_id, finished_at DESC"
        ") "
        "SELECT l.agent_id, l.policy_id, l.finished_at AS scan_finished_at, r.check_id, r.title, r.result, "
        "r.severity, r.compliance, r.evidence, r.remediation, r.policy_version, r.checked_at, "
        "a.host, a.status AS agent_status, a.last_seen_at "
        "FROM latest l JOIN sca_results r ON r.scan_id = l.id JOIN agents a ON a.agent_id = l.agent_id "
        "WHERE a.status = 'active'"
    )


def _row_state(row: dict, settings: Settings) -> str:
    if row.get("agent_status") != "active" or not _is_online(row, settings):
        return "not_verified"
    if row.get("scan_finished_at") is None:
        return "not_verified"
    if (utcnow() - row["scan_finished_at"]).total_seconds() > settings.sca_stale_hours * 3600:
        return "not_verified"
    if row["result"] not in ("pass", "fail", "not_applicable"):
        return "not_verified"
    return row["result"]


def _aggregate(states: list[str], derived: list[dict]) -> str:
    if not states and not derived:
        return "not_verified"
    if "fail" in states or any(d["status"] == "fail" for d in derived):
        return "fail"
    if any(d["status"] == "not_verified" for d in derived):
        return "not_verified"
    real = [s for s in states if s in ("pass", "fail")]
    if not real and not any(d["status"] == "pass" for d in derived):
        if "not_verified" in states:
            return "not_verified"
        return "not_applicable"
    if "not_verified" in states:
        return "not_verified"
    if all(s == "pass" for s in real) and all(d["status"] == "pass" for d in derived):
        return "pass"
    return "not_verified"


def posture(store: Store, settings: Settings, framework: str | None = None) -> dict:
    """Return posture for one framework (or all when framework is None)."""
    frameworks = load_frameworks()
    chosen = [framework] if framework else list(frameworks.keys())
    rows = _latest_sca_rows(store)
    out = []
    for fw in chosen:
        spec = frameworks.get(fw) or {"title": fw, "requirements": {}}
        reqs: dict[str, dict] = {}
        for req_id, meta in (spec.get("requirements") or {}).items():
            reqs[str(req_id)] = {
                "id": str(req_id),
                "title": (meta or {}).get("title") or req_id,
                "derived": list((meta or {}).get("derived") or []),
                "checks": list((meta or {}).get("checks") or []),
            }
        for row in rows:
            for tag in _json_list(row.get("compliance")):
                if ":" not in tag:
                    continue
                tag_fw, tag_req = tag.split(":", 1)
                if tag_fw != fw:
                    continue
                reqs.setdefault(tag_req, {"id": tag_req, "title": "(no requirement description yet)", "derived": []})
        # also pick up derived controls that reference requirements not yet listed
        result_reqs = []
        for req_id in sorted(reqs, key=_req_sort_key):
            req = reqs[req_id]
            globs = req.get("checks") or []
            matched = [
                r for r in rows
                if f"{fw}:{req_id}" in _json_list(r.get("compliance"))
                or any(fnmatch.fnmatchcase(str(r["check_id"]), pat) for pat in globs)
            ]
            states = []
            evidence = []
            for r in matched:
                state = _row_state(r, settings)
                states.append(state)
                evidence.append(
                    {
                        "agent_id": r["agent_id"],
                        "host": r.get("host") or r["agent_id"],
                        "check_id": r["check_id"],
                        "title": r["title"],
                        "result": state,
                        "severity": r.get("severity") or "medium",
                        "policy_id": r["policy_id"],
                        "policy_version": r.get("policy_version") or "",
                        "checked_at": r["checked_at"].isoformat() if r.get("checked_at") else None,
                        "evidence_text": (r.get("evidence") or "")[:400],
                    }
                )
            derived = []
            for name in req["derived"]:
                fn = DERIVED.get(name)
                derived.append(fn(store, settings) if fn else {"name": name, "status": "not_verified", "detail": "derived control not implemented yet"})
            status = _aggregate(states, derived)
            if not matched and not req["derived"]:
                status = "not_verified"
            result_reqs.append(
                {
                    "id": req["id"],
                    "title": req["title"],
                    "status": status,
                    "checks": evidence,
                    "derived": derived,
                }
            )
        summary = {"pass": 0, "fail": 0, "not_verified": 0, "not_applicable": 0}
        for req in result_reqs:
            summary[req["status"]] = summary.get(req["status"], 0) + 1
        out.append({"framework": fw, "title": spec.get("title") or fw, "requirements": result_reqs, "summary": summary})
    return out[0] if framework else {"frameworks": out}


def _req_sort_key(req_id: str):
    parts = []
    for chunk in req_id.replace("A.", "").split("."):
        parts.append((0, int(chunk)) if chunk.isdigit() else (1, chunk))
    return parts


def agent_sca_detail(store: Store, agent_id: str) -> dict:
    scan = store.query_one(
        "SELECT id, policy_id, policy_version, finished_at, score, total, passed, failed, not_applicable, passed_soft "
        "FROM sca_scans WHERE agent_id = %s ORDER BY finished_at DESC LIMIT 1",
        (agent_id,),
    )
    if not scan:
        return {"scan": None, "results": []}
    results = store.query(
        "SELECT check_id, title, result, severity, compliance, evidence, remediation FROM sca_results "
        "WHERE scan_id = %s ORDER BY check_id",
        (scan["id"],),
    )
    for r in results:
        r["compliance"] = _json_list(r.get("compliance"))
    return {"scan": scan, "results": results}


def filter_posture(post: dict, *, status: str = "", host: str = "", q: str = "") -> dict:
    """Filter a compliance posture for the page and exports.

    Filters are applied to requirement rows and their evidence rows. When a
    server or search term narrows the evidence, the requirement status is
    recomputed from the remaining evidence so a host report reflects that
    host instead of the whole fleet.
    """
    status = str(status or "").strip().lower()
    host = str(host or "").strip()
    q = str(q or "").strip().lower()
    out_reqs = []
    for req in post.get("requirements", []):
        checks = list(req.get("checks") or [])
        derived = list(req.get("derived") or [])
        if host:
            if host.lower() in ("fleet", "(fleet)"):
                checks = []
            else:
                checks = [c for c in checks if str(c.get("host") or "") == host]
                derived = []
            if not checks and not derived:
                continue
        if q:
            title_match = q in str(req.get("id") or "").lower() or q in str(req.get("title") or "").lower()
            if not title_match:
                checks = [c for c in checks if q in " ".join(str(c.get(k) or "") for k in
                         ("host", "check_id", "title", "severity", "result", "policy_id", "policy_version", "evidence_text")).lower()]
                derived = [d for d in derived if q in " ".join(str(d.get(k) or "") for k in ("name", "status", "detail")).lower()]
                if not checks and not derived:
                    continue
        new_status = _aggregate([c.get("result", "not_verified") for c in checks], derived)
        if not checks and not derived:
            new_status = "not_verified"
        if status and new_status != status:
            continue
        item = dict(req)
        item["checks"] = checks
        item["derived"] = derived
        item["status"] = new_status
        out_reqs.append(item)
    summary = {"pass": 0, "fail": 0, "not_verified": 0, "not_applicable": 0}
    for req in out_reqs:
        summary[req["status"]] = summary.get(req["status"], 0) + 1
    result = dict(post)
    result["requirements"] = out_reqs
    result["summary"] = summary
    return result


def posture_hosts(post: dict) -> list[str]:
    hosts: set[str] = set()
    has_fleet = False
    for req in post.get("requirements", []):
        for c in req.get("checks") or []:
            if c.get("host"):
                hosts.add(str(c["host"]))
        if req.get("derived"):
            has_fleet = True
    values = sorted(hosts)
    if has_fleet:
        values.append("fleet")
    return values


def evidence_rows_from_post(post: dict, framework: str) -> list[dict]:
    rows = []
    for req in post.get("requirements", []):
        if req.get("checks"):
            for chk in req["checks"]:
                rows.append({
                    "framework": framework,
                    "requirement": req["id"],
                    "requirement_title": req["title"],
                    "requirement_status": req["status"],
                    "agent_id": chk["agent_id"],
                    "host": chk["host"],
                    "check_id": chk["check_id"],
                    "check_title": chk["title"],
                    "result": chk["result"],
                    "severity": chk["severity"],
                    "policy_id": chk["policy_id"],
                    "policy_version": chk["policy_version"],
                    "checked_at": chk["checked_at"],
                    "evidence": chk["evidence_text"],
                })
        for d in req.get("derived", []):
            rows.append({
                "framework": framework,
                "requirement": req["id"],
                "requirement_title": req["title"],
                "requirement_status": req["status"],
                "agent_id": "",
                "host": "(fleet)",
                "check_id": d["name"],
                "check_title": d["name"],
                "result": d["status"],
                "severity": "",
                "policy_id": "",
                "policy_version": "",
                "checked_at": "",
                "evidence": d["detail"],
            })
    return rows


def evidence_rows(store: Store, settings: Settings, framework: str) -> list[dict]:
    """Flatten posture into CSV/JSON evidence rows with control identifiers."""
    post = posture(store, settings, framework)
    rows = []
    for req in post["requirements"]:
        if req["checks"]:
            for chk in req["checks"]:
                rows.append(
                    {
                        "framework": framework,
                        "requirement": req["id"],
                        "requirement_title": req["title"],
                        "requirement_status": req["status"],
                        "agent_id": chk["agent_id"],
                        "host": chk["host"],
                        "check_id": chk["check_id"],
                        "check_title": chk["title"],
                        "result": chk["result"],
                        "severity": chk["severity"],
                        "policy_id": chk["policy_id"],
                        "policy_version": chk["policy_version"],
                        "checked_at": chk["checked_at"],
                        "evidence": chk["evidence_text"],
                    }
                )
        for d in req["derived"]:
            rows.append(
                {
                    "framework": framework,
                    "requirement": req["id"],
                    "requirement_title": req["title"],
                    "requirement_status": req["status"],
                    "agent_id": "",
                    "host": "(fleet)",
                    "check_id": d["name"],
                    "check_title": d["name"],
                    "result": d["status"],
                    "severity": "",
                    "policy_id": "",
                    "policy_version": "",
                    "checked_at": "",
                    "evidence": d["detail"],
                }
            )
    return rows


def evidence_csv(rows: list[dict]) -> str:
    if not rows:
        return ""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    # agent-supplied text must not run as a formula when the auditor opens this in Excel
    writer.writerows(
        {k: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v for k, v in r.items()}
        for r in rows
    )
    return buf.getvalue()
