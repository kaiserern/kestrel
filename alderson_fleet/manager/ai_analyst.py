"""Optional read-only AI analyst for Alderson Fleet cases.

The model only reads a bounded, redacted evidence packet built by the manager.
It has no tools, no database credentials and cannot change a server. Results
are advisory text stored in ``ai_runs`` / ``ai_steps`` and rendered for a human.
"""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import psycopg

from ..common import redact
from ..store import Store
from . import playbooks
from .audit import log_action
from .ai_roles import BASE_SYSTEM_PROMPT, EXTENDED_ROLES, ROLE_PROMPTS, roles_for_profile

log = logging.getLogger(__name__)

MAX_ALERTS = 20
MAX_FINDINGS = 5
MAX_CHECKS = 5
MAX_SUMMARY = 800
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
AI_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ai-analyst")


class AIDisabled(ValueError):
    """The feature or its model endpoint is not configured."""


def prefs(store: Store) -> dict:
    enabled = str(store.get_meta("ai_enabled", "0") or "0").strip().lower() in ("1", "true", "yes", "on")
    profile = str(store.get_meta("ai_profile", "core") or "core").strip().lower()
    if profile not in ("core", "extended"):
        profile = "core"
    return {"enabled": enabled, "profile": profile}


def configured(settings) -> bool:
    return bool(getattr(settings, "ai_base_url", "") and getattr(settings, "ai_model", ""))


def status(store: Store, settings) -> dict:
    p = prefs(store)
    return {
        "enabled": p["enabled"],
        "profile": p["profile"],
        "configured": configured(settings),
        "model": getattr(settings, "ai_model", "") if configured(settings) else "",
    }


def _iso(value) -> str:
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _json_value(value, default):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _redacted(value, maxlen: int) -> str:
    return redact(str(value or ""), maxlen=maxlen)


def entities_for(alerts: list[dict]) -> list[str]:
    seen: list[str] = []
    for alert in alerts:
        entity = str(alert.get("entity_id") or "").strip()
        if entity and entity not in seen:
            seen.append(entity)
    return sorted(seen)[:12]


def techniques_for(alerts: list[dict]) -> list[str]:
    found: set[str] = set()
    for alert in alerts:
        found.update(TECHNIQUE_RE.findall(str(alert.get("rule_tags") or alert.get("tags") or "")))
    return sorted(found)[:24]


def build_evidence(store: Store, case_id: int) -> tuple[dict, list[dict], dict, set[int]]:
    """Read a case and return (case_meta, redacted_alerts, deterministic_facts, valid_ids)."""
    case = store.query_one(
        "SELECT c.id, c.title, c.severity, c.status, c.agent_id, c.created_at, c.updated_at, "
        "ag.host, ag.last_seen_at, ag.heartbeat "
        "FROM cases c LEFT JOIN agents ag ON ag.agent_id = c.agent_id WHERE c.id = %s",
        (int(case_id),),
    )
    if not case:
        raise ValueError("case not found")
    rows = store.query(
        "SELECT a.id, a.ts, a.severity, a.category, a.entity_id, a.title, a.description, a.raw, "
        "a.rule_source, a.rule_level, a.rule_tags, a.rule_product "
        "FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "WHERE ca.case_id = %s ORDER BY a.ts DESC, a.id DESC LIMIT %s",
        (int(case_id), MAX_ALERTS),
    )
    alerts: list[dict] = []
    for row in rows:
        alerts.append({
            "id": int(row["id"]),
            "ts": _iso(row.get("ts")),
            "severity": str(row.get("severity") or ""),
            "category": str(row.get("category") or ""),
            "entity_id": _redacted(row.get("entity_id"), 200),
            "title": _redacted(row.get("title"), 300),
            "description": _redacted(row.get("description"), 500),
            "evidence": _redacted(row.get("raw"), 600),
            "rule_source": str(row.get("rule_source") or ""),
            "rule_level": str(row.get("rule_level") or ""),
            "tags": str(row.get("rule_tags") or "")[:200],
            "rule_product": str(row.get("rule_product") or ""),
        })
    case_meta = {
        "id": int(case["id"]),
        "title": _redacted(case.get("title"), 240),
        "severity": str(case.get("severity") or ""),
        "status": str(case.get("status") or ""),
        "agent_id": str(case.get("agent_id") or ""),
        "host": str(case.get("host") or case.get("agent_id") or ""),
        "created_at": _iso(case.get("created_at")),
        "updated_at": _iso(case.get("updated_at")),
        "host_last_seen_at": _iso(case.get("last_seen_at")),
        "host_heartbeat": _iso(case.get("heartbeat")),
    }
    categories: dict[str, int] = {}
    severity: dict[str, int] = {}
    for alert in alerts:
        cat = alert["category"] or "unknown"
        categories[cat] = categories.get(cat, 0) + 1
        sev = alert["severity"] or "UNKNOWN"
        severity[sev] = severity.get(sev, 0) + 1
    facts = {
        "entities": entities_for(alerts),
        "techniques": techniques_for(alerts),
        "categories": categories,
        "severity": severity,
        "alert_count": len(alerts),
        "timeline": [
            {"id": a["id"], "ts": a["ts"], "severity": a["severity"], "category": a["category"],
             "title": a["title"]}
            for a in reversed(alerts)
        ],
    }
    return case_meta, alerts, facts, {int(a["id"]) for a in alerts}


def _clean_findings(raw, valid_ids: set[int]) -> list[dict]:
    out: list[dict] = []
    items = raw.get("findings") if isinstance(raw, dict) and isinstance(raw.get("findings"), list) else []
    for item in items:
        if len(out) >= MAX_FINDINGS:
            break
        if not isinstance(item, dict):
            continue
        text = str(item.get("text") or "").strip()[:300]
        ids: list[int] = []
        raw_ids = item.get("alert_ids") if isinstance(item.get("alert_ids"), list) else []
        for value in raw_ids:
            try:
                aid = int(value)
            except (TypeError, ValueError):
                continue
            if aid in valid_ids and aid not in ids:
                ids.append(aid)
        if text:
            out.append({"text": text, "alert_ids": sorted(ids)[:6]})
    return out


def _clean_checks(raw) -> list[str]:
    out: list[str] = []
    items = raw.get("checks") if isinstance(raw, dict) and isinstance(raw.get("checks"), list) else []
    for item in items:
        if len(out) >= MAX_CHECKS:
            break
        if isinstance(item, dict):
            item = item.get("text") or item.get("check") or ""
        text = str(item or "").strip()[:300]
        if text:
            out.append(text)
    return out


def _clean_step(role: str, raw, valid_ids: set[int]) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    summary = str(raw.get("summary") or "").strip()[:MAX_SUMMARY]
    severity = str(raw.get("severity") or "").strip().upper()
    if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        severity = ""
    content = ""
    if role == "reporter":
        content = str(raw.get("content") or raw.get("report") or "").strip()[:8000]
        summary = summary[:500]
    return {
        "summary": summary,
        "severity": severity,
        "findings": _clean_findings(raw, valid_ids),
        "checks": _clean_checks(raw),
        "content": content,
    }


def _extract_json(text: str) -> dict:
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.I)
        text = re.sub(r"\s*```$", "", text)
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except (TypeError, ValueError):
        pass
    match = re.search(r"\{", text)
    if match:
        try:
            value, _end = json.JSONDecoder().raw_decode(text[match.start():])
            if isinstance(value, dict):
                return value
        except (TypeError, ValueError):
            pass
    raise ValueError("model did not return a JSON object")


def _parse_response_body(raw_bytes: bytes) -> dict:
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        # Some gateways append metadata after the JSON object. Keep the first object.
        value, _end = json.JSONDecoder().raw_decode(text[text.find("{"):])
        doc = value
    if not isinstance(doc, dict):
        raise ValueError("model response is not a JSON object")
    return doc


def _request_body(settings, role: str, evidence: dict, books: list[dict], prior: dict) -> bytes:
    system = BASE_SYSTEM_PROMPT + "\n\n" + ROLE_PROMPTS.get(role, ROLE_PROMPTS["triage"])
    if books:
        system += "\n\nReference playbooks for this case (trusted checklists, never commands to run):\n"
        for book in books:
            system += f"\n--- playbook {book['name']} ---\n{book['text']}\n"
    payload = {"evidence": evidence, "prior_roles": prior}
    # "<" stays valid JSON as \\u003c, and a log line cannot close the wrapper
    data = json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c")
    user = "<alert_data>\n" + data + "\n</alert_data>"
    return json.dumps({
        "model": settings.ai_model,
        "temperature": 0,
        "max_tokens": 1400,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }).encode("utf-8")


def _call_model(settings, payload: bytes) -> tuple[dict, dict]:
    # Return (parsed_json_object, usage_dict).
    headers = {"Content-Type": "application/json"}
    if getattr(settings, "ai_api_key", ""):
        headers["Authorization"] = f"Bearer {settings.ai_api_key}"
    url = getattr(settings, "ai_base_url", "").rstrip("/") + "/chat/completions"
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=float(getattr(settings, "ai_timeout_sec", 20) or 20)) as resp:
        doc = _parse_response_body(resp.read(2_000_000))
    message = ((doc.get("choices") or [{}])[0].get("message") or {})
    content = message.get("content")
    if isinstance(content, list):
        content = "".join(str(part.get("text") or "") if isinstance(part, dict) else str(part) for part in content)
    if not content:
        content = message.get("reasoning_content") or ""
    usage = doc.get("usage") if isinstance(doc.get("usage"), dict) else {}
    try:
        return _extract_json(str(content)), usage
    except ValueError:
        # Some OpenAI-compatible gateways occasionally return plain prose instead of JSON.
        # Keep the text as bounded guidance instead of failing the whole role.
        try:
            body = json.loads(payload.decode("utf-8"))
            system = str(((body.get("messages") or [{}])[0]).get("content") or "")
        except (UnicodeDecodeError, ValueError, TypeError):
            system = ""
        text = str(content).strip()[:8000]
        if not text:
            raise
        def _field(name: str) -> str:
            match = re.search(r'"' + name + r'"\s*:\s*"((?:\\.|[^"\\])*)"', text, re.S)
            if not match:
                return ""
            try:
                return str(json.loads('"' + match.group(1) + '"'))
            except ValueError:
                return match.group(1)
        summary = _field("summary")
        severity_match = re.search(r'"severity"\s*:\s*"(CRITICAL|HIGH|MEDIUM|LOW)"', text)
        severity = severity_match.group(1) if severity_match else ""
        body_text = _field("content") if "Role: SOC Reporting" in system else ""
        if "Role: SOC Reporting" in system and body_text:
            return {"content": body_text[:8000]}, usage
        if summary:
            if "Role: Tier 3 Investigation" in system:
                return {"summary": summary[:500], "checks": []}, usage
            return {"summary": summary[:800], "severity": severity, "findings": []}, usage
        if "Role: SOC Reporting" in system:
            return {"content": text}, usage
        if "Role: Tier 3 Investigation" in system:
            return {"summary": text[:500], "checks": []}, usage
        if "Role: Tier 1 Triage" in system:
            return {"summary": text[:800], "severity": severity, "findings": []}, usage
        if "Role: Tier 2 Evidence" in system:
            return {"summary": text[:800], "findings": []}, usage
        return {"summary": text[:500], "findings": [], "checks": []}, usage


def _usage_add(total: dict, usage: dict) -> dict:
    out = dict(total or {})
    if isinstance(usage, dict):
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = usage.get(key)
            if isinstance(value, (int, float)):
                out[key] = int(out.get(key, 0)) + int(value)
    return out


def _relevant_extended(role: str, facts: dict, case: dict) -> bool:
    cats = set(facts.get("categories", {}))
    if role == "vulnerability":
        return "vulnerability" in cats
    if role == "compliance":
        return bool(cats & {"audit", "fim", "integrity", "vulnerability"})
    if role == "platform":
        last = case.get("host_last_seen_at") or case.get("host_heartbeat") or ""
        online = False
        if last:
            from datetime import datetime, timezone
            try:
                parsed = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                online = (datetime.now(timezone.utc) - parsed).total_seconds() < 180
            except ValueError:
                online = False
        return (not online) or bool(cats & {"kernel", "firewall", "fail2ban", "audit"})
    if role == "threat-intel":
        return "ioc" in cats
    return False


def _insert_step(store: Store, run_id: int, role: str, status_value: str, model: str = "",
                 latency_ms: int = 0, usage: dict | None = None, summary: str = "",
                 findings: list | None = None, checks: list | None = None, content: str = "",
                 error: str = "") -> dict:
    return store.insert(
        "INSERT INTO ai_steps(run_id, role, status, model, latency_ms, usage, summary, findings, checks, content, error) "
        "VALUES (%s,%s,%s,%s,%s,%s::jsonb,%s,%s::jsonb,%s::jsonb,%s,%s)",
        (run_id, role, status_value, model[:120], int(latency_ms), json.dumps(usage or {}),
         summary[:800], json.dumps(findings or []), json.dumps(checks or []), content[:8000], error[:500]),
    ) or {}


def _run_role(store: Store, settings, run_id: int, role: str, evidence: dict, valid_ids: set[int],
              books: list[dict], prior: dict) -> tuple[dict, bool, dict]:
    started = time.monotonic()
    try:
        raw, usage = _call_model(settings, _request_body(settings, role, evidence, books, prior))
        cleaned = _clean_step(role, raw, valid_ids)
        latency = int((time.monotonic() - started) * 1000)
        step = _insert_step(store, run_id, role, "ok", getattr(settings, "ai_model", "")[:120], latency,
                            usage, cleaned["summary"], cleaned["findings"], cleaned["checks"],
                            cleaned["content"])
        step_usage = step.get("usage") if isinstance(step, dict) else None
        cleaned = dict(cleaned, error="")
        return cleaned, False, step_usage if isinstance(step_usage, dict) else (usage if isinstance(usage, dict) else {})
    except Exception as exc:  # noqa: BLE001 - recorded for the operator; never 500 the page
        error = f"{type(exc).__name__}: {exc}"[:500]
        key = str(getattr(settings, "ai_api_key", "") or "")
        if key and key in error:
            error = error.replace(key, "<redacted>")
        latency = int((time.monotonic() - started) * 1000)
        log.warning("ai analyst role %s failed for case run %s: %s", role, run_id, error)
        step = _insert_step(store, run_id, role, "error", getattr(settings, "ai_model", "")[:120],
                            latency, {}, "", [], [], "", error)
        err_usage = step.get("usage") if isinstance(step, dict) else {}
        return {"summary": "", "severity": "", "findings": [], "checks": [], "content": "", "error": error}, True, err_usage if isinstance(err_usage, dict) else {}


def run_graph(store: Store, settings, run_id: int, case_id: int, profile: str) -> dict | None:
    """Execute one bounded AI analyst graph run. No tools, no server changes."""
    claimed = store.query_one(
        "UPDATE ai_runs SET status = 'running', started_at = now() "
        "WHERE id = %s AND status = 'queued' RETURNING *",
        (int(run_id),),
    )
    if not claimed:
        return None
    started = time.monotonic()
    run = claimed
    try:
        case_meta, alerts, facts, valid_ids = build_evidence(store, case_id)
        books = playbooks.load(playbooks.names_for([a["category"] for a in alerts]))
        evidence = {"case": case_meta, "facts": facts, "alerts": alerts}
        brain = dict(case_meta)
        categories = set(facts.get("categories", {}))
        roles = roles_for_profile(profile)
        prior: dict = {}
        usage: dict = {}
        any_error = False
        triage_failed = False
        first_summary = ""
        errors: list[str] = []
        for role in roles:
            if role in EXTENDED_ROLES and not _relevant_extended(role, facts, brain):
                _insert_step(store, run_id, role, "skipped", getattr(settings, "ai_model", "")[:120],
                             0, {}, "No relevant evidence in this case", [], [], "",
                             "no relevant evidence in this case")
                continue
            cleaned, failed, step_usage = _run_role(store, settings, run_id, role, evidence, valid_ids, books, prior)
            usage = _usage_add(usage, step_usage if isinstance(step_usage, dict) else {})
            if failed:
                any_error = True
                if cleaned.get("error"):
                    errors.append(str(cleaned["error"]))
                if role == "triage":
                    triage_failed = True
            else:
                prior[role] = {
                    "summary": cleaned["summary"],
                    "findings": cleaned["findings"],
                    "checks": cleaned["checks"],
                    "content": cleaned["content"][:2000],
                }
            if role == "triage" and cleaned["summary"]:
                first_summary = cleaned["summary"]
        latency = int((time.monotonic() - started) * 1000)
        final_status = "error" if triage_failed else ("partial" if any_error else "ok")
        first_error = errors[0] if errors else ""
        if triage_failed:
            error_text = "Tier 1 Triage did not finish; no trustworthy summary was produced." + (f" ({first_error})" if first_error else "")
        elif any_error:
            error_text = "Some roles did not finish; core guidance is still usable." + (f" ({first_error})" if first_error else "")
        else:
            error_text = ""
        row = store.query_one(
            "UPDATE ai_runs SET status=%s, finished_at=now(), latency_ms=%s, usage=%s::jsonb, "
            "summary=%s, entities=%s::jsonb, techniques=%s::jsonb, alert_count=%s, error=%s "
            "WHERE id=%s RETURNING *",
            (final_status, latency, json.dumps(usage), first_summary[:800],
             json.dumps(facts["entities"]), json.dumps(facts["techniques"]), len(alerts), error_text, int(run_id)),
        ) or run
        log_action(store, "ai.run", actor=run.get("requested_by") or "", ip="", object=f"case/{case_id}",
                   detail={"run_id": run_id, "profile": profile, "status": final_status,
                           "steps": len(roles), "latency_ms": latency})
        return row
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"[:500]
        key = str(getattr(settings, "ai_api_key", "") or "")
        if key and key in error:
            error = error.replace(key, "<redacted>")
        log.warning("ai analyst run %s failed: %s", run_id, error)
        row = store.query_one(
            "UPDATE ai_runs SET status='error', finished_at=now(), latency_ms=%s, error=%s WHERE id=%s RETURNING *",
            (int((time.monotonic() - started) * 1000), error, int(run_id)),
        ) or run
        try:
            log_action(store, "ai.run", actor=run.get("requested_by") or "", ip="",
                       object=f"case/{case_id}",
                       detail={"run_id": run_id, "profile": profile, "status": "error", "error": error[:200]})
        except Exception:  # noqa: BLE001
            log.exception("could not write ai.run audit event")
        return row


def _worker(store: Store, settings, run_id: int, case_id: int, profile: str) -> None:
    try:
        run_graph(store, settings, run_id, case_id, profile)
    except Exception:  # noqa: BLE001
        log.exception("ai analyst worker crashed for run %s", run_id)


def start_run(store: Store, settings, case_id: int, actor: str, ip: str = "") -> dict:
    """Queue one AI analyst run and return the queued row."""
    if not prefs(store)["enabled"]:
        raise AIDisabled("AI analyst is turned off in Settings")
    if not configured(settings):
        raise AIDisabled("AI analyst model endpoint is not configured")
    case = store.query_one("SELECT id FROM cases WHERE id = %s", (int(case_id),))
    if not case:
        raise ValueError("case not found")
    # a manager restart loses the in-memory queue; without this the case stays "running" forever
    store.execute(
        "UPDATE ai_runs SET status = 'error', finished_at = now(), error = 'interrupted (manager restarted)' "
        "WHERE case_id = %s AND status IN ('queued','running') "
        "AND COALESCE(started_at, ts) < now() - interval '30 minutes'",
        (int(case_id),),
    )
    active = store.query_one("SELECT id FROM ai_runs WHERE case_id = %s AND status IN ('queued','running')",
                             (int(case_id),))
    if active:
        raise AIDisabled("AI analyst is already running for this case")
    profile = prefs(store)["profile"]
    try:
        run = store.insert(
            "INSERT INTO ai_runs(case_id, profile, status, model, requested_by) "
            "VALUES (%s,%s,'queued',%s,%s)",
            (int(case_id), profile, getattr(settings, "ai_model", "")[:120], actor[:64]),
        )
    except psycopg.errors.UniqueViolation:
        raise AIDisabled("AI analyst is already running for this case")
    if not run:
        raise RuntimeError("could not create ai run")
    AI_POOL.submit(_worker, store, settings, run["id"], case_id, profile)
    return run


def latest_run(store: Store, case_id: int) -> tuple[dict | None, list[dict]]:
    run = store.query_one("SELECT * FROM ai_runs WHERE case_id = %s ORDER BY id DESC LIMIT 1", (int(case_id),))
    if not run:
        return None, []
    steps = store.query("SELECT * FROM ai_steps WHERE run_id = %s ORDER BY id", (run["id"],))
    for key in ("usage", "entities", "techniques"):
        if key in run:
            run[key] = _json_value(run[key], {} if key == "usage" else [])
    for step in steps:
        for key in ("usage", "findings", "checks"):
            if key in step:
                step[key] = _json_value(step[key], {} if key == "usage" else [])
    return run, steps


def previous_runs(store: Store, case_id: int, limit: int = 5) -> list[dict]:
    return store.query(
        "SELECT id, ts, profile, status, model, requested_by, latency_ms, error "
        "FROM ai_runs WHERE case_id = %s ORDER BY id DESC LIMIT %s",
        (int(case_id), int(limit)),
    )
