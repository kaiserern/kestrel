"""FastAPI application: agent API, operator UI, compliance views."""
from __future__ import annotations

import csv
import gzip
import io
import json
from datetime import timedelta
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

from ..config import Settings
from ..store import Store, get_store, utcnow
from ..version import __version__
from . import agents as agent_svc
from . import compliance as compliance_svc
from . import maintenance, reports, security
from .audit import log_action
from .ingest import ingest_events
from .scoring import Sidecar
from .security import ROLES

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "templates"
STATIC_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "static"
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}


def role_at_least(user: dict | None, role: str) -> bool:
    return bool(user) and ROLE_RANK.get(user["role"], -1) >= ROLE_RANK.get(role, 99)


def create_app(settings: Settings | None = None, store: Store | None = None, sidecar: Sidecar | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = store or get_store()
    sidecar = sidecar or Sidecar(settings.sidecar_url, tenant=settings.tenant)
    agent_svc.ensure_default_group(store)

    app = FastAPI(title="Alderson Fleet", version=__version__, docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.store = store
    app.state.sidecar = sidecar
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    def _fmt_ts(value):
        if value is None:
            return "-"
        if hasattr(value, "strftime"):
            return value.strftime("%Y-%m-%d %H:%M UTC")
        return str(value)

    def _fmt_ago(value):
        if value is None:
            return ""
        try:
            delta = (utcnow() - value).total_seconds()
        except Exception:  # noqa: BLE001
            return str(value)
        if delta < 60:
            return f"{int(delta)}s lalu"
        if delta < 3600:
            return f"{int(delta / 60)}m lalu"
        if delta < 86400:
            return f"{int(delta / 3600)}j lalu"
        return f"{int(delta / 86400)}h lalu"

    templates.env.filters["ts"] = _fmt_ts
    templates.env.filters["ago"] = _fmt_ago
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # ------------------------------------------------------------------ auth helpers
    def current_user(request: Request) -> dict | None:
        raw = request.cookies.get(settings.session_cookie)
        return security.get_session(store, raw)

    def require_page_user(request: Request) -> dict:
        user = current_user(request)
        if not user:
            raise HTTPException(status_code=303, headers={"Location": "/login"})
        return user

    def require_role(user: dict, role: str) -> None:
        if not role_at_least(user, role):
            raise HTTPException(status_code=403, detail="role tidak cukup")

    def check_csrf(request: Request, user: dict, token: str) -> None:
        if not token or not security.hmac.compare_digest(token, user["csrf_token"]):
            raise HTTPException(status_code=403, detail="CSRF token tidak valid")

    def agent_auth(
        x_agent_id: Annotated[str, Header(alias="X-Agent-Id")],
        x_agent_secret: Annotated[str, Header(alias="X-Agent-Secret")],
    ) -> dict:
        agent = agent_svc.authenticate(store, x_agent_id, x_agent_secret)
        if not agent:
            raise HTTPException(status_code=401, detail="agent tidak terautentikasi")
        return agent

    def client_ip(request: Request) -> str:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else ""

    # ------------------------------------------------------------------ agent API
    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "service": "alderson-fleet-manager", "version": __version__, "time": utcnow().isoformat()}

    @app.get("/readyz")
    def readyz():
        try:
            store.scalar("SELECT 1")
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"status": "error", "db": str(exc)[:200]}, status_code=503)
        sc = sidecar.health()
        return JSONResponse({"status": "ok", "db": "ok", "sidecar": sc.get("status"), "sidecar_detail": sc})

    @app.post("/v1/enroll")
    def enroll(payload: dict, request: Request):
        try:
            out = agent_svc.enroll(store, payload, settings, ip=client_ip(request))
        except (ValueError, PermissionError) as exc:
            raise HTTPException(status_code=403 if isinstance(exc, PermissionError) else 400, detail=str(exc))
        return out

    @app.post("/v1/heartbeat")
    def heartbeat(payload: dict, agent: dict = Depends(agent_auth)):
        return agent_svc.heartbeat(store, agent["agent_id"], payload)

    @app.get("/v1/config")
    def agent_config(agent: dict = Depends(agent_auth)):
        store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent["agent_id"],))
        return agent_svc.group_config(store, agent["agent_id"])

    @app.get("/v1/tasks")
    def agent_tasks(agent: dict = Depends(agent_auth)):
        store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent["agent_id"],))
        return {"tasks": agent_svc.pending_tasks(store, agent["agent_id"])}

    @app.post("/v1/tasks/{task_id}/result")
    def agent_task_result(task_id: int, payload: dict, agent: dict = Depends(agent_auth)):
        ok = agent_svc.finish_task(store, agent["agent_id"], task_id, str(payload.get("status") or "failed"), payload.get("result"))
        store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent["agent_id"],))
        if payload.get("type") == "active_response":
            store.execute(
                "UPDATE response_actions SET status = %s, detail = %s WHERE id = %s",
                (
                    "executed" if payload.get("status") == "done" else "failed",
                    json.dumps(payload.get("result") or {})[:2000],
                    int((payload.get("result") or {}).get("response_action_id") or 0),
                ),
            )
        return {"ok": ok}

    async def _read_json(request: Request) -> dict:
        body = await request.body()
        if request.headers.get("content-encoding", "") == "gzip":
            body = gzip.decompress(body)
        if len(body) > 8 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="body terlalu besar")
        try:
            return json.loads(body.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=f"json tidak valid: {exc}")

    @app.post("/v1/ingest")
    async def ingest_route(request: Request, agent: dict = Depends(agent_auth)):
        payload = await _read_json(request)
        events = payload.get("events") or []
        if not isinstance(events, list):
            raise HTTPException(status_code=400, detail="events harus list")
        return ingest_events(store, settings, sidecar, agent["agent_id"], events)

    @app.post("/v1/report/{kind}")
    async def report_route(kind: str, request: Request, agent: dict = Depends(agent_auth)):
        payload = await _read_json(request)
        aid = agent["agent_id"]
        try:
            if kind == "sca":
                return reports.report_sca(store, settings, aid, payload)
            if kind == "fim_baseline":
                return reports.report_fim_baseline(store, settings, aid, payload)
            if kind == "fim_changes":
                return reports.report_fim_changes(store, settings, aid, payload)
            if kind == "inventory":
                return reports.report_inventory(store, aid, payload)
            if kind == "vulns":
                return reports.report_vulns(store, settings, aid, payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        raise HTTPException(status_code=404, detail="jenis laporan tidak dikenal")

    # ------------------------------------------------------------------ operator auth
    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/fleet"):
        pre = security.token(16)
        resp = templates.TemplateResponse(request, "login.html", {"error": "", "next": next, "precsrf": pre})
        resp.set_cookie("alfleet_precsrf", pre, max_age=600, httponly=True, samesite="lax")
        return resp

    @app.post("/login")
    def login_submit(request: Request, username: str = Form(...), password: str = Form(...), precsrf: str = Form(""),
                     next: str = Form("/fleet")):
        cookie_pre = request.cookies.get("alfleet_precsrf", "")
        if not cookie_pre or not security.hmac.compare_digest(cookie_pre, precsrf):
            return RedirectResponse("/login?e=csrf", status_code=303)
        row = store.query_one("SELECT id, username, password_hash, role, disabled FROM users WHERE username = %s", (username,))
        if not row or row["disabled"] or not security.verify_password(password, row["password_hash"]):
            log_action(store, "login.failed", actor=username, ip=client_ip(request), object="session")
            return RedirectResponse("/login?e=1", status_code=303)
        raw, _csrf = security.create_session(store, row["id"], ip=client_ip(request), user_agent=request.headers.get("user-agent", ""))
        store.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (row["id"],))
        log_action(store, "login.ok", actor=username, ip=client_ip(request), object="session", detail={"role": row["role"]})
        target = next if next.startswith("/") and not next.startswith("//") else "/fleet"
        resp = RedirectResponse(target, status_code=303)
        resp.set_cookie(settings.session_cookie, raw, max_age=43200, httponly=True, samesite="lax", secure=settings.cookie_secure)
        return resp

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        user = current_user(request)
        if user:
            check_csrf(request, user, csrf)
            security.delete_session(store, request.cookies.get(settings.session_cookie))
            log_action(store, "logout", actor=user["username"], ip=client_ip(request), object="session")
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(settings.session_cookie)
        return resp

    # ------------------------------------------------------------------ pages
    def page(request: Request, name: str, ctx: dict, status_code: int = 200) -> HTMLResponse:
        user = require_page_user(request)
        base = {
            "user": user,
            "csrf": user["csrf_token"],
            "settings": settings,
            "version": __version__,
            "notice": request.query_params.get("notice", ""),
            "error": request.query_params.get("error", ""),
            "path": request.url.path,
        }
        base.update(ctx)
        return templates.TemplateResponse(request, name, base, status_code=status_code)

    @app.get("/", response_class=HTMLResponse)
    def root(request: Request):
        user = current_user(request)
        if not user:
            return RedirectResponse("/login", status_code=303)
        return RedirectResponse("/fleet", status_code=303)

    def _fleet_rows() -> list[dict]:
        inv = agent_svc.agent_inventory(store, settings)
        counts = {
            r["agent_id"]: r
            for r in store.query(
                "SELECT agent_id, count(*) FILTER (WHERE status = 'new') AS new_alerts, "
                "count(*) FILTER (WHERE ts > now() - interval '24 hours') AS alerts_24h FROM alerts GROUP BY agent_id"
            )
        }
        scans = {
            r["agent_id"]: r
            for r in store.query(
                "SELECT DISTINCT ON (agent_id) agent_id, score, finished_at FROM sca_scans "
                "ORDER BY agent_id, finished_at DESC"
            )
        }
        vulns = {
            r["agent_id"]: r
            for r in store.query(
                "SELECT agent_id, count(*) FILTER (WHERE resolved_at IS NULL) AS open, "
                "count(*) FILTER (WHERE resolved_at IS NULL AND severity IN ('CRITICAL','HIGH')) AS critical_high "
                "FROM vulns GROUP BY agent_id"
            )
        }
        fim = {
            r["agent_id"]: r
            for r in store.query("SELECT agent_id, max(ts) AS last_change FROM fim_changes GROUP BY agent_id")
        }
        for row in inv:
            aid = row["agent_id"]
            row["alerts_new"] = int((counts.get(aid) or {}).get("new_alerts") or 0)
            row["alerts_24h"] = int((counts.get(aid) or {}).get("alerts_24h") or 0)
            row["sca_score"] = (scans.get(aid) or {}).get("score")
            row["sca_at"] = (scans.get(aid) or {}).get("finished_at")
            row["vulns_open"] = int((vulns.get(aid) or {}).get("open") or 0)
            row["vulns_critical_high"] = int((vulns.get(aid) or {}).get("critical_high") or 0)
            row["fim_last"] = (fim.get(aid) or {}).get("last_change")
        return inv

    @app.get("/fleet", response_class=HTMLResponse)
    def fleet_page(request: Request):
        user = require_page_user(request)
        rows = _fleet_rows()
        summary = {
            "total": len(rows),
            "online": sum(1 for r in rows if r["derived_status"] == "online"),
            "offline": sum(1 for r in rows if r["derived_status"] == "offline"),
            "alerts_new": sum(r["alerts_new"] for r in rows),
            "alerts_24h": sum(r["alerts_24h"] for r in rows),
            "vulns_open": sum(r["vulns_open"] for r in rows),
            "vulns_critical_high": sum(r["vulns_critical_high"] for r in rows),
        }
        rollup = store.query(
            "SELECT surface, count(*) AS n FROM alerts WHERE ts > now() - interval '24 hours' GROUP BY surface "
            "ORDER BY n DESC LIMIT 8"
        )
        return page(request, "fleet.html", {"agents": rows, "summary": summary, "rollup": rollup})

    @app.get("/hosts/{agent_id}", response_class=HTMLResponse)
    def host_page(request: Request, agent_id: str):
        row = next((r for r in _fleet_rows() if r["agent_id"] == agent_id), None)
        if not row:
            raise HTTPException(status_code=404, detail="host tidak ditemukan")
        cfg = agent_svc.group_config(store, agent_id)
        sca = compliance_svc.agent_sca_detail(store, agent_id)
        alerts = store.query(
            "SELECT id, ts, severity, title, status, case_id, tier FROM alerts WHERE agent_id = %s ORDER BY ts DESC LIMIT 30",
            (agent_id,),
        )
        fim = store.query(
            "SELECT ts, path, change, sha256, old_sha256 FROM fim_changes WHERE agent_id = %s ORDER BY ts DESC LIMIT 40",
            (agent_id,),
        )
        vulns = store.query(
            "SELECT cve_id, package, installed_version, fixed_version, severity, cvss, detected_at FROM vulns "
            "WHERE agent_id = %s AND resolved_at IS NULL ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 "
            "WHEN 'MEDIUM' THEN 2 ELSE 3 END, detected_at DESC LIMIT 60",
            (agent_id,),
        )
        vuln_count = store.scalar("SELECT count(*) FROM vulns WHERE agent_id = %s AND resolved_at IS NULL", (agent_id,))
        pkg_count = store.scalar("SELECT count(*) FROM inventory WHERE agent_id = %s", (agent_id,))
        tasks = store.query(
            "SELECT id, type, status, created_at, finished_at FROM agent_tasks WHERE agent_id = %s ORDER BY id DESC LIMIT 15",
            (agent_id,),
        )
        fim_count = store.scalar("SELECT count(*) FROM fim_baseline WHERE agent_id = %s", (agent_id,))
        return page(
            request,
            "host.html",
            {
                "host": row,
                "cfg": cfg,
                "sca": sca,
                "alerts": alerts,
                "fim": fim,
                "vulns": vulns,
                "vuln_count": int(vuln_count or 0),
                "pkg_count": int(pkg_count or 0),
                "fim_count": int(fim_count or 0),
                "tasks": tasks,
            },
        )

    @app.get("/alerts", response_class=HTMLResponse)
    def alerts_page(request: Request, status: str = "", severity: str = "", category: str = "", agent: str = "",
                    q: str = "", page_no: int = 1):
        user = require_page_user(request)
        where, params = [], []
        if status:
            where.append("status = %s"); params.append(status)
        if severity:
            where.append("severity = %s"); params.append(severity)
        if category:
            where.append("category = %s"); params.append(category)
        if agent:
            where.append("agent_id = %s"); params.append(agent)
        if q:
            where.append("(title ILIKE %s OR raw ILIKE %s OR entity_id ILIKE %s)"); params += [f"%{q}%"] * 3
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        per_page = 60
        total = int(store.scalar(f"SELECT count(*) FROM alerts {clause}", tuple(params)) or 0)
        rows = store.query(
            f"SELECT id, ts, agent_id, severity, title, status, category, entity_id, tier, case_id "
            f"FROM alerts {clause} ORDER BY ts DESC LIMIT {per_page} OFFSET {(max(page_no, 1) - 1) * per_page}",
            tuple(params),
        )
        cats = store.query("SELECT DISTINCT category FROM alerts ORDER BY category")
        agents = store.query("SELECT agent_id, host FROM agents ORDER BY host")
        pages = max((total + per_page - 1) // per_page, 1)
        return page(
            request,
            "alerts.html",
            {"alerts": rows, "total": total, "page_no": page_no, "pages": pages, "cats": cats, "agents": agents,
             "filters": {"status": status, "severity": severity, "category": category, "agent": agent, "q": q}},
        )

    @app.post("/alerts/{alert_id}/action")
    def alert_action(request: Request, alert_id: int, action: str = Form(...), csrf: str = Form(""),
                     snooze_minutes: int = Form(60), note: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "analyst")
        row = store.query_one("SELECT id, status, agent_id, case_id FROM alerts WHERE id = %s", (alert_id,))
        if not row:
            raise HTTPException(status_code=404, detail="alert tidak ditemukan")
        mapping = {
            "ack": ("acked", "ack_at = now(), ack_by = %s"),
            "false_positive": ("false_positive", "ack_at = coalesce(ack_at, now()), ack_by = %s"),
            "snooze": ("snoozed", "snooze_until = now() + %s * interval '1 minute'"),
            "resolve": ("resolved", "resolved_at = now(), resolved_by = %s"),
            "reopen": ("new", "resolved_at = NULL, resolved_by = %s"),
        }
        if action not in mapping:
            raise HTTPException(status_code=400, detail="aksi tidak dikenal")
        new_status, expr = mapping[action]
        if action == "snooze":
            store.execute(
                f"UPDATE alerts SET status = %s, {expr}, ack_by = %s WHERE id = %s",
                (new_status, snooze_minutes, user["username"], alert_id),
            )
        else:
            store.execute(
                f"UPDATE alerts SET status = %s, {expr} WHERE id = %s",
                (new_status, user["username"], alert_id),
            )
        if note.strip():
            store.execute("UPDATE alerts SET notes = notes || %s WHERE id = %s", ("\n" + note.strip(), alert_id))
        if action == "false_positive" and row["case_id"]:
            store.execute(
                "UPDATE cases SET alert_count = GREATEST(alert_count - 1, 0), updated_at = now() WHERE id = %s",
                (row["case_id"],),
            )
        log_action(store, f"alert.{action}", actor=user["username"], ip=client_ip(request), object=str(alert_id),
                   detail={"from": row["status"], "to": new_status})
        return RedirectResponse(request.headers.get("referer") or "/alerts", status_code=303)

    # ------------------------------------------------------------------ cases
    @app.get("/cases", response_class=HTMLResponse)
    def cases_page(request: Request, status: str = "open"):
        user = require_page_user(request)
        where = "WHERE status = %s" if status else ""
        params = (status,) if status else ()
        rows = store.query(
            f"SELECT id, ts, title, severity, status, agent_id, alert_count, updated_at FROM cases {where} "
            "ORDER BY updated_at DESC LIMIT 200",
            params,
        )
        return page(request, "cases.html", {"cases": rows, "status": status})

    @app.get("/cases/{case_id}", response_class=HTMLResponse)
    def case_page(request: Request, case_id: int):
        user = require_page_user(request)
        case = store.query_one("SELECT * FROM cases WHERE id = %s", (case_id,))
        if not case:
            raise HTTPException(status_code=404, detail="kasus tidak ditemukan")
        notes = store.query("SELECT ts, author, note FROM case_notes WHERE case_id = %s ORDER BY id", (case_id,))
        alerts = store.query(
            "SELECT a.id, a.ts, a.severity, a.title, a.status, a.agent_id, a.raw FROM case_alerts ca "
            "JOIN alerts a ON a.id = ca.alert_id WHERE ca.case_id = %s ORDER BY a.ts DESC LIMIT 100",
            (case_id,),
        )
        return page(request, "case.html", {"case": case, "notes": notes, "alerts": alerts})

    @app.post("/cases/{case_id}/note")
    def case_note(request: Request, case_id: int, note: str = Form(""), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "analyst")
        if note.strip():
            store.execute("INSERT INTO case_notes(case_id, author, note) VALUES (%s, %s, %s)", (case_id, user["username"], note.strip()[:4000]))
            store.execute("UPDATE cases SET updated_at = now() WHERE id = %s", (case_id,))
            log_action(store, "case.note", actor=user["username"], ip=client_ip(request), object=str(case_id))
        return RedirectResponse(f"/cases/{case_id}", status_code=303)

    @app.post("/cases/{case_id}/action")
    def case_action(request: Request, case_id: int, action: str = Form(...), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "analyst")
        if action == "resolve":
            store.execute(
                "UPDATE cases SET status = 'resolved', resolved_at = now(), resolved_by = %s, updated_at = now() WHERE id = %s",
                (user["username"], case_id),
            )
            store.execute(
                "UPDATE alerts SET status = 'resolved', resolved_at = now(), resolved_by = %s "
                "WHERE case_id = %s AND status IN ('new', 'acked', 'snoozed')",
                (user["username"], case_id),
            )
        elif action == "reopen":
            store.execute(
                "UPDATE cases SET status = 'open', resolved_at = NULL, resolved_by = NULL, updated_at = now() WHERE id = %s",
                (case_id,),
            )
        else:
            raise HTTPException(status_code=400, detail="aksi tidak dikenal")
        log_action(store, f"case.{action}", actor=user["username"], ip=client_ip(request), object=str(case_id))
        return RedirectResponse(f"/cases/{case_id}", status_code=303)

    # ------------------------------------------------------------------ compliance
    @app.get("/compliance", response_class=HTMLResponse)
    def compliance_page(request: Request, framework: str = ""):
        user = require_page_user(request)
        fws = compliance_svc.load_frameworks()
        selected = framework if framework in fws else (settings.frameworks[0] if settings.frameworks else next(iter(fws)))
        post = compliance_svc.posture(store, settings, selected)
        return page(
            request,
            "compliance.html",
            {"framework": selected, "frameworks": [{"id": k, "title": v.get("title", k)} for k, v in fws.items()], "post": post},
        )

    @app.get("/compliance/export.csv")
    def compliance_export(request: Request, framework: str = ""):
        user = require_page_user(request)
        fws = compliance_svc.load_frameworks()
        selected = framework if framework in fws else settings.frameworks[0]
        rows = compliance_svc.evidence_rows(store, settings, selected)
        csv_text = compliance_svc.evidence_csv(rows)
        log_action(store, "compliance.export", actor=user["username"], ip=client_ip(request), object=selected,
                   detail={"rows": len(rows)})
        return Response(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="alderson-fleet-{selected}-evidence.csv"'},
        )

    @app.get("/compliance/export.json")
    def compliance_export_json(request: Request, framework: str = ""):
        user = require_page_user(request)
        post = compliance_svc.posture(store, settings, framework or None)
        log_action(store, "compliance.export_json", actor=user["username"], ip=client_ip(request), object=framework or "all")
        return JSONResponse(post)

    # ------------------------------------------------------------------ audit
    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, q: str = "", page_no: int = 1):
        user = require_page_user(request)
        where, params = "", ()
        if q:
            where = "WHERE action ILIKE %s OR actor ILIKE %s OR object ILIKE %s"
            params = (f"%{q}%", f"%{q}%", f"%{q}%")
        rows = store.query(
            f"SELECT id, ts, actor, actor_ip, action, object, detail FROM audit_log {where} ORDER BY ts DESC LIMIT 200",
            params,
        )
        return page(request, "audit.html", {"rows": rows, "q": q})

    # ------------------------------------------------------------------ settings / admin
    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        user = require_page_user(request)
        groups = store.query("SELECT name, config, updated_at FROM groups ORDER BY name")
        tokens = store.query(
            "SELECT id, group_name, created_by, created_at, expires_at, used_at, used_by FROM enroll_tokens "
            "ORDER BY id DESC LIMIT 50"
        )
        users = store.query("SELECT id, username, role, created_at, last_login_at, disabled FROM users ORDER BY id")
        agents = store.query("SELECT agent_id, host, group_name, status FROM agents ORDER BY host")
        state = {
            "backup": store.get_meta("last_backup_ts"),
            "backup_file": store.get_meta("last_backup_file"),
            "restore_ok": store.get_meta("last_restore_drill_ok"),
            "restore_ts": store.get_meta("last_restore_drill_ts"),
            "retention": store.get_meta("last_retention_ts"),
            "new_token": request.query_params.get("new_token", ""),
            "new_secret": request.query_params.get("new_secret", ""),
        }
        return page(
            request,
            "settings.html",
            {"groups": groups, "tokens": tokens, "users": users, "agents": agents, "state": state, "roles": ROLES},
        )

    @app.post("/settings/token")
    def settings_token(request: Request, group: str = Form("default"), ttl_hours: int = Form(24), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        out = agent_svc.create_enroll_token(store, group_name=group or "default", created_by=user["username"], ttl_hours=max(1, min(ttl_hours, 168)))
        return RedirectResponse(f"/settings?new_token={out['token']}#enroll-token", status_code=303)

    @app.post("/settings/group")
    def settings_group(request: Request, group: str = Form(...), config_text: str = Form(""), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        try:
            parsed = json.loads(config_text)
            if not isinstance(parsed, dict):
                raise ValueError("config harus object JSON")
        except Exception as exc:  # noqa: BLE001
            return RedirectResponse(f"/settings?error={str(exc)[:120]}", status_code=303)
        agent_svc.set_group_config(store, group.strip() or "default", parsed, actor=user["username"], ip=client_ip(request))
        return RedirectResponse("/settings?notice=group+config+tersimpan", status_code=303)

    @app.post("/settings/user")
    def settings_user(request: Request, username: str = Form(...), password: str = Form(...), role: str = Form("viewer"),
                      csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        err = security.password_policy_error(password)
        if err or role not in ROLES:
            return RedirectResponse(f"/settings?error={err or 'role tidak dikenal'}", status_code=303)
        try:
            store.execute(
                "INSERT INTO users(username, password_hash, role) VALUES (%s, %s, %s)",
                (username.strip().lower()[:64], security.hash_password(password), role),
            )
        except Exception:  # duplicate username
            return RedirectResponse("/settings?error=username+sudah+ada", status_code=303)
        log_action(store, "user.create", actor=user["username"], ip=client_ip(request), object=username, detail={"role": role})
        return RedirectResponse("/settings?notice=user+dibuat", status_code=303)

    @app.post("/settings/user/{user_id}/password")
    def settings_user_password(request: Request, user_id: int, password: str = Form(...), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        err = security.password_policy_error(password)
        if err:
            return RedirectResponse(f"/settings?error={err}", status_code=303)
        store.execute("UPDATE users SET password_hash = %s WHERE id = %s", (security.hash_password(password), user_id))
        store.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
        log_action(store, "user.password_reset", actor=user["username"], ip=client_ip(request), object=str(user_id))
        return RedirectResponse("/settings?notice=password+diganti", status_code=303)

    @app.post("/settings/agent/{agent_id}/revoke")
    def settings_revoke(request: Request, agent_id: str, csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        agent_svc.revoke_agent(store, agent_id, actor=user["username"], ip=client_ip(request))
        return RedirectResponse(f"/hosts/{agent_id}?notice=agent+dicabut", status_code=303)

    @app.post("/settings/agent/{agent_id}/rotate")
    def settings_rotate(request: Request, agent_id: str, csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        secret = agent_svc.rotate_secret(store, agent_id, actor=user["username"], ip=client_ip(request))
        return RedirectResponse(f"/hosts/{agent_id}?notice=new+secret+issued&new_secret={secret}", status_code=303)

    @app.post("/settings/maintenance")
    def settings_maintenance(request: Request, action: str = Form(...), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        if action == "retention":
            counts = maintenance.run_retention(store, settings)
            return RedirectResponse(f"/settings?notice=retention+selesai+{json.dumps(counts)[:200]}", status_code=303)
        if action == "backup":
            try:
                out = maintenance.backup_now(settings)
            except Exception as exc:  # noqa: BLE001
                return RedirectResponse(f"/settings?error=backup+gagal:+{str(exc)[:150]}", status_code=303)
            log_action(store, "backup.run", actor=user["username"], ip=client_ip(request), object=out["file"])
            return RedirectResponse(f"/settings?notice=backup+ok+{out['bytes']}+bytes", status_code=303)
        if action == "restore_drill":
            try:
                out = maintenance.restore_drill(settings)
            except Exception as exc:  # noqa: BLE001
                return RedirectResponse(f"/settings?error=restore+gagal:+{str(exc)[:150]}", status_code=303)
            log_action(store, "restore.drill", actor=user["username"], ip=client_ip(request), object=out["dump"],
                       detail={"match": out["match"]})
            return RedirectResponse(f"/settings?notice=restore+drill+match={out['match']}", status_code=303)
        raise HTTPException(status_code=400, detail="aksi tidak dikenal")

    # ------------------------------------------------------------------ host tasks / active response
    @app.post("/hosts/{agent_id}/task")
    def host_task(request: Request, agent_id: str, task_type: str = Form(...), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "analyst")
        allowed = {"sca_scan", "fim_scan", "vuln_scan", "inventory"}
        if task_type not in allowed:
            raise HTTPException(status_code=400, detail="task tidak dikenal")
        agent_svc.create_task(store, agent_id, task_type, {}, created_by=user["username"], ip=client_ip(request))
        return RedirectResponse(f"/hosts/{agent_id}?notice=task+{task_type}+dibuat", status_code=303)

    @app.post("/hosts/{agent_id}/response")
    def host_response(request: Request, agent_id: str, target: str = Form(""), ttl_sec: int = Form(300), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        cfg = agent_svc.group_config(store, agent_id).get("config") or {}
        ar = cfg.get("active_response") or {}
        if not ar.get("enabled"):
            raise HTTPException(status_code=403, detail="active response tidak diizinkan untuk grup ini")
        if "block_ip" not in (ar.get("allowed_actions") or []):
            raise HTTPException(status_code=403, detail="block_ip tidak diizinkan")
        max_ttl = int(ar.get("max_ttl_sec") or 900)
        ttl_sec = max(30, min(int(ttl_sec or 300), max_ttl))
        import ipaddress

        try:
            addr = ipaddress.ip_address(target.strip())
            if not addr.is_global:
                raise ValueError("bukan IP publik")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"target tidak valid: {exc}")
        action = store.insert(
            "INSERT INTO response_actions(agent_id, action, target, ttl_sec, actor, status) "
            "VALUES (%s, 'block_ip', %s, %s, %s, 'dispatched')",
            (agent_id, str(addr), ttl_sec, user["username"]),
        )
        agent_svc.create_task(
            store, agent_id, "active_response",
            {"action": "block_ip", "target": str(addr), "ttl_sec": ttl_sec, "response_action_id": action["id"]},
            created_by=user["username"], ip=client_ip(request),
        )
        log_action(store, "response.block_ip", actor=user["username"], ip=client_ip(request), object=f"{agent_id}/{addr}",
                   detail={"ttl": ttl_sec})
        return RedirectResponse(f"/hosts/{agent_id}?notice=block+IP+dikirim", status_code=303)

    # ------------------------------------------------------------------ JSON api for tooling
    @app.get("/api/summary")
    def api_summary(request: Request):
        user = require_page_user(request)
        rows = _fleet_rows()
        return {
            "agents": {"total": len(rows), "online": sum(1 for r in rows if r["derived_status"] == "online")},
            "alerts": {
                "new": int(store.scalar("SELECT count(*) FROM alerts WHERE status = 'new'") or 0),
                "last_24h": int(store.scalar("SELECT count(*) FROM alerts WHERE ts > now() - interval '24 hours'") or 0),
            },
            "posture": {fw["framework"]: fw["summary"] for fw in compliance_svc.posture(store, settings)["frameworks"]},
            "events": {"last_24h": int(store.scalar("SELECT count(*) FROM events WHERE ts > now() - interval '24 hours'") or 0)},
        }

    @app.get("/api/agents")
    def api_agents(request: Request):
        require_page_user(request)
        return {"agents": _fleet_rows()}

    @app.get("/api/posture/{framework}")
    def api_posture(request: Request, framework: str):
        require_page_user(request)
        return JSONResponse(compliance_svc.posture(store, settings, framework))

    return app


app = create_app()
