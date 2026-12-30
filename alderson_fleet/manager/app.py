"""FastAPI application: agent API, operator UI, compliance views."""
from __future__ import annotations

import csv
import io
import asyncio
import json
import logging
import urllib.parse
import zlib
from datetime import timedelta
from pathlib import Path
from typing import Annotated

from starlette.concurrency import run_in_threadpool
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.encoders import jsonable_encoder
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

from ..config import Settings
from ..common import redact
from .. import i18n
from ..store import Store, get_store, ts_to_dt, utcnow
from ..version import __version__
from . import agents as agent_svc
from . import ai_analyst
from . import alerts as alert_svc
from . import compliance as compliance_svc
from ..changelog import load_changelog
from . import maintenance, notify, reports, reporting as report_svc, security
from .audit import log_action
from .ingest import ingest_events
from .scoring import Sidecar
from .security import ROLES
from .ai_roles import grouped_catalog as ai_role_groups
from .ai_roles import public_catalog as ai_role_catalog

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "templates"
STATIC_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "static"
MAX_BODY = 8 * 1024 * 1024
log = logging.getLogger(__name__)
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}


def role_at_least(user: dict | None, role: str) -> bool:
    return bool(user) and ROLE_RANK.get(user["role"], -1) >= ROLE_RANK.get(role, 99)


def _safe_next(target: str) -> str:
    """Local path only. Browsers read "/\\host" and "/<tab>/host" as "//host"."""
    ok = target.startswith("/") and target[1:2] not in ("/", "\\") and target.isprintable()
    return target if ok else "/fleet"


def create_app(settings: Settings | None = None, store: Store | None = None, sidecar: Sidecar | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = store or get_store()
    sidecar = sidecar or Sidecar(urls=settings.sidecar_urls or [settings.sidecar_url], tenant=settings.tenant)
    agent_svc.ensure_default_group(store)

    app = FastAPI(title="Alderson Fleet", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.store = store
    app.state.sidecar = sidecar
    from . import cluster as cluster_svc
    from . import scheduler as scheduler_svc

    @app.on_event("startup")
    async def _start_background() -> None:
        node_id = cluster_svc.node_identity(settings)
        app.state.node_id = node_id
        app.state.background_tasks = []
        try:
            cluster_svc.register_node(store, settings, node_id)
        except Exception:  # noqa: BLE001 - a DB that is not migrated yet must not kill startup
            log.exception("could not register this manager node")
        app.state.background_tasks.append(asyncio.create_task(cluster_svc.heartbeat_loop(store, settings, node_id)))
        if settings.scheduler_enabled:
            app.state.background_tasks.append(asyncio.create_task(scheduler_svc.scheduler_loop(store, settings, node_id)))

    @app.on_event("shutdown")
    async def _stop_background() -> None:
        for task in getattr(app.state, "background_tasks", []):
            task.cancel()
        node_id = getattr(app.state, "node_id", "")
        if node_id:
            try:
                cluster_svc.release_scheduler_lease(store, node_id)
            except Exception as exc:  # noqa: BLE001
                log.warning("scheduler lease not released: %s", exc)

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    def _fmt_ts(value):
        if value is None:
            return "-"
        if hasattr(value, "strftime"):
            text = value.strftime("%d %b %Y, %H:%M UTC")
            if i18n.current_lang.get() == "id":
                text = (text.replace("Jan", "Jan").replace("Feb", "Feb").replace("Mar", "Mar")
                        .replace("Apr", "Apr").replace("May", "Mei").replace("Jun", "Jun")
                        .replace("Jul", "Jul").replace("Aug", "Agu").replace("Sep", "Sep")
                        .replace("Oct", "Okt").replace("Nov", "Nov").replace("Dec", "Des"))
            return text
        return str(value)

    def _fmt_ago(value):
        if value is None:
            return ""
        try:
            delta = (utcnow() - ts_to_dt(value)).total_seconds()  # meta values are epoch strings
        except Exception:  # noqa: BLE001
            return str(value)
        if delta < 0:
            delta = 0
        if i18n.current_lang.get() == "id":
            if delta < 60:
                return f"{int(delta)} detik lalu"
            if delta < 3600:
                return f"{int(delta / 60)} menit lalu"
            if delta < 86400:
                return f"{int(delta / 3600)} jam lalu"
            return f"{int(delta / 86400)} hari lalu"
        if delta < 60:
            return f"{int(delta)}s ago"
        if delta < 3600:
            return f"{int(delta / 60)}m ago"
        if delta < 86400:
            return f"{int(delta / 3600)}h ago"
        return f"{int(delta / 86400)}d ago"

    NUM_WORDS = {0: "No", 1: "One", 2: "Two", 3: "Three", 4: "Four", 5: "Five", 6: "Six", 7: "Seven", 8: "Eight", 9: "Nine"}

    def _num_word(n: int) -> str:
        return NUM_WORDS.get(n, str(n))

    def _plural(n: int) -> str:
        return "" if n == 1 else "s"

    from .notify import SEVERITY_WORD, category_label

    def _sev_word(value):
        key = str(value or "").upper()
        if i18n.current_lang.get() == "id":
            return {"CRITICAL": "Kritis", "HIGH": "Tinggi", "MEDIUM": "Sedang", "LOW": "Rendah"}.get(key, key)
        return SEVERITY_WORD.get(key, str(value or ""))

    def _fmt_num(value):
        try:
            return f"{int(value):,}"
        except (TypeError, ValueError):
            return str(value or "")

    templates.env.filters["ts"] = _fmt_ts
    templates.env.filters["origin"] = lambda a: i18n.translate_text(alert_svc.origin(a), i18n.current_lang.get())
    templates.env.filters["ago"] = _fmt_ago
    templates.env.filters["sev_word"] = _sev_word
    templates.env.filters["cat_label"] = lambda c: category_label(c, i18n.current_lang.get())
    templates.env.filters["num"] = _fmt_num
    templates.env.filters["res_word"] = lambda v: (
        {"pass": "lulus", "fail": "gagal", "not_verified": "menunggu", "not_applicable": "tidak berlaku"}.get(
            str(v), {"waiting": "menunggu", "n/a": "tidak berlaku", "pass": "lulus", "fail": "gagal"}.get(str(v), str(v)))
        if i18n.current_lang.get() == "id" else
        {"pass": "pass", "fail": "fail", "not_verified": "waiting", "not_applicable": "n/a"}.get(str(v), str(v))
    )
    templates.env.filters["fw_short"] = lambda t: str(t).replace(" Annex A", "").replace(":2022", "").strip()
    templates.env.filters["surface_label"] = lambda v: {
        "vuln_scan": "Vulnerable software", "sca": "Configuration checks", "fim": "File changes",
        "auth": "Sign-in activity", "http": "Web traffic", "audit": "Process execution",
        "correlation": "Correlated events", "docker": "Containers", "": "Other",
    }.get(str(v or ""), str(v or "").replace("_", " ").capitalize())
    templates.env.filters["role_label"] = lambda v: {
        "admin": "administrator", "analyst": "analyst", "viewer": "viewer",
    }.get(str(v), str(v))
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
            raise HTTPException(status_code=403, detail="insufficient role")

    def check_csrf(request: Request, user: dict, token: str) -> None:
        if not token or not security.hmac.compare_digest(token, user["csrf_token"]):
            raise HTTPException(status_code=403, detail="invalid CSRF token")

    def agent_auth(
        x_agent_id: Annotated[str, Header(alias="X-Agent-Id")],
        x_agent_secret: Annotated[str, Header(alias="X-Agent-Secret")],
    ) -> dict:
        agent = agent_svc.authenticate(store, x_agent_id, x_agent_secret)
        if not agent:
            raise HTTPException(status_code=401, detail="agent not authenticated")
        return agent

    def client_ip(request: Request) -> str:
        # last entry: the one our nginx added. Earlier entries are whatever the client sent.
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[-1].strip()
        return request.client.host if request.client else ""

    # ------------------------------------------------------------------ agent API
    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "service": "alderson-fleet-manager", "version": __version__, "time": utcnow().isoformat()}

    @app.get("/readyz")
    def readyz(request: Request):
        try:
            store.scalar("SELECT 1")
        except Exception:  # noqa: BLE001
            log.exception("readyz: database check failed")
            return JSONResponse({"status": "error", "db": "error"}, status_code=503)
        # Node names, worker URLs and versions only for a direct (loopback) call or a signed-in
        # user; nginx always sets X-Forwarded-For, so the internet gets the status only.
        if request.headers.get("x-forwarded-for") and not current_user(request):
            return JSONResponse({"status": "ok", "db": "ok"})
        sc = sidecar.health()
        try:
            node_id = getattr(app.state, "node_id", "") or cluster_svc.node_identity(settings)
            leader = cluster_svc.scheduler_leader(store)
            online = sum(1 for n in cluster_svc.nodes(store, settings) if n["online"])
            empty = False
        except Exception:  # noqa: BLE001 - /readyz must still answer about db+sidecar
            node_id, leader, online, empty = "", None, 0, True
        cl = {"node_id": node_id, "leader": leader, "is_leader": bool(node_id) and leader == node_id,
              "managers_online": online, "cluster_unavailable": empty}
        try:
            from .detection import content_stats

            det = content_stats(settings)
        except Exception:  # noqa: BLE001 - a broken ruleset is reported, never fatal here
            det = {}
        return JSONResponse({
            "status": "ok", "db": "ok", "sidecar": sc.get("status"), "sidecar_detail": sc,
            "cluster": cl, "node_id": node_id, "leader": leader, "is_leader": cl["is_leader"],
            "managers_online": online, "detection": det,
        })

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

    def _feeds_root():
        # Feeds live on local disk (produced by tools/feed-builder); the directory is
        # mounted by the operator. Nothing else is served from it.
        return Path(settings.feeds_dir) if settings.feeds_dir else None

    @app.get("/v1/vuln-feeds/manifest")
    def vuln_feeds_manifest(agent: dict = Depends(agent_auth)):
        base = _feeds_root()
        path = base / "manifest.json" if base else None
        if not path or not path.is_file():
            return JSONResponse({"schema": 1, "feeds": []})
        return Response(content=path.read_bytes(), media_type="application/json")

    @app.get("/v1/vuln-feeds/{name}")
    def vuln_feed_file(name: str, agent: dict = Depends(agent_auth)):
        import re

        base = _feeds_root()
        if not base or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,63}\.json\.gz", name):
            raise HTTPException(status_code=404, detail="feed not found")
        path = base / name
        if not path.is_file():
            raise HTTPException(status_code=404, detail="feed not found")
        return Response(content=path.read_bytes(), media_type="application/gzip")

    @app.get("/v1/vuln-scanner/manifest")
    def vuln_scanner_manifest(agent: dict = Depends(agent_auth)):
        import hashlib as _hashlib

        path = Path(settings.scanner_binary) if settings.scanner_binary else None
        if not path or not path.is_file():
            return JSONResponse({"available": False})
        raw = path.read_bytes()
        return JSONResponse({"available": True, "file": "alderson-vuln", "size": len(raw),
                             "sha256": _hashlib.sha256(raw).hexdigest()})

    @app.get("/v1/vuln-scanner/alderson-vuln")
    def vuln_scanner_binary(agent: dict = Depends(agent_auth)):
        path = Path(settings.scanner_binary) if settings.scanner_binary else None
        if not path or not path.is_file():
            raise HTTPException(status_code=404, detail="scanner binary not configured")
        return Response(content=path.read_bytes(), media_type="application/octet-stream")

    @app.get("/v1/tasks")
    def agent_tasks(agent: dict = Depends(agent_auth)):
        store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent["agent_id"],))
        return {"tasks": agent_svc.pending_tasks(store, agent["agent_id"])}

    @app.post("/v1/tasks/{task_id}/result")
    def agent_task_result(task_id: int, payload: dict, agent: dict = Depends(agent_auth)):
        result = payload.get("result")
        result = result if isinstance(result, dict) else {}
        ok = agent_svc.finish_task(store, agent["agent_id"], task_id, str(payload.get("status") or "failed"), result)
        store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent["agent_id"],))
        action_id = str(result.get("response_action_id") or "")
        if payload.get("type") == "active_response" and action_id.isdecimal() and len(action_id) < 19:
            store.execute(
                "UPDATE response_actions SET status = %s, detail = %s WHERE id = %s AND agent_id = %s",
                (
                    "executed" if payload.get("status") == "done" else "failed",
                    json.dumps(result)[:2000],
                    int(action_id),
                    agent["agent_id"],
                ),
            )
        return {"ok": ok}

    async def _read_json(request: Request) -> dict:
        body = await request.body()
        if request.headers.get("content-encoding", "") == "gzip":
            try:
                # stops at the limit, so a small gzip bomb cannot fill the memory
                body = zlib.decompressobj(wbits=31).decompress(body, MAX_BODY + 1)
            except zlib.error:
                raise HTTPException(status_code=400, detail="invalid gzip body")
        if len(body) > MAX_BODY:
            raise HTTPException(status_code=413, detail="body terlalu besar")
        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=f"invalid json: {exc}")
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="body must be a JSON object")
        return payload

    @app.post("/v1/ingest")
    async def ingest_route(request: Request, agent: dict = Depends(agent_auth)):
        payload = await _read_json(request)
        events = payload.get("events") or []
        if not isinstance(events, list):
            raise HTTPException(status_code=400, detail="events must be a list")
        # ingest_events does blocking DB + sidecar I/O; calling it inline in an async
        # endpoint blocks the event loop, which serialised every agent behind one
        # request at a time (~15 req/s measured). Run it in the worker threadpool.
        return await run_in_threadpool(ingest_events, store, settings, sidecar, agent["agent_id"], events)

    @app.post("/v1/report/{kind}")
    async def report_route(kind: str, request: Request, agent: dict = Depends(agent_auth)):
        payload = await _read_json(request)
        aid = agent["agent_id"]

        def run_report():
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
            raise HTTPException(status_code=404, detail="unknown report type")

        try:
            return await run_in_threadpool(run_report)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # ------------------------------------------------------------------ operator auth
    LANG_COOKIE = "alfleet_lang"

    def request_language(request: Request) -> str:
        cookie = request.cookies.get(LANG_COOKIE)
        if cookie:
            return i18n.normalize_lang(cookie, settings.default_language)
        return i18n.normalize_lang(settings.default_language, "en")

    @app.get("/language/{lang}")
    def set_language(request: Request, lang: str, next: str = "/"):
        chosen = i18n.normalize_lang(lang, settings.default_language)
        target = _safe_next(next)
        resp = RedirectResponse(target, status_code=303)
        resp.set_cookie(LANG_COOKIE, chosen, max_age=31536000, httponly=True, samesite="lax", secure=settings.cookie_secure)
        return resp

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/fleet"):
        pre = security.token(16)
        lang = request_language(request)
        i18n.current_lang.set(lang)
        resp = templates.TemplateResponse(request, "login.html", {
            "error": request.query_params.get("e", ""), "next": next, "precsrf": pre, "version": __version__,
            "lang": lang, "next_path": "/login",
        })
        if lang == "id":
            body = i18n.localize_html(resp.body.decode("utf-8"), "id")
            resp = HTMLResponse(content=body, status_code=resp.status_code)
        resp.set_cookie("alfleet_precsrf", pre, max_age=600, httponly=True, samesite="lax", secure=settings.cookie_secure)
        return resp

    @app.post("/login")
    def login_submit(request: Request, username: str = Form(...), password: str = Form(...), precsrf: str = Form(""),
                     next: str = Form("/fleet")):
        cookie_pre = request.cookies.get("alfleet_precsrf", "")
        if not cookie_pre or not security.hmac.compare_digest(cookie_pre, precsrf):
            return RedirectResponse("/login?e=csrf", status_code=303)
        row = security.check_login(store, username, password, client_ip(request))
        if not row:
            return RedirectResponse("/login?e=1", status_code=303)
        raw, _csrf = security.create_session(store, row["id"], ip=client_ip(request), user_agent=request.headers.get("user-agent", ""))
        store.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (row["id"],))
        log_action(store, "login.ok", actor=username, ip=client_ip(request), object="session", detail={"role": row["role"]})
        target = _safe_next(next)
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
        lang = request_language(request)
        i18n.current_lang.set(lang)
        next_path = request.url.path + (("?" + request.url.query) if request.url.query else "")
        base = {
            "user": user,
            "csrf": user["csrf_token"],
            "settings": settings,
            "version": __version__,
            "notice": request.query_params.get("notice", ""),
            "error": request.query_params.get("error", ""),
            "path": request.url.path,
            "today": utcnow().strftime("%A, %d %B %Y"),
            "lang": lang,
            "next_path": next_path,
            "notify_language": notify.with_channels(store, settings).notify_language,
            "ai_on": str(store.get_meta("ai_enabled", "0") or "0").lower() in ("1", "true", "yes", "on"),
            "nav_open_high": int(store.scalar(
                "SELECT count(*) FROM alerts WHERE status = 'new' AND severity IN ('CRITICAL', 'HIGH')") or 0),
            "nav_alert_categories": store.query(
                "SELECT category, count(*) AS n FROM alerts GROUP BY category ORDER BY category"),
            "nav_alert_category": str(request.query_params.get("category") or "").strip().lower(),
            "report_templates": report_svc.TEMPLATE_OPTIONS,
        }
        base.update(ctx)
        resp = templates.TemplateResponse(request, name, base, status_code=status_code)
        if lang == "id":
            body = i18n.localize_html(resp.body.decode("utf-8"), "id")
            out = HTMLResponse(content=body, status_code=status_code)
            for key, value in resp.headers.items():
                if key.lower() not in ("content-length", "content-type"):
                    out.headers[key] = value
            return out
        return resp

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
        # revoked agents stay in Settings; Today only lists servers that are still part of the fleet
        rows = [r for r in _fleet_rows() if r["status"] != "revoked"]
        summary = {
            "total": len(rows),
            "online": sum(1 for r in rows if r["derived_status"] == "online"),
            "offline": sum(1 for r in rows if r["derived_status"] == "offline"),
            "alerts_new": sum(r["alerts_new"] for r in rows),
            "alerts_24h": sum(r["alerts_24h"] for r in rows),
            "vulns_open": sum(r["vulns_open"] for r in rows),
            "vulns_critical_high": sum(r["vulns_critical_high"] for r in rows),
        }
        cats = store.query(
            "SELECT category, count(*) AS n FROM alerts WHERE ts > now() - interval '24 hours' "
            "GROUP BY category ORDER BY n DESC LIMIT 8"
        )
        sources = store.query(
            "SELECT entity_id, count(*) AS n FROM alerts "
            "WHERE ts > now() - interval '24 hours' AND entity_id <> '' "
            "AND category IN ('auth', 'http', 'ids', 'ioc') "
            "GROUP BY entity_id ORDER BY n DESC, entity_id LIMIT 5"
        )
        targets = store.query(
            "SELECT a.agent_id, coalesce(ag.host, a.agent_id) AS host, count(*) AS n FROM alerts a "
            "LEFT JOIN agents ag ON ag.agent_id = a.agent_id "
            "WHERE a.ts > now() - interval '24 hours' "
            "GROUP BY a.agent_id, ag.host ORDER BY n DESC, a.agent_id LIMIT 5"
        )
        sev24 = {r["severity"]: int(r["n"]) for r in store.query(
            "SELECT severity, count(*) AS n FROM alerts WHERE ts > now() - interval '24 hours' GROUP BY severity")}
        sev_new = {r["severity"]: int(r["n"]) for r in store.query(
            "SELECT severity, count(*) AS n FROM alerts WHERE status = 'new' GROUP BY severity")}
        queue_alerts = store.query(
            "SELECT a.id, a.ts, a.severity, a.category, a.entity_id, a.title, a.description, a.raw, "
            "a.rule_source, a.rule_level, a.rule_tags, a.case_id, a.status, ag.host "
            "FROM alerts a LEFT JOIN agents ag ON ag.agent_id = a.agent_id "
            "WHERE a.status = 'new' ORDER BY CASE a.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 "
            "WHEN 'MEDIUM' THEN 2 ELSE 3 END, a.ts DESC LIMIT 5"
        )
        open_cases = int(store.scalar("SELECT count(*) FROM cases WHERE status = 'open'") or 0)
        total_cases = int(store.scalar("SELECT count(*) FROM cases") or 0)
        cur_hour = store.scalar("SELECT date_trunc('hour', now())")
        raw_hours = {r["h"]: int(r["n"]) for r in store.query(
            "SELECT date_trunc('hour', ts) AS h, count(*) AS n FROM alerts "
            "WHERE ts > now() - interval '24 hours' GROUP BY 1")}
        hourly = [{"label": (cur_hour - timedelta(hours=i)).strftime("%H"),
                   "n": raw_hours.get(cur_hour - timedelta(hours=i), 0)} for i in range(23, -1, -1)]
        hourly_max = max([b["n"] for b in hourly] or [0]) or 1
        raw_case_hours = {r["h"]: int(r["n"]) for r in store.query(
            "SELECT date_trunc('hour', ts) AS h, count(*) AS n FROM cases "
            "WHERE ts > now() - interval '24 hours' GROUP BY 1")}
        case_series = [raw_case_hours.get(cur_hour - timedelta(hours=i), 0) for i in range(23, -1, -1)]
        alert_series = [b["n"] for b in hourly]
        chart_max = max([1] + alert_series + case_series)
        chart_axis_max = max(1, int(((chart_max * 1.12) + 0.999)))

        def _chart_path(values):
            points = []
            for i, value in enumerate(values):
                x = round(i * 1000 / 23, 1)
                y = round(186 - (value / chart_axis_max) * 156, 1)
                points.append(f"{x},{y}")
            return "M " + " L ".join(points)
        chart = {
            "max": chart_axis_max,
            "alerts_path": _chart_path(alert_series),
            "cases_path": _chart_path(case_series),
            "alerts_area": _chart_path(alert_series) + " L 1000,186 L 0,186 Z",
            "alerts_24h": summary["alerts_24h"],
            "cases_24h": sum(case_series),
            "peak": max(alert_series or [0]),
            "labels": [hourly[0]["label"] + ":00", hourly[6]["label"] + ":00", hourly[12]["label"] + ":00",
                       hourly[18]["label"] + ":00", "now"],
        }
        events_24h = int(store.scalar("SELECT count(*) FROM events WHERE ts > now() - interval '24 hours'") or 0)
        sca = store.query_one(
            "SELECT coalesce(sum(passed), 0) AS passed, coalesce(sum(failed), 0) AS failed, "
            "coalesce(sum(not_applicable), 0) AS na, round(avg(score)) AS score, count(*) AS agents "
            "FROM (SELECT DISTINCT ON (agent_id) agent_id, score, passed, failed, not_applicable "
            "FROM sca_scans ORDER BY agent_id, finished_at DESC) t") or {}
        sca_top = store.query(
            "SELECT r.title, count(*) AS n FROM sca_results r "
            "JOIN (SELECT DISTINCT ON (agent_id) id FROM sca_scans ORDER BY agent_id, finished_at DESC) s "
            "ON s.id = r.scan_id WHERE r.result = 'fail' GROUP BY r.title ORDER BY n DESC, r.title LIMIT 5")
        fim = {
            "watched": int(store.scalar("SELECT count(*) FROM fim_baseline") or 0),
            "changed_24h": int(store.scalar(
                "SELECT count(*) FROM fim_changes WHERE ts > now() - interval '24 hours'") or 0),
        }
        fim_top = store.query(
            "SELECT path, count(*) AS n FROM fim_changes WHERE ts > now() - interval '24 hours' "
            "GROUP BY path ORDER BY n DESC, path LIMIT 5")
        vulns = store.query_one(
            "SELECT count(*) FILTER (WHERE resolved_at IS NULL) AS open, "
            "count(*) FILTER (WHERE resolved_at IS NULL AND severity IN ('CRITICAL', 'HIGH')) AS critical_high "
            "FROM vulns") or {}
        vuln_top = store.query(
            "SELECT package, count(*) AS n FROM vulns WHERE resolved_at IS NULL "
            "GROUP BY package ORDER BY n DESC, package LIMIT 5")
        needs: list[dict] = []
        fresh_alerts = store.query(
            "SELECT a.id, a.ts, a.severity, a.title, a.category, a.agent_id, a.case_id, ag.host "
            "FROM alerts a LEFT JOIN agents ag ON ag.agent_id = a.agent_id "
            "WHERE a.status = 'new' AND a.severity IN ('CRITICAL', 'HIGH') ORDER BY a.ts DESC LIMIT 5"
        )
        for a in fresh_alerts:
            needs.append(
                {
                    "marker": "[!]",
                    "tone": "bad" if a["severity"] == "CRITICAL" else "warn",
                    "text": a["title"],
                    "meta": f"{a['host'] or a['agent_id']} · {_fmt_ago(a['ts'])}"
                    + (f" · case #{a['case_id']}" if a["case_id"] else ""),
                    "href": f"/alerts?agent={a['agent_id']}",
                    "action": "Review alert",
                }
            )
        quiet = [r for r in rows if r["derived_status"] == "offline"]
        for r in quiet[:3]:
            needs.append(
                {
                    "marker": "[–]",
                    "tone": "warn",
                    "text": f"{r['host']} has gone quiet",
                    "meta": f"last heard {_fmt_ago(r['last_seen_at'])} · group {r['group_name']}",
                    "href": f"/hosts/{r['agent_id']}",
                    "action": "Check server",
                }
            )
        if summary["total"] == 0:
            voice = "No servers are connected yet."
            voice_note = "Create an enrollment token, install the agent on your first VM, and it will appear here within a minute."
        elif needs:
            voice = f"{_num_word(len(needs))} thing{_plural(len(needs))} need{'s' if len(needs) == 1 else ''} a look."
            voice_note = (
                f"{summary['online']} of {summary['total']} servers reported in. "
                f"{summary['alerts_24h']} alert{_plural(summary['alerts_24h'])} arrived in the last 24 hours."
            )
        else:
            voice = "Everything is quiet."
            voice_note = (
                f"All {summary['total']} server{_plural(summary['total'])} reported in. "
                f"No new alerts are waiting for you."
            )
        proof = [
            {"id": fw["framework"], "title": fw["title"], "summary": fw["summary"]}
            for fw in compliance_svc.posture(store, settings)["frameworks"]
        ]
        if proof and proof[0]["summary"].get("fail", 0):
            voice_note += (
                f" {_num_word(proof[0]['summary']['fail'])} audit requirement"
                f"{_plural(proof[0]['summary']['fail'])} still need work."
            )
        site_board = []
        for site_name in sorted({r.get("site") or "Unassigned" for r in rows}):
            members = [r for r in rows if (r.get("site") or "Unassigned") == site_name]
            site_board.append({
                "name": site_name,
                "servers": len(members),
                "silent": sum(1 for r in members if r["derived_status"] == "offline"),
                "waiting": sum(r["alerts_new"] for r in members),
                "dots": ["off" if r["derived_status"] == "offline" else "warn" for r in members],
            })
        site_board.sort(key=lambda x: (-x["waiting"], x["name"]))
        return page(
            request,
            "fleet.html",
            {
                "agents": rows,
                "summary": summary,
                "cats": cats,
                "sources": sources,
                "targets": targets,
                "sev24": sev24,
                "sev_new": sev_new,
                "queue_alerts": queue_alerts,
                "site_board": site_board,
                "open_cases": open_cases,
                "total_cases": total_cases,
                "chart": chart,
                "hourly": hourly,
                "hourly_max": hourly_max,
                "events_24h": events_24h,
                "sca": sca,
                "sca_top": sca_top,
                "fim": fim,
                "fim_top": fim_top,
                "vulns": vulns,
                "vuln_top": vuln_top,
                "needs": needs,
                "voice": voice,
                "voice_note": voice_note,
                "proof": proof,
            },
        )

    @app.get("/guide", response_class=HTMLResponse)
    def guide_page(request: Request):
        require_page_user(request)
        return page(request, "guide.html", {})

    @app.get("/changelog", response_class=HTMLResponse)
    def changelog_page(request: Request):
        require_page_user(request)
        releases = load_changelog()
        return page(request, "changelog.html", {
            "releases": releases,
            "latest_version": releases[0]["version"] if releases else __version__,
        })

    @app.get("/agents", response_class=HTMLResponse)
    def agents_page(request: Request):
        require_page_user(request)
        rows = [r for r in _fleet_rows() if r["status"] != "revoked"]
        summary = {
            "total": len(rows),
            "online": sum(1 for r in rows if r["derived_status"] == "online"),
            "offline": sum(1 for r in rows if r["derived_status"] == "offline"),
            "alerts_new": sum(r["alerts_new"] for r in rows),
            "alerts_24h": sum(r["alerts_24h"] for r in rows),
            "vulns_open": sum(r["vulns_open"] for r in rows),
            "vulns_critical_high": sum(r["vulns_critical_high"] for r in rows),
        }
        return page(request, "agents.html", {"agents": rows, "summary": summary})

    @app.get("/hosts/{agent_id}", response_class=HTMLResponse)
    def host_page(request: Request, agent_id: str):
        row = next((r for r in _fleet_rows() if r["agent_id"] == agent_id), None)
        if not row:
            raise HTTPException(status_code=404, detail="host not found")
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
        status = row["derived_status"]
        if status == "online":
            host_voice = f"{row['host']} is online and reporting."
            host_note = f"Last heard from {_fmt_ago(row['last_seen_at'])}."
        elif status == "revoked":
            host_voice = f"{row['host']} was removed from the fleet."
            host_note = "Its agent can no longer send data. Re-enroll it to bring it back."
        else:
            host_voice = f"{row['host']} has gone quiet."
            host_note = f"Last heard from {_fmt_ago(row['last_seen_at'])}. Check that the agent service is still running."
        return page(
            request,
            "host.html",
            {
                "host": row,
                "host_voice": host_voice,
                "host_note": host_note,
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

    def _alert_filter_clause(status: str, severity: str, category: str, agent: str, q: str):
        where, params = [], []
        if status:
            where.append("a.status = %s"); params.append(status)
        if severity:
            where.append("a.severity = %s"); params.append(severity)
        if category:
            where.append("a.category = %s"); params.append(category)
        if agent:
            where.append("a.agent_id = %s"); params.append(agent)
        if q:
            where.append("(a.title ILIKE %s OR a.description ILIKE %s OR a.raw ILIKE %s OR a.entity_id ILIKE %s)")
            params += [f"%{q}%"] * 4
        return (("WHERE " + " AND ".join(where)) if where else ""), tuple(params)

    def _alert_export_rows(status: str, severity: str, category: str, agent: str, q: str, lang: str = "en"):
        clause, params = _alert_filter_clause(status, severity, category, agent, q)
        rows = store.query(
            f"SELECT a.id, a.ts, a.severity, a.status, a.category, a.agent_id, ag.host, a.title, "
            f"a.description, a.raw, a.syntax_evidence, a.entity_id FROM alerts a "
            f"LEFT JOIN agents ag ON ag.agent_id = a.agent_id {clause} ORDER BY a.ts DESC LIMIT 5000",
            params,
        )
        for row in rows:
            row["category_label"] = notify.category_label(row.get("category") or "", lang)
            row["title"] = i18n.translate_text(row.get("title") or "", lang)
            row["description"] = i18n.translate_text(row.get("description") or "", lang)
            row["evidence"] = row.get("raw") or row.get("syntax_evidence") or row.get("description") or ""
        return rows

    def _alert_filter_note(status: str, severity: str, category: str, agent: str, q: str) -> str:
        parts = []
        if status:
            parts.append(f"status={status}")
        if severity:
            parts.append(f"severity={severity}")
        if category:
            parts.append(f"category={notify.category_label(category)}")
        if agent:
            host = store.scalar("SELECT host FROM agents WHERE agent_id = %s", (agent,)) or agent
            parts.append(f"server={host}")
        if q:
            parts.append(f"search={q}")
        return "Filters: " + ", ".join(parts) if parts else "No filters applied"

    @app.get("/alerts", response_class=HTMLResponse)
    def alerts_page(request: Request, status: str = "", severity: str = "", category: str = "", agent: str = "",
                    q: str = "", page_no: int = 1):
        user = require_page_user(request)
        clause, params = _alert_filter_clause(status, severity, category, agent, q)
        per_page = 60
        total = int(store.scalar(f"SELECT count(*) FROM alerts a {clause}", tuple(params)) or 0)
        rows = store.query(
            f"SELECT a.id, a.ts, a.agent_id, ag.host, a.severity, a.title, a.description, a.status, a.category, "
            f"a.entity_id, a.tier, a.case_id, a.raw, a.syntax_evidence, a.template_key, a.rule_level, a.rule_source, "
            f"a.rule_tags, a.rule_product, a.notes, a.source "
            f"FROM alerts a LEFT JOIN agents ag ON ag.agent_id = a.agent_id {clause} "
            f"ORDER BY a.ts DESC LIMIT {per_page} OFFSET {(max(page_no, 1) - 1) * per_page}",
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

    @app.get("/alerts/export.csv")
    def alerts_export_csv(request: Request, status: str = "", severity: str = "", category: str = "", agent: str = "",
                          q: str = "", template: str = "audit", title: str = "", subtitle: str = "",
                          prepared_by: str = "", footer: str = ""):
        user = require_page_user(request)
        rows = report_svc.alert_export_rows(_alert_export_rows(status, severity, category, agent, q, request_language(request)))
        columns = report_svc.alert_columns("audit")
        payload = report_svc._csv_bytes(rows, columns)
        tpl = report_svc.resolve_template(template, default_title="Alert report", default_subtitle="Filtered alert export",
                                           title=title, subtitle=subtitle, prepared_by=prepared_by, footer=footer)
        log_action(store, "alerts.export", actor=user["username"], ip=client_ip(request),
                   object=category or "all", detail={"format": "csv", "template": tpl["key"], "rows": len(rows)})
        return Response(content=payload, media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="{report_svc.safe_filename("alderson-fleet-alerts-" + (category or "all"))}.csv"'
        })

    @app.get("/alerts/export.pdf")
    def alerts_export_pdf(request: Request, status: str = "", severity: str = "", category: str = "", agent: str = "",
                          q: str = "", template: str = "audit", title: str = "", subtitle: str = "",
                          prepared_by: str = "", footer: str = "", accent: str = ""):
        user = require_page_user(request)
        raw_rows = _alert_export_rows(status, severity, category, agent, q, request_language(request))
        rows = report_svc.alert_export_rows(raw_rows)
        tpl = report_svc.resolve_template(template, default_title="Alert report",
                                          default_subtitle="Filtered alert export from Alderson Fleet",
                                          title=title, subtitle=subtitle, prepared_by=prepared_by, footer=footer, accent=accent)
        sev = {k: sum(1 for r in rows if str(r.get("severity") or "").upper() == k) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        summary = [("Filtered alerts", len(rows)), ("CRITICAL", sev["CRITICAL"]), ("HIGH", sev["HIGH"]),
                   ("MEDIUM", sev["MEDIUM"]), ("LOW", sev["LOW"]), ("Template", tpl["label"]), ("Prepared by", tpl["prepared_by"])]
        chart = report_svc.dashboard_chart_png("alerts", report_svc.summary_dict(summary), rows)
        payload = report_svc.build_pdf(
            title=tpl["title"], subtitle=tpl["subtitle"], prepared_by=tpl["prepared_by"], footer=tpl["footer"],
            accent=tpl["accent"], generated_at=_fmt_ts(utcnow()), filter_note=_alert_filter_note(status, severity, category, agent, q),
            summary=summary, chart_bytes=chart, columns=report_svc.alert_columns(tpl["key"]), rows=rows,
            note="Exported from the Alderson Fleet alert view. Rows show the latest 5,000 matching alerts.",
        )
        log_action(store, "alerts.export", actor=user["username"], ip=client_ip(request), object=category or "all",
                   detail={"format": "pdf", "template": tpl["key"], "rows": len(rows)})
        return Response(content=payload, media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="{report_svc.safe_filename("alderson-fleet-alerts-" + (category or "all") + "-" + tpl["key"])}.pdf"'
        })

    @app.get("/alerts/export.docx")
    def alerts_export_docx(request: Request, status: str = "", severity: str = "", category: str = "", agent: str = "",
                           q: str = "", template: str = "audit", title: str = "", subtitle: str = "",
                           prepared_by: str = "", footer: str = "", accent: str = ""):
        user = require_page_user(request)
        rows = report_svc.alert_export_rows(_alert_export_rows(status, severity, category, agent, q, request_language(request)))
        tpl = report_svc.resolve_template(template, default_title="Alert report",
                                          default_subtitle="Filtered alert export from Alderson Fleet",
                                          title=title, subtitle=subtitle, prepared_by=prepared_by, footer=footer, accent=accent)
        sev = {k: sum(1 for r in rows if str(r.get("severity") or "").upper() == k) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        summary = [("Filtered alerts", len(rows)), ("CRITICAL", sev["CRITICAL"]), ("HIGH", sev["HIGH"]),
                   ("MEDIUM", sev["MEDIUM"]), ("LOW", sev["LOW"]), ("Template", tpl["label"]), ("Prepared by", tpl["prepared_by"])]
        chart = report_svc.dashboard_chart_png("alerts", report_svc.summary_dict(summary), rows)
        payload = report_svc.build_docx(
            kind="alerts", title=tpl["title"], subtitle=tpl["subtitle"], prepared_by=tpl["prepared_by"],
            footer=tpl["footer"], accent=tpl["accent"], generated_at=_fmt_ts(utcnow()),
            filter_note=_alert_filter_note(status, severity, category, agent, q), summary=summary,
            chart_bytes=chart, columns=report_svc.alert_columns(tpl["key"]), rows=rows,
            note="Exported from the Alderson Fleet alert view. Rows show the latest 5,000 matching alerts.",
        )
        log_action(store, "alerts.export", actor=user["username"], ip=client_ip(request), object=category or "all",
                   detail={"format": "docx", "template": tpl["key"], "rows": len(rows)})
        return Response(content=payload, media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", headers={
            "Content-Disposition": f'attachment; filename="{report_svc.safe_filename("alderson-fleet-alerts-" + (category or "all") + "-" + tpl["key"])}.docx"'
        })

    @app.get("/alerts/{alert_id}", response_class=HTMLResponse)
    def alert_page(request: Request, alert_id: int):
        require_page_user(request)
        alert = store.query_one(
            "SELECT a.*, ag.host, s.suppressed FROM alerts a LEFT JOIN agents ag ON ag.agent_id = a.agent_id "
            "LEFT JOIN alert_state s ON s.dedupe_key = a.dedupe_key AND a.dedupe_key <> '' WHERE a.id = %s",
            (alert_id,),
        )
        if not alert:
            raise HTTPException(status_code=404, detail="alert not found")
        # same target within 10 minutes; without a target, whatever happened within one minute
        entity = alert["entity_id"] or ""
        span = timedelta(minutes=10 if entity else 1)
        related = store.query(
            "SELECT ts, source, category, raw FROM events WHERE agent_id = %s AND ts BETWEEN %s AND %s "
            "AND (%s = '' OR entity_id = %s) ORDER BY ts DESC LIMIT 30",
            (alert["agent_id"], alert["ts"] - span, alert["ts"] + span, entity, entity),
        )
        for ev in related:
            ev["raw"] = redact(ev["raw"], maxlen=500)
        return page(request, "alert.html", {
            "a": alert, "related": related, "why": alert_svc.ORIGIN_WHY[alert_svc.origin(alert)],
            "steps": alert_svc.NEXT_STEPS.get(alert["category"], alert_svc.DEFAULT_STEPS),
        })

    @app.post("/alerts/{alert_id}/action")
    def alert_action(request: Request, alert_id: int, action: str = Form(...), csrf: str = Form(""),
                     snooze_minutes: int = Form(60), note: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "analyst")
        row = store.query_one("SELECT id, status, agent_id, case_id FROM alerts WHERE id = %s", (alert_id,))
        if not row:
            raise HTTPException(status_code=404, detail="alert not found")
        mapping = {
            "ack": ("acked", "ack_at = now(), ack_by = %s"),
            "false_positive": ("false_positive", "ack_at = coalesce(ack_at, now()), ack_by = %s"),
            "snooze": ("snoozed", "snooze_until = now() + %s * interval '1 minute'"),
            "resolve": ("resolved", "resolved_at = now(), resolved_by = %s"),
            "reopen": ("new", "resolved_at = NULL, resolved_by = %s"),
        }
        if action not in mapping:
            raise HTTPException(status_code=400, detail="unknown action")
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
        delta = (row["status"] == "false_positive") - (new_status == "false_positive")
        if delta and row["case_id"]:
            store.execute(
                "UPDATE cases SET alert_count = GREATEST(alert_count + %s, 0), updated_at = now() WHERE id = %s",
                (delta, row["case_id"]),
            )
        log_action(store, f"alert.{action}", actor=user["username"], ip=client_ip(request), object=str(alert_id),
                   detail={"from": row["status"], "to": new_status})
        return RedirectResponse(request.headers.get("referer") or "/alerts", status_code=303)

    # ------------------------------------------------------------------ cases
    @app.get("/cases", response_class=HTMLResponse)
    def cases_page(request: Request, status: str = ""):
        user = require_page_user(request)
        where = "WHERE c.status = %s" if status else ""
        params = (status,) if status else ()
        rows = store.query(
            f"SELECT c.id, c.ts, c.title, c.severity, c.status, c.agent_id, ag.host, c.alert_count, c.updated_at "
            f"FROM cases c LEFT JOIN agents ag ON ag.agent_id = c.agent_id {where} "
            "ORDER BY c.updated_at DESC LIMIT 500",
            params,
        )
        if status == "open":
            columns = [{"key": "open", "label": "Open", "cases": rows}]
        elif status == "resolved":
            columns = [{"key": "resolved", "label": "Resolved", "cases": rows}]
        else:
            opened = [c for c in rows if c["status"] == "open"]
            resolved = [c for c in rows if c["status"] == "resolved"]
            columns = [
                {"key": "open", "label": "Open", "cases": opened},
                {"key": "resolved", "label": "Resolved", "cases": resolved},
            ]
        return page(request, "cases.html", {"cases": rows, "status": status, "columns": columns})

    @app.get("/cases/{case_id}", response_class=HTMLResponse)
    def case_page(request: Request, case_id: int):
        user = require_page_user(request)
        case = store.query_one("SELECT * FROM cases WHERE id = %s", (case_id,))
        if not case:
            raise HTTPException(status_code=404, detail="case not found")
        notes = store.query("SELECT ts, author, note FROM case_notes WHERE case_id = %s ORDER BY id", (case_id,))
        alerts = store.query(
            "SELECT a.id, a.ts, a.severity, a.title, a.description, a.status, a.agent_id, a.raw, a.syntax_evidence, "
            "a.category, a.entity_id, a.template_key, a.rule_level, a.rule_source, a.rule_tags, a.rule_product, "
            "a.case_id, a.tier, a.source FROM case_alerts ca "
            "JOIN alerts a ON a.id = ca.alert_id WHERE ca.case_id = %s ORDER BY a.ts DESC LIMIT 100",
            (case_id,),
        )
        sev_mix: dict[str, int] = {}
        cat_mix: dict[str, int] = {}
        for a in alerts:
            sev_mix[a["severity"]] = sev_mix.get(a["severity"], 0) + 1
            cat = str(a.get("category") or "")
            if cat:
                cat_mix[cat] = cat_mix.get(cat, 0) + 1
        summary = {
            "by_severity": sev_mix,
            "by_category": sorted(cat_mix.items(), key=lambda kv: (-kv[1], kv[0])),
            "opened": alerts[0]["ts"] if alerts else case["created_at"],
            "latest": alerts[0]["ts"] if alerts else case["updated_at"],
            "entities": sorted({str(a.get("entity_id") or "") for a in alerts if a.get("entity_id")})[:12],
        }
        ai = ai_analyst.status(store, settings)
        ai["latest"], ai_steps = (ai_analyst.latest_run(store, case_id) if ai["enabled"] else (None, []))
        ai["previous"] = ai_analyst.previous_runs(store, case_id) if ai["enabled"] else []
        ai["roles"] = ai_role_catalog()
        ai["labels"] = {r["id"]: r["label"] for r in ai["roles"]}
        ai["can_run"] = user["role"] in ("analyst", "admin")
        return page(request, "case.html", {
            "case": case, "notes": notes, "alerts": alerts, "summary": summary,
            "ai": ai, "ai_steps": ai_steps,
        })

    @app.post("/cases/{case_id}/ai-run")
    def case_ai_run(request: Request, case_id: int, csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "analyst")
        try:
            ai_analyst.start_run(store, settings, case_id, actor=user["username"], ip=client_ip(request))
        except ai_analyst.AIDisabled as exc:
            return RedirectResponse(
                f"/cases/{case_id}?error={urllib.parse.quote_plus(str(exc))}", status_code=303
            )
        except ValueError:
            raise HTTPException(status_code=404, detail="case not found")
        return RedirectResponse(f"/cases/{case_id}?notice=AI+analyst+started#ai-analyst", status_code=303)

    @app.get("/cases/{case_id}/ai-run/latest.json")
    def case_ai_latest(request: Request, case_id: int):
        require_page_user(request)
        st = ai_analyst.status(store, settings)
        run, steps = ai_analyst.latest_run(store, case_id)
        return JSONResponse(jsonable_encoder({
            "enabled": st["enabled"], "configured": st["configured"], "profile": st["profile"],
            "run": run, "steps": steps,
        }))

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
            raise HTTPException(status_code=400, detail="unknown action")
        log_action(store, f"case.{action}", actor=user["username"], ip=client_ip(request), object=str(case_id))
        return RedirectResponse(f"/cases/{case_id}", status_code=303)

    # ------------------------------------------------------------------ compliance
    def _compliance_view(framework: str, status: str, host: str, q: str):
        fws = compliance_svc.load_frameworks()
        selected = framework if framework in fws else (settings.frameworks[0] if settings.frameworks else next(iter(fws)))
        full_post = compliance_svc.posture(store, settings, selected)
        hosts = compliance_svc.posture_hosts(full_post)
        post = compliance_svc.filter_posture(full_post, status=status, host=host, q=q)
        return selected, post, hosts

    def _compliance_filter_note(status: str, host: str, q: str) -> str:
        parts = []
        if status:
            parts.append(f"status={status}")
        if host:
            parts.append(f"server={host}")
        if q:
            parts.append(f"search={q}")
        return "Filters: " + ", ".join(parts) if parts else "No filters applied"

    @app.get("/compliance", response_class=HTMLResponse)
    def compliance_page(request: Request, framework: str = "", status: str = "", host: str = "", q: str = ""):
        user = require_page_user(request)
        selected, post, hosts = _compliance_view(framework, status, host, q)
        s = post["summary"]
        if s.get("fail", 0):
            comp_voice = f"{_num_word(s['fail'])} requirement{_plural(s['fail'])} still need{'' if s['fail'] != 1 else 's'} work."
        elif s.get("not_verified", 0):
            comp_voice = f"{_num_word(s['not_verified'])} requirement{_plural(s['not_verified'])} are waiting for fresh data."
        elif s.get("pass", 0):
            comp_voice = "Every requirement has evidence behind it."
        else:
            comp_voice = "No controls are mapped yet."
        comp_note = (
            f"{s.get('pass', 0)} pass · {s.get('fail', 0)} fail · "
            f"{s.get('not_verified', 0)} waiting for data · {s.get('not_applicable', 0)} not applicable"
        )
        return page(
            request,
            "compliance.html",
            {
                "framework": selected,
                "frameworks": [{"id": k, "title": v.get("title", k)} for k, v in compliance_svc.load_frameworks().items()],
                "post": post,
                "comp_voice": comp_voice,
                "comp_note": comp_note,
                "hosts": hosts,
                "filters": {"status": status, "host": host, "q": q},
            },
        )

    @app.get("/compliance/export.csv")
    def compliance_export(request: Request, framework: str = "", status: str = "", host: str = "", q: str = ""):
        user = require_page_user(request)
        selected, post, _hosts = _compliance_view(framework, status, host, q)
        rows = compliance_svc.evidence_rows_from_post(post, selected)
        csv_text = compliance_svc.evidence_csv(rows)
        log_action(store, "compliance.export", actor=user["username"], ip=client_ip(request), object=selected,
                   detail={"rows": len(rows), "format": "csv", "filters": {"status": status, "host": host, "q": q}})
        return Response(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="alderson-fleet-{selected}-evidence.csv"'},
        )

    @app.get("/compliance/export.json")
    def compliance_export_json(request: Request, framework: str = "", status: str = "", host: str = "", q: str = ""):
        user = require_page_user(request)
        selected, post, _hosts = _compliance_view(framework or (settings.frameworks[0] if settings.frameworks else ""), status, host, q)
        log_action(store, "compliance.export.json", actor=user["username"], ip=client_ip(request), object=selected,
                   detail={"filters": {"status": status, "host": host, "q": q}})
        return JSONResponse(post)

    def _compliance_export_payload(format_name: str, framework: str, status: str, host: str, q: str,
                                   template: str, title: str, subtitle: str, prepared_by: str, footer: str, accent: str):
        selected, post, _hosts = _compliance_view(framework, status, host, q)
        rows = report_svc.compliance_report_rows(post)
        tpl = report_svc.resolve_template(template, default_title="Compliance posture report",
                                          default_subtitle=f"{post['title']} · filtered compliance view",
                                          title=title, subtitle=subtitle, prepared_by=prepared_by, footer=footer, accent=accent)
        s = post["summary"]
        summary = [("Framework", post["title"]), ("Requirements in view", len(post["requirements"])),
                   ("Passing", s.get("pass", 0)), ("Failing", s.get("fail", 0)),
                   ("Waiting for data", s.get("not_verified", 0)), ("Not applicable", s.get("not_applicable", 0)),
                   ("Template", tpl["label"]), ("Prepared by", tpl["prepared_by"])]
        filter_note = _compliance_filter_note(status, host, q)
        note = "Exported from the Alderson Fleet compliance view. Control-to-requirement mappings are an internal working map; have the control owner review them before handing the report to an auditor."
        chart = report_svc.dashboard_chart_png("compliance", post["summary"], rows)
        columns = report_svc.compliance_columns(tpl["key"])
        if format_name == "pdf":
            payload = report_svc.build_pdf(title=tpl["title"], subtitle=tpl["subtitle"], prepared_by=tpl["prepared_by"],
                                           footer=tpl["footer"], accent=tpl["accent"], generated_at=_fmt_ts(utcnow()),
                                           filter_note=filter_note, summary=summary, chart_bytes=chart,
                                           columns=columns, rows=rows, note=note)
            media = "application/pdf"; ext = "pdf"
        elif format_name == "xlsx":
            payload = report_svc.build_xlsx(kind="compliance", title=tpl["title"], subtitle=tpl["subtitle"],
                                            prepared_by=tpl["prepared_by"], footer=tpl["footer"], accent=tpl["accent"],
                                            generated_at=_fmt_ts(utcnow()), filter_note=filter_note, summary=summary,
                                            columns=report_svc.compliance_columns("audit"), rows=rows, note=note)
            media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"; ext = "xlsx"
        else:
            payload = report_svc.build_docx(kind="compliance", title=tpl["title"], subtitle=tpl["subtitle"],
                                            prepared_by=tpl["prepared_by"], footer=tpl["footer"], accent=tpl["accent"],
                                            generated_at=_fmt_ts(utcnow()), filter_note=filter_note, summary=summary,
                                            chart_bytes=chart, columns=columns, rows=rows, note=note)
            media = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"; ext = "docx"
        return payload, media, ext, tpl, selected, len(rows)

    @app.get("/compliance/export.pdf")
    def compliance_export_pdf(request: Request, framework: str = "", status: str = "", host: str = "", q: str = "",
                              template: str = "audit", title: str = "", subtitle: str = "", prepared_by: str = "",
                              footer: str = "", accent: str = ""):
        user = require_page_user(request)
        payload, media, ext, tpl, selected, nrows = _compliance_export_payload(
            "pdf", framework, status, host, q, template, title, subtitle, prepared_by, footer, accent)
        log_action(store, "compliance.export.pdf", actor=user["username"], ip=client_ip(request), object=selected,
                   detail={"rows": nrows, "template": tpl["key"], "filters": {"status": status, "host": host, "q": q}})
        return Response(content=payload, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{report_svc.safe_filename("alderson-fleet-" + selected + "-compliance-" + tpl["key"])}.{ext}"'
        })

    @app.get("/compliance/export.xlsx")
    def compliance_export_xlsx(request: Request, framework: str = "", status: str = "", host: str = "", q: str = "",
                               template: str = "audit", title: str = "", subtitle: str = "", prepared_by: str = "",
                               footer: str = "", accent: str = ""):
        user = require_page_user(request)
        payload, media, ext, tpl, selected, nrows = _compliance_export_payload(
            "xlsx", framework, status, host, q, template, title, subtitle, prepared_by, footer, accent)
        log_action(store, "compliance.export.xlsx", actor=user["username"], ip=client_ip(request), object=selected,
                   detail={"rows": nrows, "template": tpl["key"], "filters": {"status": status, "host": host, "q": q}})
        return Response(content=payload, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{report_svc.safe_filename("alderson-fleet-" + selected + "-compliance-" + tpl["key"])}.{ext}"'
        })

    @app.get("/compliance/export.docx")
    def compliance_export_docx(request: Request, framework: str = "", status: str = "", host: str = "", q: str = "",
                               template: str = "audit", title: str = "", subtitle: str = "", prepared_by: str = "",
                               footer: str = "", accent: str = ""):
        user = require_page_user(request)
        payload, media, ext, tpl, selected, nrows = _compliance_export_payload(
            "docx", framework, status, host, q, template, title, subtitle, prepared_by, footer, accent)
        log_action(store, "compliance.export.docx", actor=user["username"], ip=client_ip(request), object=selected,
                   detail={"rows": nrows, "template": tpl["key"], "filters": {"status": status, "host": host, "q": q}})
        return Response(content=payload, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{report_svc.safe_filename("alderson-fleet-" + selected + "-compliance-" + tpl["key"])}.{ext}"'
        })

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
        return _settings_view(request)

    def _settings_view(request: Request, new_token: str = "", new_secret: str = "") -> HTMLResponse:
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
            "new_token": new_token,
            "new_secret": new_secret,
            "last_digest": store.get_meta("last_digest_ts"),
            "model_ok": store.get_meta("sidecar_last_ok_ts"),
            "model_error": store.get_meta("sidecar_last_error"),
        }
        manager_url = settings.dashboard_url.strip() or str(request.base_url).rstrip("/")
        token_placeholder = new_token or "<TOKEN>"
        install_cmd = (
            "git clone https://github.com/kaiserern/alderson-fleet.git && cd alderson-fleet\n"
            "sudo bash deploy/install-agent.sh \\\n"
            f"  --manager-url {manager_url} \\\n"
            f"  --enroll-token '{token_placeholder}' \\\n"
            "  --host \"$(hostname -s)\""
        )
        ca_hint = ""
        if manager_url.startswith("https://"):
            ca_hint = ("Self-signed certificate: copy /etc/pki/tls/certs/fleet.crt from this host to "
                       "the VM and add --ca-bundle fleet.crt to the command above.")
        active = notify.with_channels(store, settings)
        preview_alert = notify.sample_alert()
        preview = notify.preview_payload(preview_alert, "web-gateway-01", active)
        pref_fields: list[dict] = [
            {"key": "notify_show_server", "label": "Server", "desc": "Hostname or agent id"},
            {"key": "notify_show_category", "label": "Category", "desc": "Sign-in activity, file integrity, ..."},
            {"key": "notify_show_target", "label": "Target", "desc": "IP, file path or entity"},
            {"key": "notify_show_when", "label": "Time", "desc": "When the alert fired"},
            {"key": "notify_show_case", "label": "Case number", "desc": "Grouping in the console"},
            {"key": "notify_show_origin", "label": "Raised by", "desc": "Rule source, MITRE tags and product"},
            {"key": "notify_show_description", "label": "What happened", "desc": "Plain-language cause"},
            {"key": "notify_show_evidence", "label": "Evidence line", "desc": "Raw log excerpt"},
            {"key": "notify_show_steps", "label": "What to check", "desc": "First three investigation prompts"},
            {"key": "notify_show_link", "label": "Alert link", "desc": "Deep link to the alert page"},
        ]
        for item in pref_fields:
            item["value"] = bool(getattr(active, item["key"], True))
        all_categories = not active.notify_categories
        selected_categories = set(active.notify_categories or [])
        alert_categories = [
            {"key": key, "label": label, "checked": all_categories or key in selected_categories}
            for key, label in notify.category_options()
        ]
        evidence_options = sorted({160, 320, 600, 900, int(active.notify_evidence_chars or 320)})
        resp = page(
            request,
            "settings.html",
            {
                "settings": active,
                "prefs": {
                    "all_categories": all_categories,
                    "selected_categories": selected_categories,
                    "evidence_chars": int(active.notify_evidence_chars or 320),
                },
                "pref_fields": pref_fields,
                "alert_categories": alert_categories,
                "evidence_options": evidence_options,
                "preview_alert": preview["telegram"],
                "preview_teams": preview["teams"],
                "preview_when": notify._when(preview_alert.get("ts")),
                "groups": groups,
                "tokens": tokens,
                "users": users,
                "agents": agents,
                "state": state,
                "roles": ROLES,
                "install_cmd": install_cmd,
                "ca_hint": ca_hint,
                "schedule": scheduler_svc.schedule_config(store, settings),
                "cluster": cluster_svc.nodes(store, settings),
                "cluster_leader": cluster_svc.scheduler_leader(store),
                "node_id": getattr(app.state, "node_id", "") or cluster_svc.node_identity(settings),
                "wazuh_api_port": settings.wazuh_api_port,
                "ai": {**ai_analyst.status(store, settings), "roles": ai_role_catalog(), "groups": ai_role_groups()},
            },
        )
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post("/settings/token")
    def settings_token(request: Request, group: str = Form("default"), ttl_hours: int = Form(24), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        out = agent_svc.create_enroll_token(store, group_name=group or "default", created_by=user["username"], ttl_hours=max(1, min(ttl_hours, 168)))
        # rendered here, not passed in a redirect URL: those end up in access logs and history
        return _settings_view(request, new_token=out["token"])

    @app.post("/settings/group")
    def settings_group(request: Request, group: str = Form(...), config_text: str = Form(""), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        try:
            parsed = json.loads(config_text)
            if not isinstance(parsed, dict):
                raise ValueError("config must be a JSON object")
        except Exception as exc:  # noqa: BLE001
            return RedirectResponse(f"/settings?error={str(exc)[:120]}", status_code=303)
        agent_svc.set_group_config(store, group.strip() or "default", parsed, actor=user["username"], ip=client_ip(request))
        return RedirectResponse("/settings?notice=group+config+saved", status_code=303)

    @app.post("/settings/user")
    def settings_user(request: Request, username: str = Form(...), password: str = Form(...), role: str = Form("viewer"),
                      csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        err = security.password_policy_error(password)
        if err or role not in ROLES:
            return RedirectResponse(f"/settings?error={err or 'unknown role'}", status_code=303)
        try:
            store.execute(
                "INSERT INTO users(username, password_hash, role) VALUES (%s, %s, %s)",
                (username.strip().lower()[:64], security.hash_password(password), role),
            )
        except Exception:  # duplicate username
            return RedirectResponse("/settings?error=username+already+exists", status_code=303)
        log_action(store, "user.create", actor=user["username"], ip=client_ip(request), object=username, detail={"role": role})
        return RedirectResponse("/settings?notice=user+created", status_code=303)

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
        return RedirectResponse("/settings?notice=password+changed", status_code=303)

    @app.post("/settings/agent/{agent_id}/revoke")
    def settings_revoke(request: Request, agent_id: str, csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        agent_svc.revoke_agent(store, agent_id, actor=user["username"], ip=client_ip(request))
        return RedirectResponse(f"/hosts/{agent_id}?notice=agent+revoked", status_code=303)

    @app.post("/settings/agent/{agent_id}/rotate")
    def settings_rotate(request: Request, agent_id: str, csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        secret = agent_svc.rotate_secret(store, agent_id, actor=user["username"], ip=client_ip(request))
        return _settings_view(request, new_secret=secret)

    @app.post("/settings/ai")
    def settings_ai(request: Request, ai_enabled: str = Form("0"), ai_profile: str = Form("core"),
                    csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        profile = ai_profile if ai_profile in ("core", "extended") else "core"
        enabled = ai_enabled in ("1", "on", "true", "yes")
        if enabled and not ai_analyst.configured(settings):
            return RedirectResponse(
                "/settings?error=AI+model+endpoint+is+not+configured+in+manager.env#ai-analyst", status_code=303
            )
        store.set_meta("ai_enabled", "1" if enabled else "0")
        store.set_meta("ai_profile", profile)
        log_action(store, "ai.settings.update", actor=user["username"], ip=client_ip(request),
                   object="ai-analyst", detail={"enabled": enabled, "profile": profile})
        return RedirectResponse("/settings?notice=AI+analyst+settings+saved#ai-analyst", status_code=303)

    @app.post("/settings/maintenance")
    def settings_maintenance(request: Request, action: str = Form(...), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        if action == "retention":
            counts = maintenance.run_retention(store, settings)
            return RedirectResponse(f"/settings?notice=retention+done+{json.dumps(counts)[:200]}", status_code=303)
        if action == "backup":
            try:
                out = maintenance.backup_now(settings)
            except Exception:  # noqa: BLE001
                log.exception("backup failed")
                return RedirectResponse("/settings?error=backup+failed,+see+the+manager+log", status_code=303)
            log_action(store, "backup.run", actor=user["username"], ip=client_ip(request), object=out["file"])
            return RedirectResponse(f"/settings?notice=backup+ok+{out['bytes']}+bytes", status_code=303)
        if action == "restore_drill":
            try:
                out = maintenance.restore_drill(settings)
            except Exception:  # noqa: BLE001
                log.exception("restore drill failed")
                return RedirectResponse("/settings?error=restore+failed,+see+the+manager+log", status_code=303)
            log_action(store, "restore.drill", actor=user["username"], ip=client_ip(request), object=out["dump"],
                       detail={"match": out["match"]})
            return RedirectResponse(f"/settings?notice=restore+drill+match={out['match']}", status_code=303)
        raise HTTPException(status_code=400, detail="unknown action")

    @app.post("/settings/schedule")
    def settings_schedule(request: Request, digest_enabled: str = Form("0"), digest_time: str = Form("08:00"),
                          retention_enabled: str = Form("0"), retention_time: str = Form("03:00"),
                          csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        try:
            scheduler_svc.save_schedule(
                store,
                digest_enabled=digest_enabled in ("1", "on", "true", "yes"),
                digest_time=digest_time,
                retention_enabled=retention_enabled in ("1", "on", "true", "yes"),
                retention_time=retention_time,
                actor=user["username"],
                ip=client_ip(request),
            )
        except Exception as exc:  # noqa: BLE001
            return RedirectResponse(f"/settings?error={str(exc)[:120]}", status_code=303)
        return RedirectResponse("/settings?notice=schedule+saved", status_code=303)

    @app.post("/settings/channels")
    def settings_channels(request: Request, action: str = Form("save"), telegram_token: str = Form(""),
                          telegram_chat: str = Form(""), teams_webhook: str = Form(""),
                          teams_default_conversation_id: str = Form(""), dashboard_url: str = Form(""),
                          csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")

        def back(kind: str, text: str) -> RedirectResponse:
            return RedirectResponse(f"/settings?{kind}={urllib.parse.quote_plus(text)}#automation", status_code=303)

        if action == "off_telegram":
            values = {"telegram_token": "", "telegram_chat": ""}
        elif action == "off_teams":
            values = {"teams_webhook": "", "teams_default_conversation_id": ""}
        else:
            values = {"telegram_chat": telegram_chat, "dashboard_url": dashboard_url,
                      "teams_default_conversation_id": teams_default_conversation_id}
            # secrets are never sent back to the browser, so an empty field means "keep"
            values |= {k: v for k, v in (("telegram_token", telegram_token), ("teams_webhook", teams_webhook)) if v.strip()}
        try:
            changed = notify.save_channels(store, settings, values)
        except ValueError as exc:
            return back("error", str(exc))
        if changed:
            log_action(store, "channels.update", actor=user["username"], ip=client_ip(request), object="notifications",
                       detail={"changed": changed})
        if action != "test":
            return back("notice", "Notification settings saved")
        active = notify.with_channels(store, settings)
        sample = notify.sample_alert()
        results = {}
        if active.telegram_configured:
            results["Telegram"] = notify.send_telegram(active, notify.format_alert_telegram(sample, "web-gateway-01", active))
        if active.teams_configured:
            results["Teams"] = notify.send_teams(active, notify.build_teams_card(sample, "web-gateway-01", active))
        if not results:
            return back("error", "Nothing to test: fill in the Telegram token and chat id, or the Teams webhook")
        sent_word = "terkirim" if request_language(request) == "id" else "sent"
        text = " · ".join(f"{name}: {err or sent_word}" for name, err in results.items())
        return back("error" if any(results.values()) else "notice", text)

    @app.get("/settings/alert-preview")
    def settings_alert_preview(request: Request):
        """Live preview for the Settings form; no value is saved."""
        require_page_user(request)
        active = notify.with_channels(store, settings)
        q = request.query_params
        if q:
            values: dict = {}
            for field in notify.SHOW_FIELDS:
                values[field] = str(q.get(field) or "").lower() in ("1", "true", "yes", "on")
            values["notify_min_severity"] = q.get("notify_min_severity") or active.notify_min_severity
            if str(q.get("all_categories") or "").lower() in ("1", "true", "yes", "on"):
                values["notify_categories"] = []
            else:
                values["notify_categories"] = [str(x) for x in q.getlist("categories")] if hasattr(q, "getlist") else []
            values["notify_evidence_chars"] = q.get("notify_evidence_chars") or active.notify_evidence_chars
            values["notify_footer"] = q.get("notify_footer") or ""
            active = notify.apply_alert_prefs(active, values, strict=False)
        payload = notify.preview_payload(notify.sample_alert(), "web-gateway-01", active)
        return JSONResponse(payload)

    @app.post("/settings/alert-prefs")
    async def settings_alert_prefs(request: Request):
        # thread: the test send waits on Telegram/Teams and would freeze ingest on the event loop
        return await run_in_threadpool(_save_alert_prefs, request, await request.form())

    def _save_alert_prefs(request: Request, form):
        user = require_page_user(request)
        check_csrf(request, user, str(form.get("csrf") or ""))
        require_role(user, "admin")
        action = str(form.get("action") or "save")

        def back(kind: str, text: str) -> RedirectResponse:
            return RedirectResponse(f"/settings?{kind}={urllib.parse.quote_plus(text)}#alert-design", status_code=303)

        checked_true = lambda name: str(form.get(name) or "").lower() in ("1", "true", "yes", "on")
        cats = [str(x) for x in form.getlist("categories")] if hasattr(form, "getlist") else []
        all_categories = checked_true("all_categories")
        if not all_categories and not cats:
            return back("error", "Pick at least one alert category, or choose All categories")
        values: dict = {
            "notify_min_severity": str(form.get("notify_min_severity") or "HIGH"),
            "notify_categories": [] if all_categories else cats,
            "notify_evidence_chars": str(form.get("notify_evidence_chars") or "320"),
            "notify_footer": str(form.get("notify_footer") or ""),
            "notify_language": str(form.get("notify_language") or ""),
        }
        for field in notify.SHOW_FIELDS:
            values[field] = checked_true(field)
        try:
            changed = notify.save_alert_prefs(store, settings, values)
        except ValueError as exc:
            return back("error", str(exc))
        if changed:
            log_action(store, "notify.prefs.update", actor=user["username"], ip=client_ip(request),
                       object="notifications", detail={"changed": changed})
        if action != "test":
            return back("notice", "Alert settings saved")
        active = notify.with_channels(store, settings)
        sample = notify.sample_alert()
        results = {}
        if active.telegram_configured:
            results["Telegram"] = notify.send_telegram(active, notify.format_alert_telegram(sample, "web-gateway-01", active))
        if active.teams_configured:
            results["Teams"] = notify.send_teams(active, notify.build_teams_card(sample, "web-gateway-01", active))
        if not results:
            return back("error", "Nothing to test: configure Telegram or Teams above")
        sent_word = "terkirim" if request_language(request) == "id" else "sent"
        text = " · ".join(f"{name}: {err or sent_word}" for name, err in results.items())
        return back("error" if any(results.values()) else "notice", text)

    @app.post("/settings/digest")
    def settings_digest(request: Request, csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "analyst")
        from .maintenance import send_digest

        out = send_digest(store, settings)
        sent = ",".join(k for k, v in out["sent"].items() if v) or "none"
        log_action(store, "digest.send", actor=user["username"], ip=client_ip(request), detail=out["sent"])
        return RedirectResponse(f"/settings?notice=digest+sent+{sent}", status_code=303)

    # ------------------------------------------------------------------ host tasks / active response
    @app.post("/hosts/{agent_id}/task")
    def host_task(request: Request, agent_id: str, task_type: str = Form(...), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "analyst")
        allowed = {"sca_scan", "fim_scan", "vuln_scan", "inventory"}
        if task_type not in allowed:
            raise HTTPException(status_code=400, detail="unknown task")
        agent_svc.create_task(store, agent_id, task_type, {}, created_by=user["username"], ip=client_ip(request))
        return RedirectResponse(f"/hosts/{agent_id}?notice=task+{task_type}+queued", status_code=303)

    @app.post("/hosts/{agent_id}/response")
    def host_response(request: Request, agent_id: str, target: str = Form(""), ttl_sec: int = Form(300), csrf: str = Form("")):
        user = require_page_user(request)
        check_csrf(request, user, csrf)
        require_role(user, "admin")
        cfg = agent_svc.group_config(store, agent_id).get("config") or {}
        ar = cfg.get("active_response") or {}
        if not ar.get("enabled"):
            raise HTTPException(status_code=403, detail="active response is not allowed for this group")
        if "block_ip" not in (ar.get("allowed_actions") or []):
            raise HTTPException(status_code=403, detail="block_ip is not allowed")
        max_ttl = int(ar.get("max_ttl_sec") or 900)
        ttl_sec = max(30, min(int(ttl_sec or 300), max_ttl))
        import ipaddress

        try:
            addr = ipaddress.ip_address(target.strip())
            if addr.version != 4 or not addr.is_global:  # the agent's nft set is ipv4_addr
                raise ValueError("only public IPv4 addresses can be blocked")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"invalid target: {exc}")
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
        return RedirectResponse(f"/hosts/{agent_id}?notice=block+IP+sent", status_code=303)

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

    @app.get("/api/managers")
    def api_managers(request: Request):
        require_page_user(request)
        node_id = getattr(app.state, "node_id", "") or cluster_svc.node_identity(settings)
        leader = cluster_svc.scheduler_leader(store)
        rows = cluster_svc.nodes(store, settings)
        return {
            "node_id": node_id,
            "leader": leader,
            "is_leader": leader == node_id,
            "managers": [
                {**n, "is_leader": n["node_id"] == leader, "is_self": n["node_id"] == node_id} for n in rows
            ],
        }

    @app.get("/api/posture/{framework}")
    def api_posture(request: Request, framework: str):
        require_page_user(request)
        return JSONResponse(compliance_svc.posture(store, settings, framework))

    return app


app = create_app()
