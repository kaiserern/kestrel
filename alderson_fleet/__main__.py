"""Command line entry point: python -m alderson_fleet <command>."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

# Manager-only imports are done lazily inside cmd_manager so the agent install
# works with only PyYAML (no psycopg needed on agent hosts).


def cmd_agent(args) -> int:
    from .agent.config import AgentConfig
    from .agent.main import Agent, install_signal_handlers

    cfg = AgentConfig.load(args.config)
    if args.manager:
        cfg.manager_url = args.manager
    token = args.token or os.environ.get("ALDFLEET_ENROLL_TOKEN")  # env: not visible in ps
    if token:
        cfg.enroll_token = token
    if args.site:
        cfg.site = args.site
    if args.host:
        cfg.host = args.host
    if args.no_tls_verify:
        cfg.tls_verify = False
    if getattr(args, "ca_bundle", ""):
        cfg.ca_bundle = args.ca_bundle
    if args.state_dir:
        cfg.state_dir = args.state_dir
    if args.log_dir:
        cfg.log_dir = args.log_dir
    agent = Agent(cfg, args.config, dry_run=args.dry_run)
    if args.subcommand == "enroll":
        out = agent.client.enroll(cfg.enroll_token)
        cfg.agent_id = out["agent_id"]
        cfg.secret = out["secret"]
        cfg.enroll_token = ""
        cfg.config_rev = int(out.get("config_rev") or 0)
        cfg.save(args.config)
        agent.refresh_config(force=True)
        print(json.dumps({"agent_id": cfg.agent_id, "group": out.get("group")}, indent=2))
        return 0
    if args.subcommand == "once":
        print(json.dumps(agent.once(with_vuln=args.vuln), indent=2, default=str))
        return 0
    install_signal_handlers(agent)
    return agent.run()


def _run_with_wazuh_api(uvicorn, host: str, port: int, wazuh_port: int, log_level: str) -> int:
    """Dashboard/API and the Wazuh-compatible API in one process, on two ports."""
    import asyncio

    async def serve_both() -> None:
        main = uvicorn.Server(uvicorn.Config("alderson_fleet.manager.app:app", host=host, port=port, log_level=log_level))
        wazuh = uvicorn.Server(uvicorn.Config("alderson_fleet.manager.wazuh_api:make_wazuh_app", host=host,
                                              port=wazuh_port, log_level=log_level, factory=True))
        await asyncio.gather(main.serve(), wazuh.serve())

    asyncio.run(serve_both())
    return 0


def cmd_manager(args) -> int:
    import uvicorn

    from .config import Settings
    from .store import get_store

    if args.subcommand == "run":
        wazuh_port = int(getattr(args, "wazuh_port", 0) or Settings.from_env().wazuh_api_port or 0)
        if not wazuh_port:
            uvicorn.run("alderson_fleet.manager.app:app", host=args.host, port=args.port, log_level=args.log_level)
            return 0
        if wazuh_port == args.port:
            print("--wazuh-port must differ from --port", file=sys.stderr)
            return 2
        return _run_with_wazuh_api(uvicorn, args.host, args.port, wazuh_port, args.log_level)
    settings = Settings.from_env()
    store = get_store(settings.dsn or None)
    store.migrate()
    if args.subcommand == "create-admin":
        from .manager import security

        if args.if_absent and store.query_one("SELECT 1 FROM users WHERE username = %s", (args.username.lower(),)):
            print(json.dumps({"username": args.username.lower(), "unchanged": True}))
            return 0
        password = os.environ.get("ALDFLEET_ADMIN_PASSWORD") or args.password
        if not password:
            print("set ALDFLEET_ADMIN_PASSWORD or pass --password", file=sys.stderr)
            return 2
        err = security.password_policy_error(password)
        if err:
            print(f"password rejected: {err}", file=sys.stderr)
            return 2
        row = store.insert(
            "INSERT INTO users(username, password_hash, role) VALUES (%s, %s, 'admin') "
            "ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash, role = 'admin'",
            (args.username.lower(), security.hash_password(password)),
        )
        print(json.dumps({"username": args.username.lower(), "id": (row or {}).get("id")}))
        return 0
    if args.subcommand == "token":
        from .manager import agents as agent_svc

        out = agent_svc.create_enroll_token(store, group_name=args.group, created_by="cli", ttl_hours=args.ttl_hours)
        print(json.dumps({"token": out["token"], "group": out["group"], "expires_at": out["expires_at"]}))
        return 0
    if args.subcommand == "digest":
        from .manager.maintenance import daily_digest, send_digest

        if getattr(args, "send", False):
            out = send_digest(store, settings)
            print(out["text"])
            print(json.dumps({"sent": out["sent"]}))
        else:
            from .manager.notify import with_channels

            print(daily_digest(store, with_channels(store, settings)))
        return 0
    if args.subcommand == "test-notify":
        from .manager import notify

        settings = notify.with_channels(store, settings)
        sample = {
            "id": 0,
            "ts": __import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            "severity": "HIGH",
            "category": "fim",
            "title": "File integrity: created /etc/cron.d/alderson-test",
            "entity_id": "file:/etc/cron.d/alderson-test",
            "agent_id": "test-host-000000",
            "case_id": 0,
        }
        channel = getattr(args, "channel", "all")
        out = {"telegram": False, "teams": False, "email": False}
        if channel in ("all", "telegram") and settings.telegram_token and settings.telegram_chat:
            out["telegram"] = notify.post_telegram(
                settings, notify.format_alert_telegram(sample, "alderson-test-host", settings)
            )
        if channel in ("all", "teams") and settings.teams_webhook:
            out["teams"] = notify.post_teams(settings, notify.build_teams_card(sample, "alderson-test-host", settings))
        if channel in ("all", "email") and notify.email_ready(settings):
            subject, body = notify.format_alert_email(sample, "alderson-test-host", settings)
            out["email"] = notify.post_email(settings, subject, body)
        print(json.dumps({"channel": channel, "sent": out}))
        return 0 if any(out.values()) else 1
    if args.subcommand == "retention":
        from .manager.maintenance import run_retention

        print(json.dumps(run_retention(store, settings)))
        return 0
    if args.subcommand == "backup":
        from .manager.maintenance import backup_now

        print(json.dumps(backup_now(settings, keep=args.keep)))
        return 0
    if args.subcommand == "restore-drill":
        from .manager.maintenance import restore_drill

        out = restore_drill(settings, args.dump or None)
        print(json.dumps(out, indent=2, default=str))
        return 0 if out["match"] else 1
    if args.subcommand == "archive-verify":
        from .manager.archive import verify

        out = verify(store, settings, args.day)
        print(json.dumps(out, indent=2))
        return 0 if out["ok"] else 1
    if args.subcommand == "archive-restore":
        from .manager.archive import restore

        print(json.dumps({"table": "events_restored", "events": restore(settings, args.day, args.agent)}))
        return 0
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="alderson-fleet", description="Alderson Fleet manager/agent CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_agent = sub.add_parser("agent", help="agent commands")
    p_agent.add_argument("subcommand", choices=["run", "enroll", "once"], nargs="?", default="run")
    p_agent.add_argument("--config", default="/etc/alderson-fleet/agent.json")
    p_agent.add_argument("--manager")
    p_agent.add_argument("--token")
    p_agent.add_argument("--site")
    p_agent.add_argument("--host")
    p_agent.add_argument("--state-dir")
    p_agent.add_argument("--log-dir")
    p_agent.add_argument("--no-tls-verify", action="store_true")
    p_agent.add_argument("--ca-bundle", default="")
    p_agent.add_argument("--dry-run", action="store_true")
    p_agent.add_argument("--vuln", action="store_true")

    p_mgr = sub.add_parser("manager", help="manager commands")
    p_mgr.add_argument(
        "subcommand",
        choices=["run", "create-admin", "token", "digest", "test-notify", "retention", "backup", "restore-drill",
                 "archive-verify", "archive-restore"],
    )
    p_mgr.add_argument("--host", default="127.0.0.1")
    p_mgr.add_argument("--port", type=int, default=8100)
    p_mgr.add_argument("--log-level", default="info")
    p_mgr.add_argument("--wazuh-port", type=int, default=0,
                       help="also serve the Wazuh-compatible API on this port (0 = ALDFLEET_WAZUH_API_PORT)")
    p_mgr.add_argument("--username", default="admin")
    p_mgr.add_argument("--password", default="")
    p_mgr.add_argument("--if-absent", action="store_true", help="create-admin: keep an existing user's password")
    p_mgr.add_argument("--keep", type=int, default=7)
    p_mgr.add_argument("--dump", default="")
    p_mgr.add_argument("--day", default="", help="archive-verify / archive-restore: YYYY-MM-DD in UTC")
    p_mgr.add_argument("--agent", default="", help="archive-restore: this agent id only")
    p_mgr.add_argument("--group", default="default")
    p_mgr.add_argument("--ttl-hours", type=int, default=24)
    p_mgr.add_argument("--send", action="store_true", help="digest: also send to Telegram/Teams")
    p_mgr.add_argument("--channel", default="all", choices=["all", "telegram", "teams", "email"],
                       help="test-notify channel")

    args = parser.parse_args(argv)
    if args.command == "agent":
        return cmd_agent(args)
    return cmd_manager(args)


if __name__ == "__main__":
    raise SystemExit(main())
