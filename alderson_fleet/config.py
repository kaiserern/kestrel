"""Runtime settings for the manager; environment variables override defaults."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default=None):
    value = os.environ.get(name)
    return value if value not in (None, "") else default


@dataclass
class Settings:
    dsn: str = ""
    sidecar_url: str = "http://127.0.0.1:8097"
    site: str = "office"
    tenant: str = "fleet"
    alert_tiers: tuple[str, ...] = ("incident_page", "auto_block")
    cooldown_sec: int = 600
    max_alerts_per_min: int = 8
    agent_stale_sec: int = 180
    sca_stale_hours: int = 26
    vuln_stale_hours: int = 49
    fim_stale_hours: int = 2
    backup_stale_hours: int = 26
    event_retention_days: int = 365
    fim_change_retention_days: int = 365
    alert_retention_days: int = 365
    scan_retention_days: int = 365
    audit_retention_days: int = 365
    backup_dir: str = "/var/backups/alderson-fleet"
    telegram_token: str = ""
    telegram_chat: str = ""
    teams_webhook: str = ""
    dashboard_url: str = ""
    notify_min_severity: str = "HIGH"
    session_cookie: str = "alfleet_session"
    cookie_secure: bool = False
    enrollment_ttl_hours: int = 24
    frameworks: list[str] = field(default_factory=lambda: ["pci_dss", "iso_27001"])

    @classmethod
    def from_env(cls) -> "Settings":
        cfg = cls()
        cfg.dsn = _env("ALDFLEET_PG_DSN", "")
        cfg.sidecar_url = _env("ALDFLEET_SIDECAR_URL", cfg.sidecar_url).rstrip("/")
        cfg.site = _env("ALDFLEET_SITE", cfg.site)
        cfg.tenant = _env("ALDFLEET_TENANT", cfg.tenant)
        cfg.agent_stale_sec = int(_env("ALDFLEET_AGENT_STALE_SEC", cfg.agent_stale_sec))
        cfg.event_retention_days = int(_env("ALDFLEET_EVENT_RETENTION_DAYS", cfg.event_retention_days))
        cfg.fim_change_retention_days = int(_env("ALDFLEET_FIM_RETENTION_DAYS", cfg.fim_change_retention_days))
        cfg.alert_retention_days = int(_env("ALDFLEET_ALERT_RETENTION_DAYS", cfg.alert_retention_days))
        cfg.scan_retention_days = int(_env("ALDFLEET_SCAN_RETENTION_DAYS", cfg.scan_retention_days))
        cfg.audit_retention_days = int(_env("ALDFLEET_AUDIT_RETENTION_DAYS", cfg.audit_retention_days))
        cfg.backup_dir = _env("ALDFLEET_BACKUP_DIR", cfg.backup_dir)
        token_file = _env("ALDFLEET_TELEGRAM_TOKEN_FILE", "")
        if token_file and Path(token_file).exists():
            for line in Path(token_file).read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("TELEGRAM_BOT_TOKEN="):
                    cfg.telegram_token = line.split("=", 1)[1].strip().strip('"').strip("'")
                elif line.startswith("TELEGRAM_CHAT_ID="):
                    cfg.telegram_chat = line.split("=", 1)[1].strip().strip('"').strip("'")
        cfg.telegram_token = _env("ALDFLEET_TELEGRAM_TOKEN", cfg.telegram_token)
        cfg.telegram_chat = _env("ALDFLEET_TELEGRAM_CHAT", cfg.telegram_chat)
        cfg.teams_webhook = _env("ALDFLEET_TEAMS_WEBHOOK", cfg.teams_webhook)
        cfg.dashboard_url = _env("ALDFLEET_DASHBOARD_URL", cfg.dashboard_url)
        cfg.notify_min_severity = (_env("ALDFLEET_NOTIFY_MIN_SEVERITY", cfg.notify_min_severity) or "HIGH").upper()
        cfg.cookie_secure = _env("ALDFLEET_COOKIE_SECURE", "0") in ("1", "true", "yes")
        frameworks = _env("ALDFLEET_FRAMEWORKS")
        if frameworks:
            cfg.frameworks = [x.strip() for x in frameworks.split(",") if x.strip()]
        return cfg

    def public_dict(self) -> dict:
        return {
            "site": self.site,
            "tenant": self.tenant,
            "alert_tiers": list(self.alert_tiers),
            "event_retention_days": self.event_retention_days,
            "alert_retention_days": self.alert_retention_days,
            "agent_stale_sec": self.agent_stale_sec,
            "telegram_configured": bool(self.telegram_token and self.telegram_chat),
            "teams_configured": bool(self.teams_webhook),
        }
