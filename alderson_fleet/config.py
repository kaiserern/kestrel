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
    max_alerts_per_min: int = 60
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
    teams_default_conversation_id: str = ""
    dashboard_url: str = ""
    default_language: str = "en"
    notify_language: str = ""
    notify_min_severity: str = "HIGH"
    notify_categories: list[str] = field(default_factory=list)
    notify_show_when: bool = True
    notify_show_server: bool = True
    notify_show_category: bool = True
    notify_show_target: bool = True
    notify_show_case: bool = True
    notify_show_origin: bool = True
    notify_show_description: bool = True
    notify_show_evidence: bool = True
    notify_show_steps: bool = True
    notify_show_link: bool = True
    notify_evidence_chars: int = 320
    notify_footer: str = ""
    notify_mode: str = "incident"  # or "alert": one message per alert
    notify_wait_min: int = 5
    notify_group_exclude: str = ""  # proxies and scanners: never group on these addresses
    session_cookie: str = "alfleet_session"
    cookie_secure: bool = False
    enrollment_ttl_hours: int = 24
    frameworks: list[str] = field(default_factory=lambda: ["pci_dss", "iso_27001"])
    ioc_file: str = ""
    ioc_feed_urls: list[str] = field(default_factory=lambda: [])
    ioc_feed_enabled: bool = False
    source_silence_min: int = 60
    source_silence_skip: list[str] = field(default_factory=lambda: [
        "journald:apt*", "journald:unattended*", "journald:dpkg*", "journald:fwupd*",
        "journald:anacron*", "journald:man-db*", "journald:CRON", "journald:bash",
        "journald:backup-db.sh", "journald:dailyaidecheck",
        "file:/var/log/apt/*", "file:/var/log/dpkg.log",
        "file:/var/log/unattended-upgrades/*", "file:/var/log/aide/*",
    ])
    audit_event_retention_days: int = 365
    store_audit_raw: bool = False
    syslog_token: str = ""
    syslog_allow: list[str] = field(default_factory=list)
    sidecar_urls: list[str] = field(default_factory=list)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: list[str] = field(default_factory=list)
    smtp_starttls: bool = True
    smtp_ssl: bool = False
    digest_enabled: bool = True
    digest_time: str = "08:00"
    retention_schedule_enabled: bool = True
    retention_schedule_time: str = "03:00"
    scheduler_enabled: bool = True
    node_id: str = ""
    node_url: str = ""
    state_dir: str = "/var/lib/alderson-fleet"
    archive_dir: str = "/var/lib/alderson-fleet/archive"
    archive_binary: str = ""
    feeds_dir: str = ""
    scanner_binary: str = ""
    node_stale_sec: int = 45
    wazuh_api_port: int = 0
    wazuh_jwt_secret: str = ""
    ai_base_url: str = ""
    ai_model: str = ""
    ai_api_key: str = ""
    ai_timeout_sec: int = 60
    ingest_ml_mode: str = "all"
    ingest_ml_sample_every: int = 100

    @classmethod
    def from_env(cls) -> "Settings":
        cfg = cls()
        cfg.dsn = _env("ALDFLEET_PG_DSN", "")
        cfg.sidecar_url = _env("ALDFLEET_SIDECAR_URL", cfg.sidecar_url).rstrip("/")
        urls = _env("ALDFLEET_SIDECAR_URLS", "")
        cfg.sidecar_urls = [u.strip().rstrip("/") for u in urls.split(",") if u.strip()] or [cfg.sidecar_url]
        cfg.ioc_file = _env("ALDFLEET_IOC_FILE", "")
        cfg.ioc_feed_urls = [x.strip() for x in (_env("ALDFLEET_IOC_FEED_URLS", "") or "").split(",") if x.strip()]
        cfg.ioc_feed_enabled = _env("ALDFLEET_IOC_FEED_ENABLED", "1" if cfg.ioc_feed_urls else "0") in ("1", "true", "yes", "on")
        cfg.source_silence_min = max(1, int(_env("ALDFLEET_SOURCE_SILENCE_MIN", cfg.source_silence_min)))
        extra_skip = [x.strip() for x in (_env("ALDFLEET_SOURCE_SILENCE_SKIP", "") or "").split(",") if x.strip()]
        if extra_skip:
            cfg.source_silence_skip = list(cfg.source_silence_skip) + extra_skip
        cfg.audit_event_retention_days = max(1, int(_env("ALDFLEET_AUDIT_EVENT_RETENTION_DAYS", cfg.audit_event_retention_days)))
        cfg.store_audit_raw = _env("ALDFLEET_STORE_AUDIT_RAW", "0") in ("1", "true", "yes", "on")
        cfg.syslog_token = _env("ALDFLEET_SYSLOG_TOKEN", "") or ""
        cfg.syslog_allow = [x.strip() for x in (_env("ALDFLEET_SYSLOG_ALLOW", "") or "").split(",") if x.strip()]
        cfg.smtp_host = _env("ALDFLEET_SMTP_HOST", "")
        cfg.smtp_port = int(_env("ALDFLEET_SMTP_PORT", cfg.smtp_port))
        cfg.smtp_user = _env("ALDFLEET_SMTP_USER", "")
        smtp_pw = _env("ALDFLEET_SMTP_PASSWORD", "")
        smtp_pw_file = _env("ALDFLEET_SMTP_PASSWORD_FILE", "")
        if not smtp_pw and smtp_pw_file and Path(smtp_pw_file).exists():
            smtp_pw = Path(smtp_pw_file).read_text(encoding="utf-8").strip()
        cfg.smtp_password = smtp_pw
        cfg.smtp_from = _env("ALDFLEET_SMTP_FROM", cfg.smtp_user)
        cfg.smtp_to = [x.strip() for x in (_env("ALDFLEET_SMTP_TO", "") or "").split(",") if x.strip()]
        cfg.smtp_starttls = _env("ALDFLEET_SMTP_STARTTLS", "1") in ("1", "true", "yes")
        cfg.smtp_ssl = _env("ALDFLEET_SMTP_SSL", "0") in ("1", "true", "yes")
        cfg.digest_enabled = _env("ALDFLEET_DIGEST_ENABLED", "1") in ("1", "true", "yes")
        cfg.digest_time = _env("ALDFLEET_DIGEST_TIME", cfg.digest_time)
        cfg.retention_schedule_enabled = _env("ALDFLEET_RETENTION_SCHEDULE", "1") in ("1", "true", "yes")
        cfg.retention_schedule_time = _env("ALDFLEET_RETENTION_TIME", cfg.retention_schedule_time)
        cfg.scheduler_enabled = _env("ALDFLEET_SCHEDULER", "1") in ("1", "true", "yes")
        cfg.node_id = _env("ALDFLEET_NODE_ID", "")
        cfg.node_url = _env("ALDFLEET_NODE_URL", "")
        cfg.state_dir = _env("ALDFLEET_STATE_DIR", cfg.state_dir)
        if cfg.ioc_feed_enabled and not cfg.ioc_file:  # the feed writes here, so detection must read it too
            cfg.ioc_file = f"{cfg.state_dir}/iocs.yaml"
        cfg.archive_dir = _env("ALDFLEET_ARCHIVE_DIR", cfg.archive_dir)
        cfg.archive_binary = _env("ALDFLEET_ARCHIVE_BINARY", cfg.archive_binary)
        cfg.feeds_dir = _env("ALDFLEET_FEEDS_DIR", cfg.feeds_dir)
        cfg.scanner_binary = _env("ALDFLEET_SCANNER_BINARY", cfg.scanner_binary)
        cfg.node_stale_sec = int(_env("ALDFLEET_NODE_STALE_SEC", cfg.node_stale_sec))
        cfg.wazuh_api_port = int(_env("ALDFLEET_WAZUH_API_PORT", cfg.wazuh_api_port))
        cfg.wazuh_jwt_secret = _env("ALDFLEET_WAZUH_JWT_SECRET", "")
        cfg.ai_base_url = (_env("ALDFLEET_AI_BASE_URL", "") or "").rstrip("/")
        cfg.ai_model = _env("ALDFLEET_AI_MODEL", "") or ""
        cfg.ai_api_key = _env("ALDFLEET_AI_API_KEY", "") or ""
        cfg.ai_timeout_sec = int(_env("ALDFLEET_AI_TIMEOUT_SEC", cfg.ai_timeout_sec))
        mode = (_env("ALDFLEET_INGEST_ML_MODE", cfg.ingest_ml_mode) or "all").strip().lower()
        cfg.ingest_ml_mode = mode if mode in ("all", "sample", "off") else "all"
        cfg.ingest_ml_sample_every = max(1, int(_env("ALDFLEET_ML_SAMPLE_EVERY", cfg.ingest_ml_sample_every)))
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
        cfg.teams_webhook = _env(
            "ALDFLEET_TEAMS_WEBHOOK",
            _env("TEAMS_WEBHOOK_URL", _env("ALDFLEET_TEAMS_WEBHOOK_URL", cfg.teams_webhook)),
        )
        cfg.teams_default_conversation_id = _env(
            "ALDFLEET_TEAMS_DEFAULT_CONVERSATION_ID",
            _env("TEAMS_DEFAULT_CONVERSATION_ID", cfg.teams_default_conversation_id),
        )
        cfg.dashboard_url = _env("ALDFLEET_DASHBOARD_URL", cfg.dashboard_url)
        default_lang = (_env("ALDFLEET_DEFAULT_LANGUAGE", cfg.default_language) or "en").strip().lower()
        cfg.default_language = default_lang if default_lang in ("en", "id") else "en"
        notify_lang = (_env("ALDFLEET_NOTIFY_LANGUAGE", cfg.notify_language) or "").strip().lower()
        cfg.notify_language = notify_lang if notify_lang in ("en", "id") else ""
        cfg.notify_min_severity = (_env("ALDFLEET_NOTIFY_MIN_SEVERITY", cfg.notify_min_severity) or "HIGH").upper()
        cfg.cookie_secure = _env("ALDFLEET_COOKIE_SECURE", "0") in ("1", "true", "yes")
        frameworks = _env("ALDFLEET_FRAMEWORKS")
        if frameworks:
            cfg.frameworks = [x.strip() for x in frameworks.split(",") if x.strip()]
        return cfg

    @property
    def telegram_configured(self) -> bool:
        return bool(self.telegram_token and self.telegram_chat)

    @property
    def teams_configured(self) -> bool:
        return bool(self.teams_webhook)

    @property
    def email_configured(self) -> bool:
        return bool(self.smtp_host and self.smtp_to)

    @property
    def ai_configured(self) -> bool:
        return bool(self.ai_base_url and self.ai_model)

    def public_dict(self) -> dict:
        return {
            "site": self.site,
            "tenant": self.tenant,
            "alert_tiers": list(self.alert_tiers),
            "event_retention_days": self.event_retention_days,
            "alert_retention_days": self.alert_retention_days,
            "agent_stale_sec": self.agent_stale_sec,
            "telegram_configured": self.telegram_configured,
            "teams_configured": self.teams_configured,
            "email_configured": self.email_configured,
        }
