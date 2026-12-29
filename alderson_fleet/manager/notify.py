"""Outbound notifications: Telegram and Microsoft Teams (Incoming Webhook).

Every message is written for a person, not a parser: a short headline, one
plain sentence about what happened, then the facts and a link back to the
dashboard. Delivery is best effort — a broken webhook never blocks ingest.
"""
from __future__ import annotations

import html
import json
import logging
import re
import smtplib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace
from email.message import EmailMessage

from ..config import Settings
from ..store import Store

log = logging.getLogger(__name__)

# Settings field -> meta key. A stored row wins over the environment; an empty one means "off".
CHANNEL_KEYS = {
    "telegram_token": "notify_telegram_token",
    "telegram_chat": "notify_telegram_chat",
    "teams_webhook": "notify_teams_webhook",
    "dashboard_url": "notify_dashboard_url",
}


def with_channels(store: Store, settings: Settings) -> Settings:
    """Settings with the channels saved from the dashboard applied."""
    rows = store.query("SELECT key, value FROM meta WHERE key = ANY(%s)", (list(CHANNEL_KEYS.values()),))
    saved = {r["key"]: r["value"] for r in rows}
    return replace(settings, **{f: saved[k] for f, k in CHANNEL_KEYS.items() if k in saved})


def save_channels(store: Store, settings: Settings, values: dict) -> list[str]:
    """Validate everything, then store what changed. Returns the changed field names, never values."""
    values = {f: str(v or "").strip() for f, v in values.items() if f in CHANNEL_KEYS}
    if values.get("telegram_token") and not re.fullmatch(r"\d+:[A-Za-z0-9_-]{30,}", values["telegram_token"]):
        raise ValueError("Telegram token must look like 123456789:AA... (copy it from @BotFather)")
    if values.get("telegram_chat") and not re.fullmatch(r"-?\d+|@\w+", values["telegram_chat"]):
        raise ValueError("Telegram chat id must be a number (groups start with -) or @channelname")
    for name, label, pattern in (("teams_webhook", "Teams webhook", r"https://[^\s/]+/\S+"),
                                 ("dashboard_url", "Dashboard address", r"https?://[^\s/]+\S*")):
        if values.get(name) and not re.fullmatch(pattern, values[name]):
            raise ValueError(f"{label} must be a full {'https' if name == 'teams_webhook' else 'http(s)'} address")
    current = with_channels(store, settings)
    changed = [f for f, v in values.items() if v != (getattr(current, f) or "")]
    for f in changed:
        store.set_meta(CHANNEL_KEYS[f], values[f])
    return changed

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SEVERITY_WORD = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}

CATEGORY_LABELS = {
    "auth": "Sign-in activity",
    "http": "Web traffic",
    "integrity": "File integrity",
    "fim": "File integrity",
    "vulnerability": "Vulnerable software",
    "audit": "System audit",
    "firewall": "Firewall",
    "kernel": "Kernel",
    "docker": "Containers",
    "ids": "Network intrusion",
    "runtime": "Running processes",
    "correlation": "Correlated activity",
    "service": "Service",
    "ioc": "Known-bad indicator",
    "fail2ban": "Blocked login attempts",
    "shirudo": "Kernel protection",
    "app": "Application",
    "hermes": "Automation",
}


def category_label(category: str) -> str:
    return CATEGORY_LABELS.get((category or "").lower(), (category or "Event").replace("_", " ").capitalize())


def should_notify(settings: Settings, severity: str) -> bool:
    floor = SEVERITY_RANK.get((settings.notify_min_severity or "HIGH").upper(), 3)
    return SEVERITY_RANK.get((severity or "").upper(), 0) >= floor


def _esc(value, limit: int = 300) -> str:
    text = str(value or "").strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return html.escape(text, quote=False)


def _when(ts) -> str:
    if ts is None:
        return ""
    if hasattr(ts, "strftime"):
        return ts.strftime("%d %b %Y, %H:%M UTC")
    return str(ts)


def alert_link(settings: Settings, alert: dict) -> str:
    base = (settings.dashboard_url or "").rstrip("/")
    if not base:
        return ""
    if alert.get("id"):
        return f"{base}/alerts/{alert['id']}"
    return f"{base}/alerts?agent={urllib.parse.quote(str(alert.get('agent_id') or ''))}"


def _case_label(alert: dict) -> str:
    case_id = alert.get("case_id")
    return f"#{case_id}" if case_id else ""


def headline(alert: dict, host: str) -> str:
    """One human sentence: '<Severity> · <what> on <server>'."""
    title = str(alert.get("title") or "New alert").strip()
    return f"{SEVERITY_WORD.get(str(alert.get('severity') or '').upper(), 'Alert')} · {title} on {host or alert.get('agent_id') or 'unknown host'}"


def format_alert_telegram(alert: dict, host: str, settings: Settings) -> str:
    """Telegram HTML message for one alert."""
    severity = SEVERITY_WORD.get(str(alert.get("severity") or "").upper(), "Alert")
    title = _esc(alert.get("title") or "New alert", 220)
    lines = [
        f"<b>{severity} · {title}</b>",
        f"Server: <code>{_esc(host or alert.get('agent_id') or 'unknown')}</code>",
        f"Category: {_esc(category_label(alert.get('category') or ''))}",
        f"When: {_esc(_when(alert.get('ts')))}",
    ]
    if alert.get("entity_id"):
        lines.append(f"Where: <code>{_esc(alert.get('entity_id'), 120)}</code>")
    if _case_label(alert):
        lines.append(f"Case: {_case_label(alert)}")
    if alert.get("origin"):
        lines.append(f"Raised by: {_esc(alert['origin'])}")
    if alert.get("description"):
        lines += ["", _esc(alert["description"])]
    if alert.get("raw"):
        lines += ["", f"<pre>{_esc(alert['raw'], 250)}</pre>"]
    link = alert_link(settings, alert)
    if link:
        lines.append("")
        lines.append(f'<a href="{html.escape(link)}">Review in Alderson Fleet</a>')
    return "\n".join(lines)[:3900]


def format_alert_text(alert: dict, host: str, settings: Settings) -> str:
    """Plain-text version of the same message (logs, e-mail bridges, tests)."""
    severity = SEVERITY_WORD.get(str(alert.get("severity") or "").upper(), "Alert")
    lines = [
        f"{severity} · {alert.get('title') or 'New alert'}",
        f"Server: {host or alert.get('agent_id') or 'unknown'}",
        f"Category: {category_label(alert.get('category') or '')}",
        f"When: {_when(alert.get('ts'))}",
    ]
    if alert.get("entity_id"):
        lines.append(f"Where: {alert.get('entity_id')}")
    if _case_label(alert):
        lines.append(f"Case: {_case_label(alert)}")
    if alert.get("origin"):
        lines.append(f"Raised by: {alert['origin']}")
    if alert.get("description"):
        lines.append(f"Details: {alert['description']}")
    if alert.get("raw"):
        lines.append(f"Evidence: {alert['raw']}")
    link = alert_link(settings, alert)
    if link:
        lines.append(f"Open: {link}")
    return "\n".join(lines)


def build_teams_card(alert: dict, host: str, settings: Settings) -> dict:
    """Adaptive Card payload for a Microsoft Teams Incoming Webhook."""
    severity = SEVERITY_WORD.get(str(alert.get("severity") or "").upper(), "Alert")
    facts = [
        {"title": "Server", "value": str(host or alert.get("agent_id") or "unknown")},
        {"title": "Category", "value": category_label(alert.get("category") or "")},
        {"title": "When", "value": _when(alert.get("ts"))},
    ]
    if alert.get("entity_id"):
        facts.append({"title": "Where", "value": str(alert.get("entity_id"))})
    if _case_label(alert):
        facts.append({"title": "Case", "value": _case_label(alert)})
    if alert.get("origin"):
        facts.append({"title": "Raised by", "value": alert["origin"]})
    body = [
        {
            "type": "TextBlock",
            "size": "Medium",
            "weight": "Bolder",
            "wrap": True,
            "text": f"{severity} · {alert.get('title') or 'New alert'}",
        },
        {
            "type": "TextBlock",
            "spacing": "Small",
            "wrap": True,
            "isSubtle": True,
            "text": f"Reported by Alderson Fleet on {host or alert.get('agent_id') or 'unknown host'}.",
        },
        {"type": "FactSet", "facts": facts},
    ]
    # RichTextBlock, not TextBlock: log text must not be rendered as Markdown links
    for text, font in ((alert.get("description"), "Default"), (alert.get("raw"), "Monospace")):
        if text:
            body.append({"type": "RichTextBlock",
                         "inlines": [{"type": "TextRun", "text": str(text)[:500], "fontType": font}]})
    card: dict = {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "body": body,
    }
    link = alert_link(settings, alert)
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Review in Alderson Fleet", "url": link}]
    return {
        "type": "message",
        "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}
        ],
    }


def _reason(exc: Exception) -> str:
    """Why a request failed, without the URL: it contains the token or the webhook secret."""
    if isinstance(exc, urllib.error.HTTPError):
        try:
            detail = str(json.loads(exc.read(2000)).get("description") or "")[:150]
        except Exception:  # noqa: BLE001
            detail = ""
        return f"HTTP {exc.code} {detail}".strip()
    if isinstance(exc, urllib.error.URLError):
        return f"cannot connect: {exc.reason}"[:150]
    return type(exc).__name__


def send_telegram(settings: Settings, text: str) -> str:
    """Send one message; returns "" on success, else the reason."""
    if not (settings.telegram_token and settings.telegram_chat):
        return "not configured"
    try:
        data = urllib.parse.urlencode(
            {
                "chat_id": settings.telegram_chat,
                "text": text[:3900],
                "parse_mode": "HTML",
                "disable_web_page_preview": "true",
            }
        ).encode()
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{settings.telegram_token}/sendMessage", data=data, method="POST"
        )
        urllib.request.urlopen(req, timeout=8).read()
        return ""
    except Exception as exc:  # noqa: BLE001 - notification must never break ingest
        reason = _reason(exc)
        log.warning("telegram message not sent: %s", reason)
        return reason


def post_telegram(settings: Settings, text: str) -> bool:
    return not send_telegram(settings, text)


def send_teams(settings: Settings, payload: dict) -> str:
    """Send one card; returns "" on success, else the reason."""
    if not settings.teams_webhook:
        return "not configured"
    try:
        req = urllib.request.Request(
            settings.teams_webhook,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=8).read()
        return ""
    except Exception as exc:  # noqa: BLE001
        reason = _reason(exc)
        log.warning("teams message not sent: %s", reason)
        return reason


def post_teams(settings: Settings, payload: dict) -> bool:
    return not send_teams(settings, payload)


def email_ready(settings: Settings) -> bool:
    return bool(settings.smtp_host and settings.smtp_to)


def format_alert_email(alert: dict, host: str, settings: Settings) -> tuple[str, str]:
    """Subject and plain-text body for one alert e-mail."""
    severity = SEVERITY_WORD.get(str(alert.get("severity") or "").upper(), "Alert")
    subject = f"[Alderson Fleet] {severity} · {alert.get('title') or 'New alert'} on {host or alert.get('agent_id') or 'unknown host'}"
    return subject[:200], format_alert_text(alert, host, settings)


def post_email(settings: Settings, subject: str, body: str) -> bool:
    """Send one plain-text message over SMTP (STARTTLS or implicit SSL)."""
    if not email_ready(settings):
        return False
    try:
        msg = EmailMessage()
        msg["From"] = settings.smtp_from or settings.smtp_user or "alderson-fleet@localhost"
        msg["To"] = ", ".join(settings.smtp_to)
        msg["Subject"] = subject
        msg.set_content(body)
        if settings.smtp_ssl:
            server = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=10)
        else:
            server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10)
            if settings.smtp_starttls:
                server.starttls()
        if settings.smtp_user:
            server.login(settings.smtp_user, settings.smtp_password)
        server.send_message(msg)
        try:
            server.quit()
        except Exception:  # noqa: BLE001 - close errors must not hide a sent message
            pass
        return True
    except Exception:  # noqa: BLE001 - notification must never break ingest
        return False


def notify_alert(settings: Settings, alert: dict, host: str) -> dict:
    """Send one alert to every configured channel. Returns which channels accepted it."""
    result = {"telegram": False, "teams": False, "email": False}
    if not should_notify(settings, str(alert.get("severity") or "")):
        return result
    if settings.telegram_token and settings.telegram_chat:
        result["telegram"] = post_telegram(settings, format_alert_telegram(alert, host, settings))
    if settings.teams_webhook:
        result["teams"] = post_teams(settings, build_teams_card(alert, host, settings))
    if email_ready(settings):
        subject, body = format_alert_email(alert, host, settings)
        result["email"] = post_email(settings, subject, body)
    return result


def build_digest_teams_card(text: str, settings: Settings) -> dict:
    """Simple Adaptive Card wrapping the plain digest text."""
    lines = [line for line in text.splitlines() if line.strip()]
    title = lines[0] if lines else "Alderson Fleet digest"
    body = [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": title}]
    for line in lines[1:]:
        body.append({"type": "TextBlock", "wrap": True, "spacing": "Small", "text": line})
    card: dict = {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "body": body,
    }
    base = (settings.dashboard_url or "").rstrip("/")
    if base:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open Alderson Fleet", "url": base}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}


def notify_digest(settings: Settings, text: str, subject: str = "Alderson Fleet · daily digest") -> dict:
    """Send the digest to Telegram, Teams and e-mail."""
    result = {"telegram": False, "teams": False, "email": False}
    if settings.telegram_token and settings.telegram_chat:
        result["telegram"] = post_telegram(settings, html.escape(text, quote=False).replace("\n", "\n")[:3900])
    if settings.teams_webhook:
        result["teams"] = post_teams(settings, build_digest_teams_card(text, settings))
    if email_ready(settings):
        result["email"] = post_email(settings, subject, text)
    return result
