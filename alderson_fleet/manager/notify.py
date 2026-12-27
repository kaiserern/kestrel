"""Outbound notifications: Telegram and Microsoft Teams (Incoming Webhook).

Every message is written for a person, not a parser: a short headline, one
plain sentence about what happened, then the facts and a link back to the
dashboard. Delivery is best effort — a broken webhook never blocks ingest.
"""
from __future__ import annotations

import html
import json
import smtplib
import urllib.parse
import urllib.request
from email.message import EmailMessage

from ..config import Settings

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


def post_telegram(settings: Settings, text: str) -> bool:
    if not (settings.telegram_token and settings.telegram_chat):
        return False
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
        return True
    except Exception:  # noqa: BLE001 - notification must never break ingest
        return False


def post_teams(settings: Settings, payload: dict) -> bool:
    if not settings.teams_webhook:
        return False
    try:
        req = urllib.request.Request(
            settings.teams_webhook,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=8).read()
        return True
    except Exception:  # noqa: BLE001
        return False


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
