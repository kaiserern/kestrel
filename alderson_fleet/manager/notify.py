"""Outbound notifications: Telegram and Microsoft Teams (Incoming Webhook).

Every message is written for a person, not a parser: a short headline, one
plain sentence about what happened, then the facts and a link back to the
dashboard. Delivery is best effort — a broken webhook never blocks ingest.
"""
from __future__ import annotations

import html
import ipaddress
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
from ..store import Store, fmt_time
from .. import i18n

log = logging.getLogger(__name__)

# Settings field -> meta key. A stored row wins over the environment; an empty one means "off".
CHANNEL_KEYS = {
    "telegram_token": "notify_telegram_token",
    "telegram_chat": "notify_telegram_chat",
    "teams_webhook": "notify_teams_webhook",
    "teams_default_conversation_id": "notify_teams_default_conversation_id",
    "dashboard_url": "notify_dashboard_url",
}

# Alert content and delivery preferences. Stored in meta with the same name as
# the Settings field, so an admin can change them from the dashboard without a
# restart; Saved rows override the environment default.
PREF_KEYS = {
    "notify_min_severity": "notify_min_severity",
    "notify_categories": "notify_categories",
    "notify_show_when": "notify_show_when",
    "notify_show_server": "notify_show_server",
    "notify_show_category": "notify_show_category",
    "notify_show_target": "notify_show_target",
    "notify_show_case": "notify_show_case",
    "notify_show_origin": "notify_show_origin",
    "notify_show_description": "notify_show_description",
    "notify_show_evidence": "notify_show_evidence",
    "notify_show_steps": "notify_show_steps",
    "notify_show_link": "notify_show_link",
    "notify_evidence_chars": "notify_evidence_chars",
    "notify_footer": "notify_footer",
    "notify_language": "notify_language",
    "notify_mode": "notify_mode",
    "notify_wait_min": "notify_wait_min",
    "notify_group_exclude": "notify_group_exclude",
}
SHOW_FIELDS = (
    "notify_show_when",
    "notify_show_server",
    "notify_show_category",
    "notify_show_target",
    "notify_show_case",
    "notify_show_origin",
    "notify_show_description",
    "notify_show_evidence",
    "notify_show_steps",
    "notify_show_link",
)
CATEGORY_ALIASES = {"integrity": "fim", "file": "fim"}


def _as_bool(value, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return default


def parse_categories(value) -> list[str]:
    """Turn a JSON list, comma string or form list into sorted canonical keys."""
    if isinstance(value, (list, tuple, set)):
        items = [str(x) for x in value]
    elif value is None:
        items = []
    else:
        text = str(value).strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
                items = [str(x) for x in parsed] if isinstance(parsed, list) else []
            except Exception:  # noqa: BLE001 - fall back to comma parsing
                items = text.strip("[]").split(",")
        else:
            items = text.split(",")
    return sorted({CATEGORY_ALIASES.get(x.strip().lower(), x.strip().lower()) for x in items if x.strip()})


def normalize_alert_prefs(values: dict, strict: bool = True) -> dict:
    """Validate custom alert preferences; returns field -> cleaned value."""
    cleaned: dict = {}
    if "notify_min_severity" in values:
        sev = str(values.get("notify_min_severity") or "HIGH").strip().upper()
        if sev not in SEVERITY_RANK:
            if strict:
                raise ValueError("Minimum severity must be one of LOW, MEDIUM, HIGH or CRITICAL")
            sev = "HIGH"
        cleaned["notify_min_severity"] = sev
    if "notify_categories" in values:
        cats = parse_categories(values.get("notify_categories"))
        if strict:
            allowed = set(category_options_map())
            bad = [c for c in cats if c not in allowed]
            if bad:
                raise ValueError(f"Unknown alert category: {bad[0]}")
        cleaned["notify_categories"] = cats
    for field in SHOW_FIELDS:
        if field in values:
            cleaned[field] = _as_bool(values.get(field))
    if "notify_evidence_chars" in values:
        try:
            chars = int(str(values.get("notify_evidence_chars") or 320).strip())
        except ValueError:
            if strict:
                raise ValueError("Evidence length must be a number between 80 and 2000")
            chars = 320
        chars = max(80, min(2000, chars))
        cleaned["notify_evidence_chars"] = chars
    if "notify_footer" in values:
        footer = str(values.get("notify_footer") or "").strip()
        if len(footer) > 240:
            if strict:
                raise ValueError("Footer note must be 240 characters or fewer")
            footer = footer[:240]
        cleaned["notify_footer"] = footer
    if "notify_language" in values:
        lang = str(values.get("notify_language") or "").strip().lower()
        if lang in ("auto", "default", "web"):
            lang = ""
        if lang not in ("", "en", "id"):
            if strict:
                raise ValueError("Alert language must be English, Indonesian, or Follow web default")
            lang = ""
        cleaned["notify_language"] = lang
    if "notify_mode" in values:
        mode = str(values.get("notify_mode") or "incident").strip().lower()
        if mode not in ("incident", "alert"):
            if strict:
                raise ValueError("Choose one message per incident or one per alert")
            mode = "incident"
        cleaned["notify_mode"] = mode
    if "notify_wait_min" in values:
        try:
            wait = int(str(values.get("notify_wait_min") or 5).strip())
        except ValueError:
            if strict:
                raise ValueError("Waiting time must be a number between 1 and 60")
            wait = 5
        cleaned["notify_wait_min"] = max(1, min(60, wait))
    if "notify_group_exclude" in values:
        items = re.split(r"[\s,;]+", str(values.get("notify_group_exclude") or "").strip())
        nets = []
        for item in filter(None, items[:200]):
            try:
                nets.append(str(ipaddress.ip_network(item, strict=False)).removesuffix("/32"))
            except ValueError:
                if strict:
                    raise ValueError(f"Not an IP address or range: {item[:60]}")
        cleaned["notify_group_exclude"] = " ".join(nets)
    return cleaned


def _stored_pref(field: str, raw: str):
    if field == "notify_categories":
        return parse_categories(raw)
    if field == "notify_evidence_chars":
        try:
            return max(80, min(2000, int(str(raw).strip())))
        except ValueError:
            return 320
    if field == "notify_min_severity":
        sev = str(raw or "HIGH").strip().upper()
        return sev if sev in SEVERITY_RANK else "HIGH"
    if field == "notify_language":
        lang = str(raw or "").strip().lower()
        return lang if lang in ("en", "id") else ""
    if field in SHOW_FIELDS:
        return _as_bool(raw)
    if field in ("notify_mode", "notify_wait_min", "notify_group_exclude"):
        return normalize_alert_prefs({field: raw}, strict=False)[field]
    return str(raw or "")


def with_channels(store: Store, settings: Settings) -> Settings:
    """Settings with the channels and alert preferences saved from the dashboard applied."""
    keys = list(CHANNEL_KEYS.values()) + list(PREF_KEYS.values())
    rows = store.query("SELECT key, value FROM meta WHERE key = ANY(%s)", (keys,))
    saved = {r["key"]: r["value"] for r in rows}
    overrides: dict = {}
    for field, key in CHANNEL_KEYS.items():
        if key in saved:
            overrides[field] = saved[key]
    for field, key in PREF_KEYS.items():
        if key in saved:
            overrides[field] = _stored_pref(field, saved[key])
    return replace(settings, **overrides)


def save_channels(store: Store, settings: Settings, values: dict) -> list[str]:
    """Validate everything, then store what changed. Returns the changed field names, never values."""
    values = {f: str(v or "").strip() for f, v in values.items() if f in CHANNEL_KEYS}
    if values.get("telegram_token") and not re.fullmatch(r"\d+:[A-Za-z0-9_-]{30,}", values["telegram_token"]):
        raise ValueError("Telegram token must look like 123456789:AA... (copy it from @BotFather)")
    if values.get("telegram_chat") and not re.fullmatch(r"-?\d+|@\w+", values["telegram_chat"]):
        raise ValueError("Telegram chat id must be a number (groups start with -) or @channelname")
    for name, label, pattern in (("teams_webhook", "Teams webhook", r"https://[^\s/]+\S+"),
                                 ("dashboard_url", "Dashboard address", r"https?://[^\s/]+\S*")):
        if values.get(name) and not re.fullmatch(pattern, values[name]):
            raise ValueError(f"{label} must be a full {'https' if name == 'teams_webhook' else 'http(s)'} address")
    conv = values.get("teams_default_conversation_id") or ""
    if conv and (len(conv) > 300 or re.search(r"\s", conv)):
        raise ValueError("TEAMS_DEFAULT_CONVERSATION_ID must be one value without spaces (300 characters maximum)")
    current = with_channels(store, settings)
    changed = [f for f, v in values.items() if v != (getattr(current, f) or "")]
    for f in changed:
        store.set_meta(CHANNEL_KEYS[f], values[f])
    return changed


def save_alert_prefs(store: Store, settings: Settings, values: dict) -> list[str]:
    """Validate and persist alert content/delivery preferences. Returns changed field names."""
    cleaned = normalize_alert_prefs(values, strict=True)
    current = with_channels(store, settings)
    changed: list[str] = []
    for field, value in cleaned.items():
        cur = getattr(current, field)
        if field == "notify_categories":
            same = sorted(cur or []) == sorted(value or [])
            stored = json.dumps(value)
        elif isinstance(cur, bool) or field in SHOW_FIELDS:
            same = bool(cur) == bool(value)
            stored = "1" if value else "0"
        elif field == "notify_evidence_chars":
            same = int(cur or 0) == int(value)
            stored = str(value)
        else:
            same = str(cur or "") == str(value or "")
            stored = str(value)
        if not same:
            store.set_meta(PREF_KEYS[field], stored)
            changed.append(field)
    return changed


def apply_alert_prefs(settings: Settings, values: dict, strict: bool = False) -> Settings:
    """Preview/helper: return a copy of Settings with pref values applied but not saved."""
    cleaned = normalize_alert_prefs(values, strict=strict)
    return replace(settings, **cleaned)


def category_options() -> list[tuple[str, str]]:
    """Canonical alert categories available in the filter, without duplicate labels."""
    seen: set[str] = set()
    options: list[tuple[str, str]] = []
    for key, label in CATEGORY_LABELS.items():
        canon = CATEGORY_ALIASES.get(key, key)
        if canon in seen:
            continue
        seen.add(canon)
        options.append((canon, label))
    return options


def category_options_map() -> dict[str, str]:
    return dict(category_options())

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
    "availability": "Agent availability",
    "posture": "Host posture",
    "ioc": "Known-bad indicator",
    "service": "Service",
    "ioc": "Known-bad indicator",
    "fail2ban": "Blocked login attempts",
    "shirudo": "Kernel protection",
    "app": "Application",
    "hermes": "Automation",
    "systemd": "Systemd",
    "system": "System",
    "cloud": "Cloud",
    "configuration": "Configuration",
    "file": "File integrity",
    "network": "Network",
    "suricata": "Suricata IDS",
    "windows": "Windows",
    "wazuh-it-hygiene": "Wazuh hygiene",
    "wazuh-manager": "Wazuh manager",
}


def category_label(category: str, lang: str = "en") -> str:
    label = CATEGORY_LABELS.get((category or "").lower(), (category or "Event").replace("_", " ").capitalize())
    return i18n.translate_text(label, lang) if i18n.normalize_lang(lang) == "id" else label


def _canon_category(category: str) -> str:
    cat = str(category or "").strip().lower()
    return CATEGORY_ALIASES.get(cat, cat)


def should_notify(settings: Settings, severity: str, category: str = "") -> bool:
    floor = SEVERITY_RANK.get((settings.notify_min_severity or "HIGH").upper(), 3)
    if SEVERITY_RANK.get((severity or "").upper(), 0) < floor:
        return False
    selected = {_canon_category(c) for c in (getattr(settings, "notify_categories", None) or []) if str(c).strip()}
    if category and selected and _canon_category(category) not in selected:
        return False
    return True


def _esc(value, limit: int = 300) -> str:
    text = str(value or "").strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return html.escape(text, quote=False)


def alert_steps(alert: dict) -> list[str]:
    """Investigation prompts for this alert; uses the same map as the alert detail page."""
    explicit = alert.get("steps")
    if explicit:
        return [str(s).strip() for s in explicit if str(s).strip()]
    try:
        from . import alerts as alert_svc
        return list(alert_svc.steps_for(str(alert.get("category") or "").lower(), str(alert.get("entity_id") or "")))
    except Exception:  # noqa: BLE001 - formatting must never fail ingest
        return []


def _clip(text: str, limit: int) -> str:
    value = str(text or "").strip()
    if len(value) <= limit:
        return value
    return value[: max(limit - 1, 1)].rstrip() + "…"


def _no_md_link(text: str) -> str:
    """Teams renders Markdown in titles and facts; log text must not become a [label](url) link."""
    return str(text or "").replace("](", "] (")


def alert_link(settings: Settings, alert: dict) -> str:
    base = (settings.dashboard_url or "").rstrip("/")
    if not base:
        return ""
    if alert.get("incident_id"):
        return f"{base}/incidents/{alert['incident_id']}"
    if alert.get("id"):
        return f"{base}/alerts/{alert['id']}"
    return f"{base}/alerts?agent={urllib.parse.quote(str(alert.get('agent_id') or ''))}"


def _case_label(alert: dict) -> str:
    case_id = alert.get("case_id")
    return f"#{case_id}" if case_id else ""


def alert_language(settings: Settings) -> str:
    chosen = str(getattr(settings, "notify_language", "") or "").strip().lower()
    if chosen in ("en", "id"):
        return chosen
    return i18n.normalize_lang(getattr(settings, "default_language", "en"), "en")


LABELS_ID = {
    "Server": "Server", "Category": "Kategori", "Target": "Target", "When": "Waktu",
    "Case": "Kasus", "Raised by": "Sumber",
}
SEVERITY_ID = {"CRITICAL": "Kritis", "HIGH": "Tinggi", "MEDIUM": "Sedang", "LOW": "Rendah", "ALERT": "Alert"}
TEXT = {
    "en": {"timeline": "HOW IT WENT", "first": "Check first", "do": "Do this first", "stages": "HOW FAR IT GOT",
           "incident": "Open incident", "ip": "IP trail", "closed": "Closed", "details": "Show log and details", "what": "WHAT HAPPENED", "why": "WHY IT MATTERS",
           "evidence": "EVIDENCE", "file": "FILE DETAILS", "steps": "WHAT TO CHECK",
           "trigger": "Trigger", "open": "Open alert in HostKestrel", "case": "Open case",
           "path": "Path", "owner": "Owner / permission", "size": "Size", "bytes": "bytes", "old": "Old SHA256"},
    "id": {"timeline": "URUTAN KEJADIAN", "first": "Cek dulu", "do": "Kerjain dulu", "stages": "UDAH SEJAUH MANA",
           "incident": "Buka insiden", "ip": "Jejak IP", "closed": "Selesai", "details": "Lihat log dan detail", "what": "APA YANG TERJADI", "why": "KENAPA PENTING",
           "evidence": "BUKTI", "file": "DETAIL FILE", "steps": "YANG PERLU DICEK",
           "trigger": "Pemicu", "open": "Buka alert", "case": "Buka kasus",
           "path": "Lokasi", "owner": "Pemilik / izin", "size": "Ukuran", "bytes": "byte", "old": "SHA256 lama"},
}
_CHANGE = {"permission": "permission changed"}
SHORT_CARDS = ("update", "closed")  # only what changed: no log, no steps, no tiles


def _severity_head(c: dict) -> str:
    if c["card"] in SHORT_CARDS:
        return c["severity_word"].upper()
    return f"ALERT {c['severity_word'].upper()}" if c["lang"] == "id" else f"{c['severity']} ALERT"


def _file_rows(info: dict, t: dict, settings: Settings) -> list[tuple[str, str]]:
    """What the agent reported about the file, as (label, value); only what is known."""
    rows = [(t["path"], _clip(info.get("path"), 400))] if getattr(settings, "notify_show_target", True) else []
    if not getattr(settings, "notify_show_evidence", True):
        return rows
    owner = [f"{k} {info[k]}" for k in ("uid", "gid") if info.get(k) is not None]
    owner_mode = " / ".join(x for x in (", ".join(owner), str(info.get("mode") or "")) if x)
    rows.append((t["owner"], owner_mode))
    if info.get("change") != "deleted" and isinstance(info.get("size"), int):
        rows.append((t["size"], f"{info['size']} {t['bytes']}"))
    old, new = str(info.get("old_sha256") or ""), str(info.get("sha256") or "")
    rows += [(t["old"], old if old != new else ""), ("SHA256", new)]
    return [(label, _clip(value, 400)) for label, value in rows if value]


def headline(alert: dict, host: str) -> str:
    """One human sentence: '<Severity> · <what> on <server>'."""
    title = str(alert.get("title") or "New alert").strip()
    return f"{SEVERITY_WORD.get(str(alert.get('severity') or '').upper(), 'Alert')} · {title} on {host or alert.get('agent_id') or 'unknown host'}"


def ilang(text: str, lang: str) -> str:
    return i18n.translate_text(str(text or ""), lang) if i18n.normalize_lang(lang) == "id" else str(text or "")


def alert_content(alert: dict, host: str, settings: Settings) -> dict:
    """Single content model shared by Telegram, Teams, e-mail and the web preview.

    Every field honours the saved alert preferences, so the preview and the real
    message always show the same selected facts.
    """
    lang = alert_language(settings)
    severity = str(alert.get("severity") or "HIGH").upper()
    severity_word = SEVERITY_ID.get(severity, "Alert") if lang == "id" else SEVERITY_WORD.get(severity, "Alert")
    host_name = str(host or alert.get("agent_id") or ("host nggak diketahui" if lang == "id" else "unknown host"))
    title = ilang(str(alert.get("title") or ("Alert baru" if lang == "id" else "New alert")).strip(), lang)
    incident = alert.get("incident") or {}
    category = ", ".join(category_label(x, lang) for x in incident.get("categories") or [alert.get("category") or ""])
    entity = str(alert.get("entity_id") or "").strip()
    when = alert.get("when") or fmt_time(alert.get("ts"), lang)
    t = TEXT[lang]
    file_info = alert.get("file") or {}
    file_rows: list[tuple[str, str]] = []
    if file_info:
        from .alerts import file_kind
        change = str(file_info.get("change") or "modified")
        change = _CHANGE.get(change, change)
        title = ilang(f"{file_kind(str(file_info.get('path') or ''))[0]} file {change}", lang)
        category = f"{category}: {ilang('file ' + change, lang)}"
        file_rows = _file_rows(file_info, t, settings)
    case = _case_label(alert)
    origin = ilang(str(alert.get("origin") or "").strip(), lang)
    if origin:
        extra = [x for x in (str(alert.get("rule_tags") or "").strip(), str(alert.get("rule_product") or "").strip()) if x]
        if extra:
            origin = " · ".join([origin] + extra)
    description = ilang(str(alert.get("description") or "").strip(), lang)
    raw_all = str(alert.get("raw") or "").strip()
    ev_limit = int(getattr(settings, "notify_evidence_chars", 320) or 320)
    raw = _clip(raw_all, ev_limit) if raw_all else ""
    steps = [ilang(step, lang) for step in alert_steps(alert)[:3]] if getattr(settings, "notify_show_steps", True) else []
    facts: list[dict] = []
    labels = (lambda s: LABELS_ID.get(s, s)) if lang == "id" else (lambda s: s)
    if getattr(settings, "notify_show_server", True) and host_name:
        facts.append({"key": "server", "label": labels("Server"), "value": host_name, "code": True})
    if getattr(settings, "notify_show_category", True) and category:
        facts.append({"key": "category", "label": t["trigger"] if file_info else labels("Category"), "value": category, "code": False})
    if getattr(settings, "notify_show_target", True) and entity and not file_info:
        facts.append({"key": "target", "label": labels("Target"), "value": entity, "code": True})
    if getattr(settings, "notify_show_when", True) and when:
        facts.append({"key": "when", "label": labels("When"), "value": when, "code": False})
    if getattr(settings, "notify_show_case", True) and case:
        facts.append({"key": "case", "label": labels("Case"), "value": case, "code": False})
    if getattr(settings, "notify_show_origin", True) and origin and not file_info:
        facts.append({"key": "origin", "label": labels("Raised by"), "value": origin, "code": False})
    show_desc = getattr(settings, "notify_show_description", True) and bool(description)
    show_ev = getattr(settings, "notify_show_evidence", True) and bool(raw)
    link = alert_link(settings, alert) if getattr(settings, "notify_show_link", True) else ""
    card = incident.get("card") or ""
    links = [(t["incident" if alert.get("incident_id") else "open"], link)] if link else []
    if link and case and not card and getattr(settings, "notify_show_case", True):
        links.append((f"{t['case']} {case}", f"{settings.dashboard_url.rstrip('/')}/cases/{alert['case_id']}"))
    if card in SHORT_CARDS:
        facts = [f for f in facts if f["key"] in ("server", "when")]
        show_ev, steps = False, []
        severity_word = t["closed"] if card == "closed" else f"Update · {severity_word}"
    elif link and card and entity and getattr(settings, "notify_show_target", True):
        links.append((t["ip"], f"{settings.dashboard_url.rstrip('/')}/ip?q={urllib.parse.quote(entity)}"))
    footer = str(getattr(settings, "notify_footer", "") or "").strip()
    return {
        "severity": severity, "severity_word": severity_word, "title": title, "host": host_name,
        "category": category, "entity": entity, "when": when, "case": case, "origin": origin,
        "description": description if show_desc else "", "description_label": t["why" if file_info else "what"], "file_rows": file_rows,
        "evidence": "\n".join(f"{label}: {value}" for label, value in file_rows) if file_info else raw if show_ev else "",
        "steps": steps, "facts": facts, "link": link, "links": links, "footer": footer,
        "show_server": bool(getattr(settings, "notify_show_server", True)),
        "lang": lang, "tiles": incident.get("tiles") or [], "timeline": incident.get("timeline") or [],
        "stages": incident.get("stages") or [], "card": card, "first": t["do" if incident.get("stages") else "first"],
    }


def format_alert_telegram(alert: dict, host: str, settings: Settings) -> str:
    """Telegram HTML message for one alert, designed for a quick decision.

    Too long: rebuild with shorter blocks. Cutting the finished HTML leaves a tag open and
    Telegram rejects the whole message.
    """
    c = alert_content(alert, host, settings)
    for desc_max, evidence_max in ((900, 1000), (400, 400), (150, 100)):
        text = _telegram_html(c, desc_max, evidence_max)
        if len(text) <= 3900:
            return text
    return _telegram_html({**c, "facts": [], "description": "", "stages": [], "timeline": [], "evidence": "", "steps": [], "footer": ""}, 0, 0)


def _telegram_html(c: dict, desc_max: int, evidence_max: int) -> str:
    t = TEXT[c["lang"]]
    head = f"<b>{_severity_head(c)}</b>"
    if c["show_server"] and c["host"]:
        head += f" · <code>{_esc(c['host'])}</code>"
    lines = [head, f"<b>{_esc(c['title'], 240)}</b>"]
    facts = [f for f in c["facts"] if f["key"] != "server"]
    if facts:
        lines.append("")
        for fact in facts:
            value = f"<code>{_esc(fact['value'], 180)}</code>" if fact["code"] else _esc(fact["value"], 240)
            lines.append(f"<b>{_esc(fact['label'])}</b> · {value}")
    if c["description"]:
        lines += ["", f"<b>{c['description_label']}</b>", _esc(c["description"], desc_max)]
    if c["stages"]:
        lines += ["", f"<b>{t['stages']}</b>"]
        lines += [f"{'🔴' if lit else '⚪'} {_esc(label)}: {_esc(value, 80)}" for label, value, lit in c["stages"]]
    if c["timeline"]:
        lines += ["", f"<b>{t['timeline']}</b>"]
        lines += [f"{when} · " + (f"<code>{_esc(server, 80)}</code> · " if server else "") + _esc(what, 160)
                  for when, server, what in c["timeline"]]
    if c["evidence"]:
        lines += ["", f"<b>{t['file' if c['file_rows'] else 'evidence']}</b>", f"<pre>{_esc(c['evidence'], evidence_max)}</pre>"]
    if c["steps"]:
        lines += ["", f"<b>{t['steps']}</b>"]
        lines += [f"{i}. {_esc(step, 220)}" for i, step in enumerate(c["steps"], 1)]
    if c["links"]:
        lines += ["", " · ".join(f'<a href="{html.escape(url, quote=True)}">{label}</a>' for label, url in c["links"])]
    if c["footer"]:
        lines += ["", f"<i>{_esc(c['footer'], 240)}</i>"]
    return "\n".join(lines)


def format_alert_text(alert: dict, host: str, settings: Settings) -> str:
    """Plain-text version of the same message (logs, e-mail bridges, tests)."""
    c = alert_content(alert, host, settings)
    lang = c.get("lang", "en")
    t = TEXT[lang]
    head = f"{_severity_head(c)} · {c['title']}"
    if c["show_server"] and c["host"]:
        head += f" {'di' if lang == 'id' else 'on'} {c['host']}"
    lines = [head]
    facts = [f for f in c["facts"] if f["key"] != "server"]
    for fact in facts:
        lines.append(f"{fact['label']}: {fact['value']}")
    if c["description"]:
        lines.append(f"{c['description_label'].capitalize()}: {c['description']}")
    if c["stages"]:
        lines.append(f"{t['stages'].capitalize()}: " + ", ".join(f"{label} ({value})" for label, value, _lit in c["stages"]))
    if c["timeline"]:
        lines.append(f"{t['timeline'].capitalize()}:")
        lines += [" · ".join(filter(None, row)) for row in c["timeline"]]
    if c["evidence"]:
        lines.append(f"{t['file' if c['file_rows'] else 'evidence'].capitalize()}: {c['evidence']}")
    if c["steps"]:
        lines.append(f"{t['steps'].capitalize()}:")
        lines += [f"{i}. {step}" for i, step in enumerate(c["steps"], 1)]
    if c["link"]:
        lines.append(f"{'Buka' if lang == 'id' else 'Open'}: {c['link']}")
    if c["footer"]:
        lines.append(c["footer"])
    return "\n".join(lines)


def _severity_style(c: dict) -> str:
    if c["card"] == "closed":
        return "good"
    return {"CRITICAL": "attention", "HIGH": "attention", "MEDIUM": "warning", "LOW": "good"}.get(c["severity"], "emphasis")


def _badge(c: dict) -> str:
    icon = {"CRITICAL": "🔥", "HIGH": "🔴", "MEDIUM": "🟠"}.get(c["severity"], "🟢")
    icon = {"update": "🔄", "closed": "✅"}.get(c["card"], icon)
    return f"{icon} {c['severity_word'].upper()}"


def _split_facts(c: dict) -> tuple[list[tuple[str, str]], list[dict]]:
    """(tiles, facts behind the details button). An incident brings its own number tiles."""
    front = () if c["tiles"] else ("server", "category", "target")
    tiles = c["tiles"] or [(f["label"], f["value"]) for f in c["facts"] if f["key"] in front]
    if c["stages"]:  # the five stages say more than the numbers
        tiles = []
    return tiles, [f for f in c["facts"] if f["key"] not in (*front, "when")]


def _rich(text: str, label: str = "", mono: bool = False, **style) -> dict:
    """Plain text for Teams: unlike TextBlock, a RichTextBlock never reads log text as Markdown."""
    run = {"type": "TextRun", "text": text, **style}
    if mono:
        run.update(fontType="Monospace", size="Small")
    inlines = [{"type": "TextRun", "text": f"{label}: ", "weight": "Bolder"}] if label else []
    return {"type": "RichTextBlock", "spacing": "Small", "inlines": inlines + [run]}


def _columns(*columns: tuple[str, list[dict]], **extra) -> dict:
    return {"type": "ColumnSet", **extra,
            "columns": [{"type": "Column", "width": width, "items": items} for width, items in columns]}


def build_teams_card(alert: dict, host: str, settings: Settings) -> dict:
    """Adaptive Card payload for a Microsoft Teams Incoming Webhook.

    Slim severity strip, headline, story, number tiles, timeline, then the one question to
    answer first. The log and the remaining facts stay folded behind a button.
    """
    c = alert_content(alert, host, settings)
    t = TEXT[c["lang"]]
    tiles, hidden = _split_facts(c)
    strip = [("auto", [_rich(_badge(c), weight="Bolder")])]
    if any(f["key"] == "when" for f in c["facts"]):
        strip.append(("stretch", [{**_rich(c["when"], size="Small"), "horizontalAlignment": "Right"}]))
    body: list[dict] = [
        {"type": "Container", "style": _severity_style(c), "bleed": True, "items": [_columns(*strip)]},
        {"type": "TextBlock", "text": _no_md_link(c["title"]), "size": "Large", "weight": "Bolder",
         "wrap": True, "spacing": "Medium"},
    ]
    if c["description"]:
        body.append(_rich(_clip(c["description"], 900)))
    if tiles:
        row = _columns(*(("stretch", [_rich(label, size="Small", isSubtle=True),
                                      _rich(value, weight="Bolder", size="Large" if c["tiles"] else "Default")])
                         for label, value in tiles), spacing="Medium")
        for column in row["columns"]:
            column["style"] = "emphasis"
        body.append(row)
    if c["stages"]:
        row = _columns(*(("stretch", [_rich(label, size="Small", isSubtle=not lit),
                                      _rich(value, size="Small", weight="Bolder" if lit else "Default", isSubtle=not lit)])
                         for label, value, lit in c["stages"]), spacing="Small")
        for column, (_label, _value, lit) in zip(row["columns"], c["stages"]):
            column["style"] = "attention" if lit else "emphasis"
        body += [_rich(t["stages"], size="Small", weight="Bolder", isSubtle=True), row]
    if c["timeline"]:
        body.append(_rich(t["timeline"], size="Small", weight="Bolder", isSubtle=True))
        body += [_columns(("90px", [_rich(when, size="Small", color="Accent")]),
                          ("stretch", [_rich(what, server)]), spacing="Small")
                 for when, server, what in c["timeline"]]
    if c["steps"]:
        body.append({"type": "Container", "style": "accent", "spacing": "Medium", "items": [
            _rich(f"👉 {c['first']}: {c['steps'][0]}", weight="Bolder"), *(_rich(f"• {x}") for x in c["steps"][1:])]})
    details = [_rich(f["value"], f["label"]) for f in hidden]
    if c["file_rows"]:
        details += [_rich(t["file"], weight="Bolder")] + [_rich(v, label, mono=True) for label, v in c["file_rows"]]
    elif c["evidence"]:
        details.append(_rich(c["evidence"], mono=True))
    if details:
        body.append({"type": "Container", "id": "details", "isVisible": False, "style": "emphasis",
                     "spacing": "Medium", "items": details})
    body.append({"type": "TextBlock", "text": " · ".join(filter(None, ("HostKestrel", c["footer"]))),
                 "isSubtle": True, "size": "Small", "wrap": True, "spacing": "Medium"})
    card: dict = {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "body": body,
    }
    actions = [{"type": "Action.OpenUrl", "title": label, "url": url} for label, url in c["links"]]
    if details:
        actions.append({"type": "Action.ToggleVisibility", "title": t["details"], "targetElements": ["details"]})
    if actions:
        card["actions"] = actions
    payload = {
        "type": "message",
        "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}
        ],
    }
    conv_id = str(getattr(settings, "teams_default_conversation_id", "") or "").strip()
    if conv_id:
        payload["conversationId"] = conv_id
    return payload


def render_teams_preview_html(alert: dict, host: str, settings: Settings) -> str:
    """HTML mock of the same Adaptive Card content for the Settings preview pane."""
    c = alert_content(alert, host, settings)
    t = TEXT[c["lang"]]
    esc = html.escape
    tiles, hidden = _split_facts(c)
    when = esc(c["when"]) if any(f["key"] == "when" for f in c["facts"]) else ""
    parts = [f'<div class="team-strip {_severity_style(c)}"><b>{esc(_badge(c))}</b><span>{when}</span></div>',
             f'<div class="team-title">{esc(c["title"])}</div>']
    if c["description"]:
        parts.append(f'<p class="team-desc">{esc(c["description"])}</p>')
    if tiles:
        parts.append(f'<div class="team-tiles{" big" if c["tiles"] else ""}">' + "".join(
            f"<div><small>{esc(label)}</small><b>{esc(value)}</b></div>" for label, value in tiles) + "</div>")
    if c["stages"]:
        parts.append(f'<div class="team-label">{esc(t["stages"])}</div><div class="team-stages">' + "".join(
            f'<div class="{"on" if lit else ""}"><small>{esc(label)}</small><b>{esc(value)}</b></div>'
            for label, value, lit in c["stages"]) + "</div>")
    if c["timeline"]:
        parts.append(f'<div class="team-label">{esc(t["timeline"])}</div><dl class="team-facts">' + "".join(
            f"<dt>{esc(clock)}</dt><dd>{f'<b>{esc(server)}:</b> ' if server else ''}{esc(what)}</dd>"
            for clock, server, what in c["timeline"]) + "</dl>")
    if c["steps"]:
        parts.append(f'<div class="team-first"><b>👉 {esc(c["first"])}: {esc(c["steps"][0])}</b>'
                     '<ul class="team-steps">' + "".join(f"<li>{esc(x)}</li>" for x in c["steps"][1:]) + "</ul></div>")
    rows = [(f["label"], f["value"]) for f in hidden] + list(c["file_rows"])
    evidence = "" if c["file_rows"] else c["evidence"]
    if rows or evidence:
        parts.append(f'<details class="team-details"><summary>{esc(t["details"])}</summary><dl class="team-facts">'
                     + "".join(f"<dt>{esc(label)}</dt><dd>{esc(value)}</dd>" for label, value in rows) + "</dl>"
                     + (f'<pre class="team-evidence">{esc(evidence)}</pre>' if evidence else "") + "</details>")
    if c["links"]:
        parts.append('<div class="team-actions">' + "".join(
            f'<a class="team-btn" href="{esc(url, quote=True)}" target="_blank" rel="noopener">{esc(label)}</a>'
            for label, url in c["links"]) + "</div>")
    parts.append(f'<div class="team-footer">{esc(" · ".join(filter(None, ("HostKestrel", c["footer"]))))}</div>')
    return "".join(parts)


def sample_alert() -> dict:
    """Fixed sample used by the Settings preview and the Send a test button."""
    from datetime import datetime, timezone
    return {
        "id": 128, "ts": datetime(2026, 12, 29, 16, 55, tzinfo=timezone.utc),
        "severity": "HIGH", "category": "auth",
        "title": "SSH root login via password authentication - 203.0.113.45",
        "agent_id": "web-gateway-01-c3", "case_id": 12, "entity_id": "203.0.113.45",
        "origin": "Wazuh CTI ruleset",
        "description": ("Detects a successful SSH login as root using password authentication. Direct root SSH "
                        "access via password bypasses key-based authentication best practice and is a common "
                        "indicator of credential compromise."),
        "raw": "sshd[1842]: Accepted password for root from 203.0.113.45 port 51422 ssh2",
        "rule_level": "high", "rule_source": "wazuh", "rule_tags": "T1021, T1078", "rule_product": "linux",
    }


def preview_payload(alert: dict, host: str, settings: Settings) -> dict:
    """HTML fragments for both channel previews; uses the same formatter as delivery."""
    preview = settings if settings.dashboard_url else replace(settings, dashboard_url="https://fleet.example.internal")
    return {
        "telegram": format_alert_telegram(alert, host, preview),
        "teams": render_teams_preview_html(alert, host, preview),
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
    c = alert_content(alert, host, settings)
    subject = f"[HostKestrel] {c['severity_word']} · {c['title']} {'di' if c['lang'] == 'id' else 'on'} {c['host']}"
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
    """Send one alert if it passes the delivery rules. Returns which channels accepted it."""
    if not should_notify(settings, str(alert.get("severity") or ""), str(alert.get("category") or "")):
        return {"telegram": False, "teams": False, "email": False}
    return deliver(settings, alert, host)

def deliver(settings: Settings, alert: dict, host: str) -> dict:
    """Send one message to every configured channel."""
    result = {"telegram": False, "teams": False, "email": False}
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
    title = lines[0] if lines else "HostKestrel digest"
    body = [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": title}]
    for line in lines[1:]:
        body.append({"type": "TextBlock", "wrap": True, "spacing": "Small", "text": _no_md_link(line)})
    card: dict = {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "body": body,
    }
    base = (settings.dashboard_url or "").rstrip("/")
    lang = alert_language(settings)
    if base:
        card["actions"] = [{"type": "Action.OpenUrl",
                            "title": "Buka HostKestrel" if lang == "id" else "Open HostKestrel",
                            "url": base}]
    payload = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}
    conv_id = str(getattr(settings, "teams_default_conversation_id", "") or "").strip()
    if conv_id:
        payload["conversationId"] = conv_id
    return payload


def notify_digest(settings: Settings, text: str) -> dict:
    """Send the digest to Telegram, Teams and e-mail. Its first line is the title."""
    result = {"telegram": False, "teams": False, "email": False}
    if settings.telegram_token and settings.telegram_chat:
        result["telegram"] = post_telegram(settings, _esc(text, 3000))
    if settings.teams_webhook:
        result["teams"] = post_teams(settings, build_digest_teams_card(text, settings))
    if email_ready(settings):
        result["email"] = post_email(settings, text.split("\n", 1)[0], text)
    return result
