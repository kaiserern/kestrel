"""One notification per incident instead of one per alert.

Alerts are collected per source IP across servers, or per server when there is no
usable IP. CRITICAL goes out at once. The rest waits a few minutes and goes out as
one message. After that the incident stays quiet unless it gets more severe or
reaches another server. The state is in PostgreSQL, so a restart loses nothing.
"""
from __future__ import annotations

import ipaddress
import json
import logging
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from psycopg.types.json import Json

from ..common import all_ips
from ..config import Settings
from ..store import WIB, Store, fmt_clock, fmt_time, ts_to_dt
from . import notify

log = logging.getLogger(__name__)
MAX_TRIES = 30  # one try every 2 minutes, so about an hour of a dead webhook

T = {
    "en": {"breach": "Possible break-in from {ip}: many failed logins, then one worked",
           "brute": "Suspected brute force from {ip}", "ioc": "Known-bad address {ip} is active",
           "spread": "{ip} is causing alerts on {n} servers", "mixed": "Several kinds of suspicious activity from {ip}",
           "ip": "Suspicious activity from {ip}", "server": "{n} alerts on {host}", "one": "one server",
           "new_server": "Update: it has now reached {hosts} too.", "rise": "Update: the severity went up to {sev}.",
           "sum": "{n} alerts on {m} server{s}.", "worst": "Most serious: {title}",
           "servers": "Servers", "alerts": "Alerts", "span": "Duration", "min": "min", "hour": "h", "n": "{n} alerts · "},
    "id": {"breach": "Kemungkinan jebol dari {ip}: login gagal berkali-kali, terus ada yang berhasil",
           "brute": "Dugaan brute force dari {ip}", "ioc": "IP yang masuk daftar bahaya lagi aktif: {ip}",
           "spread": "{ip} bikin alert di {n} server", "mixed": "Ada beberapa aktivitas mencurigakan dari {ip}",
           "ip": "Aktivitas mencurigakan dari {ip}", "server": "{n} alert di {host}", "one": "satu server",
           "new_server": "Update: sekarang nyampe ke {hosts} juga.", "rise": "Update: levelnya naik jadi {sev}.",
           "sum": "{n} alert di {m} server.", "worst": "Yang paling parah: {title}",
           "servers": "Server", "alerts": "Alert", "span": "Durasi", "min": "mnt", "hour": "jam", "n": "{n} alert · "},
}


def group_ip(settings: Settings, entity: str) -> str:
    """The IP to group on, or "" for: no IP, loopback, or an address on the exclusion list."""
    if all_ips(entity) != [entity]:
        return ""
    addr = ipaddress.ip_address(entity)
    nets = (ipaddress.ip_network(n, strict=False) for n in settings.notify_group_exclude.split())
    return "" if any(addr.version == n.version and addr in n for n in nets) else entity


def _level(severity: str, category: str) -> int:
    """Severity as a number; a correlation counts as half a step up, so it breaks the silence."""
    return notify.SEVERITY_RANK.get(severity, 0) * 10 + (5 if category == "correlation" else 0)


def _collected(settings: Settings, severity: str, category: str) -> bool:
    """With the default minimum of HIGH, MEDIUM alerts still count as signals."""
    if settings.notify_min_severity == "HIGH":
        settings = replace(settings, notify_min_severity="MEDIUM")
    return notify.should_notify(settings, severity, category)


def record(store: Store, settings: Settings, alert: dict, host: str) -> bool:
    """Add a stored alert to its incident. True when the message has to go out now."""
    severity, category, agent = alert["severity"], alert["category"], alert["agent_id"]
    if not _collected(settings, severity, category):
        return False
    ip = group_ip(settings, alert["entity_id"])
    key = f"ip:{ip}" if ip else f"server:{agent}"
    level = _level(severity, category)
    payload = Json({**alert, "host": host}, dumps=lambda obj: json.dumps(obj, default=str))
    with store.conn() as c:
        c.execute("SELECT pg_advisory_xact_lock(hashtext('alderson_fleet_incident'), hashtext(%s))", (key,))
        # Per server, unrelated things land together: such an incident only lives until it is sent,
        # so the next problem on that server is never silenced.
        row = c.execute(
            "SELECT * FROM incidents WHERE key = %s AND updated_at > now() - interval '1 hour' "
            "AND opened_at > now() - interval '1 day' AND (%s::boolean OR (due_at IS NOT NULL AND tries = 0)) "
            "ORDER BY id DESC LIMIT 1 FOR UPDATE",
            (key, bool(ip)),
        ).fetchone()
        if not row:
            row = c.execute("INSERT INTO incidents(key) VALUES (%s) RETURNING *", (key,)).fetchone()
        rises = level > row["sent_level"]
        urgent = rises and severity == "CRITICAL"
        c.execute(
            "UPDATE incidents SET updated_at = now(), level = GREATEST(level, %s), agents = %s, "
            "payload = CASE WHEN %s > level THEN %s::jsonb ELSE payload END, "
            "tries = CASE WHEN due_at IS NULL OR tries >= %s THEN 0 ELSE tries END, "
            "due_at = CASE WHEN %s::boolean THEN now() WHEN %s::boolean AND due_at IS NULL "
            "THEN now() + %s * interval '1 minute' ELSE due_at END WHERE id = %s",
            (level, sorted({*row["agents"], agent}), level, payload, MAX_TRIES, urgent,
             rises or agent not in row["sent_agents"], settings.notify_wait_min, row["id"]),
        )
        c.execute("UPDATE alerts SET incident_id = %s WHERE id = %s", (row["id"], alert["id"]))
        c.commit()
    return urgent


def flush(store: Store, settings: Settings) -> int:
    """Send every incident that is due. Safe to run on several managers at once."""
    sent = 0
    for _ in range(50):
        # Taking a row moves it two minutes ahead: a crash or a failed send is retried by itself.
        row = store.query_one(
            "UPDATE incidents SET due_at = now() + interval '2 minutes', tries = tries + 1 WHERE id = ("
            "SELECT id FROM incidents WHERE due_at <= now() AND tries < %s ORDER BY due_at LIMIT 1 "
            "FOR UPDATE SKIP LOCKED) RETURNING *", (MAX_TRIES,))
        if not row:
            break
        active = notify.with_channels(store, settings)
        rows = store.query(
            "SELECT a.ts, a.severity, a.category, a.title, a.agent_id, coalesce(ag.host, a.agent_id) AS host "
            "FROM alerts a LEFT JOIN agents ag ON ag.agent_id = a.agent_id WHERE a.incident_id = %s "
            "ORDER BY a.ts LIMIT 2000", (row["id"],))
        has_channel = active.telegram_configured or active.teams_configured or notify.email_ready(active)
        if not (rows and has_channel and worth_sending(active, row, rows)):
            store.execute("UPDATE incidents SET due_at = CASE WHEN updated_at = %s THEN NULL ELSE now() END WHERE id = %s",
                          (row["updated_at"], row["id"]))
            continue
        alert, host = compose(active, row, rows)
        if not any(notify.deliver(active, alert, host).values()):
            log.warning("incident %s not sent (try %s of %s)", row["id"], row["tries"], MAX_TRIES)
            break  # the channel is down: do not wait for a timeout on every incident
        store.execute(
            "UPDATE incidents SET sent_at = now(), sent_level = GREATEST(sent_level, %s), sent_agents = %s, "
            "due_at = CASE WHEN level > %s OR NOT agents <@ %s::text[] THEN due_at ELSE NULL END WHERE id = %s",
            (row["level"], row["agents"], row["level"], row["agents"], row["id"]))
        sent += 1
    return sent


def worth_sending(settings: Settings, row: dict, rows: list[dict]) -> bool:
    if row["level"] // 10 >= notify.SEVERITY_RANK.get(settings.notify_min_severity, 3):
        return True
    # below the minimum: only when one IP shows up on several servers or in several kinds of alert
    return row["key"].startswith("ip:") and (len(row["agents"]) > 1 or len({r["category"] for r in rows}) > 1)


def _range(first: datetime, last: datetime, lang: str) -> str:
    (a, b), (ua, ub) = ([d.astimezone(z) for d in (first, last)] for z in (WIB, timezone.utc))
    if f"{a:%H:%M}" == f"{b:%H:%M}" and last - first < timedelta(minutes=1):
        return fmt_time(first, lang)
    if a.date() == b.date() == ua.date() == ub.date():
        return f"{fmt_time(first, lang).split(',')[0]}, {a:%H:%M}–{b:%H:%M} WIB ({ua:%H:%M}–{ub:%H:%M} UTC)"
    return f"{fmt_time(first, lang)} – {fmt_time(last, lang)}"


def compose(settings: Settings, row: dict, rows: list[dict]) -> tuple[dict, str]:
    """(alert, server) for notify.deliver. A lone alert keeps its own full message."""
    top = row["payload"]
    if len(rows) == 1:
        return top, top["host"]
    lang = notify.alert_language(settings)
    t = T[lang]
    ip = row["key"][3:] if row["key"].startswith("ip:") else ""
    hosts = list(dict.fromkeys(r["host"] for r in rows))
    categories = list(dict.fromkeys(r["category"] for r in rows))
    titles = " ".join(r["title"].lower() for r in rows)
    show_server = settings.notify_show_server
    if not ip:
        kind = "server"
    elif "brute force then successful" in titles:
        kind = "breach"
    elif "brute" in titles or sum(r["category"] == "auth" for r in rows) >= 3:
        kind = "brute"
    elif "ioc" in categories:
        kind = "ioc"
    else:
        kind = "spread" if len(hosts) > 1 else "mixed" if len(categories) > 1 else "ip"
    severity = {v: k for k, v in notify.SEVERITY_RANK.items()}.get(row["level"] // 10, "HIGH")
    words = notify.SEVERITY_ID if lang == "id" else notify.SEVERITY_WORD
    about = []
    if row["sent_level"]:
        new = [h for h in hosts if h not in {r["host"] for r in rows if r["agent_id"] in row["sent_agents"]}]
        if new and show_server:
            about.append(t["new_server"].format(hosts=", ".join(new[:5])))
        if row["level"] > row["sent_level"]:
            about.append(t["rise"].format(sev=words[severity]))
    about += [t["sum"].format(n=len(rows), m=len(hosts), s="" if len(hosts) == 1 else "s"),
              t["worst"].format(title=notify.ilang(top["title"], lang))]
    # timeline: one line per server and log type, the five most serious ones in order of time
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["host"], r["category"]), []).append(r)
    lines = []
    for (host, _cat), items in groups.items():
        worst = max(items, key=lambda r: _level(r["severity"], r["category"]))
        count = t["n"].format(n=len(items)) if len(items) > 1 else ""
        lines.append((-_level(worst["severity"], worst["category"]), items[0]["ts"], host,
                      count + notify.ilang(worst["title"], lang)[:140]))
    lines = sorted(sorted(lines)[:5], key=lambda x: x[1])
    first, last = ts_to_dt(rows[0]["ts"]), ts_to_dt(rows[-1]["ts"])
    minutes = max(1, round((last - first).total_seconds() / 60))
    span = f"{minutes} {t['min']}" if minutes < 120 else f"{round(minutes / 60)} {t['hour']}"
    server = ", ".join(hosts[:3]) + (f" +{len(hosts) - 3}" if len(hosts) > 3 else "")
    return {
        **top, "severity": severity, "file": None, "entity_id": ip, "when": _range(first, last, lang),
        "title": t[kind].format(ip=ip, n=len(rows if kind == "server" else hosts),
                                host=server if show_server else t["one"]),
        "description": " ".join(about),
        "incident": {
            "categories": categories,
            "tiles": [(t["servers"], str(len(hosts))), (t["alerts"], str(len(rows))), (t["span"], span)],
            "timeline": [(fmt_clock(ts), host if show_server else "", text) for _lv, ts, host, text in lines],
        },
    }, server


def sample(settings: Settings) -> tuple[dict, str]:
    """(alert, server) for the Settings preview and the test button, in the chosen mode."""
    top = notify.sample_alert()
    if settings.notify_mode != "incident":
        return top, "web-gateway-01"
    end = top["ts"]
    rows = [
        {"ts": end - timedelta(minutes=ago), "severity": sev, "category": cat, "title": title, "agent_id": h, "host": h}
        for ago, sev, cat, title, h in (
            (5, "MEDIUM", "auth", "SSH login attempt for unknown user admin from 203.0.113.45", "web-gateway-01"),
            (4, "MEDIUM", "auth", "SSH login attempt for unknown user admin from 203.0.113.45", "app-02"),
            (2, "MEDIUM", "auth", "SSH login attempt for unknown user admin from 203.0.113.45", "db-01"),
            (0, "HIGH", "auth", top["title"], "web-gateway-01"))]
    row = {"key": "ip:203.0.113.45", "level": 30, "sent_level": 0, "sent_agents": [],
           "agents": ["web-gateway-01", "app-02", "db-01"], "payload": {**top, "host": "web-gateway-01"}}
    return compose(settings, row, rows)
