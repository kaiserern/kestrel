"""One notification per incident instead of one per alert.

Alerts are collected per source IP across servers, or per server when there is no
usable IP. CRITICAL goes out at once. The rest waits a few minutes and goes out as
one message. After that only a short update goes out when it gets more severe, reaches
another server or the attacker gets further, and a last message when somebody closes it. The state is in PostgreSQL, so a restart loses nothing.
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
from . import notify, story

log = logging.getLogger(__name__)
MAX_TRIES = 30  # one try every 2 minutes, so about an hour of a dead webhook

T = {
    "en": {"breach": "Possible break-in from {ip}: many failed logins, then one worked",
           "brute": "Suspected brute force from {ip}", "ioc": "Known-bad address {ip} is active",
           "spread": "{ip} is causing alerts on {n} servers", "mixed": "Several kinds of suspicious activity from {ip}",
           "ip": "Suspicious activity from {ip}", "server": "{n} alerts on {host}", "one": "one server",
           "new_server": "It has now reached {hosts} too.", "rise": "The severity went up to {sev}.",
           "sum": "{n} alerts on {m} server{s}.", "worst": "Most serious: {title}",
           "servers": "Servers", "alerts": "Alerts", "span": "Duration", "min": "min", "hour": "h", "n": "{n} alerts · ",
           "closed": "{user} closed this {span} after the first alert.", "fake": "It was not a threat.", "did": "What was done: {note}"},
    "id": {"breach": "Kemungkinan jebol dari {ip}: login gagal berkali-kali, terus ada yang berhasil",
           "brute": "Dugaan brute force dari {ip}", "ioc": "IP yang masuk daftar bahaya lagi aktif: {ip}",
           "spread": "{ip} bikin alert di {n} server", "mixed": "Ada beberapa aktivitas mencurigakan dari {ip}",
           "ip": "Aktivitas mencurigakan dari {ip}", "server": "{n} alert di {host}", "one": "satu server",
           "new_server": "Sekarang nyampe ke {hosts} juga.", "rise": "Levelnya naik jadi {sev}.",
           "sum": "{n} alert di {m} server.", "worst": "Yang paling parah: {title}",
           "servers": "Server", "alerts": "Alert", "span": "Durasi", "min": "mnt", "hour": "jam", "n": "{n} alert · ",
           "closed": "{user} nutup insiden ini, {span} setelah alert pertama.", "fake": "Ternyata bukan ancaman.", "did": "Yang udah dilakuin: {note}"},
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


def record(store: Store, settings: Settings, alert: dict, host: str, send: bool = True) -> bool:
    """Add a stored alert to its incident. True when the message has to go out now.

    Every alert gets an incident, for the web page. Only an alert that passes the message
    settings (and send=True) changes what is sent and when.
    """
    severity, category, agent = alert["severity"], alert["category"], alert["agent_id"]
    send = bool(send and _collected(settings, severity, category))
    ip = group_ip(settings, alert["entity_id"])
    key = f"ip:{ip}" if ip else f"server:{agent}"
    level = _level(severity, category)
    payload = Json({**alert, "host": host}, dumps=lambda obj: json.dumps(obj, default=str))
    with store.conn() as c:
        c.execute("SELECT pg_advisory_xact_lock(hashtext('alderson_fleet_incident'), hashtext(%s))", (key,))
        # Per server, unrelated things land together: such an incident only lives until it is sent,
        # so the next problem on that server is never silenced. What is not sent is kept apart per kind.
        row = c.execute(
            "SELECT * FROM incidents WHERE key = %s AND closed_at IS NULL AND updated_at > now() - interval '1 hour' "
            "AND opened_at > now() - interval '1 day' AND (%s::boolean OR CASE WHEN %s::boolean "
            "THEN due_at IS NOT NULL AND tries = 0 "
            "ELSE due_at IS NULL AND sent_at IS NULL AND payload->>'category' = %s END) "
            "ORDER BY id DESC LIMIT 1 FOR UPDATE",
            (key, bool(ip), send, category),
        ).fetchone()
        if not row:
            row = c.execute("INSERT INTO incidents(key, payload) VALUES (%s, %s) RETURNING *", (key, payload)).fetchone()
        rises = level > row["sent_level"]
        urgent = send and rises and severity == "CRITICAL"
        agents = sorted({*row["agents"], agent})
        if send:
            c.execute(
                "UPDATE incidents SET updated_at = now(), level = GREATEST(level, %s), agents = %s, "
                "payload = CASE WHEN %s > level THEN %s::jsonb ELSE payload END, "
                "tries = CASE WHEN due_at IS NULL OR tries >= %s THEN 0 ELSE tries END, "
                "due_at = CASE WHEN %s::boolean THEN now() WHEN %s::boolean AND due_at IS NULL "
                "THEN now() + %s * interval '1 minute' ELSE due_at END WHERE id = %s",
                (level, agents, level, payload, MAX_TRIES, urgent,
                 rises or agent not in row["sent_agents"], settings.notify_wait_min, row["id"]),
            )
        else:
            c.execute("UPDATE incidents SET updated_at = now(), agents = %s WHERE id = %s", (agents, row["id"]))
        c.execute("UPDATE alerts SET incident_id = %s WHERE id = %s", (row["id"], alert["id"]))
        c.commit()
    return urgent


def alerts_of(store: Store, incident_id: int) -> list[dict]:
    """The alerts of one incident, oldest first."""
    return store.query(
        "SELECT a.id, a.ts, a.severity, a.status, a.category, a.title, a.raw, a.agent_id, "
        "coalesce(ag.host, a.agent_id) AS host FROM alerts a LEFT JOIN agents ag ON ag.agent_id = a.agent_id "
        "WHERE a.incident_id = %s ORDER BY a.ts LIMIT 2000", (incident_id,))


def update_facts(store: Store, settings: Settings, row: dict, rows: list[dict]) -> None:
    """Read the logs again and store what is known, also in row. Never raises."""
    try:
        facts = story.load(store, settings, row["key"], rows)
        if facts.get("partial") and row["facts"].get("checked"):
            facts = row["facts"]  # a complete older picture beats a half new one
        row.update(facts=facts, stage=story.stage(facts), likely=story.likely(facts))
        store.execute("UPDATE incidents SET facts = %s, stage = %s, likely = %s, facts_at = now() WHERE id = %s",
                      (Json(facts), row["stage"], row["likely"], row["id"]))
    except Exception:  # noqa: BLE001 - the message and the page also work without the story
        log.exception("incident %s: the logs could not be read", row["id"])


def refresh(store: Store, settings: Settings) -> None:
    """sudo and new accounts often raise no alert with the IP, so look again for an hour."""
    active = notify.with_channels(store, settings)
    for row in store.query(
            "SELECT * FROM incidents WHERE starts_with(key, 'ip:') AND closed_at IS NULL "
            "AND updated_at > now() - interval '70 minutes' "
            "AND (facts_at IS NULL OR facts_at < now() - interval '5 minutes') ORDER BY facts_at NULLS FIRST LIMIT 20"):
        update_facts(store, active, row, alerts_of(store, row["id"]))
        if active.notify_mode == "incident" and row["level"] and row["likely"] and row["stage"] > row["sent_stage"]:
            store.execute("UPDATE incidents SET due_at = now(), tries = 0 WHERE id = %s AND closed_at IS NULL "
                          "AND (due_at IS NULL OR tries = 0)", (row["id"],))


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
        rows = [r for r in alerts_of(store, row["id"]) if _collected(active, r["severity"], r["category"])]
        has_channel = active.telegram_configured or active.teams_configured or notify.email_ready(active)
        if rows and has_channel:
            update_facts(store, active, row, rows)
        if not (rows and has_channel and worth_sending(active, row, rows)):
            store.execute("UPDATE incidents SET due_at = CASE WHEN updated_at = %s THEN NULL ELSE now() END WHERE id = %s",
                          (row["updated_at"], row["id"]))
            continue
        alert, host = compose(active, row, rows)
        if not any(notify.deliver(active, alert, host).values()):
            log.warning("incident %s not sent (try %s of %s)", row["id"], row["tries"], MAX_TRIES)
            break  # the channel is down: do not wait for a timeout on every incident
        store.execute(
            "UPDATE incidents SET sent_at = now(), sent_level = GREATEST(sent_level, %s), sent_agents = %s, sent_stage = GREATEST(sent_stage, %s), "
            "due_at = CASE WHEN closed_at IS NULL AND (level > %s OR NOT agents <@ %s::text[]) THEN due_at ELSE NULL END "
            "WHERE id = %s",
            (row["level"], row["agents"], row["stage"], row["level"], row["agents"], row["id"]))
        sent += 1
    return sent


def worth_sending(settings: Settings, row: dict, rows: list[dict]) -> bool:
    if row["level"] // 10 >= notify.SEVERITY_RANK.get(settings.notify_min_severity, 3) or row["likely"]:
        return True
    # below the minimum: only when one IP shows up on several servers or in several kinds of alert
    return row["key"].startswith("ip:") and (len(row["agents"]) > 1 or len({r["category"] for r in rows}) > 1)


# action -> (alert statuses it applies to, new status, SET clause with one user name)
ACTIONS = {
    "take": (["new"], "acked", "ack_at = now(), ack_by = %s"),
    "resolve": (["new", "acked", "snoozed"], "resolved", "resolved_at = now(), resolved_by = %s"),
    "false_positive": (["new", "acked", "snoozed"], "false_positive", "ack_at = coalesce(ack_at, now()), ack_by = %s"),
    "reopen": (["resolved", "false_positive"], "new", "resolved_at = NULL, resolved_by = %s"),
}


def act(store: Store, incident_id: int, action: str, user: str, note: str = "") -> bool:
    """One decision for every alert of the incident. True when this closed the incident."""
    closes = False
    old, new, sql = ACTIONS[action]
    with store.conn() as c:
        c.execute("SELECT 1 FROM incidents WHERE id = %s FOR UPDATE", (incident_id,))
        rows = c.execute("SELECT id, status, case_id FROM alerts WHERE incident_id = %s AND status = ANY(%s) ORDER BY id FOR UPDATE",
                         (incident_id, old)).fetchall()
        c.execute(f"UPDATE alerts SET status = %s, {sql} WHERE id = ANY(%s)", (new, user, [r["id"] for r in rows]))
        for r in rows:
            delta = (r["status"] == "false_positive") - (new == "false_positive")
            if delta and r["case_id"]:
                c.execute("UPDATE cases SET alert_count = GREATEST(alert_count + %s, 0), updated_at = now() WHERE id = %s",
                          (delta, r["case_id"]))
        if action == "take":
            c.execute("UPDATE incidents SET owner = %s WHERE id = %s", (user, incident_id))
        elif action == "reopen":
            c.execute("UPDATE incidents SET closed_at = NULL, closed_by = '', close_note = '' WHERE id = %s", (incident_id,))
        else:
            closes = c.execute("UPDATE incidents SET closed_at = now(), closed_by = %s, close_note = %s, due_at = NULL "
                               "WHERE id = %s AND closed_at IS NULL", (user, note, incident_id)).rowcount > 0
        c.commit()
    return closes


def send_closed(store: Store, settings: Settings, incident_id: int) -> None:
    """Tell the channel how it ended, only when it heard about the incident before.

    ponytail: one try. The web page has the same facts, so a lost message loses nothing.
    """
    row = store.query_one("SELECT * FROM incidents WHERE id = %s AND sent_at IS NOT NULL AND closed_at IS NOT NULL", (incident_id,))
    rows = alerts_of(store, incident_id) if row else []
    if rows:
        active = notify.with_channels(store, settings)
        notify.deliver(active, *compose(active, row, rows, closed=True))


def _range(first: datetime, last: datetime, lang: str) -> str:
    (a, b), (ua, ub) = ([d.astimezone(z) for d in (first, last)] for z in (WIB, timezone.utc))
    if f"{a:%H:%M}" == f"{b:%H:%M}" and last - first < timedelta(minutes=1):
        return fmt_time(first, lang)
    if a.date() == b.date() == ua.date() == ub.date():
        return f"{fmt_time(first, lang).split(',')[0]}, {a:%H:%M}–{b:%H:%M} WIB ({ua:%H:%M}–{ub:%H:%M} UTC)"
    return f"{fmt_time(first, lang)} – {fmt_time(last, lang)}"


def _span(delta: timedelta, t: dict) -> str:
    minutes = max(1, round(delta.total_seconds() / 60))
    return f"{minutes} {t['min']}" if minutes < 120 else f"{round(minutes / 60)} {t['hour']}"


def severity_of(rows: list[dict], likely: bool) -> str:
    return "CRITICAL" if likely else max((r["severity"] for r in rows), key=lambda s: notify.SEVERITY_RANK.get(s, 0))


def title_of(key: str, rows: list[dict], lang: str, server: str = "", n: int = 0, servers: int = 0) -> str:
    """What the alerts of one incident have in common, when the logs tell no attack story."""
    if len(rows) == 1 and n <= 1:
        return notify.ilang(rows[0]["title"], lang)
    ip = key[3:] if key.startswith("ip:") else ""
    servers = servers or len({r["host"] for r in rows})
    categories = {r["category"] for r in rows}
    titles = " ".join(r["title"].lower() for r in rows)
    if not ip:
        kind = "server"
    elif "brute force then successful" in titles:
        kind = "breach"
    elif "brute" in titles or sum(r["category"] == "auth" for r in rows) >= 3:
        kind = "brute"
    elif "ioc" in categories:
        kind = "ioc"
    else:
        kind = "spread" if servers > 1 else "mixed" if len(categories) > 1 else "ip"
    return T[lang][kind].format(ip=ip, n=(n or len(rows)) if kind == "server" else servers, host=server or T[lang]["one"])


def compose(settings: Settings, row: dict, rows: list[dict], closed: bool = False) -> tuple[dict, str]:
    """(alert, server) for notify.deliver: the first message, an update, or how it ended."""
    top = row["payload"]
    lang = notify.alert_language(settings)
    t = T[lang]
    show_server = settings.notify_show_server
    facts = row["facts"]
    if facts and not settings.notify_show_evidence:  # the command is a piece of the log
        facts = {**facts, "root": [{**x, "cmd": "…"} for x in facts["root"]]}
    told = story.describe(facts, lang, show_server)
    if len(rows) == 1 and not told and not closed:
        return top, top["host"]  # a lone alert keeps its own full message
    hosts = list(dict.fromkeys(r["host"] for r in rows))
    server = ", ".join(hosts[:3]) + (f" +{len(hosts) - 3}" if len(hosts) > 3 else "")
    first, last = ts_to_dt(rows[0]["ts"]), ts_to_dt(rows[-1]["ts"])
    severity = severity_of(rows, row["likely"])
    categories = list(dict.fromkeys(r["category"] for r in rows))
    title = told["title"] if told else title_of(row["key"], rows, lang, server if show_server else "")
    out = {**top, "incident_id": row.get("id"), "severity": severity, "file": None, "title": title,
           "entity_id": row["key"][3:] if row["key"].startswith("ip:") else "", "when": _range(first, last, lang)}
    if closed:
        fake = all(r["status"] == "false_positive" for r in rows)
        text = [t["closed"].format(user=row["closed_by"], span=_span(row["closed_at"] - first, t)), t["fake"] if fake else ""]
        if row["close_note"]:
            text.append(t["did"].format(note=row["close_note"]))
        return {**out, "when": fmt_time(row["closed_at"], lang), "description": " ".join(filter(None, text)),
                "incident": {"card": "closed", "categories": categories}}, server
    if row["sent_level"]:
        words = notify.SEVERITY_ID if lang == "id" else notify.SEVERITY_WORD
        new = [h for h in hosts if h not in {r["host"] for r in rows if r["agent_id"] in row["sent_agents"]}]
        about = [t["new_server"].format(hosts=", ".join(new[:5]))] if new and show_server else []
        if row["level"] > row["sent_level"]:
            about.append(t["rise"].format(sev=words[severity]))
        if told:
            about += [f"{label}: {value}." for i, (label, value, lit) in enumerate(told["stages"], 1) if lit and i > row["sent_stage"]]
        return {**out, "description": " ".join(about or [t["sum"].format(n=len(rows), m=len(hosts), s="" if len(hosts) == 1 else "s")]),
                "incident": {"card": "update", "categories": categories}}, server
    if told:
        # everything after the sign-in matters more than one more server with failed logins
        found = sorted(story.events(facts, lang), key=lambda e: e["kind"] == "fail")[:6]
        lines = [(e["ts"], e["host"], e["text"][:140]) for e in sorted(found, key=lambda e: e["ts"])]
    else:
        # one line per server and log type, the five most serious ones in order of time
        groups: dict[tuple, list[dict]] = {}
        for r in rows:
            groups.setdefault((r["host"], r["category"]), []).append(r)
        ranked = []
        for (host, _cat), items in groups.items():
            worst = max(items, key=lambda r: _level(r["severity"], r["category"]))
            count = t["n"].format(n=len(items)) if len(items) > 1 else ""
            ranked.append((-_level(worst["severity"], worst["category"]), items[0]["ts"], host,
                           count + notify.ilang(worst["title"], lang)[:140]))
        lines = sorted(x[1:] for x in sorted(ranked)[:5])
    return {
        **out, **({"steps": told["steps"]} if told else {}),
        "description": told["text"] if told else " ".join((
            t["sum"].format(n=len(rows), m=len(hosts), s="" if len(hosts) == 1 else "s"),
            t["worst"].format(title=notify.ilang(top["title"], lang)))),
        "incident": {
            "card": "new", "categories": categories, "stages": told["stages"] if told else [],
            "tiles": [(t["servers"], str(len(hosts))), (t["alerts"], str(len(rows))), (t["span"], _span(last - first, t))],
            "timeline": [(fmt_clock(ts), host if show_server else "", text) for ts, host, text in lines],
        },
    }, server


def sample(settings: Settings) -> tuple[dict, str]:
    """(alert, server) for the Settings preview and the test button, in the chosen mode."""
    top = notify.sample_alert()
    if settings.notify_mode != "incident":
        return top, "web-gateway-01"
    ip, web, end = top["entity_id"], "web-gateway-01", top["ts"]
    def line(ago: int, agent: str = web, **extra) -> dict:
        return {"agent": agent, "ts": (end - timedelta(minutes=ago)).isoformat(), "raw": "", **extra}
    hosts = (web, "app-02", "db-01")
    rows = [{"ts": end - timedelta(minutes=ago), "severity": "HIGH", "status": "new", "category": "auth",
             "title": top["title"], "agent_id": h, "host": h} for ago, h in zip((22, 20, 0), (*hosts[1:], web))]
    row = {"id": 128, "key": f"ip:{ip}", "level": 30, "sent_level": 0, "sent_agents": [], "stage": 4, "sent_stage": 0, "likely": True,
           "agents": list(hosts), "payload": {**top, "host": web}, "facts": {
               "ip": ip, "hosts": {h: h for h in hosts}, "seen": [], "checked": True, "ioc": False, "partial": False, "out": [],
               "fails": [line(25, n=212), line(22, "app-02", n=64), line(20, "db-01", n=36)],
               "logins": [line(8, user="deploy")], "root": [line(6, user="deploy", cmd="/usr/sbin/useradd backup2")],
               "access": [line(6, user="deploy", name="backup2", sure=True)]}}
    return compose(settings, row, rows)
