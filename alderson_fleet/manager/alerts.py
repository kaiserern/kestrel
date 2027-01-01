"""Alert creation: tier gate, dedupe/cooldown, rate limit, case attach, notifications."""
from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor

from ..common import SECURITY_CATEGORIES, redact
from ..config import Settings
from ..store import Store, utcnow
from . import incidents, notify
from .detection import _execve_args

log = logging.getLogger(__name__)

# a slow Telegram/Teams/SMTP server must not hold up ingest
_notify_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="notify")



def _dispatch(store: Store, settings: Settings, alert: dict, host: str) -> None:
    """Put a stored alert in its incident for the web page, and send it when a channel is set up."""
    channel = settings.telegram_configured or settings.teams_configured or notify.email_ready(settings)
    # the scheduler sends the collected incidents; without it every alert goes out by itself
    grouped = settings.notify_mode == "incident" and settings.scheduler_enabled
    try:
        if incidents.record(store, settings, alert, host, send=channel and grouped):
            _notify_pool.submit(incidents.flush, store, settings)
    except Exception:  # noqa: BLE001 - never lose the message because grouping failed
        log.exception("alert %s could not be grouped, sending it by itself", alert["id"])
        grouped = False
    if channel and not grouped:
        _notify_pool.submit(notify.notify_alert, settings, alert, host)


# origin -> why this kind of alert exists, for the detail page
ORIGIN_WHY = {
    "Alderson model": "The Alderson model, a small classifier, judged this log line suspicious. It reads text patterns "
                      "and cannot confirm an attack. False alarms on server logs are common, so read the evidence first.",
    "Wazuh CTI ruleset": "The log line matched a rule from the Wazuh ruleset. The same line always gives the same result.",
    "Built-in rule": "The log line matched a rule that ships with HostKestrel. The same line always gives the same result.",
    "Threat intel IoC match": "The log line contains an address, domain or hash from the known-bad list.",
    "Correlation rule": "Several events that look harmless alone happened close together and form a known attack sequence.",
    "Availability monitor": "This alert is raised by the scheduled availability check, not by a log line.",
    "Host posture baseline": "The server's listening ports, services or kernel modules differ from its saved baseline.",
    "File integrity check": "The agent compared a watched file with its last known state and found a difference.",
    "Vulnerability scan": "The vulnerability scan found installed packages with known HIGH or CRITICAL flaws.",
}

NEXT_STEPS = {
    "auth": ["Do you know the source address and the account?",
             "Was there a successful sign-in from the same address? See the related events below.",
             "If not expected: block the address, change the password and check for new accounts or SSH keys."],
    "http": ["Did the server answer with 200, or with 403/404? A refused request did no harm.",
             "Is the source one of your own scanners or monitors?",
             "If the request succeeded, check the application log and look for new files in the web folder."],
    "fim": ["Did someone on the team change this file, or was there a package update at that time?",
            "If not, compare the file with a backup and check who was signed in."],
    "vulnerability": ["Open the server page and sort the findings by severity.",
                      "Update the packages that have a fixed version, then run the scan again."],
    "ioc": ["Check whether the server connected out to this indicator, or only received traffic from it.",
            "Outgoing traffic is the serious case: isolate the server and find the process."],
    "correlation": ["Read the related events in order.",
                    "If the final step succeeded and nobody recognises it, treat the server as compromised."],
    "availability": ["Check whether the server is up and the agent service is running.",
                     "If the host is healthy, check the agent log and network path to the manager.",
                     "A stopped agent can be the first step of an intrusion; look for changes around the same time."],
    "posture": ["Identify the process that owns the new port, service or module.",
                "If it is unexpected, capture the binary and check who started it."],
}
NEXT_STEPS["integrity"] = NEXT_STEPS["fim"]
DEFAULT_STEPS = ["Read the evidence line: is it part of normal work on this server?",
                 "If it is expected, mark it as “Not a threat”. If not, acknowledge it and write down what you find in the case."]

_WHO_CHANGED = "Did someone on the team do this, or was there a package update at that time?"
# first match wins: path pattern, kind, why it matters, what to check
FILE_KINDS = [(re.compile(p), kind, why, steps) for p, kind, why, steps in (
    (r"/etc/sudoers\.d/.*teleport", "Sudoers",
     "A file in this folder can give a user root access through sudo. Judging by the name, Teleport probably "
     "manages it when a user signs in. It still needs a check.",
     ["Match it with the Teleport sessions at the same time.",
      "Read the file and make sure the sudo rights are reasonable.",
      "If nobody recognises it, revoke the access and escalate."]),
    (r"/etc/sudoers", "Sudoers",
     "This file decides who can become root through sudo.",
     [_WHO_CHANGED, "Read the file and make sure the sudo rights are reasonable.",
      "If nobody recognises it, revoke the access and escalate."]),
    (r"/etc/ssh/|/root/\.ssh/", "SSH",
     "SSH files decide who can sign in to this server and how. A new key here can be a way back in for an attacker.",
     [_WHO_CHANGED, "Look for SSH keys or settings that nobody recognises.",
      "If something is wrong, remove the key and check who signed in."]),
    (r"/etc/(ana)?cron|/var/spool/cron", "Cron",
     "Cron runs commands on a schedule, often as root. Attackers use it to keep their program running.",
     [_WHO_CHANGED, "Read the command in the file and which account runs it.",
      "If nobody recognises it, disable the job and look for its process."]),
    (r"/etc/(passwd|shadow|group|gshadow)", "Account",
     "This file holds the accounts, passwords or groups on this server. It changes when an account is added or edited.",
     [_WHO_CHANGED, "Look for new accounts, or accounts that now have uid 0.",
      "If nobody recognises it, lock the account and check who signed in."]),
    (r"/usr/s?bin/|/s?bin/", "Program",
     "Programs in this folder are used by the whole system. Outside a package update they should not change.",
     [_WHO_CHANGED, "Compare the file with the one from the package (rpm -Vf or dpkg -V).",
      "If it does not match, isolate the server and escalate."]),
    (r"", "System",
     "This is a system setting. A wrong or unknown change can affect the whole server.",
     [_WHO_CHANGED, "If not, compare the file with a backup and check who was signed in."]),
)]


def file_kind(path: str) -> tuple[str, str, list[str]]:
    """(kind, why it matters, what to check) for a watched file."""
    return next((kind, why, steps) for pattern, kind, why, steps in FILE_KINDS if pattern.match(path))


def steps_for(category: str, entity_id: str = "") -> list[str]:
    if category in ("fim", "integrity") and (entity_id or "").startswith("file:"):
        return file_kind(entity_id[5:])[2]
    return NEXT_STEPS.get(category, DEFAULT_STEPS)


def origin(alert: dict) -> str:
    """What raised this alert, in words."""
    by_rule = {"wazuh": "Wazuh CTI ruleset", "ioc": "Threat intel IoC match", "custom": "Your own rule"}.get(alert.get("rule_source") or "")
    if by_rule:
        return by_rule
    if alert.get("tier") == "correlation":
        return "Correlation rule"
    if alert.get("tier") == "rule" or alert.get("rule_source"):
        return "Built-in rule"
    return {"fim": "File integrity check", "trivy": "Vulnerability scan",
            "availability": "Availability monitor", "posture": "Host posture baseline"}.get(
        alert.get("source") or "", "Alderson model")


def severity_for(tier: str, syntax_hit: bool = False) -> str:
    if tier == "auto_block":
        return "CRITICAL"
    if tier == "incident_page":
        return "HIGH" if not syntax_hit else "CRITICAL"
    return "MEDIUM"


def alert_eligible(event: dict, settings: Settings) -> bool:
    if event.get("tier") not in settings.alert_tiers:
        return False
    # auditd records every command, also the routine ones of Docker (runc). The model alone cannot tell
    # them apart, so for these lines only an attack pattern counts here. Rules, IoCs and correlation
    # still check every line, and the command itself stays in audit_events.
    if str(event.get("raw") or "").startswith(("type=EXECVE", "type=SYSCALL")) and not event.get("syntax_hit"):
        return False
    if event.get("category") in SECURITY_CATEGORIES or event.get("category") == "correlation":
        return True
    return bool(event.get("syntax_hit"))


_AUDIT_FIELD_RE = re.compile(r'\b(acct|exe|comm|unit|res)="?([^"\s\']+)')

def audit_title(raw: str) -> str:
    """An auditd line in words: the command that ran, or the record type with who, what and the result."""
    if raw.startswith("type=EXECVE"):
        command = " ".join(_execve_args(raw)).strip()
        if command:
            return f"Command run: {redact(command, maxlen=110)}"
    kind = raw[5:].split(" ", 1)[0].replace("_", " ").lower()
    found = dict(_AUDIT_FIELD_RE.findall(raw))
    return f"System audit: {kind}" + "".join(f", {k} {v}" for k, v in found.items())[:110]

def title_for(event: dict) -> str:
    label = notify.category_label(event.get("category") or "")
    entity = event.get("entity_id") or "-"
    evidence = (event.get("syntax_evidence") or "").strip()
    if event.get("category") == "correlation" and event.get("title"):
        return event["title"]
    if re.match(r"type=[A-Z0-9_]+ msg=audit\(", str(event.get("raw") or "")):
        return audit_title(event["raw"])
    if evidence:
        if (event.get("category") or "") in ("fim", "integrity"):
            return f"File change: {evidence[:80]}"
        return f"{label}: {evidence[:80]}"
    raw = redact(str(event.get("raw") or ""), maxlen=110).strip()
    if raw:
        return f"{label}: {raw}"
    template = (event.get("template_key") or "").strip()
    if template:
        return f"{label}: {template[:90]}"
    return f"{label} on {entity}"


def _attach_case(c, agent_id: str, category: str, entity_id: str, severity: str, ts) -> int:
    title = f"[{category}] {entity_id or '-'}"[:200]
    row = c.execute(
        "SELECT id FROM cases WHERE agent_id = %s AND title = %s AND status = 'open' ORDER BY id DESC LIMIT 1",
        (agent_id, title),
    ).fetchone()
    if row:
        case_id = row["id"]
        c.execute("UPDATE cases SET alert_count = alert_count + 1, updated_at = now() WHERE id = %s", (case_id,))
        return case_id
    created = c.execute(
        "INSERT INTO cases(ts, title, severity, status, agent_id, alert_count) VALUES (%s, %s, %s, 'open', %s, 1) "
        "RETURNING id",
        (ts, title, severity, agent_id),
    ).fetchone()
    return created["id"]


def create_alert(store: Store, settings: Settings, alert: dict) -> int | None:
    """Insert one alert unless cooldown or the per-minute cap suppresses it.

    Runs in one transaction under a transaction-scoped advisory lock keyed on the
    case key (agent, category, entity): dedupe state and the open-case lookup are
    read-then-write and several managers may ingest at once (HA). The lock used to
    be global, which serialised the whole fleet at ~15 requests/second — a per-key
    lock keeps dedupe and case creation correct while unrelated hosts ingest in
    parallel. CRITICAL alerts skip the per-minute cap (cooldown still applies). The
    per-minute cap (settings.max_alerts_per_min) is per agent and
    counted outside the lock, so it is approximate by up to the number of in-flight
    transactions. The HTTP notification is sent after commit, from a background
    thread, so a slow Telegram/Teams/SMTP call never holds the lock or the request.
    """
    now = utcnow()
    dedupe_key = alert.get("dedupe_key") or ""
    severity = alert.get("severity") or severity_for(alert.get("tier") or "incident_page")
    ts = alert.get("ts") or now
    alert_id: int | None = None
    case_id: int | None = None
    with store.conn() as c:
        case_key = f"{alert['agent_id']}|{alert.get('category') or ''}|{alert.get('entity_id') or ''}"
        c.execute("SELECT pg_advisory_xact_lock(hashtext('alderson_fleet_alerts'), hashtext(%s))", (case_key,))
        if dedupe_key:
            state = c.execute(
                "SELECT last_alert_ts, suppressed FROM alert_state WHERE dedupe_key = %s", (dedupe_key,)
            ).fetchone()
            if state and (now - state["last_alert_ts"]).total_seconds() < settings.cooldown_sec:
                c.execute("UPDATE alert_state SET suppressed = suppressed + 1 WHERE dedupe_key = %s", (dedupe_key,))
                c.commit()
                return None
        # Per agent, not fleet-wide: a global cap of 8/min let one noisy host starve every
        # other host's alerts (measured: a burst of 8 rule hits silently dropped the 7th and
        # 8th alert). One host still cannot flood the queue.
        # HIGH only competes with HIGH and CRITICAL: a flood of MEDIUM must not hide it.
        recent = c.execute(
            "SELECT count(*) AS n FROM alerts WHERE agent_id = %s AND created_at > now() - interval '60 seconds'"
            + (" AND severity IN ('HIGH', 'CRITICAL')" if severity == "HIGH" else ""),
            (alert["agent_id"],),
        ).fetchone()
        if severity != "CRITICAL" and int((recent or {}).get("n") or 0) >= settings.max_alerts_per_min:
            if dedupe_key:
                # epoch, not now(): nothing was stored, so this must not start a cooldown
                c.execute(
                    "INSERT INTO alert_state(dedupe_key, last_alert_ts, suppressed) VALUES (%s, to_timestamp(0), 1) "
                    "ON CONFLICT (dedupe_key) DO UPDATE SET suppressed = alert_state.suppressed + 1",
                    (dedupe_key,),
                )
            c.commit()
            return None
        case_id = _attach_case(c, alert["agent_id"], alert["category"], alert.get("entity_id") or "", severity, ts)
        if dedupe_key:
            c.execute(
                "INSERT INTO alert_state(dedupe_key, last_alert_ts) VALUES (%s, now()) "
                "ON CONFLICT (dedupe_key) DO UPDATE SET last_alert_ts = now()",
                (dedupe_key,),
            )
        row = c.execute(
            "INSERT INTO alerts(ts, agent_id, tier, severity, category, source, surface, entity_id, template_key, "
            "dedupe_key, title, description, syntax_evidence, event_score, entity_score, raw, status, case_id, "
            "rule_level, rule_source, rule_tags, rule_product) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'new',%s,%s,%s,%s,%s) RETURNING id",
            (
                ts,
                alert["agent_id"],
                alert.get("tier") or "incident_page",
                severity,
                alert.get("category") or "",
                alert.get("source") or "",
                alert.get("surface") or "",
                alert.get("entity_id") or "",
                alert.get("template_key") or "",
                dedupe_key,
                alert.get("title") or title_for(alert),
                alert.get("description") or "",
                alert.get("syntax_evidence") or "",
                alert.get("event_score"),
                alert.get("entity_score"),
                redact(str(alert.get("raw") or ""), maxlen=2000),
                case_id,
                str(alert.get("rule_level") or "")[:24],
                str(alert.get("rule_source") or "")[:24],
                str(alert.get("rule_tags") or "")[:400],
                str(alert.get("rule_product") or "")[:64],
            ),
        ).fetchone()
        alert_id = row["id"]
        c.execute(
            "INSERT INTO case_alerts(case_id, alert_id) VALUES (%s, %s) ON CONFLICT DO NOTHING", (case_id, alert_id)
        )
        c.commit()
    if alert_id is not None:
        active = notify.with_channels(store, settings)
        host_row = store.query_one("SELECT host FROM agents WHERE agent_id = %s", (alert["agent_id"],))
        _dispatch(
            store,
            active,
            {
                "id": alert_id,
                "ts": ts,
                "severity": severity,
                "category": alert.get("category") or "",
                "title": alert.get("title") or title_for(alert),
                "entity_id": alert.get("entity_id") or "",
                "agent_id": alert["agent_id"],
                "case_id": case_id,
                "origin": origin(alert),
                "description": alert.get("description") or "",
                "raw": redact(str(alert.get("raw") or ""), maxlen=2000),
                "rule_level": alert.get("rule_level") or "",
                "rule_source": alert.get("rule_source") or "",
                "rule_tags": alert.get("rule_tags") or "",
                "rule_product": alert.get("rule_product") or "",
                "tier": alert.get("tier") or "",
                "source": alert.get("source") or "",
                "file": alert.get("file"),
            },
            (host_row or {}).get("host") or alert["agent_id"],
        )
    return alert_id


def alert_from_event(store: Store, settings: Settings, agent_id: str, event: dict) -> dict | None:
    """Build the alert payload for an already-scored event, or None if not eligible."""
    if not alert_eligible(event, settings):
        return None
    severity = severity_for(event.get("tier") or "", bool(event.get("syntax_hit")))
    dedupe_key = f"{agent_id}|{event.get('category')}|{event.get('template_key')}|{event.get('entity_id')}"
    return {
        "ts": event.get("ts"),
        "agent_id": agent_id,
        "tier": event.get("tier") or "incident_page",
        "severity": severity,
        "category": event.get("category") or "",
        "source": event.get("source") or "",
        "surface": event.get("surface") or "",
        "entity_id": event.get("entity_id") or "",
        "template_key": event.get("template_key") or "",
        "dedupe_key": dedupe_key,
        "title": title_for(event),
        "description": (
            "The Alderson model judged this log line suspicious"
            + (" and it matched a known attack pattern" if event.get("syntax_hit") else "")
            + ". It is a classifier, not proof of an attack: check the evidence line."
        ),
        "syntax_evidence": event.get("syntax_evidence") or "",
        "event_score": event.get("event_score"),
        "entity_score": event.get("entity_score"),
        "raw": event.get("raw") or "",
    }
