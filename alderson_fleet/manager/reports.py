"""Structured reports from agents: SCA scans, FIM baseline/changes, inventory, vulnerabilities."""
from __future__ import annotations

import json
import re
from datetime import timedelta

from ..common import IPV4_RE
from ..config import Settings
from ..store import Store, ts_to_dt, utcnow
from .alerts import create_alert, file_kind, severity_for
from .audit import log_action

CRITICAL_FIM_PREFIXES = ("/etc/", "/boot/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
                         "/usr/local/lib/", "/root/.ssh/", "/var/spool/cron", "/var/www/", "/usr/share/nginx/html/")
# In a home directory only the files that grant a login or start a program matter; the rest is daily work.
HOME_FIM_RE = re.compile(r"^/(?:home/[^/]+|root)/(?:\.ssh/|\.config/(?:systemd|autostart)/|"
                         r"\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin)$)")


def _fim_severity(path: str, mode) -> str | None:
    """Severity of a file change, or None when it is only recorded."""
    if path.startswith(CRITICAL_FIM_PREFIXES) or HOME_FIM_RE.match(path):
        return "HIGH"
    if path.startswith(("/opt/", "/srv/", "/usr/local/")):
        try:
            return "MEDIUM" if int(str(mode or "0"), 8) & 0o111 else None
        except ValueError:
            return None
    return None


def report_sca(store: Store, settings: Settings, agent_id: str, body: dict) -> dict:
    policy_id = str(body.get("policy_id") or "")[:80]
    policy_version = str(body.get("policy_version") or "")[:40]
    checks = body.get("checks") or []
    if not policy_id or not policy_version or not isinstance(checks, list):
        raise ValueError("incomplete SCA report")
    started = ts_to_dt(body.get("started_at")) or utcnow()
    finished = ts_to_dt(body.get("finished_at")) or utcnow()
    passed = failed = not_applicable = 0
    normalized = []
    for chk in checks:
        cid = str(chk.get("id") or "")[:80]
        if not cid:
            continue
        result = str(chk.get("result") or "fail")
        if result not in ("pass", "fail", "not_applicable"):
            result = "fail"
        if result == "pass":
            passed += 1
        elif result == "fail":
            failed += 1
        else:
            not_applicable += 1
        comp = chk.get("compliance") or []
        if isinstance(comp, str):
            comp = [comp]
        normalized.append(
            (
                cid,
                str(chk.get("title") or cid)[:200],
                result,
                str(chk.get("severity") or "medium")[:16],
                json.dumps([str(x) for x in comp]),
                str(chk.get("evidence") or "")[:500],
                str(chk.get("remediation") or "")[:500],
            )
        )
    total = passed + failed + not_applicable
    score = round(100 * passed / (passed + failed)) if (passed + failed) else 0
    scan = store.insert(
        "INSERT INTO sca_scans(agent_id, policy_id, policy_version, started_at, finished_at, score, total, passed, "
        "failed, not_applicable) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (agent_id, policy_id, policy_version, started, finished, score, total, passed, failed, not_applicable),
    )
    scan_id = scan["id"]
    with store.conn() as c:
        with c.cursor() as cur:
            cur.executemany(
                "INSERT INTO sca_results(scan_id, agent_id, policy_id, policy_version, check_id, title, result, severity, "
                "compliance, evidence, remediation, checked_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s) "
                "ON CONFLICT (scan_id, check_id) DO NOTHING",
                [
                    (scan_id, agent_id, policy_id, policy_version, cid, title, result, sev, comp, ev, rem, finished)
                    for cid, title, result, sev, comp, ev, rem in normalized
                ],
            )
        c.commit()
    store.execute(
        "INSERT INTO sca_policies(policy_id, version, os_family, title, sha256, checks) VALUES (%s,%s,%s,%s,%s,%s) "
        "ON CONFLICT (policy_id, version) DO UPDATE SET checks = EXCLUDED.checks, title = EXCLUDED.title, "
        "sha256 = EXCLUDED.sha256, updated_at = now()",
        (
            policy_id,
            policy_version,
            str(body.get("os_family") or "rhel")[:20],
            str(body.get("title") or policy_id)[:200],
            str(body.get("policy_sha256") or "")[:64],
            len(normalized),
        ),
    )
    store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent_id,))
    return {"scan_id": scan_id, "score": score, "passed": passed, "failed": failed, "not_applicable": not_applicable}


def report_fim_baseline(store: Store, settings: Settings, agent_id: str, body: dict) -> dict:
    files = body.get("files") or []
    if not isinstance(files, list):
        raise ValueError("files must be a list")
    up = 0
    rows = []
    for f in files[:200000]:
        path = str(f.get("path") or "")[:500]
        if not path.startswith("/"):
            continue
        rows.append((
            agent_id, path, str(f.get("sha256") or "")[:64], int(f.get("size") or 0),
            str(f.get("mode") or "")[:8], _int_or_none(f.get("uid")), _int_or_none(f.get("gid")),
            ts_to_dt(f.get("mtime")),
        ))
    up = len(rows)
    with store.conn() as c:
        if rows:
            # executemany pipelines the round trips; one execute per file made a 4.5k-file
            # baseline take ~20 s and hold a pool connection the whole time
            with c.cursor() as cur:
                cur.executemany(
                    "INSERT INTO fim_baseline(agent_id, path, sha256, size, mode, uid, gid, mtime, first_seen, last_seen) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,now(),now()) "
                    "ON CONFLICT (agent_id, path) DO UPDATE SET sha256=EXCLUDED.sha256, size=EXCLUDED.size, "
                    "mode=EXCLUDED.mode, uid=EXCLUDED.uid, gid=EXCLUDED.gid, mtime=EXCLUDED.mtime, last_seen=now()",
                    rows,
                )
        if body.get("replace"):
            paths = [str(f.get("path") or "") for f in files]
            after, upto = str(body.get("after") or ""), str(body.get("upto") or "")
            c.execute(
                "DELETE FROM fim_baseline WHERE agent_id = %s AND NOT (path = ANY(%s::text[])) "
                "AND path COLLATE \"C\" > %s AND (%s = '' OR path COLLATE \"C\" <= %s)",
                (agent_id, paths, after, upto, upto),
            )
        c.commit()
    store.set_meta(f"fim_baseline_ts:{agent_id}", str(utcnow().timestamp()))
    return {"upserted": up, "replace": bool(body.get("replace"))}


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _int4(value):
    """Value for an integer column; one number out of range would reject the whole batch."""
    number = _int_or_none(value)
    return number if number is not None and 0 <= number <= 2**31 - 1 else None


def _fim_actor(store: Store, agent_id: str, path: str, ts) -> dict | None:
    """Who changed the file, from an auditd watch/execve record close in time."""
    row = store.query_one(
        "SELECT ts, user_name, exe, comm, parent_comm, parent_exe, ppid, args FROM audit_events "
        "WHERE agent_id = %s AND path = %s AND ts BETWEEN %s - interval '10 seconds' AND %s + interval '10 seconds' "
        "ORDER BY abs(extract(epoch FROM ts - %s)) LIMIT 1",
        (agent_id, path, ts, ts, ts),
    )
    if not row:
        return None
    actor = {k: row.get(k) for k in ("ts", "user_name", "exe", "comm", "parent_comm", "parent_exe", "ppid")}
    actor["ts"] = ts_to_dt(actor.get("ts")) or row.get("ts")
    user = str(row.get("user_name") or "").strip()
    if user:
        try:
            login = store.query_one(
                "SELECT raw, ts FROM events WHERE agent_id = %s AND ts > %s - interval '12 hours' AND ts <= %s + interval '5 seconds' "
                "AND category = 'auth' AND raw ~* ('accepted (password|publickey) for ' || %s || ' from') "
                "ORDER BY ts DESC LIMIT 1",
                (agent_id, ts, ts, user),
            )
            if login and login.get("raw"):
                ip = IPV4_RE.search(str(login["raw"]))
                if ip:
                    actor["login_ip"] = ip.group(0)
        except Exception:  # noqa: BLE001 - attribution is best effort, never a reason to lose the FIM alert
            pass
    return actor


def _actor_text(actor: dict) -> str:
    user = actor.get("user_name") or "unknown user"
    exe = actor.get("exe") or actor.get("comm") or "unknown process"
    parent = actor.get("parent_comm") or actor.get("parent_exe") or ""
    text = f"changed by {user} via {exe}"
    if parent:
        text += f" (parent {parent})"
    if actor.get("login_ip"):
        text += f", last login from {actor['login_ip']}"
    return text


def report_fim_changes(store: Store, settings: Settings, agent_id: str, body: dict) -> dict:
    changes = body.get("changes") or []
    if not isinstance(changes, list):
        raise ValueError("changes must be a list")
    created = 0
    alerts = 0
    change_rows: list[tuple] = []
    upsert_rows: list[tuple] = []
    delete_paths: list[str] = []
    for ch in changes[:5000]:
        path = str(ch.get("path") or "")[:500]
        change = str(ch.get("change") or "modified")[:20]
        if not path.startswith("/") or change not in ("created", "modified", "deleted", "permission"):
            continue
        ts = ts_to_dt(ch.get("ts")) or utcnow()
        change_rows.append((
            ts, agent_id, path, change, str(ch.get("sha256") or "")[:64], str(ch.get("old_sha256") or "")[:64],
            int(ch.get("size") or 0), str(ch.get("mode") or "")[:8], json.dumps(ch.get("detail") or {}),
        ))
        if change == "deleted":
            delete_paths.append(path)
        else:
            upsert_rows.append((
                agent_id, path, str(ch.get("sha256") or "")[:64], int(ch.get("size") or 0),
                str(ch.get("mode") or "")[:8], _int_or_none(ch.get("uid")), _int_or_none(ch.get("gid")),
                ts_to_dt(ch.get("mtime")) or ts,
            ))
    created = len(change_rows)
    with store.conn() as c:
        with c.cursor() as cur:
            if change_rows:
                cur.executemany(
                    "INSERT INTO fim_changes(ts, agent_id, path, change, sha256, old_sha256, size, mode, detail) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)",
                    change_rows,
                )
            if upsert_rows:
                cur.executemany(
                    "INSERT INTO fim_baseline(agent_id, path, sha256, size, mode, uid, gid, mtime, first_seen, last_seen) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,now(),now()) "
                    "ON CONFLICT (agent_id, path) DO UPDATE SET sha256=EXCLUDED.sha256, size=EXCLUDED.size, "
                    "mode=EXCLUDED.mode, uid=COALESCE(EXCLUDED.uid, fim_baseline.uid), "
                    "gid=COALESCE(EXCLUDED.gid, fim_baseline.gid), mtime=EXCLUDED.mtime, last_seen=now()",
                    upsert_rows,
                )
        if delete_paths:
            c.execute("DELETE FROM fim_baseline WHERE agent_id = %s AND path = ANY(%s::text[])", (agent_id, delete_paths))
        c.commit()
    for ch in changes[:5000]:
        path = str(ch.get("path") or "")
        change = str(ch.get("change") or "modified")
        severity = _fim_severity(path, ch.get("mode"))
        if severity is None:
            continue
        change_ts = ts_to_dt(ch.get("ts")) or utcnow()
        # a periodic scan can find the change long after it happened: look around the file's own time first
        file_ts = ts_to_dt(ch.get("ctime")) or ts_to_dt(ch.get("mtime"))
        actor = (_fim_actor(store, agent_id, path, file_ts) if file_ts else None) or _fim_actor(store, agent_id, path, change_ts)
        description = file_kind(path)[1]
        title = f"File integrity: {change} {path}"
        if actor:
            text = _actor_text(actor)
            description = f"{description} The file was {text}."
            exe_short = str(actor.get("exe") or "").rsplit("/", 1)[-1]
            title = f"File integrity: {change} {path}" + (f" by {actor.get('user_name') or 'unknown'}" + (f" ({exe_short})" if exe_short else ""))
        payload = {
            "ts": change_ts,
            "agent_id": agent_id,
            "tier": "incident_page",
            "severity": severity,
            "category": "fim",
            "source": "fim",
            "surface": "file_integrity",
            "entity_id": f"file:{path}",
            "template_key": f"fim:{change}",
            "dedupe_key": f"{agent_id}|fim|{change}|{path}",
            "title": title[:200],
            "description": description[:1000],
            "syntax_evidence": change,
            "raw": json.dumps({"path": path, "change": change, "sha256": ch.get("sha256"),
                               "old": ch.get("old_sha256"), "actor": {k: str(v) for k, v in (actor or {}).items()}}),
            "file": {"path": path, "change": change, **{k: ch.get(k) for k in ("mode", "uid", "gid", "size", "sha256", "old_sha256")}},
        }
        if create_alert(store, settings, payload) is not None:
            alerts += 1
    gone = set(delete_paths)
    renamed = [r[2] for r in change_rows if r[3] == "created" and r[2].rpartition(".")[0] in gone
               and not r[2].endswith((".gz", ".bz2", ".xz", ".zst"))]
    if len(renamed) >= 20:
        ending, folder = renamed[0].rpartition(".")[2], renamed[0].rsplit("/", 1)[0]
        alerts += create_alert(store, settings, _runtime_alert({"paths": renamed[:20]}, agent_id, "fim", (
            "mass_rename", "CRITICAL", "T1486", f"{len(renamed)} files renamed to .{ending}",
            f"Many files got a new ending at once, such as {renamed[0]}. Ransomware does this after encrypting.",
            f"file:{folder}"))) is not None
    return {"recorded": created, "alerts": alerts}


def report_inventory(store: Store, agent_id: str, body: dict) -> dict:
    packages = body.get("packages") or []
    if not isinstance(packages, list):
        raise ValueError("packages must be a list")
    rows = [
        (agent_id, str(p.get("name") or "")[:200], str(p.get("version") or "")[:120], str(p.get("arch") or "")[:32],
         str(p.get("source") or "")[:20])
        for p in packages[:20000] if str(p.get("name") or "")
    ]
    with store.conn() as c:
        if rows:
            with c.cursor() as cur:
                cur.executemany(
                    "INSERT INTO inventory(agent_id, name, version, arch, source, collected_at) "
                    "VALUES (%s,%s,%s,%s,%s,now()) "
                    "ON CONFLICT (agent_id, name, arch, source) DO UPDATE SET version=EXCLUDED.version, collected_at=now()",
                    rows,
                )
            # full list: whatever is missing was uninstalled. An empty or truncated report proves nothing.
            if len(packages) < 20000:
                c.execute("DELETE FROM inventory WHERE agent_id = %s AND collected_at < now()", (agent_id,))
        c.commit()
    return {"packages": len(packages)}


def report_vulns(store: Store, settings: Settings, agent_id: str, body: dict) -> dict:
    """Ingest a vulnerability scan report.

    Large scans arrive in chunks (``partial: true`` on every chunk except the last).
    The first chunk opens a ``vuln_scans`` row; the final chunk closes it and resolves
    open findings whose ``last_seen_at`` is older than the row's ``started_at`` cutoff.
    """
    findings = body.get("findings") or []
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    partial = bool(body.get("partial"))
    cached = bool(body.get("cached"))
    chunk = int(body.get("chunk") or 0)
    scan_id = int(body.get("scan_id") or 0)
    scanner = str(body.get("scanner") or "trivy")[:20]
    scanner_ver = str(body.get("scanner_version") or "")[:40]
    sev_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    counts = body.get("severity_counts")
    if isinstance(counts, dict):
        for k in sev_count:
            try:
                sev_count[k] = int(counts.get(k) or 0)
            except (TypeError, ValueError):
                pass
    else:
        for f in findings[:20000]:
            sev = str(f.get("severity") or "UNKNOWN").upper()[:16]
            if sev in sev_count:
                sev_count[sev] += 1
    total = int(body.get("total_findings") or len(findings))
    seen_keys = set()
    orphan = False  # late or repeated chunk without an open scan: proves nothing about the other chunks
    with store.conn() as c:
        if not scan_id:
            if chunk in (0, 1):
                row = c.execute(
                    "INSERT INTO vuln_scans(agent_id, started_at, finished_at, scanner, scanner_ver, error) "
                    "VALUES (%s, now(), NULL, %s, %s, '') RETURNING id",
                    (agent_id, scanner, scanner_ver),
                ).fetchone()
                scan_id = int(row["id"])
            else:
                row = c.execute(
                    "SELECT id FROM vuln_scans WHERE agent_id = %s AND finished_at IS NULL "
                    "ORDER BY id DESC LIMIT 1", (agent_id,)
                ).fetchone()
                if row:
                    scan_id = int(row["id"])
                else:
                    orphan = True
                    row = c.execute(
                        "INSERT INTO vuln_scans(agent_id, started_at, finished_at, scanner, scanner_ver, error) "
                        "VALUES (%s, now(), NULL, %s, %s, '') RETURNING id",
                        (agent_id, scanner, scanner_ver),
                    ).fetchone()
                    scan_id = int(row["id"])
        vuln_rows: list[tuple] = []
        for f in findings[:20000]:
            cve = str(f.get("cve_id") or "")[:40]
            pkg = str(f.get("package") or "")[:200]
            if not cve or not pkg:
                continue
            sev = str(f.get("severity") or "UNKNOWN").upper()[:16]
            seen_keys.add((cve, pkg))
            vuln_rows.append((
                agent_id, cve, pkg, str(f.get("installed_version") or "")[:120],
                str(f.get("fixed_version") or "")[:120], sev, _float_or_none(f.get("cvss")),
                str(f.get("title") or "")[:400], str(f.get("scanner") or "trivy")[:20],
            ))
        if vuln_rows:
            with c.cursor() as cur:
                cur.executemany(
                    "INSERT INTO vulns(agent_id, cve_id, package, installed_version, fixed_version, severity, cvss, title, "
                    "scanner, detected_at, last_seen_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,now(),now()) "
                    "ON CONFLICT (agent_id, cve_id, package) DO UPDATE SET installed_version=EXCLUDED.installed_version, "
                    "fixed_version=EXCLUDED.fixed_version, severity=EXCLUDED.severity, cvss=EXCLUDED.cvss, "
                    "title=EXCLUDED.title, last_seen_at=now(), resolved_at=NULL",
                    vuln_rows,
                )
        if not partial:
            c.execute(
                "UPDATE vuln_scans SET finished_at = now(), findings = %s, critical = %s, high = %s, "
                "medium = %s, low = %s, scanner = %s, scanner_ver = %s, error = %s "
                "WHERE id = %s AND agent_id = %s",
                (total, sev_count["CRITICAL"], sev_count["HIGH"], sev_count["MEDIUM"], sev_count["LOW"],
                 scanner, scanner_ver, str(body.get("error") or "")[:300], scan_id, agent_id),
            )
            # A failed scan proves nothing about findings it did not report.
            if not body.get("error"):
                if cached:
                    # Cached report carries no findings: the agent's package set and DB
                    # snapshot did not change, so keep every open finding alive.
                    c.execute(
                        "UPDATE vulns SET last_seen_at = now() WHERE agent_id = %s AND resolved_at IS NULL",
                        (agent_id,),
                    )
                elif not orphan:
                    c.execute(
                        "UPDATE vulns SET resolved_at = now() WHERE agent_id = %s AND resolved_at IS NULL "
                        "AND last_seen_at < (SELECT started_at FROM vuln_scans WHERE id = %s)",
                        (agent_id, scan_id),
                    )
        c.commit()
    if partial:
        return {"partial": True, "scan_id": scan_id, "chunk": chunk, "findings": len(seen_keys), "severity": sev_count}
    critical = sev_count["CRITICAL"] + sev_count["HIGH"]
    if critical:
        payload = {
            "ts": utcnow(),
            "agent_id": agent_id,
            "tier": "incident_page",
            "severity": "HIGH",
            "category": "vulnerability",
            "source": "trivy",
            "surface": "vuln_scan",
            "entity_id": f"host:{agent_id}",
            "template_key": f"vuln:{critical}",
            "dedupe_key": f"{agent_id}|vulnerability|critical-high",
            "title": f"Critical/high vulnerabilities: {critical:,} findings on {agent_id}",
            "description": "The vulnerability scan found packages with CRITICAL or HIGH CVEs.",
            "raw": json.dumps(sev_count),
        }
        create_alert(store, settings, payload)
    return {"scan_id": scan_id, "findings": total, "severity": sev_count}


_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_text(value, limit: int = 0) -> str:
    text = _CTRL_RE.sub("", str(value or ""))
    return text[:limit] if limit else text


def _clean_json(value):
    if isinstance(value, dict):
        return {_clean_text(k): _clean_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_json(v) for v in value]
    if isinstance(value, str):
        return _clean_text(value)
    return value


def _name_late_actors(store: Store, agent_id: str, rows: list[tuple]) -> None:
    """Name the actor in file alerts that were created before their audit record arrived."""
    changed = {f"file:{r[19]}": r for r in rows if r[14] == "alderson_fim" and r[19]}
    if not changed:
        return
    for alert in store.query(
        "SELECT id, ts, entity_id, title, description FROM alerts WHERE agent_id = %s AND source = 'fim' "
        "AND ts > now() - interval '15 minutes' AND entity_id = ANY(%s::text[]) AND position('The file was ' in description) = 0",
        (agent_id, list(changed)),
    ):
        row = changed[alert["entity_id"]]
        if not -60 <= (row[2] - alert["ts"]).total_seconds() <= 10:
            continue
        actor = _fim_actor(store, agent_id, row[19], row[2])
        if actor:
            store.execute("UPDATE alerts SET title = %s, description = %s WHERE id = %s",
                          (f"{alert['title']} by {actor.get('user_name') or 'unknown'}"[:200],
                           f"{alert['description']} The file was {_actor_text(actor)}."[:1000], alert["id"]))


_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash"}
_SERVICE_RE = re.compile(r"^(?:nginx|httpd|apache2|php(?:-fpm|-cgi)?[0-9.]*|mysqld|mariadbd|redis-server|postgres)$")
# PHP mail() starts a shell for this
_MAIL_RE = re.compile(r"^(?:\S*/)?sh -c (?:-- )?/usr/s?bin/sendmail [-\w .@]*$")
# Programs that read passwords or host keys as part of their job. The path comes from the kernel.
_SECRET_READERS = {
    "sshd", "sshd-session", "sshd-auth", "sudo", "su", "login", "passwd", "chpasswd", "chage", "useradd", "usermod",
    "userdel", "groupadd", "groupdel", "groupmod", "gpasswd", "newusers", "pwck", "grpck", "pwconv", "vipw", "unix_chkpwd",
    "unix_update", "crond", "cron", "atd", "runuser", "systemd", "systemd-sysusers", "systemd-tmpfiles", "systemd-executor",
    "sssd", "sssd_be", "sssd_pam", "sssd_nss", "nscd", "polkit-agent-helper-1", "accounts-daemon", "cockpit-session",
    "gdm-session-worker", "saslauthd", "vsftpd", "auth", "rpm", "restorecon", "setfiles", "aide", "chfn", "chsh",
    "ssh", "ssh-agent", "ssh-add", "ssh-keygen", "ssh-keysign"}
_LOG_KEEPERS = {"logrotate", "systemd-journald", "journalctl", "rsyslogd", "syslog-ng", "auditd", "systemd-tmpfiles", "savelog",
                "gzip", "xz", "zstd"}
_TIME_KEEPERS = {"chronyd", "ntpd", "systemd-timesyncd", "systemd-timedated", "hwclock", "vmtoolsd", "qemu-ga", "systemd"}
_PACKAGERS = {"dnf", "yum", "rpm", "dpkg", "apt", "apt-get", "packagekitd", "dnf-automatic", "systemd"}
_KEY_LOG_RE = re.compile(r"^/var/log/(?:secure|auth\.log|messages|syslog|cron|maillog|wtmp|btmp|lastlog|sudo\.log|kern\.log|"
                         r"audit/|journal/)")

# The program itself, not a shell line that mentions it: (pattern, rule, severity, MITRE tag, title, meaning)
_COMMANDS = tuple((re.compile(r"(?:\S*/)?" + p), *rest) for p, *rest in (
    (r"setcap\s.*cap_(?:setuid|setgid|sys_admin|sys_ptrace|sys_module|dac_override|dac_read_search|chown|fowner)",
     "file_capability_set", "HIGH", "T1548.001", "Program got extra rights with setcap", "That program can now act as root without SUID."),
    (r"nsenter\s(?:.*\s)?(?:-t|--target)[\s=]*1\b", "host_namespace_entered", "HIGH", "T1611",
     "A process entered the host with nsenter", "A container escape gets a host shell this way."),
    (r"touch\s(?:.*\s)?(?:-[acm]*[dtr]|--date|--reference).*\s/(?:etc|usr|bin|sbin|boot|root|var/log|var/www)/",
     "file_time_faked", "MEDIUM", "T1070.006", "File time was set by hand", "This hides when a system file changed."),
    (r"journalctl\s.*--vacuum-", "journal_vacuumed", "MEDIUM", "T1070.002", "System journal was trimmed by hand",
     "Old journal entries were removed."),
))

def audit_finding(ev: dict) -> tuple | None:
    """What one joined audit record proves: (rule, severity, MITRE tag, title, what it means, where), or None.

    These need the program, its parent and the file together; the line rules in rules.yaml see one line."""
    exe, args, key = (_clean_text(ev.get(k), 3000) for k in ("exe", "args", "key"))
    path = _clean_text(ev.get("path"), 500)
    raw = ev.get("raw") if isinstance(ev.get("raw"), dict) else {}
    command = args or _clean_text(raw.get("proctitle"), 500) or exe
    name, parent = exe.rsplit("/", 1)[-1], _clean_text(ev.get("parent_exe"), 300).rsplit("/", 1)[-1]
    parent = parent or _clean_text(ev.get("parent_comm"), 120)
    ok = ev.get("success") != "no"
    if args and ok:
        if raw.get("shell_remote"):
            return ("reverse_shell_linked", "CRITICAL", "T1059.004", f"Reverse shell to {raw['shell_remote']}",
                    f"A script connected to {raw['shell_remote']} and then opened a shell ({command}). "
                    "Somebody outside can type commands on this server.", str(raw["shell_remote"]))
        if raw.get("piped_from"):
            return ("download_piped_to_shell", "HIGH", "T1105", "Downloaded script piped straight into a shell",
                    f"{raw['piped_from']} ran together with {command}, so the download was executed unseen.", exe)
        if name in _SHELLS and _SERVICE_RE.match(parent) and not _MAIL_RE.match(args):
            # a database starts a shell for archiving too
            return ("service_spawned_shell", "MEDIUM" if parent == "postgres" else "HIGH", "T1505.003",
                    f"{parent} started a shell", f"{parent} ran: {command}. A web server or database rarely needs a shell; "
                    "this is what a web shell or an exploited application looks like.", parent)
        # ponytail: runc and crun copy themselves to memory on every container start and are known by that name only
        if exe.startswith("/memfd:") and not re.match(r"/memfd:(?:runc|crun)", exe):
            return ("fileless_exec", "CRITICAL", "T1620", f"Program ran from memory: {exe}",
                    f"{command} has no file on disk. Malware does this to avoid scans.", exe)
        if exe.startswith(("/dev/shm/", "/run/user/")):
            return ("exec_from_shm", "HIGH", "T1059", f"Program ran from {exe}",
                    f"{command} was started from a memory folder that normally holds no programs.", exe)
        if exe.startswith(("/tmp/", "/var/tmp/")):
            return ("exec_from_tmp", "MEDIUM", "T1059", f"Program ran from {exe}",
                    f"{command} was started from a folder everyone can write to.", exe)
        for pattern, rule, severity, tag, title, meaning in _COMMANDS:
            if pattern.match(args):
                return (rule, severity, tag, title, f"{args}: {meaning}", exe)
    if key == "alderson_read" and not (name in _SECRET_READERS and exe.startswith(("/usr/", "/bin/", "/sbin/"))) \
            and not exe.startswith("/opt/alderson-fleet-agent/"):
        return ("secret_file_read", "HIGH" if ok else "MEDIUM", "T1003.008" if "shadow" in path else "T1552.004",
                f"{name} {'read' if ok else 'tried to read'} {path}",
                f"{command} opened {path}, which holds password hashes or a private key.", path)
    if not ok:
        return None
    if key == "alderson_module" and _int_or_none(ev.get("auid")) is not None and 0 <= int(ev["auid"]) < 2**31 - 1:
        # the kernel and systemd load drivers by themselves, without a login
        return ("kernel_module_by_user", "HIGH", "T1547.006", f"Kernel module changed by hand: {command}"[:200],
                f"A logged-in user ran {command}. A rootkit is loaded this way.", command[:200])
    if key == "alderson_ptrace":
        return ("process_injection", "HIGH", "T1055", f"{name} took control of another process",
                f"{command} attached to a running process. Debuggers do this, and so does code that steals passwords "
                "from memory.", exe)
    if key == "alderson_log" and name not in _LOG_KEEPERS and _KEY_LOG_RE.match(path):
        return ("log_file_wiped", "HIGH", "T1070.002", f"Log file removed or emptied: {path}",
                f"{command} deleted, renamed or emptied {path}. What was already sent to the manager is still there.", path)
    if key == "alderson_time" and name not in _TIME_KEEPERS:
        return ("clock_changed", "MEDIUM", "T1070.006", f"System clock changed by {name}",
                f"{command} set the clock, so later log times can be wrong.", exe)
    if key == "alderson_fim" and path.startswith("/usr/lib/systemd/system/") \
            and name not in _PACKAGERS and _clean_text(ev.get("comm"), 120) not in _PACKAGERS:
        return ("system_unit_written", "HIGH", "T1543.002", f"Service file changed outside a package: {path}",
                f"{command} wrote {path}. A service added here starts at boot.", path)
    return None

def _runtime_alert(ev: dict, agent_id: str, source: str, finding: tuple) -> dict:
    rule, severity, tag, title, description, entity = finding
    who = _clean_text(ev.get("user_name"), 100)
    return {
        "ts": ts_to_dt(ev.get("ts")) or utcnow(), "agent_id": agent_id, "tier": "rule", "severity": severity,
        "category": "runtime", "source": source, "surface": source, "entity_id": entity[:300],
        "template_key": f"rule:{rule}", "dedupe_key": f"{agent_id}|{source}|{rule}|{entity}|{_clean_text(ev.get('exe'), 300)}"[:500], "title": title[:200],
        "description": (description + (f" User: {who}." if who else ""))[:1000], "syntax_evidence": rule,
        "raw": json.dumps(_clean_json({k: v for k, v in ev.items() if v not in (None, "")}), default=str)[:3000],
        "rule_source": "builtin", "rule_tags": tag, "rule_level": severity.lower(), "rule_product": "",
    }

def report_audit(store: Store, agent_id: str, body: dict, settings: Settings | None = None) -> dict:
    """Store joined auditd process/file-watch records reported by an agent."""
    events = body.get("events") or []
    if not isinstance(events, list):
        raise ValueError("events must be a list")
    by_serial: dict[tuple, tuple] = {}
    for ev in events[:2000]:
        if not isinstance(ev, dict):
            continue
        serial = _int_or_none(ev.get("serial"))
        if serial is None or serial <= 0:
            continue
        ts = ts_to_dt(ev.get("ts")) or utcnow()
        by_serial[(serial, ts)] = (
            agent_id, serial, ts, _int4(ev.get("pid")), _int4(ev.get("ppid")),
            _int4(ev.get("auid")), _int4(ev.get("uid")), _int4(ev.get("euid")),
            _int4(ev.get("ses")), _clean_text(ev.get("user_name"), 100),
            _clean_text(ev.get("comm"), 120), _clean_text(ev.get("exe"), 300),
            _clean_text(ev.get("args"), 3000), _clean_text(ev.get("cwd"), 300),
            _clean_text(ev.get("key"), 64), _clean_text(ev.get("parent_comm"), 120),
            _clean_text(ev.get("parent_exe"), 300), _clean_text(ev.get("syscall"), 16),
            _clean_text(ev.get("success"), 16), _clean_text(ev.get("path"), 500),
            json.dumps(_clean_json(ev.get("raw") if isinstance(ev.get("raw"), dict) else {})),
        )
    # one row per serial and time (serials restart at boot); duplicates in one report used to make
    # ON CONFLICT DO UPDATE abort the whole batch.
    rows: list[tuple] = list(by_serial.values())
    if rows:
        arrays = [list(col) for col in zip(*rows)]
        # one set-based INSERT instead of thousands of executemany round trips;
        # auditd floods can add hundreds of rows per second on a busy host.
        with store.conn() as c:
            c.execute(
                "INSERT INTO audit_events(agent_id, serial, ts, pid, ppid, auid, uid, euid, ses, user_name, "
                "comm, exe, args, cwd, key, parent_comm, parent_exe, syscall, success, path, raw) "
                "SELECT %s, u.serial, u.ts, u.pid, u.ppid, u.auid, u.uid, u.euid, u.ses, u.user_name, "
                "u.comm, u.exe, u.args, u.cwd, u.key, u.parent_comm, u.parent_exe, u.syscall, u.success, "
                "u.path, u.raw::jsonb FROM unnest("
                "%s::bigint[], %s::timestamptz[], %s::integer[], %s::integer[], %s::integer[], %s::integer[], "
                "%s::integer[], %s::integer[], %s::text[], %s::text[], %s::text[], %s::text[], %s::text[], "
                "%s::text[], %s::text[], %s::text[], %s::text[], %s::text[], %s::text[], %s::text[]"
                ") AS u(serial, ts, pid, ppid, auid, uid, euid, ses, user_name, comm, exe, args, cwd, key, "
                "parent_comm, parent_exe, syscall, success, path, raw) "
                "ON CONFLICT (agent_id, serial, ts) DO UPDATE SET pid=EXCLUDED.pid, ppid=EXCLUDED.ppid, "
                "auid=EXCLUDED.auid, uid=EXCLUDED.uid, euid=EXCLUDED.euid, ses=EXCLUDED.ses, "
                "user_name=EXCLUDED.user_name, comm=EXCLUDED.comm, exe=EXCLUDED.exe, args=EXCLUDED.args, "
                "cwd=EXCLUDED.cwd, key=EXCLUDED.key, parent_comm=EXCLUDED.parent_comm, "
                "parent_exe=EXCLUDED.parent_exe, syscall=EXCLUDED.syscall, success=EXCLUDED.success, "
                "path=EXCLUDED.path, raw=EXCLUDED.raw",
                (agent_id, *arrays[1:]),
            )
            c.commit()
        _name_late_actors(store, agent_id, rows)
    alerts = 0
    for ev in events[:2000] if settings else []:
        finding = audit_finding(ev) if isinstance(ev, dict) else None
        if finding:
            alerts += create_alert(store, settings, _runtime_alert(ev, agent_id, "audit", finding)) is not None
    store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent_id,))
    return {"recorded": len(rows), "alerts": alerts}


def report_network(store: Store, settings: Settings, agent_id: str, body: dict) -> dict:
    """Store process-level connect/bind/listen records and alert on known-bad or suspicious egress."""
    events = body.get("events") or []
    if not isinstance(events, list):
        raise ValueError("events must be a list")
    rows: list[tuple] = []
    for ev in events[:2000]:
        if not isinstance(ev, dict):
            continue
        ts = ts_to_dt(ev.get("ts")) or utcnow()
        action = _clean_text(ev.get("action"), 20)
        if action not in ("connect", "bind", "listen", "accept", "accept4"):
            continue
        proto = _clean_text(ev.get("proto"), 12)
        if not proto or proto == "unix":
            continue
        if action in ("connect", "accept", "accept4") and not _clean_text(ev.get("remote_addr"), 100):
            continue
        if action == "connect" and (_clean_text(ev.get("remote_addr"), 100).startswith("127.")
                                    or _clean_text(ev.get("remote_addr"), 100) == "::1"):
            continue
        rows.append((
            agent_id, ts, _int4(ev.get("pid")), _int4(ev.get("ppid")),
            _clean_text(ev.get("user_name"), 100), _clean_text(ev.get("comm"), 120),
            _clean_text(ev.get("exe"), 300), action, _clean_text(ev.get("proto"), 12),
            _clean_text(ev.get("local_addr"), 100), _int4(ev.get("local_port")),
            _clean_text(ev.get("remote_addr"), 100), _int4(ev.get("remote_port")),
            _clean_text(ev.get("key"), 64),
            json.dumps(_clean_json(ev.get("raw") if isinstance(ev.get("raw"), dict) else {})),
        ))
    alerts = 0
    if rows:
        arrays = [list(col) for col in zip(*rows)]
        with store.conn() as c:
            c.execute(
                "INSERT INTO network_events(agent_id, ts, pid, ppid, user_name, comm, exe, action, proto, "
                "local_addr, local_port, remote_addr, remote_port, key, raw) "
                "SELECT %s, u.ts, u.pid, u.ppid, u.user_name, u.comm, u.exe, u.action, u.proto, u.local_addr, "
                "u.local_port, u.remote_addr, u.remote_port, u.key, u.raw::jsonb FROM unnest("
                "%s::timestamptz[], %s::integer[], %s::integer[], %s::text[], %s::text[], %s::text[], %s::text[], "
                "%s::text[], %s::text[], %s::integer[], %s::text[], %s::integer[], %s::text[], %s::text[]"
                ") AS u(ts, pid, ppid, user_name, comm, exe, action, proto, local_addr, local_port, remote_addr, "
                "remote_port, key, raw) "
                # the unique key treats an empty port as different every time, so a retry needs this check too
                "WHERE NOT EXISTS (SELECT 1 FROM network_events n WHERE n.agent_id = %s AND n.ts = u.ts AND n.action = u.action "
                "AND n.comm = u.comm AND n.remote_addr = u.remote_addr AND n.pid IS NOT DISTINCT FROM u.pid "
                "AND n.remote_port IS NOT DISTINCT FROM u.remote_port AND n.local_port IS NOT DISTINCT FROM u.local_port) "
                "ON CONFLICT (agent_id, ts, pid, action, remote_addr, remote_port, local_port, comm) DO NOTHING",
                (agent_id, *arrays[1:], agent_id),
            )
            c.commit()
    try:
        from .detection import load_content
        iocs = (load_content(settings).get("iocs") or {}).get("ips") or set()
    except Exception:  # noqa: BLE001
        iocs = set()
    scans: dict[tuple, set] = {}
    for ev in events[:2000]:
        if not isinstance(ev, dict) or ev.get("action") != "connect":
            continue
        remote = _clean_text(ev.get("remote_addr"), 100)
        name = _clean_text(ev.get("exe"), 300).rsplit("/", 1)[-1]
        ports = scans.setdefault((ev.get("pid"), remote), set())
        ports.add(ev.get("remote_port"))
        finding = None
        # ponytail: counted per report (about 5 s), so a slow scan stays below it
        if len(ports) == 30:
            finding = ("port_scan", "HIGH", "T1046", f"{name} is scanning ports on {remote}",
                       f"{name} (pid {ev.get('pid')}) tried 30 or more ports on {remote} within seconds.", remote)
        elif name in _SHELLS and remote and not remote.startswith("127.") and remote != "::1" and ev.get("remote_port"):
            finding = ("shell_connected_out", "CRITICAL", "T1059.004", f"Shell opened a connection to {remote}:{ev.get('remote_port')}",
                       f"{name} (pid {ev.get('pid')}) connected to {remote} by itself. That is how a reverse shell works.", remote)
        if finding:
            alerts += create_alert(store, settings, _runtime_alert(ev, agent_id, "network", finding)) is not None
        if not remote or remote.startswith("127.") or remote == "::1":
            continue
        exe = _clean_text(ev.get("exe"), 300)
        comm = _clean_text(ev.get("comm"), 120)
        suspicious = exe.startswith(("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/"))
        if remote not in iocs and not suspicious:
            continue
        if remote in iocs:
            title = f"Outbound connection to known-bad IP {remote} by {comm or exe or 'process'}"
            category, rule_source, rule_tags, template = "ioc", "ioc", "ioc", "ioc:network"
        else:
            title = f"Suspicious process opened outbound connection: {exe or comm} to {remote}"
            category, rule_source, rule_tags, template = "runtime", "builtin", "T1071", "rule:network_egress"
        payload = {
            "ts": ts_to_dt(ev.get("ts")) or utcnow(), "agent_id": agent_id, "tier": "rule",
            "severity": "HIGH", "category": category, "source": "network", "surface": "network",
            "entity_id": remote, "template_key": template,
            "dedupe_key": f"{agent_id}|network|{template}|{remote}|{comm}",
            "title": title[:200],
            "description": (f"{comm or exe or 'process'} (pid {ev.get('pid')}) connected from {agent_id} to "
                            f"{remote}:{ev.get('remote_port')} (proto {ev.get('proto')})."),
            "syntax_evidence": json.dumps({"action": "connect", "remote": remote, "port": ev.get("remote_port")}),
            "raw": json.dumps(_clean_json(ev.get("raw") if isinstance(ev.get("raw"), dict) else {}))[:2000],
            "rule_source": rule_source, "rule_tags": rule_tags, "rule_level": "high", "rule_product": "",
        }
        if create_alert(store, settings, payload) is not None:
            alerts += 1
    store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent_id,))
    return {"recorded": len(rows), "alerts": alerts}


# Losing one of these blinds the monitoring or opens the server.
_PROTECTION_SERVICES = {"auditd", "firewalld", "ufw", "nftables", "sshd", "ssh", "rsyslog", "chronyd", "fail2ban"}

def report_posture(store: Store, settings: Settings, agent_id: str, body: dict) -> dict:
    """Store a host snapshot; alert on new listening ports, services and kernel modules, and on lost services."""
    entries = body.get("entries") or []
    if not isinstance(entries, list):
        raise ValueError("entries must be a list")
    wanted: dict[tuple[str, str], dict] = {}
    for item in entries[:5000]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "")
        key = str(item.get("key") or "")[:300]
        if kind not in ("port", "service", "module") or not key:
            continue
        detail = item.get("detail") if isinstance(item.get("detail"), dict) else {}
        wanted[(kind, key)] = detail
    baseline_key = f"posture_baseline:{agent_id}"
    first = store.get_meta(baseline_key) != "1"
    rows = store.query("SELECT kind, key, detail, active FROM host_posture WHERE agent_id = %s", (agent_id,))
    old = {(r["kind"], r["key"]): r for r in rows}
    known_kinds = {kind for kind, _ in old}
    # Agents before 0.30.17 sent IPv6 addresses as raw hex; the readable ones are not new ports.
    old_ipv6 = any(r["active"] and re.match(r"(?:tcp|udp)6:[0-9A-Fa-f]{32}:", r["key"]) for r in rows)
    alerts = 0
    now = utcnow()
    stopped: list[tuple[str, dict]] = []
    with store.conn() as c:
        for (kind, key), detail in wanted.items():
            c.execute(
                "INSERT INTO host_posture(agent_id, kind, key, detail, first_seen, last_seen, active) "
                "VALUES (%s,%s,%s,%s::jsonb,now(),now(),true) "
                "ON CONFLICT (agent_id, kind, key) DO UPDATE SET detail=EXCLUDED.detail, last_seen=now(), active=true",
                (agent_id, kind, key, json.dumps(detail)),
            )
        present = set(wanted)
        reported = {kind for kind, _ in wanted}  # a kind that is missing was not collected, not stopped
        for (kind, key), row in old.items():
            if row["active"] and kind in reported and (kind, key) not in present:
                c.execute("UPDATE host_posture SET active = false, last_seen = now() "
                          "WHERE agent_id = %s AND kind = %s AND key = %s", (agent_id, kind, key))
                if kind == "service" and (row["detail"] or {}).get("enabled"):
                    stopped.append((key, row["detail"]))
        c.commit()
    if first:
        store.set_meta(baseline_key, "1")
    else:
        for key, detail in stopped:
            alert = {
                "ts": now, "agent_id": agent_id, "tier": "incident_page",
                "severity": "HIGH" if key.removesuffix(".service") in _PROTECTION_SERVICES else "MEDIUM",
                "category": "posture", "source": "posture", "surface": "host_posture",
                "entity_id": f"service:{key}", "template_key": "posture:service_stopped",
                "dedupe_key": f"{agent_id}|posture|service_stopped|{key}",
                "title": f"Service is no longer running: {key}"[:200],
                "description": f"{key} starts at boot and was running at the last check, but is not running now.",
                "syntax_evidence": json.dumps(detail)[:200],
                "raw": json.dumps({"kind": "service", "key": key, "state": "stopped"})[:2000],
            }
            if create_alert(store, settings, alert) is not None:
                alerts += 1
        for (kind, key), detail in wanted.items():
            prev = old.get((kind, key))
            if prev and (prev["active"] or kind != "port"):  # a restarted service or reloaded module is not new
                continue
            if kind != "port" and kind not in known_kinds:  # first time this kind was collected: baseline
                continue
            if old_ipv6 and key.startswith(("tcp6:", "udp6:")):
                continue
            exe = str(detail.get("exe") or "")
            comm = str(detail.get("comm") or "")
            # An unknown owner alone is common for short-lived IPv6/loopback
            # helper sockets; only a suspicious executable path should wake
            # someone for an ephemeral port.
            suspicious = exe.startswith(("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/"))
            port_no = 0
            try:
                port_no = int(detail.get("port") or 0)
            except (TypeError, ValueError):
                pass
            # Short-lived local helper sockets in the ephemeral range (node, editors,
            # language runtimes) change constantly. They stay in the stored baseline
            # but do not raise an alert unless their executable is suspicious.
            if kind == "port" and 32768 <= port_no <= 65535 and not suspicious:
                continue
            if kind == "port":
                title = f"New listening port {detail.get('proto', '')} {detail.get('port', '')} opened"
                if exe or comm:
                    title += f" by {exe or comm}"
                description = (f"A new listening socket appeared: {detail.get('proto')} {detail.get('addr')}:{detail.get('port')}"
                               + (f", process {exe} (pid {detail.get('pid')})" if exe else "") + ".")
                severity = "HIGH" if suspicious else "MEDIUM"
            elif kind == "service":
                title = f"New running service: {key}"
                description = f"A running systemd service appeared that was not in the baseline: {key}."
                severity = "MEDIUM"
            else:
                title = f"New kernel module loaded: {key}"
                description = f"Kernel module {key} appeared in /proc/modules (size {detail.get('size', '')})."
                severity = "HIGH"
            payload = {
                "ts": now, "agent_id": agent_id, "tier": "incident_page", "severity": severity,
                "category": "posture", "source": "posture", "surface": "host_posture",
                "entity_id": f"{kind}:{key}", "template_key": f"posture:{kind}",
                "dedupe_key": f"{agent_id}|posture|{kind}|{key}",
                "title": title[:200], "description": description[:1000],
                "syntax_evidence": json.dumps(detail)[:200],
                "raw": json.dumps({"kind": kind, "key": key, "detail": detail})[:2000],
            }
            if create_alert(store, settings, payload) is not None:
                alerts += 1
    store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (agent_id,))
    return {"entries": len(wanted), "alerts": alerts, "baseline": first}


def _float_or_none(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
