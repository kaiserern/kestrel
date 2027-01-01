"""SOC blind-spot features: auditd, attribution, availability, posture, global correlation,
IOC feeds, syslog and the MITRE coverage page."""
from __future__ import annotations

import dataclasses
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from alderson_fleet.agent import auditd, fim, posture, readers
from alderson_fleet.agent.spool import Spool
from alderson_fleet.manager import maintenance
from alderson_fleet.manager.ingest import ingest_events
from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import availability, global_correlation, mitre, reports, security, syslog_ingest, threatintel
from alderson_fleet.manager.app import create_app
from test_alert_detail_ui import PASSWORD, _login
from test_ai_ui import _seed_alert


def _agent(store, settings, host="vm-soc-01"):
    tok = agent_svc.create_enroll_token(store, created_by="t")
    return agent_svc.enroll(store, {"token": tok["token"], "host": host, "site": "office"}, settings)["agent_id"]


def _event(store, agent_id, raw, category="auth", ts="now()"):
    store.execute(
        "INSERT INTO events(agent_id, ts, seq, source, surface, category, tier, raw, alert_eligible) "
        f"VALUES (%s, {ts}, 0, %s, 'host', %s, 'allow', %s, false)",
        (agent_id, "journald:sshd", category, raw),
    )


def test_audit_single_reader_raw_and_skip_generic_collector(tmp_path):
    assert readers._is_collectable_log("/var/log/audit/audit.log") is False
    assert readers._is_collectable_log("/var/log/auth.log") is True
    audit = tmp_path / "audit.log"
    audit.write_text(
        'type=SYSCALL msg=audit(1800000000.100:1): arch=c000003e syscall=59 pid=1 ppid=0 auid=0 uid=0 euid=0 comm="ls" exe="/usr/bin/ls" key="alderson_exec"\n'
        'type=EXECVE msg=audit(1800000000.100:1): argc=1 a0="ls"\n'
        'type=SYSCALL msg=audit(1800000001.200:2): arch=c000003e syscall=59 pid=1 ppid=0 auid=0 uid=0 euid=0 comm="id" exe="/usr/bin/id" key="alderson_exec"\n'
    )
    col = auditd.AuditCollector(None, str(audit))
    lines, events = col.poll_with_raw()
    assert len(lines) == 3
    assert auditd.raw_event_ts(lines[0]) == 1800000000.1
    assert len(events) == 1 and events[0]["comm"] == "ls"


def test_ingest_drops_routine_audit_raw_but_keeps_when_asked_or_alerted(store, settings, fake_sidecar):
    aid = _agent(store, settings)
    line = ('type=SYSCALL msg=audit(1800000000.100:11): arch=c000003e syscall=59 pid=1 ppid=0 '
            'auid=0 uid=0 euid=0 comm="ls" exe="/usr/bin/ls" key="alderson_exec"')
    out = ingest_events(store, settings, fake_sidecar(), aid, [{
        "seq": 1, "ts": 1800000000, "source": "file:/var/log/audit/audit.log",
        "raw": line, "kind": "file",
    }])
    assert out["accepted"] == 0
    assert store.scalar("SELECT count(*) FROM events") == 0
    sized = dataclasses.replace(settings, store_audit_raw=True)
    out = ingest_events(store, sized, fake_sidecar(), aid, [{
        "seq": 2, "ts": 1800000001, "source": "file:/var/log/audit/audit.log",
        "raw": line.replace(":11)", ":12)"), "kind": "file",
    }])
    assert out["accepted"] == 1
    assert store.scalar("SELECT count(*) FROM events") == 1


def test_audit_batch_insert_and_retention_cleanup(store, settings):
    aid = _agent(store, settings)
    old = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
    now = datetime.now(timezone.utc).isoformat()
    reports.report_audit(store, aid, {"events": [
        {"serial": 101, "ts": old, "pid": 1, "ppid": 0, "uid": 0, "comm": "old", "exe": "/usr/bin/old",
         "key": "alderson_exec", "path": "/usr/bin/old"},
        {"serial": 102, "ts": now, "pid": 2, "ppid": 0, "uid": 0,
         "comm": "new", "exe": "/usr/bin/new", "key": "alderson_exec", "path": "/usr/bin/new"},
    ]})
    assert store.scalar("SELECT count(*) FROM audit_events") == 2
    # a report can contain the same serial twice (a retry inside one batch);
    # ON CONFLICT DO UPDATE must not be offered duplicate keys in one INSERT.
    reports.report_audit(store, aid, {"events": [
        {"serial": 102, "ts": now, "pid": 2, "ppid": 0, "uid": 0,
         "comm": "newer", "exe": "/usr/bin/new", "key": "alderson_exec", "path": "/usr/bin/new"},
        {"serial": 102, "ts": now, "pid": 2, "ppid": 0, "uid": 0,
         "comm": "newest", "exe": "/usr/bin/new", "key": "alderson_exec", "path": "/usr/bin/new"},
    ]})
    assert store.query_one("SELECT comm FROM audit_events WHERE serial = 102")["comm"] == "newest"
    # serials restart at boot: the same number at another time is another event, also with a bad uid
    reports.report_audit(store, aid, {"events": [{"serial": 101, "ts": now, "uid": 4294967295, "comm": "boot2"}]})
    assert store.scalar("SELECT count(*) FROM audit_events WHERE serial = 101") == 2
    store.execute("DELETE FROM audit_events WHERE comm = 'boot2'")
    store.execute("INSERT INTO source_health(agent_id, source, last_seen) VALUES (%s, 'file:/old', now() - interval '90 days')", (aid,))
    store.execute("INSERT INTO host_posture(agent_id, kind, key, active, last_seen) VALUES (%s, 'port', 'tcp:1', false, now() - interval '90 days')", (aid,))
    counts = maintenance.run_retention(store, dataclasses.replace(settings, audit_event_retention_days=30))
    assert counts["audit_events"] == 1
    assert store.scalar("SELECT count(*) FROM audit_events") == 1
    assert counts["source_health"] >= 1 and counts["host_posture"] >= 1


def test_audit_parser_joins_user_parent_path_and_args():
    lines = [
        'type=SYSCALL msg=audit(1700000000.100:42): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 '
        'ppid=100 pid=200 auid=0 uid=0 euid=0 ses=7 comm="vim" exe="/usr/bin/vim" key="alderson_fim"',
        'type=EXECVE msg=audit(1700000000.100:42): argc=2 a0="vim" a1="/etc/passwd"',
        'type=PATH msg=audit(1700000000.100:42): item=0 name="/etc/passwd" inode=123 mode=0100644',
        'type=SYSCALL msg=audit(1700000001.200:43): arch=c000003e syscall=59 success=yes exit=0 '
        'ppid=100 pid=201 auid=0 uid=0 euid=0 comm="sh" exe="/bin/sh" key="alderson_exec"',
        'type=EXECVE msg=audit(1700000001.200:43): argc=2 a0="sh" a1="-c"',
    ]
    cache = {100: {"comm": "bash", "exe": "/bin/bash"}}
    events = auditd.parse_records(lines, cache, flush=True)
    assert len(events) == 2
    first = events[0]
    assert first["user_name"] == "root"
    assert first["args"] == "vim /etc/passwd"
    assert first["path"] == "/etc/passwd"
    assert first["parent_comm"] == "bash"
    assert first["serial"] == 42
    assert events[1]["parent_exe"] == "/bin/bash"


def test_audit_rules_are_additive_and_failure_restores(tmp_path):
    path = tmp_path / "60-alderson.rules"

    class R:
        def __init__(self, rc=0, out="", err=""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    calls = []
    def runner(args, **kw):
        calls.append(args)
        if args[:2] == ["auditctl", "-l"]:
            return R(0, "-a always,exit -F arch=b64 -S execve -F key=alderson_exec\n")
        return R(0)
    out = auditd.sync_rules(["/etc/passwd", "/tmp"], rules_path=str(path),
                            which=lambda name: "/usr/bin/" + name, runner=runner)
    assert out["ok"] and out["changed"] and out["rules"] >= 3
    text = path.read_text()
    assert "execve" in text and "alderson_fim" in text and "/etc/passwd" in text
    assert "60-alderson.rules" in text or text.startswith("# Managed")
    # unchanged second call does not reload
    out2 = auditd.sync_rules(["/etc/passwd", "/tmp"], rules_path=str(path),
                             which=lambda name: "/usr/bin/" + name, runner=runner)
    assert not out2["changed"] and out2["ok"]
    # failed load restores the previous contents
    def bad(args, **kw):
        if args[:2] == ["augenrules", "--load"]:
            return R(1, err="bad rule")
        return R(0)
    out3 = auditd.sync_rules(["/etc/passwd", "/tmp", "/etc/hosts"], rules_path=str(path),
                             which=lambda name: "/usr/bin/" + name, runner=bad)
    assert not out3["ok"]
    assert path.read_text() == text


def test_network_audit_parser_and_report_alerts_on_ioc(tmp_path, store, settings):
    lines = [
        'type=SYSCALL msg=audit(1800000000.100:77): arch=c000003e syscall=42 success=yes exit=0 '
        'ppid=10 pid=20 auid=0 uid=0 euid=0 comm="curl" exe="/usr/bin/curl" key="alderson_net"',
        'type=SOCKADDR msg=audit(1800000000.100:77): saddr=020001BBC0000209',
        'type=SYSCALL msg=audit(1800000001.200:78): arch=c000003e syscall=49 success=yes '
        'ppid=10 pid=21 auid=0 uid=0 euid=0 comm="python3" exe="/usr/bin/python3" key="alderson_net"',
        'type=SOCKADDR msg=audit(1800000001.200:78): saddr=020000507F000001',
    ]
    events = auditd.parse_records(lines, {}, flush=True)
    net = [e for e in events if e.get("kind") == "network"]
    assert len(net) == 2
    assert net[0]["action"] == "connect" and net[0]["remote_addr"] == "192.0.2.9" and net[0]["remote_port"] == 443
    assert net[1]["action"] == "bind" and net[1]["local_port"] == 80
    ioc = tmp_path / "iocs.yaml"
    ioc.write_text("ips:\n  - 192.0.2.9\n")
    s = dataclasses.replace(settings, ioc_file=str(ioc))
    det = __import__("alderson_fleet.manager.detection", fromlist=["load_content"])
    det._cache["key"] = None
    aid = _agent(store, settings)
    out = reports.report_network(store, s, aid, {"events": net})
    assert out["recorded"] == 2 and out["alerts"] == 1
    assert store.scalar("SELECT count(*) FROM network_events") == 2
    row = store.query_one("SELECT category, title, entity_id FROM alerts WHERE source = 'network'")
    assert row["category"] == "ioc" and row["entity_id"] == "192.0.2.9" and "192.0.2.9" in row["title"]


def test_source_silence_skips_scheduled_low_frequency_sources(store, settings):
    aid = _agent(store, settings)
    availability.observe_sources(store, aid, ["journald:apt.systemd.daily", "journald:sshd"])
    store.execute("UPDATE source_health SET first_seen = now() - interval '2 days', last_seen = now() - interval '3 hours' "
                  "WHERE agent_id = %s", (aid,))
    out = availability.check_sources(store, settings)
    assert out["alerts"] == 1
    assert store.scalar("SELECT count(*) FROM alerts WHERE category = 'availability'") == 1
    assert "journald:sshd" in store.scalar("SELECT title FROM alerts WHERE category = 'availability'")


def test_source_silence_ignores_rare_and_offline_but_covers_syslog(store, settings):
    aid = _agent(store, settings)
    availability.observe_sources(store, aid, ["journald:once", "journald:daily", "journald:sshd"])
    availability.observe_sources(store, "syslog-fw", ["syslog:fw"])
    store.execute("UPDATE source_health SET first_seen = now() - interval '9 days', last_seen = now() - interval '3 hours'")
    store.execute("UPDATE source_health SET first_seen = last_seen WHERE source = 'journald:once'")
    store.execute("UPDATE source_health SET max_gap = interval '1 day' WHERE source = 'journald:daily'")
    store.execute("UPDATE agents SET last_seen_at = now() - interval '3 hours' WHERE agent_id = %s", (aid,))
    assert availability.check_sources(store, settings)["alerts"] == 1  # the agent is offline: only the firewall
    store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (aid,))
    assert availability.check_sources(store, settings)["alerts"] == 1  # only sshd
    titles = " ".join(r["title"] for r in store.query("SELECT title FROM alerts WHERE category = 'availability'"))
    assert "syslog:fw" in titles and "journald:sshd" in titles
    assert store.scalar("SELECT count(*) FROM alerts WHERE category = 'availability' AND severity <> 'MEDIUM'") == 0


def test_fim_glob_expansion(tmp_path):
    target = tmp_path / "home" / "alice" / ".ssh" / "authorized_keys"
    target.parent.mkdir(parents=True)
    target.write_text("ssh-ed25519 AAAA\n")
    pattern = str(tmp_path / "home" / "*" / ".ssh" / "authorized_keys")
    assert fim.expand_paths([pattern]) == [str(target)]
    found = [e["path"] for e in fim.iter_files([pattern], [], 1024)]
    assert found == [str(target)]


def test_fim_alert_names_actor_and_login_ip(store, settings):
    aid = _agent(store, settings)
    reports.report_audit(store, aid, {"events": [{
        "serial": 7, "ts": datetime.now(timezone.utc).isoformat(), "pid": 44, "ppid": 1,
        "auid": 0, "uid": 0, "euid": 0, "ses": 2, "user_name": "budiman",
        "comm": "vim", "exe": "/usr/bin/vim", "args": "vim /etc/passwd", "key": "alderson_fim",
        "parent_comm": "bash", "parent_exe": "/bin/bash", "path": "/etc/passwd",
    }]})
    _event(store, aid, "sshd[9]: Accepted password for budiman from 198.51.100.23 port 50000 ssh2")
    reports.report_fim_changes(store, settings, aid, {"changes": [{
        "ts": datetime.now(timezone.utc).isoformat(), "path": "/etc/passwd", "change": "modified",
        "sha256": "a" * 64, "old_sha256": "b" * 64, "size": 10, "mode": "0644", "uid": 0, "gid": 0,
    }]})
    row = store.query_one("SELECT title, description, raw FROM alerts WHERE category = 'fim' ORDER BY id DESC LIMIT 1")
    assert row
    assert "budiman" in row["title"] and "vim" in row["title"]
    assert "198.51.100.23" in row["description"]
    assert "budiman" in row["description"]


def test_fim_alert_gets_actor_from_later_audit_record(store, settings):
    aid = _agent(store, settings)
    now = datetime.now(timezone.utc).isoformat()
    reports.report_fim_changes(store, settings, aid, {"changes": [
        {"ts": now, "path": "/etc/hosts", "change": "modified", "sha256": "a" * 64, "mode": "0644"}]})
    audit = {"serial": 9, "ts": now, "user_name": "budiman", "comm": "vim", "exe": "/usr/bin/vim",
             "key": "alderson_fim", "path": "/etc/hosts"}
    for _ in range(2):  # a retry must not add the name twice
        reports.report_audit(store, aid, {"events": [audit]})
    row = store.query_one("SELECT title, description FROM alerts WHERE category = 'fim'")
    assert row["title"].count("budiman") == 1 and row["description"].count("The file was") == 1


@pytest.mark.parametrize("path, mode, expected", [
    ("/etc/passwd", "0644", "HIGH"), ("/usr/local/bin/x", "0755", "HIGH"), ("/home/budi/.ssh/authorized_keys", "0600", "HIGH"),
    ("/home/budi/.bashrc", "0644", "HIGH"), ("/home/budi/notes.txt", "0644", None), ("/home/budi/a/.ssh/x", "0600", None),
    ("/opt/app/run", "0755", "MEDIUM"), ("/opt/app/data.txt", "0644", None), ("/opt/app/x", "?", None)])
def test_fim_severity(path, mode, expected):
    assert reports._fim_severity(path, mode) == expected


def test_fim_notices_change_with_restored_mtime(tmp_path):
    sp = Spool(str(tmp_path / "spool.db"))
    target = tmp_path / "etc" / "x.conf"
    target.parent.mkdir()
    target.write_text("one")
    st = os.stat(target)
    fim.full_scan(sp, [str(target.parent)], [])
    time.sleep(0.05)
    target.write_text("two")
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
    _, changes = fim.full_scan(sp, [str(target.parent)], [])
    assert [c["change"] for c in changes] == ["modified"]
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))  # only ctime moves: no change, but remembered
    assert fim.full_scan(sp, [str(target.parent)], [])[1] == []
    assert sp.fim_rows()[str(target)]["ctime"] == os.stat(target).st_ctime


def test_audit_fields_ids_hex_and_relative_path():
    ev = auditd.parse_records([
        'type=SYSCALL msg=audit(1800000000.100:5): arch=c000003e syscall=257 success=yes ppid=0 pid=7 '
        'auid=4294967295 uid=1000 euid=0 ses=4294967295 comm=6D7920746F6F6C exe="/usr/bin/x" key="alderson_fim"',
        'type=CWD msg=audit(1800000000.100:5): cwd="/etc"',
        'type=PATH msg=audit(1800000000.100:5): item=0 name="ssh/" nametype=PARENT',
        'type=PATH msg=audit(1800000000.100:5): item=1 name="ssh/sshd_config" nametype=CREATE',
    ], {}, flush=True)[0]
    assert ev["auid"] is None and ev["ses"] is None and ev["uid"] == 1000
    assert ev["comm"] == "my tool" and ev["path"] == "/etc/ssh/sshd_config"


def test_audit_collector_follows_rotation_and_commits(tmp_path):
    def rec(n):
        return (f'type=SYSCALL msg=audit(180000000{n}.100:{n}): arch=c000003e syscall=59 pid={n} ppid=0 auid=0 uid=0 '
                f'euid=0 comm="c{n}" exe="/usr/bin/c{n}" key="alderson_exec"\n')
    log = tmp_path / "audit.log"
    log.write_text(rec(1) + rec(2)[:40])
    sp = Spool(str(tmp_path / "spool.db"))
    col = auditd.AuditCollector(sp, str(log))
    assert len(col.poll_with_raw()[0]) == 1  # the half-written line waits
    col.commit()
    with open(log, "a") as fh:
        fh.write(rec(2)[40:])
    log.rename(tmp_path / "audit.log.1")
    log.write_text(rec(3))
    seen = []
    for _ in range(3):
        seen += col.poll_with_raw()[0]
        col.commit()
    assert [line.split('comm="')[1][:2] for line in seen] == ["c2", "c3"]
    assert auditd.AuditCollector(sp, str(log)).poll_with_raw()[0] == []  # position survives a restart


def test_offline_agent_and_silent_source_alert_once(store, settings):
    aid = _agent(store, settings)
    store.execute("UPDATE agents SET last_seen_at = now() - interval '10 minutes' WHERE agent_id = %s", (aid,))
    first = availability.check_agents(store, settings)
    assert first["alerts"] == 1
    assert availability.check_agents(store, settings)["alerts"] == 0
    row = store.query_one("SELECT title, category, severity FROM alerts WHERE category = 'availability'")
    assert row["severity"] == "HIGH" and "stopped reporting" in row["title"]

    store.execute("UPDATE agents SET last_seen_at = now() WHERE agent_id = %s", (aid,))
    availability.check_agents(store, settings)
    assert store.query_one("SELECT alert_ts FROM agent_health WHERE agent_id = %s", (aid,))["alert_ts"] is None

    availability.observe_sources(store, aid, ["journald:sshd"])
    store.execute("UPDATE source_health SET first_seen = now() - interval '2 days', last_seen = now() - interval '2 hours' "
                  "WHERE agent_id = %s", (aid,))
    assert availability.check_sources(store, settings)["alerts"] == 0  # the agent came back a moment ago
    store.execute("UPDATE agent_health SET online_since = now() - interval '2 hours' WHERE agent_id = %s", (aid,))
    out = availability.check_sources(store, settings)
    assert out["alerts"] == 1
    assert availability.check_sources(store, settings)["alerts"] == 0
    availability.observe_sources(store, aid, ["journald:sshd"])
    assert store.query_one("SELECT alert_ts FROM source_health WHERE agent_id = %s", (aid,))["alert_ts"] is None


def test_global_correlation_multi_server_and_brute_chain(store, settings):
    for aid in ("a1", "a2", "a3"):
        _event(store, aid, "sshd[9]: Failed password for root from 203.0.113.77 port 50000 ssh2")
    # second and third failures on a1 for the chain threshold
    _event(store, "a1", "sshd[9]: Failed password for root from 203.0.113.77 port 50001 ssh2")
    _event(store, "a1", "sshd[9]: Failed password for root from 203.0.113.77 port 50002 ssh2")
    _event(store, "a1", "sshd[9]: Accepted password for budi from 203.0.113.77 port 50003 ssh2")
    _event(store, "a1", "sudo: budi : TTY=pts/0 ; PWD=/home/budi ; USER=root ; COMMAND=/usr/sbin/useradd evil")
    _event(store, "a1", "useradd[12]: new user: name=evil, UID=0, GID=0")
    found = global_correlation.evaluate(store, settings)
    keys = {x["template_key"] for x in found}
    assert "correlation:cross_ip_multi_server" in keys
    assert "correlation:brute_success_sudo_useradd" in keys
    chain = next(x for x in found if x["template_key"].endswith("brute_success_sudo_useradd"))
    assert chain["severity"] == "CRITICAL" and "203.0.113.77" in chain["title"]


def test_posture_baseline_then_port_and_module_alerts(store, settings):
    aid = _agent(store, settings)
    base = {"entries": [{"kind": "port", "key": "tcp:0.0.0.0:22", "detail": {"port": 22, "proto": "tcp", "exe": "/usr/sbin/sshd"}},
                        {"kind": "service", "key": "sshd.service", "detail": {"unit": "sshd.service"}},
                        {"kind": "module", "key": "ext4", "detail": {"module": "ext4"}}]}
    out = reports.report_posture(store, settings, aid, base)
    assert out["baseline"] and out["alerts"] == 0
    out2 = reports.report_posture(store, settings, aid, {"entries": base["entries"] + [
        {"kind": "port", "key": "tcp:0.0.0.0:4444", "detail": {"port": 4444, "proto": "tcp", "exe": "/tmp/x", "comm": "x"}},
        {"kind": "service", "key": "evil.service", "detail": {"unit": "evil.service"}},
        {"kind": "module", "key": "rootkit", "detail": {"module": "rootkit"}},
        {"kind": "port", "key": "tcp:127.0.0.1:50000", "detail": {"port": 50000, "proto": "tcp", "exe": "/opt/node", "comm": "node"}},
        {"kind": "port", "key": "tcp6:50620", "detail": {"port": 50620, "proto": "tcp6", "exe": "", "comm": ""}},
    ]})
    assert out2["alerts"] == 3
    rows = store.query("SELECT title, severity FROM alerts WHERE category = 'posture' ORDER BY id")
    assert any("/tmp/x" in r["title"] and r["severity"] == "HIGH" for r in rows)
    assert any("rootkit" in r["title"] for r in rows)
    out3 = reports.report_posture(store, settings, aid, {"entries": base["entries"] + [
        {"kind": "port", "key": "tcp:0.0.0.0:4444", "detail": {"port": 4444, "proto": "tcp", "exe": "/tmp/x"}}]})
    assert out3["alerts"] == 0
    # services could not be read once, and a service was restarted: neither is new
    reports.report_posture(store, settings, aid, {"entries": [base["entries"][0]]})
    assert store.scalar("SELECT active FROM host_posture WHERE key = 'sshd.service'") is True
    assert reports.report_posture(store, settings, aid, {"entries": base["entries"] + [
        {"kind": "service", "key": "evil.service", "detail": {"unit": "evil.service"}}]})["alerts"] == 0


def test_posture_alerts_when_an_enabled_service_is_gone(store, settings):
    aid = _agent(store, settings)
    service = lambda name, enabled: {"kind": "service", "key": name, "detail": {"unit": name, "enabled": enabled}}
    reports.report_posture(store, settings, aid, {"entries": [
        service("sshd.service", True), service("nginx.service", True), service("once.service", False), service("cron.service", True)]})
    gone = {"entries": [service("cron.service", True)]}
    assert reports.report_posture(store, settings, aid, gone)["alerts"] == 2
    rows = store.query("SELECT title, severity FROM alerts WHERE template_key = 'posture:service_stopped'")
    assert {r["severity"] for r in rows if "sshd" in r["title"]} == {"HIGH"}
    assert reports.report_posture(store, settings, aid, gone)["alerts"] == 0

def test_posture_reads_ipv6_listeners_only(tmp_path):
    table = tmp_path / "tcp6"
    row = "{} 00000000000000000000000000000000:0000 {} 0:0 00:0 0 0 0 {} 1"
    table.write_text("header\n" + "\n".join([
        "0: " + row.format("00000000000000000000000001000000:0016", "0A", 11),
        "1: " + row.format("0000000000000000FFFF00000100007F:0050", "01", 12)]) + "\n")
    assert posture._sock_table(str(table), "tcp6") == [{"proto": "tcp6", "addr": "::1", "port": 22, "inode": 11}]


def test_ioc_feed_parser_and_refresh(store, settings, tmp_path):
    feed = "1.2.3.4\nexample-bad.test\n" + "c" * 64 + "\n# comment\n"
    parsed = threatintel.parse_feed(feed)
    assert "1.2.3.4" in parsed["ips"] and "example-bad.test" in parsed["domains"] and "c" * 64 in parsed["hashes"]
    csv_feed = "id,dateadded,url,threat\n1,2026-12-31,http://evil-host.test/a.sh,malware\n"
    assert "evil-host.test" in threatintel.parse_feed(csv_feed)["domains"]
    urlhaus = ('# URLhaus\n#\n# id,dateadded,url,url_status\n"1","2026-12-31","http://evil-two.test/a.sh","online"\n'
               '"2","2026-12-31","https://github.com/x/y.exe","online"\n')
    assert threatintel.parse_feed(urlhaus)["domains"] == {"evil-two.test"}
    target = tmp_path / "iocs.yaml"
    s = dataclasses.replace(settings, ioc_file=str(target), ioc_feed_urls=["https://feed.test/a"],
                            ioc_feed_enabled=True, state_dir=str(tmp_path))
    out = threatintel.refresh(store, s, fetcher=lambda url: feed, force=True)
    assert out["ok"] and out["counts"]["ips"] == 1
    assert target.exists() and "1.2.3.4" in target.read_text()
    row = store.query_one("SELECT last_ok, counts FROM ioc_feed_state WHERE id = 1")
    assert row["last_ok"] and row["counts"]["domains"] == 1


def test_syslog_normalization_and_ingest(store, settings, fake_sidecar):
    line5424 = "<134>1 2026-12-31T12:00:00Z fw-edge-01 sshd 123 - - Failed password for root from 203.0.113.9 port 22 ssh2"
    ev = syslog_ingest.normalize_line(line5424, "fw-edge")
    assert ev and "fw-edge-01 sshd:" in ev["raw"] and ev["source"] == "syslog:fw-edge"
    out = syslog_ingest.ingest_lines(store, settings, fake_sidecar(), "fw-edge", line5424 + "\n")
    assert out["accepted"] == 1
    assert store.query_one("SELECT count(*) AS n FROM events WHERE agent_id = 'syslog-fw-edge'")["n"] == 1
    assert store.query_one("SELECT count(*) AS n FROM source_health WHERE agent_id = 'syslog-fw-edge'")["n"] == 1
    many = "\n".join(f"<134>1 2026-12-31T12:00:00Z fw app 1 - - line {i}" for i in range(1500))
    assert syslog_ingest.ingest_lines(store, settings, fake_sidecar(), "fw-two", many)["accepted"] == 1500


def test_syslog_route_requires_token(store, settings):
    client = TestClient(create_app(settings, store), follow_redirects=False)
    assert client.post("/v1/syslog", content="hello").status_code == 503
    s = dataclasses.replace(settings, syslog_token="secret-test")
    client2 = TestClient(create_app(s, store), follow_redirects=False)
    assert client2.post("/v1/syslog", content="hello").status_code == 401
    assert client2.post("/v1/syslog", content="<134>1 2026-12-31T12:00:00Z fw sshd 1 - - test",
                        headers={"x-alderson-syslog-token": "secret-test", "x-alderson-source": "fw"}).status_code in (200, 500)


def test_mitre_matrix_and_page(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    aid = _agent(store, settings)
    from alderson_fleet.manager import alerts as alert_svc
    alert_svc.create_alert(store, settings, {
        "agent_id": aid, "tier": "rule", "severity": "HIGH", "category": "auth", "source": "journald:sshd",
        "entity_id": "203.0.113.5", "template_key": "rule:ssh", "dedupe_key": "mitre-test-1",
        "title": "SSH brute force", "description": "x", "raw": "Failed password", "rule_tags": "T1110, T1078",
    })
    m = mitre.matrix(store, settings)
    by_id = {x["id"]: x for x in m["items"]}
    assert by_id["T1110"]["alerts"] == 1 and by_id["T1110"]["rules"] >= 1
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    page = client.get("/mitre")
    assert page.status_code == 200 and "MITRE coverage" in page.text and "T1110" in page.text
