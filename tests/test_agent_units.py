from types import SimpleNamespace
import io
import json
import os
import threading
import time
from pathlib import Path

import pytest

from alderson_fleet.agent import fim, readers, sca
from alderson_fleet.agent import main as agent_main
from alderson_fleet.agent.spool import Spool


def test_spool_enqueue_due_fail_backoff_and_done(tmp_path):
    sp = Spool(str(tmp_path / "spool.db"))
    i1 = sp.enqueue("events", {"events": [{"seq": 1}]})
    i2 = sp.enqueue("sca", {"policy_id": "x"})
    assert sp.pending_count() == 2
    due = sp.due()
    assert [d["id"] for d in due] == [i1, i2]

    sp.mark_failed(i1, "HTTP 500")
    assert sp.due()[0]["id"] == i2  # backed off item is not due now
    row = sp.db.execute("SELECT tries, next_try, last_error FROM outbox WHERE id = ?", (i1,)).fetchone()
    assert row[0] == 1 and row[1] > time.time() and "500" in row[2]

    sp.mark_done(i2)
    assert sp.pending_count() == 1
    sp.db.execute("UPDATE outbox SET next_try = 0")
    assert sp.due()[0]["id"] == i1

    assert not sp.is_full() and sp.is_full(max_bytes=1)


def test_collect_pauses_instead_of_dropping_when_spool_is_full(tmp_path):
    ag = _bare_agent(tmp_path)
    ag.spool.enqueue("events", {"events": [{"seq": 1}]})
    ag.spool.is_full = lambda: True
    ag.collect_events = lambda: pytest.fail("must not read while the spool is full")
    ag.stop.wait = lambda _: ag.stop.set()
    ag.collect_loop()
    assert ag.spool.pending_count() == 1


def test_split_events_respects_count_and_bytes():
    small = [{"seq": i, "raw": "x"} for i in range(4500)]
    assert [len(p) for p in agent_main._split_events(small)] == [2000, 2000, 500]
    big = [{"seq": i, "raw": "\u00e9" * 4000} for i in range(2000)]
    parts = agent_main._split_events(big)
    assert len(parts) > 1 and [e for p in parts for e in p] == big
    assert all(len(json.dumps(p, ensure_ascii=False).encode()) < 8 * 1024 * 1024 for p in parts)


def test_block_ip_does_not_wait_for_a_running_scan(tmp_path):
    ag = _bare_agent(tmp_path)
    done = threading.Event()
    ag.execute_active_response = lambda payload: done.set() or {"ok": True}
    ag.send_pending = lambda: {}

    class Client:
        def tasks(self):
            return [{"id": 1, "type": "sca_scan"}, {"id": 2, "type": "active_response"}]

    ag.client = Client()
    ag.run_sca = lambda: {}
    ag._task_lock.acquire()  # a scan is running
    try:
        assert ag.handle_tasks() == 2
        assert done.wait(5)
        assert 1 in ag._active_tasks  # still queued: handed out again, it is not started twice
    finally:
        ag._task_lock.release()


def test_sshd_option_uses_the_first_value_sshd_reads(tmp_path):
    ssh = tmp_path / "etc" / "ssh"
    (ssh / "sshd_config.d").mkdir(parents=True)
    main = ssh / "sshd_config"
    check = {"type": "sshd_option", "key": "PermitRootLogin", "pattern": "(no|prohibit-password)"}
    main.write_text("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n")
    assert sca.evaluate(check, str(tmp_path))["result"] == "pass"
    (ssh / "sshd_config.d" / "01-x.conf").write_text("permitrootlogin yes\n")
    out = sca.evaluate(check, str(tmp_path))
    assert out["result"] == "fail" and "01-x.conf" in out["evidence"]
    main.write_text("#PermitRootLogin no\nMatch User bob\n  PermitRootLogin no\n")
    assert sca.evaluate(check, str(tmp_path))["result"] == "fail"


def test_file_tailer_reads_appends_and_rotation(tmp_path):
    sp = Spool(str(tmp_path / "spool.db"))
    log = tmp_path / "secure.log"
    log.write_text("line-1\nline-2\n")
    lines = readers.read_new_lines(sp, str(log))
    assert lines == ["line-1", "line-2"]

    with open(log, "a") as fh:
        fh.write("line-3\npartial")
    assert readers.read_new_lines(sp, str(log)) == ["line-3"]  # partial kept for next poll
    with open(log, "a") as fh:
        fh.write("-done\n")
    assert readers.read_new_lines(sp, str(log)) == ["partial-done"]

    # rotation: new inode starts from offset 0
    log.unlink()
    log.write_text("rotated-1\n")
    assert readers.read_new_lines(sp, str(log)) == ["rotated-1"]


def test_file_tailer_loses_nothing_on_burst_or_rotation(tmp_path):
    sp = Spool(str(tmp_path / "spool.db"))
    log = tmp_path / "secure"
    log.write_text("start\n")
    assert readers.read_new_lines(sp, str(log)) == ["start"]
    with open(log, "a") as fh:
        fh.writelines(f"n{i}\n" for i in range(25))
    got = readers.read_new_lines(sp, str(log), max_lines=10)
    assert got == [f"n{i}" for i in range(10)]
    # rotated with 15 lines unread: they come first, then the new file
    log.rename(tmp_path / "secure-20261228")
    log.write_text("fresh\n")
    for _ in range(4):
        got += readers.read_new_lines(sp, str(log), max_lines=10)
    assert got == [f"n{i}" for i in range(25)] + ["fresh"]

def test_tail_files_glob(tmp_path):
    sp = Spool(str(tmp_path / "spool.db"))
    sub = tmp_path / "logs"
    sub.mkdir()
    (sub / "a.log").write_text("GET / HTTP/1.1\n")
    (sub / "b.log").write_text("other\n")
    events = readers.tail_files(sp, [str(sub / "*.log")])
    assert len(events) == 2
    assert all(e["kind"] == "file" and e["source"].startswith("file:") for e in events)


def test_parse_journal_entry():
    entry = {
        "MESSAGE": list(b"Failed password for root from 203.0.113.9 port 22"),
        "__REALTIME_TIMESTAMP": "1800000000000000",
        "_SYSTEMD_UNIT": "sshd.service",
    }
    ev = readers.parse_journal_entry(entry)
    assert ev["source"] == "journald:sshd.service" and ev["raw"].startswith("Failed password")
    assert abs(ev["ts"] - 1_800_000_000) < 1
    assert readers.parse_journal_entry({"MESSAGE": ""}) is None
    assert readers.parse_journal_entry({"MESSAGE": "plain", "SYSLOG_IDENTIFIER": "sudo"})["source"] == "journald:sudo"
    # sudo inside a user session scope: identifier wins over the scope unit
    assert readers.parse_journal_entry({
        "MESSAGE": "root : PWD=/ ; COMMAND=/usr/sbin/useradd -m x",
        "SYSLOG_IDENTIFIER": "sudo", "_SYSTEMD_UNIT": "user@0.service",
    })["source"] == "journald:sudo"


def test_journal_terms_match_units_and_identifiers():
    terms = readers.journal_terms(["sshd.service", "ssh.service", "sudo", "sudo", ""])
    assert terms == [
        "_SYSTEMD_UNIT=sshd.service", "SYSLOG_IDENTIFIER=sshd",
        "_SYSTEMD_UNIT=ssh.service", "SYSLOG_IDENTIFIER=ssh",
        "_SYSTEMD_UNIT=sudo.service", "SYSLOG_IDENTIFIER=sudo",
    ]
    assert readers.journal_terms([]) == []


def test_tail_journald_builds_plus_terms_and_reads_json(tmp_path, monkeypatch):
    sp = Spool(str(tmp_path / "spool.db"))
    captured = {}

    class Proc:
        stdout = io.BytesIO(
            b'{"__CURSOR": "c1", "MESSAGE": "root : PWD=/ ; COMMAND=/usr/bin/id", "SYSLOG_IDENTIFIER": "sudo"}\n')

        def kill(self):
            pass

        def wait(self):
            return 0

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        return Proc()

    monkeypatch.setattr(readers.shutil, "which", lambda name: "/usr/bin/journalctl")
    monkeypatch.setattr(readers.subprocess, "Popen", fake_popen)
    events = readers.tail_journald(sp, ["sudo", "sshd.service"])
    cmd = captured["cmd"]
    assert cmd[0] == "/usr/bin/journalctl" and "--since=-5 minutes" in cmd
    assert not any("--reverse" in c for c in cmd)  # --reverse takes no value; "--reverse=false" fails
    assert cmd[cmd.index("SYSLOG_IDENTIFIER=sudo") - 1] == "+"
    assert "_SYSTEMD_UNIT=sshd.service" in cmd and "SYSLOG_IDENTIFIER=sshd" in cmd
    assert "-u" not in cmd  # identifier-only logs (sudo, auditd) are missed by -u
    assert len(events) == 1 and events[0]["source"] == "journald:sudo"
    assert sp.get_state("journal_cursor") == "c1"


def test_journal_reader_skips_own_agent_and_manager_logs():
    entry = {"MESSAGE": "POST /v1/ingest HTTP/1.1 200 OK", "__REALTIME_TIMESTAMP": "1798783500000000",
             "SYSLOG_IDENTIFIER": "python", "_SYSTEMD_UNIT": "alderson-fleet-manager.service"}
    assert readers.parse_journal_entry(entry) is None
    entry["_SYSTEMD_UNIT"] = "alderson-fleet-agent.service"
    assert readers.parse_journal_entry(entry) is None
    entry["_SYSTEMD_UNIT"] = "other.service"
    assert readers.parse_journal_entry(entry)["source"] == "journald:python"


def test_fim_full_scan_detects_create_modify_permission_delete(tmp_path):
    sp = Spool(str(tmp_path / "spool.db"))
    base = tmp_path / "etc"
    base.mkdir()
    (base / "a.conf").write_text("one")
    (base / "skip.tmp").write_text("noise")
    exclude = [str(base / "skip.tmp")]
    entries, changes = fim.full_scan(sp, [str(base)], exclude, 1024 * 1024)
    assert len(entries) == 1 and changes == []  # baseline pertama: tidak ada alert created
    assert len(sp.fim_rows()) == 1

    (base / "b.conf").write_text("new")
    entries, changes = fim.full_scan(sp, [str(base)], exclude, 1024 * 1024)
    assert [c["change"] for c in changes] == ["created"] and changes[0]["path"].endswith("b.conf")
    assert len(sp.fim_rows()) == 2

    entries, changes = fim.full_scan(sp, [str(base)], exclude, 1024 * 1024)
    assert changes == []

    (base / "a.conf").write_text("two")
    _, changes = fim.full_scan(sp, [str(base)], exclude, 1024 * 1024)
    assert len(changes) == 1 and changes[0]["change"] == "modified" and changes[0]["old_sha256"]

    os.chmod(base / "a.conf", 0o600)
    _, changes = fim.full_scan(sp, [str(base)], exclude, 1024 * 1024)
    assert changes and any(c["change"] == "permission" for c in changes)

    (base / "a.conf").unlink()
    _, changes = fim.full_scan(sp, [str(base)], exclude, 1024 * 1024)
    assert any(c["path"].endswith("a.conf") and c["change"] == "deleted" for c in changes)
    assert list(sp.fim_rows()) == [str(base / "b.conf")]


def test_fim_check_path_and_inotify(tmp_path):
    sp = Spool(str(tmp_path / "spool.db"))
    base = tmp_path / "watch"
    base.mkdir()
    target = base / "x.conf"
    target.write_text("v1")
    fim.full_scan(sp, [str(base)], [], 1024 * 1024)

    watcher = fim.InotifyWatcher([str(base)], [])
    try:
        with open(target, "a") as fh:
            fh.write("v2")
        touched = []
        deadline = time.time() + 3
        while time.time() < deadline and not touched:
            touched += watcher.drain(timeout=0.5)
        assert str(target) in touched
        ch = fim.check_path(sp, str(target))
        assert ch and ch["change"] == "modified"
    finally:
        watcher.close()


def test_sca_evaluators_against_fake_root(tmp_path, monkeypatch):
    monkeypatch.setattr(sca, "detect_pkg_tools", lambda: ["rpm"])
    # The fake files belong to whoever runs the tests; the policy wants root.
    monkeypatch.setattr(sca.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="root"))
    root = tmp_path / "root"
    (root / "etc" / "ssh").mkdir(parents=True)
    (root / "etc" / "ssh" / "sshd_config").write_text("PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 4\n")
    (root / "etc" / "login.defs").write_text("PASS_MAX_DAYS 365\nPASS_MIN_LEN 14\nPASS_MIN_DAYS 1\n")
    (root / "etc" / "security").mkdir(parents=True)
    (root / "etc" / "security" / "pwquality.conf").write_text("minlen = 14\n")
    (root / "etc" / "pam.d").mkdir(parents=True)
    (root / "etc" / "pam.d" / "system-auth").write_text("auth required pam_faillock.so preauth\n")
    (root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534::/:/sbin/nologin\n")
    (root / "etc" / "shadow").write_text("root:$6$hash:19000:0:99999:7:::\n")
    (root / "etc" / "group").write_text("root:x:0:\n")
    (root / "etc" / "selinux").mkdir(parents=True)
    (root / "etc" / "selinux" / "config").write_text("SELINUX=enforcing\n")
    (root / "etc" / "audit" / "rules.d").mkdir(parents=True)
    (root / "etc" / "audit" / "rules.d" / "base.rules").write_text("-w /etc/passwd -p wa -k identity\n")
    (root / "proc").mkdir(parents=True)
    (root / "proc" / "sys" / "net" / "ipv4").mkdir(parents=True)
    (root / "proc" / "sys" / "net" / "ipv4" / "ip_forward").write_text("0\n")
    (root / "proc" / "mounts").write_text("tmpfs /tmp tmpfs rw 0 0\n/dev/sda1 / ext4 rw 0 0\n")
    os.chmod(root / "etc" / "passwd", 0o644)
    os.chmod(root / "etc" / "shadow", 0o000)

    def fake_run(argv, timeout=10):
        if argv[0] == "rpm" and argv[2] == "audit":
            return 0, "audit-3.1-1.el9.x86_64"
        if argv[0] == "rpm":
            return 1, f"package {argv[2]} is not installed"
        if argv[0] == "systemctl" and argv[2] == "auditd":
            return 0, "active"
        if argv[0] == "systemctl":
            return 3, "inactive"
        return 127, "unknown"

    policy = sca.load_policy("rhel9-cis-l1")
    checks = {c["id"]: c for c in policy["checks"]}
    assert sca.evaluate(checks["RHEL9-SSH-01"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-PWD-02"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-PWD-03"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-ACC-01"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-ACC-02"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-ACC-03"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-AUD-01"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-AUD-02"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-AUD-03"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-KRN-01"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-SEL-01"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-TIM-01"], str(root), fake_run)["result"] == "fail"
    assert sca.evaluate(checks["RHEL9-FS-01"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-PERM-01"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-PERM-02"], str(root), fake_run)["result"] == "pass"
    assert sca.evaluate(checks["RHEL9-PKG-01"], str(root), fake_run)["result"] == "fail"  # no dnf.conf in fake root

    result = sca.run_policy(policy, str(root), fake_run)
    assert result["policy_id"] == "rhel9-cis-l1" and result["total"] == len(policy["checks"])
    assert result["passed"] > 10 and result["failed"] > 0
    assert 0 < result["score"] < 100
    assert result["policy_sha256"]


def _bare_agent(tmp_path):
    from alderson_fleet.agent.config import AgentConfig
    from alderson_fleet.agent.main import Agent
    cfg = AgentConfig(manager_url="http://127.0.0.1:1", agent_id="a" * 24, secret="s" * 40,
                      state_dir=str(tmp_path / "state"), log_dir=str(tmp_path / "log"))
    return Agent(cfg, str(tmp_path / "agent.json"))


def test_send_pending_coalesces_due_event_items_into_one_request(tmp_path):
    ag = _bare_agent(tmp_path)
    calls = []

    class Client:
        def ingest(self, events):
            calls.append(list(events))
            return {"accepted": len(events)}

        def report(self, kind, payload):
            calls.append((kind, payload))

    ag.client = Client()
    for i in range(3):
        ag.spool.enqueue("events", {"events": [{"seq": i + 1, "ts": 1_800_000_000 + i, "source": "journald:sshd",
                                                "raw": "x", "kind": "journald"}]})
    ag.spool.enqueue("sca", {"policy": "p"})
    out = ag.send_pending()
    event_calls = [c for c in calls if isinstance(c, list)]
    assert len(event_calls) == 1, f"expected one merged ingest call, got {len(event_calls)}"
    assert [e["seq"] for e in event_calls[0]] == [1, 2, 3]
    assert ("sca", {"policy": "p"}) in calls
    assert out["sent"] == 2 and ag.spool.pending_count() == 0


def test_send_interval_reads_group_config(tmp_path):
    ag = _bare_agent(tmp_path)
    assert ag.send_interval_sec() == 5
    ag.cfg.group_config = {"collect": {"send_interval_sec": 20}}
    assert ag.send_interval_sec() == 20
    ag.cfg.group_config = {"collect": {"send_interval_sec": 0}}
    assert ag.send_interval_sec() == 5


def test_send_jitter_is_stable_and_inside_the_interval(tmp_path):
    ag = _bare_agent(tmp_path)
    ag.cfg.group_config = {"collect": {"send_interval_sec": 20}}
    first = ag.send_jitter_sec()
    assert first == ag.send_jitter_sec()
    assert 0 <= first < 20
    ag.cfg.agent_id = "b" * 24
    other = ag.send_jitter_sec()
    assert other != first, "different agents must not share the same offset"

def test_run_sca_skips_when_no_policy_matches_os_family(tmp_path, monkeypatch):
    """A Debian host must not be scored with the RHEL policy (false evidence)."""
    from alderson_fleet.agent import main as agent_main
    ag = _bare_agent(tmp_path)
    ag.cfg.group_config = {"sca": {"policy": "auto"}}
    monkeypatch.setattr(agent_main, "os_release", lambda: ("debian", "12"))
    out = ag.run_sca()
    assert out["policy"] is None and "skipped" in out
    assert ag.spool.pending_count() == 0, "a skipped scan must not report compliance data"


def test_refresh_config_resets_sca_timer_when_policy_changes(tmp_path):
    ag = _bare_agent(tmp_path)

    class Client:
        def config(self):
            return {"config_rev": 2, "group": "default", "config": {"sca": {"policy": "rhel9-cis-l1"}}}

    ag.client = Client()
    ag.cfg.config_rev = 1
    ag.cfg.group_config = {"sca": {"policy": "auto"}}
    ag._last_sca = 123456.0
    ag.refresh_config()
    assert ag._last_sca == 0, "a policy change must run the scan on the next compliance tick"
    ag._last_sca = 555.0
    ag.refresh_config()  # rev and policy unchanged: timer untouched
    assert ag._last_sca == 555.0

@pytest.mark.parametrize("mode", ["realtime_off", "init_fails", "drain_fails"])
def test_fim_periodic_scan_runs_without_inotify(monkeypatch, mode):
    class Watcher:
        wd_to_dir = {}
        missed = 0

        def __init__(self, *_):
            if mode == "init_fails":
                raise OSError("no inotify")

        def drain(self, timeout):
            raise OSError("inotify broke")

        def close(self):
            pass

    monkeypatch.setattr(agent_main.fim, "InotifyWatcher", Watcher)
    cls = next(v for v in vars(agent_main).values() if hasattr(v, "fim_realtime_loop"))
    agent = cls.__new__(cls)
    agent.stop = threading.Event()
    agent.log = lambda *_: None
    agent._last_full_fim = 0
    agent.group_cfg = lambda _: {"enabled": True}
    agent.fim_config = lambda: (["/etc"], [], 1, 0, mode != "realtime_off")
    scans = []

    def scan(**_):
        scans.append(1)
        if len(scans) == 2:
            agent.stop.set()

    agent.run_fim_scan = scan
    loop = threading.Thread(target=agent.fim_realtime_loop, daemon=True)
    loop.start()
    loop.join(10)
    assert not loop.is_alive() and len(scans) == 2
