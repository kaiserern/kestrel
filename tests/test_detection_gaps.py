"""Attacks that an attack round in a RHEL 9 VM showed as missed, and the routine work next to them."""
from __future__ import annotations

import time

import pytest

from alderson_fleet.agent import auditd
from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import reports
from alderson_fleet.manager.alerts import create_alert
from alderson_fleet.manager.detection import detect_event
from test_soc_blindspots import _agent

def _rec(serial, pid, ppid, exe, argv, t=1800000000.0):
    head = f"msg=audit({t:.3f}:{serial}):"
    args = " ".join(f'a{i}="{a}"' for i, a in enumerate(argv))
    return [f'type=SYSCALL {head} arch=c000003e syscall=59 success=yes ppid={ppid} pid={pid} auid=0 uid=0 comm="x" exe="{exe}" key="alderson_exec"',
            f"type=EXECVE {head} argc={len(argv)} {args}"]

def test_shell_is_linked_to_its_network_input():
    lines = (_rec(1, 50, 9, "/usr/bin/curl", ["curl", "-s", "http://x/a"]) + _rec(2, 51, 9, "/usr/bin/bash", ["bash"])
             + ['type=SYSCALL msg=audit(1800000001.000:3): arch=c000003e syscall=42 success=yes ppid=9 pid=60 comm="python3" exe="/usr/bin/python3.9" key="alderson_net"',
                'type=SOCKADDR msg=audit(1800000001.000:3): saddr=0200115C0A0002020000000000000000']
             + _rec(4, 61, 60, "/usr/bin/bash", ["/bin/sh"], 1800000002.0)
             + _rec(5, 70, 8, "/usr/bin/bash", ["bash", "-c", "id"], 1800000002.0))
    rules = [(reports.audit_finding(e) or [None])[0] for e in auditd.parse_records(lines, {}, flush=True) if e.get("kind") != "network"]
    assert rules == [None, "download_piped_to_shell", "reverse_shell_linked", None]

@pytest.mark.parametrize("ev, rule", [
    ({"exe": "/usr/bin/cat", "args": "", "key": "alderson_read", "path": "/etc/shadow"}, "secret_file_read"),
    ({"exe": "/usr/sbin/sshd", "key": "alderson_read", "path": "/etc/shadow"}, None),
    ({"exe": "/tmp/sshd", "key": "alderson_read", "path": "/etc/shadow"}, "secret_file_read"),
    ({"exe": "/usr/bin/bash", "args": "sh -c id", "parent_exe": "/usr/sbin/php-fpm"}, "service_spawned_shell"),
    ({"exe": "/usr/bin/bash", "args": "sh -c /usr/sbin/sendmail -t -i", "parent_exe": "/usr/sbin/php-fpm"}, None),
    ({"exe": "/usr/bin/bash", "args": "sh -c /usr/sbin/sendmail -t; id", "parent_exe": "/usr/sbin/php-fpm"}, "service_spawned_shell"),
    ({"exe": "/memfd:x (deleted)", "args": "kworker"}, "fileless_exec"),
    ({"exe": "/memfd:runc_cloned:/proc/self/exe (deleted)", "args": "runc init"}, None),
    ({"exe": "/dev/shm/kw", "args": "/dev/shm/kw"}, "exec_from_shm"),
    ({"exe": "/usr/bin/kmod", "key": "alderson_module", "auid": 1000}, "kernel_module_by_user"),
    ({"exe": "/usr/bin/kmod", "key": "alderson_module", "auid": None}, None),
    ({"exe": "/usr/bin/bash", "key": "alderson_log", "path": "/var/log/secure"}, "log_file_wiped"),
    ({"exe": "/usr/sbin/logrotate", "key": "alderson_log", "path": "/var/log/secure"}, None),
    ({"exe": "/usr/sbin/chronyd", "key": "alderson_time"}, None),
    ({"exe": "/usr/bin/date", "key": "alderson_time"}, "clock_changed"),
    ({"exe": "/usr/sbin/setcap", "args": "setcap cap_setuid+ep /opt/py"}, "file_capability_set"),
    ({"exe": "/usr/sbin/setcap", "args": "setcap cap_net_bind_service+ep /opt/web"}, None),
    ({"exe": "/usr/bin/nsenter", "args": "nsenter -t 1 -m -u -- /usr/bin/id"}, "host_namespace_entered"),
    ({"exe": "/usr/bin/nsenter", "args": "nsenter -t 4312 -n ss -lnt"}, None),
    ({"exe": "/usr/bin/touch", "args": "touch -d 2020-01-01 /etc/hosts"}, "file_time_faked"),
    ({"exe": "/usr/bin/touch", "args": "touch /etc/hosts"}, None),
    ({"exe": "/usr/bin/journalctl", "args": "journalctl -q --vacuum-time=1s"}, "journal_vacuumed"),
])
def test_audit_finding(ev, rule):
    assert (reports.audit_finding(ev) or [None])[0] == rule

def test_model_alerts_do_not_use_up_the_budget_of_rules(store, settings):
    aid = _agent(store, settings)
    base = {"agent_id": aid, "severity": "HIGH", "category": "auth", "title": "t"}
    for i in range(settings.max_alerts_per_min):
        assert create_alert(store, settings, {**base, "tier": "incident_page", "template_key": "op:x", "dedupe_key": f"m{i}", "entity_id": f"m{i}"})
    assert not create_alert(store, settings, {**base, "tier": "incident_page", "template_key": "op:x", "dedupe_key": "m-last"})
    assert create_alert(store, settings, {**base, "tier": "rule", "template_key": "rule:x", "dedupe_key": "r1"})

def test_port_scan_and_mass_rename(store, settings):
    aid, now = _agent(store, settings), time.time()
    scan = [{"ts": now, "pid": 5, "exe": "/usr/bin/python3.9", "comm": "python3", "action": "connect", "proto": "tcp",
             "remote_addr": "127.0.0.1", "remote_port": p} for p in range(1, 41)]
    assert reports.report_network(store, settings, aid, {"events": scan})["alerts"] == 1
    changes = [{"path": f"/srv/d/f{i}", "change": "deleted"} for i in range(25)] + [{"path": f"/srv/d/f{i}.locked", "change": "created"} for i in range(25)]
    assert reports.report_fim_changes(store, settings, aid, {"changes": changes})["alerts"] == 1

def test_removed_audit_rules_are_loaded_again(tmp_path):
    calls = []
    def runner(args, **kw):
        calls.append(args[0])
        return type("R", (), {"returncode": 0, "stdout": "No rules", "stderr": ""})()
    for _ in range(2):
        auditd.sync_rules([], rules_path=str(tmp_path / "r.rules"), which=lambda n: n, runner=runner)
    assert calls.count("augenrules") == 2

def test_missing_group_sections_are_filled_and_sent_to_agents(store, settings):
    aid = _agent(store, settings)
    store.execute("UPDATE groups SET config = '{\"fim\": {\"enabled\": false}}'::jsonb WHERE name = 'default'")
    before = agent_svc.group_config(store, aid)["config_rev"]
    for _ in range(2):
        agent_svc.ensure_default_group(store)
    got = agent_svc.group_config(store, aid)
    assert got["config"]["collect"]["journald_units"] == ["*"] and got["config"]["fim"] == {"enabled": False}
    assert got["config_rev"] == before + 1


def test_watcher_follows_a_folder_that_appears_later(tmp_path):
    from alderson_fleet.agent import fim
    (tmp_path / "a").mkdir()
    watcher = fim.InotifyWatcher([str(tmp_path / "*" / ".ssh" / "authorized_keys")], [])
    key = tmp_path / "a" / ".ssh" / "authorized_keys"
    key.parent.mkdir()
    key.write_text("one")
    assert watcher.add_new() == [str(key)] and watcher.add_new() == []
    key.write_text("two")
    assert str(key) in watcher.drain(1.0)
    watcher.close()


def test_auditd_stopped_by_hand_but_not_by_shutdown():
    import re
    from pathlib import Path

    import yaml
    rules = yaml.safe_load((Path(__file__).parents[1] / "alderson_fleet/detection/rules.yaml").read_text(encoding="utf-8"))["rules"]
    pattern = next(r for r in rules if r["id"] == "audit_tamper")["match"]["regex"]["raw"]
    line = "type=DAEMON_END msg=audit(1.2:3): op=terminate auid=0 uid=0 ses=4 pid=%s subj=x res=success"
    assert re.search(pattern, line % 812) and not re.search(pattern, line % 1)
