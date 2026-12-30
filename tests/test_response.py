"""Propose, approve, check and undo a block; automatic triage."""
import os
import subprocess
import tempfile
import time

import pytest

from alderson_fleet.agent import active
from alderson_fleet.manager import agents, ai_analyst, alerts, response

IP = "45.83.64.10"
ADMIN_IP = "10.0.0.5"


def _case(store, settings, enabled=True, severity="HIGH"):
    tok = agents.create_enroll_token(store, created_by="t")
    aid = agents.enroll(store, {"token": tok["token"], "host": "vm-block-01"}, settings)["agent_id"]
    agents.set_group_config(store, "default", {"active_response": {
        "enabled": enabled, "allowed_actions": ["block_ip"], "max_ttl_sec": 600}}, actor="t", ip="")
    alert = alerts.create_alert(store, settings, {
        "agent_id": aid, "tier": "rule", "severity": severity, "category": "auth", "source": "journald:sshd",
        "entity_id": IP, "dedupe_key": f"{aid}|{IP}", "title": "SSH brute force", "raw": f"Failed password from {IP}"})
    return aid, store.scalar("SELECT case_id FROM alerts WHERE id = %s", (alert,))


def _status(store, action_id):
    return store.scalar("SELECT status FROM response_actions WHERE id = %s", (action_id,))


def test_block_needs_approval_and_can_be_undone(store, settings):
    aid, case = _case(store, settings)
    row = response.propose(store, settings, case, "block_ip", IP, "brute force", "AI analyst")
    assert row["status"] == "proposed" and agents.pending_tasks(store, aid) == []
    with pytest.raises(ValueError, match="already"):
        response.propose(store, settings, case, "block_ip", IP, "", "budi")
    response.record_result(store, aid, 0, True, {"response_action_id": row["id"]})
    assert _status(store, row["id"]) == "proposed"  # an agent cannot approve for us

    response.decide(store, settings, row["id"], "approve", "admin", ADMIN_IP)
    with pytest.raises(ValueError, match="Too late"):
        response.decide(store, settings, row["id"], "approve", "admin", ADMIN_IP)
    [task] = agents.pending_tasks(store, aid)
    assert task["payload"]["action"] == "block_ip" and task["payload"]["ttl_sec"] == 600
    response.record_result(store, aid, task["id"], True, {"verified": True})
    assert _status(store, row["id"]) == "verified"

    response.decide(store, settings, row["id"], "undo", "admin", ADMIN_IP)
    [task] = agents.pending_tasks(store, aid)
    assert task["payload"]["action"] == "unblock_ip"
    response.record_result(store, aid, task["id"], True, {"verified": True})
    assert _status(store, row["id"]) == "rolled_back"


def test_addresses_that_may_not_be_blocked(store, settings):
    aid, case = _case(store, settings)
    for target, why in (("8.8.4.4", "not in the alerts"), ("10.1.2.3", "public"), ("224.0.0.1", "public"), ("x", "valid")):
        with pytest.raises(ValueError, match=why):
            response.propose(store, settings, case, "block_ip", target, "", "AI analyst")
    row = response.propose(store, settings, case, "block_ip", IP, "", "budi")
    with pytest.raises(ValueError, match="your own"):
        response.decide(store, settings, row["id"], "approve", "admin", IP)
    store.set_meta("response_protected", response.clean_protected("45.83.64.0/24"))  # added after the proposal
    with pytest.raises(ValueError, match="never-block"):
        response.decide(store, settings, row["id"], "approve", "admin", ADMIN_IP)
    store.set_meta("response_protected", "")
    _case(store, settings, enabled=False)
    with pytest.raises(ValueError, match="turned off"):
        response.decide(store, settings, row["id"], "approve", "admin", ADMIN_IP)
    assert agents.pending_tasks(store, aid) == []


def test_old_proposals_and_unanswered_blocks_are_closed(store, settings):
    aid, case = _case(store, settings)
    old = response.propose(store, settings, case, "block_ip", IP, "", "budi")["id"]
    store.execute("UPDATE response_actions SET ts = now() - interval '2 hours'")
    with pytest.raises(ValueError, match="Too late"):
        response.decide(store, settings, old, "approve", "admin", ADMIN_IP)
    response.sweep(store)
    assert _status(store, old) == "expired"
    response.block_now(store, settings, aid, IP, 300, "admin", ADMIN_IP)
    store.execute("UPDATE agent_tasks SET created_at = now() - interval '1 hour'")
    store.execute("UPDATE response_actions SET sent_at = now() - interval '1 hour' WHERE id <> %s", (old,))
    assert agents.pending_tasks(store, aid) == []  # not carried out late
    response.sweep(store)
    assert store.scalar("SELECT status FROM response_actions WHERE id <> %s", (old,)) == "failed"


def test_auto_triage_respects_the_hourly_budget(store, settings, monkeypatch):
    _, case = _case(store, settings)
    store.execute("UPDATE cases SET created_at = now() - interval '5 minutes'")
    monkeypatch.setattr(ai_analyst.AI_POOL, "submit", lambda *a: None)
    store.set_meta("ai_enabled", "1")
    settings.ai_base_url, settings.ai_model = "https://llm.test/v1", "m"
    assert ai_analyst.auto_triage(store, settings) is None  # off by default
    store.set_meta("ai_auto_per_hour", "1")
    run = ai_analyst.auto_triage(store, settings)
    assert store.scalar("SELECT case_id FROM ai_runs WHERE id = %s", (run,)) == case
    store.execute("UPDATE ai_runs SET status = 'ok'")
    store.execute("UPDATE cases SET status = 'resolved'")
    _case(store, settings)
    store.execute("UPDATE cases SET created_at = now() - interval '5 minutes'")
    assert ai_analyst.auto_triage(store, settings) is None  # budget used
    store.set_meta("ai_auto_per_hour", "2")
    assert ai_analyst.auto_triage(store, settings)


def test_planner_proposal_is_kept_only_when_grounded(store, settings):
    _, case = _case(store, settings)
    ai_analyst._propose(store, settings, 1, case, [
        {"action": "block_ip", "target": "8.8.4.4", "reason": "x"}, {"action": "reboot", "target": IP},
        {"action": "block_ip", "target": IP, "reason": "brute force"}])
    assert [r["target"] for r in store.query("SELECT target FROM response_actions")] == [IP]


def test_agent_checks_the_firewall():
    def nft(get_rc, get_out="", rc=0):
        def run(argv, timeout=10):
            text = " ".join(argv)
            if "get element" in text:
                return get_rc, get_out
            return (0, "@blocked") if "list" in text else (rc, "")
        return run

    missing = "Error: Could not process rule: No such file or directory"
    assert active.block_ip(IP, 300, run=nft(0))["verified"] is True
    assert active.block_ip(IP, 300, run=nft(1, missing))["ok"] is False
    unclear = active.block_ip(IP, 300, run=nft(1, "syntax error"))
    assert unclear["ok"] and unclear["verified"] is None
    assert active.unblock_ip(IP, run=nft(1, missing, rc=1))["ok"] is True
    assert active.unblock_ip(IP, run=nft(0))["ok"] is False


def test_targets_come_from_the_alerts_only(store, settings):
    aid, case = _case(store, settings)
    cfg = {"enabled": True, "allowed_actions": list(response.ACTIONS), "protected_users": ["admin1"]}
    agents.set_group_config(store, "default", {"active_response": cfg}, actor="t", ip="")
    store.execute("UPDATE alerts SET raw = %s", (
        'type=SYSCALL ppid=7 pid=4321 uid=1001 comm="xmrig" exe="/tmp/.x/xmrig"\n'
        "sshd[991]: Accepted publickey for budi from 45.83.64.10\n"
        "sshd[992]: Accepted password for admin1 from 45.83.64.10 /usr/bin/bash /root/.ssh/authorized_keys",))
    found = response.targets(store, case, aid)
    assert "4321 xmrig" in found["kill_process"] and "7 xmrig" not in found["kill_process"]
    assert list(found["quarantine_file"]) == ["/tmp/.x/xmrig"]
    assert list(found["disable_user"]) == ["budi", "admin1"]
    for action, target in (("disable_user", "admin1"), ("disable_user", "root"), ("disable_user", "siti"),
                           ("quarantine_file", "/usr/bin/bash"), ("quarantine_file", "/tmp/../etc/passwd"),
                           ("kill_process", "1 systemd"), ("reboot", "x")):
        with pytest.raises(ValueError):
            response.propose(store, settings, case, action, target, "", "budi")
    row = response.propose(store, settings, case, "kill_process", "4321 xmrig", "", "budi")
    response.decide(store, settings, row["id"], "approve", "admin", ADMIN_IP)
    [task] = agents.pending_tasks(store, aid)
    assert task["payload"]["before"] > 0
    response.record_result(store, aid, task["id"], True, {"verified": True})
    with pytest.raises(ValueError):
        response.decide(store, settings, row["id"], "undo", "admin", ADMIN_IP)


def test_stop_process_checks_name_and_start_time():
    proc = subprocess.Popen(["sleep", "60"])
    try:
        assert "another process" in active.kill_process(f"{proc.pid} xmrig", time.time())["error"]
        assert "another process" in active.kill_process(f"{proc.pid} sleep", time.time() - 3600)["error"]
        assert proc.poll() is None
        assert active.kill_process(f"{proc.pid} sleep", time.time() + 5)["verified"] is True
    finally:
        proc.kill()
        proc.wait()
    assert active.kill_process("1 systemd", time.time())["ok"] is False


def test_quarantine_keeps_the_file_and_can_put_it_back():
    with tempfile.TemporaryDirectory(dir="/tmp") as base:
        bad, folder = f"{base}/bad.sh", f"{base}/q"
        with open(bad, "w") as f:
            f.write("evil")
        os.chmod(bad, 0o750)
        assert active.move_file(bad, folder, 5)["ok"] and not os.path.exists(bad)
        assert active.put_back(folder, 5)["ok"]
        assert open(bad).read() == "evil" and os.stat(bad).st_mode & 0o777 == 0o750
        with pytest.raises(FileExistsError):
            active.put_back(folder, 5)
        os.symlink(bad, f"{base}/link")
        with pytest.raises(OSError):
            active.move_file(f"{base}/link", folder, 6)
        os.symlink(base, f"{base}/dir")
        with pytest.raises(OSError):
            active.move_file(f"{base}/dir/bad.sh", folder, 7)
    for path in ("/etc/passwd", "/usr/bin/bash", "/root/.ssh/authorized_keys", "/opt/alderson-docker/x", "/tmp/../etc/x"):
        assert not active.can_move(path)


def test_isolation_keeps_the_manager_and_is_lifted_when_it_is_lost():
    calls = []

    def run(argv, timeout=10):
        calls.append(argv)
        return 0, ""

    def lost():
        raise OSError("no route")

    ok = active.isolate_host("https://198.51.100.9:8443", ["10.0.0.0/24"], 600, lambda: None, run)
    assert ok["verified"] is True
    timer = next(i for i, c in enumerate(calls) if c[0] == "systemd-run")
    rules = next(i for i, c in enumerate(calls) if "policy drop" in c[-1])
    assert timer < rules and "198.51.100.9 tcp dport 8443 accept" in calls[rules][-1]
    calls.clear()
    assert active.isolate_host("https://198.51.100.9:8443", [], 600, lost, run)["ok"] is False
    assert ["nft", "delete", "table", "inet", active.ISOLATE] in calls
    calls.clear()
    assert "manager runs on this server" in active.isolate_host("https://127.0.0.1:8443", [], 600, lost, run)["error"]
    assert "by IP address" in active.isolate_host("https://manager.example", [], 600, lost, run)["error"]
    assert calls == []


def test_user_expiry_is_read_and_checked(tmp_path):
    shadow = tmp_path / "shadow"
    shadow.write_text("budi:x:20000:0:99999:7:::\nsiti:x:20000:0:99999:7::21000:\n")
    assert active.account_end("budi", shadow) == "" and active.account_end("siti", shadow) == "21000"
    assert active.account_end("ldapuser", shadow) is None
    assert active.set_user("budi", "0", run=lambda argv, timeout=10: (0, ""), shadow=shadow)["ok"] is False
