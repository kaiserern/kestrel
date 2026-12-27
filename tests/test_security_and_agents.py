from datetime import timedelta

import pytest

from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import security
from alderson_fleet.store import utcnow


def test_password_hash_roundtrip_and_policy():
    hashed = security.hash_password("CorrectHorse9")
    assert security.verify_password("CorrectHorse9", hashed)
    assert not security.verify_password("wrong-password", hashed)
    assert security.password_policy_error("short1") != ""
    assert security.password_policy_error("allletterspassword") != ""
    assert security.password_policy_error("1234567890123") != ""
    assert security.password_policy_error("ValidPassw0rd!") == ""


def test_session_lifecycle(store):
    user = store.insert(
        "INSERT INTO users(username, password_hash, role) VALUES ('tester', %s, 'admin')",
        (security.hash_password("ValidPassw0rd!"),),
    )
    raw, csrf = security.create_session(store, user["id"], ip="127.0.0.1")
    session = security.get_session(store, raw)
    assert session and session["username"] == "tester" and session["csrf_token"] == csrf
    security.delete_session(store, raw)
    assert security.get_session(store, raw) is None


def test_enroll_authenticate_and_revoke(store, settings):
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    out = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-office-01", "site": "office"}, settings)
    assert out["agent_id"].startswith("vm-office-01-")
    agent = agent_svc.authenticate(store, out["agent_id"], out["secret"])
    assert agent and agent["agent_id"] == out["agent_id"]

    # token cannot be reused
    with pytest.raises(PermissionError):
        agent_svc.enroll(store, {"token": tok["token"], "host": "vm-office-02"}, settings)

    # wrong secret rejected
    assert agent_svc.authenticate(store, out["agent_id"], "nope") is None

    # heartbeat + config revision changes
    beat = agent_svc.heartbeat(store, out["agent_id"], {"agent_version": "0.1.0", "os_family": "rhel", "os_version": "9.4"})
    assert beat["config_rev"] == 1
    cfg = agent_svc.group_config(store, out["agent_id"])["config"]
    assert "fim" in cfg and "sca" in cfg
    agent_svc.set_group_config(store, "default", {**cfg, "sca": {"enabled": True, "policy": "rhel9-cis-l1", "interval_sec": 60}}, actor="tester")
    assert agent_svc.heartbeat(store, out["agent_id"], {})["config_rev"] == 2

    # revoke kills auth
    assert agent_svc.revoke_agent(store, out["agent_id"], actor="tester")
    assert agent_svc.authenticate(store, out["agent_id"], out["secret"]) is None


def test_tasks_lifecycle(store, settings):
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    out = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-office-02"}, settings)
    aid = out["agent_id"]
    task = agent_svc.create_task(store, aid, "sca_scan", {}, created_by="tester")
    pending = agent_svc.pending_tasks(store, aid)
    assert len(pending) == 1 and pending[0]["id"] == task["id"]
    assert agent_svc.pending_tasks(store, aid) == []  # delivered once
    assert agent_svc.finish_task(store, aid, task["id"], "done", {"score": 80})
    row = store.query_one("SELECT status, result FROM agent_tasks WHERE id = %s", (task["id"],))
    assert row["status"] == "done" and row["result"]["score"] == 80
    assert not agent_svc.finish_task(store, aid, task["id"], "done")


def test_inventory_marks_agents_offline(store, settings):
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    out = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-office-03"}, settings)
    rows = agent_svc.agent_inventory(store, settings)
    assert rows[0]["derived_status"] == "online"
    store.execute("UPDATE agents SET last_seen_at = %s WHERE agent_id = %s", (utcnow() - timedelta(seconds=999), out["agent_id"]))
    rows = agent_svc.agent_inventory(store, settings)
    assert rows[0]["derived_status"] == "offline"
