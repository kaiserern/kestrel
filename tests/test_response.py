"""Propose, approve, check and undo a block; automatic triage."""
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
    row = response.propose(store, settings, case, IP, "brute force", "AI analyst")
    assert row["status"] == "proposed" and agents.pending_tasks(store, aid) == []
    with pytest.raises(ValueError, match="already proposed"):
        response.propose(store, settings, case, IP, "", "budi")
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
            response.propose(store, settings, case, target, "", "AI analyst")
    row = response.propose(store, settings, case, IP, "", "budi")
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
    old = response.propose(store, settings, case, IP, "", "budi")["id"]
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
