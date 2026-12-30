"""Tests for the optional read-only AI analyst and category playbooks."""
import json
import re

import pytest
from fastapi.testclient import TestClient

from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import ai_analyst
from alderson_fleet.manager import ai_roles
from alderson_fleet.manager import alerts as alert_svc
from alderson_fleet.manager import playbooks
from alderson_fleet.manager import security
from alderson_fleet.manager import notify
from alderson_fleet.manager.app import create_app

PASSWORD = "CorrectHorse12+"


def _seed_case(store, settings):
    tok = agent_svc.create_enroll_token(store, created_by="t")
    enrolled = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-ai-01"}, settings)
    aid = alert_svc.create_alert(store, settings, {
        "agent_id": enrolled["agent_id"], "tier": "rule", "severity": "HIGH", "category": "auth",
        "source": "journald:sshd", "entity_id": "203.0.113.7",
        "dedupe_key": f"{enrolled['agent_id']}|rule|ai-test|203.0.113.7",
        "title": "SSH password login", "description": "Someone signed in with a password.",
        "raw": "sshd[1]: Accepted password for root from 203.0.113.7 TOKEN=abc123",
        "rule_source": "wazuh", "rule_level": "medium", "rule_tags": "T1110, TA0001",
    })
    row = store.query_one("SELECT case_id FROM alerts WHERE id = %s", (aid,))
    return row["case_id"], aid


def _fake_model(settings, payload):
    body = json.loads(payload.decode())
    system = body["messages"][0]["content"]
    if "Role: Tier 1 Triage" in system:
        return {"summary": "Root signed in by password.", "severity": "HIGH",
                "findings": [{"text": "Password login succeeded", "alert_ids": [999, 1]}]}, {"total_tokens": 11}
    if "Role: Tier 2 Evidence" in system:
        return {"summary": "One sign-in signal.", "findings": [{"text": "Same event", "alert_ids": [1]}]}, {"total_tokens": 7}
    if "Role: Tier 3 Investigation" in system:
        return {"summary": "Check the source.", "checks": ["Who owns 203.0.113.7?"]}, {"total_tokens": 5}
    if "Role: SOC Reporting" in system:
        return {"content": "Draft report only."}, {"total_tokens": 3}
    return {"summary": "extra", "findings": [], "checks": []}, {"total_tokens": 2}


def test_ai_tables_exist(store):
    rows = store.query(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = current_schema() AND table_name IN ('ai_runs', 'ai_steps') ORDER BY 1"
    )
    assert [r["table_name"] for r in rows] == ["ai_runs", "ai_steps"]


def test_role_catalog_has_thirteen_honest_roles():
    catalog = ai_roles.public_catalog()
    assert len(catalog) == 13
    by_id = {r["id"]: r for r in catalog}
    assert by_id["triage"]["is_ai"] and by_id["triage"]["status"] == "AI · core"
    assert by_id["vulnerability"]["status"] == "AI · extended"
    assert by_id["responder"]["status"] == "not in this release"
    assert by_id["commander"]["status"] == "engine"
    assert ai_roles.roles_for_profile("core") == ["triage", "correlation", "investigation", "reporter"]
    assert len(ai_roles.roles_for_profile("extended")) == 8


def test_playbook_mapping_covers_all_categories_and_fallback():
    categories = ["auth", "http", "fim", "integrity", "vulnerability", "ioc", "correlation",
                  "kernel", "audit", "firewall", "fail2ban", "ids", "runtime"]
    assert all(playbooks.CATEGORY_PLAYBOOK.get(c) for c in categories)
    for name in set(playbooks.CATEGORY_PLAYBOOK.values()) | {"generic"}:
        assert (playbooks.PLAYBOOK_DIR / f"{name}.md").is_file()
    assert playbooks.names_for(["bogus", "unknown"]) == ["generic"]
    assert playbooks.names_for(["auth", "auth", "http", "ioc", "kernel"]) == ["auth", "http", "ioc"]


def test_evidence_is_bounded_redacted_and_fenced(store, settings, monkeypatch):
    cid, aid = _seed_case(store, settings)
    case, alerts, facts, valid = ai_analyst.build_evidence(store, cid)
    assert len(alerts) == 1 and valid == {aid}
    assert "abc123" not in alerts[0]["evidence"] and "<redacted>" in alerts[0]["evidence"]
    assert case["title"].startswith("[auth]") and facts["entities"] == ["203.0.113.7"]
    assert facts["techniques"] == ["T1110"]
    assert len(alerts[0]["evidence"]) <= 600

    seen = {}

    def fake(settings, payload):
        seen["body"] = json.loads(payload.decode())
        return {"summary": "x", "severity": "HIGH", "findings": [], "checks": []}, {}

    monkeypatch.setattr(ai_analyst, "_call_model", fake)
    raw, usage = ai_analyst._call_model(settings, b"{}")
    # direct payload test with the real builder
    body = json.loads(ai_analyst._request_body(settings, "triage", {"case": case, "facts": facts, "alerts": alerts},
                                               [], {}).decode())
    assert body["messages"][1]["content"].startswith("<alert_data>")
    assert body["messages"][1]["content"].rstrip().endswith("</alert_data>")
    assert "untrusted data" in body["messages"][0]["content"]


def test_clean_step_drops_unknown_ids_and_caps():
    raw = {"summary": "s" * 2000, "severity": "weird", "findings": [
        {"text": "ok", "alert_ids": [1, 999, "x"]}, {"text": ""}
    ] + [{"text": f"f{i}"} for i in range(10)], "checks": ["c"] * 10}
    out = ai_analyst._clean_step("triage", raw, {1})
    assert len(out["summary"]) == 800 and out["severity"] == ""
    assert len(out["findings"]) == 5 and out["findings"][0]["alert_ids"] == [1]
    assert len(out["checks"]) == 5
    rep = ai_analyst._clean_step("reporter", {"content": "r" * 9000}, {1})
    assert len(rep["content"]) == 8000


def test_run_graph_core_persists_steps_audit_and_deterministic_facts(store, settings, monkeypatch):
    cid, aid = _seed_case(store, settings)
    settings.ai_base_url = "http://model.test/v1"
    settings.ai_model = "ai-test"
    store.set_meta("ai_enabled", "1")
    store.set_meta("ai_profile", "core")
    monkeypatch.setattr(ai_analyst, "_call_model", _fake_model)
    monkeypatch.setattr(ai_analyst.AI_POOL, "submit", lambda fn, *args: fn(*args))
    run = ai_analyst.start_run(store, settings, cid, actor="admin")
    latest, steps = ai_analyst.latest_run(store, cid)
    assert latest["status"] == "ok" and latest["id"] == run["id"]
    assert latest["summary"].startswith("Root signed in")
    assert latest["entities"] == ["203.0.113.7"] and latest["techniques"] == ["T1110"]
    assert [s["role"] for s in steps] == ["triage", "correlation", "investigation", "reporter"]
    assert all(s["status"] == "ok" for s in steps)
    assert steps[0]["findings"][0]["alert_ids"] == [aid]  # invalid 999 dropped
    assert steps[3]["content"] == "Draft report only."
    audit = store.query_one("SELECT * FROM audit_log WHERE action = 'ai.run' ORDER BY id DESC LIMIT 1")
    assert audit and audit["actor"] == "admin"


def test_run_graph_triage_error_and_unconfigured(store, settings, monkeypatch):
    cid, _aid = _seed_case(store, settings)
    store.set_meta("ai_enabled", "1")
    with pytest.raises(ai_analyst.AIDisabled):
        ai_analyst.start_run(store, settings, cid, actor="admin")
    settings.ai_base_url = "http://model.test/v1"
    settings.ai_model = "ai-test"

    def boom(settings, payload):
        raise RuntimeError("model down")

    monkeypatch.setattr(ai_analyst, "_call_model", boom)
    monkeypatch.setattr(ai_analyst.AI_POOL, "submit", lambda fn, *args: fn(*args))
    run = ai_analyst.start_run(store, settings, cid, actor="admin")
    latest, steps = ai_analyst.latest_run(store, cid)
    assert latest["id"] == run["id"] and latest["status"] == "error" and "model down" in latest["error"]
    assert all(s["status"] == "error" for s in steps)
    retry = ai_analyst.start_run(store, settings, cid, actor="admin")
    assert retry["id"] != run["id"]
    latest, _steps = ai_analyst.latest_run(store, cid)
    assert latest["id"] == retry["id"] and latest["status"] == "error"


def test_ai_settings_disabled_by_default_and_route(store, settings, monkeypatch):
    assert ai_analyst.prefs(store) == {"enabled": False, "profile": "core"}
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    client = TestClient(create_app(settings, store), follow_redirects=False)
    pre = re.search(r'name="precsrf" value="([^"]+)"', client.get("/login").text).group(1)
    client.post("/login", data={"username": "admin", "password": PASSWORD, "precsrf": pre})
    page = client.get("/settings")
    assert "AI analyst" in page.text and 'id="ai-analyst"' in page.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    # enabling without an endpoint is rejected
    denied = client.post("/settings/ai", data={"csrf": csrf, "ai_enabled": "1", "ai_profile": "core"})
    assert "error=AI+model+endpoint" in denied.headers["location"]
    settings.ai_base_url = "http://model.test/v1"
    settings.ai_model = "ai-test"
    saved = client.post("/settings/ai", data={"csrf": csrf, "ai_enabled": "1", "ai_profile": "extended"})
    assert "notice=AI+analyst+settings+saved" in saved.headers["location"]
    assert ai_analyst.prefs(store) == {"enabled": True, "profile": "extended"}
    assert "http://model.test" not in client.get("/settings").text


def test_plain_text_and_partial_json_fallbacks(monkeypatch):
    class Resp:
        def __init__(self, content):
            self.content = content
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, _limit=-1):
            return json.dumps({"choices": [{"message": {"content": self.content}}], "usage": {}}).encode()
    from alderson_fleet.config import Settings
    st = Settings(ai_base_url="http://model.test/v1", ai_model="ai-test")
    monkeypatch.setattr(ai_analyst.urllib.request, "urlopen", lambda req, timeout: Resp("Plain report text."))
    payload = ai_analyst._request_body(st, "reporter", {"case": {}, "facts": {}, "alerts": []}, [], {})
    out, _usage = ai_analyst._call_model(st, payload)
    assert out == {"content": "Plain report text."}
    partial = '{\n "summary": "A short summary.", "severity": "MEDIUM", "findings": [{\n'
    monkeypatch.setattr(ai_analyst.urllib.request, "urlopen", lambda req, timeout: Resp(partial))
    payload = ai_analyst._request_body(st, "triage", {"case": {}, "facts": {}, "alerts": []}, [], {})
    out, _usage = ai_analyst._call_model(st, payload)
    assert out["summary"] == "A short summary." and out["severity"] == "MEDIUM"
