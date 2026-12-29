"""UI tests for optional AI analyst and overview insights."""
import json
import re

from fastapi.testclient import TestClient

from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import ai_analyst
from alderson_fleet.manager import alerts as alert_svc
from alderson_fleet.manager import security
from alderson_fleet.manager.app import create_app

PASSWORD = "CorrectHorse12+"


def _login(client):
    pre = re.search(r'name="precsrf" value="([^"]+)"', client.get("/login").text).group(1)
    return client.post("/login", data={"username": "admin", "password": PASSWORD, "precsrf": pre})


def _seed_alert(store, settings, host="vm-ui-ai-01", category="auth", entity="203.0.113.9"):
    tok = agent_svc.create_enroll_token(store, created_by="t")
    enrolled = agent_svc.enroll(store, {"token": tok["token"], "host": host}, settings)
    aid = alert_svc.create_alert(store, settings, {
        "agent_id": enrolled["agent_id"], "tier": "rule", "severity": "HIGH", "category": category,
        "source": "journald:sshd", "entity_id": entity, "dedupe_key": f"{enrolled['agent_id']}|{category}|{entity}",
        "title": "SSH password login", "description": "Someone signed in with a password.",
        "raw": "sshd[1]: Accepted password for root from 203.0.113.9 TOKEN=abc123",
        "rule_source": "wazuh", "rule_level": "medium", "rule_tags": "T1110, TA0001",
    })
    row = store.query_one("SELECT case_id FROM alerts WHERE id = %s", (aid,))
    return row["case_id"], aid, enrolled["agent_id"]


def _fake(settings, payload):
    system = json.loads(payload.decode())["messages"][0]["content"]
    if "Role: Tier 1 Triage" in system:
        return {"summary": "Password sign-in seen.", "severity": "HIGH",
                "findings": [{"text": "A root password login succeeded.", "alert_ids": [1]}]}, {}
    if "Role: Tier 2 Evidence" in system:
        return {"summary": "One auth alert.", "findings": []}, {}
    if "Role: Tier 3 Investigation" in system:
        return {"summary": "Check the source.", "checks": ["Who owns the source address?"]}, {}
    if "Role: SOC Reporting" in system:
        return {"content": "Draft report text."}, {}
    return {"summary": "extra"}, {}


def test_case_page_hidden_when_ai_off_and_visible_when_on(store, settings, monkeypatch):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    cid, aid, _agent = _seed_alert(store, settings)
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    off = client.get(f"/cases/{cid}")
    assert off.status_code == 200 and "AI analyst" not in off.text

    settings.ai_base_url = "http://model.test/v1"
    settings.ai_model = "ai-test"
    store.set_meta("ai_enabled", "1")
    store.set_meta("ai_profile", "core")
    monkeypatch.setattr(ai_analyst, "_call_model", _fake)
    monkeypatch.setattr(ai_analyst.AI_POOL, "submit", lambda fn, *args: fn(*args))

    page = client.get(f"/cases/{cid}")
    assert "AI analyst" in page.text and "Run AI analyst" in page.text and "debug" not in page.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    posted = client.post(f"/cases/{cid}/ai-run", data={"csrf": csrf})
    assert posted.status_code == 303 and "notice=AI+analyst+started" in posted.headers["location"]

    done = client.get(f"/cases/{cid}")
    assert "Password sign-in seen." in done.text
    assert f"/alerts/{aid}" in done.text and "Who owns the source address?" in done.text
    assert "Draft report text." in done.text
    assert "AI-generated guidance" in done.text

    payload = client.get(f"/cases/{cid}/ai-run/latest.json")
    assert payload.status_code == 200
    data = payload.json()
    assert data["run"]["status"] == "ok" and [s["role"] for s in data["steps"]] == [
        "triage", "correlation", "investigation", "reporter"
    ]
    assert "ai_api_key" not in payload.text and "model.test" not in payload.text


def test_case_page_shows_configured_note_without_endpoint(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    cid, _aid, _agent = _seed_alert(store, settings)
    store.set_meta("ai_enabled", "1")
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    page = client.get(f"/cases/{cid}")
    assert "AI analyst" in page.text
    assert "model endpoint is not configured" in page.text and "Run AI analyst" not in page.text


def test_overview_insights_sources_and_targeted_servers(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    cid, _aid, agent_id = _seed_alert(store, settings, host="vm-ov-01", category="auth", entity="203.0.113.7")
    tok = agent_svc.create_enroll_token(store, created_by="t")
    enrolled = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-ov-02"}, settings)
    alert_svc.create_alert(store, settings, {
        "agent_id": enrolled["agent_id"], "tier": "rule", "severity": "MEDIUM", "category": "vulnerability",
        "entity_id": "openssl-pkg", "dedupe_key": "vuln-entity-test", "title": "old package",
        "description": "old package", "raw": "openssl 1.0",
    })
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    page = client.get("/fleet")
    assert page.status_code == 200
    assert "Top alert sources" in page.text and "203.0.113.7" in page.text
    sources_card = page.text.split("Top alert sources", 1)[1].split("Servers with the most alerts", 1)[0]
    assert "203.0.113.7" in sources_card and "openssl-pkg" not in sources_card
    assert "Servers with the most alerts" in page.text and "vm-ov-01" in page.text
    assert f"/hosts/{agent_id}" in page.text
