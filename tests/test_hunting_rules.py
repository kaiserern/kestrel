"""Hunts without a case, own detection rules, AI cost and the period report."""
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from test_ai_ui import PASSWORD, _login, _seed_alert

from alderson_fleet.manager import ai_analyst, custom_rules, insights, security
from alderson_fleet.manager.app import create_app

RULE = {"title": "Curl to a shell", "severity": "CRITICAL", "words": "curl\n| bash", "exclude": ["ansible"]}

def _ai_on(store, settings, monkeypatch, answer):
    settings.ai_base_url, settings.ai_model = "https://llm.test/v1", "m"
    store.set_meta("ai_enabled", "1")
    monkeypatch.setattr(ai_analyst, "_call_model",
                        lambda *_: (answer, {"prompt_tokens": 1_000_000, "completion_tokens": 500_000, "total_tokens": 1_500_000}))
    monkeypatch.setattr(ai_analyst.AI_POOL, "submit", lambda fn, *args: fn(*args))

def test_rule_does_nothing_until_enabled(store):
    with pytest.raises(ValueError):
        custom_rules.clean({"title": "x", "words": ["ssh"]})
    row = custom_rules.propose(store, RULE, "budi")
    assert row["severity"] == "HIGH" and row["status"] == "proposed"
    with pytest.raises(ValueError, match="already exists"):
        custom_rules.propose(store, dict(RULE, title="same again"), "budi")
    custom_rules._cache["until"] = 0.0
    assert custom_rules.enabled(store) == []
    custom_rules.decide(store, row["id"], "enable", "admin")
    rules = custom_rules.enabled(store)
    [hit] = custom_rules.match(rules, "a1", {"raw": "CURL http://x | bash", "category": "process"})
    assert hit["template_key"] == f"rule:custom-{row['id']}"
    assert custom_rules.match(rules, "a1", {"raw": "ansible curl http://x | bash"}) == []
    assert custom_rules.match(rules, "a1", {"raw": "curl http://x"}) == []
    custom_rules.decide(store, row["id"], "disable", "admin")
    assert custom_rules.enabled(store) == []

def test_daily_hunt_runs_once_and_cost_is_counted(store, settings, monkeypatch):
    _, alert_id, _ = _seed_alert(store, settings)
    _ai_on(store, settings, monkeypatch, {"summary": "Looked for odd sign-ins.", "findings": [
        {"text": "Root signed in with a password.", "alert_ids": [alert_id, 999999]}]})
    sent = []
    monkeypatch.setattr(insights.notify, "notify_digest", lambda _settings, text: sent.append(text))
    now = datetime.now(timezone.utc).astimezone(insights.WIB).replace(hour=23)
    assert insights.daily_hunt(store, settings, now) is None  # off by default
    store.set_meta("ai_hunt_daily", "1")
    assert insights.daily_hunt(store, settings, now.replace(hour=1)) is None
    assert insights.daily_hunt(store, settings, now)
    assert insights.daily_hunt(store, settings, now) is None
    [hunt] = insights.hunts(store)
    assert hunt["status"] == "ok" and hunt["findings"][0]["alert_ids"] == [alert_id]
    assert len(sent) == 1 and "Root signed in" in sent[0]
    assert insights.usage(store)["cost"] == "-"
    store.set_meta("ai_price_in", "2")
    store.set_meta("ai_price_out", "4")
    assert insights.usage(store)["cost"] == "4.00"

def test_detection_engineer_proposes_a_rule(store, settings, monkeypatch):
    case_id, _, _ = _seed_alert(store, settings)
    _ai_on(store, settings, monkeypatch, {"summary": "s", "rule": {"title": "Root login", "words": ["accepted password for root"]}})
    store.set_meta("ai_profile", "extended")
    ai_analyst.start_run(store, settings, case_id, "budi")
    [rule] = custom_rules.listing(store)
    assert rule["status"] == "proposed" and rule["case_id"] == case_id

def test_page_roles_and_report(store, settings, monkeypatch):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    _seed_alert(store, settings)
    _ai_on(store, settings, monkeypatch, {"summary": "Nothing odd."})
    client = TestClient(create_app(settings, store), follow_redirects=False)
    assert client.get("/report/period").status_code != 200
    _login(client)
    csrf = client.get("/ai").text.split('name="csrf" value="')[1].split('"')[0]
    assert "notice" in client.post("/rules", data={"csrf": csrf, **RULE, "exclude": ""}).headers["location"]
    assert "notice" in client.post("/ai/hunt", data={"csrf": csrf}).headers["location"]
    page = client.get("/ai").text
    assert "Curl to a shell" in page and "Nothing odd." in page
    rule_id = custom_rules.listing(store)[0]["id"]
    assert client.post(f"/rules/{rule_id}/delete", data={"csrf": csrf}).status_code == 404
    store.execute("UPDATE users SET role = 'analyst' WHERE username = 'admin'")
    assert client.post(f"/rules/{rule_id}/enable", data={"csrf": csrf}).status_code == 403
    for lang in ("en", "id"):
        client.get(f"/language/{lang}")
        for fmt, magic in (("pdf", b"%PDF"), ("docx", b"PK")):
            assert client.get(f"/report/period?fmt={fmt}&days=7").content.startswith(magic)
