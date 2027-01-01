"""Alert and case detail fields: stored, rendered and human readable."""
import re

from fastapi.testclient import TestClient

from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import alerts as alert_svc
from alderson_fleet.manager import notify, security
from alderson_fleet.manager.app import create_app

PASSWORD = "CorrectHorse12+"


def _login(client, password=PASSWORD):
    pre = re.search(r'name="precsrf" value="([^"]+)"', client.get("/login").text).group(1)
    return client.post("/login", data={"username": "admin", "password": password, "precsrf": pre})


def test_alert_detail_columns_and_pages(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    tok = agent_svc.create_enroll_token(store, created_by="t")
    enrolled = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-ui-01", "site": "office"}, settings)
    aid = alert_svc.create_alert(store, settings, {
        "agent_id": enrolled["agent_id"], "tier": "rule", "severity": "MEDIUM", "category": "auth",
        "source": "journald:sshd", "surface": "host_ebpf", "entity_id": "198.51.100.9",
        "template_key": "rule:wz_test", "dedupe_key": f"{enrolled['agent_id']}|rule|wz_test|198.51.100.9",
        "title": "SSH root login via password authentication - root",
        "description": "Detects a successful SSH login as root using password authentication. Review the session and the source host.",
        "syntax_evidence": "sshd[9]: Accepted password for root from 198.51.100.9 port 4000 ssh2",
        "raw": "sshd[9]: Accepted password for root from 198.51.100.9 port 4000 ssh2",
        "rule_level": "medium", "rule_source": "wazuh", "rule_tags": "T1021.004, TA0001", "rule_product": "linux",
    })
    assert aid
    row = store.query_one("SELECT case_id, rule_level, rule_source, rule_tags, rule_product, description "
                          "FROM alerts WHERE id = %s", (aid,))
    assert row["rule_level"] == "medium" and row["rule_source"] == "wazuh"
    assert row["rule_tags"] == "T1021.004, TA0001" and row["rule_product"] == "linux"
    assert "successful SSH login" in row["description"]
    assert row["case_id"]

    client = TestClient(create_app(settings, store), follow_redirects=False)
    assert _login(client).headers["location"] == "/fleet"

    page = client.get("/alerts")
    assert page.status_code == 200
    for needle in ("SSH root login via password authentication", "Detects a successful SSH login as root",
                   "Evidence line", "Wazuh CTI ruleset", "level medium", "T1021.004",
                   "Accepted password for root from 198.51.100.9"):
        assert needle in page.text, needle

    case_page = client.get(f"/cases/{row['case_id']}")
    assert case_page.status_code == 200
    for needle in ("Detects a successful SSH login as root", "Wazuh CTI ruleset", "level medium",
                   "T1021.004", "Categories in this case", "Evidence line"):
        assert needle in case_page.text, needle

    detail = client.get(f"/alerts/{aid}")
    assert detail.status_code == 200
    for needle in ("Why this fired", "What to check", "Wazuh CTI ruleset", "Accepted password for root"):
        assert needle in detail.text, needle
    assert client.get("/alerts/999999").status_code == 404

    # channels: saved, applied, never rendered back
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    token = "123456789:" + "A" * 35
    form = {"csrf": csrf, "telegram_token": token, "telegram_chat": "-100123", "teams_webhook": "https://hook.example/secret"}
    assert "notice=" in client.post("/settings/channels", data=form).headers["location"]
    active = notify.with_channels(store, settings)
    assert active.telegram_token == token and active.teams_webhook == "https://hook.example/secret"
    text = client.get("/settings").text
    assert token not in text and "hook.example" not in text and "What the Alderson model does" in text
    assert "error=" in client.post("/settings/channels", data={**form, "teams_webhook": "http://x"}).headers["location"]
    client.post("/settings/channels", data={"csrf": csrf, "action": "off_teams"})
    active = notify.with_channels(store, settings)
    assert not active.teams_configured and active.telegram_configured

    cases = client.get("/cases?status=open")
    assert cases.status_code == 200 and "vm-ui-01" in cases.text


def test_alert_design_settings_and_live_preview(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    client = TestClient(create_app(settings, store), follow_redirects=False)
    assert _login(client).headers["location"] == "/fleet"
    page = client.get("/settings")
    assert page.status_code == 200
    for needle in ("Alert design and preview", 'id="alert-design"', 'id="alert-prefs-form"',
                   'data-preview-body="telegram"', 'data-preview-body="teams"', "CRITICAL ALERT",
                   "team-strip", "Do this first", "team-stages", "WHAT TO CHECK", "WHAT HAPPENED"):
        assert needle in page.text, needle
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)

    form = {
        "csrf": csrf, "action": "save", "all_categories": "1", "notify_min_severity": "LOW",
        "notify_show_server": "1", "notify_show_category": "1", "notify_show_target": "1",
        "notify_show_when": "1", "notify_show_case": "1", "notify_show_origin": "1",
        "notify_show_description": "0", "notify_show_evidence": "1", "notify_show_steps": "0",
        "notify_show_link": "1", "notify_evidence_chars": "160", "notify_footer": "Hotline 120",
    }
    saved = client.post("/settings/alert-prefs", data=form)
    assert "notice=" in saved.headers["location"] and saved.headers["location"].endswith("#alert-design")
    active = notify.with_channels(store, settings)
    assert active.notify_min_severity == "LOW"
    assert active.notify_categories == []
    assert active.notify_show_description is False and active.notify_show_steps is False
    assert active.notify_evidence_chars == 160 and active.notify_footer == "Hotline 120"
    rendered = client.get("/settings").text
    assert "Hotline 120" in rendered
    assert "WHAT HAPPENED" not in rendered.split('data-preview-body="telegram"', 1)[1].split("data-preview-body", 1)[0]
    assert "WHAT TO CHECK" not in rendered

    live = client.get("/settings/alert-preview?notify_min_severity=CRITICAL&notify_show_server=1&"
                      "notify_show_category=1&notify_show_target=1&notify_show_when=1&notify_show_case=1&"
                      "notify_show_origin=1&notify_show_description=1&notify_show_evidence=1&"
                      "notify_show_steps=1&notify_show_link=1&all_categories=1&notify_evidence_chars=80&"
                      "notify_footer=Preview+note")
    assert live.status_code == 200
    payload = live.json()
    assert "Preview note" in payload["telegram"] and "WHAT HAPPENED" in payload["telegram"]
    assert "team-strip" in payload["teams"] and "Preview note" in payload["teams"]

    # a specific category filter and validation when nothing is selected
    only = dict(form)
    only.pop("all_categories")
    only["categories"] = ["auth", "fim"]
    assert "notice=" in client.post("/settings/alert-prefs", data=only).headers["location"]
    active = notify.with_channels(store, settings)
    assert active.notify_categories == ["auth", "fim"]
    bad = dict(form)
    bad.pop("all_categories")
    err = client.post("/settings/alert-prefs", data=bad)
    assert "error=" in err.headers["location"]
    bad_sev = dict(form)
    bad_sev["notify_min_severity"] = "SOMETIMES"
    assert "error=" in client.post("/settings/alert-prefs", data=bad_sev).headers["location"]
    bad_len = dict(form)
    bad_len["notify_footer"] = "x" * 250
    assert "error=" in client.post("/settings/alert-prefs", data=bad_len).headers["location"]

