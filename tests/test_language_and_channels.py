"""Teams webhook env fields, guide page, EN/ID language switch and Indonesian alerts."""
import re

from fastapi.testclient import TestClient

from alderson_fleet.config import Settings
from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import alerts as alert_svc
from alderson_fleet.manager import notify, security
from alderson_fleet.manager.app import create_app

PASSWORD = "CorrectHorse12+"


def _login(client):
    m = re.search(r'name="precsrf" value="([^"]+)"', client.get("/login").text)
    assert m
    return client.post("/login", data={"username": "admin", "password": PASSWORD, "precsrf": m.group(1)})


def _seed(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    aid = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-lang-01", "site": "office"}, settings)["agent_id"]
    alert_svc.create_alert(store, settings, {
        "agent_id": aid, "tier": "rule", "severity": "MEDIUM", "category": "auth",
        "source": "journald:sshd", "surface": "host_ebpf", "entity_id": "198.51.100.9",
        "template_key": "rule:ssh-invalid", "dedupe_key": f"{aid}|rule|lang-test",
        "title": "SSH login attempt for unknown user admin from 198.51.100.9",
        "description": "Someone tried to log in as a user that does not exist on this server. [T1110.001]",
        "syntax_evidence": "sshd[1]: Invalid user admin from 198.51.100.9",
        "raw": "sshd[1]: Invalid user admin from 198.51.100.9", "rule_level": "medium",
    })
    return aid


def test_settings_env_aliases_and_teams_conversation_id(monkeypatch):
    monkeypatch.setenv("TEAMS_WEBHOOK_URL", "https://teams.example/webhook")
    monkeypatch.setenv("TEAMS_DEFAULT_CONVERSATION_ID", "19:abc@thread.tacv2")
    monkeypatch.setenv("ALDFLEET_DEFAULT_LANGUAGE", "id")
    monkeypatch.setenv("ALDFLEET_NOTIFY_LANGUAGE", "id")
    s = Settings.from_env()
    assert s.teams_webhook == "https://teams.example/webhook"
    assert s.teams_default_conversation_id == "19:abc@thread.tacv2"
    assert s.teams_configured is True
    assert s.default_language == "id" and s.notify_language == "id"


def test_channels_form_saves_teams_env_fields_and_payload(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    page = client.get("/settings")
    assert "TEAMS_WEBHOOK_URL" in page.text and "TEAMS_DEFAULT_CONVERSATION_ID" in page.text
    assert "Alert language" in page.text and 'href="/guide#teams"' in page.text
    cm = re.search(r'name="csrf" value="([^"]+)"', page.text)
    assert cm is not None
    csrf = cm.group(1)
    form = {
        "csrf": csrf, "action": "save", "telegram_token": "", "telegram_chat": "",
        "teams_webhook": "https://teams.example/webhook", "teams_default_conversation_id": "19:abc@thread.tacv2",
        "dashboard_url": "https://fleet.example.internal",
    }
    resp = client.post("/settings/channels", data=form)
    assert resp.status_code == 303 and "notice=" in resp.headers["location"]
    active = notify.with_channels(store, settings)
    assert active.teams_webhook == "https://teams.example/webhook"
    assert active.teams_default_conversation_id == "19:abc@thread.tacv2"
    payload = notify.build_teams_card(notify.sample_alert(), "web-gateway-01", active)
    assert payload["conversationId"] == "19:abc@thread.tacv2"
    digest = notify.build_digest_teams_card("Alderson Fleet digest\nstatus", active)
    assert digest["conversationId"] == "19:abc@thread.tacv2"
    # invalid conversation id (whitespace) is rejected and old value kept
    bad = dict(form, teams_default_conversation_id="bad value")
    resp = client.post("/settings/channels", data=bad)
    assert "error=" in resp.headers["location"]
    assert notify.with_channels(store, settings).teams_default_conversation_id == "19:abc@thread.tacv2"
    # turn off Teams clears both fields
    off = {"csrf": csrf, "action": "off_teams"}
    client.post("/settings/channels", data=off)
    active = notify.with_channels(store, settings)
    assert active.teams_webhook == "" and active.teams_default_conversation_id == ""


def test_language_switch_guide_and_indonesian_alert_pages(store, settings):
    settings.default_language = "en"
    _seed(store, settings)
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    english = client.get("/alerts?category=auth")
    assert english.status_code == 200 and "All alerts" in english.text and "Filter alerts" in english.text
    assert "SSH login attempt for unknown user admin from 198.51.100.9" in english.text

    switched = client.get("/language/id?next=/alerts%3Fcategory%3Dauth")
    assert switched.status_code == 303 and switched.headers["location"] == "/alerts?category=auth"
    assert "alfleet_lang=id" in switched.headers["set-cookie"]
    client.cookies.set("alfleet_lang", "id")
    indo = client.get("/alerts?category=auth")
    assert indo.status_code == 200
    for needle in ("Peringatan", "Semua peringatan", "Filter peringatan", "Aktivitas login",
                   "Percobaan login SSH untuk pengguna tidak dikenal admin dari 198.51.100.9",
                   "Ada yang mencoba login sebagai pengguna yang tidak ada di server ini. [T1110.001]",
                   "Panduan", "EN"):
        assert needle in indo.text, needle
    assert 'href="/guide"' in indo.text and 'class="lang-opt is-active" href="/language/id' in indo.text

    guide_id = client.get("/guide")
    assert guide_id.status_code == 200
    for needle in ("Panduan", "TEAMS_WEBHOOK_URL", "TEAMS_DEFAULT_CONVERSATION_ID",
                   "Menyiapkan webhook Microsoft Teams", "Menyiapkan Telegram"):
        assert needle in guide_id.text, needle
    client.cookies.set("alfleet_lang", "en")
    guide_en = client.get("/guide")
    assert "Guide" in guide_en.text and "Set up the Microsoft Teams webhook" in guide_en.text

    client.cookies.set("alfleet_lang", "id")
    settings_page = client.get("/settings")
    for needle in ("Pengaturan", "TEAMS_WEBHOOK_URL", "TEAMS_DEFAULT_CONVERSATION_ID", "Bahasa peringatan"):
        assert needle in settings_page.text, needle


def test_alert_language_indonesian_by_default_and_english_override(store, settings):
    settings.default_language = "id"
    aid = _seed(store, settings)
    alert = notify.sample_alert()
    alert["title"] = "SSH login attempt for unknown user admin from 198.51.100.9"
    alert["description"] = "Someone tried to log in as a user that does not exist on this server. [T1110.001]"
    alert["origin"] = "Built-in rule"
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    detail = client.get("/alerts/1")
    assert detail.status_code == 200
    for needle in ("Apa yang terjadi", "Alasan pemicu", "Yang perlu diperiksa",
                   "Percobaan login SSH untuk pengguna tidak dikenal admin dari 198.51.100.9",
                   "Ada yang mencoba login sebagai pengguna yang tidak ada di server ini. [T1110.001]"):
        assert needle in detail.text, needle

    settings.teams_webhook = "https://teams.example/webhook"
    settings.teams_default_conversation_id = "19:abc@thread.tacv2"
    tg = notify.format_alert_telegram(alert, "vm-1", settings)
    assert "PERINGATAN" in tg and "APA YANG TERJADI" in tg and "YANG PERLU DIPERIKSA" in tg
    assert "Percobaan login SSH untuk pengguna tidak dikenal admin dari 198.51.100.9" in tg
    card = notify.build_teams_card(alert, "vm-1", settings)
    assert card["conversationId"] == "19:abc@thread.tacv2"
    body = str(card["attachments"][0]["content"])
    assert "PERINGATAN KEAMANAN" in body and "APA YANG TERJADI" in body
    from dataclasses import replace
    english_settings = replace(settings, notify_language="en")
    tg_en = notify.format_alert_telegram(alert, "vm-1", english_settings)
    assert "ALERT" in tg_en and "WHAT HAPPENED" in tg_en and "SSH login attempt for unknown user" in tg_en
    rules = notify.alert_steps(alert)
    assert "Do you know the source address and the account?" in rules  # raw source stays English
    assert notify.alert_steps(alert)  # source map untouched
