"""Notification formatting: Telegram HTML, Teams Adaptive Card, thresholds, digest."""
from alderson_fleet.config import Settings
from alderson_fleet.manager import notify


def _alert(**kw):
    base = {
        "id": 5,
        "ts": None,
        "severity": "HIGH",
        "category": "fim",
        "title": "File integrity: created /etc/cron.d/job",
        "entity_id": "file:/etc/cron.d/job",
        "agent_id": "vm-office-01-abc123",
        "case_id": 7,
    }
    base.update(kw)
    return base


def test_telegram_message_is_human_and_linked():
    st = Settings(dashboard_url="https://fleet.example.internal")
    text = notify.format_alert_telegram(_alert(), "vm-office-01", st)
    assert "High · File integrity: created /etc/cron.d/job" in text
    assert "Server: <code>vm-office-01</code>" in text
    assert "Category: File integrity" in text
    assert "Case: #7" in text
    assert "https://fleet.example.internal/alerts?agent=vm-office-01-abc123" in text
    assert "parse_mode" not in text


def test_teams_card_shape():
    st = Settings(dashboard_url="https://fleet.example.internal")
    payload = notify.build_teams_card(_alert(), "vm-office-01", st)
    assert payload["type"] == "message"
    att = payload["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard"
    facts = {f["title"]: f["value"] for f in card["body"] if f.get("type") == "FactSet" for f in f["facts"]}
    assert facts["Server"] == "vm-office-01"
    assert facts["Case"] == "#7"
    assert card["actions"][0]["url"].startswith("https://fleet.example.internal/alerts")


def test_should_notify_threshold():
    assert notify.should_notify(Settings(), "HIGH") is True
    assert notify.should_notify(Settings(), "CRITICAL") is True
    assert notify.should_notify(Settings(), "MEDIUM") is False
    assert notify.should_notify(Settings(notify_min_severity="LOW"), "LOW") is True


def test_notify_alert_fans_out(monkeypatch):
    st = Settings(telegram_token="t", telegram_chat="1", teams_webhook="https://teams.example/hook")
    seen = {}
    monkeypatch.setattr(notify, "post_telegram", lambda s, text: seen.setdefault("tg", text) and True)
    monkeypatch.setattr(notify, "post_teams", lambda s, payload: seen.setdefault("teams", payload) and True)
    out = notify.notify_alert(st, _alert(), "vm-office-01")
    assert out == {"telegram": True, "teams": True, "email": False}
    assert "vm-office-01" in seen["tg"]
    assert seen["teams"]["type"] == "message"


def test_notify_alert_skips_below_threshold(monkeypatch):
    st = Settings(telegram_token="t", telegram_chat="1")
    called = []
    monkeypatch.setattr(notify, "post_telegram", lambda s, text: called.append(text) or True)
    out = notify.notify_alert(st, _alert(severity="LOW"), "vm-office-01")
    assert out == {"telegram": False, "teams": False, "email": False}
    assert not called


def test_default_retention_is_one_year():
    st = Settings()
    assert st.event_retention_days == 365
    assert st.alert_retention_days == 365
    assert st.audit_retention_days == 365
    assert st.scan_retention_days == 365


def test_settings_expose_configured_flags():
    st = Settings(telegram_token="t", telegram_chat="1", teams_webhook="https://example.invalid/hook",
                  smtp_host="smtp.example.invalid", smtp_to=["ops@example.invalid"])
    assert st.telegram_configured and st.teams_configured and st.email_configured
    assert st.public_dict()["telegram_configured"] is True
    assert Settings().telegram_configured is False
    assert Settings().teams_configured is False
