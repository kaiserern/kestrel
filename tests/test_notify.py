"""Notification formatting: Telegram HTML, Teams Adaptive Card, thresholds, digest."""
from datetime import datetime, timezone

from alderson_fleet.config import Settings
from alderson_fleet.manager import notify
from alderson_fleet.store import fmt_time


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
    assert "HIGH ALERT</b> · <code>vm-office-01</code>" in text
    assert "<b>File integrity: created /etc/cron.d/job</b>" in text
    assert "<b>Category</b> · File integrity" in text
    assert "<b>Case</b> · #7" in text
    assert "https://fleet.example.internal/alerts/5" in text
    assert 'Open alert in HostKestrel</a>' in text
    assert "parse_mode" not in text


def test_teams_card_shape():
    st = Settings(dashboard_url="https://fleet.example.internal")
    payload = notify.build_teams_card(_alert(), "vm-office-01", st)
    assert payload["type"] == "message"
    att = payload["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard"
    assert "HIGH" in str(card["body"][0])
    # one label and one value per line: more columns than that are unreadable in Teams
    rows = [[col["items"][0]["inlines"][0]["text"] for col in b["columns"]] for b in card["body"] if b["type"] == "ColumnSet"]
    assert all(len(row) == 2 for row in rows)
    shown = dict(rows)
    assert shown["Server"] == "vm-office-01" and shown["Category"] == "File integrity"
    details = next(b for b in card["body"] if b.get("id") == "details")
    assert details["isVisible"] is False and "#7" in str(details)
    assert card["actions"][-1]["targetElements"] == ["details"]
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
    assert "HIGH ALERT" in seen["tg"] and "vm-office-01" in seen["tg"]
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


def _rich_alert(**kw):
    base = _alert(category="auth", description="Root signed in with a password from an external address.",
                  raw="sshd[1842]: Accepted password for root from 203.0.113.45 port 51422 ssh2",
                  origin="Wazuh CTI ruleset", rule_tags="T1021, T1078", rule_product="linux",
                  entity_id="203.0.113.45")
    base.update(kw)
    return base


def test_alert_preferences_can_hide_each_message_field():
    st = Settings(
        dashboard_url="https://fleet.example.internal", notify_show_when=False,
        notify_show_category=False, notify_show_target=False, notify_show_case=False,
        notify_show_origin=False, notify_show_description=False, notify_show_evidence=False,
        notify_show_steps=False, notify_show_link=False, notify_show_server=False,
        notify_footer="Contact the on-call analyst at ext. 120",
    )
    text = notify.format_alert_telegram(_rich_alert(), "vm-office-01", st)
    assert "HIGH ALERT" in text
    assert "File integrity: created" in text
    assert "vm-office-01" not in text
    for absent in ("Category", "Target", "When", "Case", "Raised by", "WHAT HAPPENED", "EVIDENCE",
                   "WHAT TO CHECK", "Open alert in HostKestrel"):
        assert absent not in text
    assert "Contact the on-call analyst at ext. 120" in text

    card = notify.build_teams_card(_rich_alert(), "vm-office-01", st)["attachments"][0]["content"]
    fact_titles = {f["title"] for f in card["body"] if f.get("type") == "FactSet" for f in f["facts"]}
    assert fact_titles == set()
    body_types = [b.get("type") for b in card["body"]]
    assert "FactSet" not in body_types and body_types.count("Container") == 1  # header only
    assert "vm-office-01" not in str(card)
    assert "actions" not in card
    assert "Contact the on-call analyst at ext. 120" in str(card)


def test_evidence_length_and_fields_are_configurable():
    st = Settings(notify_evidence_chars=80, notify_show_steps=False)
    raw = "A" * 120
    alert = _rich_alert(raw=raw)
    text = notify.format_alert_telegram(alert, "vm-office-01", st)
    assert "A" * 79 in text and "A" * 100 not in text
    assert "WHAT TO CHECK" not in text
    assert "WHAT HAPPENED" in text
    card = notify.build_teams_card(alert, "vm-office-01", st)["attachments"][0]["content"]
    ev = [b for b in card["body"] if b.get("type") == "Container"][-1]["items"][-1]["inlines"][0]["text"]
    assert len(ev) <= 81 and ev.endswith("…")
    st2 = Settings(notify_show_evidence=True, notify_show_description=False)
    text2 = notify.format_alert_telegram(_rich_alert(), "vm-office-01", st2)
    assert "EVIDENCE" in text2 and "WHAT HAPPENED" not in text2


def test_file_alert_card_shows_reason_and_both_hashes():
    path = "/etc/sudoers.d/teleport-dev"
    alert = _alert(title=f"File integrity: modified {path}", entity_id=f"file:{path}", file={
        "path": path, "change": "modified", "mode": "0440", "uid": 0, "gid": 0, "size": 61,
        "sha256": "b" * 64, "old_sha256": "a" * 64})
    st = Settings(dashboard_url="https://fleet.example.internal", notify_language="en")
    card = notify.build_teams_card(alert, "vm-1", st)["attachments"][0]["content"]
    body = str(card)
    assert card["body"][1]["text"] == "Sudoers file modified" and "HIGH" in str(card["body"][0])
    assert "FILE DETAILS" in body and "a" * 64 in body and "b" * 64 in body and "Teleport" in body
    assert [a["url"] for a in card["actions"] if "url" in a] == [
        "https://fleet.example.internal/alerts/5", "https://fleet.example.internal/cases/7"]
    indo = str(notify.build_teams_card(alert, "vm-1", Settings(notify_language="id")))
    assert "File sudoers diubah" in indo and "TINGGI" in indo and "DETAIL FILE" in indo and "sesi Teleport" in indo


def test_time_shows_wib_and_utc():
    utc = timezone.utc
    assert fmt_time(datetime(2026, 12, 29, 16, 55, tzinfo=utc), "en") == "29 Dec 2026, 23:55 WIB (16:55 UTC)"
    assert fmt_time(datetime(2026, 12, 29, 18, 0, tzinfo=utc), "en") == "30 Dec 2026, 01:00 WIB (29 Dec 2026, 18:00 UTC)"


def test_alert_category_filter_and_severity_threshold():
    st = Settings(notify_min_severity="MEDIUM", notify_categories=["auth", "fim"])
    assert notify.should_notify(st, "MEDIUM", "auth") is True
    assert notify.should_notify(st, "HIGH", "integrity") is True  # alias -> fim
    assert notify.should_notify(st, "HIGH", "http") is False
    assert notify.should_notify(st, "LOW", "auth") is False
    st_all = Settings(notify_min_severity="MEDIUM", notify_categories=[])
    assert notify.should_notify(st_all, "MEDIUM", "http") is True
    assert notify.should_notify(Settings(), "HIGH") is True


def test_preview_payload_uses_same_formatter_and_sample():
    payload = notify.preview_payload(notify.sample_alert(), "web-gateway-01", Settings())
    assert "HIGH ALERT" in payload["telegram"] and "WHAT TO CHECK" in payload["telegram"]
    assert "fleet.example.internal/alerts/128" in payload["telegram"]
    assert "team-strip" in payload["teams"] and "team-steps" in payload["teams"]
    assert "Field integrity" not in payload["telegram"]


def test_notify_alert_respects_category_filter(monkeypatch):
    st = Settings(telegram_token="t", telegram_chat="1", notify_categories=["auth"])
    sent = []
    monkeypatch.setattr(notify, "post_telegram", lambda s, text: sent.append(text) or True)
    out = notify.notify_alert(st, _rich_alert(category="http"), "vm-office-01")
    assert out == {"telegram": False, "teams": False, "email": False}
    assert not sent
    out = notify.notify_alert(st, _rich_alert(category="auth"), "vm-office-01")
    assert out["telegram"] is True and sent


def test_long_telegram_alert_keeps_valid_html():
    st = Settings(dashboard_url="https://fleet.example.internal", notify_evidence_chars=1000)
    text = notify.format_alert_telegram(
        _alert(title="<&" * 200, description="<&" * 900, raw="<&" * 900, entity_id="<&" * 200), "vm-01", st)
    assert len(text) <= 3900
    for tag in ("b", "code", "pre", "i"):
        assert text.count(f"<{tag}>") == text.count(f"</{tag}>")
