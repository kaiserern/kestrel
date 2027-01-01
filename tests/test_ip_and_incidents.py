"""One message per incident, and the IP summary behind the IP forensics page."""
from __future__ import annotations

import json
import re

from dataclasses import replace
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from alderson_fleet.common import all_ips
from alderson_fleet.config import Settings
from alderson_fleet.manager import incidents, ipforensics, notify, reporting, security, story
from alderson_fleet.manager.app import create_app

IP = "10.20.3.15"
NOW = datetime.now(timezone.utc)


def _agents(store):
    for n in (1, 2):
        store.execute("INSERT INTO agents(agent_id, host, secret_hash) VALUES (%s, %s, 'x')", (f"a{n}", f"vm-{n}"))


def _record(store, st, agent="a1", severity="HIGH", category="auth", entity=IP, title="SSH failed"):
    row = store.insert("INSERT INTO alerts(ts, agent_id, tier, severity, category, entity_id, title, status) "
                       "VALUES (now(), %s, 'rule', %s, %s, %s, %s, 'new')", (agent, severity, category, entity, title))
    return incidents.record(store, st, {
        "id": row["id"], "ts": row["ts"], "severity": severity, "category": category, "title": title,
        "entity_id": entity, "agent_id": agent, "case_id": None, "origin": "Built-in rule"}, "vm-" + agent[1:])


def _setup(store, settings, monkeypatch):
    _agents(store)
    sent = []
    monkeypatch.setattr(notify, "deliver", lambda s, alert, host: sent.append((alert, host)) or {"teams": True})
    return replace(settings, teams_webhook="https://teams.example/hook"), sent


def _due(store):
    store.execute("UPDATE incidents SET due_at = now() WHERE due_at IS NOT NULL")


def test_alerts_from_one_ip_become_one_message(store, settings, monkeypatch):
    st, sent = _setup(store, settings, monkeypatch)
    assert not _record(store, st) and not _record(store, st, agent="a2")
    assert incidents.flush(store, st) == 0  # still waiting
    _due(store)
    assert incidents.flush(store, st) == 1
    alert, _host = sent[0]
    assert dict(alert["incident"]["tiles"])["Servers"] == "2" and IP in alert["title"]
    _record(store, st)  # same IP, same servers, same severity: quiet
    _due(store)
    assert incidents.flush(store, st) == 0
    assert _record(store, st, severity="CRITICAL")  # worse: at once
    assert incidents.flush(store, st) == 1 and len(sent) == 2


def test_lone_medium_stays_quiet_and_lone_high_is_sent(store, settings, monkeypatch):
    st, sent = _setup(store, settings, monkeypatch)
    _record(store, st, severity="MEDIUM")
    _due(store)
    assert incidents.flush(store, st) == 0
    _record(store, st, severity="MEDIUM", category="http")  # a second kind of alert from the same IP
    _due(store)
    assert incidents.flush(store, st) == 1
    _record(store, st, entity="", title="Disk problem")
    _due(store)
    assert incidents.flush(store, st) == 1 and sent[-1][0]["title"] == "Disk problem"


def test_failed_send_is_tried_again(store, settings, monkeypatch):
    st, _sent = _setup(store, settings, monkeypatch)
    monkeypatch.setattr(notify, "deliver", lambda *a: {"teams": False})
    _record(store, st)
    _due(store)
    assert incidents.flush(store, st) == 0
    assert store.scalar("SELECT count(*) FROM incidents WHERE due_at IS NOT NULL AND sent_at IS NULL") == 1


def test_excluded_and_invalid_addresses_are_not_grouped():
    st = Settings(notify_group_exclude="10.20.0.0/16")
    assert incidents.group_ip(st, IP) == "" and incidents.group_ip(st, "192.0.2.7") == "192.0.2.7"
    assert incidents.group_ip(Settings(), "file:/etc/passwd") == ""
    assert all_ips("from 10.0.0.1 to 10.0.0.1 via 127.0.0.1 v 999.1.1.1 10.0.0.2") == ["10.0.0.1", "10.0.0.2"]


def test_ip_summary_details_and_export(store, settings):
    _agents(store)
    lines = [("a1", "Failed password for root from 10.20.3.15 port 1 ssh2"), ("a2", "Accepted password for root from 10.20.3.15 port 2 ssh2"),
             ("a2", "Failed password for root from 10.20.3.150 port 2 ssh2")]
    for i, (agent, raw) in enumerate(lines):
        store.execute("INSERT INTO events(agent_id, ts, seq, source, category, raw) VALUES (%s, %s, %s, 'sshd', 'auth', %s)",
                      (agent, NOW - timedelta(minutes=i), i + 1, raw))
    store.set_meta("ip_backfill_next", str(store.scalar("SELECT max(id) FROM events")))
    assert ipforensics.backfill(store) == 0 and ipforensics.backfill(store) == 0  # the second run adds nothing
    found = ipforensics.summary(store, settings, IP)
    assert found["hits"] == 2 and {s["host"] for s in found["servers"]} == {"vm-1", "vm-2"}
    detail = ipforensics.details(store, found)
    assert len(detail["lines"]) == 2 and sum(r["ok"] for r in detail["logins"]) == 1
    assert reporting.build_ip_report("pdf", found, detail, 0, "id").startswith(b"%PDF")
    assert reporting.build_ip_report("xlsx", found, detail, 7, "en").startswith(b"PK")


def test_attack_story_cards_and_page(store, settings, monkeypatch):
    st, sent = _setup(store, settings, monkeypatch)
    lines = [(30 - i, IP, f"sshd[1]: Failed password for root from {IP} port {i} ssh2") for i in range(12)]
    lines += [(10, IP, f"sshd[2]: Accepted password for deploy from {IP} port 9 ssh2"),
              (8, "", "sudo: deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/useradd backup2"),
              (8, "", "useradd[3]: new user: name=backup2, UID=1002, GID=1002")]
    for seq, (ago, entity, raw) in enumerate(lines, 1):
        store.execute("INSERT INTO events(agent_id, ts, seq, source, category, entity_id, raw) VALUES ('a1', %s, %s, 'sshd', 'auth', %s, %s)",
                      (NOW - timedelta(minutes=ago), seq, entity, raw))
    _record(store, st)
    _due(store)
    assert incidents.flush(store, st) == 1
    new = sent[0][0]
    assert new["title"] == "vm-1 was most likely broken into through the account deploy" and new["severity"] == "CRITICAL"
    assert [lit for _label, _value, lit in new["incident"]["stages"]] == [True, True, True, True, False]
    url = f"/incidents/{new['incident_id']}"
    card = json.dumps(notify.build_teams_card(new, "vm-1", replace(st, dashboard_url="http://kestrel.example")))
    assert "Open incident" in card and url in card and "Do this first" in card
    body = notify.build_teams_card(new, "vm-1", st)["attachments"][0]["content"]["body"]
    assert "ColumnSet" not in {b["type"] for b in body} and "Data going out: not seen" in str(body)
    assert "12 failed logins" in str(next(b for b in body if b.get("id") == "details"))  # timeline is folded

    _record(store, st, agent="a2")  # reaches another server: a short update
    _due(store)
    assert incidents.flush(store, st) == 1
    assert sent[1][0]["incident"]["card"] == "update" and "vm-2" in sent[1][0]["description"]

    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')", (security.hash_password("CorrectHorse12+"),))
    client = TestClient(create_app(settings, store), follow_redirects=False)
    pre = re.search(r'name="precsrf" value="([^"]+)"', client.get("/login").text).group(1)
    client.post("/login", data={"username": "admin", "password": "CorrectHorse12+", "precsrf": pre})
    page = client.get(url)
    assert page.status_code == 200
    for needle in ("most likely broken into", "How far it got", "New account backup2", "Block IP on 2 servers", "Nobody is on this yet"):
        assert needle in page.text, needle
    assert url in client.get("/alerts").text and client.get("/incidents/999999").status_code == 404
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    assert client.post(url + "/action", data={"csrf": csrf, "action": "take"}).status_code == 303
    assert url not in client.get("/alerts").text and url in client.get("/alerts?view=working").text
    assert client.post(url + "/action", data={"csrf": csrf, "action": "block"}).status_code == 303

    assert incidents.act(store, new["incident_id"], "resolve", "admin", "blocked it")
    incidents.send_closed(store, st, new["incident_id"])
    assert sent[2][0]["incident"]["card"] == "closed" and "blocked it" in sent[2][0]["description"]
    assert url in client.get("/alerts?view=done").text
    client.cookies.set("alfleet_lang", "id")
    assert "kemungkinan besar udah jebol lewat akun deploy" in client.get(url).text


def test_a_known_or_unchecked_address_is_not_called_a_break_in():
    login = {"agent": "a1", "user": "deploy"}
    facts = {"logins": [login], "fails": [{"n": 50}], "access": [], "ioc": False, "seen": [], "checked": True}
    assert story.likely(facts)
    assert not story.likely({**facts, "seen": ["a1"]}) and not story.likely({**facts, "checked": False})
