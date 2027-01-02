import json

from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager.ingest import ingest_events


def _agent(store, settings, host="vm-office-10"):
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    return agent_svc.enroll(store, {"token": tok["token"], "host": host, "site": "office"}, settings)["agent_id"]


def _events(n, base_ts=1_800_000_000):
    return [
        {
            "seq": i + 1,
            "ts": base_ts + i,
            "source": "file:/var/log/secure",
            "raw": f"sshd[12]: Failed password for invalid user admin from 203.0.113.{i} port 22 ssh2",
            "kind": "file",
        }
        for i in range(n)
    ]


def test_ingest_stores_scores_and_is_idempotent(store, settings, fake_sidecar):
    aid = _agent(store, settings)
    sidecar = fake_sidecar(tiers=["incident_page"] + ["allow"] * 9)
    out = ingest_events(store, settings, sidecar, aid, _events(10))
    assert out["accepted"] == 10 and out["dup"] == 0 and out["max_seq"] == 10
    assert sidecar.calls == 1
    rows = store.query("SELECT category, tier, alert_eligible FROM events WHERE agent_id = %s ORDER BY seq", (aid,))
    assert len(rows) == 10
    assert rows[0]["category"] == "auth" and rows[0]["tier"] == "incident_page" and rows[0]["alert_eligible"]
    assert rows[1]["tier"] == "allow"

    alerts = store.query("SELECT tier, severity, title, case_id FROM alerts WHERE agent_id = %s", (aid,))
    assert len(alerts) == 1
    assert alerts[0]["tier"] == "incident_page" and alerts[0]["case_id"]

    # replay the same batch: everything is a duplicate, nothing new is scored
    calls_before = sidecar.calls
    out2 = ingest_events(store, settings, sidecar, aid, _events(10))
    assert out2["accepted"] == 0 and out2["dup"] == 10
    assert sidecar.calls == calls_before
    assert len(store.query("SELECT id FROM alerts")) == 1


def test_failed_alert_write_is_retried_not_lost(store, settings, fake_sidecar, monkeypatch):
    import pytest

    from alderson_fleet.manager import ingest

    aid = _agent(store, settings)
    real = ingest.create_alert

    def boom(*args):
        raise RuntimeError("database down")

    monkeypatch.setattr(ingest, "create_alert", boom)
    with pytest.raises(RuntimeError):
        ingest_events(store, settings, fake_sidecar(tiers=["incident_page"]), aid, _events(1))
    assert store.scalar("SELECT count(*) FROM events") == 0
    monkeypatch.setattr(ingest, "create_alert", real)
    assert ingest_events(store, settings, fake_sidecar(tiers=["incident_page"]), aid, _events(1))["alerts"] >= 1


def test_sidecar_failure_keeps_events_unscored(store, settings, fake_sidecar):
    aid = _agent(store, settings)
    sidecar = fake_sidecar(fail=True)
    out = ingest_events(store, settings, sidecar, aid, _events(4))
    assert out["accepted"] == 4 and out["unscored"] == 4 and out["alerts"] == 0
    rows = store.query("SELECT tier FROM events WHERE agent_id = %s", (aid,))
    assert {r["tier"] for r in rows} == {"unscored"}
    assert store.get_meta("sidecar_last_error")


def test_alert_cooldown_and_rate_cap(store, settings, fake_sidecar):
    aid = _agent(store, settings)
    sidecar = fake_sidecar(tiers=["incident_page"] * 20)
    out = ingest_events(store, settings, sidecar, aid, _events(3))
    assert out["alerts"] == 3  # three different source IPs -> three alerts

    # same template + same entity again inside the cooldown window: suppressed
    repeat = [
        {"seq": 100 + i, "ts": 1_800_000_200 + i, "source": "file:/var/log/secure", "kind": "file",
         "raw": _events(1)[0]["raw"]}
        for i in range(3)
    ]
    out = ingest_events(store, settings, sidecar, aid, repeat)
    assert out["alerts"] == 0
    assert int(store.scalar("SELECT coalesce(sum(suppressed),0) FROM alert_state WHERE dedupe_key LIKE %s", ("%" + aid + "%",))) >= 3

    # per-agent per-minute cap: fill the cap, the next distinct alert is dropped
    for i in range(settings.max_alerts_per_min):
        store.execute(
            "INSERT INTO alerts(agent_id, tier, severity, category, dedupe_key, title) VALUES (%s, 'incident_page', 'HIGH', 'auth', %s, %s)",
            (aid, f"k{i}", f"other alert {i}"),
        )
    out = ingest_events(store, settings, sidecar, aid, [{
        "seq": 999, "ts": 1_800_000_500, "source": "journald:sshd",
        "raw": "sshd[1]: Accepted publickey for root from 198.51.100.5 port 22 ssh2", "kind": "journald",
    }])
    assert out["alerts"] == 0


def test_correlation_brute_force_then_success(store, settings, fake_sidecar):
    aid = _agent(store, settings)
    ts = 1_800_000_000
    failures = [{
        "seq": i + 1, "ts": ts + i * 10, "source": "file:/var/log/secure", "kind": "file",
        "raw": "sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2",
    } for i in range(6)]
    sidecar = fake_sidecar(tiers=["allow"] * 6)
    ingest_events(store, settings, sidecar, aid, failures)
    success = [{
        "seq": 7, "ts": ts + 120, "source": "file:/var/log/secure", "kind": "file",
        "raw": "sshd[1]: Accepted password for admin from 203.0.113.7 port 22 ssh2",
    }]
    ingest_events(store, settings, sidecar, aid, success)
    rows = store.query("SELECT category, title FROM alerts WHERE agent_id = %s", (aid,))
    assert any(r["category"] == "correlation" for r in rows)
    assert any("Brute force" in r["title"] for r in rows)


def test_alert_description_and_redaction(store, settings, fake_sidecar):
    aid = _agent(store, settings)
    sidecar = fake_sidecar(tiers=["auto_block"])
    ev = [{
        "seq": 1, "ts": 1_800_000_000, "source": "journald:sshd", "kind": "journald",
        "raw": "GET /search?q=1 UNION SELECT password=SuperSecret123 HTTP/1.1",
    }]
    ingest_events(store, settings, sidecar, aid, ev)
    row = store.query_one("SELECT raw, severity, tier FROM alerts")
    assert row["severity"] == "CRITICAL" and row["tier"] == "auto_block"
    assert "SuperSecret123" not in row["raw"] or "redacted" in row["raw"]


def test_create_alert_does_not_block_on_the_global_alert_lock(store, settings):
    """Alert creation must not serialise the whole fleet behind one advisory lock."""
    import threading

    import psycopg

    from alderson_fleet.manager import alerts as alert_svc

    aid = _agent(store, settings)
    dsn = store.dsn
    holder = psycopg.connect(dsn, autocommit=True)
    holder.execute("SELECT pg_advisory_lock(hashtext('alderson_fleet_alerts'))")
    result = []
    try:
        def run():
            result.append(alert_svc.create_alert(store, settings, {
                "agent_id": aid, "tier": "incident_page", "severity": "HIGH", "category": "auth",
                "entity_id": "user:root", "title": "Alert while the global lock is held",
                "dedupe_key": f"{aid}|auth|tpl|user:root", "raw": "x",
            }))
        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(3)
    finally:
        holder.execute("SELECT pg_advisory_unlock(hashtext('alderson_fleet_alerts'))")
        holder.close()
    assert result and result[0], "create_alert blocked on the global alert lock"


def test_sidecar_ok_meta_is_throttled_per_request(store, settings, fake_sidecar):
    aid = _agent(store, settings)
    sidecar = fake_sidecar(tiers=["allow"] * 4)
    ingest_events(store, settings, sidecar, aid, _events(1))
    first = store.get_meta("sidecar_last_ok_ts")
    ingest_events(store, settings, sidecar, aid, [{
        "seq": 2, "ts": 1_800_000_100, "source": "file:/var/log/secure", "kind": "file",
        "raw": "sshd[12]: Accepted publickey for ops from 203.0.113.9 port 22 ssh2",
    }])
    assert store.get_meta("sidecar_last_ok_ts") == first


def test_critical_bypasses_cap_and_capped_alert_starts_no_cooldown(store, settings):
    from alderson_fleet.manager.alerts import create_alert
    aid = _agent(store, settings, host="vm-office-13")
    for i in range(settings.max_alerts_per_min):
        store.execute(
            "INSERT INTO alerts(agent_id, tier, severity, category, dedupe_key, title) "
            "VALUES (%s, 'incident_page', 'HIGH', 'auth', %s, %s)",
            (aid, f"crit{i}", f"filler {i}"),
        )
    base = {"agent_id": aid, "category": "auth", "entity_id": "203.0.113.50", "title": "x"}
    high = {**base, "severity": "HIGH", "dedupe_key": f"{aid}|high"}
    assert create_alert(store, settings, {**base, "severity": "CRITICAL", "dedupe_key": f"{aid}|crit"})
    assert create_alert(store, settings, high) is None
    store.execute("UPDATE alerts SET created_at = now() - interval '2 minutes' WHERE agent_id = %s", (aid,))
    assert create_alert(store, settings, high)

def test_rate_cap_is_per_agent_not_fleet_wide(store, settings, fake_sidecar):
    """One noisy host must not starve every other host's alerts."""
    noisy = _agent(store, settings, host="vm-office-11")
    other = _agent(store, settings, host="vm-office-12")
    for i in range(settings.max_alerts_per_min):
        store.execute(
            "INSERT INTO alerts(agent_id, tier, severity, category, dedupe_key, title) "
            "VALUES (%s, 'incident_page', 'HIGH', 'auth', %s, %s)",
            (noisy, f"cap{i}", f"filler {i}"),
        )
    sidecar = fake_sidecar(tiers=["incident_page"])
    out = ingest_events(store, settings, sidecar, other, _events(1))
    assert out["alerts"] >= 1, "the second agent was suppressed by the first agent's alert burst"


def test_medium_flood_does_not_hide_a_high_alert(store, settings):
    from alderson_fleet.manager.alerts import create_alert
    aid = _agent(store, settings, host="vm-office-14")
    for i in range(settings.max_alerts_per_min):
        store.execute("INSERT INTO alerts(agent_id, tier, severity, category, dedupe_key, title) "
                      "VALUES (%s, 'review', 'MEDIUM', 'auth', %s, 'filler')", (aid, f"m{i}"))
    base = {"agent_id": aid, "category": "auth", "entity_id": "203.0.113.51", "title": "x"}
    assert create_alert(store, settings, {**base, "severity": "MEDIUM", "dedupe_key": f"{aid}|m"}) is None
    assert create_alert(store, settings, {**base, "severity": "HIGH", "dedupe_key": f"{aid}|h"})

def test_routine_audit_commands_do_not_alert_and_titles_are_readable(store, settings, fake_sidecar):
    from alderson_fleet.i18n import translate_text
    from alderson_fleet.manager.alerts import title_for
    aid = _agent(store, settings)
    head = "type=EXECVE msg=audit(1800000000.008:{}): "
    runc = head.format(1) + 'argc=3 a0="runc" a1="--root" a2="/var/run/docker/runtime-runc/moby"'
    shell = head.format(2) + 'argc=3 a0="sh" a1="-c" a2=' + b"echo hello world".hex().upper()
    login = "type=USER_AUTH msg=audit(1800000000.1:3): pid=1 uid=0 msg='op=PAM acct=\"root\" exe=\"/usr/bin/su\" res=failed'"
    source = "file:/var/log/audit/audit.log"
    sidecar = fake_sidecar(tiers=["incident_page", "incident_page"])

    def send(*lines):
        return ingest_events(store, settings, sidecar, aid, [
            {"seq": seq, "ts": 1_800_000_000, "source": source, "raw": raw, "kind": "file"} for seq, raw in lines])

    path = 'type=PATH msg=audit(1800000000.008:1): item=0 name="/usr/bin/runc" nametype=NORMAL'
    assert send((1, runc), (2, shell), (4, path))["alerts"] == 0
    assert sidecar.calls == 0  # commands never reach the model
    send((3, login))
    assert sidecar.calls == 0  # nor do other audit records: nearly all were false alerts
    title = title_for({"raw": shell, "category": "audit"})
    assert title == "Command run: sh -c echo hello world"
    assert translate_text(title, "id") == "Perintah dijalankan: sh -c echo hello world"
    assert title_for({"raw": login, "category": "audit"}) == "System audit: user auth, acct root, exe /usr/bin/su, res failed"
