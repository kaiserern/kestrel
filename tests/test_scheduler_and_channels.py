"""Scheduled jobs, e-mail channel and the sidecar worker pool."""
from __future__ import annotations

import smtplib
from datetime import datetime, timedelta

from alderson_fleet.config import Settings
from alderson_fleet.manager import notify, scheduler
from alderson_fleet.manager.scoring import Sidecar


# ------------------------------------------------------------------ e-mail channel
def test_email_format_and_send(monkeypatch):
    st = Settings(
        smtp_host="smtp.example.internal", smtp_port=587, smtp_user="fleet@example.internal",
        smtp_password="pw", smtp_to=["ops@example.internal"], dashboard_url="https://fleet.example.internal",
    )
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            sent["server"] = (host, port)

        def starttls(self):
            sent["tls"] = True

        def login(self, user, password):
            sent["login"] = (user, password)

        def send_message(self, msg):
            sent["subject"] = msg["Subject"]
            sent["to"] = msg["To"]
            sent["body"] = msg.get_content()

        def quit(self):
            sent["quit"] = True

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    alert = {
        "id": 1, "ts": None, "severity": "HIGH", "category": "auth",
        "title": "Root signed in over SSH from 198.51.100.7", "entity_id": "198.51.100.7",
        "agent_id": "vm-office-01-abc", "case_id": 3,
    }
    subject, body = notify.format_alert_email(alert, "vm-office-01", st)
    assert subject.startswith("[HostKestrel] High · Root signed in over SSH")
    assert "vm-office-01" in subject
    assert "HIGH ALERT · Root signed in over SSH from 198.51.100.7 on vm-office-01" in body
    assert "What happened:" in body or "What to check:" in body
    assert "https://fleet.example.internal/alerts/1" in body
    assert notify.post_email(st, subject, body) is True
    assert sent["server"] == ("smtp.example.internal", 587) and sent["tls"] is True
    assert sent["login"] == ("fleet@example.internal", "pw")
    assert sent["to"] == "ops@example.internal"
    assert "vm-office-01" in sent["subject"] and sent["quit"] is True


def test_email_skipped_when_not_configured():
    st = Settings()
    assert notify.email_ready(st) is False
    assert notify.post_email(st, "x", "y") is False
    out = notify.notify_alert(st, {"severity": "HIGH", "title": "t"}, "host")
    assert out["email"] is False


def test_notify_alert_includes_email_channel(monkeypatch):
    st = Settings(smtp_host="smtp.example.internal", smtp_to=["ops@example.internal"])
    monkeypatch.setattr(notify, "post_email", lambda settings, subject, body: True)
    out = notify.notify_alert(st, {"severity": "CRITICAL", "title": "t", "agent_id": "a"}, "host")
    assert out["email"] is True


# ------------------------------------------------------------------ scheduler
def test_schedule_due_and_run(store, settings):
    cfg = scheduler.save_schedule(
        store, digest_enabled=True, digest_time="07:30", retention_enabled=False,
        retention_time="03:00", actor="tester",
    )
    assert cfg["digest_time"] == "07:30"
    # run_job stamps the day from the real clock, so the fixture has to sit on today's date
    today = datetime.now().replace(second=0, microsecond=0)
    morning = today.replace(hour=8, minute=0)
    assert scheduler.due_jobs(store, settings, morning) == ["digest"]
    assert scheduler.due_jobs(store, settings, today.replace(hour=7, minute=0)) == []
    # once a day
    scheduler.run_job(store, settings, "digest")
    assert scheduler.due_jobs(store, settings, today.replace(hour=23, minute=59)) == []
    # next day it is due again
    assert scheduler.due_jobs(store, settings, (today + timedelta(days=1)).replace(hour=8, minute=0)) == ["digest"]


def test_schedule_rejects_bad_time_and_saves_meta(store, settings):
    try:
        scheduler.save_schedule(store, digest_enabled=True, digest_time="25:99", retention_enabled=True,
                                retention_time="03:00")
    except ValueError as exc:
        assert "HH:MM" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")
    scheduler.save_schedule(store, digest_enabled=True, digest_time="9:5", retention_enabled=True,
                            retention_time="03:00")
    assert store.get_meta("sched_digest_time") == "09:05"


# ------------------------------------------------------------------ sidecar pool
def test_sidecar_round_robin_and_parallel_order():
    pool = Sidecar(urls=["http://a", "http://b", "http://c"], parallel_min_events=4)
    seen: list[str] = []

    def fake_post(base, items):
        seen.append(base)
        return [{"raw": it["raw"], "url": base} for it in items]

    pool._post_with_failover = fake_post  # type: ignore[method-assign]
    single = [pool.score_batch([{"raw": "x"}])[0]["url"] for _ in range(3)]
    assert single == ["http://a", "http://b", "http://c"]
    seen.clear()
    items = [{"raw": str(i)} for i in range(8)]
    out = pool.score_batch(items)
    assert [d["raw"] for d in out] == [str(i) for i in range(8)]
    assert sorted(seen) == ["http://a", "http://b", "http://c"]


def test_sidecar_sends_small_pieces_and_leaves_a_failing_worker():
    pool = Sidecar(urls=["http://a", "http://b"], parallel_min_events=1000)
    sizes: list[tuple[str, int]] = []

    def fake_post(base, items):
        sizes.append((base, len(items)))
        if base == "http://a":
            raise OSError("down")
        return [{"raw": it["raw"]} for it in items]

    pool._post = fake_post  # type: ignore[method-assign]
    out = pool.score_batch([{"raw": str(i)} for i in range(70)])
    assert [d["raw"] for d in out] == [str(i) for i in range(70)]
    assert sizes == [("http://a", 32), ("http://b", 32), ("http://b", 32), ("http://b", 6)]


def test_sidecar_health_aggregates(monkeypatch):
    pool = Sidecar(urls=["http://a", "http://b"])

    def fake_urlopen(url, timeout=3):
        class R:
            def __init__(self, payload): self.payload = payload
            def read(self): return self.payload
            def __enter__(self): return self
            def __exit__(self, *a): return False
        import json as _json
        if url.startswith("http://a"):
            return R(_json.dumps({"status": "ok", "avg_events_per_sec": 8.5, "p50_latency_ms": 60,
                                  "p99_latency_ms": 400, "total_events_scored": 100}).encode())
        return R(_json.dumps({"status": "ok", "avg_events_per_sec": 9.5, "p50_latency_ms": 55,
                              "p99_latency_ms": 380, "total_events_scored": 200}).encode())

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    h = pool.health()
    assert h["status"] == "ok" and h["worker_count"] == 2 and h["worker_ok"] == 2
    assert h["total_events_scored"] == 300
    assert h["avg_events_per_sec"] == 18.0
    assert h["p99_latency_ms"] == 400


def test_failing_job_does_not_stop_the_others(store, settings, monkeypatch):
    def boom(*_):
        raise RuntimeError("down")

    monkeypatch.setattr(scheduler.incidents, "flush", boom)
    monkeypatch.setattr(scheduler, "due_jobs", lambda *_: ["digest", "retention"])
    monkeypatch.setattr(scheduler, "run_job", lambda s, c, job: boom() if job == "digest" else {})
    assert scheduler.tick(store, settings, "node-a") == ["retention"]


def test_disk_warning_is_sent_once_per_level(store, settings, monkeypatch):
    from collections import namedtuple

    from alderson_fleet.manager import maintenance
    usage = namedtuple("usage", "total used free")
    sent = []
    monkeypatch.setattr(notify, "notify_digest", lambda st, text: sent.append(text) or {"teams": True})
    for used, level, messages in ((50, 0, 0), (81, 80, 1), (82, 80, 1), (91, 90, 2), (87, 90, 2), (70, 0, 2), (80, 80, 3)):
        monkeypatch.setattr(maintenance.shutil, "disk_usage", lambda _, u=used: usage(100, u, 100 - u))
        assert maintenance.check_disk(store, settings) == level and len(sent) == messages, used
