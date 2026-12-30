"""Log archive: every event ends up in it once, damage is noticed, a day can be loaded back."""
import json
import shutil
import time
from dataclasses import replace
from pathlib import Path

import psycopg
import pytest

from alderson_fleet.manager import ai_tools, archive
from alderson_fleet.manager.maintenance import run_retention

BIN = Path(__file__).resolve().parent.parent / "alderson-logs/target/release/alderson-logs"
BIN = str(BIN) if BIN.exists() else shutil.which("alderson-logs")
pytestmark = pytest.mark.skipif(not BIN, reason="alderson-logs is not built")


@pytest.fixture()
def cfg(settings, tmp_path):
    return replace(settings, archive_dir=str(tmp_path / "archive"), archive_binary=BIN)


def add(store, n, agent="web-1", age="1 day", raw='tab\t"quote" back\\slash\nline é'):
    store.execute("INSERT INTO events(agent_id, ts, raw) SELECT %s, date_trunc('day', now(), 'UTC') - %s::interval "
                  "+ g * interval '1 second', %s::text || g FROM generate_series(1, %s) g", (agent, age, raw, n))


def archive_all(store, cfg):
    archive.run_once(store, cfg, force=True)  # notes the highest id
    return archive.run_once(store, cfg, force=True)


def test_every_event_once_and_restore(store, cfg, monkeypatch):
    monkeypatch.setattr(archive, "BATCH", 7)
    add(store, 20)
    add(store, 5, agent="db/2", age="3 days")
    assert archive_all(store, cfg) == 25
    assert archive_all(store, cfg) == 0
    assert archive.verify(store, cfg)["ok"]

    # a crash after the write but before the cursor was saved: same batch again, stored once
    store.set_meta("archive_cursor", "21")
    assert archive_all(store, cfg) == 0
    assert archive.verify(store, cfg)["rows"] == 25

    day = store.scalar("SELECT to_char(min(ts) AT TIME ZONE 'UTC', 'YYYY-MM-DD') FROM events WHERE agent_id = 'web-1'")
    assert archive.restore(cfg, day) == 20
    assert store.scalar("SELECT count(*) FROM (SELECT * FROM events WHERE agent_id = 'web-1' "
                        "EXCEPT SELECT * FROM events_restored) x") == 0
    store.execute("DROP TABLE events_restored")


def test_open_transaction_is_waited_for(store, cfg):
    with psycopg.connect(cfg.dsn) as slow:
        slow.execute("INSERT INTO events(agent_id, ts, raw) VALUES ('web-1', now() - interval '1 day', 'slow')")
        add(store, 3)
        assert archive_all(store, cfg) == 0  # the lower id is not visible yet
        slow.commit()
    assert archive.run_once(store, cfg, force=True) == 4


def test_damage_is_reported_and_retention_waits(store, cfg):
    add(store, 4, age="40 days")
    archive.run_once(store, cfg, force=True)
    store.set_meta("archive_cursor", "2")
    assert run_retention(store, cfg)["events"] == 2  # ids 3 and 4 are not archived yet
    store.set_meta("archive_cursor", "0")
    assert archive.run_once(store, cfg, force=True) == 2
    path = next(Path(cfg.archive_dir).rglob("*.alog"))
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 1
    path.write_bytes(data)
    result = archive.verify(store, cfg)
    assert not result["ok"] and len(result["bad"]) == 1 and json.dumps(result)

def test_search_reads_archive_and_newest_events(store, cfg):
    now = int(time.time())
    add(store, 3, age="2 days", raw="Failed password from 10.0.0.1 port ")
    archive_all(store, cfg)
    store.execute("INSERT INTO events(agent_id, ts, category, raw) VALUES ('db-1', now(), 'auth', 'login 10.0.0.1 ok'), "
                  "('db-1', now(), 'auth', 'login 10.0.0.15 TOKEN=abc123')")

    def find(text, **kw):
        return archive.search(store, cfg, text, now - 5 * 86400, now + 60, **kw)

    found = find("10.0.0.1")
    assert [r["agent_id"] for r in found["rows"]] == ["db-1", "web-1", "web-1", "web-1"] and not found["next"]
    assert len(find("10.0.0.1*")["rows"]) == 5
    assert len(find('"FAILED password" 10.0.0.1', agents=["web-1"])["rows"]) == 3
    assert len(find("", category="auth")["rows"]) == 2
    first = find("10.0.0.1", limit=3)
    rest = find("10.0.0.1", limit=3, before=tuple(first["next"]))
    assert [r["id"] for r in first["rows"] + rest["rows"]] == [r["id"] for r in found["rows"]]
    # an event that is in both places counts once
    store.set_meta("archive_cursor", "0")
    assert len(find("10.0.0.1")["rows"]) == 4

    out = ai_tools.run(store, {"tool": "log_archive", "args": {"target": "10.0.0.1", "hours": 100}}, cfg)
    assert len(out["rows"]) == 4 and "log_archive" in ai_tools.describe(cfg)
    assert "abc123" not in json.dumps(ai_tools.run(store, {"tool": "log_archive", "args": {"text": "10.0.0.15"}}, cfg))

def test_search_terms():
    assert archive.parse_terms('ssh "Failed  password" pass* * "') == ["ssh", "Failed password", "pass*"]
