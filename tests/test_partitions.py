"""Daily partitions of events, the hourly counter and the batched correlation."""
from datetime import datetime, time, timedelta, timezone

from alderson_fleet.manager import maintenance
from alderson_fleet.manager.correlation import correlate
from alderson_fleet.manager.ingest import ingest_events

def test_daily_partitions(store):
    day = max(maintenance._partitions(store).values())  # the first day without a partition
    ts = datetime.combine(day, time(1), timezone.utc)
    store.execute("INSERT INTO events(agent_id, ts, seq, raw) VALUES ('p-1', %s, 1, 'early')", (ts,))
    assert store.scalar("SELECT count(*) FROM events_default") == 1

    made = maintenance.ensure_partitions(store, today=day)
    assert made[0] == f"events_day_{day:%Y%m%d}" and len(made) == maintenance.DAYS_AHEAD + 1
    assert maintenance.ensure_partitions(store, today=day) == []
    assert store.scalar("SELECT count(*) FROM events_default") == 0
    assert store.scalar(f"SELECT raw FROM {made[0]}") == "early"

    after = day + timedelta(days=1)
    assert maintenance.drop_days(store, day, None) == 0  # that day has not ended yet
    assert maintenance.drop_days(store, after, "0") == 0  # not archived: kept
    assert store.scalar("SELECT count(*) FROM events") == 1
    assert maintenance.drop_days(store, after, None) == 1
    assert store.scalar("SELECT count(*) FROM events") == 0
    assert made[0] not in maintenance._partitions(store) and made[1] in maintenance._partitions(store)

def _login(seq, ts, text):
    return {"seq": seq, "ts": ts, "source": "file:/var/log/secure", "kind": "file",
            "raw": f"sshd[1]: {text} from 203.0.113.7 port 22 ssh2"}

def test_one_batch_counts_and_correlates(store, settings, fake_sidecar):
    now = datetime.now(timezone.utc).timestamp()
    batch = [_login(i + 1, now - 300 + i, "Failed password for admin") for i in range(6)]
    batch += [_login(7 + i, now - 100 + i, "Accepted password for admin") for i in range(3)]
    for _ in range(2):  # the second time everything is a duplicate
        ingest_events(store, settings, fake_sidecar(), "p-1", batch)
    assert store.scalar("SELECT count(*) FROM events") == 9
    assert maintenance.events_24h(store) == 9
    rows = store.query("SELECT agent_id, ts, category, entity_id, raw FROM events")
    found = correlate(store, "p-1", rows)
    assert [a["rule"] for a in found] == ["auth_brute_then_success"]  # three logins, one alert
    assert found[0]["description"].startswith("6 failed")
    assert correlate(store, "p-2", rows) == []
