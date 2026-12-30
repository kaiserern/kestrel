"""One check per fixed audit finding."""
import gzip
import os
import re
import stat

import pytest
from fastapi.testclient import TestClient

from alderson_fleet.agent import fim
from alderson_fleet.agent.config import AgentConfig
from alderson_fleet.agent.spool import Spool
from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import maintenance, reporting, reports, security

PASSWORD = "CorrectHorse12+"


@pytest.fixture()
def client(store, settings):
    from alderson_fleet.manager.app import create_app  # needs the migrated schema

    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    return TestClient(create_app(settings, store), follow_redirects=False)


def _login(client, password=PASSWORD):
    pre = re.search(r'name="precsrf" value="([^"]+)"', client.get("/login").text).group(1)
    return client.post("/login", data={"username": "admin", "password": password, "precsrf": pre})


def _csrf(store):
    return store.scalar("SELECT csrf_token FROM sessions ORDER BY created_at DESC LIMIT 1")


def _agent(store, settings):
    token = agent_svc.create_enroll_token(store, created_by="t")["token"]
    return agent_svc.enroll(store, {"token": token, "host": "vm-audit"}, settings)


def test_login_is_throttled_per_ip(client):
    for _ in range(security.LOGIN_MAX_FAILURES):
        assert _login(client, "wrong-password-1").headers["location"] == "/login?e=1"
    assert _login(client).headers["location"] == "/login?e=1"  # right password, too many failures


def test_enroll_token_never_in_a_url(client, store):
    assert _login(client).headers["location"] == "/fleet"
    r = client.post("/settings/token", data={"csrf": _csrf(store), "group": "default", "ttl_hours": "2"})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert "--enroll-token" in r.text and "location" not in r.headers


def test_readyz_details_hidden_behind_the_proxy(client):
    assert set(client.get("/readyz", headers={"X-Forwarded-For": "203.0.113.9"}).json()) == {"status", "db"}
    assert len(client.get("/readyz").json()) > 2


def test_ingest_rejects_gzip_bomb_and_garbage(client, store, settings):
    agent = _agent(store, settings)
    secret = next(v for k, v in agent.items() if "secret" in k)
    headers = {"X-Agent-Id": agent["agent_id"], "X-Agent-Secret": secret, "Content-Encoding": "gzip"}
    for body, status in ((gzip.compress(b" " * (64 * 1024 * 1024)), 413), (b"not gzip", 400), (gzip.compress(b"[]"), 400)):
        assert client.post("/v1/ingest", headers=headers, content=body).status_code == status


def test_false_positive_counts_once_and_comes_back(client, store, settings):
    aid = _agent(store, settings)["agent_id"]
    case = store.insert("INSERT INTO cases(title, severity, alert_count) VALUES ('c', 'HIGH', 2)", ())["id"]
    alert = store.insert("INSERT INTO alerts(agent_id, severity, category, title, status, case_id) "
                         "VALUES (%s, 'HIGH', 'auth', 'a', 'new', %s)", (aid, case))["id"]
    _login(client)
    seen = []
    for action in ("false_positive", "false_positive", "reopen"):
        client.post(f"/alerts/{alert}/action", data={"action": action, "csrf": _csrf(store)})
        seen.append(store.scalar("SELECT alert_count FROM cases WHERE id = %s", (case,)))
    assert seen == [1, 1, 2]


def test_stuck_scan_is_redelivered_but_a_block_is_not(store, settings):
    aid = _agent(store, settings)["agent_id"]
    scan = agent_svc.create_task(store, aid, "sca_scan", {})
    agent_svc.create_task(store, aid, "active_response", {})
    assert len(agent_svc.pending_tasks(store, aid)) == 2
    assert agent_svc.pending_tasks(store, aid) == []
    store.execute("UPDATE agent_tasks SET delivered_at = now() - interval '3 hours'")
    again = agent_svc.pending_tasks(store, aid)
    assert [t["type"] for t in again] == ["sca_scan"], scan


def test_baseline_slices_and_uninstalled_packages(store, settings):
    aid = _agent(store, settings)["agent_id"]

    def push(paths, after="", upto=""):
        reports.report_fim_baseline(store, settings, aid, {
            "files": [{"path": p, "sha256": "x", "size": 1, "mode": "0644"} for p in paths],
            "replace": True, "after": after, "upto": upto})
        return [r["path"] for r in store.query('SELECT path FROM fim_baseline ORDER BY path COLLATE "C"')]

    assert push(["/a", "/b"], "", "/b") == ["/a", "/b"]
    assert push(["/c", "/d"], "/b", "") == ["/a", "/b", "/c", "/d"]  # second chunk keeps the first
    assert push(["/a"], "", "/b") == ["/a", "/c", "/d"]  # /b was deleted on the host

    reports.report_inventory(store, aid, {"packages": [{"name": "old"}, {"name": "kept"}]})
    reports.report_inventory(store, aid, {"packages": [{"name": "kept"}]})
    assert [r["name"] for r in store.query("SELECT name FROM inventory")] == ["kept"]


def test_csv_formula_is_neutralised():
    assert b"'=cmd()" in reporting._csv_bytes([{"host": "=cmd()"}], [("host", "Server")])


def test_db_password_stays_off_the_command_line():
    dsn, env = maintenance._cli_dsn("postgresql://u:s%40cret@127.0.0.1:5432/db")
    assert "cret" not in dsn and env["PGPASSWORD"] == "s@cret"


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_agent_config_is_private(tmp_path):
    path = tmp_path / "agent.json"
    AgentConfig(manager_url="http://m", agent_id="a", secret="s").save(str(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="needs inotify")
def test_fim_sees_big_files_and_files_in_new_directories(tmp_path):
    base = tmp_path / "w"
    base.mkdir()
    spool = Spool(str(tmp_path / "s.db"))
    big = base / "big"
    big.write_bytes(b"x" * 100)
    _, changes = fim.full_scan(spool, [str(base)], [], 10)
    assert changes == []  # an upgrade does not alert on files the old version skipped
    big.write_bytes(b"x" * 200)
    _, changes = fim.full_scan(spool, [str(base)], [], 10)
    assert [c["change"] for c in changes] == ["modified"]

    watcher = fim.InotifyWatcher([str(base)], [])
    (base / "new" / "deep").mkdir(parents=True)
    (base / "new" / "deep" / "f").write_text("1")
    touched = watcher.drain(1.0) + watcher.drain(0.2)
    assert str(base / "new" / "deep" / "f") in touched
