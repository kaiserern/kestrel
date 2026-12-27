"""Multi-manager (HA) coordination and the Wazuh-compatible API."""
from __future__ import annotations

from fastapi.testclient import TestClient

from alderson_fleet import __version__
from alderson_fleet.config import Settings
from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import cluster, scheduler, security, wazuh_api


def _settings(test_dsn: str, node_id: str) -> Settings:
    return Settings(dsn=test_dsn, sidecar_url="http://127.0.0.1:1", node_id=node_id, node_url="http://127.0.0.1:8199")


# ------------------------------------------------------------------ cluster registry
def test_node_registry_online_flag(store, test_dsn):
    a = cluster.register_node(store, _settings(test_dsn, "node-a"), "node-a")
    cluster.register_node(store, _settings(test_dsn, "node-b"), "node-b")
    assert a["node_id"] == "node-a"
    rows = {r["node_id"]: r for r in cluster.nodes(store)}
    assert set(rows) == {"node-a", "node-b"} and all(r["online"] for r in rows.values())
    assert rows["node-b"]["url"] == "http://127.0.0.1:8199"
    store.execute("UPDATE manager_nodes SET last_seen_at = now() - interval '10 minutes' WHERE node_id = 'node-b'")
    rows = {r["node_id"]: r for r in cluster.nodes(store)}
    assert rows["node-a"]["online"] is True and rows["node-b"]["online"] is False
    cluster.heartbeat(store, _settings(test_dsn, "node-b"), "node-b")
    assert {r["node_id"]: r for r in cluster.nodes(store)}["node-b"]["online"] is True
    # a heartbeat for an unknown node re-registers it
    cluster.heartbeat(store, _settings(test_dsn, "node-c"), "node-c")
    assert "node-c" in {r["node_id"] for r in cluster.nodes(store)}


def test_scheduler_lease_single_leader_and_takeover(store):
    assert cluster.acquire_scheduler_lease(store, "node-a") is True
    assert cluster.acquire_scheduler_lease(store, "node-b") is False
    assert cluster.scheduler_leader(store) == "node-a"
    # the holder renews without losing it
    assert cluster.acquire_scheduler_lease(store, "node-a") is True
    # expiry lets the standby take over
    store.execute("UPDATE cluster_lease SET expires_at = now() - interval '1 second'")
    assert cluster.scheduler_leader(store) is None
    assert cluster.acquire_scheduler_lease(store, "node-b") is True
    assert cluster.scheduler_leader(store) == "node-b"
    assert cluster.acquire_scheduler_lease(store, "node-a") is False
    cluster.release_scheduler_lease(store, "node-b")
    assert cluster.scheduler_leader(store) is None


def test_only_leader_runs_scheduled_jobs(store, settings, monkeypatch):
    scheduler.save_schedule(store, digest_enabled=True, digest_time="00:00", retention_enabled=False,
                            retention_time="03:00", actor="tester")
    ran: list[str] = []
    monkeypatch.setattr(scheduler, "run_job", lambda s, cfg, job: ran.append(job) or {"job": job})
    assert scheduler.tick(store, settings, "node-a") == ["digest"]
    assert scheduler.tick(store, settings, "node-b") == []
    assert ran == ["digest"]
    # after a day boundary the leader runs it again
    store.execute("DELETE FROM meta WHERE key = 'last_digest_day'")
    assert scheduler.tick(store, settings, "node-a") == ["digest"]
    assert ran == ["digest", "digest"]


# ------------------------------------------------------------------ Wazuh-compatible API
def _user(store, username="admin", role="admin", password="AdminPassword12+"):
    row = store.insert(
        "INSERT INTO users(username, password_hash, role) VALUES (%s, %s, %s)",
        (username, security.hash_password(password), role),
    )
    return row, password


def _client(store, settings) -> TestClient:
    return TestClient(wazuh_api.create_wazuh_app(settings, store))


def test_wazuh_auth_issues_jwt_and_rejects_bad_credentials(store, settings):
    _user(store)
    client = _client(store, settings)
    r = client.get("/")
    assert r.status_code == 200 and r.json()["data"]["compatibility"] == "wazuh-api-subset"
    # no token -> 401 envelope
    r = client.get("/agents")
    assert r.status_code == 401 and r.json()["error"] == 1
    r = client.post("/security/user/authenticate", auth=("admin", "wrong-password-1"))
    assert r.status_code == 401
    r = client.post("/security/user/authenticate", auth=("admin", "AdminPassword12+"))
    assert r.status_code == 200
    token = r.json()["data"]["token"]
    assert token.count(".") == 2
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/manager/info", headers=headers).status_code == 200
    # raw token mode
    raw = client.post("/security/user/authenticate?raw=true", auth=("admin", "AdminPassword12+"))
    assert raw.status_code == 200 and raw.text.count(".") == 2
    # a disabled user cannot authenticate
    store.execute("UPDATE users SET disabled = true WHERE username = 'admin'")
    assert client.post("/security/user/authenticate", auth=("admin", "AdminPassword12+")).status_code == 401


def test_jwt_expiry_and_tamper():
    secret = "s3cret"
    user = {"id": 1, "username": "admin", "role": "admin"}
    token = wazuh_api.issue_token(secret, user, ttl=-5)
    assert wazuh_api.verify_token(secret, token) is None  # already expired
    token = wazuh_api.issue_token(secret, user, ttl=60)
    assert wazuh_api.verify_token(secret, token)["sub"] == "admin"
    assert wazuh_api.verify_token(secret, token[:-2] + "xx") is None
    assert wazuh_api.verify_token("other-secret", token) is None


def test_wazuh_agents_groups_and_cluster(store, settings):
    _, pw = _user(store)
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    aid = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-office-01", "site": "office"}, settings)["agent_id"]
    tok2 = agent_svc.create_enroll_token(store, created_by="tester")
    aid2 = agent_svc.enroll(store, {"token": tok2["token"], "host": "vm-office-02", "site": "office"}, settings)["agent_id"]
    store.execute("UPDATE agents SET heartbeat = now(), last_seen_at = now(), os_family = 'ubuntu', os_version = '24.04' WHERE agent_id = %s", (aid,))
    store.execute("UPDATE agents SET heartbeat = now() - interval '1 hour' WHERE agent_id = %s", (aid2,))
    cluster.register_node(store, settings, "node-a")
    cluster.acquire_scheduler_lease(store, "node-a")
    cluster.register_node(store, settings, "node-b")

    client = _client(store, settings)
    headers = {"Authorization": f"Bearer {client.post('/security/user/authenticate', auth=('admin', pw)).json()['data']['token']}"}

    r = client.get("/agents", headers=headers).json()
    items = {i["name"]: i for i in r["data"]["affected_items"]}
    assert r["error"] == 0 and r["data"]["total_affected_items"] == 2
    assert items["vm-office-01"]["status"] == "active"
    assert items["vm-office-02"]["status"] == "disconnected"
    assert items["vm-office-01"]["group"] == ["default"]

    r = client.get("/agents?status=disconnected&search=office-02", headers=headers).json()
    assert [i["name"] for i in r["data"]["affected_items"]] == ["vm-office-02"]
    r = client.get("/agents?limit=1&offset=1&sort=-name", headers=headers).json()
    assert len(r["data"]["affected_items"]) == 1 and r["data"]["total_affected_items"] == 2

    detail = client.get(f"/agents/{aid}", headers=headers).json()
    assert detail["data"]["affected_items"][0]["id"] == aid
    assert client.get("/agents/nope", headers=headers).status_code == 404

    summary = client.get("/agents/summary/status", headers=headers).json()["data"]["affected_items"][0]["connection"]
    assert summary == {"active": 1, "disconnected": 1, "never_connected": 0, "pending": 0, "total": 2}
    os_summary = client.get("/agents/summary/os", headers=headers).json()["data"]["affected_items"]
    assert sum(i["count"] for i in os_summary) == 2 and os_summary[0]["os"] == "ubuntu"

    groups = client.get("/agents/groups", headers=headers).json()["data"]["affected_items"]
    assert groups[0]["name"] == "default" and groups[0]["count"] == 2
    one = client.get("/agents/groups/default", headers=headers).json()["data"]["affected_items"][0]
    assert one["count"] == 2
    assert client.get("/agents/groups/missing", headers=headers).status_code == 404

    nodes = client.get("/cluster/nodes", headers=headers).json()["data"]["affected_items"]
    types = {n["node_id"]: n["type"] for n in nodes}
    assert types == {"node-a": "master", "node-b": "worker"}
    health = client.get("/cluster/health", headers=headers).json()["data"]
    assert health["enabled"] is True and health["n_connected_managers"] == 2 and health["n_expected_managers"] == 2
    status = client.get("/cluster/status", headers=headers).json()["data"]
    assert status["running"] is True and status["name"] == "fleet"
    info = client.get("/manager/info", headers=headers).json()["data"]["affected_items"][0]
    assert info["type"] == "manager" and info["version"] == __version__
