import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from alderson_fleet.agent import inventory
from alderson_fleet.agent import main as agent_main
from alderson_fleet.agent.config import AgentConfig
from alderson_fleet.manager import agents as agent_svc


def _agent(tmp_path, vuln_cfg=None):
    cfg = AgentConfig(state_dir=str(tmp_path / "state"), log_dir=str(tmp_path / "log"),
                      manager_url="http://127.0.0.1:1", host="h", agent_id="a1")
    cfg.group_config = {"vuln": {"enabled": True, **(vuln_cfg or {})}}
    return agent_main.Agent(cfg, str(tmp_path / "agent.json"))


def _payloads(agent):
    rows = agent.spool.db.execute("SELECT payload FROM outbox WHERE kind = 'vulns' ORDER BY id").fetchall()
    return [json.loads(r[0]) for r in rows]


def test_agent_uses_alderson_scanner_and_caches(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    calls = {"scan": 0}

    monkeypatch.setattr(agent_main.Agent, "_vuln_scanner_bin", lambda self, cfg: "/fake/alderson-vuln")
    monkeypatch.setattr(agent_main.Agent, "_vuln_detect_bucket", lambda self, b, r: "ubuntu 24.04")
    monkeypatch.setattr(agent_main.Agent, "_vuln_ensure_feed", lambda self, bucket: ("/tmp/feeds", "feedsha"))
    monkeypatch.setattr(agent_main.Agent, "_manager_supports_cached_reports", lambda self: True)
    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: "pkgfp")

    def fake_run(cmd, **kwargs):
        calls["scan"] += 1
        assert cmd[0] == "/fake/alderson-vuln" and cmd[1] == "scan"
        assert "--root" in cmd and "--feed-dir" in cmd and "/tmp/feeds" in cmd
        out = {"schema": 1, "findings": [
            {"cve_id": "CVE-2026-0001", "package": "openssl", "installed_version": "3.0", "fixed_version": "",
             "severity": "HIGH", "cvss": 7.5, "title": "t", "scanner": "alderson-vuln"},
            {"cve_id": "CVE-2026-0002", "package": "curl", "installed_version": "8.0", "fixed_version": "8.1",
             "severity": "LOW", "cvss": None, "title": "", "scanner": "alderson-vuln"},
        ]}

        class P:
            returncode = 0
            stdout = json.dumps(out)
            stderr = ""

        return P()

    monkeypatch.setattr(agent_main.subprocess, "run", fake_run)
    first = agent.run_vuln()
    assert first["findings"] == 2 and first["cached"] is False and calls["scan"] == 1
    payloads = _payloads(agent)
    assert payloads[0]["scanner"] == "alderson-vuln" and len(payloads[0]["findings"]) == 2
    assert payloads[0]["findings"][0]["cvss"] == 7.5 and payloads[0]["findings"][1]["cvss"] is None

    agent.spool.db.execute("DELETE FROM outbox WHERE kind = 'vulns'")
    agent.spool.db.commit()
    second = agent.run_vuln()
    assert second["cached"] is True and calls["scan"] == 1  # scanner result served from cache
    payloads = _payloads(agent)
    assert len(payloads) == 1 and payloads[0]["cached"] is True and payloads[0]["findings"] == []


def test_agent_auto_falls_back_to_trivy_without_scanner(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    monkeypatch.setattr(agent_main.Agent, "_vuln_scanner_bin", lambda self, cfg: "")
    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: "")
    used = {"trivy": 0}

    def fake_trivy(**kwargs):
        used["trivy"] += 1
        return {"findings": [{"cve_id": "CVE-1", "package": "bash", "severity": "LOW"}], "error": "",
                "started_at": 1, "finished_at": 2, "scanner": "trivy", "scanner_version": "0.77.0"}

    monkeypatch.setattr(inventory, "run_trivy_scan", fake_trivy)
    out = agent.run_vuln()
    assert out["findings"] == 1 and used["trivy"] == 1
    assert _payloads(agent)[0]["scanner"] == "trivy"


def test_agent_forced_alderson_backend_reports_unavailable(tmp_path, monkeypatch):
    agent = _agent(tmp_path, {"backend": "alderson"})
    monkeypatch.setattr(agent_main.Agent, "_vuln_scanner_bin", lambda self, cfg: "")
    used = {"trivy": 0}
    monkeypatch.setattr(inventory, "run_trivy_scan", lambda **kw: used.__setitem__("trivy", 1))
    out = agent.run_vuln()
    assert out["findings"] == 0 and "unavailable" in out["error"] and used["trivy"] == 0


def test_agent_downloads_and_verifies_feed(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    feed_bytes = b"feed-bytes"
    sha = hashlib.sha256(feed_bytes).hexdigest()
    manifest = {"schema": 1, "feeds": [
        {"bucket": "ubuntu 24.04", "file": "ubuntu-24.04.json.gz", "sha256": sha}]}

    class FakeClient:
        def __init__(self, mode):
            self.mode = mode

        def fetch_bytes(self, path, timeout=30):
            if self.mode == "badsha":
                return feed_bytes + b"x" if path.endswith(".gz") else json.dumps(manifest).encode()
            if path.endswith("manifest"):
                return json.dumps(manifest).encode()
            return feed_bytes

    monkeypatch.setattr(agent_main.Client, "fetch_bytes", lambda self, path, timeout=30: FakeClient("ok").fetch_bytes(path))
    feed_dir, got = agent._vuln_ensure_feed("ubuntu 24.04")
    assert got == sha and Path(feed_dir).is_dir()
    assert (Path(feed_dir) / "ubuntu-24.04.json.gz").read_bytes() == feed_bytes
    assert (Path(feed_dir) / "manifest.json").is_file()

    # sha mismatch is rejected and nothing is written
    for p in Path(feed_dir).iterdir():
        p.unlink()
    monkeypatch.setattr(agent_main.Client, "fetch_bytes", lambda self, path, timeout=30: FakeClient("badsha").fetch_bytes(path))
    assert agent._vuln_ensure_feed("ubuntu 24.04") == ("", "")

    # unknown bucket -> none
    assert agent._vuln_ensure_feed("debian 12") == ("", "")


def test_manager_serves_feeds_and_manifest(store, settings, tmp_path):
    feeds = tmp_path / "feeds"
    feeds.mkdir()
    (feeds / "manifest.json").write_text(json.dumps({"schema": 1, "feeds": [
        {"bucket": "ubuntu 24.04", "file": "ubuntu-24.04.json.gz", "sha256": "x"}]}))
    (feeds / "ubuntu-24.04.json.gz").write_bytes(b"GZ")
    test_settings = replace(settings, feeds_dir=str(feeds))
    from alderson_fleet.manager.app import create_app

    tok = agent_svc.create_enroll_token(store, created_by="t")
    enrolled = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-feed", "site": "office"}, test_settings)
    client = TestClient(create_app(test_settings, store), follow_redirects=False)
    headers = {"X-Agent-Id": enrolled["agent_id"], "X-Agent-Secret": enrolled["secret"]}

    res = client.get("/v1/vuln-feeds/manifest", headers=headers)
    assert res.status_code == 200 and res.json()["feeds"][0]["bucket"] == "ubuntu 24.04"
    res = client.get("/v1/vuln-feeds/ubuntu-24.04.json.gz", headers=headers)
    assert res.status_code == 200 and res.content == b"GZ"

    # unknown / traversal / unauthenticated requests are refused
    assert client.get("/v1/vuln-feeds/nope.json.gz", headers=headers).status_code == 404
    assert client.get("/v1/vuln-feeds/..%2Fmanifest.json", headers=headers).status_code == 404
    assert client.get("/v1/vuln-feeds/ubuntu-24.04.json.gz").status_code in (401, 422)


def test_manager_feed_endpoints_empty_when_not_configured(store, settings):
    from alderson_fleet.manager.app import create_app

    tok = agent_svc.create_enroll_token(store, created_by="t")
    enrolled = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-feed2", "site": "office"}, settings)
    client = TestClient(create_app(settings, store), follow_redirects=False)
    headers = {"X-Agent-Id": enrolled["agent_id"], "X-Agent-Secret": enrolled["secret"]}
    res = client.get("/v1/vuln-feeds/manifest", headers=headers)
    assert res.status_code == 200 and res.json()["feeds"] == []
    assert client.get("/v1/vuln-feeds/ubuntu-24.04.json.gz", headers=headers).status_code == 404


def test_agent_auto_falls_back_when_scanner_scan_fails(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    monkeypatch.setattr(agent_main.Agent, "_vuln_scanner_bin", lambda self, cfg: "/fake/alderson-vuln")
    monkeypatch.setattr(agent_main.Agent, "_vuln_detect_bucket", lambda self, b, r: "ubuntu 24.04")
    monkeypatch.setattr(agent_main.Agent, "_vuln_ensure_feed", lambda self, bucket: ("/tmp/feeds", "feedsha"))
    monkeypatch.setattr(agent_main.Agent, "_manager_supports_cached_reports", lambda self: True)
    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: "")

    class Fail:
        returncode = 1
        stdout = ""
        stderr = "scanner exploded"

    monkeypatch.setattr(agent_main.subprocess, "run", lambda cmd, **kw: Fail())
    monkeypatch.setattr(inventory, "run_trivy_scan", lambda **kw: {
        "findings": [{"cve_id": "CVE-1", "package": "bash", "severity": "LOW"}], "error": "",
        "started_at": 1, "finished_at": 2, "scanner": "trivy", "scanner_version": "0.77.0"})
    out = agent.run_vuln()
    assert out["findings"] == 1 and out["error"] == ""
    assert _payloads(agent)[0]["scanner"] == "trivy"


def test_agent_forced_alderson_scan_failure_does_not_fallback(tmp_path, monkeypatch):
    agent = _agent(tmp_path, {"backend": "alderson"})
    monkeypatch.setattr(agent_main.Agent, "_vuln_scanner_bin", lambda self, cfg: "/fake/alderson-vuln")
    monkeypatch.setattr(agent_main.Agent, "_vuln_detect_bucket", lambda self, b, r: "ubuntu 24.04")
    monkeypatch.setattr(agent_main.Agent, "_vuln_ensure_feed", lambda self, bucket: ("/tmp/feeds", "feedsha"))
    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: "")
    used = {"trivy": 0}
    monkeypatch.setattr(inventory, "run_trivy_scan", lambda **kw: used.__setitem__("trivy", 1))

    class Fail:
        returncode = 1
        stdout = ""
        stderr = "boom"

    monkeypatch.setattr(agent_main.subprocess, "run", lambda cmd, **kw: Fail())
    out = agent.run_vuln()
    assert "boom" in out["error"] and used["trivy"] == 0


def test_agent_scanner_skips_cache_for_non_root_target(tmp_path, monkeypatch):
    agent = _agent(tmp_path, {"target": "/tmp/some-rootfs"})
    monkeypatch.setattr(agent_main.Agent, "_vuln_scanner_bin", lambda self, cfg: "/fake/alderson-vuln")
    monkeypatch.setattr(agent_main.Agent, "_vuln_detect_bucket", lambda self, b, r: "ubuntu 24.04")
    monkeypatch.setattr(agent_main.Agent, "_vuln_ensure_feed", lambda self, bucket: ("/tmp/feeds", "feedsha"))
    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: (_ for _ in ()).throw(AssertionError("must not hash host packages")))
    monkeypatch.setattr(agent_main.Agent, "_load_vuln_cache", lambda self, fp: (_ for _ in ()).throw(AssertionError("must not read cache")))
    monkeypatch.setattr(agent_main.Agent, "_save_vuln_cache", lambda self, fp, res: (_ for _ in ()).throw(AssertionError("must not write cache")))

    class Ok:
        returncode = 0
        stdout = '{"schema": 1, "findings": [{"cve_id": "CVE-9", "package": "bash", "severity": "LOW"}]}'
        stderr = ""

    monkeypatch.setattr(agent_main.subprocess, "run", lambda cmd, **kw: Ok())
    out = agent.run_vuln()
    assert out["findings"] == 1 and out["cached"] is False


def test_agent_vuln_noise_filters(tmp_path, monkeypatch):
    agent = _agent(tmp_path, {"ignore_unfixed": True})
    monkeypatch.setattr(agent_main.Agent, "_vuln_scanner_bin", lambda self, cfg: "")
    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: "")
    monkeypatch.setattr(inventory, "run_trivy_scan", lambda **kw: {
        "findings": [
            {"cve_id": "CVE-1", "package": "a", "installed_version": "1", "fixed_version": "2", "severity": "HIGH"},
            {"cve_id": "CVE-2", "package": "b", "installed_version": "1", "fixed_version": "", "severity": "LOW"},
            {"cve_id": "CVE-3", "package": "c", "installed_version": "1", "fixed_version": "2", "severity": "CRITICAL"},
        ], "error": "", "started_at": 1, "finished_at": 2, "scanner": "trivy", "scanner_version": ""})
    out = agent.run_vuln()
    payloads = _payloads(agent)
    assert out["findings"] == 2 and payloads[0]["total_findings"] == 2
    assert {f["cve_id"] for f in payloads[0]["findings"]} == {"CVE-1", "CVE-3"}

    agent2 = _agent(tmp_path / "b", {"min_severity": "HIGH"})
    monkeypatch.setattr(agent_main.Agent, "_vuln_scanner_bin", lambda self, cfg: "")
    monkeypatch.setattr(inventory, "run_trivy_scan", lambda **kw: {
        "findings": [
            {"cve_id": "CVE-1", "package": "a", "severity": "HIGH"},
            {"cve_id": "CVE-2", "package": "b", "severity": "MEDIUM"},
            {"cve_id": "CVE-3", "package": "c", "severity": "CRITICAL"},
        ], "error": "", "started_at": 1, "finished_at": 2, "scanner": "trivy", "scanner_version": ""})
    agent2.run_vuln()
    assert {f["cve_id"] for f in _payloads(agent2)[0]["findings"]} == {"CVE-1", "CVE-3"}


def test_agent_provisions_scanner_binary_from_manager(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    binary = b"#!/bin/sh\nexit 0\n"
    sha = hashlib.sha256(binary).hexdigest()

    def fake_fetch(self, path, timeout=30):
        if path.endswith("/v1/vuln-scanner/manifest"):
            return json.dumps({"available": True, "file": "alderson-vuln", "size": len(binary), "sha256": sha}).encode()
        if path.endswith("/v1/vuln-scanner/alderson-vuln"):
            return binary
        raise AssertionError(path)

    monkeypatch.setattr(agent_main.Client, "fetch_bytes", fake_fetch)
    monkeypatch.setattr(agent_main.shutil, "which", lambda name: None)
    real_isfile = agent_main.os.path.isfile
    monkeypatch.setattr(agent_main.os.path, "isfile",
                        lambda path: (not str(path).startswith("/opt/")) and real_isfile(path))
    found = agent._vuln_scanner_bin({"backend": "auto"})
    local = tmp_path / "state" / "bin" / "alderson-vuln"
    assert found == str(local)
    assert local.read_bytes() == binary and local.stat().st_mode & 0o111
    # second call reuses the installed binary without fetching again
    calls = {"n": 0}

    def counting_fetch(self, path, timeout=30):
        calls["n"] += 1
        return fake_fetch(self, path, timeout)

    monkeypatch.setattr(agent_main.Client, "fetch_bytes", counting_fetch)
    assert agent._vuln_scanner_bin({"backend": "auto"}) == str(local)
    assert calls["n"] == 1  # only manifest check, no download


def test_manager_serves_scanner_binary(store, settings, tmp_path):
    from dataclasses import replace as _replace
    from alderson_fleet.manager.app import create_app

    binary = tmp_path / "alderson-vuln"
    binary.write_bytes(b"BIN")
    test_settings = _replace(settings, scanner_binary=str(binary))
    tok = agent_svc.create_enroll_token(store, created_by="t")
    enrolled = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-bin", "site": "office"}, test_settings)
    client = TestClient(create_app(test_settings, store), follow_redirects=False)
    headers = {"X-Agent-Id": enrolled["agent_id"], "X-Agent-Secret": enrolled["secret"]}
    man = client.get("/v1/vuln-scanner/manifest", headers=headers).json()
    assert man["available"] is True and man["size"] == 3 and len(man["sha256"]) == 64
    assert client.get("/v1/vuln-scanner/alderson-vuln", headers=headers).content == b"BIN"
    # not configured -> unavailable
    settings2 = _replace(settings, scanner_binary="")
    assert client_unconfigured(store, settings2, TestClient(create_app(settings2, store)))["available"] is False


def client_unconfigured(store, settings, client):
    tok = agent_svc.create_enroll_token(store, created_by="t2")
    enrolled = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-bin2", "site": "office"}, settings)
    headers = {"X-Agent-Id": enrolled["agent_id"], "X-Agent-Secret": enrolled["secret"]}
    return client.get("/v1/vuln-scanner/manifest", headers=headers).json()
