import json

from alderson_fleet.agent import inventory
from alderson_fleet.agent import main as agent_main
from alderson_fleet.agent.config import AgentConfig


class _Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def _report(packages=("openssl",)):
    return {"Results": [{
        "Target": "/ (ubuntu 24.04)", "Class": "os-pkgs", "Type": "ubuntu",
        "Packages": [{"Name": p} for p in packages],
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl", "InstalledVersion": "3.0.1",
            "FixedVersion": "3.0.2", "Severity": "HIGH", "Title": "test",
        }],
    }]}


WHICH = {"trivy": "/usr/local/bin/trivy", "systemd-run": "/usr/bin/systemd-run", "nice": "/usr/bin/nice"}


def _install_fakes(monkeypatch, systemd_dir, probe_rc=0):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "true" in cmd:
            return _Proc(probe_rc)
        return _Proc(0, json.dumps(_report()))

    monkeypatch.setattr(inventory.shutil, "which", lambda name: WHICH.get(name))
    monkeypatch.setattr(inventory.subprocess, "run", fake_run)
    monkeypatch.setattr(inventory, "trivy_version", lambda: "0.77.0")
    monkeypatch.setattr(inventory, "SYSTEMD_RUN_DIR", systemd_dir)
    return calls


def test_run_trivy_scan_caps_cpu_with_systemd_scope(tmp_path, monkeypatch):
    calls = _install_fakes(monkeypatch, tmp_path)
    result = inventory.run_trivy_scan(target="/")
    assert result["error"] == "" and len(result["findings"]) == 1
    scan = [c for c in calls if "rootfs" in c][0]
    assert scan[:6] == ["/usr/bin/systemd-run", "--scope", "--quiet", "--collect", "-p", "CPUQuota=50%"]
    assert "IOWeight=10" in scan
    assert scan[-1] == "/" and "--pkg-types" in scan and "os" in scan


def test_run_trivy_scan_quota_override_and_disable(tmp_path, monkeypatch):
    calls = _install_fakes(monkeypatch, tmp_path)
    inventory.run_trivy_scan(target="/", cpu_quota="25%")
    scan = [c for c in calls if "rootfs" in c][0]
    assert "CPUQuota=25%" in scan

    calls.clear()
    inventory.run_trivy_scan(target="/", cpu_quota="")
    scan = [c for c in calls if "rootfs" in c][0]
    assert scan[0] == "/usr/bin/nice" and not any("CPUQuota" in part for part in scan)


def test_run_trivy_scan_falls_back_to_nice_without_systemd(tmp_path, monkeypatch):
    calls = _install_fakes(monkeypatch, tmp_path / "no-systemd")
    inventory.run_trivy_scan(target="/")
    scan = [c for c in calls if "rootfs" in c][0]
    assert scan[:3] == ["/usr/bin/nice", "-n", "10"]
    assert not any("CPUQuota" in part for part in scan)


def test_run_trivy_scan_falls_back_when_quota_probe_fails(tmp_path, monkeypatch):
    calls = _install_fakes(monkeypatch, tmp_path, probe_rc=1)
    inventory.run_trivy_scan(target="/")
    scan = [c for c in calls if "rootfs" in c][0]
    assert scan[0] == "/usr/bin/nice"


def test_run_trivy_scan_reports_error_and_no_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(inventory.shutil, "which", lambda name: WHICH.get(name))
    monkeypatch.setattr(inventory, "trivy_version", lambda: "0.77.0")
    monkeypatch.setattr(inventory, "SYSTEMD_RUN_DIR", tmp_path / "no-systemd")
    monkeypatch.setattr(inventory.subprocess, "run", lambda cmd, **kw: _Proc(1, "", "boom"))
    result = inventory.run_trivy_scan(target="/")
    assert result["error"] == "boom" and result["findings"] == []


def test_agent_passes_group_cpu_quota_to_scan(tmp_path, monkeypatch):
    cfg = AgentConfig(state_dir=str(tmp_path / "state"), log_dir=str(tmp_path / "log"),
                      manager_url="http://127.0.0.1:1", host="h", agent_id="a1")
    cfg.group_config = {"vuln": {"enabled": True, "cpu_quota": "25%"}}
    agent = agent_main.Agent(cfg, str(tmp_path / "agent.json"))
    seen = {}

    def fake_scan(**kwargs):
        seen.update(kwargs)
        return {"findings": [], "error": "", "started_at": 1, "finished_at": 2,
                "scanner": "trivy", "scanner_version": ""}

    monkeypatch.setattr(agent_main.inventory, "run_trivy_scan", fake_scan)
    monkeypatch.setattr(agent_main.inventory, "scan_fingerprint", lambda **kw: "")
    agent.run_vuln()
    assert seen["cpu_quota"] == "25%" and seen["target"] == "/"

    cfg.group_config = {"vuln": {"enabled": True}}
    agent.run_vuln()
    assert seen["cpu_quota"] == "50%"


def test_scan_fingerprint_tracks_packages_scanner_and_db(tmp_path, monkeypatch):
    pkgs = {"list": [{"name": "openssl", "version": "3.0.1", "arch": "amd64"}]}
    monkeypatch.setattr(inventory, "collect_packages", lambda: list(pkgs["list"]))
    monkeypatch.setattr(inventory, "trivy_version", lambda: "0.77.0")
    dbdir = tmp_path / "db"
    dbdir.mkdir()
    (dbdir / "metadata.json").write_text(json.dumps(
        {"Version": 2, "UpdatedAt": "2026-12-28T00:00:00Z", "DownloadedAt": "2026-12-28T01:00:00Z"}))

    fp1 = inventory.scan_fingerprint(target="/", cache_dir=str(tmp_path))
    assert fp1 == inventory.scan_fingerprint(target="/", cache_dir=str(tmp_path))

    pkgs["list"] = [{"name": "openssl", "version": "3.0.2", "arch": "amd64"}]
    fp2 = inventory.scan_fingerprint(target="/", cache_dir=str(tmp_path))
    assert fp2 != fp1

    monkeypatch.setattr(inventory, "trivy_version", lambda: "0.78.0")
    assert inventory.scan_fingerprint(target="/", cache_dir=str(tmp_path)) != fp2

    monkeypatch.setattr(inventory, "trivy_version", lambda: "0.77.0")
    (dbdir / "metadata.json").write_text(json.dumps(
        {"Version": 2, "UpdatedAt": "2026-12-29T00:00:00Z", "DownloadedAt": "2026-12-29T01:00:00Z"}))
    assert inventory.scan_fingerprint(target="/", cache_dir=str(tmp_path)) != fp2

    assert inventory.scan_fingerprint(target="/tmp", cache_dir=str(tmp_path)) != fp2


def _agent(tmp_path):
    cfg = AgentConfig(state_dir=str(tmp_path / "state"), log_dir=str(tmp_path / "log"),
                      manager_url="http://127.0.0.1:1", host="h", agent_id="a1")
    cfg.group_config = {"vuln": {"enabled": True, "cpu_quota": "50%"}}
    return agent_main.Agent(cfg, str(tmp_path / "agent.json"))


def _payloads(agent):
    rows = agent.spool.db.execute("SELECT payload FROM outbox WHERE kind = 'vulns' ORDER BY id").fetchall()
    return [json.loads(r[0]) for r in rows]


def _clear_outbox(agent):
    agent.spool.db.execute("DELETE FROM outbox WHERE kind = 'vulns'")
    agent.spool.db.commit()


def test_agent_reuses_cached_scan_and_sends_compact_report(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    scans = {"n": 0}

    def fake_scan(**kwargs):
        scans["n"] += 1
        return {"findings": [{"cve_id": f"CVE-{i}", "package": "openssl", "installed_version": "1",
                              "severity": "HIGH"} for i in range(5)],
                "error": "", "started_at": 1, "finished_at": 2, "scanner": "trivy", "scanner_version": "0.77.0"}

    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: "fp-1")
    monkeypatch.setattr(inventory, "run_trivy_scan", fake_scan)
    monkeypatch.setattr(agent_main.Agent, "_manager_supports_cached_reports", lambda self: True)

    first = agent.run_vuln()
    assert first["cached"] is False and scans["n"] == 1
    assert (agent.cfg.state_path / "vuln-cache.json.gz").is_file()
    payloads = _payloads(agent)
    assert len(payloads) == 1 and payloads[0]["cached"] is False and len(payloads[0]["findings"]) == 5

    _clear_outbox(agent)
    second = agent.run_vuln()
    assert second["cached"] is True and scans["n"] == 1  # trivy not run again
    payloads = _payloads(agent)
    assert len(payloads) == 1 and payloads[0]["cached"] is True and payloads[0]["findings"] == []
    assert payloads[0]["total_findings"] == 5 and payloads[0]["severity_counts"] == {"HIGH": 5}
    assert payloads[0]["partial"] is False

    # changed filter: same cached scan, but a full report so the manager resolves the rest
    _clear_outbox(agent)
    agent.cfg.group_config["vuln"]["ignore_unfixed"] = True
    assert agent.run_vuln()["cached"] is True and scans["n"] == 1
    payloads = _payloads(agent)
    assert payloads[0]["cached"] is False and payloads[0]["total_findings"] == 0

    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: "fp-2")
    third = agent.run_vuln()
    assert third["cached"] is False and scans["n"] == 2


def test_agent_cached_scan_falls_back_to_full_chunks_for_old_manager(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    monkeypatch.setattr(inventory, "scan_fingerprint", lambda **kw: "fp-1")
    monkeypatch.setattr(inventory, "run_trivy_scan", lambda **kw: {
        "findings": [{"cve_id": f"CVE-{i}", "package": "openssl", "severity": "HIGH"} for i in range(3)],
        "error": "", "started_at": 1, "finished_at": 2, "scanner": "trivy", "scanner_version": ""})
    monkeypatch.setattr(agent_main.Agent, "_manager_supports_cached_reports", lambda self: False)

    agent.run_vuln()
    _clear_outbox(agent)
    second = agent.run_vuln()
    assert second["cached"] is True
    payloads = _payloads(agent)
    assert len(payloads) == 1 and payloads[0]["cached"] is False and len(payloads[0]["findings"]) == 3


def test_manager_version_tuple():
    assert agent_main._version_tuple("0.6.7") == (0, 6, 7)
    assert agent_main._version_tuple("v0.6.10") == (0, 6, 10)
    assert agent_main._version_tuple("") == ()
    assert agent_main._version_tuple("0.6.7") < (0, 6, 8)
