import json
import subprocess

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
    agent.run_vuln()
    assert seen["cpu_quota"] == "25%" and seen["target"] == "/"

    cfg.group_config = {"vuln": {"enabled": True}}
    agent.run_vuln()
    assert seen["cpu_quota"] == "50%"
    assert isinstance(subprocess.run, object)  # keep the import
