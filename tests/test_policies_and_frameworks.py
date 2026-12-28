"""Extra compliance frameworks (check-id globs) and the Ubuntu policy."""
from pathlib import Path

from alderson_fleet.agent import sca
from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import compliance, reports


def _agent(store, settings):
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    return agent_svc.enroll(store, {"token": tok["token"], "host": "vm-office-30", "site": "office"}, settings)["agent_id"]


def test_frameworks_cover_six_standards():
    fws = compliance.load_frameworks()
    for name in ("pci_dss", "iso_27001", "gdpr", "hipaa", "nist_800_53", "tsc"):
        assert name in fws and fws[name]["requirements"], name


def test_check_globs_map_checks_to_new_frameworks(store, settings):
    aid = _agent(store, settings)
    reports.report_sca(store, settings, aid, {
        "policy_id": "rhel9-cis-l1", "policy_version": "1.1.0", "title": "test", "os_family": "rhel",
        "started_at": 1_800_000_000, "finished_at": 1_800_000_010,
        "checks": [
            {"id": "RHEL9-ACC-04", "title": "/etc/sudoers permissions", "result": "pass", "severity": "high"},
            {"id": "RHEL9-AUD-01", "title": "auditd installed", "result": "pass", "severity": "high"},
            {"id": "RHEL9-SSH-01", "title": "SSH root login", "result": "fail", "severity": "high"},
        ],
    })
    nist = compliance.posture(store, settings, "nist_800_53")
    reqs = {r["id"]: r for r in nist["requirements"]}
    ac6 = reqs["AC-6"]
    assert [c["check_id"] for c in ac6["checks"]] == ["RHEL9-ACC-04"]
    assert ac6["status"] == "pass"
    au2 = reqs["AU-2"]
    assert [c["check_id"] for c in au2["checks"]] == ["RHEL9-AUD-01"]
    gdpr = compliance.posture(store, settings, "gdpr")
    art32 = {r["id"]: r for r in gdpr["requirements"]}["Art.32(1)(a)"]
    assert [c["check_id"] for c in art32["checks"]] == ["RHEL9-SSH-01"] and art32["status"] == "fail"
    # backup_fresh derived control: no backup yet -> waiting
    tsc = compliance.posture(store, settings, "tsc")
    a12 = {r["id"]: r for r in tsc["requirements"]}["A1.2"]
    assert a12["derived"][0]["name"] == "backup_fresh" and a12["status"] == "not_verified"


def test_ubuntu_policy_auto_selection_and_new_check_types(tmp_path):
    assert sca.auto_policy_for("ubuntu") == "ubuntu24-cis-l1"
    assert sca.auto_policy_for("rhel") == "rhel9-cis-l1"
    # no policy for another OS family: skip the scan instead of borrowing rhel checks
    assert sca.auto_policy_for("") == ""
    assert sca.auto_policy_for("debian") == ""

    policy = sca.load_policy("ubuntu24-cis-l1")
    checks = {c["id"]: c for c in policy["checks"]}
    assert len(policy["checks"]) >= 50

    root = tmp_path
    (root / "etc").mkdir()
    (root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n+:x:0:0::/:/bin/sh\n", encoding="utf-8")
    out = sca.evaluate(checks["UB24-PWD-10"], str(root))
    assert out["result"] == "fail" and "found" in out["evidence"]

    (root / "proc").mkdir()
    (root / "proc" / "mounts").write_text(
        "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n", encoding="utf-8"
    )
    assert sca.evaluate(checks["UB24-MNT-01"], str(root))["result"] == "pass"
    assert sca.evaluate(checks["UB24-MNT-03"], str(root))["result"] == "fail"
