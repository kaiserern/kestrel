from dataclasses import replace
from datetime import timedelta

from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import compliance, maintenance, reporting, reports
from alderson_fleet.store import utcnow


def _agent(store, settings, host="vm-office-20"):
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    return agent_svc.enroll(store, {"token": tok["token"], "host": host, "site": "office"}, settings)["agent_id"]


def _sca(store, settings, aid, checks, policy="rhel9-cis-l1", version="1.0.0"):
    return reports.report_sca(store, settings, aid, {
        "policy_id": policy, "policy_version": version, "title": "test policy", "os_family": "rhel",
        "started_at": 1_800_000_000, "finished_at": 1_800_000_010, "checks": checks,
    })


def test_sca_report_and_posture(store, settings):
    aid = _agent(store, settings)
    store.execute("INSERT INTO audit_log(actor, action) VALUES ('tester', 'login.ok')")
    out = _sca(store, settings, aid, [
        {"id": "RHEL9-AUD-01", "title": "auditd terinstal", "result": "pass", "severity": "high",
         "compliance": ["pci_dss:10.2.1", "iso_27001:A.8.15"]},
        {"id": "RHEL9-PWD-02", "title": "password minimal 8", "result": "fail", "severity": "high",
         "compliance": ["pci_dss:8.3.6"], "evidence": "tidak cocok"},
    ])
    assert out["score"] == 50 and out["passed"] == 1 and out["failed"] == 1

    post = compliance.posture(store, settings, "pci_dss")
    reqs = {r["id"]: r for r in post["requirements"]}
    assert reqs["10.2.1"]["status"] == "pass"
    assert reqs["8.3.6"]["status"] == "fail"
    # 10.5.1 derived retention: 30 days < 365 -> fail
    assert reqs["10.5.1"]["status"] == "fail"
    assert "30 days" in reqs["10.5.1"]["derived"][0]["detail"]
    # 11.3.1 vuln_fresh: no vuln scans -> not verified
    assert reqs["11.3.1"]["status"] == "not_verified"
    assert post["summary"]["pass"] >= 1 and post["summary"]["fail"] >= 2

    longer = settings.__class__(**{**settings.__dict__, "event_retention_days": 365})
    post2 = compliance.posture(store, longer, "pci_dss")
    assert {r["id"]: r for r in post2["requirements"]}["10.5.1"]["status"] == "pass"

    # offline agent -> mapped checks become not_verified, never pass
    store.execute("UPDATE agents SET last_seen_at = %s WHERE agent_id = %s", (utcnow() - timedelta(minutes=30), aid))
    post3 = compliance.posture(store, settings, "pci_dss")
    assert {r["id"]: r for r in post3["requirements"]}["10.2.1"]["status"] == "not_verified"

    rows = compliance.evidence_rows(store, settings, "pci_dss")
    assert any(r["check_id"] == "RHEL9-AUD-01" and r["requirement"] == "10.2.1" for r in rows)
    csv_text = reporting._csv_bytes(rows, reporting.evidence_columns()).decode("utf-8-sig")
    assert csv_text.startswith("Framework,Requirement") and "RHEL9-AUD-01" in csv_text and "pci_dss" in csv_text


def test_iso_posture_uses_same_scan(store, settings):
    aid = _agent(store, settings)
    _sca(store, settings, aid, [
        {"id": "X1", "title": "logging", "result": "pass", "severity": "high",
         "compliance": ["iso_27001:A.8.15"]},
    ])
    post = compliance.posture(store, settings, "iso_27001")
    reqs = {r["id"]: r for r in post["requirements"]}
    assert reqs["A.8.15"]["status"] == "pass"


def test_fim_baseline_changes_and_alerts(store, settings):
    aid = _agent(store, settings)
    out = reports.report_fim_baseline(store, settings, aid, {
        "replace": True,
        "files": [
            {"path": "/etc/passwd", "sha256": "a" * 64, "size": 100, "mode": "0644", "uid": 0, "gid": 0, "mtime": 1},
            {"path": "/opt/app/data.txt", "sha256": "b" * 64, "size": 10, "mode": "0644", "uid": 0, "gid": 0, "mtime": 1},
        ],
    })
    assert out["upserted"] == 2
    assert store.scalar("SELECT count(*) FROM fim_baseline WHERE agent_id = %s", (aid,)) == 2

    out = reports.report_fim_changes(store, settings, aid, {"changes": [
        {"ts": 1_800_000_100, "path": "/etc/passwd", "change": "modified", "sha256": "c" * 64, "old_sha256": "a" * 64, "size": 101, "mode": "0644"},
        {"ts": 1_800_000_101, "path": "/etc/new.conf", "change": "created", "sha256": "d" * 64, "size": 5, "mode": "0600"},
        {"ts": 1_800_000_102, "path": "/opt/app/data.txt", "change": "modified", "sha256": "e" * 64, "old_sha256": "b" * 64, "size": 11, "mode": "0644"},
    ]})
    assert out["recorded"] == 3
    assert out["alerts"] == 2  # /etc/passwd + /etc/new.conf are in critical prefixes, /opt/app is not
    assert store.scalar("SELECT count(*) FROM alerts WHERE category = 'fim' AND agent_id = %s", (aid,)) == 2
    row = store.query_one("SELECT sha256 FROM fim_baseline WHERE agent_id = %s AND path = '/etc/passwd'", (aid,))
    assert row["sha256"] == "c" * 64

    out = reports.report_fim_changes(store, settings, aid, {"changes": [
        {"ts": 1_800_000_200, "path": "/etc/new.conf", "change": "deleted"},
    ]})
    assert out["recorded"] == 1
    assert store.scalar("SELECT count(*) FROM fim_baseline WHERE agent_id = %s AND path = '/etc/new.conf'", (aid,)) == 0


def test_vuln_report_marks_resolved(store, settings):
    aid = _agent(store, settings)
    out = reports.report_vulns(store, settings, aid, {
        "scanner": "trivy", "scanner_version": "0.99", "started_at": 1_800_000_000,
        "findings": [
            {"cve_id": "CVE-2026-0001", "package": "openssl", "installed_version": "1.0",
             "fixed_version": "1.1", "severity": "HIGH", "cvss": 8.1, "title": "test"},
            {"cve_id": "CVE-2026-0002", "package": "curl", "installed_version": "2.0", "severity": "LOW"},
        ],
    })
    assert out["findings"] == 2 and out["severity"]["HIGH"] == 1
    assert store.scalar("SELECT count(*) FROM alerts WHERE category = 'vulnerability'") == 1
    assert store.scalar("SELECT count(*) FROM vulns WHERE agent_id = %s AND resolved_at IS NULL", (aid,)) == 2

    # next scan without CVE-2026-0002 resolves it
    reports.report_vulns(store, settings, aid, {
        "scanner": "trivy", "findings": [
            {"cve_id": "CVE-2026-0001", "package": "openssl", "installed_version": "1.0", "severity": "HIGH"},
        ],
    })
    open_vulns = store.query("SELECT cve_id FROM vulns WHERE agent_id = %s AND resolved_at IS NULL", (aid,))
    assert [r["cve_id"] for r in open_vulns] == ["CVE-2026-0001"]


def test_vuln_report_chunked_upload(store, settings):
    aid = _agent(store, settings)
    f1 = {"cve_id": "CVE-2026-1001", "package": "openssl", "installed_version": "1.0", "severity": "HIGH"}
    f2 = {"cve_id": "CVE-2026-1002", "package": "curl", "installed_version": "2.0", "severity": "MEDIUM"}
    out = reports.report_vulns(store, settings, aid, {
        "scanner": "trivy", "started_at": 1_800_000_000, "partial": True, "chunk": 1, "chunks": 2,
        "total_findings": 2, "severity_counts": {"HIGH": 1, "MEDIUM": 1}, "findings": [f1],
    })
    assert out.get("partial") is True
    assert store.scalar("SELECT count(*) FROM vulns WHERE agent_id = %s AND resolved_at IS NULL", (aid,)) == 1
    open_scan = store.query_one("SELECT id, finished_at FROM vuln_scans WHERE agent_id = %s", (aid,))
    assert open_scan is not None and open_scan["finished_at"] is None

    out = reports.report_vulns(store, settings, aid, {
        "scanner": "trivy", "started_at": 1_800_000_000, "partial": False, "chunk": 2, "chunks": 2,
        "total_findings": 2, "severity_counts": {"HIGH": 1, "MEDIUM": 1}, "findings": [f2],
    })
    assert out["findings"] == 2 and out["severity"]["MEDIUM"] == 1
    open_vulns = store.query("SELECT cve_id FROM vulns WHERE agent_id = %s AND resolved_at IS NULL ORDER BY cve_id", (aid,))
    assert [r["cve_id"] for r in open_vulns] == ["CVE-2026-1001", "CVE-2026-1002"]
    scan = store.query_one("SELECT findings, high, medium FROM vuln_scans WHERE agent_id = %s", (aid,))
    assert scan["findings"] == 2 and scan["high"] == 1 and scan["medium"] == 1


def test_inventory_report(store, settings):
    aid = _agent(store, settings)
    out = reports.report_inventory(store, aid, {"packages": [
        {"name": "bash", "version": "5.1", "arch": "x86_64", "source": "rpm"},
        {"name": "openssh", "version": "8.7", "arch": "x86_64", "source": "rpm"},
    ]})
    assert out["packages"] == 2
    assert store.scalar("SELECT count(*) FROM inventory WHERE agent_id = %s", (aid,)) == 2


def test_retention_purges_old_rows(store, settings):
    from datetime import datetime, timezone

    old = datetime(2025, 1, 1, tzinfo=timezone.utc)
    store.execute(
        "INSERT INTO events(agent_id, ts, seq, raw) VALUES ('a', %s, 1, 'old'), ('a', now(), 2, 'new')", (old,)
    )
    store.execute("INSERT INTO fim_changes(ts, agent_id, path, change) VALUES (%s, 'a', '/etc/x', 'created')", (old,))
    store.execute("INSERT INTO alerts(ts, agent_id, tier, severity, category) VALUES (%s, 'a', 'incident_page', 'HIGH', 'auth')", (old,))
    counts = maintenance.run_retention(store, settings)
    assert counts["events"] == 1 and counts["fim_changes"] == 1 and counts["alerts"] == 1
    assert [r["raw"] for r in store.query("SELECT raw FROM events")] == ["new"]
    assert store.get_meta("last_retention_ts")


def test_digest_text(store, settings):
    aid = _agent(store, settings)
    text = maintenance.daily_digest(store, settings)
    assert "Alderson Fleet · daily digest" in text
    assert "Servers reporting in: 1 of 1" in text
    assert "PCI DSS v4.0" in text
    assert "Audit readiness" in text
    text = maintenance.daily_digest(store, replace(settings, notify_language="id"))
    assert "Server aktif: 1 dari 1" in text and "Kesiapan audit" in text and "Audit readiness" not in text
    _ = aid

def test_failed_vuln_scan_keeps_findings_open_and_is_not_fresh(store, settings):
    aid = _agent(store, settings)
    store.execute("UPDATE agents SET last_seen_at = now(), heartbeat = now()")
    failed = {"findings": [], "error": "trivy not installed", "partial": False, "chunk": 1, "chunks": 1}
    reports.report_vulns(store, settings, aid, failed)
    assert compliance.DERIVED["vuln_fresh"](store, settings)["status"] == "not_verified"

    reports.report_vulns(store, settings, aid, {
        "findings": [{"cve_id": "CVE-2026-2001", "package": "openssl", "severity": "CRITICAL"}],
    })
    reports.report_vulns(store, settings, aid, failed)
    assert store.scalar("SELECT count(*) FROM vulns WHERE resolved_at IS NULL") == 1
    assert compliance.DERIVED["vuln_fresh"](store, settings)["status"] == "pass"


def test_vuln_report_cached_keeps_findings_open(store, settings):
    import time

    aid = _agent(store, settings)
    reports.report_vulns(store, settings, aid, {
        "scanner": "trivy", "started_at": 1_800_000_000, "findings": [
            {"cve_id": "CVE-2026-0001", "package": "openssl", "installed_version": "1.0", "severity": "HIGH"},
            {"cve_id": "CVE-2026-0002", "package": "curl", "installed_version": "2.0", "severity": "LOW"},
        ]})
    before = store.query(
        "SELECT cve_id, last_seen_at, resolved_at FROM vulns WHERE agent_id = %s ORDER BY cve_id", (aid,))
    assert len(before) == 2 and all(r["resolved_at"] is None for r in before)

    time.sleep(0.01)
    out = reports.report_vulns(store, settings, aid, {
        "scanner": "trivy", "started_at": 1_800_000_100, "partial": False, "chunk": 1, "chunks": 1,
        "cached": True, "findings": [], "total_findings": 2, "severity_counts": {"HIGH": 1, "LOW": 1},
    })
    assert out["findings"] == 2
    after = store.query(
        "SELECT cve_id, last_seen_at, resolved_at FROM vulns WHERE agent_id = %s ORDER BY cve_id", (aid,))
    assert [r["cve_id"] for r in after] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert all(r["resolved_at"] is None for r in after)
    assert all(a["last_seen_at"] > b["last_seen_at"] for a, b in zip(after, before))
    scan = store.query_one(
        "SELECT findings, high, low, error, finished_at FROM vuln_scans WHERE agent_id = %s ORDER BY id DESC LIMIT 1",
        (aid,))
    assert scan["findings"] == 2 and scan["high"] == 1 and scan["low"] == 1
    assert scan["error"] == "" and scan["finished_at"] is not None
