"""UI and export coverage for alert category navigation, compliance filters and reports."""
import io
import re

from docx import Document
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from alderson_fleet.manager import agents as agent_svc
from alderson_fleet.manager import alerts as alert_svc
from alderson_fleet.manager import compliance, reporting, reports, security
from alderson_fleet.manager.app import create_app

PASSWORD = "CorrectHorse12+"


def _login(client):
    match = re.search(r'name="precsrf" value="([^"]+)"', client.get("/login").text)
    assert match is not None
    pre = match.group(1)
    return client.post("/login", data={"username": "admin", "password": PASSWORD, "precsrf": pre})


def _seed(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    tok = agent_svc.create_enroll_token(store, created_by="tester")
    aid = agent_svc.enroll(store, {"token": tok["token"], "host": "vm-report-01", "site": "office"}, settings)["agent_id"]
    reports.report_sca(store, settings, aid, {
        "policy_id": "rhel9-cis-l1", "policy_version": "1.0.0", "title": "test policy", "os_family": "rhel",
        "started_at": 1_800_000_000, "finished_at": 1_800_000_010,
        "checks": [
            {"id": "RHEL9-AUD-01", "title": "auditd terinstal", "result": "pass", "severity": "high",
             "compliance": ["pci_dss:10.2.1"]},
            {"id": "RHEL9-PWD-02", "title": "password minimal 8", "result": "fail", "severity": "high",
             "compliance": ["pci_dss:8.3.6"], "evidence": "tidak cocok"},
        ],
    })
    base = {
        "agent_id": aid, "tier": "rule", "source": "journald:sshd", "surface": "host_ebpf",
        "entity_id": "198.51.100.9", "description": "Test description", "raw": "sshd[1]: test line",
        "rule_level": "high", "rule_source": "builtin", "rule_tags": "T1078", "rule_product": "linux",
    }
    a1 = alert_svc.create_alert(store, settings, {**base, "severity": "HIGH", "category": "auth",
                                                  "title": "SSH root login test",
                                                  "dedupe_key": f"{aid}|rule|auth-test|198.51.100.9"})
    a2 = alert_svc.create_alert(store, settings, {**base, "severity": "MEDIUM", "category": "fim",
                                                  "title": "Sudoers file changed",
                                                  "dedupe_key": f"{aid}|rule|fim-test|/etc/sudoers"})
    store.execute("UPDATE alerts SET status = 'resolved' WHERE id = %s", (a2,))
    return aid, a1, a2


def test_alerts_are_top_level_and_categories_are_submenus(store, settings):
    _seed(store, settings)
    client = TestClient(create_app(settings, store), follow_redirects=False)
    assert _login(client).headers["location"] == "/fleet"
    html = client.get("/fleet").text
    assert "nav-group-alerts" in html
    assert "All alerts" in html
    assert 'href="/alerts?category=auth"' in html and 'href="/alerts?category=fim"' in html
    # Alerts no longer lives under Operations: the operations group only has Cases and Servers.
    ops = html.split('<span class="nav-label">Operations</span>', 1)[1].split("</div>", 1)[0]
    assert "/cases" in ops and "/agents" in ops and "/alerts" not in ops

    page = client.get("/alerts?category=auth")
    assert page.status_code == 200
    assert "Sign-in activity" in page.text and "Export report" in page.text
    for needle in ("Report template", "Audit evidence", "Executive summary", "Custom report",
                   "Download PDF", "Download Word", "Download CSV"):
        assert needle in page.text, needle
    nav = page.text.split('class="nav-sub"', 1)[1].split("</div>", 1)[0]
    assert 'nav-subitem active' in nav


def test_compliance_filters_and_page_controls(store, settings):
    _seed(store, settings)
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    post = compliance.posture(store, settings, "pci_dss")
    filtered = compliance.filter_posture(post, status="fail")
    assert filtered["requirements"] and all(r["status"] == "fail" for r in filtered["requirements"])
    assert filtered["summary"]["pass"] == 0
    host_filtered = compliance.filter_posture(post, host="vm-report-01")
    assert host_filtered["requirements"]
    assert all(c["host"] == "vm-report-01" for r in host_filtered["requirements"] for c in r["checks"])
    assert "vm-report-01" in compliance.posture_hosts(post)

    page = client.get("/compliance?framework=pci_dss&status=fail")
    assert page.status_code == 200
    for needle in ("Filter compliance", "Filtered view", "Requirement status", "Server", "Search",
                   "Export report", "Report template", "Download PDF", "Download Excel", "Download Word",
                   "Download CSV", "Custom template text"):
        assert needle in page.text, needle
    assert "1 fail" in page.text or "failing" in page.text
    assert "8.3.6" in page.text
    assert "10.2.1" not in page.text  # pass requirement filtered out


def test_alert_exports_pdf_csv_docx_with_charts_and_custom_template(store, settings):
    _seed(store, settings)
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)

    pdf = client.get("/alerts/export.pdf?category=auth&template=custom&title=Custom+Alert+Report&subtitle=Board+view&prepared_by=Security+Team&footer=Internal")
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF") and len(pdf.content) > 10000
    assert "alderson-fleet-alerts-auth-custom.pdf" in pdf.headers["content-disposition"]

    csv_resp = client.get("/alerts/export.csv?category=auth")
    assert csv_resp.status_code == 200 and csv_resp.headers["content-type"].startswith("text/csv")
    assert "SSH root login test" in csv_resp.text and "Sudoers file changed" not in csv_resp.text
    assert "When,Severity,Status,Category,Server,Title,Evidence" in csv_resp.text

    docx_resp = client.get("/alerts/export.docx?category=auth&status=new&template=custom&title=Custom+Alert+Report&subtitle=Board+view&prepared_by=Security+Team")
    assert docx_resp.status_code == 200
    assert "wordprocessingml" in docx_resp.headers["content-type"]
    doc = Document(io.BytesIO(docx_resp.content))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "Custom Alert Report" in text and "Board view" in text and "Security Team" in text
    assert len(doc.inline_shapes) >= 1, "Word report should embed a chart image"
    assert len(doc.tables) >= 2, "Word report should include summary and detail tables"


def test_compliance_exports_pdf_csv_xlsx_docx_with_filters(store, settings):
    _seed(store, settings)
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)

    pdf = client.get("/compliance/export.pdf?framework=pci_dss&status=fail&template=executive")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and len(pdf.content) > 10000
    assert "compliance-executive.pdf" in pdf.headers["content-disposition"]

    csv_resp = client.get("/compliance/export.csv?framework=pci_dss&status=fail")
    assert csv_resp.status_code == 200
    assert "RHEL9-PWD-02" in csv_resp.text
    assert "RHEL9-AUD-01" not in csv_resp.text

    xlsx_resp = client.get("/compliance/export.xlsx?framework=pci_dss&status=fail&template=custom&title=Custom+Compliance+Report&subtitle=Quarterly+review&prepared_by=GRC+Team")
    assert xlsx_resp.status_code == 200 and "spreadsheetml" in xlsx_resp.headers["content-type"]
    wb = load_workbook(io.BytesIO(xlsx_resp.content))
    assert {"Summary", "Requirements"}.issubset(wb.sheetnames)
    assert wb["Summary"]["A1"].value == "Custom Compliance Report"
    assert wb["Summary"]["A2"].value == "Quarterly review"
    assert len(wb["Summary"]._charts) >= 4, "Excel export should contain the dashboard charts"
    assert wb["Requirements"].max_row >= 2
    assert wb["Requirements"].auto_filter.ref is not None

    docx_resp = client.get("/compliance/export.docx?framework=pci_dss&status=fail&template=custom&title=Custom+Compliance+Report&subtitle=Quarterly+review&prepared_by=GRC+Team&footer=Internal")
    assert docx_resp.status_code == 200
    doc = Document(io.BytesIO(docx_resp.content))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "Custom Compliance Report" in text and "Quarterly review" in text and "GRC Team" in text
    assert len(doc.inline_shapes) >= 1
    assert len(doc.tables) >= 2


def test_report_template_resolution_bounds_custom_text():
    tpl = reporting.resolve_template("custom", default_title="Default", default_subtitle="Default sub",
                                     title="  My   report  ", subtitle="x" * 500, prepared_by="", footer="", accent="not-a-colour")
    assert tpl["title"] == "My report" and len(tpl["subtitle"]) == 320
    assert tpl["accent"] == reporting.DEFAULT_ACCENT and tpl["prepared_by"] == "Alderson Fleet"
    assert reporting.resolve_template("unknown", default_title="D", default_subtitle="S")["key"] == "audit"


def test_dashboard_chart_renders_detailed_png():
    from datetime import datetime, timezone, timedelta
    now = datetime(2026, 12, 29, 8, 0, tzinfo=timezone.utc)
    alert_rows = [{"ts": now + timedelta(hours=i // 3), "severity": "HIGH", "status": "new",
                   "category": "auth", "host": "vm-1", "title": f"SSH attempt {i % 3}"} for i in range(24)]
    alert_png = reporting.dashboard_chart_png("alerts", {}, alert_rows)
    assert alert_png.startswith(b"\x89PNG") and len(alert_png) > 40_000
    comp_rows = [{"host": "vm-1", "control": f"UB24-CTRL-{i % 4}", "result": ["pass", "fail", "not_verified"][i % 3]}
                 for i in range(30)]
    comp_png = reporting.dashboard_chart_png("compliance", {"pass": 4, "fail": 2, "not_verified": 1, "not_applicable": 0}, comp_rows)
    assert comp_png.startswith(b"\x89PNG") and len(comp_png) > 40_000


def test_exports_follow_the_language_and_long_titles_keep_the_path(store, settings):
    _seed(store, settings)
    client = TestClient(create_app(settings, store), follow_redirects=False)
    _login(client)
    client.cookies.set("alfleet_lang", "id")
    csv_resp = client.get("/alerts/export.csv")
    assert csv_resp.content.startswith(b"\xef\xbb\xbf")
    assert "Waktu,Tingkat,Status,Kategori,Server,Judul,Bukti" in csv_resp.text and "Tinggi" in csv_resp.text
    for url in ("/alerts/export.pdf", "/alerts/export.docx", "/alerts/export.pdf?q=nothing-matches", "/compliance/export.pdf",
                "/compliance/export.docx", "/compliance/export.xlsx"):
        assert client.get(url).status_code == 200, url
    assert client.get("/alerts/export.exe").status_code == 404
    short = reporting._middle("File integrity: modified /etc/ssh/sshd_config.d/50-redhat.conf", 40)
    assert len(short) == 40 and short.endswith("/50-redhat.conf")


def test_export_values_drop_control_characters():
    assert reporting._fmt_value("\x1b[31mred\x00\n") == "[31mred\n"
    assert reporting._safe_cell("\x1b=1+1") == "'=1+1"


def test_next_redirect_stays_local():
    from alderson_fleet.manager.app import _safe_next

    assert _safe_next("/alerts?q=a b") == "/alerts?q=a b"
    for bad in ("//evil.test", "/\\evil.test", "/\t/evil.test", "https://evil.test", ""):
        assert _safe_next(bad) == "/fleet"
