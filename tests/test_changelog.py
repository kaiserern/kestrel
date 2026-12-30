"""Tests for the dashboard Changelog page and parser."""
import re

from fastapi.testclient import TestClient

from alderson_fleet.changelog import load_changelog, parse_changelog
from alderson_fleet.manager import security
from alderson_fleet.manager.app import create_app
from alderson_fleet.version import __version__

PASSWORD = "CorrectHorse12+"


def test_changelog_parser_reads_all_versions_newest_first():
    releases = load_changelog()
    assert releases, "CHANGELOG.md must contain releases"
    assert releases[0]["version"] == __version__
    assert releases[-1]["version"] == "0.2.0"
    versions = [r["version"] for r in releases]
    assert len(versions) == len(set(versions)) and len(versions) >= 31
    assert all(r["date"] and r["summary"] and r["items"] for r in releases)
    parsed = parse_changelog("## [9.9.9] - 2026-01-02\n**Summary:** Test.\n- One item.\n")
    assert parsed == [{"version": "9.9.9", "date": "2026-01-02", "summary": "Test.", "items": ["One item."]}]


def test_no_two_routes_share_a_method_and_path(store, settings):
    seen = [(m, re.sub(r"\{[^}]+\}", "{}", r.path)) for r in create_app(settings, store).routes
            for m in (getattr(r, "methods", None) or ())]
    assert sorted(seen) == sorted(set(seen))

def test_changelog_page_requires_login_and_lists_releases(store, settings):
    store.execute("INSERT INTO users(username, password_hash, role) VALUES ('admin', %s, 'admin')",
                  (security.hash_password(PASSWORD),))
    client = TestClient(create_app(settings, store), follow_redirects=False)
    assert client.get("/changelog").status_code in (303, 307, 401)
    pre = re.search(r'name="precsrf" value="([^"]+)"', client.get("/login").text).group(1)
    client.post("/login", data={"username": "admin", "password": PASSWORD, "precsrf": pre})
    page = client.get("/changelog")
    assert page.status_code == 200
    assert "Changelog" in page.text and f"v{__version__}" in page.text
    assert "v0.2.0" in page.text and "First public release" in page.text
    assert "AI analyst" in page.text and "Warm Command Center" in page.text
    assert 'href="/changelog"' in page.text
