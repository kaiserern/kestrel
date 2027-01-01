import os
from pathlib import Path

import pytest

from alderson_fleet.config import Settings
from alderson_fleet.manager.agents import ensure_default_group
from alderson_fleet.store import Store

ROOT = Path(__file__).resolve().parent.parent
TABLES = [
    "agents", "events", "alerts", "cases", "case_alerts", "case_notes", "sca_scans", "sca_results", "sca_policies",
    "fim_baseline", "fim_changes", "inventory", "vuln_scans", "vulns", "agent_tasks", "response_actions",
    "audit_log", "sessions", "enroll_tokens", "alert_state", "groups", "settings", "meta", "users",
    "manager_nodes", "cluster_lease", "ai_runs", "ai_steps",
    "incidents", "ip_activity", "event_hours", "custom_rules",
    "audit_events", "source_health", "agent_health", "host_posture", "ioc_feed_state", "network_events",
]


def _read_dsn(key: str) -> str:
    if os.environ.get(key):
        return os.environ[key]
    for line in (ROOT / ".env.local").read_text().splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError(f"{key} not found")


@pytest.fixture(scope="session")
def test_dsn() -> str:
    return _read_dsn("ALDFLEET_PG_TEST_DSN")


@pytest.fixture()
def store(test_dsn: str):
    s = Store(test_dsn)
    s.migrate()
    with s.conn() as c:
        c.execute("TRUNCATE " + ", ".join(TABLES) + " RESTART IDENTITY CASCADE")
        c.execute("INSERT INTO groups(name, config) VALUES ('default', '{}'::jsonb)")
        c.commit()
    ensure_default_group(s)
    yield s
    s.close()


@pytest.fixture()
def settings(test_dsn: str) -> Settings:
    return Settings(dsn=test_dsn, sidecar_url="http://127.0.0.1:1", telegram_token="", telegram_chat="",
                    event_retention_days=30)


class FakeSidecar:
    """Deterministic scorer replacement for ingest tests."""

    def __init__(self, tiers=None, fail: bool = False):
        self.tiers = list(tiers or [])
        self.fail = fail
        self.calls = 0

    def score_batch(self, items):
        self.calls += 1
        if self.fail:
            raise RuntimeError("sidecar down")
        out = []
        for i, _item in enumerate(items):
            tier = self.tiers[i] if i < len(self.tiers) else "allow"
            out.append({
                "tier": tier,
                "event_score": 1.23,
                "entity_score": 4.56,
                "syntax_hit": tier == "auto_block",
                "syntax_evidence": "sqli" if tier == "auto_block" else "",
                "template_key": f"tpl:{tier}",
            })
        return out


@pytest.fixture()
def fake_sidecar():
    return FakeSidecar
