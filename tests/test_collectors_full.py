from pathlib import Path
from typing import Any

from alderson_fleet.agent.readers import _is_collectable_log, journal_terms, tail_files
from alderson_fleet.agent.spool import Spool
from alderson_fleet.manager.agents import DEFAULT_GROUP_CONFIG


def test_default_collect_reaches_all_logs_and_docker():
    collect = DEFAULT_GROUP_CONFIG["collect"]
    assert collect["journald_units"] == ["*"]
    assert collect["files"] == ["/var/log/**/*"]
    assert collect["docker"] is True
    assert journal_terms(["*"]) == []
    assert journal_terms(["all"]) == []

    # Broader FIM scope is enabled with targeted cache/build excludes.
    fim_paths: Any = DEFAULT_GROUP_CONFIG["fim"]["paths"]
    fim_exclude: Any = DEFAULT_GROUP_CONFIG["fim"]["exclude"]
    for p in ("/opt", "/usr/local", "/srv", "/home", "/var/backups", "/var/www"):
        assert p in fim_paths, p
    assert "/opt/**/pnpm-store" in fim_exclude
    assert "/home/**/node_modules" in fim_exclude


def test_tail_files_recursive_skips_binary_symlink_and_compressed(tmp_path: Path):
    spool = Spool(str(tmp_path / "spool.db"))
    root = tmp_path / "logs"
    (root / "nested").mkdir(parents=True)
    (root / "app.log").write_text("line one\nline two\n")
    (root / "nested" / "web.log").write_text("request ok\n")
    (root / "old.log.gz").write_text("compressed")
    outside = tmp_path / "secret.txt"
    outside.write_text("must not be read")
    (root / "linked.log").symlink_to(outside)

    events = tail_files(spool, [str(root / "**" / "*")], kind="file")
    sources = {e["source"] for e in events}
    raws = {e["raw"] for e in events}
    assert f"file:{root / 'app.log'}" in sources
    assert f"file:{root / 'nested' / 'web.log'}" in sources
    assert f"file:{root / 'old.log.gz'}" not in sources
    assert f"file:{root / 'linked.log'}" not in sources
    assert {"line one", "line two", "request ok"} <= raws
    assert "must not be read" not in raws


def test_rotated_and_binary_logs_are_not_collected_again():
    for name in ("secure-20261228", "messages.1", "app.log.2", "app.log-2026122801", "sa/sa28", "tallylog"):
        assert not _is_collectable_log(f"/var/log/{name}"), name
    for name in ("secure", "app-20261228.log", "postgresql-Mon.log"):
        assert _is_collectable_log(f"/var/log/{name}"), name
    # audit.log is read once by the auditd collector (raw lines + audit_events);
    # collecting it again here was the pre-0.28 duplicate pipeline.
    assert not _is_collectable_log("/var/log/audit/audit.log")


def test_wildcard_skips_syslog_copies_only_with_full_journal(tmp_path: Path, monkeypatch):
    from alderson_fleet.agent import readers

    log = tmp_path / "messages"
    log.write_text("one\n")
    monkeypatch.setattr(readers, "_SYSLOG_COPIES", {str(log)})
    spool = Spool(str(tmp_path / "spool.db"))
    assert tail_files(spool, [str(tmp_path / "mess*")], journal_all=True) == []
    assert [e["raw"] for e in tail_files(spool, [str(log)], journal_all=True)] == ["one"]
