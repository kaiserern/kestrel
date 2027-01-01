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


def test_docker_events_become_lines_for_the_decoder():
    stopping: dict = {}
    def line(type_, action, ident="c1", **attrs):
        event = readers.parse_docker_event({"Type": type_, "Action": action, "time": 1, "Actor": {"ID": ident, "Attributes": attrs}}, stopping)
        return event and event["raw"]
    web = {"name": "web-1", "image": "nginx:1"}
    assert line("container", "die", exitCode="1", **web) == "dockerd: container die web-1 image=nginx:1 exit=1"
    line("container", "kill", signal="15", **web)
    assert line("container", "die", exitCode="143", **web).endswith("exit=143 stopped")
    assert line("container", "exec_start: /bin/bash", **web).endswith("shell=/bin/bash")
    assert line("container", "exec_start: /bin/sh -c curl localhost", **web) is None
    assert line("container", "health_status: healthy", **web) is None
    assert line("network", "connect", "n1", name="host", container="abcdef0123456789") == "dockerd: container connect abcdef012345 network=host"


def test_podman_journal_event_uses_the_same_line():
    event = readers.parse_journal_entry({"MESSAGE": "x", "PODMAN_EVENT": "died", "PODMAN_TYPE": "container",
                                         "PODMAN_NAME": "db", "PODMAN_IMAGE": "pg:16", "PODMAN_EXIT_CODE": "2"})
    assert event["raw"] == "dockerd: container die db image=pg:16 exit=2"


def test_open_log_files_follows_what_programs_write(tmp_path: Path, monkeypatch):
    log, data, link = tmp_path / "app" / "logs" / "out.txt", tmp_path / "db" / "000001.log", tmp_path / "secret"
    for path in (log, data):
        path.parent.mkdir(parents=True)
    monkeypatch.setattr(readers, "_open_logs", {"at": 0.0, "paths": set()})
    with open(log, "w") as a, open(data, "w") as b:
        a.write("hello\n"), a.flush(), b.write("x"), b.flush()
        found = readers.open_log_files()
    assert str(log) in found and str(data) not in found
    link.write_text("secret")
    log.unlink()
    log.symlink_to(link)
    assert str(log) not in readers.open_log_files()
