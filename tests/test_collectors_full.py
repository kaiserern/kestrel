from pathlib import Path
from typing import Any

from alderson_fleet.agent.readers import journal_terms, tail_files
from alderson_fleet.agent.spool import Spool
from alderson_fleet.manager.agents import DEFAULT_GROUP_CONFIG


def test_default_collect_reaches_all_logs_and_docker():
    collect = DEFAULT_GROUP_CONFIG["collect"]
    assert collect["journald_units"] == ["*"]
    assert collect["files"] == ["/var/log/**/*"]
    assert collect["docker"] is True
    assert journal_terms(["*"]) == []
    assert journal_terms(["all"]) == []

    # FIM stays on the safe default paths; scanning /opt or /usr/local walks huge
    # application trees and must not be enabled by default.
    fim_paths: Any = DEFAULT_GROUP_CONFIG["fim"]["paths"]
    assert "/opt" not in fim_paths
    assert "/usr/local" not in fim_paths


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
