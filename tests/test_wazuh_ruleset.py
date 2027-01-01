"""Wazuh CTI ruleset pack: load all imported rules and verify the condition engine."""
import json
import re
from pathlib import Path

import yaml

from alderson_fleet.config import Settings
from alderson_fleet.manager import detection

ST = Settings()
ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "alderson_fleet" / "detection" / "wazuh_rules.yaml"

W = "wz_"
ROOT_SSH_RULE = W + "6c47af5a-cb11-52de-b1e4-55daec23d704"


def _hits(raw, source="journald:sshd", category="auth"):
    return detection.detect_event(ST, "vm-office-01", {
        "raw": raw, "source": source, "category": category, "entity_id": "",
        "ts": None, "surface": "host_ebpf"})


def test_all_wazuh_rules_imported_and_loadable():
    data = yaml.safe_load(PACK.read_text())["rules"]
    assert len(data) == 635
    ids = {r["id"] for r in data}
    assert len(ids) == 635
    content = detection.load_content(ST)
    wazuh = [r for r in content["rules"] if r.get("source") == "wazuh"]
    assert len(wazuh) == 635
    assert {r["id"] for r in wazuh} == ids
    stats = detection.content_stats(ST)
    assert stats["rules_builtin"] == 106
    assert stats["rules_wazuh"] == 635
    assert stats["rules_wazuh_enabled"] == 210
    for r in data:
        assert r["title"] and r["description"]
        assert r["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        assert r["level"] in ("informational", "low", "medium", "high", "critical")
        assert r["match_wazuh"]["condition"]
        assert isinstance(r["match_wazuh"]["selections"], dict) and r["match_wazuh"]["selections"]


def test_every_wazuh_condition_parses_and_evaluates_without_raising():
    content = detection.load_content(ST)
    ctx = detection._Safe({
        "message": "sample log line", "process.name": "sshd", "user.name": "root",
        "event.kind": "event", "event.outcome": "success", "wazuh.integration.name": "syslog",
        "host.name": "h", "event.action": "x", "event.code": "1", "event.dataset": "ds",
        "process.command_line": "curl http://x", "process.args": "curl http://x",
        "file.path": "/etc/passwd", "source.ip": "203.0.113.5", "url.original": "/",
        "http.request.method": "GET", "process.executable": "/usr/bin/bash",
    })
    for rule in content["rules"]:
        if rule.get("source") != "wazuh":
            continue
        w = rule["wazuh"]
        assert w is not None and w["ast"] is not None
        assert isinstance(detection._wazuh_eval(w["ast"], w["selections"], ctx), bool)


def test_wazuh_condition_quantifiers_and_modifiers():
    compiled = detection._compile_wazuh({
        "condition": "selection_start and 1 of selection_tool_* and not filter_ok",
        "selections": {
            "selection_start": {"process.name": "bash"},
            "selection_tool_curl": {"process.command_line|contains": "curl"},
            "selection_tool_ncat": {"process.command_line|contains": "ncat"},
            "filter_ok": {"process.args|contains|all": ["health", "check"]},
        },
    })
    ast, sels = compiled["ast"], compiled["selections"]
    ctx = detection._Safe({"process.name": "bash", "process.command_line": "bash -c 'curl http://x'",
                           "process.args": "curl http://x"})
    assert detection._wazuh_eval(ast, sels, ctx) is True
    # no tool selection matched
    ctx2 = detection._Safe({"process.name": "bash", "process.command_line": "ls -la", "process.args": "ls"})
    assert detection._wazuh_eval(ast, sels, ctx2) is False
    # filter_ok matched -> negated
    ctx3 = detection._Safe({"process.name": "bash", "process.command_line": "curl http://x",
                            "process.args": "curl http://x health check"})
    assert detection._wazuh_eval(ast, sels, ctx3) is False

    all_of = detection._compile_wazuh({
        "condition": "all of selection_*",
        "selections": {"selection_a": {"process.name": "bash"}, "selection_b": {"process.name": "bash"}},
    })
    assert detection._wazuh_eval(all_of["ast"], all_of["selections"],
                                 detection._Safe({"process.name": "bash"})) is True
    assert detection._wazuh_eval(all_of["ast"], all_of["selections"],
                                 detection._Safe({"process.name": "sh"})) is False

    mods = detection._compile_wazuh({
        "condition": "selection",
        "selections": {"selection": {
            "process.name|re": "^ssh(d)?$",
            "message|contains|all": ["password", "root"],
            "file.path|startswith": "/etc/",
            "source.ip": "198.51.100.*",
        }},
    })
    assert detection._wazuh_eval(mods["ast"], mods["selections"], detection._Safe({
        "process.name": "sshd", "message": "Accepted password for root", "file.path": "/etc/shadow",
        "source.ip": "198.51.100.9"})) is True
    assert detection._wazuh_eval(mods["ast"], mods["selections"], detection._Safe({
        "process.name": "su", "message": "Accepted password for root", "file.path": "/etc/shadow",
        "source.ip": "198.51.100.9"})) is False


def test_wazuh_linux_root_ssh_rule_fires_and_near_miss_is_quiet():
    hits = _hits("sshd[9]: Accepted password for root from 198.51.100.9 port 4000 ssh2")
    by_id = {h["template_key"].removeprefix("rule:"): h for h in hits}
    assert ROOT_SSH_RULE in by_id
    hit = by_id[ROOT_SSH_RULE]
    assert hit["severity"] == "MEDIUM" and hit["rule_level"] == "medium"
    assert hit["rule_source"] == "wazuh" and hit["rule_product"] == "linux"
    assert "SSH root login" in hit["title"]
    assert "successful SSH login as root" in hit["description"]

    # public-key login for root must not trip the password rule
    hits = _hits("sshd[9]: Accepted publickey for root from 198.51.100.9 port 4000 ssh2")
    ids = {h["template_key"].removeprefix("rule:") for h in hits}
    assert ROOT_SSH_RULE not in ids


def test_wazuh_linux_kernel_module_rule_fires_on_journald():
    raw = "kernel: module verification failed: signature and/or required key missing - tainting kernel"
    hits = _hits(raw, source="journald:kernel", category="kernel")
    ids = {h["template_key"].removeprefix("rule:") for h in hits}
    assert W + "9861bab9-0c87-5109-add7-908325584558" in ids
