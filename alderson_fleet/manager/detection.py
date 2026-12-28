"""Detection content: decoders, rules and known-bad indicators.

Wazuh-style decoders/rules reduced to something a small team can read: three
YAML files under ``alderson_fleet/detection/``. A decoder turns one raw log line
into named fields, a rule decides which combinations are worth an alert, and an
IoC list matches known-bad IPs, domains and hashes.

The engine is deterministic and independent of the ML sidecar: a rule hit is an
alert even when the model is down. Loading is cached by file mtime.
"""
from __future__ import annotations

import logging
import os
import re
import threading
from pathlib import Path

import yaml

from ..common import IPV4_RE
from ..config import Settings

DETECTION_DIR = Path(__file__).resolve().parent.parent / "detection"

_PREFIX_RE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s+)?"
    r"(?P<prog>[A-Za-z0-9_./-]+)(?:\[\d+\])?:\s?(?P<msg>.*)$"
)
_HTTP_LINE_RE = re.compile(r'"[A-Z]+ \S+ HTTP/\d(?:\.\d)?"')
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")

_lock = threading.Lock()
_cache: dict = {"key": None, "content": None}


class _Safe(dict):
    def __missing__(self, key):  # noqa: D401 - format_map helper
        return ""


def _program_and_message(raw: str, source: str) -> tuple[str, str]:
    match = _PREFIX_RE.match(raw or "")
    if match and not raw.startswith("type="):
        return match.group("prog").lower(), match.group("msg")
    low = (raw or "").lower()
    if raw.startswith("type=") and "audit(" in low:
        return "audit", raw
    if _HTTP_LINE_RE.search(raw or ""):
        return "http", raw
    src = (source or "").lower()
    # "ssh" covers Ubuntu's journald source (journald:ssh.service); sshd decoders accept both
    for name in ("sshd", "ssh", "sudo", "cron", "docker", "kernel", "audit", "systemd", "nginx", "apache", "http"):
        if name in src:
            return name, raw
    # journald:<identifier> — the identifier itself is the program (dpkg, dnf, gpasswd, atd, su, ...)
    ident = src.split(":", 1)[1] if ":" in src else src
    ident = ident[:-8] if ident.endswith(".service") else ident
    if ident and re.match(r"^[a-z0-9@_.-]+$", ident):
        return ident, raw
    return "", raw


def _compile(files: list[Path]) -> dict:
    decoders: list[dict] = []
    rules: list[dict] = []
    for path in files:
        if not path.exists():
            continue
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for dec in data.get("decoders") or []:
            programs = dec.get("program") or []
            if isinstance(programs, str):
                programs = [programs]
            decoders.append(
                {
                    "name": dec["name"],
                    "programs": [str(p).lower() for p in programs],
                    "regex": re.compile(dec["regex"], re.IGNORECASE),
                }
            )
        for rule in data.get("rules") or []:
            match = rule.get("match") or {}
            compiled = {
                "equals": {k: str(v).lower() for k, v in (match.get("equals") or {}).items()},
                "in": {k: [str(x).lower() for x in (v or [])] for k, v in (match.get("in") or {}).items()},
                "not_in": {k: [str(x).lower() for x in (v or [])] for k, v in (match.get("not_in") or {}).items()},
                "regex": {k: re.compile(v, re.IGNORECASE) for k, v in (match.get("regex") or {}).items()},
            }
            rules.append(
                {
                    "id": rule["id"],
                    "title": rule.get("title") or rule["id"],
                    "description": rule.get("description") or "",
                    "severity": str(rule.get("severity") or "MEDIUM").upper(),
                    "category": rule.get("category") or "audit",
                    "decoder": rule.get("decoder") or "*",
                    "entity_field": rule.get("entity_field") or "",
                    "tags": list(rule.get("tags") or []),
                    "match": compiled,
                }
            )
    return {"decoders": decoders, "rules": rules}


def _load_iocs(paths: list[Path]) -> dict:
    out = {"ips": set(), "domains": set(), "hashes": set()}
    for path in paths:
        if not path.exists():
            continue
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for ip in data.get("ips") or []:
            out["ips"].add(str(ip).strip())
        for dom in data.get("domains") or []:
            out["domains"].add(str(dom).strip().lower())
        for h in data.get("hashes") or []:
            out["hashes"].add(str(h).strip().lower())
    return out


def _ioc_paths(settings: Settings | None) -> list[Path]:
    paths = [DETECTION_DIR / "iocs.yaml"]
    extra = ""
    if settings is not None:
        extra = getattr(settings, "ioc_file", "") or ""
    extra = extra or os.environ.get("ALDFLEET_IOC_FILE", "")
    if extra:
        paths.append(Path(extra))
    return paths


def load_content(settings: Settings | None = None) -> dict:
    """Return compiled decoders/rules/iocs; reload when a file changes."""
    paths = [DETECTION_DIR / "decoders.yaml", DETECTION_DIR / "rules.yaml"]
    ioc_paths = _ioc_paths(settings)
    stamp = []
    for p in paths + ioc_paths:
        try:
            st = p.stat()
            stamp.append((str(p), st.st_mtime_ns, st.st_size))
        except OSError:
            stamp.append((str(p), 0, 0))
    key = tuple(stamp)
    with _lock:
        if _cache["key"] == key and _cache["content"] is not None:
            return _cache["content"]
        content = _compile(paths)
        content["iocs"] = _load_iocs(ioc_paths)
        _cache["key"] = key
        _cache["content"] = content
        return content


def content_stats(settings: Settings | None = None) -> dict:
    content = load_content(settings)
    return {
        "decoders": len(content["decoders"]),
        "rules": len(content["rules"]),
        "ioc_ips": len(content["iocs"]["ips"]),
        "ioc_domains": len(content["iocs"]["domains"]),
        "ioc_hashes": len(content["iocs"]["hashes"]),
    }


def _decode(content: dict, program: str, message: str) -> tuple[str, dict]:
    for dec in content["decoders"]:
        if "*" not in dec["programs"] and program not in dec["programs"]:
            continue
        match = dec["regex"].search(message or "")
        if match:
            return dec["name"], {k: (v or "") for k, v in match.groupdict().items()}
    return "", {}


def _conditions_ok(match: dict, ctx: dict) -> bool:
    low = {k: str(v).lower() for k, v in ctx.items()}
    for field, expected in match["equals"].items():
        if low.get(field, "") != expected:
            return False
    for field, values in match["in"].items():
        if low.get(field, "") not in values:
            return False
    for field, values in match["not_in"].items():
        if low.get(field, "") in values:
            return False
    for field, rx in match["regex"].items():
        if not rx.search(str(ctx.get(field, "") or "")):
            return False
    return True


def _ioc_hits(content: dict, raw: str, fields: dict) -> list[dict]:
    iocs = content["iocs"]
    hits: list[dict] = []
    if iocs["ips"]:
        candidates = {m.group(0) for m in IPV4_RE.finditer(raw or "")}
        candidates.update(str(v) for v in fields.values() if v)
        for ip in sorted(candidates & iocs["ips"]):
            hits.append({"kind": "ip", "value": ip})
    if iocs["domains"]:
        low = (raw or "").lower()
        for dom in sorted(d for d in iocs["domains"] if d and d in low):
            hits.append({"kind": "domain", "value": dom})
    if iocs["hashes"]:
        found = {m.group(0).lower() for m in _SHA256_RE.finditer(raw or "")}
        for h in sorted(found & iocs["hashes"]):
            hits.append({"kind": "sha256", "value": h})
    return hits


def detect_event(settings: Settings, agent_id: str, event: dict) -> list[dict]:
    """Run decoders, rules and IoC matching for one event.

    Returns alert payloads ready for ``create_alert`` (empty list when nothing
    fires). Never raises: detection must not break ingest.
    """
    try:
        content = load_content(settings)
        raw = str(event.get("raw") or "")
        source = str(event.get("source") or "")
        program, message = _program_and_message(raw, source)
        decoder_name, fields = _decode(content, program, message)
        ctx = _Safe(
            {
                **fields,
                "raw": raw,
                "message": message,
                "program": program,
                "category": str(event.get("category") or ""),
                "source": source,
                "host": str(event.get("host") or agent_id),
            }
        )
        out: list[dict] = []
        for rule in content["rules"]:
            if rule["decoder"] != "*" and rule["decoder"] != decoder_name:
                continue
            if not _conditions_ok(rule["match"], ctx):
                continue
            entity = str(ctx.get(rule["entity_field"], "") or "") if rule["entity_field"] else ""
            entity = entity or str(event.get("entity_id") or "")
            title = rule["title"].format_map(ctx).strip()[:200]
            description = rule["description"].format_map(ctx).strip()[:500]
            if rule["tags"]:
                description = f"{description} [{', '.join(rule['tags'])}]".strip()
            out.append(
                {
                    "ts": event.get("ts"),
                    "agent_id": agent_id,
                    "tier": "rule",
                    "severity": rule["severity"],
                    "category": rule["category"],
                    "source": source,
                    "surface": event.get("surface") or "",
                    "entity_id": entity[:200],
                    "template_key": f"rule:{rule['id']}",
                    "dedupe_key": f"{agent_id}|rule|{rule['id']}|{entity}",
                    "title": title,
                    "description": description,
                    "syntax_evidence": raw[:200],
                    "event_score": event.get("event_score"),
                    "entity_score": event.get("entity_score"),
                    "raw": raw,
                }
            )
        for hit in _ioc_hits(content, raw, fields):
            entity = hit["value"]
            out.append(
                {
                    "ts": event.get("ts"),
                    "agent_id": agent_id,
                    "tier": "rule",
                    "severity": "HIGH",
                    "category": "ioc",
                    "source": source,
                    "surface": event.get("surface") or "",
                    "entity_id": entity[:200],
                    "template_key": f"ioc:{hit['kind']}",
                    "dedupe_key": f"{agent_id}|ioc|{hit['kind']}|{entity}",
                    "title": f"Known-bad {hit['kind']} seen: {entity}"[:200],
                    "description": f"An event matched a known-bad indicator ({hit['kind']}).",
                    "syntax_evidence": raw[:200],
                    "event_score": event.get("event_score"),
                    "entity_score": event.get("entity_score"),
                    "raw": raw,
                }
            )
        return out
    except Exception:  # noqa: BLE001 - detection must never break ingest
        logging.getLogger(__name__).exception("detection failed; event not evaluated")
        return []
