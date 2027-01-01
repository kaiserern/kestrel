"""Detection content: decoders, rules and known-bad indicators.

Wazuh-style decoders/rules reduced to something a small team can read: three
YAML files under ``alderson_fleet/detection/``. A decoder turns one raw log line
into named fields, a rule decides which combinations are worth an alert, and an
IoC list matches known-bad IPs, domains and hashes.

The engine is deterministic and independent of the ML sidecar: a rule hit is an
alert even when the model is down. Loading is cached by file mtime.
"""
from __future__ import annotations

import fnmatch
import logging
import os
import re
import threading
import time
from pathlib import Path

import yaml

from ..common import IPV4_RE
from ..config import Settings

DETECTION_DIR = Path(__file__).resolve().parent.parent / "detection"

_PREFIX_RE = re.compile(
    r"^(?:(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+)?"
    r"(?P<prog>[A-Za-z0-9_./-]+)(?:\[\d+\])?:\s?(?P<msg>.*)$"
)
_HTTP_LINE_RE = re.compile(r'"[A-Z]+ \S+ HTTP/\d(?:\.\d)?"')
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")

_lock = threading.Lock()
_cache: dict = {"key": None, "content": None, "checked": 0.0, "paths": None}
_CONTENT_TTL = 1.0


class _Safe(dict):
    def __missing__(self, key):  # noqa: D401 - format_map helper
        return ""


# --------------------------------------------------------------- Wazuh CTI rules
# Imported Wazuh 5 rules carry a `match_wazuh` block: a boolean condition over
# named selections. Selections map ECS-ish fields (+ optional modifiers
# |contains, |re, |startswith, |endswith and |all) to values.

_COND_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_.*-]+)")


class _CondParser:
    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.i = 0

    def peek(self) -> str:
        return self.tokens[self.i] if self.i < len(self.tokens) else ""

    def take(self) -> str:
        tok = self.peek()
        self.i += 1
        return tok

    def parse_or(self):
        node = self.parse_and()
        while self.peek() == "or":
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() == "and":
            self.take()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_atom(self):
        tok = self.take()
        if tok == "(":
            node = self.parse_or()
            if self.peek() == ")":
                self.take()
            return node
        if not tok:
            raise ValueError("empty condition")
        # Sigma-style quantifiers: "1 of selection_*", "all of selection_*"
        if tok == "of" or (self.peek() == "of" and (tok == "all" or tok.isdigit())):
            if tok == "of":
                raise ValueError("unexpected of")
            self.take()
            pattern = self.take()
            if not pattern:
                raise ValueError("missing quantifier pattern")
            return ("of", "all" if tok == "all" else "count:" + tok, pattern)
        return ("id", tok)


def _parse_wazuh_condition(condition: str):
    tokens = [m.group(1) for m in _COND_TOKEN_RE.finditer(condition or "")]
    if not tokens:
        return None
    parser = _CondParser(tokens)
    node = parser.parse_or()
    if parser.i != len(tokens):
        raise ValueError("trailing tokens in condition")
    return node


def _compile_wazuh_selection(selection: dict) -> list[dict]:
    out = []
    for key, expected in (selection or {}).items():
        parts = str(key).split("|")
        field = parts[0].strip()
        mods = [p.strip().lower() for p in parts[1:] if p.strip()]
        values = expected if isinstance(expected, list) else [expected]
        values = [str(v).lower() for v in values]
        out.append({"field": field, "mods": set(mods), "values": values})
    return out


def _wazuh_required_fields(node, selections: dict) -> set[str]:
    """Fields that must be present for this condition to have any chance to match."""
    kind = node[0]
    if kind == "id":
        return {c["field"] for c in selections.get(node[1], [])}
    if kind == "not":
        return set()
    if kind == "and":
        return _wazuh_required_fields(node[1], selections) | _wazuh_required_fields(node[2], selections)
    if kind == "or":
        return _wazuh_required_fields(node[1], selections) & _wazuh_required_fields(node[2], selections)
    if kind == "of":
        _, mode, pattern = node
        names = [name for name in selections if fnmatch.fnmatchcase(name, pattern)]
        if not names:
            return set()
        if mode == "all":
            req = set()
            for name in names:
                req |= {c["field"] for c in selections[name]}
            return req
        return set()
    return set()


def _compile_wazuh(block: dict) -> dict | None:
    condition = str(block.get("condition") or "")
    selections = block.get("selections") or {}
    ast = _parse_wazuh_condition(condition)
    if ast is None:
        return None
    compiled = {str(name): _compile_wazuh_selection(sel) for name, sel in selections.items()}
    required = _wazuh_required_fields(ast, compiled)
    return {"ast": ast, "selections": compiled, "required": sorted(required)}


def _wazuh_field_matches(field: str, constraint: dict, ctx: dict) -> bool:
    if field not in ctx:
        return False
    actual = str(ctx.get(field) or "")
    low = actual.lower()
    mods = constraint["mods"]
    values = constraint["values"]
    need_all = "all" in mods
    if not values:
        return False

    def one_ok(expected: str) -> bool:
        if "re" in mods:
            try:
                return bool(re.search(expected, actual, re.IGNORECASE))
            except re.error:
                return False
        if "contains" in mods:
            return expected in low if expected else True
        if "startswith" in mods:
            return low.startswith(expected)
        if "endswith" in mods:
            return low.endswith(expected)
        if expected == "*":
            return bool(actual)
        if "*" in expected or "?" in expected:
            return fnmatch.fnmatchcase(low, expected)
        return low == expected

    if need_all:
        return all(one_ok(v) for v in values)
    return any(one_ok(v) for v in values)


def _wazuh_eval(node, selections: dict, ctx: dict) -> bool:
    kind = node[0]
    if kind == "id":
        sel = selections.get(node[1])
        if sel is None:
            return False
        return all(_wazuh_field_matches(c["field"], c, ctx) for c in sel)
    if kind == "of":
        _, mode, pattern = node
        names = [name for name in selections if fnmatch.fnmatchcase(name, pattern)]
        if not names:
            return False
        hits = sum(1 for name in names
                   if all(_wazuh_field_matches(c["field"], c, ctx) for c in selections[name]))
        if mode == "all":
            return hits == len(names)
        need = int(mode.split(":", 1)[1])
        return hits >= need
    if kind == "not":
        return not _wazuh_eval(node[1], selections, ctx)
    if kind == "and":
        return _wazuh_eval(node[1], selections, ctx) and _wazuh_eval(node[2], selections, ctx)
    if kind == "or":
        return _wazuh_eval(node[1], selections, ctx) or _wazuh_eval(node[2], selections, ctx)
    return False


_PRODUCT_PROGRAMS = {
    "auditd": {"audit"},
    "docker": {"docker", "dockerd"},
    "apache-http": {"apache", "http", "nginx"},
    "haproxy": {"haproxy"},
    "linux": {"syslog", "sshd", "ssh", "sudo", "su", "kernel", "systemd", "systemd-logind", "cron",
              "dockerd", "docker", "audit", "atd", "groupadd", "gpasswd", "chpasswd", "useradd", "dpkg", "dnf"},
}


def _wazuh_product_ok(product: str, program: str) -> bool:
    if not product:
        return True
    if product in _PRODUCT_PROGRAMS:
        return program in _PRODUCT_PROGRAMS[product]
    # normalized-* / wazuh-* rules rely on their own field selections; evaluate
    # them but fields absent from our events naturally never match.
    return product.startswith(("normalized-", "wazuh-"))


def _derive_outcome(text: str) -> str:
    low = (text or "").lower()
    fail = ("fail", "failure", "denied", "invalid", "reject", "refused", "not allowed", "incorrect", "error", "segfault")
    ok = ("accepted", "success", "successful", "opened", "succeeded", "allowed", "started")
    if any(w in low for w in fail):
        return "failure"
    if any(w in low for w in ok):
        return "success"
    return ""


def _integration_for(program: str) -> str:
    if program in ("docker", "dockerd"):
        return "docker"
    if program in ("apache", "http", "nginx"):
        return "apache-http"
    if program == "haproxy":
        return "haproxy"
    if program == "audit":
        return "auditd"
    return "syslog"


# Other names a service logs under (RHEL 10 / OpenSSH 9.8 split sshd; RHEL calls Apache httpd).
_PROGRAM_ALIASES = {"sshd-session": "sshd", "sshd-auth": "sshd", "httpd": "apache", "apache2": "apache",
                    "auditd": "audit", "crond": "cron"}
# Programs that keep their name even when the line contains an HTTP request.
_KEEPS_NAME = {"haproxy", "nginx", "apache", "sshd", "sudo", "kernel", "systemd", "cron"}
_IDENT_RE = re.compile(r"^[a-z0-9@_.-]+$")
_EXECVE_ARG_RE = re.compile(r'\ba(\d+)(?:\[\d+\])?=("[^"]*"|\S+)')
_HEX_RE = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")


def _program_and_message(raw: str, source: str) -> tuple[str, str]:
    """Keep in step with program_and_message in alderson-detect/src/main.rs."""
    raw = raw or ""
    if raw.startswith("type=") and "audit(" in raw.lower():
        return "audit", raw
    src = (source or "").lower()
    match = None if raw.startswith("type=") else _PREFIX_RE.match(raw)
    prog, msg = (match.group("prog").lower(), match.group("msg")) if match else ("", raw)
    if "0" <= prog[:1] <= "9":  # a timestamp, not a program
        prog, msg = "", raw
    if src.startswith("journald:"):
        # journald already names the program; "nginx[12]: segfault" from the kernel is a kernel line
        ident = src[9:]
        ident = ident[:-8] if ident.endswith(".service") else ident
        if _IDENT_RE.match(ident):
            if ident != prog:
                prog, msg = ident, raw
    prog = _PROGRAM_ALIASES.get(prog, prog)
    if prog not in _KEEPS_NAME and _HTTP_LINE_RE.search(raw):
        return "http", msg
    if prog:
        return prog, msg
    # "ssh" covers Ubuntu's journald source (journald:ssh.service); sshd decoders accept both
    for name in ("sshd", "ssh", "sudo", "cron", "docker", "kernel", "audit", "systemd", "nginx", "apache", "http", "haproxy"):
        if name in src:
            return name, raw
    ident = src.split(":", 1)[1] if ":" in src else src
    ident = ident[:-8] if ident.endswith(".service") else ident
    if _IDENT_RE.match(ident):
        return ident, raw
    return "", raw


def _execve_args(raw: str) -> list[str]:
    """The plain arguments of an auditd EXECVE record.

    The kernel writes them as a0="sh" a1="-c" a2=<hex when it has spaces or quotes>, so a rule
    that looks for `curl x | sh` never saw it in the raw line.
    """
    args: dict[int, str] = {}
    for index, value in _EXECVE_ARG_RE.findall(raw):
        if value.startswith('"'):
            text = value.strip('"')
        elif value == "(null)":
            text = ""
        elif _HEX_RE.match(value):
            text = bytes.fromhex(value).decode("utf-8", "replace").replace("\x00", " ").replace("\n", "; ")
        else:
            text = value
        args[int(index)] = args.get(int(index), "") + text
    return [args[i] for i in sorted(args)]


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
            wazuh_block = rule.get("match_wazuh")
            wazuh = None
            if isinstance(wazuh_block, dict):
                try:
                    wazuh = _compile_wazuh(wazuh_block)
                except Exception:  # noqa: BLE001 - a bad condition skips the rule
                    wazuh = None
                if wazuh is None:
                    continue
                compiled = None
            else:
                match = rule.get("match") or {}
                compiled = {
                    "equals": {k: str(v).lower() for k, v in (match.get("equals") or {}).items()},
                    "in": {k: [str(x).lower() for x in (v or [])] for k, v in (match.get("in") or {}).items()},
                    "not_in": {k: [str(x).lower() for x in (v or [])] for k, v in (match.get("not_in") or {}).items()},
                    "regex": {k: re.compile(v, re.IGNORECASE) for k, v in (match.get("regex") or {}).items()},
                }
            severity = str(rule.get("severity") or "MEDIUM").upper()
            source = str(rule.get("source") or "builtin")
            rules.append(
                {
                    "id": rule["id"],
                    "title": rule.get("title") or rule["id"],
                    "description": rule.get("description") or "",
                    "severity": severity,
                    "category": rule.get("category") or "audit",
                    "decoder": rule.get("decoder") or "*",
                    "entity_field": rule.get("entity_field") or "",
                    "tags": [str(t) for t in (rule.get("tags") or [])],
                    "level": str(rule.get("level") or severity.lower()),
                    "source": source,
                    "product": str(rule.get("product") or ""),
                    "enabled": bool(rule.get("enabled", True)),
                    "match": compiled,
                    "wazuh": wazuh,
                    "wazuh_id": str(rule.get("wazuh_id") or ""),
                    "references": list(rule.get("references") or []),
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


def _index_content(content: dict) -> dict:
    """Pre-split enabled rules so hot-path detection does not scan all 300+ rules."""
    builtin: list[dict] = []
    builtin_by_decoder: dict[str, list[dict]] = {}
    builtin_wildcard: list[dict] = []
    wazuh_any: list[dict] = []
    wazuh_by_program: dict[str, list[dict]] = {}
    for order, rule in enumerate(content["rules"]):
        rule["_order"] = order
        if not rule.get("enabled", True):
            continue
        if rule.get("source") != "wazuh":
            builtin.append(rule)
            decoder = rule.get("decoder") or "*"
            if decoder == "*":
                builtin_wildcard.append(rule)
            else:
                builtin_by_decoder.setdefault(decoder, []).append(rule)
            continue
        product = rule.get("product") or ""
        if not product or product.startswith(("normalized-", "wazuh-")):
            wazuh_any.append(rule)
        elif product in _PRODUCT_PROGRAMS:
            for prog in _PRODUCT_PROGRAMS[product]:
                wazuh_by_program.setdefault(prog, []).append(rule)
    content["_builtin_rules"] = builtin
    content["_builtin_by_decoder"] = builtin_by_decoder
    content["_builtin_wildcard"] = builtin_wildcard
    content["_wazuh_any"] = wazuh_any
    content["_wazuh_by_program"] = wazuh_by_program
    dec_by_prog: dict[str, list[dict]] = {}
    dec_wild: list[dict] = []
    for dec in content["decoders"]:
        progs = dec.get("programs") or []
        if "*" in progs:
            dec_wild.append(dec)
        for prog in progs:
            if prog != "*":
                dec_by_prog.setdefault(prog, []).append(dec)
    # preserve original decoder order for each program
    order = {id(d): i for i, d in enumerate(content["decoders"])}
    for prog in dec_by_prog:
        dec_by_prog[prog] = sorted(dec_by_prog[prog] + dec_wild, key=lambda d: order.get(id(d), 0))
    content["_decoders_by_program"] = dec_by_prog
    content["_decoders_wildcard"] = dec_wild
    return content


def load_content(settings: Settings | None = None) -> dict:
    """Return compiled decoders/rules/iocs; reload when a file changes."""
    extra = ""
    if settings is not None:
        extra = getattr(settings, "ioc_file", "") or ""
    extra = extra or os.environ.get("ALDFLEET_IOC_FILE", "")
    now = time.monotonic()
    with _lock:
        if (_cache["content"] is not None and _cache.get("extra") == extra
                and (now - _cache["checked"]) < _CONTENT_TTL):
            return _cache["content"]
    paths = [DETECTION_DIR / "decoders.yaml", DETECTION_DIR / "rules.yaml", DETECTION_DIR / "wazuh_rules.yaml"]
    ioc_paths = _ioc_paths(settings)
    path_key = tuple(str(p) for p in paths + ioc_paths)
    with _lock:
        if (_cache["content"] is not None and _cache["paths"] == path_key
                and (now - _cache["checked"]) < _CONTENT_TTL):
            return _cache["content"]
        stamp = []
        for p in paths + ioc_paths:
            try:
                st = p.stat()
                stamp.append((str(p), st.st_mtime_ns, st.st_size))
            except OSError:
                stamp.append((str(p), 0, 0))
        key = tuple(stamp)
        if _cache["key"] == key and _cache["content"] is not None:
            _cache["checked"] = now
            _cache["paths"] = path_key
            _cache["extra"] = extra
            return _cache["content"]
        content = _index_content(_compile(paths))
        content["iocs"] = _load_iocs(ioc_paths)
        _cache["key"] = key
        _cache["content"] = content
        _cache["checked"] = now
        _cache["paths"] = path_key
        _cache["extra"] = extra
        return content


def export_rules(settings: Settings | None = None) -> dict:
    """Serializable rule/decoder/IoC bundle for the Rust detection worker."""
    content = load_content(settings)

    def rx(value):
        return getattr(value, "pattern", str(value))

    decoders = [
        {"name": d["name"], "programs": list(d.get("programs") or []), "regex": rx(d["regex"])}
        for d in content.get("decoders", [])
    ]

    def wazuh_rule(rule: dict) -> dict:
        w = rule.get("wazuh") or {}
        selections = {}
        for name, constraints in (w.get("selections") or {}).items():
            selections[name] = [
                {"field": c["field"], "mods": sorted(c.get("mods") or []), "values": list(c.get("values") or [])}
                for c in constraints
            ]
        return {
            "id": rule["id"], "title": rule["title"], "description": rule.get("description") or "",
            "severity": rule["severity"], "category": rule.get("category") or "audit",
            "decoder": rule.get("decoder") or "*", "entity_field": rule.get("entity_field") or "",
            "tags": list(rule.get("tags") or []), "level": rule.get("level") or "",
            "source": rule.get("source") or "wazuh", "product": rule.get("product") or "",
            "enabled": bool(rule.get("enabled", True)),
            "wazuh_id": rule.get("wazuh_id") or "",
            "ast": w.get("ast"), "selections": selections, "required": list(w.get("required") or []),
        }

    builtin = []
    for rule in content.get("_builtin_rules", []):
        m = rule.get("match") or {}
        builtin.append({
            "id": rule["id"], "title": rule["title"], "description": rule.get("description") or "",
            "severity": rule["severity"], "category": rule.get("category") or "audit",
            "decoder": rule.get("decoder") or "*", "entity_field": rule.get("entity_field") or "",
            "tags": list(rule.get("tags") or []), "level": rule.get("level") or "",
            "source": rule.get("source") or "builtin", "product": rule.get("product") or "",
            "order": int(rule.get("_order", 0)),
            "match": {
                "equals": dict(m.get("equals") or {}),
                "in": {k: list(v or []) for k, v in (m.get("in") or {}).items()},
                "not_in": {k: list(v or []) for k, v in (m.get("not_in") or {}).items()},
                "regex": {k: rx(v) for k, v in (m.get("regex") or {}).items()},
            },
        })
    wazuh_all = [rule for rule in content.get("rules", []) if rule.get("source") == "wazuh" and rule.get("enabled", True)]
    return {
        "decoders": decoders,
        "builtin": builtin,
        "builtin_wildcard": [r["id"] for r in content.get("_builtin_wildcard", [])],
        "wazuh": [wazuh_rule(r) for r in wazuh_all],
        "product_programs": {k: sorted(v) for k, v in _PRODUCT_PROGRAMS.items()},
        "iocs": {k: sorted(v) for k, v in content.get("iocs", {}).items()},
    }


def content_stats(settings: Settings | None = None) -> dict:
    content = load_content(settings)
    wazuh_all = [r for r in content["rules"] if r.get("source") == "wazuh"]
    return {
        "decoders": len(content["decoders"]),
        "rules": len(content["rules"]),
        "rules_builtin": len(content["rules"]) - len(wazuh_all),
        "rules_wazuh": len(wazuh_all),
        "rules_wazuh_enabled": sum(1 for r in wazuh_all if r.get("enabled")),
        "ioc_ips": len(content["iocs"]["ips"]),
        "ioc_domains": len(content["iocs"]["domains"]),
        "ioc_hashes": len(content["iocs"]["hashes"]),
    }


def _decode(content: dict, program: str, message: str) -> tuple[str, dict]:
    decoders = content.get("_decoders_by_program", {}).get(program, content.get("_decoders_wildcard", content["decoders"]))
    for dec in decoders:
        match = dec["regex"].search(message or "")
        if match:
            return dec["name"], {k: (v or "") for k, v in match.groupdict().items()}
    return "", {}


def _conditions_ok(match: dict, ctx: dict, low: dict | None = None) -> bool:
    low = low if low is not None else {k: str(v).lower() for k, v in ctx.items()}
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
        # Feed lists can hold tens of thousands of domains; never scan the whole list
        # per event. Extract domain-shaped tokens from the line and test suffixes.
        seen: set[str] = set()
        for match in _DOMAIN_RE.finditer(raw or ""):
            labels = match.group(0).lower().rstrip(".").split(".")
            for i in range(len(labels) - 1):
                candidate = ".".join(labels[i:])
                if candidate in iocs["domains"] and candidate not in seen:
                    seen.add(candidate)
                    hits.append({"kind": "domain", "value": candidate})
    if iocs["hashes"]:
        found = {m.group(0).lower() for m in _SHA256_RE.finditer(raw or "")}
        for h in sorted(found & iocs["hashes"]):
            hits.append({"kind": "sha256", "value": h})
    return hits


def _fmt_template(text: str, ctx: dict) -> str:
    """Fill {field} / {a.b} placeholders without Python's attribute lookup."""
    def repl(m):
        return str(ctx.get(m.group(1), "") or "")
    return re.sub(r"\{([A-Za-z0-9_.-]+)\}", repl, text or "")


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
        # text: what the rules look at; raw stays the original line in the alert
        text, command = raw, ""
        if raw.startswith("type=EXECVE"):
            argv = _execve_args(raw)
            command = " ".join(argv)
            if command.strip():
                text = message = command
                fields = {**fields, "exe": argv[0], "args": command, "command": command}
        host = str(event.get("host") or agent_id)
        base_ctx = {
            **fields,
            "raw": text,
            "message": message,
            "program": program,
            "category": str(event.get("category") or ""),
            "source": source,
            "host": host,
        }
        # ECS-style aliases consumed by the imported Wazuh rules (and their
        # {field.path} title templates).
        audit_type = ""
        if raw.startswith("type="):
            am = re.match(r"type=([A-Z0-9_]+)", raw)
            audit_type = am.group(1) if am else ""
        exe_path = fields.get("exe") or ""
        proc_name = program
        if program == "audit":
            if fields.get("comm"):
                proc_name = fields["comm"]
            elif exe_path:
                proc_name = exe_path.rsplit("/", 1)[-1]
        action_value = fields.get("action") or fields.get("verb") or ""
        if program == "audit" and not action_value:
            if audit_type == "EXECVE" or (audit_type == "SYSCALL" and
                                          str(fields.get("success") or "").lower() in ("yes", "1", "true")):
                action_value = "started"
        dataset = _integration_for(program)
        event_code = audit_type or fields.get("type") or ""
        outcome = _derive_outcome(f"{text} {message}")
        url_path = url_query = ""
        if decoder_name == "http_access":
            url_path, _, url_query = (fields.get("path") or "").partition("?")
            if program == "haproxy":
                action_value = "http-request"
        elif decoder_name == "docker_event":
            event_code = f"exec_start: {fields['shell']}" if fields.get("shell") else action_value
            outcome = "failure" if (fields.get("exit") or "0") != "0" and not fields.get("stopped") else "success"
        ecs_category = {
            "auth": "authentication", "http": "web", "audit": "process",
            "docker": "process", "systemd": "host", "kernel": "host",
        }.get(str(event.get("category") or ""), str(event.get("category") or ""))
        wazuh_ctx = {
            "message": message or text,
            "process.name": proc_name,
            "process.command_line": fields.get("command") or fields.get("args") or fields.get("msg") or "",
            "process.executable": exe_path,
            "process.args": fields.get("args") or fields.get("command") or "",
            "process.pid": fields.get("pid") or "",
            "user.name": fields.get("user") or fields.get("actor") or "",
            "user.target.name": fields.get("runas") or fields.get("user") or "",
            "source.ip": fields.get("src_ip") or "",
            "source.address": fields.get("src_ip") or "",
            "destination.port": fields.get("port") or "",
            "file.path": fields.get("path") or "",
            "url.original": fields.get("path") or "",
            "http.request.method": fields.get("method") or "",
            "event.action": action_value,
            "event.code": event_code,
            "event.dataset": dataset,
            "event.category": ecs_category,
            "event.kind": "event",
            "event.outcome": outcome,
            "wazuh.integration.name": _integration_for(program),
            "host.name": host,
            "log.level": fields.get("level") or "",
            "url.path": url_path,
            "url.query": url_query,
            "http.response.status_code": fields.get("status") or "",
            "http.request.referrer": fields.get("ref") or "",
            "user_agent.original": fields.get("ua") or "",
            "group.name": fields.get("group") or "",
            "package.name": fields.get("pkg") or "",
            "service.name": fields.get("unit") or "",
            "container.name": fields.get("container") or "",
            "container.image.name": fields.get("image") or "",
            "orchestrator.resource.type": fields.get("rtype") or "",
            "network.name": fields.get("network") or "",
        }
        ctx = _Safe({**base_ctx, **wazuh_ctx})
        low_ctx = {k: str(v).lower() for k, v in ctx.items()}
        out: list[dict] = []
        builtin_rules = content["_builtin_by_decoder"].get(decoder_name, []) + content["_builtin_wildcard"]
        builtin_rules.sort(key=lambda r: r.get("_order", 0))
        rules = builtin_rules + content["_wazuh_any"] + content["_wazuh_by_program"].get(program, [])
        for rule in rules:
            if rule.get("source") == "wazuh":
                wazuh = rule.get("wazuh")
                if not wazuh:
                    continue
                req = wazuh.get("required") or []
                if req and any(not str(ctx.get(f, "") or "") for f in req):
                    continue
                if not _wazuh_eval(wazuh["ast"], wazuh["selections"], ctx):
                    continue
            else:
                if rule["decoder"] != "*" and rule["decoder"] != decoder_name:
                    continue
                if not _conditions_ok(rule["match"], ctx, low_ctx):
                    continue
            entity = str(ctx.get(rule["entity_field"], "") or "") if rule["entity_field"] else ""
            if not entity and rule.get("source") == "wazuh":
                entity = str(ctx.get("source.ip") or ctx.get("file.path") or ctx.get("user.name")
                             or ctx.get("host.name") or "")
            entity = entity or command[:200] or str(event.get("entity_id") or "")
            title = _fmt_template(rule["title"], ctx).strip()[:200]
            description = _fmt_template(rule["description"], ctx).strip()[:1000]
            if rule["tags"]:
                description = f"{description} [{', '.join(rule['tags'])}]".strip()
            out.append(
                {
                    "ts": event.get("ts"),
                    "agent_id": agent_id,
                    "tier": "rule",
                    "severity": rule["severity"],
                    "rule_level": rule.get("level") or rule["severity"].lower(),
                    "rule_source": rule.get("source") or "builtin",
                    "rule_tags": ", ".join(rule.get("tags") or []),
                    "rule_product": rule.get("product") or "",
                    "category": rule["category"],
                    "source": source,
                    "surface": event.get("surface") or "",
                    "entity_id": entity[:200],
                    "template_key": f"rule:{rule['id']}",
                    "dedupe_key": f"{agent_id}|rule|{rule['id']}|{entity}",
                    "title": title,
                    "description": description,
                    "syntax_evidence": text[:200],
                    "event_score": event.get("event_score"),
                    "entity_score": event.get("entity_score"),
                    "raw": raw,
                }
            )
        for hit in _ioc_hits(content, text, fields):
            entity = hit["value"]
            out.append(
                {
                    "ts": event.get("ts"),
                    "agent_id": agent_id,
                    "tier": "rule",
                    "severity": "HIGH",
                    "rule_level": "high",
                    "rule_source": "ioc",
                    "rule_tags": "ioc",
                    "rule_product": "",
                    "category": "ioc",
                    "source": source,
                    "surface": event.get("surface") or "",
                    "entity_id": entity[:200],
                    "template_key": f"ioc:{hit['kind']}",
                    "dedupe_key": f"{agent_id}|ioc|{hit['kind']}|{entity}",
                    "title": f"Known-bad {hit['kind']} seen: {entity}"[:200],
                    "description": f"An event matched a known-bad indicator ({hit['kind']}).",
                    "syntax_evidence": text[:200],
                    "event_score": event.get("event_score"),
                    "entity_score": event.get("entity_score"),
                    "raw": raw,
                }
            )
        return out
    except Exception:  # noqa: BLE001 - detection must never break ingest
        logging.getLogger(__name__).exception("detection failed; event not evaluated")
        return []
