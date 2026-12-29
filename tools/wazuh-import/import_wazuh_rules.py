#!/usr/bin/env python3
"""Import the Wazuh 5 CTI ruleset into Alderson Fleet's rule pack.

Input is the CTI ruleset snapshot (JSON-lines z-stream inside
`ruleset.stable.zip` from wazuh-indexer-content-manager). Each line is a record
{"payload": {"document": {...}}}; documents with a `detection` block are rules.

Usage:
  python3 tools/wazuh-import/import_wazuh_rules.py --snapshot /tmp/wazuh-ruleset.json \
      --out alderson_fleet/detection/wazuh_rules.yaml
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

CATEGORY_MAP = {
    "auditd": "audit",
    "linux": "audit",
    "docker": "docker",
    "apache-http": "http",
    "haproxy": "http",
    "wazuh-fim": "file",
    "wazuh-vd": "vulnerability",
    "wazuh-sca": "configuration",
    "wazuh-rootcheck": "configuration",
    "wazuh-ioc": "ioc",
    "normalized-identity": "auth",
    "normalized-authentication": "auth",
    "normalized-network": "network",
    "normalized-config-changes": "audit",
    "normalized-host": "system",
    "normalized-threats": "ioc",
    "windows-sysmon": "windows",
    "windows-security": "windows",
    "windows-powershell": "windows",
    "windows-defender": "windows",
    "windows-system": "windows",
    "windows": "windows",
    "aws": "cloud",
    "azure": "cloud",
    "gcp": "cloud",
    "o365": "cloud",
    "github": "cloud",
    "cloud-detection": "cloud",
}

SEVERITY_MAP = {
    "informational": "LOW",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}

# Products whose events our Linux agent/log pipeline can actually produce.
# Rules from other products are still stored in the pack (for the rule catalog)
# but are not evaluated on events whose source cannot match them.
SUPPORTED_PRODUCTS = {
    "auditd", "linux", "docker", "apache-http", "haproxy",
    "wazuh-fim", "wazuh-vd", "wazuh-sca", "wazuh-rootcheck", "wazuh-ioc",
    "normalized-identity", "normalized-host", "normalized-authentication",
    "normalized-network", "normalized-config-changes", "normalized-threats",
}


def placeholders(text: str) -> str:
    """Wazuh templates use {{field}}; our templates use {field}."""
    return re.sub(r"\{\{\s*([^}]+?)\s*\}\}", lambda m: "{" + m.group(1).strip() + "}", text or "")


def mitre_tags(mitre: dict | None) -> list[str]:
    out: list[str] = []
    if not isinstance(mitre, dict):
        return out
    for section in ("technique", "tactic"):
        block = mitre.get(section) or {}
        for key in ("id", "name"):
            vals = block.get(key)
            if isinstance(vals, list):
                out.extend(str(v) for v in vals)
            elif isinstance(vals, str):
                out.append(vals)
    # ids first, dedupe while preserving order
    seen = set()
    tags = []
    for t in out:
        if t and t not in seen:
            seen.add(t)
            tags.append(t)
    return tags


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    docs = []
    with open(args.snapshot, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                docs.append(json.loads(line)["payload"]["document"])
            except Exception:  # noqa: BLE001
                continue
    rules = [d for d in docs if isinstance(d.get("detection"), dict)]

    out: list[dict] = []
    for r in rules:
        ls = r.get("logsource") or {}
        product = str(ls.get("product") or ls.get("category") or ls.get("service") or "").lower()
        meta = r.get("metadata") or {}
        level = str(r.get("level") or "medium").lower()
        title = placeholders(str(meta.get("title") or meta.get("name") or r.get("name") or r.get("id")))
        title = title.strip()[:200] or f"Wazuh rule {r.get('id')}"
        desc = placeholders(str(meta.get("description") or "")).strip()
        det = r.get("detection") or {}
        condition = str(det.get("condition") or "")
        selections = {k: v for k, v in det.items() if k != "condition"}
        category = CATEGORY_MAP.get(product, product.replace("windows-", "") or "audit")
        if product == "linux":
            low = f"{title} {desc}".lower()
            if any(w in low for w in ("ssh", "login", "authentication", "password")):
                category = "auth"
            elif any(w in low for w in ("kernel", "module", "lkm")):
                category = "kernel"
            else:
                category = "system"
        entry = {
            "id": "wz_" + str(r["id"]),
            "wazuh_id": str(r["id"]),
            "title": title,
            "description": desc[:4000],
            "severity": SEVERITY_MAP.get(level, "MEDIUM"),
            "level": level,
            "category": category,
            "product": product,
            "source": "wazuh",
            "enabled": bool(r.get("enabled", True)) and product in SUPPORTED_PRODUCTS,
            "tags": mitre_tags(r.get("mitre")),
            "match_wazuh": {"condition": condition, "selections": selections},
        }
        if r.get("falsepositives"):
            entry["false_positives"] = [str(x)[:400] for x in r["falsepositives"][:4]]
        if meta.get("references"):
            refs = meta["references"]
            if isinstance(refs, list) and refs:
                entry["references"] = [str(x)[:300] for x in refs[:5]]
        out.append(entry)

    # Deterministic order by id for reproducible diffs.
    out.sort(key=lambda e: e["id"])
    lines = [
        "# Wazuh 5 CTI ruleset, imported for Alderson Fleet.",
        "# Source: Wazuh CTI public ruleset snapshot (ruleset.stable.zip, context t1-ruleset-5).",
        "# Wazuh, Inc. content is distributed under GPLv2; review licensing before redistributing this pack.",
        "# Generated by tools/wazuh-import/import_wazuh_rules.py — edit the importer, not this file.",
        f"# Rules: {len(out)}",
        "rules:",
    ]
    import yaml

    body = yaml.safe_dump(out, sort_keys=False, allow_unicode=True, width=4096).splitlines()
    # indent under rules:
    for ln in body:
        if ln.startswith("- "):
            lines.append("  " + ln)
        else:
            lines.append("  " + ln)
    Path(args.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    active = sum(1 for e in out if e["enabled"])
    print(f"imported {len(out)} Wazuh rules ({active} enabled for supported products) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
