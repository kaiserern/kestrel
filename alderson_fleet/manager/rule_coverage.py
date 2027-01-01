"""Rule-hit coverage report for built-in and Wazuh rules."""
from __future__ import annotations

from collections import Counter

from ..config import Settings
from ..store import Store
from .detection import load_content


def report(store: Store, settings: Settings, since_hours: int = 24) -> dict:
    content = load_content(settings)
    rules = content.get("rules", [])
    wazuh = [r for r in rules if r.get("source") == "wazuh"]
    builtin = [r for r in rules if r.get("source") != "wazuh"]
    product_total = Counter((r.get("product") or "(none)") for r in wazuh)
    product_enabled = Counter((r.get("product") or "(none)") for r in wazuh if r.get("enabled"))
    disabled = {p: n - product_enabled[p] for p, n in product_total.items() if n - product_enabled[p] > 0}
    rows = store.query(
        "SELECT rule_source, template_key, count(*) AS n FROM alerts "
        "WHERE ts > now() - (%s * interval '1 hour') GROUP BY 1,2", (since_hours,)
    )
    by_source = Counter()
    by_template = Counter()
    for r in rows:
        src = r.get("rule_source") or "(other)"
        by_source[src] += int(r["n"])
        by_template[(src, r.get("template_key") or "")] += int(r["n"])
    hit_templates = {k.split(":", 1)[-1] for (src, k) in by_template if src == "wazuh"}
    wazuh_ids = {r["id"] for r in wazuh if r.get("enabled")}
    hit_ids = {i for i in wazuh_ids if f"rule:{i}" in {k for (src, k) in by_template if src == "wazuh"}}
    return {
        "since_hours": since_hours,
        "rules_loaded": len(rules),
        "builtin": len(builtin),
        "wazuh_total": len(wazuh),
        "wazuh_enabled": sum(1 for r in wazuh if r.get("enabled")),
        "wazuh_disabled": sum(1 for r in wazuh if not r.get("enabled")),
        "wazuh_enabled_by_product": dict(product_enabled),
        "wazuh_disabled_by_product": dict(disabled),
        "alerts_by_rule_source": dict(by_source),
        "wazuh_enabled_rules_with_alerts": len(hit_ids),
        "wazuh_enabled_rules_never_hit": len(wazuh_ids - hit_ids),
        "wazuh_top_rules": [
            {"template_key": k, "alerts": n}
            for (src, k), n in by_template.most_common(20) if src == "wazuh"
        ],
        "decoders": len(content.get("decoders", [])),
        "ioc": {k: len(v) for k, v in (content.get("iocs") or {}).items()},
    }
