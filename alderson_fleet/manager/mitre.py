"""MITRE ATT&CK coverage and observed-technique aggregation for the dashboard."""
from __future__ import annotations

import re
from collections import defaultdict

from ..config import Settings
from ..store import Store
from .detection import load_content

TECH_RE = re.compile(r"\bT(?:\d{4})(?:\.\d{3})?\b")

TACTICS = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
]

# Small, readable catalog of common Linux/finance techniques.  The page also
# shows any technique found in a rule or an alert that is not in this list.
COMMON = {
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1078.003": ("Local Accounts", "Initial Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Password Guessing", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.004": ("Unix Shell", "Execution"),
    "T1204": ("User Execution", "Execution"),
    "T1053": ("Scheduled Task/Job", "Persistence"),
    "T1053.003": ("Cron", "Persistence"),
    "T1136": ("Create Account", "Persistence"),
    "T1136.001": ("Local Account", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1543": ("Create or Modify System Process", "Persistence"),
    "T1547": ("Boot or Logon Autostart Execution", "Persistence"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1548.003": ("Sudo and Sudo Caching", "Privilege Escalation"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1562": ("Impair Defenses", "Defense Evasion"),
    "T1562.001": ("Disable or Modify Tools", "Defense Evasion"),
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1070.002": ("Clear Linux or Mac System Logs", "Defense Evasion"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1018": ("Remote System Discovery", "Discovery"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1033": ("System Owner/User Discovery", "Discovery"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.004": ("SSH", "Lateral Movement"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1496": ("Resource Hijacking", "Impact"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1529": ("System Shutdown/Reboot", "Impact"),
}


def tactic_for(technique: str) -> str:
    if technique in COMMON:
        return COMMON[technique][1]
    parent = technique.split(".", 1)[0]
    if parent in COMMON:
        return COMMON[parent][1]
    return "Other"


def name_for(technique: str) -> str:
    if technique in COMMON:
        return COMMON[technique][0]
    parent = technique.split(".", 1)[0]
    if parent in COMMON:
        return f"{COMMON[parent][0]} ({technique})"
    return technique


def matrix(store: Store, settings: Settings) -> dict:
    content = load_content(settings)
    rule_counts: dict[str, int] = defaultdict(int)
    enabled = [r for r in content.get("rules", []) if r.get("enabled", True)]
    for rule in enabled:
        for tag in TECH_RE.findall(" ".join(rule.get("tags") or [])):
            rule_counts[tag] += 1
    observed: dict[str, dict] = {}
    rows = store.query("SELECT rule_tags, count(*) AS n, max(ts) AS ts FROM alerts WHERE rule_tags <> '' GROUP BY rule_tags")
    for row in rows:
        for tag in TECH_RE.findall(row.get("rule_tags") or ""):
            cur = observed.setdefault(tag, {"alerts": 0, "last": None})
            cur["alerts"] += int(row["n"])
            if cur["last"] is None or (row.get("ts") and row["ts"] > cur["last"]):
                cur["last"] = row.get("ts")
    techniques = set(rule_counts) | set(observed) | set(COMMON)
    items = []
    for tech in sorted(techniques):
        items.append({
            "id": tech, "name": name_for(tech), "tactic": tactic_for(tech),
            "rules": int(rule_counts.get(tech, 0)), "alerts": int(observed.get(tech, {}).get("alerts", 0)),
            "last": observed.get(tech, {}).get("last"),
            "state": ("observed" if observed.get(tech, {}).get("alerts") else
                      ("rule-only" if rule_counts.get(tech) else "gap")),
        })
    items.sort(key=lambda x: (TACTICS.index(x["tactic"]) if x["tactic"] in TACTICS else 99, x["id"]))
    return {
        "items": items,
        "tactics": TACTICS,
        "observed": [x for x in items if x["alerts"]],
        "rule_only": [x for x in items if x["rules"] and not x["alerts"]],
        "gaps": [x for x in items if not x["rules"] and not x["alerts"]],
        "rule_count": len(enabled),
        "total_rules": len(content.get("rules", [])),
        "observed_count": sum(1 for x in items if x["alerts"]),
        "covered_count": sum(1 for x in items if x["rules"]),
        "alert_count": sum(int(r["n"]) for r in rows),
    }
