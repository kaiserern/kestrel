"""Read-only Markdown playbooks for case categories.

The playbooks are human checklists and optional reference guidance for the AI
analyst. They never execute anything on a server.
"""
from __future__ import annotations

import logging
from pathlib import Path

log = logging.getLogger(__name__)

PLAYBOOK_DIR = Path(__file__).resolve().parent.parent / "playbooks"
CATEGORY_PLAYBOOK = {
    "auth": "auth",
    "http": "http",
    "fim": "fim",
    "integrity": "fim",
    "vulnerability": "vulnerability",
    "ioc": "ioc",
    "correlation": "correlation",
    "kernel": "kernel",
    "audit": "audit",
    "firewall": "firewall",
    "fail2ban": "firewall",
    "ids": "ids",
    "runtime": "ids",
}
MAX_PLAYBOOKS = 3
FALLBACK = "generic"


def names_for(categories) -> list[str]:
    names: list[str] = []
    for category in categories or []:
        name = CATEGORY_PLAYBOOK.get(str(category or "").strip().lower())
        if name and name not in names:
            names.append(name)
    if not names:
        return [FALLBACK]
    return sorted(names)[:MAX_PLAYBOOKS]


def load(names) -> list[dict]:
    out: list[dict] = []
    for name in names or []:
        path = PLAYBOOK_DIR / f"{name}.md"
        if not path.is_file():
            log.warning("playbook %s is missing", name)
            continue
        out.append({"name": name, "text": path.read_text(encoding="utf-8")})
    return out
