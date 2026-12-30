"""Parse the repository CHANGELOG.md for the dashboard Changelog page."""
from __future__ import annotations

import re
from pathlib import Path

CHANGELOG_PATH = Path(__file__).resolve().parent.parent / "CHANGELOG.md"
_HEADER = re.compile(r"^## \[([^\]]+)\] - (\d{4}-\d{2}-\d{2})\s*$")


def _clean(text: str) -> str:
    text = text.strip()
    text = text.replace("**", "").replace("`", "")
    return text


def parse_changelog(text: str) -> list[dict]:
    releases: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        match = _HEADER.match(line.strip())
        if match:
            current = {
                "version": match.group(1),
                "date": match.group(2),
                "summary": "",
                "items": [],
            }
            releases.append(current)
            continue
        if current is None:
            continue
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("**Summary:**"):
            current["summary"] = _clean(stripped.split("**Summary:**", 1)[1])
        elif stripped.startswith("- "):
            item = _clean(stripped[2:])
            if item:
                current["items"].append(item)
    return releases


def load_changelog(path: Path | None = None) -> list[dict]:
    source = path or CHANGELOG_PATH
    if not source.is_file():
        return []
    return parse_changelog(source.read_text(encoding="utf-8"))
