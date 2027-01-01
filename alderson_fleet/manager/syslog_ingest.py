"""Receive syslog from firewalls and switches (RFC 3164 / RFC 5424)."""
from __future__ import annotations

import json
import re
import time

from ..config import Settings
from ..store import Store

RFC5424_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<ver>\d+)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<proc>\S+)\s+"
    r"(?P<msgid>\S+)\s+(?:-|\[.*?\])\s*(?P<msg>.*)$"
)
RFC3164_RE = re.compile(
    r"^(?:<(?P<pri>\d+)>)?(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+"
    r"(?P<app>[^:\s]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)


def _safe(value: str, limit: int = 200) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(value or ""))[:limit]


def normalize_line(line: str, source: str) -> dict | None:
    """Return a normalized event dict, or None for an empty line."""
    line = _safe(line, 4000).strip()
    if not line:
        return None
    now_text = time.strftime("%b %d %H:%M:%S", time.gmtime())
    m = RFC5424_RE.match(line)
    if m:
        host = _safe(m.group("host"), 80) or source
        app = _safe(m.group("app"), 40) or "syslog"
        msg = _safe(m.group("msg"), 3500)
        raw = f"{now_text} {host} {app}: {msg}"
    else:
        m2 = RFC3164_RE.match(line)
        if m2:
            host = _safe(m2.group("host"), 80) or source
            app = _safe(m2.group("app"), 40) or "syslog"
            msg = _safe(m2.group("msg"), 3500)
            raw = f"{_safe(m2.group('ts'), 30)} {host} {app}: {msg}"
        else:
            host = source
            raw = f"{now_text} {source} syslog: {line}"
    return {"seq": 0, "ts": time.time(), "source": f"syslog:{source}", "raw": raw,
            "host": host}


def ingest_lines(store: Store, settings: Settings, sidecar, source: str, text: str) -> dict:
    """Normalize lines and pass them through the normal ingest pipeline."""
    from .ingest import ingest_events

    events = [ev for ev in (normalize_line(line, source) for line in (text or "").splitlines()) if ev]
    if not events:
        return {"accepted": 0, "alerts": 0, "lines": 0}
    accepted = alerts = 0
    for i in range(0, len(events), 1000):
        result = ingest_events(store, settings, sidecar, f"syslog-{source}", events[i:i + 1000])
        accepted += result.get("accepted", 0)
        alerts += result.get("alerts", 0)
    return {"accepted": accepted, "alerts": alerts, "lines": len(events)}


def body_lines(raw: bytes, content_type: str = "") -> list[str]:
    """Accept plain text (one message per line) or JSON {"lines": [...]}."""
    text = raw.decode("utf-8", "replace")
    if "json" in (content_type or "").lower() or text.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(text)
            if isinstance(data, dict) and isinstance(data.get("lines"), list):
                return [str(x) for x in data["lines"]]
            if isinstance(data, list):
                return [str(x) for x in data]
        except Exception:  # noqa: BLE001 - fall through to plain lines
            pass
    return text.splitlines()
