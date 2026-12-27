"""Small multi-stage correlation rules evaluated when a new event lands."""
from __future__ import annotations

import re
from datetime import timedelta

from ..store import Store

AUTH_FAIL_RE = re.compile(r"(?i)failed password|invalid user|authentication failure")
AUTH_OK_RE = re.compile(r"(?i)accepted (?:password|publickey)")
HTTP_LINE_RE = re.compile(r'"[A-Z]+ [^"]* HTTP/[0-9.]+"\s+(\d{3})')


def _count(store: Store, sql: str, params) -> int:
    value = store.scalar(sql, params)
    return int(value or 0)


def correlate(store: Store, event: dict) -> list[dict]:
    """Return synthetic correlation alerts for a single event."""
    out: list[dict] = []
    agent_id = event.get("agent_id") or ""
    raw = event.get("raw") or ""
    entity = event.get("entity_id") or ""
    category = event.get("category") or ""
    ts = event.get("ts")
    if not ts:
        return out

    if category == "auth" and AUTH_OK_RE.search(raw) and entity:
        since = ts - timedelta(minutes=10)
        fails = _count(
            store,
            "SELECT count(*) FROM events WHERE agent_id = %s AND entity_id = %s AND category = 'auth' "
            "AND ts BETWEEN %s AND %s AND raw ~* 'failed password|invalid user|authentication failure'",
            (agent_id, entity, since, ts),
        )
        if fails >= 5:
            out.append(
                {
                    "rule": "auth_brute_then_success",
                    "category": "correlation",
                    "severity": "HIGH",
                    "entity_id": entity,
                    "title": f"Brute force lalu login sukses dari {entity}",
                    "description": (
                        f"{fails} percobaan login gagal terhadap {entity} dalam 10 menit sebelum ada login sukses. "
                        "Periksa apakah akun yang dipakai memang sah."
                    ),
                    "dedupe_key": f"{agent_id}|correlation|auth_brute_then_success|{entity}",
                }
            )

    if category == "http":
        match = HTTP_LINE_RE.search(raw)
        if match and match.group(1).startswith(("2", "3")) and entity:
            since = ts - timedelta(minutes=5)
            probes = _count(
                store,
                "SELECT count(*) FROM events WHERE agent_id = %s AND entity_id = %s AND category = 'http' "
                "AND ts BETWEEN %s AND %s AND raw ~ '\" 4[0-9][0-9] '",
                (agent_id, entity, since, ts),
            )
            if probes >= 10:
                out.append(
                    {
                        "rule": "http_probe_then_success",
                        "category": "correlation",
                        "severity": "MEDIUM",
                        "entity_id": entity,
                        "title": f"Probing HTTP lalu respons sukses dari {entity}",
                        "description": (
                            f"{probes} respons 4xx dari {entity} dalam 5 menit sebelum respons {match.group(1)}xx. "
                            "Cek apakah ada path yang berhasil diakses."
                        ),
                        "dedupe_key": f"{agent_id}|correlation|http_probe_then_success|{entity}",
                    }
                )

    if category == "audit" and "execve" in raw.lower() and agent_id:
        since = ts - timedelta(minutes=15)
        changes = _count(
            store,
            "SELECT count(*) FROM fim_changes WHERE agent_id = %s AND ts BETWEEN %s AND %s",
            (agent_id, since, ts),
        )
        if changes:
            out.append(
                {
                    "rule": "fim_then_exec",
                    "category": "correlation",
                    "severity": "MEDIUM",
                    "entity_id": entity or agent_id,
                    "title": f"Perubahan file lalu eksekusi proses di {agent_id}",
                    "description": (
                        f"{changes} perubahan file tercatat dalam 15 menit sebelum eksekusi proses ini. "
                        "Cocokkan path yang berubah dengan perintah yang dijalankan."
                    ),
                    "dedupe_key": f"{agent_id}|correlation|fim_then_exec|{entity or agent_id}",
                }
            )
    return out
