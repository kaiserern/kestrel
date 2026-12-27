"""Append-only audit trail for operator and agent lifecycle actions."""
from __future__ import annotations

import json

from ..store import Store


def log_action(store: Store, action: str, *, actor: str = "", ip: str = "", object: str = "", detail: dict | None = None) -> None:
    store.execute(
        "INSERT INTO audit_log(actor, actor_ip, action, object, detail) VALUES (%s, %s, %s, %s, %s::jsonb)",
        (actor or "system", ip or "", action, object or "", json.dumps(detail or {}, ensure_ascii=False)),
    )
