"""HTTP client for the Alderson ONNX sidecar (/v1/score/batch)."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request


def sidecar_surface(category: str, surface: str) -> str:
    """Map our event surface onto one of the sidecar's calibrated surfaces."""
    if surface == "http_waf" or category == "http":
        return "http_waf"
    if category in ("cloud", "iam"):
        return "cloud_iam"
    return "host_ebpf"


class Sidecar:
    def __init__(self, url: str, tenant: str = "fleet", timeout: float = 15.0):
        self.url = url.rstrip("/")
        self.tenant = tenant
        self.timeout = timeout

    def health(self) -> dict:
        try:
            with urllib.request.urlopen(f"{self.url}/healthz", timeout=3) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:200]}

    def score_batch(self, items: list[dict]) -> list[dict]:
        """items: [{raw, entity_id, surface, ts}] -> list of decision dicts (same order)."""
        if not items:
            return []
        payload = {"events": items}
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{self.url}/v1/score/batch",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        decisions = data.get("decisions") or []
        if len(decisions) != len(items):
            raise RuntimeError(f"sidecar returned {len(decisions)} decisions for {len(items)} events")
        return decisions

    @staticmethod
    def request_items(events: list[dict], tenant: str) -> list[dict]:
        out = []
        for ev in events:
            raw_ts = ev.get("ts")
            try:
                ts = raw_ts.timestamp() if hasattr(raw_ts, "timestamp") else float(raw_ts or time.time())
            except (TypeError, ValueError):
                ts = time.time()
            out.append(
                {
                    "raw": str(ev.get("raw") or "")[:2000],
                    "entity_id": ev.get("entity_id") or "anon",
                    "tenant_id": tenant,
                    "surface": sidecar_surface(ev.get("category", ""), ev.get("surface", "")),
                    "ts": ts,
                }
            )
        return out
