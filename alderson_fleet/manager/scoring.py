"""HTTP client for the Alderson ONNX sidecar (/v1/score/batch).

One sidecar process is a single Python process with a single ONNX session, so
it tops out around 9 events/second on two threads. The client can therefore be
given several sidecar URLs (``ALDFLEET_SIDECAR_URLS``): large batches are split
across workers and scored in parallel, and health is aggregated for /readyz.
With one URL the behaviour is exactly the old single-worker path.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

PIECE = 32  # events per request to a worker


def sidecar_surface(category: str, surface: str) -> str:
    """Map our event surface onto one of the sidecar's calibrated surfaces."""
    if surface == "http_waf" or category == "http":
        return "http_waf"
    if category in ("cloud", "iam"):
        return "cloud_iam"
    return "host_ebpf"


class Sidecar:
    def __init__(
        self,
        url: str = "",
        urls: list[str] | None = None,
        tenant: str = "fleet",
        timeout: float = 15.0,
        parallel_min_events: int = 16,
    ):
        candidates = urls if urls else ([url] if url else [])
        self.urls = [u.rstrip("/") for u in candidates if u] or ["http://127.0.0.1:8097"]
        self.url = self.urls[0]
        self.tenant = tenant
        self.timeout = timeout
        self.parallel_min_events = parallel_min_events
        self._rr = 0
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(
            max_workers=max(1, min(len(self.urls), 8)), thread_name_prefix="sidecar"
        )

    # ------------------------------------------------------------------ single worker call
    def _post(self, base: str, items: list[dict]) -> list[dict]:
        payload = {"events": items}
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/v1/score/batch",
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

    def _next_url(self) -> str:
        with self._lock:
            url = self.urls[self._rr % len(self.urls)]
            self._rr += 1
            return url

    def _post_with_failover(self, base: str, items: list[dict]) -> list[dict]:
        # Small pieces: a worker encodes a whole request at once and keeps the memory of its largest one.
        out: list[dict] = []
        deadline = time.monotonic() + self.timeout
        for i in range(0, len(items), PIECE):
            if time.monotonic() > deadline:  # the agent is waiting for its answer
                raise TimeoutError(f"sidecar scored {i} of {len(items)} events in {self.timeout:.0f} s")
            piece = items[i:i + PIECE]
            try:
                out += self._post(base, piece)
            except Exception:
                other = next((u for u in self.urls if u != base), None)
                if other is None:
                    raise
                out += self._post(other, piece)
                base = other  # the rest goes there too, not to the failing worker again
        return out

    def health(self) -> dict:
        workers = []
        details: dict[str, dict] = {}
        for url in self.urls:
            try:
                with urllib.request.urlopen(f"{url}/healthz", timeout=3) as resp:
                    detail = json.loads(resp.read().decode("utf-8"))
            except Exception as exc:  # noqa: BLE001
                detail = {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:200]}
            details[url] = detail
            workers.append(
                {
                    "url": url,
                    "status": detail.get("status"),
                    "avg_events_per_sec": detail.get("avg_events_per_sec"),
                    "p50_latency_ms": detail.get("p50_latency_ms"),
                }
            )
        ok = [u for u, d in details.items() if d.get("status") == "ok"]
        if not ok:
            out = dict(details[self.urls[0]])
            out["status"] = "error"
            out["workers"] = workers
            return out
        out = dict(details[ok[0]])
        out["status"] = "ok"
        out["workers"] = workers
        out["worker_count"] = len(self.urls)
        out["worker_ok"] = len(ok)

        def _num(u: str, key: str) -> float:
            try:
                return float(details[u].get(key) or 0)
            except (TypeError, ValueError):
                return 0.0

        out["total_events_scored"] = int(sum(_num(u, "total_events_scored") for u in ok))
        out["avg_events_per_sec"] = round(sum(_num(u, "avg_events_per_sec") for u in ok), 2)
        out["p50_latency_ms"] = round(max(_num(u, "p50_latency_ms") for u in ok), 2)
        out["p99_latency_ms"] = round(max(_num(u, "p99_latency_ms") for u in ok), 2)
        return out

    def score_batch(self, items: list[dict]) -> list[dict]:
        """items: [{raw, entity_id, surface, ts}] -> list of decision dicts (same order)."""
        if not items:
            return []
        if len(self.urls) == 1 or len(items) < self.parallel_min_events:
            return self._post_with_failover(self._next_url(), items)
        parts = []
        for k in range(len(self.urls)):
            idxs = list(range(k, len(items), len(self.urls)))
            if idxs:
                parts.append((idxs, [items[i] for i in idxs], self.urls[k]))
        futures = [self._pool.submit(self._post_with_failover, url, chunk) for _, chunk, url in parts]
        paired: list[tuple[int, dict]] = []
        for (idxs, _, _), fut in zip(parts, futures):
            for i, dec in zip(idxs, fut.result()):
                paired.append((i, dec))
        paired.sort(key=lambda pair: pair[0])
        return [dec for _, dec in paired]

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
