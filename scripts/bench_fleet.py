#!/usr/bin/env python3
"""Capacity bench: N synthetic agents send events at X EPS into the real manager + sidecar.

Run on the manager host (it needs to create enrollment tokens in the manager DB).

    ALDFLEET_PG_DSN=... python scripts/bench_fleet.py --agents 20 --eps 1 --seconds 30
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from alderson_fleet.manager import agents as agent_svc  # noqa: E402
from alderson_fleet.store import Store  # noqa: E402


def http_post(url: str, payload: dict, headers: dict | None = None, gzip_body: bool = False, timeout: float = 20):
    body = json.dumps(payload).encode()
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    if gzip_body:
        body = gzip.compress(body)
        hdrs["Content-Encoding"] = "gzip"
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode() or "{}")
    return resp.status, data, time.time() - t0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agents", type=int, default=20)
    ap.add_argument("--eps", type=float, default=1.0)
    ap.add_argument("--seconds", type=float, default=30.0)
    ap.add_argument("--interval", type=float, default=1.0,
                    help="seconds between requests per agent (default 1.0; a real agent sends once per "
                         "send interval, 5-30 s, and only when it has events)")
    ap.add_argument("--manager", default="http://127.0.0.1:8100")
    ap.add_argument("--tag", default=f"bench{int(time.time())}")
    args = ap.parse_args()

    store = Store(os.environ.get("ALDFLEET_PG_DSN") or "")
    identities = []
    for i in range(args.agents):
        tok = agent_svc.create_enroll_token(store, created_by="bench", ttl_hours=1)
        status, out, _ = http_post(
            f"{args.manager}/v1/enroll",
            {"token": tok["token"], "host": f"{args.tag}-{i:03d}", "site": "bench", "os_family": "bench"},
        )
        identities.append((out["agent_id"], out["secret"]))
    print(f"enrolled {len(identities)} bench agents")

    results = {"agents": args.agents, "eps_per_agent": args.eps, "request_interval_sec": args.interval,
               "seconds": args.seconds, "sent": 0, "accepted": 0,
               "errors": 0, "latencies": [], "status_counts": {}}
    lock = threading.Lock()
    stop_at = time.time() + args.seconds

    def worker(idx: int, agent_id: str, secret: str) -> None:
        seq = 0
        tries = 0
        while time.time() < stop_at:
            batch_start = time.time()
            batch = max(1, int(round(args.eps)))
            events = []
            for _ in range(batch):
                seq += 1
                events.append({
                    "seq": seq, "ts": time.time(), "source": "journald:sshd", "kind": "journald",
                    "raw": f"sshd[1]: Failed password for invalid user bench{idx} from 203.0.113.{idx % 250 + 1} port 22 ssh2",
                })
            try:
                status, out, elapsed = http_post(
                    f"{args.manager}/v1/ingest", {"events": events},
                    {"X-Agent-Id": agent_id, "X-Agent-Secret": secret}, gzip_body=len(events) > 50,
                )
                with lock:
                    results["sent"] += len(events)
                    results["accepted"] += int(out.get("accepted") or 0)
                    results["latencies"].append(elapsed)
                    results["status_counts"][status] = results["status_counts"].get(status, 0) + 1
            except Exception as exc:  # noqa: BLE001
                tries += 1
                with lock:
                    results["errors"] += 1
                    results["status_counts"][type(exc).__name__] = results["status_counts"].get(type(exc).__name__, 0) + 1
            sleep = args.interval - (time.time() - batch_start)
            if sleep > 0:
                time.sleep(sleep)

    threads = [threading.Thread(target=worker, args=(i, aid, sec)) for i, (aid, sec) in enumerate(identities)]
    t0 = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.time() - t0
    lat = sorted(results["latencies"])
    results["latency_p50_ms"] = round(1000 * lat[len(lat) // 2], 1) if lat else None
    results["latency_p95_ms"] = round(1000 * lat[int(len(lat) * 0.95)], 1) if lat else None
    results["duration_sec"] = round(elapsed, 1)
    results["effective_eps"] = round(results["sent"] / elapsed, 1) if elapsed else 0
    results.pop("latencies")
    print(json.dumps(results, indent=2))

    # sidecar view
    try:
        with urllib.request.urlopen(f"{args.manager}/readyz", timeout=5) as r:
            health = json.loads(r.read().decode())
        sc = health.get("sidecar_detail") or {}
        print(json.dumps({k: sc.get(k) for k in ("avg_events_per_sec", "p50_latency_ms", "p99_latency_ms", "tier_counts")}, indent=2))
    except Exception as exc:  # noqa: BLE001
        print("sidecar health unavailable:", exc)
    store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
