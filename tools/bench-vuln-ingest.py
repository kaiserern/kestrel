#!/usr/bin/env python3
"""Benchmark vulnerability report ingest throughput on a PostgreSQL test DB.

Measures the manager-side cost of one agent report for:
  * full scan report (all findings, chunked like the agent does),
  * filtered report (vuln.ignore_unfixed: findings with no fixed version dropped),
  * cached compact report (one small request once nothing changed).

Runs against ALDFLEET_PG_TEST_DSN (never the live database). Results are linear
extrapolations for 100/300 agents; use them as order-of-magnitude sizing, not a
fleet load test (no concurrent agents, single manager process).

Usage:
  . .env.local (or export ALDFLEET_PG_TEST_DSN=...)
  python3 tools/bench-vuln-ingest.py --scan-json /tmp/bench-scan.json
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from alderson_fleet.config import Settings  # noqa: E402
from alderson_fleet.manager import agents as agent_svc  # noqa: E402
from alderson_fleet.manager import reports  # noqa: E402
from alderson_fleet.store import Store  # noqa: E402

TABLES = ["agents", "vulns", "vuln_scans", "alerts", "alert_state", "agent_tasks", "enroll_tokens"]


def env_dsn() -> str:
    if os.environ.get("ALDFLEET_PG_TEST_DSN"):
        return os.environ["ALDFLEET_PG_TEST_DSN"]
    local = ROOT / ".env.local"
    if local.exists():
        for line in local.read_text().splitlines():
            if line.startswith("ALDFLEET_PG_TEST_DSN="):
                return line.split("=", 1)[1].strip()
    raise SystemExit("ALDFLEET_PG_TEST_DSN not set")


def truncate(store: Store) -> None:
    with store.conn() as c:
        existing = [t for t in TABLES if store.scalar("SELECT to_regclass(%s)::text IS NOT NULL", (t,))]
        if existing:
            c.execute("TRUNCATE " + ", ".join(existing) + " RESTART IDENTITY CASCADE")
        c.commit()


def enroll(store: Store, settings: Settings, host: str) -> str:
    tok = agent_svc.create_enroll_token(store, created_by="bench")
    return agent_svc.enroll(store, {"token": tok["token"], "host": host, "site": "office"}, settings)["agent_id"]


def chunks_for(findings: list[dict], max_items: int = 2000):
    from alderson_fleet.agent.main import _chunk_findings

    return _chunk_findings(findings, max_items=max_items)


def send_report(store, settings, agent_id, findings, total, sev_counts, partial_cap=2000):
    chunks = chunks_for(findings, partial_cap)
    t0 = time.perf_counter()
    for i, chunk in enumerate(chunks):
        payload = {
            "scanner": "alderson-vuln", "scanner_version": "", "started_at": time.time(),
            "finished_at": time.time(), "error": "", "total_findings": total,
            "severity_counts": sev_counts, "findings": chunk,
            "chunk": i + 1, "chunks": len(chunks), "partial": i < len(chunks) - 1,
        }
        reports.report_vulns(store, settings, agent_id, payload)
    return time.perf_counter() - t0, len(chunks)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan-json", default="/tmp/bench-scan.json",
                    help="scanner output ({\"findings\": [...]})")
    ap.add_argument("--runs", type=int, default=3, help="agents measured per scenario")
    ap.add_argument("--db", action="store_true", help="print PostgreSQL database growth")
    args = ap.parse_args()

    findings = json.load(open(args.scan_json))["findings"]
    filtered = [f for f in findings if str(f.get("fixed_version") or "")]
    sev = {}
    for f in findings:
        sev[f.get("severity") or "UNKNOWN"] = sev.get(f.get("severity") or "UNKNOWN", 0) + 1
    sev_f = {}
    for f in filtered:
        sev_f[f.get("severity") or "UNKNOWN"] = sev_f.get(f.get("severity") or "UNKNOWN", 0) + 1
    print(f"findings={len(findings)} chunks={len(chunks_for(findings))} | filtered={len(filtered)} "
          f"chunks={len(chunks_for(filtered))}")

    dsn = env_dsn()
    settings = Settings(dsn=dsn, sidecar_url="http://127.0.0.1:1", telegram_token="", telegram_chat="",
                        event_retention_days=365)
    store = Store(dsn)
    store.migrate()
    results = {}
    for name, data, counts in (("full", findings, sev), ("ignore_unfixed", filtered, sev_f)):
        times = []
        per_agent_rows = 0
        for run in range(args.runs):
            truncate(store)
            agent_svc.ensure_default_group(store)
            aid = enroll(store, settings, host=f"bench-{name}-{run}")
            secs, chunks = send_report(store, settings, aid, data, len(data), counts)
            times.append(secs)
            per_agent_rows = store.scalar("SELECT count(*) FROM vulns WHERE agent_id = %s", (aid,))
        mean = statistics.mean(times)
        results[name] = {"mean_s": mean, "times_s": times, "rows": per_agent_rows}
        print(f"{name:14s} rows={per_agent_rows:6d} mean={mean:6.2f}s runs={[round(t, 2) for t in times]}")

    # cached compact report (same agent, nothing changed)
    truncate(store)
    agent_svc.ensure_default_group(store)
    aid = enroll(store, settings, host="bench-cached")
    send_report(store, settings, aid, filtered, len(filtered), sev_f)
    t0 = time.perf_counter()
    reports.report_vulns(store, settings, aid, {
        "scanner": "alderson-vuln", "started_at": time.time(), "finished_at": time.time(), "error": "",
        "total_findings": len(filtered), "severity_counts": sev_f, "findings": [],
        "chunk": 1, "chunks": 1, "partial": False, "cached": True})
    cached_s = time.perf_counter() - t0
    print(f"{'cached':14s} mean={cached_s*1000:6.1f} ms (1 request, 0 finding upserts)")

    if args.db:
        size = store.scalar("SELECT pg_database_size(current_database())")
        print(f"test database size after scenarios: {size/1e6:.1f} MB")

    for name in ("full", "ignore_unfixed"):
        per = results[name]["mean_s"]
        print(f"extrapolation {name}: 100 agents={per*100/60:.1f} min, 300 agents={per*300/60:.1f} min "
              f"(sequential manager ingest time, single run)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
