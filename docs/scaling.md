# Scaling to 100–300 agents (office rollout)

What the lab measured, what the manager can take, and how to lay out an office fleet
without surprises. Numbers come from the 6 vCPU lab VM (manager + PostgreSQL + 4 sidecar
workers on one host) using `scripts/bench_fleet.py` in an isolated database.

## 1. What the load actually is

An agent sends **one request per `collect.send_interval_sec`** (default 10 s) and only when
it has events; all queued events go into that single request. So the manager's load is
*requests per second*, not events per second:

| Fleet | Interval | Quiet hosts (1–2 req/min) | Busy hosts (1 req / interval) |
|---|---|---|---|
| 100 agents | 10 s | 2–4 req/s | 10 req/s |
| 200 agents | 10 s | 4–7 req/s | 20 req/s |
| 300 agents | 10 s | 7–10 req/s | 30 req/s |

One manager measured **35 requests/s** with single-event requests, zero errors (0.4.0).

## 2. Measured (0.4.0, single manager, `--interval 10`)

| Agents | Events/request | Demand | Accepted | Errors | p50 | p95 |
|---|---|---|---|---|---|---|
| 100 | 1 | 10 req/s | 300 | 0 | 2.1 s | 3.1 s |
| 200 | 1 | 20 req/s | 600 | 0 | 3.3 s | 5.0 s |
| 300 | 1 | 30 req/s | 900 | 0 | 4.2 s | 6.6 s |
| 200 | 5 | 100 EPS | 2,985 | 0 | 8.2 s | 12.7 s |

Two managers on one database, 150 agents each: 14.6 req/s per manager, 0 errors, p50 3.9 s —
the aggregate stays ~30 req/s because both share the sidecar pool (4 workers × 2 threads).
Before 0.4.0 the same bench collapsed at 100 agents (4 EPS, 96 timeouts): the ingest route
blocked the event loop and alert creation took one global advisory lock.

Latency in the table is queueing from the bench firing every agent in the same second —
a fleet restart does the same. Agents add a stable per-agent jitter so their cycles spread
out; bursts still queue rather than fail.

## 2b. Measured on 0.5.0 (91 rules), heavy traffic

Same lab VM (6 vCPU), bench manager in an isolated database, host also running the
production manager and the 4-worker sidecar pool (load average 6-7 during the run).
`--eps` is events per request, `--interval` seconds between requests per agent:

| Agents | Events/request | Demand | Accepted | Errors | p50 | p95 | Effective |
|---|---|---|---|---|---|---|---|
| 200 | 5 | 100 EPS / 20 req/s | 3,000 | 0 | 4.2 s | 6.6 s | 97.9 EPS |
| 300 | 5 | 150 EPS / 30 req/s | 4,500 | 0 | 6.6 s | 10.3 s | 138.5 EPS |
| 300 | 10 | 300 EPS / 30 req/s | 8,300 | 0 | 11.1 s | 13.7 s | 219.9 EPS |
| 500 | 1 | 50 EPS / 50 req/s | 1,225 | 0 | 12.0 s | 13.9 s | 33.6 EPS |
| 500 | 1 @ 20 s | 25 EPS / 25 req/s | 1,000 | 0 | 8.2 s | 15.2 s | 22.9 EPS |
| 500 | 1 @ 30 s | 17 EPS / 17 req/s | 500 | 0 | 8.8 s | 11.4 s | 15.2 EPS |
| 500 | 3 @ 20 s | 75 EPS / 25 req/s | 3,000 | 0 | 9.5 s | 14.5 s | 70.4 EPS |

Reading: throughput holds with zero errors up to ~300 EPS at 30 req/s, and at 0.5.0 the 91
rules added 0.55 ms/event. At 0.8.1 the detection engine also evaluates the 210 enabled
Wazuh 5 CTI rules (301 active rules total) at ~0.88 ms/event on the mixed-event fixture;
the bench rows in this section were taken with the 91-rule engine and should be re-run
before quoting for a Wazuh-pack-enabled heavy-traffic fleet. Latency is queueing — the bench starts every agent in the same second (the
fleet-restart shape), so the first wave is N simultaneous requests draining at the ~35 req/s
single-manager ingest ceiling. At 500 agents the interval knob alone does not clear that
queue in the bench (p50 stays 8–9 s at 20 s and 30 s); real agents spread out with a
per-agent jitter, so steady state is lower — but for 500 agents plan a second manager plus
more sidecar workers, not only a longer interval. The shared sidecar pool is the next
ceiling: p99 scoring latency rose from 1.45 s at 200 agents to 2.6 s at 500. Disk at
sustained 300 EPS is the real constraint: 300 × 86,400 × 0.66 KB ≈ 17 GB/day ≈ 6 TB at
365-day retention — size the volume or archive before enabling chatty sources. Do not tail
`/var/log/audit/audit.log` on a busy host (~80 events/s each) — journald already carries
auditd, sudo and sshd.

## 3. Knobs, in order

1. **`collect.send_interval_sec`** (group config, default 10): 20–30 s on chatty groups halves
   or thirds the request rate. Alerts arrive later by up to one interval.
2. **Sidecar capacity**: add workers (`alderson-serve@<port>`, list them in
   `ALDFLEET_SIDECAR_URLS`) or raise `--threads`. Each worker holds ~450–500 MB of entity state.
3. **Second manager behind nginx** for HA and for headroom above one process: same
   `ALDFLEET_PG_DSN`, distinct `ALDFLEET_NODE_ID`, `ALDFLEET_WAZUH_API_PORT=0` on all but one.
   `ALDFLEET_DB_POOL_MAX` (default 16) × managers must stay under PostgreSQL `max_connections`.
4. **Disk**: 0.66 KB per event. 100 agents at 0.1 EPS ≈ 0.57 GB/day ≈ 210 GB/year; 1 EPS per
   agent ≈ 5.7 GB/day ≈ 2 TB/year. Retention 365 days is a PCI DSS 10.5.1 requirement — agree
   the number with the auditor before lowering it.

## 4. Rollout recipe

1. **Manager host**: 4 vCPU / 8 GB, PostgreSQL 15+ on the same host or next to it,
   `ALDFLEET_EVENT_RETENTION_DAYS` decided up front, nginx with the repo config
   (`deploy/nginx/alderson-fleet.conf`, TLS + `/v1/` burst tuning) and
   `ALDFLEET_COOKIE_SECURE=1` in `manager.env`.
2. **Groups**: one per OS/role (`ubuntu24`, `rhel9`, `web`, `db`). Keep `collect.files` empty —
   journald already carries sshd/sudo/cron/auditd records; tailing `/var/log/audit/audit.log`
   as well produced ~80 events/s on a busy host. Add specific files per group where a service
   only logs to a file.
3. **Enroll in batches of 20–25** (one group at a time) from the manager host:
   `sudo bash deploy/rollout-agents.sh --hosts hosts.txt --group ubuntu24 --manager-url https://fleet.office.internal --ssh-user root --batch 25 --apply`
   — one-use token per host, repo tarball copied over ssh, `install-agent.sh` run on the
   target, 60 s pause between batches. Without `--apply` it only prints the plan (dry run
   checked on the lab host; the ssh loop itself was not exercised against a remote VM).
   The first start runs SCA + inventory + Trivy on each host; a batch keeps that burst and
   the upload (27 chunks for 52k findings on a typical Ubuntu host) inside one manager.
4. **Check after each batch**: `GET /readyz` on the manager host or while logged in (sidecar `avg_events_per_sec`, `worker_ok`),
   Overview → silent servers, and `SELECT count(*) FROM events WHERE ts > now() - interval '5 min'`.
5. **Tune after a week of real traffic**: raise the interval on the noisiest group, add a
   second manager if p95 ingest stays above 2 s, then look at ruleset coverage per family
   rather than at the tool as a whole.
6. **Watch the alert queue, not the raw count**: dedupe/cooldown is 10 min per
   `agent|rule|entity` and the per-agent cap is 60 alerts/min (`max_alerts_per_min`, CRITICAL exempt). If a
   rule family dominates the queue after a week, tighten its regex rather than raising the
   cap — a suppressed alert is invisible.

## 5. Still missing for a full Wazuh replacement at this size

- No PostgreSQL replication / automatic failover — one database is the single writer.
- Sidecar pool is per manager host; there is no shared scoring queue across manager hosts.
- Detection content is 91 built-in rules / 46 decoders plus the imported Wazuh 5 CTI pack
  (635 rules stored, 210 active for Linux/agent sources; 425 Windows/cloud rules disabled
  until collectors exist). The reference Wazuh 5 CTI snapshot has 635 rules / 511 decoders
  (the older public 4.2 ruleset repo has 3,104 / 956). The common Linux families are covered
  (SSH, sudo/su, accounts, persistence, command abuse, web, kernel/systemd, packages,
  containers); the CTI pack is GPLv2 content and carries a redistribution warning, and there
  is no live community content feed beyond re-running the importer on a new snapshot.
- Linux agents only.
