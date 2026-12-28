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
4. **Check after each batch**: `GET /readyz` (sidecar `avg_events_per_sec`, `worker_ok`),
   Today → silent servers, and `SELECT count(*) FROM events WHERE ts > now() - interval '5 min'`.
5. **Tune after a week of real traffic**: raise the interval on the noisiest group, add a
   second manager if p95 ingest stays above 2 s, then look at ruleset coverage per family
   rather than at the tool as a whole.
6. **Watch the alert queue, not the raw count**: dedupe/cooldown is 10 min per
   `agent|rule|entity` and the per-agent cap is 60 alerts/min (`max_alerts_per_min`). If a
   rule family dominates the queue after a week, tighten its regex rather than raising the
   cap — a suppressed alert is invisible.

## 5. Still missing for a full Wazuh replacement at this size

- No PostgreSQL replication / automatic failover — one database is the single writer.
- Sidecar pool is per manager host; there is no shared scoring queue across manager hosts.
- Ruleset is 91 rules / 46 decoders vs Wazuh's 3,104 / 956: the common Linux families are
  covered (SSH, sudo/su, accounts, persistence, command abuse, web, kernel/systemd, packages,
  containers) but there is no community content feed; new families are added as YAML with a
  positive and a near-miss fixture instead of importing GPL content.
- Linux agents only.
