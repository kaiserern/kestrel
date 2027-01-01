# Scaling to 100–300 agents (office rollout)

What the lab measured, what the manager can take, and how to lay out an office fleet
without surprises. Numbers come from the 6 vCPU lab VM (manager + PostgreSQL + 4 sidecar
workers on one host) using `scripts/bench_fleet.py` in an isolated database.

## 1. What the load actually is

An agent sends **one request per `collect.send_interval_sec`** (default 5 s) and only when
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

## 2c. Measured on 0.13.0 — high-throughput target (1,500–4,000 EPS)

Same 6 vCPU lab host, isolated bench manager + bench database, production manager and
sidecar still running. `scripts/bench_fleet.py --agents 20 --eps 100 --interval 0.5`
asks for **4,000 EPS** (40 requests/s, 100 events per request); the first minutes of a
fresh process pool are slower because six workers load the rule/decoder content.

| Mode | Accepted | Errors | p50 | p95 | Effective |
|---|---|---|---|---|---|
| `ALDFLEET_INGEST_ML_MODE=off`, 6 detection workers | 24,400 in 10.4 s | 0 | 0.83 s | 1.17 s | **2,342.6 EPS** |
| `sample` every 1,000 events, 6 workers | 20,800 in 13.0 s | 0 | 1.13 s | 2.05 s | **1,599.8 EPS** |

The target range starts at 1,500 EPS; both measured modes clear it. The shared 6 vCPU
host tops out around 2.3k EPS with scoring fully off, so the upper 4,000 EPS end needs a
second manager and more sidecar workers (or a larger host), not a single-process tweak.
Detection is the CPU-bound part: decoder indexes remove per-event scans of all decoders,
and the process pool spreads detection across `ALDFLEET_DETECT_WORKERS`. ML is the other
ceiling — per-event scoring on this box is tens of events/s, so on a busy
fleet set `ALDFLEET_INGEST_ML_MODE=sample` with `ALDFLEET_ML_SAMPLE_EVERY=1000`, or `off` for
pure ingest throughput. The built-in default is `all`, for small event rates only.

Full-VM log collection is now the agent default (`journald_units: ["*"]`,
`files: ["/var/log/**/*"]`, `docker: true`). That reaches application logs, PostgreSQL,
web servers, fail2ban and container stdout without per-host config. Size the
database for the extra volume: `/var/log` can be large (1.8 GB on the lab VM including
the binary journal; the collector skips the journal, compressed and rotated files, symlinks and
the agent's own log, and reads only the last 32 KB of a file it sees for the first time). With
`journald_units: ["*"]` wildcards also skip rsyslog's copies of the journal (`messages`, `secure`,
`syslog`, ...); a host that receives remote syslog there must list those files by exact path. For a busy office
fleet use a separate log volume or shorten retention for chatty groups; use
`collect.files` / `collect.journald_units` group overrides only if a host genuinely needs
a subset. Docker collection covers `/var/lib/docker/containers/*/*-json.log`.

## 3. Knobs, in order

1. **`collect.send_interval_sec`** (group config, default 5): 20–30 s on chatty groups halves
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
2. **Groups**: one per OS/role (`ubuntu24`, `rhel9`, `web`, `db`). The default group now
   collects every journald unit, every readable `/var/log` text log recursively and Docker
   logs; it reaches application/web/database/container logs that journald alone misses. On a
   chatty host size the database or retention first, and use group-level `collect.files` /
   `collect.journald_units` overrides only when a subset is required (for example a busy
   `/var/log/audit/audit.log`).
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
- Detection content is 106 built-in rules / 66 decoders plus the imported Wazuh 5 CTI pack
  (635 rules stored, 210 active for Linux/agent sources; 425 Windows/cloud rules disabled
  until collectors exist). The reference Wazuh 5 CTI snapshot has 635 rules / 511 decoders
  (the older public 4.2 ruleset repo has 3,104 / 956). The common Linux families are covered
  (SSH, sudo/su, accounts, persistence, command abuse, web, kernel/systemd, packages,
  containers); the CTI pack is GPLv2 content and carries a redistribution warning, and there
  is no live community content feed beyond re-running the importer on a new snapshot.
- Linux agents only.


## 6. Audit flood and 0.28 performance rules

- **One audit reader.** `auditd.Collector` tails `/var/log/audit/audit.log` once and feeds
  both detection raw lines and joined `audit_events`. `readers` skips audit.log, so do not
  re-add `/var/log/audit/audit.log` to `collect.files`; doing so duplicates every line exactly
  as the pre-0.28 pipeline did.
- **Raw audit storage is alert-only by default.** Routine execve raw lines are evaluated
  through rules but only persisted in `events` when an alert fires. Set
  `ALDFLEET_STORE_AUDIT_RAW=1` only for a forensic deployment that needs every raw line in
  PostgreSQL; the parsed user/parent/args rows are still in `audit_events` for
  `ALDFLEET_AUDIT_EVENT_RETENTION_DAYS` (default 30 days).
- **Detection indexing.** Built-in rules are indexed by decoder (wildcard rules kept
  separately); Wazuh rules remain indexed by product. Do not add a new rule with a decoder
  without a matching decoder name in `decoders.yaml`, or it becomes a wildcard scan.
- **Cross-server correlation** reads only auth/service/systemd/audit categories through
  `events(category, ts)`; keep raw auth failures categorised as `auth` for it to see them.
- **Network telemetry:** auditd rules `connect/bind/listen` (`key=alderson_net`) are
  joined from SYSCALL + SOCKADDR and written to `network_events` (IPv4/IPv6/UNIX).
  This is process-level egress telemetry without an eBPF dependency; it is not a full
  packet capture. IoC IP connections and `/tmp`-style egress raise alerts.
- **Database tuning measured on the lab cluster (PostgreSQL 16, 11 GB VM):**
  `shared_buffers=1GB`, `work_mem=16MB`, `maintenance_work_mem=256MB`,
  `effective_cache_size=4GB`, `random_page_cost=1.1`. Apply dynamic values with
  `ALTER SYSTEM` + `pg_reload_conf()`; shared_buffers needs a PostgreSQL restart. Keep
  `ALDFLEET_DB_POOL_MAX` × managers under `max_connections`.
- **Replica:** a streaming replica adds WAL replay CPU/RAM but is not an automatic
  failover; keep it only when a tested promotion procedure exists. Disabling it released
  ~450 MB on the shared lab VM.
- **Upper 4,000 EPS** still needs more than one 6 vCPU shared host: use a dedicated
  manager/PostgreSQL host or two managers behind nginx and, for the hot loop, move
  built-in/Wazuh rule evaluation to a compiled service after these optimizations are
  measured on the target host.


## 7. Rust detection hot path (0.29)

Set `ALDFLEET_RUST_DETECT=1` (default off) to let each detection worker keep one
persistent `alderson-detect` process. Python exports the compiled decoders,
built-in rules, Wazuh rules and IoCs once per worker; each batch is one JSON
line round trip. If the binary is missing, crashes or rejects a batch, the worker
logs the failure and falls back to the Python detector for that batch, so the
Rust path is an accelerator, not a single point of success.

Build/install: `cd alderson-detect && cargo build --release --locked` and copy
`target/release/alderson-detect` to `/usr/local/bin/alderson-detect`. The
service unit currently gives the manager `ProtectSystem=strict`; `/usr/local/bin`
is read-only but executable, which is all the worker needs. The binary uses the
linear `regex` crate for most patterns and falls back to `fancy-regex` only for
lookaround/backreference patterns (one built-in rule). Parity is verified in
`tests/test_rust_detect.py`.
