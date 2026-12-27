# Office baseline — phase 0 (template, fill in with real numbers)

Status: **not filled in yet**. Numbers marked "lab" come from the development VM, not the office. Do not use them for office sizing decisions. Fill this in with the control owner / manager; keep credentials out of this document.

## 1. What to collect

| # | Data | Answer | Source |
|---|---|---|---|
| 1 | Linux VM count per distro (RHEL 9, Ubuntu 24, other) | | VM inventory |
| 2 | Windows endpoint count | | inventory |
| 3 | Current average and peak EPS (Wazuh or other agent) | | indexer stats |
| 4 | Average event size (bytes) | | indexer |
| 5 | Retention promised to client / regulator | | contract / policy |
| 6 | Frameworks being audited (PCI DSS v4? ISO 27001? POJK/OJK?) | | control owner |
| 7 | Wazuh modules actually used today | | SOC team |
| 8 | Manager host specifications available | | infra |
| 9 | Internet egress from the office network | | infra |
| 10 | Who owns the controls / approves changes | | organisation |

## 2. Lab numbers (27 Dec 2026, this development VM — reference only)

- Scoring sidecar pool: 4 workers (`alderson-serve`, 2 threads each, ports 8097 + 8093–8095), aggregate ~305 ev/s, sidecar p50 ~50 ms, p99 ~230 ms, ~867k events scored; ~450 MB RSS per worker.
- `alderson-fleet` benchmark on this VM (real manager + PostgreSQL + the pool):
  - 10 agents × 1 event/request (single worker at the time): 8.6 EPS, ingest p50 0.9 s.
  - 40 agents × 1 event/request: 12.0 EPS, p50 3.1 s — one-event requests are overhead-bound.
  - 10 agents × 5 events/request: 41.9 EPS, p50 0.77 s.
  - 10 agents × 10 events/request: 84.8 EPS, p50 0.92 s, 0 errors.
- SCA on the Ubuntu lab host: policy `ubuntu24-cis-l1` 59 checks → 36 pass / 23 fail, score 61 (auto-selected by OS). The RHEL 9 policy (65 checks) reports 33/32 on the same host because RHEL-only checks do not apply there.
- Detection rules: synthetic `sshd` root-login and `sudo useradd` events sent through `/v1/ingest` produced 3 alerts from the YAML rules (CRITICAL root login by password, HIGH root login, HIGH sudo account change) without using the ML sidecar. The test events/alerts were removed afterwards.
- Multi-manager: second manager process on the same PostgreSQL + same VM; standby took the scheduler lease 4 s after the primary stopped, the returning primary stayed a non-leader, and the primary retook the lease after the standby stopped. `/readyz` on both reported `managers_online: 2`.
- Wazuh-compatible API on 127.0.0.1:55000: token login + `/agents`, `/agents/summary/status`, `/agents/groups`, `/manager/info`, `/cluster/nodes` returned the live data above.
- Vulnerability scan on the lab host: 52,662 open findings (759 critical, 10,961 high), uploaded in 27 chunks and stored as one scan row.
- Backup + restore drill (`pg_dump` of the lab DB): all 10 tables `match: true`.

## 3. Sizing consequences from the lab numbers

- One 2-thread sidecar ≈ 9 EPS on one-event requests; the 4-worker pool measured 85 EPS with 10-event batches on 6 vCPU. 150 agents at an average 0.1 EPS = 15 EPS sits well inside that pool, but re-measure with `scripts/bench_fleet.py --agents N --eps K` using the office batch shape, and check the sidecar `avg_events_per_sec` on `/readyz` during the pilot.
- Retention default is now **365 days** for events, alerts, scans and the audit log (PCI DSS 10.5.1). Rough sizing: 150 agents × 1 EPS × 1 KB × 86,400 = 12.9 GB/day → 365 days ≈ 4.7 TB before compression. If the office only wants 30–90 days, agree the number and the disk now — the compliance check will fail by design when retention is below 365 days.

## 4. Questions to answer before the pilot

1. Do the 70–150 VMs include Windows? (No Windows agent in this release.)
2. May the office network reach the internet for the Trivy DB and OS updates? If air-gapped, who rotates the Trivy DB snapshot and how often?
3. What does the manager host look like: a dedicated VM or bare metal? (2 vCPU / 4 GB / 40 GB is enough for a small fleet with 365-day retention; add disk for the real event rate.)
4. Internal TLS certificate: which CA, and how is it distributed to agents?
5. Priority framework and the control owner who will review `docs/compliance-mapping.md`.

## 5. Decisions already taken

- Retention default: 365 days (matches PCI DSS 10.5.1; lower it only with the auditor in the room).
- Repository: private on GitHub (`kaiserern/alderson-fleet`).
- Windows agent: out of scope for this release.
