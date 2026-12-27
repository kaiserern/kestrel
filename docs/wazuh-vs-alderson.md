# Alderson Fleet vs Wazuh

This document compares Alderson Fleet with Wazuh (5.0 as the reference line, 4.x where noted). It is written for the person who has to pick one for an office of 20–150 Linux VMs and explain the choice to an auditor.

**Short version.** Wazuh is a full security platform: big ruleset, many integrations, its own indexer and dashboard, Windows/macOS agents, large community. Alderson Fleet is a deliberately small watch desk: one FastAPI manager, one PostgreSQL database, a Python agent that opens no port, and a dashboard written for IT staff who are not security analysts. It is far lighter to run and much easier to read, and it covers the parts this office actually needs — file integrity, per-OS configuration checks, vulnerable packages, log collection with scoring plus a small YAML detection ruleset, alerts to Telegram/Teams/e-mail, compliance evidence for six frameworks, and a two-manager setup on one PostgreSQL. It is not a drop-in replacement for the Wazuh ruleset ecosystem; a Wazuh-API-compatible endpoint (subset) lets existing Wazuh API scripts read agents and the cluster view.

---

## 1. Architecture

| | **Alderson Fleet** | **Wazuh 5.0** |
|---|---|---|
| Components | agent · manager (FastAPI, 1 or 2 processes) · PostgreSQL · optional ONNX scoring sidecar pool | agent · manager · indexer (OpenSearch-based) · dashboard (OpenSearch Dashboards) · content (CTI) |
| Agent → manager | HTTPS `POST /v1/ingest`, `/v1/report/*`, `/v1/heartbeat` (443) | HTTPS on 1517 (1514 for 4.x agents) |
| Manager → storage | direct PostgreSQL writes | manager writes to the indexer directly (Filebeat removed in 5.0) |
| Detection | SCA YAML policies per OS + YAML decoders/rules/IoC list + manager-side correlation + ML sidecar scores | engine + Sigma-like analytics inside the indexer, ruleset/decoders, IoC and CVE feeds |
| Config paths | `/etc/alderson-fleet/`, `/opt/alderson-fleet*` | `/etc/wazuh-manager`, `/var/wazuh-manager` (5.0) |
| Message format | JSON (gzip batch), idempotent per `(agent_id, seq)` | Wazuh event JSON |
| Dashboard | server-rendered Jinja + one CSS file, no JS build | OpenSearch Dashboards + Wazuh plugin |

**What that means in practice.** Alderson Fleet has three moving parts you can read in an afternoon (agent daemon, FastAPI app, Postgres schema). Wazuh has a search cluster: more capable, but also more services to size, upgrade and back up.

---

## 2. Resource footprint

| | **Alderson Fleet** | **Wazuh 5.0** (published minimums) |
|---|---|---|
| Manager | 2 vCPU · 4 GB RAM · 40 GB disk for a small fleet with 365-day retention | 4 cores · 8 GB RAM · ~8 GB disk baseline, plus indexer storage |
| Agent | ~40–60 MB RSS idle; Python + PyYAML in its own venv | ~60 MB RSS; native package (C/Rust) |
| Heavy child | Trivy peaks around 2 GB during a scan (unit allows `MemoryHigh=4G`) | vulnerability detector runs on the manager/indexer side |
| Database | PostgreSQL (the one you already run) | indexer cluster (JVM) |
| Services per host | manager: 1 systemd unit; agent: 1 unit | manager: several units + indexer + dashboard |

**Measured in the lab** (this repo, `scripts/bench_fleet.py`, manager + PostgreSQL + sidecars on one 6 vCPU VM): one 2-thread sidecar gave **8.6 EPS** with 10 agents sending one event per request (p50 ≈ 0.9 s). A pool of **4 sidecar workers** gave **41.9 EPS** with 10 agents × 5 events/request (p50 0.77 s) and **84.8 EPS** with 10 agents × 10 events/request (p50 0.92 s, 0 errors); the sidecars themselves reported ~305 EPS. One-event requests stay overhead-bound (~12 EPS at 40 agents × 1 EPS) because every request pays the scoring call and a few alert/correlation queries. Agents batch from their spool, so the batch rows are the realistic shape. The numbers are recorded in the repo rather than promised in a README.

---

## 3. Feature comparison

| Capability | Alderson Fleet | Wazuh 5.0 |
|---|---|---|
| Linux agent, no inbound port | ✅ | ✅ |
| Windows / macOS agents | ❌ (Linux only today) | ✅ |
| File integrity monitoring | ✅ sha256 baseline + inotify real-time + periodic full scan | ✅ (Syscheck) |
| Configuration assessment (SCA) | ✅ YAML policies per OS (`rhel9-cis-l1` 65 checks, `ubuntu24-cis-l1` 59 checks, `auto` by host OS), per-check evidence, 4-state result | ✅ CIS/STIG policies shipped |
| Vulnerability detection | ✅ Trivy OS-package scan, per-CVE findings, auto-resolve | ✅ CVE feed + inventory-based detection |
| Log collection | ✅ journald units, files, docker json logs | ✅ many sources, decoders |
| Rules / detection content | bundled YAML: 16 decoders, 25 rules (SSH root login, sudo abuse, reverse shell, cron/authorized_keys tampering, firewall/audit tampering, …), IoC list (IP/domain/sha256) + your own files via `ALDFLEET_IOC_FILE`, plus ML sidecar | ✅ very large ruleset, decoders, CDB lists, IoCs |
| Alerting | ✅ Telegram (HTML) + Microsoft Teams (Adaptive Card) + e-mail over SMTP, human wording, daily digest; in-process scheduler with Settings UI | via integrations (Slack, PagerDuty, email, custom scripts); digest needs cron |
| Scheduling | ✅ in-process daily digest + retention with per-day dedupe and Settings UI; a 90 s lease keeps exactly one manager running them | indexer/manager job scheduler, cron |
| Correlation | ✅ brute-then-success, probe-then-success, FIM-then-exec | ✅ rule-based correlation, Active Response |
| Active response | ✅ temporary nftables IP block with TTL, off by default | ✅ broader (firewall-drop, host-deny, custom scripts) |
| Compliance mapping | ✅ PCI DSS v4.0, ISO/IEC 27001, GDPR, HIPAA Security Rule, NIST SP 800-53 r5, TSC (SOC 2), CSV/JSON evidence export | ✅ PCI DSS, GDPR, HIPAA, NIST 800-53, TSC modules |
| Wazuh API compatibility | ◐ subset on port 55000: JWT auth, agents, summaries, groups, manager info, cluster status/nodes/health (docs/wazuh-api-compatibility.md) | ✅ full Wazuh API |
| Dashboard | ✅ plain-language, 6 pages, mobile-friendly, no JS framework | ✅ OpenSearch Dashboards (powerful, heavier) |
| RBAC | ✅ viewer / analyst / admin | ✅ roles + RBAC |
| API | ✅ small JSON API + agent API | ✅ Wazuh API |
| HA / clustering | ◐ 2+ active/active managers on one PostgreSQL behind a load balancer; scheduler leader lease, advisory-locked alert writes, locked migrations (verified failover in the lab). No DB replication or automatic DB failover | ✅ indexer cluster + multiple managers |
| Air-gapped install | ✅ offline wheels + `--wheels` flags, no feed needed | ✅ with offline content snapshots |
| Upgrade | re-run `install-agent.sh` / `install-manager.sh` | package manager + content updates |
| Licence | Apache-2.0 | GPLv2 (manager/agent) + AGPLv3 (engine) |

---

### Ruleset size, measured

Counts taken from `wazuh/wazuh-ruleset` (`VERSION` v4.2.0, revision 40200) cloned on
2026-12-27 and from `detection.content_stats()` in this repo:

| | Alderson Fleet | Wazuh ruleset |
|---|---|---|
| Rule files / rules | 1 file, 25 rules | 133 files, 3,104 rules |
| Decoders | 16 | 956 (104 files) |
| SCA policies | 2 (124 checks: RHEL 9 = 65, Ubuntu 24.04 = 59) | 31 files in 9 folders (rhel 4, centos 3, debian 4, sles 2, windows 5, darwin 3, applications 8, generic 1, sunos 1) |
| Rule levels (Wazuh) | — | 0: 564 · 3: 503 · 5: 700 · 10: 240 · 12: 157 · others: 940 |

The Wazuh ruleset is GPLv2, so it is not vendored into this Apache-2.0 repo; the numbers
are here to size the gap, not to suggest the ruleset is interchangeable.

---

## 4. Install and day-2 operations

| | **Alderson Fleet** | **Wazuh** |
|---|---|---|
| Manager install | one script: venv, schema, admin user, systemd unit, health check | install indexer, manager, dashboard, certificates, then configure |
| Agent install | one script: preflight, venv, enroll, unit, heartbeat check | package install + `wazuh-agent` registration with `WAZUH_MANAGER` |
| Side effects on the host | only its own unit and paths; no port opened; no other service restarted | own services and packages |
| Retention | explicit day counts, default 365 for events/alerts/scans/audit | indexer ISM policy, rollover-relative by default (GB/shard or docs) |
| Backup | `pg_dump` + sha256 + restore drill command | indexer snapshots |
| Evidence export | CSV/JSON per framework from the dashboard or CLI | compliance dashboards / API |

The retention difference matters for audits: PCI DSS 10.5.1 asks for **12 months of audit-log history with the most recent 3 months immediately available**. Alderson Fleet implements a plain day count (default 365) and reports the gap if you lower it; Wazuh's default indexer policy is size-based, so a day-count requirement has to be added explicitly.

---

## 5. Where Alderson Fleet is the better fit

- **Small team, no security analyst.** The dashboard speaks in sentences ("Two things need a look", "vm-office-svc has gone quiet") and the chat message says what happened and where.
- **One database instead of a search cluster.** If you already run PostgreSQL, backup, retention and access control are familiar.
- **Tiny footprint.** 2 vCPU / 4 GB manager; 40–60 MB per agent; no JVM anywhere.
- **Direct audit evidence.** Every requirement row carries host, check id, policy version, time and evidence text; CSV/JSON export is one click.
- **Simple to reason about.** ~5k lines of Python you can read; one agent package, one manager app, one schema.
- **Notifications that people actually read.** Telegram + Teams with a link straight to the filtered alert list.

## 6. Where Wazuh is the better fit

- **You need the ruleset.** Hundreds of decoders and rules, community content, CDB lists, IoCs, vendor integrations.
- **Mixed OS fleet.** Windows and macOS agents.
- **Scale beyond a few hundred agents or HA.** Indexer clustering, multiple managers, long-term cold storage.
- **Compliance modules you do not want to map yourself.** Wazuh ships mappings for many frameworks out of the box.
- **A large community and commercial support.** More answers, more third-party how-tos.

## 7. Honest gaps in Alderson Fleet today

- Linux only; no Windows/macOS agent.
- No Wazuh-API compatibility and no Sigma engine.
- Single manager (no clustering); the scoring sidecar is the throughput ceiling until scaled.
- SCA policies are internal CIS-style subsets (RHEL 9: 65 checks, Ubuntu 24.04: 59 checks), not certified CIS benchmarks; the compliance mapping needs control-owner review.
- No SMS channel (Telegram, Teams and e-mail only).
- The Wazuh-compatible API is a read-only subset (identity, agents, groups, cluster). No rules/decoders, active-response or `syscollector` endpoints.
- HA is two-or-more managers on one PostgreSQL: no indexer-style cluster, no built-in database replication/failover, and the scheduler lease TTL means up to ~90 s before a standby takes over scheduled jobs.
- Ansible playbook (`deploy/ansible/site.yml`) is tested only against localhost with a disposable prefix/unit/port; no remote target has been exercised.

## 8. Running both (recommended for the pilot)

1. Install Alderson Fleet on the manager host and enroll 2–3 VMs; leave the existing Wazuh agent in place.
2. Compare a week of alerts: what Wazuh flagged that Alderson Fleet missed, and the other way round.
3. Decide per rule family, not per tool: keep Wazuh where its ruleset earns its keep, or move fully once the office baseline is covered.
4. Both tools are read-only on the host by default (no active response enabled), so they can run side by side.

## 9. Decision guide

| If this is you… | Pick |
|---|---|
| ≤ 150 Linux VMs, small IT team, PCI DSS / ISO evidence, want it light and readable | **Alderson Fleet** |
| Mixed OS, need the ruleset/community/integrations, hundreds of agents, HA | **Wazuh** |
| Both, staged | Run Wazuh today, pilot Alderson Fleet beside it with the steps above |

---

*Wazuh facts in this document come from the Wazuh 5.0 documentation (component list, default ports, published minimums, default ISM retention, licence) as of the pilot. Re-check them against the current Wazuh release before quoting to an auditor.*
