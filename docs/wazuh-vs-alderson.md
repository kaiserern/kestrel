# Alderson Fleet vs Wazuh

This document compares Alderson Fleet with Wazuh (5.0 as the reference line, 4.x where noted). It is written for the person who has to pick one for an office of 20–150 Linux VMs and explain the choice to an auditor.

**Short version.** Wazuh is a full security platform: big ruleset, many integrations, its own indexer and dashboard, Windows/macOS agents, large community. Alderson Fleet is a deliberately small watch desk: one FastAPI manager, one PostgreSQL database, a Python agent that opens no port, and a dashboard written for IT staff who are not security analysts. It is far lighter to run and much easier to read, and it covers the parts this office actually needs — file integrity, configuration checks, vulnerable packages, log collection with scoring, alerts to Telegram/Teams, and audit evidence. It is not a drop-in replacement for the Wazuh ruleset ecosystem.

---

## 1. Architecture

| | **Alderson Fleet** | **Wazuh 5.0** |
|---|---|---|
| Components | agent · manager (FastAPI) · PostgreSQL · optional ONNX scoring sidecar | agent · manager · indexer (OpenSearch-based) · dashboard (OpenSearch Dashboards) · content (CTI) |
| Agent → manager | HTTPS `POST /v1/ingest`, `/v1/report/*`, `/v1/heartbeat` (443) | HTTPS on 1517 (1514 for 4.x agents) |
| Manager → storage | direct PostgreSQL writes | manager writes to the indexer directly (Filebeat removed in 5.0) |
| Detection | SCA YAML policies + manager-side classification/correlation + ML sidecar scores | engine + Sigma-like analytics inside the indexer, ruleset/decoders, IoC and CVE feeds |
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

**Measured in the lab** (this repo, `scripts/bench_fleet.py`): with the bundled 2-thread ONNX sidecar, 10 synthetic agents at 1 EPS gave **8.6 EPS** end-to-end, manager p50 ≈ 0.9 s and p95 ≈ 1.7 s. That ceiling is the sidecar, not the manager; 70–150 agents need more sidecar workers (or the sidecar moved off the manager host). The numbers are recorded in the repo rather than promised in a README.

---

## 3. Feature comparison

| Capability | Alderson Fleet | Wazuh 5.0 |
|---|---|---|
| Linux agent, no inbound port | ✅ | ✅ |
| Windows / macOS agents | ❌ (Linux only today) | ✅ |
| File integrity monitoring | ✅ sha256 baseline + inotify real-time + periodic full scan | ✅ (Syscheck) |
| Configuration assessment (SCA) | ✅ YAML policies, per-check evidence, 4-state result | ✅ CIS/STIG policies shipped |
| Vulnerability detection | ✅ Trivy OS-package scan, per-CVE findings, auto-resolve | ✅ CVE feed + inventory-based detection |
| Log collection | ✅ journald units, files, docker json logs | ✅ many sources, decoders |
| Rules / detection content | small: built-in classification + your YAML + ML sidecar | ✅ very large ruleset, decoders, CDB lists, IoCs |
| Alerting to chat | ✅ Telegram (HTML) + Microsoft Teams (Adaptive Card), human wording, daily digest | via integrations (Slack, PagerDuty, email, custom scripts) |
| Correlation | ✅ brute-then-success, probe-then-success, FIM-then-exec | ✅ rule-based correlation, Active Response |
| Active response | ✅ temporary nftables IP block with TTL, off by default | ✅ broader (firewall-drop, host-deny, custom scripts) |
| Compliance mapping | ✅ PCI DSS v4.0 + ISO/IEC 27001, CSV/JSON evidence export | ✅ PCI DSS, GDPR, HIPAA, NIST 800-53, TSC modules |
| Dashboard | ✅ plain-language, 6 pages, mobile-friendly, no JS framework | ✅ OpenSearch Dashboards (powerful, heavier) |
| RBAC | ✅ viewer / analyst / admin | ✅ roles + RBAC |
| API | ✅ small JSON API + agent API | ✅ Wazuh API |
| HA / clustering | ❌ single manager (Postgres can be external) | ✅ indexer cluster + multiple managers |
| Air-gapped install | ✅ offline wheels + `--wheels` flags, no feed needed | ✅ with offline content snapshots |
| Upgrade | re-run `install-agent.sh` / `install-manager.sh` | package manager + content updates |
| Licence | Apache-2.0 | GPLv2 (manager/agent) + AGPLv3 (engine) |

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
- SCA policy covers a CIS-style RHEL 9 subset (18 checks) — an internal subset, not a certified CIS benchmark; the mapping needs control-owner review.
- No email/SMS channel (Telegram and Teams webhooks only).
- No built-in scheduler UI: scans run on the agent's interval from the group config; digests are sent with `alderson-fleet manager digest --send` from cron/systemd timer.
- Ansible playbook is an example and has not been run against a target host; the shell installers are the tested path.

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
