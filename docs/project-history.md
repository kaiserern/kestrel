# Alderson Fleet — design history and delivery record

This document records how Alderson Fleet was designed and built from the first
commit (27 December 2026) through release **0.9.0** (29 December 2026): the
goals, the architecture as it stands, every delivery stage with the numbers that
were measured along the way, and the decisions that shaped the product.

It is a working history, not a changelog. Every number below was either measured
on the lab host (6 vCPU / 11.9 GiB Ubuntu 24.04) or copied from a test/command
output at the time it was taken; where a number came from a comparison lab or
from upstream Wazuh documentation, that is stated. Release notes with the full
commit-level detail live under
[GitHub Releases](https://github.com/kaiserern/alderson-fleet/releases).

---

## 1. The problem and the design goals

The starting point was an office fleet of **20–150 Linux VMs spread over
separate sites and providers**, managed by a small IT team, with PCI DSS /
ISO 27001 / HIPAA / NIST evidence obligations and no dedicated security
analyst. Wazuh was the reference product: capable, but heavy to run (manager +
indexer + dashboard + content feeds), written for analysts, and with a search
cluster that is more infrastructure than a small office wants to operate.

The design goals from day one:

1. **One small control plane.** One FastAPI manager, one PostgreSQL database,
   one Python agent. No JVM, no Elasticsearch/OpenSearch, no 8 GB manager.
2. **Agent opens no inbound port.** The agent collects locally and sends
   outbound HTTPS (`POST /v1/ingest`, `/v1/report/*`, `/v1/heartbeat`). It is
   safe behind NAT and provider firewalls and works for VMs in different sites.
3. **A console for IT staff, not security analysts.** The dashboard speaks in
   plain-language sentences ("what needs a look"), each alert explains itself
   and shows its evidence, and the workflow is acknowledge → resolve → case
   note, not a query language.
4. **Evidence an auditor can read.** Per-requirement rows with host, check id,
   policy version, timestamp and evidence text, exportable as CSV/JSON for six
   frameworks (PCI DSS v4.0, ISO/IEC 27001, GDPR, HIPAA Security Rule, NIST SP
   800-53 r5, TSC/SOC 2).
5. **Everything on your own network.** No cloud account, no inbound port, an
   offline install path, and no GPL code copied into the Apache-2.0 repo.
6. **Predictable operations.** Explicit day-count retention (default 365 days),
   `pg_dump` backup with sha256 and a restore drill, two managers on one
   PostgreSQL when a second process is needed.
7. **Stay compatible where it matters.** A read-only Wazuh-API-compatible
   subset on port 55000 lets existing Wazuh API scripts read agents, groups and
   cluster status while a pilot runs side by side.

## 2. Architecture at 0.8.1

```
                         ┌──────────────────────────── manager host ───────────────────────────┐
 Linux server            │                                                    PostgreSQL       │
 ┌──────────────────┐    │  FastAPI manager (1 or 2 processes, behind nginx)                   │
 │ agent (systemd)  │    │   /v1/ingest  ──► normalise ──► detection rules ──► alerts/cases    │
 │  journald/files  │──HTTPS (443)──►  /v1/report/* ──► FIM / SCA / inventory / vuln scans   │
 │  FIM + inotify   │    │   /v1/heartbeat ─► group config, tasks, scanner/feed provision     │
 │  SCA runner      │    │   /v1/vuln-feeds/*  /v1/vuln-scanner/*  (agent auth)               │
 │  vuln scan       │    │   dashboard (Jinja + console.css, server-rendered)                 │
 │  SQLite spool    │    │   alert + case + compliance + audit + scheduler + Wazuh API subset │
 │  no listener     │    │   optional ONNX scoring sidecar pool (/v1/score/batch)              │
 └──────────────────┘    │   optional alderson-vuln feed dir + daily feed-refresh timer        │
                         └────────────────────────────────────────────────────────────────────┘
                                      │
                    Telegram / Teams / e-mail notifications
```

- **Agent** (`alderson_fleet/agent/`): enrollment with one-time tokens,
  per-agent secret, SQLite spool with backoff, journald/file/docker readers,
  FIM (sha256 baseline + inotify + periodic scan), SCA policy runner
  (`sca.policy: auto`), inventory + vulnerability scan, nftables active
  response (off by default), sandboxed systemd unit, no listening port.
- **Manager** (`alderson_fleet/manager/`): ingest and scoring, deterministic
  rule detection (91 built-in YAML rules + the imported Wazuh 5 CTI pack, 635
  rules stored / 210 enabled), IoC matching, alert dedupe/cooldown/per-agent
  cap, cases, Telegram/Teams/e-mail, daily digest and retention scheduler with
  a 90 s leader lease, compliance posture, RBAC + CSRF + audit log, backup and
  restore drill, optional read-only Wazuh-compatible API on port 55000.
- **Detection content** (`alderson_fleet/detection/`): 46 regex decoders, 91
  built-in rules with positive/near-miss fixtures, IoC lists, SCA policies
  (`rhel9-cis-l1` 65 checks / `ubuntu24-cis-l1` 59 checks), six-framework
  compliance map, and `wazuh_rules.yaml` (635 Wazuh 5 CTI rules).
- **Vulnerability scanner**: `vuln-scanner/` (Rust `alderson-vuln`) +
  `tools/feed-builder/` (Go) turn the Apache-2.0 Trivy DB into compact
  per-distro feeds that the agent scans in sub-second time without Trivy's
  ~1.9 GB database.
- **Deployment**: `deploy/install-all.sh` (one command: PostgreSQL, sidecar
  pool, manager, dashboard, optional nginx/TLS, local agent),
  `deploy/install-manager.sh`, `deploy/install-agent.sh`,
  `deploy/docker/` compose stack for the manager plane, nginx hardened config,
  batch rollout script, systemd units, daily feed-refresh timer.

## 3. Delivery timeline

### Stage 1 — foundation and first usable console (27 December 2026)

The initial commit (`cae8084`) put in place the manager, agent, PostgreSQL
schema, agent auth/enrollment, SQLite spool, FIM/SCA/Trivy/journald
collection, scoring, alerts, compliance posture, RBAC, audit log, retention,
backup/restore drill, and a dark console dashboard.

Immediately following fixes focused on making the agent survive systemd
(70d2755: FIM baseline without false alerts, config save under read-only /etc,
task threads), large vulnerability uploads (f56f48c: ≤2 MiB report chunks plus
migration `002_vuln_scans_open.sql`, mutex-protected sends), and mobile
layout (8b40417).

Commit `341a569` rewrote the console around "what needs a look", added
Telegram HTML, Teams Adaptive Card and SMTP e-mail, the daily digest and
`test-notify`, English SCA titles, 365-day default retention and one-command
installers. `12a17c5` added the English README, SVG hero, Wazuh comparison
and install/notification/compliance documents; **0.2.0** was tagged on
27 December.

### Stage 2 — detection, scheduling, HA and Wazuh API (0.3.x, 27 December 2026)

`f91ea19` (0.3.0) added bundled YAML detection content (16 decoders, 25 rules,
IoC list), Ubuntu 24.04 SCA policy, scoring sidecar pool with failover and
split batches, SMTP e-mail, the in-process scheduler with Settings controls,
GDPR/HIPAA/NIST/TSC compliance maps, multi-manager HA (node registry,
heartbeat, 90 s scheduler lease, advisory-locked alert writes and migrations)
and the read-only Wazuh-compatible API subset.

The pilot report (`docs/pilot-test-report-2026-12-27.md`) exercised the live
stack end to end: 63 tests passed; enrollment, SCA, FIM realtime create/delete,
detection + correlation, 52,662 Trivy findings uploaded in 24 s after the
batching fix (down from 8 min 20 s), Telegram/e-mail delivery, backup and
restore drill, active-response nftables TTL, and HA lease takeover in 4.3 s.
Bugs found by the pilot were fixed in `7592fd9` (journald flag removed,
identifier matching, `ssh` program mapping, `executemany` reports) and
`61425d8` (restore drill compares against backup counts, Settings channel
flags); 0.3.1–0.3.3 followed.

### Stage 3 — hundreds of agents (0.4.0, 28 December 2026)

The 100/300-agent bench collapsed at 4 EPS with timeouts. Three root causes
were fixed in `d975d2d`:

- `/v1/ingest` and `/v1/report/*` ran blocking DB and sidecar I/O inside async
  routes → moved to the thread pool (single manager rose to **35 req/s**,
  0 errors at 300 agents).
- alert creation took one global advisory lock → keyed on
  `agent|category|entity`.
- the agent sent one queued outbox item per request → it merges all due events
  into one request per send cycle with a stable per-agent jitter;
  `collect.send_interval_sec` is a group setting (default 10 s).

Measured on the lab VM (isolated DB, interval 10 s): 100/200/300 agents × 1
event gave 0 errors with p50 2.1 / 3.3 / 4.2 s; 200 agents × 5 events ≈ 86 EPS.
The default group stopped tailing `/var/log/audit/audit.log` (journald already
carries it; ~80 events/s on a busy host).

### Stage 4 — ruleset, hardening, rollout (0.5.0, 28 December 2026)

`f5a25f9` grew detection content from 25/16 to **91 rules / 46 decoders**, each
with a positive and a near-miss fixture; new families covered SSH probes,
sudo/su abuse, account/group changes, persistence (cron, systemd, PAM,
`ld.so.preload`, `authorized_keys`, shell profiles, rc.local, at), command
abuse (miners, `/tmp` execution, history clearing, credential dump, offensive
frameworks, archives, uploads, paste/tunnel/DNS services, netcat listeners,
loop enumeration), web attacks (SQLi, traversal, XSS, webshell paths,
Log4Shell, scanner agents, WordPress probes), kernel/systemd, package managers
and container escapes. The alert rate cap became per-agent (60/min, CRITICAL
exempt). Added the production nginx config (TLS 1.2/1.3, HSTS, `/v1/` burst
tuning, redirect) and `deploy/rollout-agents.sh` (one-use token per host,
tarball over SSH, 60 s between batches; dry run verified, remote SSH loop not
exercised).

`docs/scaling.md` records the 0.5.0 heavy-traffic bench: with 91 rules
(0.55 ms/event), up to **300 EPS at 30 req/s with 0 errors** (219.9 EPS
effective, p95 13.7 s queueing), 500-agent rows, and the reading that the
shared sidecar pool and disk are the next ceilings.

### Stage 5 — dashboard redesign, install experience, Docker (0.6.x, 28 December 2026)

- **0.6.0 (`6eee4bd`)**: structural dashboard redesign into a Wazuh-shaped
  console — full-width top bar, module sidebar (Monitor / Assurance / Admin),
  Overview landing (servers reporting, alerts 24h, events 24h, configuration
  checks), Findings-by-severity, 24-bucket alerts-per-hour chart,
  Needs-attention queue, alert categories, endpoint-security cards (SCA, FIM,
  vulnerability detection) and compliance cards; new `/agents` page. Verified
  with DOM checks at 1440 and 390 px (no page overflow, no clipped leaves).
- **0.6.1 (`bc60a69`)**: `install-all.sh` one command for PostgreSQL, sidecar
  pool, manager, dashboard, agent, optional nginx. Verified into an isolated
  prefix/port/database.
- **0.6.2 (`90dc6fe`)**: manager reachable from other VMs (`--listen`,
  self-signed TLS with CN+SAN, firewall rules, secure cookie, real dashboard
  URL in the Connect-a-server command with clone line and CA hint).
- **0.6.3 (`b7ebdbc`)**: Docker Compose stack for the manager plane
  (PostgreSQL 16, sidecar workers, manager, nginx TLS profile) plus a clearly
  lab-only privileged agent container; backup through `pg_dump` 16.
- **0.6.4 (`9cbecfd`)**: SCA no longer borrows a RHEL policy for an unmatched
  OS family (Debian/Rocky containers had reported 45 RHEL fails as evidence);
  installer honors `--ca-bundle`/`--state-dir`.
- **0.6.5 (`116b1e7`, `91c62c9`)**: failed vuln scans no longer resolve CVEs,
  FIM falls back to polling without inotify, response results are
  agent-scoped, secure cookie with nginx, log-loss/CRITICAL alert fixes and
  remaining audit findings.
- **0.6.6 (`e34b915`)**: Trivy scan capped at 50% CPU through a transient
  systemd scope (`vuln.cpu_quota` default 50%, parallel 1); measured 37 s
  warm / 78 s cold at ~50% CPU.
- **0.6.7 (`fc1735d`)**: vulnerability scans are cached per package set + DB
  fingerprint; when unchanged the agent sends a compact report that refreshes
  `last_seen_at` instead of resolving findings.

### Stage 6 — own vulnerability scanner and feeds (0.6.8–0.7.0, 29 December 2026)

The remaining heavy dependency was Trivy itself: a 1.9 GB database and an
18–25 s, 2.1 GB-RSS scan on each agent. A prototype (`research/vuln-scanner-prototype/`)
proved a compact per-distro feed from the Apache-2.0 Trivy DB could be scanned
by a small Rust binary in sub-second time.

**0.6.8 (`da174d1`) — `alderson-vuln` + `feed-builder`.** Rust crate
`vuln-scanner/` (`src/ver.rs`: deb/rpm/apk version comparison, rpm via the
`rpm` CLI so sqlite/ndb/BDB databases all work) and Go `tools/feed-builder/`
(bbolt reader → JSON feeds + manifest sha256; resolves severity/title/CVSS at
build time; Red Hat CPE index per major; `--fetch-db` pulls the Trivy OCI
artifact from `ghcr.io/aquasecurity/trivy-db:2` with digest verification).
Productionised: `vuln.backend auto|alderson|trivy`, feed endpoints
`/v1/vuln-feeds/*`, `tools/vuln-parity/run.sh`, `docs/vuln-scanner.md`,
migration-free deploy.

Measured (Ubuntu 24.04, 1,603 packages): **52,721 findings, 0 diff** vs
`trivy rootfs`; scan 0.37–0.46 s wall (vs 18–25 s), ~91% of one core, peak RSS
66–92 MB (vs 2.1 GB), host data 1.6 MB gz (vs 1.9 GB DB), binary ~0.5 MB.
Full feed build: **149 feeds, 53 MB**, Ubuntu 24.04 feed 1,295 packages /
315,955 advisories / 1.7 MB. Parity across 17 distro images: 16 OK with
0 missing/0 extra (Ubuntu 24.04, Debian 12, Alpine 3.20, Rocky 9, Alma 9,
Oracle 9, Amazon 2023/2, openSUSE Leap/Tumbleweed, SLES 15.6, Photon 5, Azure
Linux 3, UBI 9/RHEL, CentOS 7 `1865 = 1865`, Wolfi); CentOS Stream 9 is ours
only (640 findings; Trivy refuses CentOS Stream) — by design.

**0.6.9 (`3d468bb`)** closed audit findings: apk version parsing, Rocky/Oracle
feed filtering, agent fallback/cache edge cases.

**0.7.0 (`f1476e8`)** made it operable at fleet scale:

- daily feed refresh timer (`update-feeds.sh`: fetch → build staging → verify
  149 sha256 → atomic swap; 03:40 UTC). Live run: 149 feeds refreshed, 7 min
  16 s CPU once per DB snapshot; Ubuntu feed sha changed.
- scanner provisioning from the manager (`ALDFLEET_SCANNER_BINARY`,
  `/v1/vuln-scanner/manifest` + `/v1/vuln-scanner/alderson-vuln`, sha256
  verified; agent stores it under `<state_dir>/bin/alderson-vuln`).
- report filters `vuln.ignore_unfixed` and `vuln.min_severity` (reported
  findings only; the scan cache stays full). Benchmark (`tools/bench-vuln-ingest.py`):
  full 52,721 findings = 27 chunks / 9.1 s ingest; `ignore_unfixed` 30,100
  findings = 16 chunks / 3.9 s; cached compact = 1 request / 2.4 s. 30,100
  rows occupy ~32.6 MB. Extrapolated for 100 agents: 15.1 → 6.4 min per
  sequential sweep; 300 agents: 45.3 → 19.3 min.
- Ubuntu ESM detection from `/var/lib/ubuntu-advantage/status.json`
  (`esm-infra`) plus Trivy's EOL table; synthetic 20.04-ESM parity 108 = 108.

Tests at 0.7.0: **217 passed** (plus `cargo test` 5, Go vet/build/gofmt clean).

**0.7.1 (`eda5f69`)** added the first Wazuh comparison report, measured in a
fresh single-node Wazuh 5.0.0 Docker stack on the same lab VM
(`docs/wazuh-vuln-comparison.md`).

### Stage 7 — Wazuh 5 CTI ruleset and clearer alerts/cases (0.8.0–0.8.1, 29 December 2026)

The question "can all Wazuh rules go into the app?" was answered by pulling the
Wazuh 5 CTI ruleset snapshot from the lab indexer
(`ruleset.stable.zip` → 1,331 JSON-lines documents): **635 rules, 511 decoders,
135 integrations, 31 detectors**. An importer
(`tools/wazuh-import/import_wazuh_rules.py`) transcribes every rule into
`alderson_fleet/detection/wazuh_rules.yaml` with `wz_<uuid>` ids, preserved
`wazuh_id`, Wazuh `level`, MITRE/compliance tags, product and a `match_wazuh`
condition/selections block. 635 rules are stored; **210 are enabled** for
sources the agent can collect (auditd, linux, docker, apache-http, haproxy,
wazuh-*, normalized-*); 425 Windows/cloud/O365/GitHub rules remain in the
catalog as `enabled: false` until collectors exist. The generated pack carries
a GPLv2 warning (Wazuh, Inc. content; review before redistribution).

The detection engine (`alderson_fleet/manager/detection.py`) was extended for
the Wazuh condition language:

- boolean conditions with parentheses, `not`, and Sigma-style quantifiers
  `1 of selection_*` / `all of selection_*`;
- per-selection field modifiers `|contains`, `|re`, `|startswith`,
  `|endswith`, `|all`; list values; wildcard matching;
- ECS-to-our-field aliases (`source.ip`/`source.address`, `user.name`,
  `process.name`, `process.command_line`, `process.args`, `process.executable`,
  `file.path`, `url.original`, `http.request.method`, `event.action/kind/code/dataset`,
  `wazuh.integration.name`, `host.name`, `log.level`, derived `event.outcome`);
- dotted title templates are filled with a regex substitution rather than
  `str.format_map` (otherwise `{source.address}` raises attribute errors);
- an AST-derived required-field prefilter skips rules whose fields are absent.
  Evaluation cost for the 91 built-in + 210 active Wazuh rules is **~0.88
  ms/event** (was 0.55 ms for 91 rules; 1.89 ms before the prefilter).

`0.8.0` also made the alert and case output clearer and more useful:

- migration `004_alert_rule_detail.sql` adds `rule_level`, `rule_source`,
  `rule_tags`, `rule_product` to `alerts`, written by `create_alert`;
- alert cards show severity chip + level pill, host/category/target/case
  links, the plain-language description, an **Evidence line** block (raw log),
  and the rule source/product/MITRE tags;
- case pages show severity mix, categories, targets, opened/latest times and
  full detail for every attached alert; the cases list names the host;
- Wazuh `level` is preserved (`informational/low/medium/high/critical`) while
  the 4-band severity maps informational → LOW.

`0.8.1` (`78fae39`) fixed the Linux Wazuh rules' categories (SSH/login/auth →
`auth`, kernel/module → `kernel`, else `system`), the `{source.address}` title
alias and the entity preference for Wazuh rules (`source.ip` then `file.path`
then `user.name` then `host.name`), so a Wazuh SSH alert joins the same
`[auth] <ip>` case as the built-in auth alerts instead of opening a separate
`[audit] root` case.

Verification: `tests/test_wazuh_ruleset.py` loads all 635 rules, parses and
evaluates every condition, checks quantifier/modifier semantics, and exercises
real Wazuh Linux rules (SSH root password login fires; publickey near-miss
does not; kernel module signature failure fires). `tests/test_alert_detail_ui.py`
checks stored columns and rendered `/alerts`, `/cases`, `/cases/<id>` content.
Full suite at 0.8.1: **223 passed**. Live agent-path ingest of an
`sshd Accepted password for root from 198.51.100.201` event produced 3 alerts
(two built-in auth, one Wazuh medium `rule_source=wazuh`, `rule_product=linux`)
all in one `[auth] 198.51.100.201` case (count 3); test data was removed
afterwards.

Live deployment: `/opt/alderson-fleet` at **0.8.1**, migration 004 applied
explicitly with `Store(dsn).migrate()`, manager + agent active; feeds in
`/var/lib/alderson-fleet/feeds` (149 feeds, 53 MB) refreshed by the daily
timer. (The `/opt` copy is a deployment, not a git checkout; every code sync is
explicit and migrations are applied by hand because `manager run` does not run
`migrate()`.)

### Stage 8 — alert design, custom preferences and live preview (0.9.0, 29 December 2026)

The Telegram and Teams alerts were redesigned around one shared content model:
a severity band and host header, title, configurable facts (server, category,
target, time, case, raised by with MITRE tags/product), a `WHAT HAPPENED`
cause, an `EVIDENCE` block, numbered `WHAT TO CHECK` steps, a deep link and an
optional footer. Teams gets the same fields in a structured Adaptive Card
(monospace kicker, severity-coloured label, FactSet, emphasis evidence
container, steps, action button); e-mail carries the plain-text version.

**Settings → Alert design and preview** now lets an admin choose the minimum
severity (`LOW`..`CRITICAL`), filter by alert categories (All categories or a
specific subset, with `file`/`integrity` normalised to `fim`), toggle ten
message fields independently (Server, Category, Target, Time, Case, Raised by,
What happened, Evidence, What to check, Alert link), select an evidence length
(160/320/600/900 characters) and add a footer note. Preferences live in
`meta.notify_*` (`notify.save_alert_prefs` / `with_channels`), override the
environment threshold without a restart, and are applied by `alert_content()`
to Telegram, Teams, e-mail and the preview. Alert creation now evaluates the
effective threshold/category filter and passes the full redacted evidence
(2000-char storage limit) plus rule metadata into the notifier instead of
hard-limiting delivery to HIGH/CRITICAL.

The settings page renders a live preview for a fixed sample alert: Telegram
and Microsoft Teams tabs, a dark chat/card mock matching the real message
design, and a small script that refreshes both previews through
`GET /settings/alert-preview` as fields change (the same formatter as
delivery; never sent). `POST /settings/alert-prefs` validates and stores the
preferences (audited as `notify.prefs.update`); `Save and send a test` saves
first and sends the sample through configured channels. The alert design,
prefs validation/filtering, preview endpoint and settings page are covered by
`tests/test_notify.py` and `tests/test_alert_detail_ui.py`; the full suite is
**230 passed**.

## 4. Design decisions worth remembering

| Decision | Why |
|---|---|
| PostgreSQL instead of an indexer | The office already runs PostgreSQL; rows give exact day-count retention, backup/restore drill, SQL joins for cases/compliance and a single backup format. Indexing/full-text was judged unnecessary for 20–150 VMs; a cluster/indexer is only needed at tens of millions of events or multi-site HA across providers. |
| One manager + Postgres for multi-site VMs | Agents only need outbound HTTPS; site separation is a `group`/`site` field, not a separate cluster. For HA, two managers on the same Postgres behind a load balancer with a 90 s scheduler lease; true indexer-style clustering was deliberately not built. |
| In-house scanner on a compact feed | Trivy's 1.9 GB DB and multi-GB RSS make agent-side scans expensive; a Rust scanner on per-distro feeds achieves identical findings, sub-second scans, 1.6 MB footprint, and lets a daily timer refresh feeds from the Trivy DB artifact alone (Trivy binary not needed at scan time). |
| Keep built-in rules and import Wazuh CTI separately | Built-in 91 rules cover this office's Linux baseline with fixtures and readable wording; the 635-rule Wazuh pack adds upstream coverage without rewrite. Rules from products our agent cannot collect stay disabled instead of firing nothing misleadingly. |
| Only import, never hand-edit Wazuh YAML | The importer is the source of truth; the snapshot is updated by re-running the importer. The snapshot itself is not committed. The GPLv2 warning lives in the generated file header and docs. |
| Alert level + severity | Wazuh levels (5 bands) and our 4-band severity carry different meaning; keeping both lets the UI show the upstream level while filtering still works on the four severity bands. |
| Clear evidence-first UI | Every alert/case card shows the description, the exact log line, the rule source, product and MITRE tags; cases group by `agent + category + entity`, so the Wazuh entity mapping was aligned with built-in rules. |
| Notifications with human wording | Telegram HTML, Teams Adaptive Card and e-mail all link back to the filtered dashboard. |

## 5. Measured state at a glance (0.9.0)

| Area | Number | Where measured |
|---|---|---|
| Test suite | 230 passed (`pytest -q`) | lab test DB |
| Detection catalog | 91 built-in + 635 Wazuh CTI stored; 91 + 210 active = 301 active rules; 46 built-in decoders | `detection.content_stats()` |
| Detection cost | 0.88 ms/event with 301 active rules (0.55 ms with 91 before the pack) | lab VM, mixed event fixture |
| Vulnerable-package parity | 52,721 = 52,721 (Ubuntu 24.04, 1,603 pkgs); 16/17 distro images exact, CentOS Stream 9 ours-only by design | parity harness |
| Scanner speed / footprint | 0.37–0.46 s core scan, 1.19 s wall with feed load; 66–92 MB RSS; 1.6 MB Ubuntu feed; 0.5 MB binary | lab VM |
| Feeds | 149 feeds / 53 MB; refresh 7 min 16 s CPU once per Trivy DB snapshot | live deploy |
| Report ingest | 52,721 findings: 27 chunks / 9.1 s; `ignore_unfixed` 30,100: 16 chunks / 3.9 s; cached 2.4 s | test DB bench |
| Ingest scaling | 0 errors at 300 agents / 30 req/s (0.5.0, 91 rules); effective 219.9 EPS at 300 EPS offered | lab bench |
| Wazuh 5.0.0 vuln comparison | Wazuh 671 vs ours/Trivy 668 findings; 3 Wazuh-only newer advisories; severity agreement 70.7%; Wazuh bootstrap 46m 28s, indexer RSS 3.26 GiB baseline vs 1.6 MB feed | Wazuh 5.0.0 lab, 29 Dec 2026 |
| Wazuh 5 CTI snapshot | 635 rules (medium 332, high 139, low 99, informational 61, critical 4), 511 decoders, 135 integrations, 31 detectors; 210 enabled for our sources | CTI snapshot import |
| Live deployment | `/opt/alderson-fleet` 0.8.1, migration 004 applied, manager + agent active | lab VM, 29 Dec 2026 |

## 6. Known gaps and honest limits

- Linux agents only; no Windows/macOS agent. The 425 disabled Wazuh rules
  exist in the catalog but cannot fire until collectors/decoders for Windows
  event logs, cloud trails (AWS/GCP/Azure/O365/GitHub), Suricata etc. are
  built.
- The Wazuh-compatible API is a read-only subset (identity, agents, groups
  summaries, manager info, cluster status/nodes/health); no rules/decoders,
  active-response or syscollector endpoints.
- HA is 2+ managers on one PostgreSQL; no PostgreSQL replication or
  automatic DB failover, no shared scoring queue between managers, up to ~90 s
  scheduler-lease takeover. Sidecar pool capacity is per manager host.
- SCA policies are internal CIS-style subsets (65/59 checks), not certified
  CIS benchmarks; compliance mapping needs owner review.
- No SMS channel; Telegram, Teams and e-mail only. Teams was not live-tested
  (no webhook available in the lab).
- Active response is a temporary nftables IP block with TTL, off by default,
  narrower than Wazuh's response scripts.
- The Ansible playbook is tested only against localhost with a disposable
  prefix/unit/port; no remote target was exercised. The rollout script's SSH
  loop was not exercised against remote VMs (dry run only).
- The Wazuh CTI ruleset pack is GPLv2 content; the generated YAML is in the
  repo with a licence warning and must be reviewed before redistribution.
- Wazuh CTI snapshot is not committed; re-run the importer when the snapshot
  updates.
- Trivy remains a fallback and the feed-builder's input (Trivy DB is
  Apache-2.0); without a scanner binary or feed the agent still uses Trivy.

## 7. Where the work goes next

The current evidence/limits point at two sensible next tracks:

1. **Host and VM telemetry + lifecycle control (proposed v0.9).** Add host
   and libvirt VM resource visibility and a narrow, gated lifecycle action
   surface inside the existing manager/agent pair — reusing agent auth,
   `/v1/report/*`, group config, alert/case pipeline, scheduler lease, RBAC,
   CSRF and audit log. A detailed design blueprint (storage shape, alert
   semantics, three safety gates, no-force lifecycle allowlist, rollout
   checklist) is recorded in the project skill reference
   `infrastructure-control-blueprint.md`; it is a design proposal, not an
   implemented feature.
2. **Collector coverage for the disabled Wazuh rules.** Add decoders/collectors
   for normalized-* integration events and Windows/cloud sources step by step,
   turning the 425 catalog rules into active detections without dropping the
   "+635" coverage claim.

Smaller maintenance items: keep `docs/install.md` migration wording and stale
counts in sync, add a live Teams webhook test, and re-run the Wazuh importer on
each CTI snapshot refresh.

## 8. v0.10.0 — Signal Desk and optional AI analyst

- Dashboard visual layer replaced with the Signal Desk composition: left rail, "What needs a decision?" brief, priority review queue, sites/pulse/assurance band, top alert sources and most-alerted servers.
- New optional AI analyst: Settings toggle (default off), core/extended profiles, 13-role catalog with honest AI vs deterministic engine mapping, bounded graph run, `ai_runs`/`ai_steps`, case-page guidance card and polling, no tools or server changes.
- Read-only playbooks for all alert categories plus generic fallback; category mapping covers auth, http, fim/integrity, vulnerability, ioc, correlation, kernel, audit, firewall/fail2ban, ids/runtime.
- Wazuh-Autopilot concept port documented in `docs/wazuh-autopilot-port.md`; MIT notice in `THIRD_PARTY_NOTICES.md`; active-response/policy/executor/swarm/MCP/React intentionally excluded.
- Full suite at v0.10.0 (after adding AI analyst + UI tests): **242 passed** on this host (`pytest -q`, test PostgreSQL).

### v0.11.0 — Warm command-center visual pass

- Dashboard shell and overview reworked toward the Wazuh-Autopilot visual language: warm charcoal surfaces, orange accent, grouped sidebar with line icons, top utility/search bar, five rounded KPI cards, a 24-hour alerts/cases chart, operational strip, two lower panels, review queue and fleet readiness.
- Settings, case, alert, server and compliance pages inherit the warm palette and rounded panel system; mobile chart overflow fixed.
- Functional behavior unchanged; full suite still **242 passed** on this host.

### v0.11.1 — CSS cache-bust for the new shell

- Stylesheet links now include the release version (`console.css?v=...`) so mobile/desktop browsers do not keep the pre-redesign stylesheet cached; login context carries the version for the same query string.
- Mobile navigation spacing tightened and the desktop-only `⌘K` hint hidden on phones. Full suite remains **242 passed**.

### v0.11.2 — Alerts, cases and compliance alignment cleanup

- Alerts page rebuilt as one filter panel plus clean full-width alert rows: no floating filter bar, no duplicated severity labels, wrapped evidence, aligned actions.
- Cases page rebuilt as an Open/Resolved board with scrollable columns and consistent cards (closer to the Wazuh-Autopilot incident board).
- Compliance rebuilt with five summary cards, labeled Scope/Control/Result/Evidence columns and aligned requirement rows.
- Typography contrast and micro-label sizes raised; `Not a threat` is a real bordered button; page padding is consistent across dashboard routes. Full suite remains **242 passed**.

### v0.11.3 — Compact role catalog

- Settings → AI analyst now shows only two short chip groups by default: AI core (4 roles) and AI extended (4 roles). The complete 13-role list sits behind “See all 13 roles and what each one does”, grouped into AI core, AI extended, engine/folded and not active. Mobile is no longer a long plain text wall.

### v0.11.4 — Mobile Settings / AI panel fit

- Fixed the mobile Settings page where the long profile `<select>` forced the layout viewport to 492px (zoomed-out tiny UI): grid children/fields now have `min-width:0`, selects are capped to 100%, and mobile select/button/checkbox tap targets and text sizes are larger. Mobile AI settings panel now fits 390px without overflow.

### v0.11.5 — Mobile select and checkbox polish

- Shortened AI profile option labels (`core — 4 AI roles`, `extended — adds 4 optional roles`) with a clear one-line helper underneath; the mobile select no longer wraps or clips.
- Added `color-scheme: dark` and orange accent to native selects/checkboxes so the checkbox is not a bright white browser default. Tests remain 242 passed.

### v0.12.0 — Changelog page

- Added `CHANGELOG.md` with every release from the first public v0.2.0 to this release, written as short plain-language summaries and bullets.
- Added dashboard **Changelog** page (`/changelog`, sidebar System group, footer link) that renders the file as a warm timeline; newest release first with a “latest” marker.
- Added `alderson_fleet/changelog.py` parser and tests; full suite now **244 passed** on this host.

---

*Sources: git history of `kaiserern/alderson-fleet` through v0.9.0 (following `c1114b5`),
`docs/pilot-test-report-2026-12-27.md`, `docs/scaling.md`,
`docs/vuln-scanner.md`, `docs/detection.md`, `docs/wazuh-vuln-comparison.md`,
`docs/design/dashboard-redesign.md`, and release notes v0.2.0–v0.8.1.*

### v0.13.0 — Production readiness: throughput and full collectors

- Detection decoder/rule indexes plus a `ProcessPoolExecutor` (six workers on the 6 vCPU VM) took the measured ingest path to 2,342.6 EPS with ML off and 1,599.8 EPS with ML sampling every 1,000 events, both with zero request errors.
- Agent log collectors now cover every journald unit (`*`), all readable `/var/log` text logs (recursive) and Docker JSON logs; binary journal, compressed files, symlinks and the agent's own log are skipped, and first reads are capped per file.
- Added `ALDFLEET_INGEST_ML_MODE=all|sample|off` with sequence-based sampling; FIM stays on its safe default paths. Tests now **246 passed** after adding collector regression tests.

### v0.14.0 — Alerts category menu, compliance filters, designed exports

- Alerts moved out of Operations into a top-level sidebar section with an All alerts lead link and a live category submenu (category labels and counts from the alerts table).
- Alerts page exports the current category/filter view as PDF, Word or CSV; PDF and Word include severity/status charts, an audit/executive/custom template and optional custom report text.
- Compliance page gained requirement-status, server and search filters that update the KPI cards and requirement list; exports now support PDF, Excel, Word and CSV with the same filters, charts and template choices.
- Added reporting dependencies and regression tests for navigation, filters, export formats and custom template handling.

### v0.15.0 — Detailed export graphics

- Replaced the two simple export bars with a photographic-quality report dashboard rendered with matplotlib and the product font: compliance gets a four-panel board (status donut, evidence results, per-server stacked bars, top controls) and alerts gets a six-panel board (severity/status donuts, activity trend, top categories, servers and titles).
- Excel compliance exports add four native charts backed by a visible Report data sheet; Word embeds the same dashboard at page-safe width; chart typography and PDF evidence column widths were enlarged/adjusted for print.
- Added matplotlib to runtime requirements; tests assert the multi-chart workbook and embedded Word image.

### v0.16.0 — Teams env fields, Guide, EN/ID UI and Indonesian alerts

- Settings webhook form now uses `TEAMS_WEBHOOK_URL` and `TEAMS_DEFAULT_CONVERSATION_ID` labels and stores the conversation ID; both names are accepted from the environment and the conversation ID is forwarded as `conversationId` in Teams payloads. Telegram is unchanged.
- Added a bilingual Guide page (sidebar System → Guide/Panduan) covering server onboarding, Teams webhook, Telegram, alert actions, exports and language controls.
- Added an EN/ID switch in the top bar/login; server-side HTML localization covers the app shell, pages, settings, alerts, compliance and the guide, while logs and evidence remain verbatim.
- Alert content (dashboard and Telegram/Teams previews/notifications) is translated into clear Indonesian via a bounded phrase/pattern layer; Settings adds an Alert language selector (follow web default / EN / ID). This deployment defaults to Indonesian (`ALDFLEET_DEFAULT_LANGUAGE=id`).
- Added regression tests for Teams env fields, conversationId payloads, Guide and language switching, and Indonesian alert text.


## 9. v0.27.0 — SOC blind spots

Closed the operational gaps after 0.26.0: auditd process recording (marked execve/FIM rules and serial-joined SYSCALL/EXECVE/PATH records), FIM actor attribution with last login address, scheduler alerts for offline agents and silent log sources, cross-server correlation (IP spraying and brute-force → login → sudo → useradd), host posture baseline for ports/services/kernel modules, validated daily IoC feeds, broader FIM web/authorized_keys scope, token-protected RFC 3164/5424 syslog intake, and a MITRE technique coverage page. Tests cover every new module plus the API page and wrappers.
