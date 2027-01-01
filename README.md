<p align="center">
  <img src="docs/assets/hero.svg" alt="Kestrel: agents on each server report to one manager on your own network" width="100%">
</p>

# Kestrel

**Kestrel** is the tool and the agent on each server; **HostKestrel** is its manager and dashboard. Package, service and setting names still use `alderson-fleet` and `ALDFLEET_`.

One small manager and a lightweight agent on every Linux server. It watches the files that matter, runs CIS-style configuration checks per OS, finds known-vulnerable packages, collects security logs, scores them with an ML sidecar plus a small YAML ruleset, sends alerts to **Telegram**, **Microsoft Teams** and **e-mail**, and keeps the audit evidence for **PCI DSS, ISO/IEC 27001, GDPR, HIPAA, NIST SP 800-53 and SOC 2** — on your own network.

No cloud account. No inbound port on the agent. No JVM, no Elasticsearch, no 8 GB manager. When one manager is not enough, run two against the same PostgreSQL behind a load balancer.

---

## What you get

| Job | How Kestrel does it |
|---|---|
| **File integrity (FIM)** | sha256 baseline of `/etc`, `/usr/bin`, `/usr/sbin`, `/root/.ssh`, `/var/spool/cron`; inotify watch for real-time changes plus a periodic full scan |
| **Configuration checks (SCA)** | YAML policies per OS — `rhel9-cis-l1` (65 checks) and `ubuntu24-cis-l1` (59 checks), selected by host OS with `sca.policy: auto`; per-check evidence, severity, framework mapping, 4-state result `pass / fail / not_verified / not_applicable` |
| **Vulnerable software** | Trivy rootfs scan (`--pkg-types os`), findings stored per CVE and resolved automatically when a later scan no longer sees them. A result is cached per installed package set and vulnerability DB snapshot, so trivy only reruns when packages or the DB change. Optional in-house scanner (`alderson-vuln`, Rust): same findings, a 1.6 MB per-distro feed instead of the 2 GB DB, sub-second scan, daily auto-refreshed feeds and agent-side binary provisioning; see [docs/vuln-scanner.md](docs/vuln-scanner.md) |
| **Log collection + scoring** | every journald unit, every readable `/var/log` text log and Docker logs by default → manager → ONNX sidecar `/v1/score/batch` (one worker or a pool of them); events are kept even when the sidecar is down (`tier=unscored`) |
| **SOC blind spots** | Process attribution from auditd (`execve` + watch rules, user/parent/args), named FIM actors and login address, agent-offline and silent-source alerts, cross-server IP spray and brute-force→sudo→useradd chains, host posture baseline (ports/services/modules), daily validated IoC feeds, broader FIM (`/home/*/.ssh/authorized_keys`, web roots), optional token-protected syslog intake (RFC 3164/5424) and a MITRE coverage page |
| **Detection rules** | bundled plain-YAML content: 46 decoders, 91 built-in rules (SSH and sudo/su abuse, account changes, persistence via cron/systemd/PAM/ld.so.preload/authorized_keys, reverse shells and encoded payloads, web attack paths and scanner agents, kernel/systemd events, offensive packages, container escapes), the **Wazuh 5 CTI ruleset imported in full** (635 rules; 210 enabled for Linux/agent sources, with level, MITRE tags and plain-language descriptions) and an IoC list (IP / domain / sha256, extendable via `ALDFLEET_IOC_FILE`) — runs on every event, independent of the ML score |
| **Alerts and cases** | tier gate, dedupe/cooldown, per-minute cap; alerts with the same server + category + target gather into one case |
| **Notifications** | designed Telegram HTML message (severity band, title, facts, cause, evidence block, investigation steps, link), Microsoft Teams Adaptive Card with the same fields, and plain-text e-mail over SMTP; **Settings → Alert design and preview** lets admins choose minimum severity, alert categories, which fields appear, evidence length and a footer, with a live Telegram/Teams preview; daily digest on demand or scheduled |
| **Automation** | built-in scheduler (no cron needed): daily digest and daily retention purge at times you pick in **Settings → Automation and alerts**, once-per-day guard, audited; on a multi-manager setup only the lease-holding leader runs them |
| **Dashboard** | warm command-center view inspired by Wazuh-Autopilot: EN/ID language switch, Guide page, grouped sidebar with a top-level Alerts menu and category submenus, top search bar, five KPI cards, a large detections-and-response chart, operational strip, top alert sources, most-alerted servers, priority review queue and fleet readiness; server pages, alert triage, Open/Resolved case board, compliance posture with status/server/search filters and PDF/Excel/Word/CSV report export (audit, executive and custom templates with charts), alert reports by category/filter in PDF/Word/CSV, audit log, **Changelog** page (reads `CHANGELOG.md`), settings (users, groups, connect a server, schedule, managers, channels, alert design) |
| **Optional AI analyst** | off by default; Settings → AI analyst turns on a read-only assistant that reads a case's existing alerts and writes a summary, evidence explanation, next checks and a draft report; 13-role catalog, core/extended profiles, citations to real alert IDs; bounded read-only lookups in the stored data; optional daily hunt, rule proposals an administrator turns on, estimated cost and a period report; no commands or server changes without approval; model address, name and key are set in Settings |
| **Compliance evidence** | six framework maps — PCI DSS v4.0, ISO/IEC 27001, GDPR, HIPAA Security Rule, NIST SP 800-53 r5, TSC (SOC 2) — four-state status, evidence rows with host, check id, policy version, time and text; offline agents and stale scans never turn green |
| **High availability** | two or more managers on one PostgreSQL behind nginx/HAProxy: shared sessions, idempotent ingest, advisory-locked alert writes and migrations, node registry with heartbeat, single scheduler leader via a 90-second lease (automatic takeover) |
| **Wazuh-compatible API** | optional read-only subset on port 55000 (`ALDFLEET_WAZUH_API_PORT`): JWT login, `/agents` (+ summary, groups, outdated), `/manager/info`, `/cluster/status|nodes|health` — for existing Wazuh API scripts |
| **Retention and backups** | 365-day default retention for events, alerts, scans and audit log; `pg_dump` backup with sha256; restore drill into a scratch database |
| **Active response (optional)** | temporary nftables IP block with TTL, off by default per group |

---

## Requirements

### Manager host

| Item | Minimum | Notes |
|---|---|---|
| OS | Ubuntu 24.04 LTS or RHEL 9 | RHEL 9 needs `python3.12` (`dnf install python3.12 python3.12-pip`) |
| CPU / RAM | 2 vCPU / 4 GB | plus ~450 MB RSS per scoring sidecar worker; measured capacity and the 100–300 agent rollout recipe: [docs/scaling.md](docs/scaling.md) |
| Disk | 40 GB | one year of events, alerts, scans and audit log for a small fleet (retention is configurable) |
| Python | 3.11+ | only for the manager virtualenv |
| PostgreSQL | 14+ | local or reachable over the network; shared by managers in the HA setup |
| Scoring sidecar | optional | any HTTP service exposing `POST /v1/score/batch` (default `http://127.0.0.1:8097`); add a pool via `ALDFLEET_SIDECAR_URLS`; without it events are stored as `unscored` |
| Network | HTTPS 443 to the agents | put the manager behind nginx/Caddy with an internal certificate |

### Agent host (each server)

| Item | Minimum | Notes |
|---|---|---|
| OS | Ubuntu 22.04/24.04, RHEL 9, Rocky/Alma 9 | any Linux with systemd |
| CPU / RAM | 1 vCPU / 512 MB | Trivy needs ~2 GB during a scan; the unit allows `MemoryHigh=4G` |
| Disk | 1 GB + 500 MB | Trivy vulnerability database cache in `/root/.cache/trivy` |
| Python | 3.9+ | the installer creates its own virtualenv and installs PyYAML only |
| Privileges | root | FIM reads `/etc/shadow`; active response uses nftables. The agent opens **no** listening port |
| Network | outbound HTTPS to the manager | no inbound firewall rule needed |

---

## Quick start

### 0. Whole stack in one command (recommended)

```bash
git clone https://github.com/kaiserern/alderson-fleet.git && cd alderson-fleet
sudo bash deploy/install-all.sh --admin-password 'AdminPassword12+'
```

Installs and starts **everything** on a fresh Ubuntu 24.04 / RHEL 9 host: PostgreSQL
role + database, the Alderson ONNX scoring sidecar pool (upstream clone, venv, model
bundle), the manager + dashboard on `127.0.0.1:8100`, a local agent enrolled against
it, and (with `--domain fleet.office.internal` or `--with-nginx`) the nginx reverse
proxy. Flags for existing PostgreSQL (`--pg-dsn`), air-gapped bundles (`--bundle-dir`),
worker count, and skipping parts are listed in [docs/install.md](docs/install.md) §0.

### 0b. Docker alternative (manager plane in compose)

```bash
cd deploy/docker && cp .env.example .env    # edit passwords first
docker compose up -d --build                # db + 2 sidecar workers + manager on 127.0.0.1:8100
bash gen-cert.sh fleet.office.internal      # optional TLS: then set FLEET_DOMAIN in .env
docker compose --profile tls up -d          # https://fleet.office.internal
```

PostgreSQL, the Alderson ONNX sidecar pool, the manager/dashboard and nginx run as containers;
agents stay on the VMs as systemd units (`deploy/install-agent.sh`, §2) because they need the
host's journald/files/nftables. Details, backups, upgrades and the lab-only agent container:
[deploy/docker/README.md](deploy/docker/README.md).

### 1. Manager only (if you install pieces yourself)

```bash
git clone https://github.com/kaiserern/alderson-fleet.git && cd alderson-fleet

sudo bash deploy/install-manager.sh \
  --pg-dsn "postgresql://alderson_fleet:***@127.0.0.1:5432/alderson_fleet" \
  --sidecar-url "http://127.0.0.1:8097" \
  --admin-password 'AdminPassword12+' \
  --site office --tenant fleet
```

The installer copies the code to `/opt/alderson-fleet`, builds its virtualenv, applies the schema, creates the admin user, installs `alderson-fleet-manager.service` on `127.0.0.1:8100`, and waits until `/healthz` answers. Put nginx or Caddy in front of port 8100 for TLS, add scoring workers with `deploy/alderson-serve@.service`, and turn on the Wazuh-compatible API port — all in `docs/install.md`.

### 2. Agent (one command on every server)

Create a one-time enrollment token in **Settings → Connect a server**, then on the VM:

```bash
git clone https://github.com/kaiserern/alderson-fleet.git && cd alderson-fleet

sudo bash deploy/install-agent.sh \
  --manager-url https://fleet.office.internal \
  --enroll-token "<TOKEN>" \
  --host "$(hostname -s)"
```

For that URL to work from another VM the manager has to be reachable: run `install-all.sh` with
`--domain fleet.office.internal` (nginx + HTTPS, self-signed certificate generated when none
exists) or, on a pilot LAN only, bind the manager to all interfaces with `--listen 0.0.0.0`.
With a self-signed certificate add `--ca-bundle fleet.crt` to the agent command (copy
`/etc/pki/tls/certs/fleet.crt` from the manager host). Step-by-step, firewall ports and the
per-OS CA trust commands: [docs/install.md §3.1](docs/install.md#31-make-the-manager-reachable-from-other-vms).

What the installer does: checks the manager is reachable, builds an isolated virtualenv in `/opt/alderson-fleet-agent`, enrolls the agent (identity in `/etc/alderson-fleet/agent.json`, mode 0600), installs and starts **only** `alderson-fleet-agent.service`, then confirms the agent is sending data. It does not restart or edit any other unit, opens no port, installs no system package unless Python is missing, and keeps the existing identity when you run it again to upgrade.

```bash
sudo bash deploy/install-agent.sh --uninstall   # removes the service, files and config
```

### 3. Notifications (optional)

```bash
# Telegram: put the bot token + chat id in a root-only file
cat >/etc/alderson-fleet/telegram.env <<'EOF'
TELEGRAM_BOT_TOKEN=123456:AA...
TELEGRAM_CHAT_ID=-1001234567890
EOF
chmod 600 /etc/alderson-fleet/telegram.env

# then add to /etc/alderson-fleet/manager.env
#   ALDFLEET_TELEGRAM_TOKEN_FILE=/etc/alderson-fleet/telegram.env
#   ALDFLEET_TEAMS_WEBHOOK=https://your-tenant.webhook.office.com/webhookb2/...
#   ALDFLEET_SMTP_HOST=smtp.office.internal
#   ALDFLEET_SMTP_USER=fleet@office.internal
#   ALDFLEET_SMTP_PASSWORD_FILE=/etc/alderson-fleet/smtp-password
#   ALDFLEET_SMTP_TO=security@office.internal
#   ALDFLEET_DASHBOARD_URL=https://fleet.office.internal
#   ALDFLEET_NOTIFY_MIN_SEVERITY=HIGH
systemctl restart alderson-fleet-manager

# prove it
alderson-fleet manager test-notify --channel telegram
alderson-fleet manager test-notify --channel teams
alderson-fleet manager test-notify --channel email
```

Telegram, Teams and e-mail are independent: configure any one, several, or none. Message fields, alert categories, minimum severity, evidence length and a footer note are customized in **Settings → Alert design and preview** with a live Telegram/Teams preview. The daily digest and the retention run are scheduled in **Settings → Automation and alerts** (defaults 08:00 and 03:00, server clock). See [docs/notifications.md](docs/notifications.md).

### 4. Wazuh-compatible API (optional)

```
ALDFLEET_WAZUH_API_PORT=55000
```

Restart the manager (or pass `--wazuh-port 55000`), then:

```bash
TOKEN=$(curl -s -u admin:"$ADMIN_PASS" -X POST http://127.0.0.1:55000/security/user/authenticate | jq -r .data.token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:55000/agents | jq '.data.total_affected_items'
```

Read-only subset; endpoint list and limits: [docs/wazuh-api-compatibility.md](docs/wazuh-api-compatibility.md).

### 5. Second manager (optional, HA)

Install the manager the same way on a second host against the **same** `ALDFLEET_PG_DSN`, put both behind nginx/HAProxy, and give each a distinct `ALDFLEET_NODE_ID` / `ALDFLEET_NODE_URL`. Sessions, agents and the scheduler lease live in the database; **Settings → Managers** shows every node, the leader included. Full steps and nginx snippet: [docs/install.md](docs/install.md) §2.3.

---

## How it compares to Wazuh

| | Kestrel | Wazuh 5.0 |
|---|---|---|
| Components | agent + manager (FastAPI, 1 or 2 processes) + PostgreSQL + optional scoring sidecar pool | agent + manager + indexer + dashboard + content feeds |
| Manager footprint | 2 vCPU / 4 GB / 40 GB (+ ~450 MB per sidecar worker) | 4 core / 8 GB / ~8 GB disk baseline, plus indexer storage |
| Agent footprint | ~40–60 MB RSS idle, PyYAML only | ~60 MB RSS, C/Rust binary package |
| Storage | PostgreSQL rows, 365-day retention by day count | indexer with rollover-relative retention (GB/shard or docs) |
| Detection content | 46 decoders, 91 built-in rules + 635 Wazuh 5 CTI rules imported (210 active for Linux/agent sources), IoC list, SCA policies, ML sidecar | large ruleset, decoders, IoC and CVE feeds (Wazuh Cloud CTI) |
| Compliance | PCI DSS v4.0, ISO/IEC 27001, GDPR, HIPAA, NIST SP 800-53, TSC — CSV/JSON evidence | modules for PCI DSS, GDPR, HIPAA, NIST 800-53, TSC |
| Alerting | Telegram, Teams, e-mail with customizable fields/categories, minimum severity and live preview; built-in scheduler | integrations; cron for digests |
| HA | 2+ managers on one PostgreSQL, scheduler leader lease | indexer cluster + multiple managers |
| Wazuh API | read-only subset on port 55000 | full API |
| Install | one shell script per host | package + manager stack (wazuh-indexer, wazuh-manager, wazuh-dashboard) |
| Licence | Apache-2.0 | GPLv2 / AGPLv3 components |

Full comparison, including what Kestrel does **not** do yet: [docs/wazuh-vs-alderson.md](docs/wazuh-vs-alderson.md).

---

## Repository map

```
alderson_fleet/
  agent/        daemon: enroll, heartbeat, SQLite spool, journald/file/docker readers,
                FIM (inotify + sha256), SCA runner (policy auto-select), inventory + Trivy,
                active response
  manager/      FastAPI: /v1/* for agents, dashboard, ingest + scoring + detection +
                correlation, alerts + cases + Telegram/Teams/e-mail, compliance posture,
                scheduler, cluster (HA leader lease), Wazuh-compatible API, retention,
                backup/restore drill
  compliance/   SCA policies (rhel9-cis-l1 65 checks, ubuntu24-cis-l1 59 checks) and
                framework map (frameworks.yaml, 6 frameworks)
  detection/    decoders.yaml (46), rules.yaml (91), wazuh_rules.yaml (635 imported, 210 enabled), iocs.yaml
  dashboard/    Jinja templates + console.css + self-hosted fonts
migrations/     PostgreSQL schema (001_init.sql … 004_alert_rule_detail.sql)
deploy/         systemd units (manager, sidecar worker template), install scripts
                (install-all.sh one-command, install-manager.sh, install-agent.sh),
                env example, nginx config, Ansible playbook, docker/ compose stack
deploy/docker/  compose stack for the manager plane: Dockerfile.manager, Dockerfile.sidecar,
                Dockerfile.agent (lab), docker-compose.yml, nginx template, gen-cert.sh, README
docs/           install, notifications, detection, Wazuh API compatibility, compliance
                mapping, Wazuh comparison, office baseline, screenshots, docker guide
scripts/        bench_fleet.py (synthetic N-agent capacity test)
tests/          pytest (unit + component E2E), 230 tests
```

**How it flows:** agent spools events and reports in SQLite → `POST /v1/ingest` and `POST /v1/report/*` with `X-Agent-Id` / `X-Agent-Secret` → manager scores with the sidecar → normalises, runs the YAML detection rules and IoCs, correlates, dedupes → PostgreSQL → dashboard, chat/e-mail notifications and evidence export. Idempotency is per `(agent_id, seq)`; a large vulnerability report is uploaded in ≤2 MB chunks and stitched into one scan row. Scoring batches are split across sidecar workers with bounded failover; two managers share one database and elect a single scheduler leader.

---

## Operations

```bash
# manager CLI (run as root, same env as the service)
alderson-fleet manager token --group default --ttl-hours 24
alderson-fleet manager create-admin --username admin       # password from $ALDFLEET_ADMIN_PASSWORD
alderson-fleet manager digest                              # daily digest text
alderson-fleet manager digest --send                       # …and push it to Telegram/Teams/e-mail
alderson-fleet manager test-notify --channel all           # telegram | teams | email | all
alderson-fleet manager retention                           # purge per retention settings
alderson-fleet manager backup --keep 7
alderson-fleet manager restore-drill                       # backup → scratch DB → compare row counts

# agent (debugging)
alderson-fleet agent once --config /etc/alderson-fleet/agent.json --dry-run
alderson-fleet agent once --config /etc/alderson-fleet/agent.json --vuln
```

Dashboard pages: **Overview** (fleet health, severity findings, top-N cards, needs-attention queue), **Agents** (managed servers table), **Alerts**, **Cases**, **Compliance**, **Audit log**, **Settings**.

---

## Security model

- One-time enrollment tokens with TTL (default 24 h), stored hashed.
- Per-agent auth: `X-Agent-Id` + `X-Agent-Secret` (secret shown once, stored hashed). Revoke and rotate from the dashboard or CLI.
- Cross-agent writes are rejected: an agent cannot post tasks, results or responses for another agent.
- Dashboard: HttpOnly session cookie, CSRF token, roles `viewer` / `analyst` / `admin`, password policy 12–64 characters with letters and numbers, append-only audit log for operator actions. Sessions live in PostgreSQL, so a login is valid on every manager.
- Wazuh-compatible API: HTTP Basic with a dashboard user → 15-minute HS256 JWT; read-only.
- TLS is required outside loopback (`tls_verify` defaults to true in the agent); keep the manager behind nginx/Caddy with an internal certificate.
- The agent runs as root (FIM reads `/etc/shadow`, active response uses nftables) with no inbound listener, and its systemd unit is sandboxed (`ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`, explicit `ReadWritePaths`).

---

## Documentation

- [docs/install.md](docs/install.md) — full install, TLS reverse proxy, sidecar pool, two managers behind a load balancer, Wazuh-compatible API port, PostgreSQL, air-gapped install, upgrade, uninstall, sizing, troubleshooting
- [docs/notifications.md](docs/notifications.md) — Telegram bot, Microsoft Teams webhook, SMTP e-mail, redesigned alert messages, customization/preview, digest and the scheduler
- [docs/detection.md](docs/detection.md) — decoders, 91 built-in rules, the imported Wazuh 5 CTI pack (635 rules / 210 active), IoC lists, how to add your own
- [docs/wazuh-api-compatibility.md](docs/wazuh-api-compatibility.md) — Wazuh-compatible endpoint subset, auth, agent object, what is not implemented
- [docs/project-history.md](docs/project-history.md) — design history and delivery record from the first commit through 0.8.1, with measured numbers and decisions
- [docs/wazuh-vs-alderson.md](docs/wazuh-vs-alderson.md) — detailed comparison with Wazuh 5.0 (architecture, ruleset/vuln lab numbers, features, gaps)
- [docs/vuln-scanner.md](docs/vuln-scanner.md) — own Rust scanner, per-distro feeds, parity and report-volume benchmarks
- [docs/compliance-mapping.md](docs/compliance-mapping.md) — how SCA checks map to six frameworks, derived fleet controls
- [docs/kantor-baseline.md](docs/kantor-baseline.md) — office baseline notes and lab numbers from the pilot

---

## License

Apache-2.0 (see [LICENSE](LICENSE)). No GPL Wazuh code is copied into this repository. Bundled fonts (Instrument Serif, Instrument Sans, JetBrains Mono) are under the SIL Open Font License; see `alderson_fleet/dashboard/static/fonts/`.
