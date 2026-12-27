<p align="center">
  <img src="docs/assets/hero.svg" alt="Alderson Fleet: agents on each server report to one manager on your own network" width="100%">
</p>

# Alderson Fleet

One small manager and a lightweight agent on every Linux server. It watches the files that matter, runs CIS-style configuration checks, finds known-vulnerable packages, collects security logs, scores them with an ML sidecar, sends alerts to **Telegram** and **Microsoft Teams**, and keeps the audit evidence for **PCI DSS** and **ISO/IEC 27001** — on your own network.

No cloud account. No inbound port on the agent. No JVM, no Elasticsearch, no 8 GB manager.

---

## What you get

| Job | How Alderson Fleet does it |
|---|---|
| **File integrity (FIM)** | sha256 baseline of `/etc`, `/usr/bin`, `/usr/sbin`, `/root/.ssh`, `/var/spool/cron`; inotify watch for real-time changes plus a periodic full scan |
| **Configuration checks (SCA)** | YAML policy (`rhel9-cis-l1`) with per-check evidence, severity and framework mapping; 4-state result `pass / fail / not_verified / not_applicable` |
| **Vulnerable software** | Trivy rootfs scan (`--pkg-types os`), findings stored per CVE and resolved automatically when a later scan no longer sees them |
| **Log collection + scoring** | journald units and log files (sshd, sudo, auditd, firewalld, web access logs, docker) → manager → ONNX sidecar `/v1/score/batch`; events are kept even when the sidecar is down (`tier=unscored`) |
| **Alerts and cases** | tier gate, dedupe/cooldown, per-minute cap; alerts with the same server + category + target gather into one case |
| **Notifications** | human-written Telegram message (HTML) and Microsoft Teams Adaptive Card, with a link back to the dashboard; daily digest on demand |
| **Dashboard** | plain-language "what needs a look" view, server pages, alert triage, cases, compliance posture with CSV/JSON evidence export, audit log, settings |
| **Compliance evidence** | PCI DSS v4.0 and ISO/IEC 27001 requirement map, four-state status, evidence rows with host, check id, policy version, time and text; offline agents and stale scans never turn green |
| **Retention and backups** | 365-day default retention for events, alerts, scans and audit log; `pg_dump` backup with sha256; restore drill into a scratch database |
| **Active response (optional)** | temporary nftables IP block with TTL, off by default per group |

---

## Requirements

### Manager host

| Item | Minimum | Notes |
|---|---|---|
| OS | Ubuntu 24.04 LTS or RHEL 9 | RHEL 9 needs `python3.12` (`dnf install python3.12 python3.12-pip`) |
| CPU / RAM | 2 vCPU / 4 GB | 70–150 agents fit with the bundled sidecar tuned; see `docs/install.md` for sizing |
| Disk | 40 GB | one year of events, alerts, scans and audit log for a small fleet (retention is configurable) |
| Python | 3.11+ | only for the manager virtualenv |
| PostgreSQL | 14+ | local or reachable over the network; the installer applies the migrations |
| Scoring sidecar | optional | any HTTP service exposing `POST /v1/score/batch` (default `http://127.0.0.1:8097`); without it events are stored as `unscored` |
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

### 1. Manager (one host, 2–3 minutes)

```bash
git clone https://github.com/kaiserern/alderson-fleet.git && cd alderson-fleet

sudo bash deploy/install-manager.sh \
  --pg-dsn "postgresql://alderson_fleet:CHANGE_ME@127.0.0.1:5432/alderson_fleet" \
  --sidecar-url "http://127.0.0.1:8097" \
  --admin-password 'AdminPassword12+' \
  --site office --tenant fleet
```

The installer copies the code to `/opt/alderson-fleet`, builds its virtualenv, applies the schema, creates the admin user, installs `alderson-fleet-manager.service` on `127.0.0.1:8100`, and waits until `/healthz` answers. Put nginx or Caddy in front of port 8100 for TLS (see `docs/install.md`).

### 2. Agent (one command on every server)

Create a one-time enrollment token in **Settings → Connect a server**, then on the VM:

```bash
git clone https://github.com/kaiserern/alderson-fleet.git && cd alderson-fleet

sudo bash deploy/install-agent.sh \
  --manager-url https://fleet.office.internal \
  --enroll-token "<TOKEN>" \
  --host "$(hostname -s)"
```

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
#   ALDFLEET_DASHBOARD_URL=https://fleet.office.internal
#   ALDFLEET_NOTIFY_MIN_SEVERITY=HIGH
systemctl restart alderson-fleet-manager

# prove it
alderson-fleet manager test-notify --channel telegram
alderson-fleet manager test-notify --channel teams
```

Telegram and Teams are independent: configure one, both, or neither. See [docs/notifications.md](docs/notifications.md).

---

## How it compares to Wazuh

| | Alderson Fleet | Wazuh 5.0 |
|---|---|---|
| Components | agent + manager (FastAPI) + PostgreSQL + optional scoring sidecar | agent + manager + indexer + dashboard + content feeds |
| Manager footprint | 2 vCPU / 4 GB / 40 GB | 4 core / 8 GB / ~8 GB disk baseline, plus indexer storage |
| Agent footprint | ~40–60 MB RSS idle, PyYAML only | ~60 MB RSS, C/Rust binary package |
| Storage | PostgreSQL rows, 365-day retention by day count | indexer with rollover-relative retention (GB/shard or docs) |
| Detection content | SCA policy YAML + your own rules; ML sidecar scoring | large ruleset, decoders, IoC and CVE feeds (Wazuh Cloud CTI) |
| Compliance | PCI DSS v4.0 and ISO/IEC 27001 map with CSV/JSON evidence | modules for PCI DSS, GDPR, HIPAA, NIST 800-53, TSC |
| Install | one shell script per host | package + manager stack (wazuh-indexer, wazuh-manager, wazuh-dashboard) |
| Licence | Apache-2.0 | GPLv2 / AGPLv3 components |

Full comparison, including what Alderson Fleet does **not** do yet: [docs/wazuh-vs-alderson.md](docs/wazuh-vs-alderson.md).

---

## Repository map

```
alderson_fleet/
  agent/        daemon: enroll, heartbeat, SQLite spool, journald/file/docker readers,
                FIM (inotify + sha256), SCA runner, inventory + Trivy, active response
  manager/      FastAPI: /v1/* for agents, dashboard, ingest + scoring + correlation,
                alerts + cases + Telegram/Teams notifications, compliance posture,
                retention, backup/restore drill
  compliance/   SCA policy (rhel9-cis-l1.yaml) and framework map (frameworks.yaml)
  dashboard/    Jinja templates + console.css + self-hosted fonts
migrations/     PostgreSQL schema (001_init.sql, 002_vuln_scans_open.sql)
deploy/         systemd units, install scripts, env example, Ansible example
docs/           install, notifications, compliance mapping, Wazuh comparison, screenshots
scripts/        bench_fleet.py (synthetic N-agent capacity test)
tests/          pytest (unit + component E2E)
```

**How it flows:** agent spools events and reports in SQLite → `POST /v1/ingest` and `POST /v1/report/*` with `X-Agent-Id` / `X-Agent-Secret` → manager scores with the sidecar → normalises, correlates, dedupes → PostgreSQL → dashboard, chat notifications and evidence export. Idempotency is per `(agent_id, seq)`; a large vulnerability report is uploaded in ≤2 MB chunks and stitched into one scan row.

---

## Operations

```bash
# manager CLI (run as root, same env as the service)
alderson-fleet manager token --group default --ttl-hours 24
alderson-fleet manager create-admin --username admin       # password from $ALDFLEET_ADMIN_PASSWORD
alderson-fleet manager digest                              # daily digest text
alderson-fleet manager digest --send                       # …and push it to Telegram/Teams
alderson-fleet manager test-notify --channel all
alderson-fleet manager retention                           # purge per retention settings
alderson-fleet manager backup --keep 7
alderson-fleet manager restore-drill                       # backup → scratch DB → compare row counts

# agent (debugging)
alderson-fleet agent once --config /etc/alderson-fleet/agent.json --dry-run
alderson-fleet agent once --config /etc/alderson-fleet/agent.json --vuln
```

Dashboard pages: **Today** (what needs a look), **Alerts**, **Cases**, **Compliance**, **Audit log**, **Settings**.

---

## Security model

- One-time enrollment tokens with TTL (default 24 h), stored hashed.
- Per-agent auth: `X-Agent-Id` + `X-Agent-Secret` (secret shown once, stored hashed). Revoke and rotate from the dashboard or CLI.
- Cross-agent writes are rejected: an agent cannot post tasks, results or responses for another agent.
- Dashboard: HttpOnly session cookie, CSRF token, roles `viewer` / `analyst` / `admin`, password policy 12–64 characters with letters and numbers, append-only audit log for operator actions.
- TLS is required outside loopback (`tls_verify` defaults to true in the agent); keep the manager behind nginx/Caddy with an internal certificate.
- The agent runs as root (FIM reads `/etc/shadow`, active response uses nftables) with no inbound listener, and its systemd unit is sandboxed (`ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`, explicit `ReadWritePaths`).

---

## Documentation

- [docs/install.md](docs/install.md) — full install, TLS reverse proxy, PostgreSQL, air-gapped install, upgrade, uninstall, sizing, troubleshooting
- [docs/notifications.md](docs/notifications.md) — Telegram bot and Microsoft Teams webhook setup, message shape, digest
- [docs/wazuh-vs-alderson.md](docs/wazuh-vs-alderson.md) — side-by-side comparison with Wazuh 5.0, honest gaps
- [docs/compliance-mapping.md](docs/compliance-mapping.md) — how SCA checks map to PCI DSS and ISO/IEC 27001 requirements
- [docs/kantor-baseline.md](docs/kantor-baseline.md) — office baseline notes from the pilot

---

## License

Apache-2.0 (see [LICENSE](LICENSE)). No GPL Wazuh code is copied into this repository. Bundled fonts (Instrument Serif, Instrument Sans, JetBrains Mono) are under the SIL Open Font License; see `alderson_fleet/dashboard/static/fonts/`.
