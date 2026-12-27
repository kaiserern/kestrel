# Install and operate Alderson Fleet

Two components: **manager** (one host: FastAPI + PostgreSQL + optional ONNX sidecar) and **agent** (one per server). Keep the manager off the public internet except through a TLS reverse proxy.

Requirements are summarised in the [README](../README.md#requirements). Quick recap:

- **Manager:** Ubuntu 24.04 or RHEL 9, Python 3.11+, PostgreSQL 14+, 2 vCPU / 4 GB RAM / 40 GB disk for a small fleet with 365-day retention, sidecar at `http://127.0.0.1:8097` (optional).
- **Agent:** Linux with systemd (Ubuntu 22.04/24.04, RHEL 9, Rocky/Alma 9), Python 3.9+, root, no inbound port. Trivy is used when present.
- **No Windows agent** in this release.

## 1. PostgreSQL

```sql
CREATE USER alderson_fleet WITH PASSWORD 'ChangeThisLongPassword';
CREATE DATABASE alderson_fleet OWNER alderson_fleet;
CREATE DATABASE alderson_fleet_test OWNER alderson_fleet;   -- used by pytest
```

The schema is applied by the installer (and again on every manager start): `migrations/001_init.sql`, `002_vuln_scans_open.sql`, recorded in `schema_migrations`.

## 2. Manager

`deploy/install-manager.sh` does:

1. Copies the repo to `/opt/alderson-fleet`, builds a virtualenv, installs `requirements.txt`.
2. Writes `/etc/alderson-fleet/manager.env` (0600). Keys that already exist in the file and are not passed as flags are kept, so re-running the installer does not wipe your Telegram/Teams settings.
3. Installs `alderson-fleet-manager.service` (listens on `127.0.0.1:8100`, restarts automatically, `ProtectSystem=strict` with `ReadWritePaths` only for the backup/data dirs).
4. Applies migrations and creates the admin user (`$ALDFLEET_ADMIN_PASSWORD` or `--admin-password`).
5. Enables, restarts and waits for `/healthz`.

```bash
sudo bash deploy/install-manager.sh \
  --pg-dsn "postgresql://alderson_fleet:***@127.0.0.1:5432/alderson_fleet" \
  --sidecar-url "http://127.0.0.1:8097" \
  --admin-password "$ADMIN_PASS" --site office --tenant fleet --prefix /opt/alderson-fleet
```

Verify:

```bash
systemctl is-active alderson-fleet-manager
curl -s http://127.0.0.1:8100/healthz
curl -s http://127.0.0.1:8100/readyz | jq '{status, db, sidecar}'
```

### Manager environment (`/etc/alderson-fleet/manager.env`)

| Variable | Default | Meaning |
|---|---|---|
| `ALDFLEET_PG_DSN` | – | required; `postgresql://user:***@host:port/db` |
| `ALDFLEET_SIDECAR_URL` | `http://127.0.0.1:8097` | ONNX scoring sidecar |
| `ALDFLEET_SITE` / `ALDFLEET_TENANT` | `office` / `fleet` | labels shown in the dashboard |
| `ALDFLEET_AGENT_STALE_SEC` | 180 | heartbeat older than this marks the server silent |
| `ALDFLEET_EVENT_RETENTION_DAYS` | 365 | raw events kept |
| `ALDFLEET_ALERT_RETENTION_DAYS` | 365 | alerts kept |
| `ALDFLEET_FIM_RETENTION_DAYS` | 365 | file-change records kept |
| `ALDFLEET_SCAN_RETENTION_DAYS` | 365 | SCA and vulnerability scans kept |
| `ALDFLEET_AUDIT_RETENTION_DAYS` | 365 | operator audit log kept |
| `ALDFLEET_BACKUP_DIR` | `/var/backups/alderson-fleet` | `pg_dump` destination |
| `ALDFLEET_COOKIE_SECURE` | 0 | set to 1 when the dashboard is behind HTTPS |
| `ALDFLEET_DASHBOARD_URL` | – | base URL used for links inside notifications |
| `ALDFLEET_TELEGRAM_TOKEN_FILE` | – | file with `TELEGRAM_BOT_TOKEN=` and `TELEGRAM_CHAT_ID=` |
| `ALDFLEET_TEAMS_WEBHOOK` | – | Microsoft Teams Incoming Webhook URL |
| `ALDFLEET_NOTIFY_MIN_SEVERITY` | `HIGH` | lowest severity pushed to chat |

The default of 365 days satisfies the PCI DSS 10.5.1 one-year audit-log requirement; if you lower it, the compliance check `event_retention_12m` turns red on purpose. Size the disk for your event rate: the collector keeps security-relevant journald units and log files, not every line of every service.

Other tuning lives on the `Settings` object in `alderson_fleet/config.py` (`cooldown_sec=600`, `max_alerts_per_min=8`, `sca_stale_hours=26`, …). After changing a value, restart the manager and prove it with `alderson-fleet manager retention` (prints deleted rows per table).

### TLS reverse proxy

The manager only listens on loopback. nginx example:

```nginx
server {
  listen 8443 ssl;
  server_name fleet.office.internal;
  ssl_certificate     /etc/pki/tls/certs/fleet.crt;
  ssl_certificate_key /etc/pki/tls/private/fleet.key;
  location / {
    proxy_pass http://127.0.0.1:8100;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    client_max_body_size 8m;
  }
}
```

Set `ALDFLEET_COOKIE_SECURE=1` and restart the manager.

## 3. Agent

Create a one-time enrollment token in **Settings → Connect a server** (or `alderson-fleet manager token`). The token works once and expires after 24 hours by default.

```bash
sudo bash deploy/install-agent.sh \
  --manager-url "https://fleet.office.internal" \
  --enroll-token "<TOKEN>" \
  --host "$(hostname -s)" --site office \
  --ca-bundle /etc/pki/ca-trust/source/anchors/office-ca.crt   # only for an internal CA
```

The installer runs six steps and prints each one:

1. Preflight — OS, Python, manager `/healthz` reachable, at least 400 MB free on `/var`.
2. Copy code to `/opt/alderson-fleet-agent`.
3. Build an isolated virtualenv and install `requirements-agent.txt` (PyYAML only).
4. Create `/var/lib/alderson-fleet` (spool), `/var/log/alderson-fleet`, enroll into `/etc/alderson-fleet/agent.json` (0600).
5. Write and start **only** `alderson-fleet-agent.service`.
6. Confirm the agent is sending data.

What it does **not** do: restart or edit another unit, open a port, change journald/auditd configuration, install system packages unless Python itself is missing, or touch global pip. Re-running the script upgrades in place and keeps the existing identity.

```bash
sudo bash deploy/install-agent.sh --uninstall          # removes the service, files and config
sudo bash deploy/install-agent.sh --uninstall --purge  # …and the Trivy cache
```

The agent reads `journald`, files, docker logs, FIM, SCA, inventory and Trivy **according to the group config** in the manager. The default group (`DEFAULT_GROUP_CONFIG` in `alderson_fleet/manager/agents.py`) is editable in Settings → Groups and checks (JSON). Each save raises `config_rev`; agents pick it up on the next heartbeat (≤ 15 s).

Collection settings (`collect.*`, `fim.*`, `sca.*`, `vuln.*`, `active_response.*`):

- `collect.journald_units`: units to tail (e.g. `["sshd","sudo","auditd"]`).
- `collect.files`: log globs (e.g. `["/var/log/secure","/var/log/audit/*.log"]`).
- `fim.paths`, `fim.exclude`, `fim.max_file_bytes`, `fim.interval_sec`, `fim.realtime`.
- `sca.policy`: file name in `alderson_fleet/compliance/policies/` (without `.yaml`) or an absolute path.
- `vuln.enabled`: needs `trivy` on the agent host; `vuln.target` defaults to `/`; `vuln.skip_dirs` defaults to `/proc,/sys,/dev,/run,/tmp,/boot,/var/lib/docker,/var/lib/containerd,/var/cache,/var/log,/root/.cache,/root/.hermes,/home`. Scans use `--pkg-types os`, `--offline-scan`, and the same timeout as `vuln.timeout_sec` (default 900 s). Keep `ReadWritePaths=/root/.cache/trivy` in the unit so the DB cache is writable. A full `/` scan on a data-heavy host can take minutes; for a fast smoke test point `vuln.target` at a small rootfs copy (`/etc/os-release` + `/var/lib/dpkg/status`).
- `active_response.enabled` + `max_ttl_sec`: must be switched on deliberately per group before `block_ip` tasks are accepted; default `false`.

### Air-gapped / no internet

- The agent makes no outbound call except to the manager.
- Trivy DB: download the snapshot on a connected machine (`trivy image --download-db-only`), copy `/root/.cache/trivy/db`, then scan. Refresh it on your usual media path. If the feed is stale, the related compliance requirement shows `not_verified` instead of green.
- Manager/agent Python wheels: pass `--wheels /path/to/wheelhouse` to either installer to install with `--no-index --find-links`.

## 4. Backup and restore drill

```bash
alderson-fleet manager backup --keep 7     # pg_dump custom format + sha256 + rotation
alderson-fleet manager restore-drill       # restore into a scratch DB, compare count(*) per table
```

`restore-drill` creates a scratch database, restores the newest dump, compares row counts for the core tables and drops the scratch database. JSON output contains `{"match": true, ...}`. Schedule both from cron or a systemd timer.

## 5. Tests and capacity

```bash
cd /opt/alderson-fleet
.venv/bin/python -m pytest tests -q          # needs ALDFLEET_PG_TEST_DSN (see tests/conftest.py)
ALDFLEET_PG_DSN=... .venv/bin/python scripts/bench_fleet.py --agents 10 --eps 1 --seconds 20
```

## 6. Upgrade / uninstall

- **Upgrade manager:** `git pull`, re-run `deploy/install-manager.sh` (same flags). The script restarts the unit and waits for health; new migrations apply on start.
- **Upgrade agent:** `git pull`, re-run `deploy/install-agent.sh --manager-url …` (no token needed; the identity is kept).
- **Uninstall agent:** `sudo bash deploy/install-agent.sh --uninstall`, then revoke the agent in the dashboard so the old secret stops working.
- **Uninstall manager:** stop the unit; data lives in PostgreSQL and backups in `ALDFLEET_BACKUP_DIR`.

## 7. Troubleshooting

| Symptom | Check |
|---|---|
| installer stops at "cannot reach /healthz" | URL, DNS, firewall on TCP 443, nginx proxy config |
| agent unit restarts in a loop | `journalctl -u alderson-fleet-agent -n 50`; usually a wrong manager URL or a consumed token |
| server shows as silent | `systemctl status alderson-fleet-agent`; `journalctl -u alderson-fleet-agent -n 30`; clock skew |
| vulnerability scan stalls | `systemctl show alderson-fleet-agent -p MemoryCurrent -p MemoryHigh`; Trivy needs ~2 GB, the unit allows `MemoryHigh=4G` |
| dashboard shows "waiting for data" | the agent is offline, the scan is older than the freshness window, or the sidecar is down |
| notifications not arriving | `alderson-fleet manager test-notify --channel all` and check the JSON result |

## 8. Sizing notes

- Manager: 2 vCPU / 4 GB handles a small fleet (≤ 30 agents at low event rates) comfortably. The scoring sidecar is the throughput ceiling — in the lab, a 2-thread sidecar handled 10 synthetic agents at 1 EPS (8.6 EPS effective, p50 0.9 s). For 70–150 agents, raise sidecar workers or move it to its own host before the rollout.
- Disk: budget from the event rate, not the agent count. 365 days of events for a quiet office fleet is a few GB; a chatty web server can multiply that. Watch `pg_total_relation_size('events')` and adjust `ALDFLEET_EVENT_RETENTION_DAYS` only with the auditor in the room.
- Agent: 512 MB RAM idle is generous; FIM of `/etc` + `/usr/bin` on a typical server is a few thousand files.
