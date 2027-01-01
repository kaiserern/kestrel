# Install and operate Kestrel

Two components: **manager** (FastAPI + PostgreSQL + optional ONNX sidecar) and **agent** (one per server). The manager can run as a single process or as a pair sharing one PostgreSQL database behind a load balancer (see §2.3). Keep the manager off the public internet except through a TLS reverse proxy.

Requirements are summarised in the [README](../README.md#requirements). Quick recap:

- **Manager:** Ubuntu 24.04 or RHEL 9, Python 3.11+, PostgreSQL 14+, 2 vCPU / 4 GB RAM / 40 GB disk for a small fleet with 365-day retention, sidecar at `http://127.0.0.1:8097` (optional).
- **Agent:** Linux with systemd (Ubuntu 22.04/24.04, RHEL 9, Rocky/Alma 9), Python 3.9+, root, no inbound port. Trivy is used when present.
- **No Windows agent** in this release.

## 0. One command for the whole stack

`deploy/install-all.sh` installs everything on a fresh Ubuntu 24.04 / RHEL 9 host:
PostgreSQL role + database, the Alderson ONNX scoring sidecar pool (upstream clone +
virtualenv + model bundle), the manager + dashboard, a local agent enrolled against the
manager, and optionally the nginx reverse proxy — then it verifies `/healthz`, `/readyz`
(db, sidecar workers) and the login page. Re-running is safe: it reuses the existing
database, env file, sidecar install and admin user (the admin password is not changed).
To keep the password out of the process list, pass it as `ALDFLEET_ADMIN_PASSWORD` instead of the flag.

```bash
git clone https://github.com/kaiserern/kestrel.git && cd kestrel
sudo bash deploy/install-all.sh --admin-password 'AdminPassword12+' \
  --domain fleet.office.internal          # omit --domain for 127.0.0.1:8100 only
```

| Flag | Default | Meaning |
|---|---|---|
| `--prefix` / `--port` | `/opt/alderson-fleet` / `8100` | manager path and port |
| `--listen ADDR` | `127.0.0.1` | manager bind address; `0.0.0.0` exposes plain HTTP on the LAN and opens the port on an active firewall |
| `--site` / `--tenant` | `office` / `fleet` | dashboard labels |
| `--admin-user` / `--admin-password` | `admin` / – | dashboard admin (password required, 12+ chars with letters and digits) |
| `--pg-dsn` | – | use an existing PostgreSQL instead of creating the local role/db |
| `--db-name` / `--db-user` | `alderson_fleet` / `alderson_fleet` | local database and role names |
| `--skip-pg` | off | never touch PostgreSQL (requires `--pg-dsn`) |
| `--sidecar-prefix` | `/opt/alderson` | sidecar install path (`src/`, `venv/`, `models/`) |
| `--sidecar-workers` | 1–4 by CPU count | number of `alderson-serve` workers |
| `--sidecar-port` | `8097` | first worker port (then `+1`, `+2` …) |
| `--sidecar-source` | `https://github.com/divergentlabsxyz/alderson.git` | upstream sidecar repo |
| `--bundle-dir DIR` | – | local model bundle for air-gapped hosts (skips the HuggingFace pull) |
| `--skip-sidecar` | off | manager only (events stay `tier=unscored`) |
| `--skip-agent` | off | do not install the local agent on this host |
| `--with-nginx --domain NAME` | off | nginx HTTPS reverse proxy: self-signed cert if none at `/etc/pki/tls/certs/fleet.crt`, `ALDFLEET_COOKIE_SECURE=1`, `ALDFLEET_DASHBOARD_URL`, firewall 80/443 (§3.1) |

For a container-based manager plane (compose: PostgreSQL + sidecar workers + manager + nginx)
see §9 and `deploy/docker/README.md`.

The sidecar entry point is `alderson-serve` (`pip install <upstream>/python`); the model
bundle (`encoder.onnx`, `state_step.onnx`, tokenizer) comes from
`huggingface.co/divergentlabs/alderson` via `alderson-pull` unless `--bundle-dir` is given.
The remaining sub-sections document what the script does step by step, for hosts where a
piece is already in place.

## 1. PostgreSQL

```sql
CREATE USER alderson_fleet WITH CREATEDB PASSWORD 'ChangeThisLongPassword';  -- CREATEDB: restore drill
CREATE DATABASE alderson_fleet OWNER alderson_fleet;
CREATE DATABASE alderson_fleet_test OWNER alderson_fleet;   -- used by pytest
```

The schema is applied by the installer and by explicit `Store(dsn).migrate()` runs (tests and install scripts); migrations `001_init.sql` … `004_alert_rule_detail.sql` are recorded in `schema_migrations`. `manager run` alone does not migrate an existing database, so a live code update that adds a migration must apply it explicitly and verify the new columns before restarting the service.

## 2. Manager

`deploy/install-manager.sh` does:

1. Copies the repo to `/opt/alderson-fleet`, builds a virtualenv, installs `requirements.txt`.
2. Writes `/etc/alderson-fleet/manager.env` (0600). Keys that already exist in the file and are not passed as flags are kept, so re-running the installer does not wipe your Telegram/Teams settings.
3. Installs `alderson-fleet-manager.service` (runs as the system user `alderson-fleet`, listens on `127.0.0.1:8100`, restarts automatically, `ProtectSystem=strict` with `ReadWritePaths` only for the backup/data dirs).
4. Applies migrations and creates the admin user (`$ALDFLEET_ADMIN_PASSWORD` or `--admin-password`). An existing admin keeps their password; reset it with `manager create-admin` without `--if-absent`.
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
| `ALDFLEET_SIDECAR_URL` | `http://127.0.0.1:8097` | ONNX scoring sidecar (single worker) |
| `ALDFLEET_SIDECAR_URLS` | = `ALDFLEET_SIDECAR_URL` | comma list of sidecar workers; batches are split across them (§2.2) |
| `ALDFLEET_IOC_FILE` | `iocs.yaml` in the state dir when a feed is on | extra IoC YAML (same shape as `alderson_fleet/detection/iocs.yaml`) |
| `ALDFLEET_IOC_FEED_URLS` | – | comma list of public IoC feed URLs; merged and validated daily into `ALDFLEET_IOC_FILE` |
| `ALDFLEET_IOC_FEED_ENABLED` | on when URLs are set | turn the daily feed refresh on/off |
| `ALDFLEET_SOURCE_SILENCE_MIN` | 60 | MEDIUM alert when a regular log source has sent nothing for this many minutes, and for twice its longest normal pause |
| `ALDFLEET_SOURCE_SILENCE_SKIP` | built-in scheduled-log list | extra comma-separated glob patterns to ignore for source-silence alerts (apt, unattended-upgrades, aide, CRON, etc. are skipped by default) |
| `ALDFLEET_SYSLOG_TOKEN` | – | enables `/v1/syslog`; clients send it in `X-Alderson-Syslog-Token` |
| `ALDFLEET_SYSLOG_ALLOW` | – | optional comma list of source IPs allowed to send syslog |
| `ALDFLEET_AUDIT_EVENT_RETENTION_DAYS` | 365 | retention for parsed `audit_events` and `network_events` (who ran what, and process connections); raw audit lines still follow the normal event retention/archive |
| `ALDFLEET_STORE_AUDIT_RAW` | 0 | set 1 only when raw audit execve lines must be stored in `events` even without an alert; default keeps only alert evidence and `audit_events` |
| `ALDFLEET_RUST_DETECT` | 0 | 1 = the detection processes use the Rust worker; needs `ALDFLEET_DETECT_WORKERS` of 2 or more, falls back to Python if it fails |
| `ALDFLEET_SITE` / `ALDFLEET_TENANT` | `office` / `fleet` | labels shown in the dashboard |
| `ALDFLEET_AGENT_STALE_SEC` | 180 | heartbeat older than this marks the server silent |
| `ALDFLEET_EVENT_RETENTION_DAYS` | 365 | raw events kept |
| `ALDFLEET_ALERT_RETENTION_DAYS` | 365 | alerts kept |
| `ALDFLEET_FIM_RETENTION_DAYS` | 365 | file-change records kept |
| `ALDFLEET_SCAN_RETENTION_DAYS` | 365 | SCA and vulnerability scans kept |
| `ALDFLEET_AUDIT_RETENTION_DAYS` | 365 | operator audit log kept |
| `ALDFLEET_BACKUP_DIR` | `/var/backups/alderson-fleet` | `pg_dump` destination |
| `ALDFLEET_ARCHIVE_DIR` | `/var/lib/alderson-fleet/archive` | compressed log archive (§4) |
| `ALDFLEET_STATE_DIR` | `/var/lib/alderson-fleet` | manager state; holds the generated `node_id` |
| `ALDFLEET_COOKIE_SECURE` | 0 | set to 1 when the dashboard is behind HTTPS |
| `ALDFLEET_DASHBOARD_URL` | – | base URL used for links inside notifications |
| `ALDFLEET_TELEGRAM_TOKEN_FILE` | – | file with `TELEGRAM_BOT_TOKEN=` and `TELEGRAM_CHAT_ID=` |
| `ALDFLEET_TEAMS_WEBHOOK` | – | Microsoft Teams Incoming Webhook URL |
| `ALDFLEET_SMTP_HOST` / `ALDFLEET_SMTP_PORT` | – / 587 | e-mail channel (STARTTLS on 587, `ALDFLEET_SMTP_SSL=1` for 465) |
| `ALDFLEET_SMTP_USER` / `ALDFLEET_SMTP_PASSWORD_FILE` | – | SMTP login; password read from a file (or `ALDFLEET_SMTP_PASSWORD`) |
| `ALDFLEET_SMTP_FROM` / `ALDFLEET_SMTP_TO` | = USER / – | sender and comma-separated recipients |
| `ALDFLEET_SMTP_STARTTLS` | 1 | set 0 only for a relay that forbids STARTTLS |
| `ALDFLEET_NOTIFY_MIN_SEVERITY` | `HIGH` | lowest severity pushed to chat/e-mail |
| `ALDFLEET_DIGEST_ENABLED` / `ALDFLEET_DIGEST_TIME` | 1 / `08:00` | daily digest default (editable in Settings) |
| `ALDFLEET_RETENTION_SCHEDULE` / `ALDFLEET_RETENTION_TIME` | 1 / `03:00` | daily retention default (editable in Settings) |
| `ALDFLEET_SCHEDULER` | 1 | set 0 to disable the in-process scheduler |
| `ALDFLEET_WAZUH_API_PORT` | 0 (off) | also serve the Wazuh-compatible API on this port, usually 55000 (§2.4) |
| `ALDFLEET_AI_BASE_URL` | – | optional OpenAI-compatible base URL for the read-only AI analyst (e.g. `http://127.0.0.1:20128/v1`) |
| `ALDFLEET_AI_MODEL` | – | optional model id; all four AI values can also be filled in under Settings → AI analyst, which wins over the environment |
| `ALDFLEET_AI_API_KEY` | – | optional model API key; never shown in the dashboard |
| `ALDFLEET_AI_TIMEOUT_SEC` | 60 | how long to wait for one model answer |
| `ALDFLEET_NODE_ID` / `ALDFLEET_NODE_URL` | generated / – | cluster identity and the URL peers show for this manager (§2.3) |
| `ALDFLEET_FRAMEWORKS` | `pci_dss,iso_27001` | default framework tab |

The default of 365 days satisfies the PCI DSS 10.5.1 one-year audit-log requirement; if you lower it, the compliance check `event_retention_12m` turns red on purpose. Size the disk for your event rate: the collector keeps security-relevant journald units and log files, not every line of every service.

Other tuning lives on the `Settings` object in `alderson_fleet/config.py` (`cooldown_sec=600`, `max_alerts_per_min=60` per agent; CRITICAL alerts are exempt, `sca_stale_hours=26`, …). After changing a value, restart the manager and prove it with `alderson-fleet manager retention` (prints deleted rows per table).

### Firewall and switch logs

Devices send plain syslog, and the manager does not listen for that. Let rsyslog on one VM with an agent
receive it; the agent collects everything under `/var/log`. In `/etc/rsyslog.d/10-network.conf`, with your
device network in place of `10.20.0.0/24`:

```
module(load="imudp")
$AllowedSender UDP, 127.0.0.1, 10.20.0.0/24
template(name="perDevice" type="string" string="/var/log/network/%fromhost-ip%.log")
ruleset(name="network") { action(type="omfile" dynaFile="perDevice") }
input(type="imudp" port="514" ruleset="network")
```

Then `sudo systemctl restart rsyslog`, open UDP 514 in the firewall for that network only, and add
`/var/log/network/*.log` to logrotate. Something that can send HTTP may post lines straight to the manager:

```bash
curl --data-binary @lines.txt -H "X-Alderson-Syslog-Token: $TOKEN" -H "X-Alderson-Source: fw-edge" \
  https://MANAGER:8443/v1/syslog
```

### TLS reverse proxy

The manager only listens on loopback. The production config lives in the repo —
`deploy/nginx/alderson-fleet.conf` — with HTTP→HTTPS redirect, TLS 1.2/1.3, HSTS and
security headers, a `keepalive` upstream, and a `/v1/` location tuned for agent bursts
(`client_max_body_size 8m`, `proxy_read_timeout 120s`, `proxy_next_upstream_tries 2`,
buffering off). It was syntax-checked with `nginx -t` and exercised end to end on the lab
host (healthz, login page, `/v1/ingest` and the 80→443 redirect all answered through the
proxy).

```bash
sudo cp deploy/nginx/alderson-fleet.conf /etc/nginx/conf.d/alderson-fleet.conf
sudo vi /etc/nginx/conf.d/alderson-fleet.conf      # server_name, certificate paths
sudo nginx -t && sudo systemctl reload nginx
# manager.env, then restart the manager so session cookies are TLS-only
ALDFLEET_COOKIE_SECURE=1
```

Check from another host before enrolling agents:
`curl -s https://fleet.office.internal/healthz` (no `-k`: a certificate warning is a
finding, not a shortcut) and `https://fleet.office.internal/login` in a browser.

### 2.2 Scoring sidecar pool

The bundled sidecar (`alderson-serve`) is single-process with 2 worker threads. For a fleet, run several sidecar processes and list them in `ALDFLEET_SIDECAR_URLS`: the manager splits every batch across the workers, keeps the decision order, fails over to another worker when one does not answer, and adds their throughput on `/readyz` (`sidecar_detail.workers`, `worker_ok`, `avg_events_per_sec`).

`deploy/alderson-serve@.service` is a systemd template whose instance name is the port:

```bash
sudo cp deploy/alderson-serve@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now alderson-serve@8093 alderson-serve@8094 alderson-serve@8095
# manager.env
ALDFLEET_SIDECAR_URLS=http://127.0.0.1:8097,http://127.0.0.1:8093,http://127.0.0.1:8094,http://127.0.0.1:8095
sudo systemctl restart alderson-fleet-manager
curl -s http://127.0.0.1:8100/readyz | jq '.sidecar_detail | {worker_ok, worker_count, avg_events_per_sec}'
```

Pick ports that are free on the manager host (`ss -ltn`), and size the pool to the CPU: in the lab 4 workers × 2 threads on 6 vCPU served ~300 EPS from the sidecars. The end-to-end ceiling also depends on the request shape — see §8.

### 2.3 Two managers behind a load balancer (HA)

Two (or more) manager processes can share one PostgreSQL database behind nginx/HAProxy. The HTTP and agent paths are stateless: sessions live in the database, agent ingest is idempotent per `(agent_id, seq)`, alert creation takes a transaction-scoped advisory lock, and migrations take a session advisory lock so only one manager applies them.

The only single-runner job is the daily scheduler: managers register in `manager_nodes` (heartbeat every 15 s), and exactly one holds the `scheduler` lease in `cluster_lease` (90 s TTL, renewed every 30 s). If the leader stops, its lease is released on shutdown or expires, and a standby takes over on its next check.

Setup on the second host:

1. Install the manager normally against the **same** `ALDFLEET_PG_DSN` (`ALDFLEET_SCHEDULER` can stay 1 — the lease decides).
2. Give it its own identity when both managers share `/var/lib/alderson-fleet` (or use a different `ALDFLEET_STATE_DIR`): `ALDFLEET_NODE_ID=mgr-02`, `ALDFLEET_NODE_URL=https://mgr-02.office.internal:8100`.
3. Put both behind the load balancer; session cookies are in the database, so a login on one manager works on the other.

```nginx
upstream aldfleet {
  server 10.20.0.11:8100 max_fails=2 fail_timeout=10s;
  server 10.20.0.12:8100 backup;     # or both active; health check /healthz
}
server {
  listen 8443 ssl;
  server_name fleet.office.internal;
  location / { proxy_pass http://aldfleet; proxy_set_header Host $host;
               proxy_set_header X-Forwarded-For $remote_addr;
               proxy_set_header X-Forwarded-Proto https; client_max_body_size 8m; }
}
```

Agents can keep one manager URL (the load balancer) or be split across managers — both work. What to check:

```bash
curl -s http://127.0.0.1:8100/readyz | jq '{node_id, leader, is_leader, managers_online}'
curl -s http://127.0.0.1:8101/readyz | jq '{node_id, leader, is_leader, managers_online}'
```

Settings → **Managers** lists every node with online/offline and the leader; `/api/managers` returns the same JSON. The sidecar pool is per manager host; the load balancer does not share sidecars.

Verified in the lab: with the primary stopped, the standby held the lease 4 s later; when the primary came back it stayed a non-leader (no split brain); when the standby was stopped the primary retook the lease on its next check. Limits: both managers write to one PostgreSQL (no read replicas or automatic failover of the database itself), and a standby takes over the scheduler only after the lease expires (≤ 90 s).

### 2.4 Wazuh-compatible API (subset)

Set `ALDFLEET_WAZUH_API_PORT=55000` (or `--wazuh-port 55000`) and the manager also serves a Wazuh-style REST API on that port: `POST /security/user/authenticate` (HTTP Basic with a dashboard user, returns an HS256 JWT), `GET /agents` (limit/offset/status/group/search/sort), `GET /agents/{id}`, `/agents/summary/status`, `/agents/summary/os`, `/agents/outdated`, `/agents/groups`, `/manager/info`, `/cluster/status`, `/cluster/nodes`, `/cluster/health`. The `data.affected_items` envelope and error shape follow the Wazuh API conventions. It is a subset — see docs/wazuh-api-compatibility.md for the exact list and what is not implemented.

```bash
TOKEN=$(curl -s -u admin:"$ADMIN_PASS" -X POST http://127.0.0.1:55000/security/user/authenticate | jq -r .data.token)
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:55000/agents?status=active" | jq '.data.total_affected_items'
```

## 3. Agent

### 3.1 Make the manager reachable from other VMs

The manager listens on `127.0.0.1:8100` by default, so agents on other hosts need one of these:

- **HTTPS with nginx (recommended):** during `install-all.sh` pass `--domain fleet.office.internal` (or `--with-nginx --domain NAME` later). The script writes `/etc/nginx/conf.d/alderson-fleet.conf`, generates a self-signed certificate at `/etc/pki/tls/certs/fleet.crt` when none exists (`CN` + SAN = the domain and the host's LAN IP), sets `ALDFLEET_COOKIE_SECURE=1` and `ALDFLEET_DASHBOARD_URL=https://NAME`, reloads nginx and opens 80/443 on an active ufw/firewalld. Point the office DNS name at this host. With a real internal CA, put `fleet.crt` / `fleet.key` in the same paths first and the script leaves them alone.
- **Plain HTTP on the LAN (test lab):** `--listen 0.0.0.0` makes the manager bind all interfaces on its port; the script opens that port on an active firewall and prints the `http://<lan-ip>:8100` URL. Anyone on that network can reach the dashboard and agent API, so use it for a pilot network only.

Agents verify the server certificate. With the self-signed certificate, copy it to every agent VM and pass `--ca-bundle` (per host) — or trust it system-wide on each VM:

```bash
sudo scp root@FLEET_HOST:/etc/pki/tls/certs/fleet.crt /usr/local/share/ca-certificates/fleet-ca.crt
sudo update-ca-certificates          # Debian/Ubuntu;  RHEL: sudo cp fleet-crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust
```

### 3.2 Enroll the VM

Create a one-time enrollment token in **Settings → Connect a server** (or `cd /opt/alderson-fleet && .venv/bin/python -m alderson_fleet manager token --ttl-hours 24 --group default`). The token works once and expires after 24 hours by default. The Settings page shows the command with this host's URL and the fresh token already filled in.

```bash
git clone https://github.com/kaiserern/kestrel.git && cd kestrel
sudo bash deploy/install-agent.sh \
  --manager-url "https://fleet.office.internal" \
  --enroll-token "<TOKEN>" \
  --host "$(hostname -s)" --site office \
  --ca-bundle /etc/alderson-fleet/fleet-crt.pem       # only when the manager uses a self-signed / internal CA
```

Verify from the dashboard: **Monitor → Agents** shows the new host online with a last check within a minute; on the VM, `systemctl is-active alderson-fleet-agent` and `journalctl -u alderson-fleet-agent -n 20` show the heartbeat. The message `the agent is sending data to the manager` at the end of the installer is the same check.

Rolling it out to many VMs: `deploy/rollout-agents.sh` mints one token per host, copies the installer over SSH and runs it (dry-run by default — see its `--help`).

The installer runs six steps and prints each one:

1. Preflight — OS, Python, manager `/healthz` reachable, at least 400 MB free on `/var`.
2. Copy code to `/opt/alderson-fleet-agent`.
3. Build an isolated virtualenv and install `requirements-agent.txt` (PyYAML only).
4. Create `/var/lib/alderson-fleet` (spool), `/var/log/alderson-fleet`, enroll into `/etc/alderson-fleet/agent.json` (0600).
5. Write and start **only** `alderson-fleet-agent.service`.
6. Confirm the agent is sending data.

It installs `audit`/`auditd` when it is missing and starts it; the agent writes its marked rule block (`/etc/audit/rules.d/60-alderson.rules`, keys `alderson_exec` and `alderson_fim`) and reloads it. Existing audit rules are never removed. It does **not** open an inbound port, restart unrelated units, or touch global pip. Re-running the script upgrades in place and keeps the existing identity.

The agent also collects a host posture snapshot every 300 s (listening ports, running services, kernel modules). The manager stores the first snapshot as a baseline and alerts when a new port, service or module appears; a new listening socket from `/tmp`, `/dev/shm` or `/var/tmp` is HIGH.

```bash
sudo bash deploy/install-agent.sh --uninstall          # removes the service, files and config
sudo bash deploy/install-agent.sh --uninstall --purge  # …and the Trivy cache
```

The agent reads `journald`, files, docker logs, FIM, SCA, inventory and Trivy **according to the group config** in the manager. The default group (`DEFAULT_GROUP_CONFIG` in `alderson_fleet/manager/agents.py`) is editable in Settings → Groups and checks (JSON). Each save raises `config_rev`; agents pick it up on the next heartbeat (≤ 15 s).

Collection settings (`collect.*`, `fim.*`, `sca.*`, `vuln.*`, `active_response.*`):

- `collect.journald_units`: units to tail (e.g. `["sshd","sudo","auditd"]`).
- `collect.files`: log globs (e.g. `["/var/log/secure","/var/log/audit/*.log"]`).
- `collect.open_logs`: also follow log files outside `/var/log` that a running program has open (default `true`, at most 200 files).
- `fim.paths`, `fim.exclude`, `fim.max_file_bytes`, `fim.interval_sec`, `fim.realtime`.
- `sca.policy`: file name in `alderson_fleet/compliance/policies/` (without `.yaml`), an absolute path, or `auto` — the agent matches the host's os-release ID (`ubuntu` → `ubuntu24-cis-l1`, `rhel` → `rhel9-cis-l1`; 65 checks RHEL 9, 59 checks Ubuntu 24.04). For any other family (Debian, Rocky, …) an `auto` scan is **skipped** with a log line and the posture stays `not_verified` until you set an explicit policy name — never borrow another OS family's checks. Changing `sca.policy` makes the agent rescan on its next compliance tick.
- `vuln.enabled`: needs `trivy` on the agent host; `vuln.target` defaults to `/`; `vuln.skip_dirs` defaults to `/proc,/sys,/dev,/run,/tmp,/boot,/var/lib/docker,/var/lib/containerd,/var/cache,/var/log,/root/.cache,/root/.hermes,/home`. Scans use `--pkg-types os`, `--offline-scan`, and the same timeout as `vuln.timeout_sec` (default 900 s). Keep `ReadWritePaths=/root/.cache/trivy` in the unit so the DB cache is writable. Trivy matches the whole package database in one tight loop, so an unthrottled scan pins a core at ~100% until it finishes; `vuln.cpu_quota` (default `50%`) runs the scan in a systemd scope capped at that CPU share (empty string disables it; without systemd the agent falls back to nice). Measured on Ubuntu 24.04 with 1603 packages: 18 s at 107% CPU unthrottled, 37 s at 49% with the 50% quota (longer with a cold DB cache). Each scan still needs ~2 GB RAM for the Trivy DB; a full `/` scan on a data-heavy host can take minutes, so for a fast smoke test point `vuln.target` at a small rootfs copy (`/etc/os-release` + `/var/lib/dpkg/status`). A successful result is cached in `<state_dir>/vuln-cache.json.gz` under a sha256 of the installed package list, trivy version, DB metadata, target and skip list: when nothing changed the next scan skips trivy and reports the cached counts as one compact request (manager 0.6.7+; older managers get the full report). Measured: 68 s / 40 CPU-s with trivy, 0.8 s / 1.5 CPU-s on a cache hit. `vuln.backend` chooses the scanner: `auto` (default; `alderson-vuln` when the binary and a feed are available, else trivy), `alderson` (scanner only) or `trivy`; `vuln.scanner_bin` overrides the binary path, and a binary published by the manager (`ALDFLEET_SCANNER_BINARY`, `/v1/vuln-scanner/*`) is fetched and sha-verified automatically when none is installed locally. `vuln.ignore_unfixed` (default false) drops findings without a vendor fix and `vuln.min_severity` (default empty) keeps only that rank and above in the reported scan; feeds auto-refresh daily via `deploy/alderson-fleet-feeds.timer` (the builder pulls the Trivy DB OCI artifact itself). The manager serves feeds from `ALDFLEET_FEEDS_DIR` (`/v1/vuln-feeds/manifest` and `/v1/vuln-feeds/<file>`); build them from a Trivy DB snapshot with `tools/feed-builder`. Details and parity table: [docs/vuln-scanner.md](vuln-scanner.md).
- `active_response.enabled` + `max_ttl_sec`: must be switched on deliberately per group before `block_ip` tasks are accepted; default `false`. Blocks are proposed on the case page and approved by an administrator, or started by an administrator on the server page. Limits: public IPv4 only, never an address on the never-block list (Settings → AI analyst) or the approver's own, at most 20 per hour. A task the agent does not fetch within 10 minutes is dropped. The agent asks nftables whether the block is really there; **Undo** removes it early.
- `active_response.allowed_actions`: add an action to allow it; only `block_ip` is in the default list. Every action needs an administrator's approval on the case page. **Try each one on a lab server first.**
  - `kill_process` (10 per hour, no undo): the process number and name must be in the case's alerts, and the process must have started before the alert. Services such as `sshd`, `systemd` and `dockerd` are never stopped.
  - `quarantine_file` (10 per hour): copies the file to `/var/lib/alderson-fleet/quarantine`, then removes the original. Only under `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`, `/opt`, `/srv`, `/var/www`, `/usr/local` and `/etc/cron.d`, never SSH keys. Nothing cleans this folder up.
  - `disable_user` (5 per hour): ends the account, so new logins with a password or a key are refused; open sessions stay. Local users with uid 1000 or higher only. List your own admin accounts in `active_response.protected_users`.
  - `isolate_host` (3 per hour): drops all traffic except to the manager. Put the addresses that must keep SSH access in `active_response.isolate_allow` (e.g. `["10.20.0.0/24"]`). It is lifted after `active_response.isolate_ttl_sec` (default 3600) by a systemd timer or a reboot, and at once when the agent cannot reach the manager. The agent must use the manager's IP address, and the manager's own server is never isolated.
  - `quarantine_file`, `disable_user` and `isolate_host` need systemd, so the lab container agent cannot do them.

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

### Log archive

Every event is also copied into a compressed archive, one file per UTC day and agent. Each block
has a checksum and refers to the block before it. The archive is written every 5 minutes on a
busy fleet and at least once an hour on a quiet one, and yesterday is checked every day; a problem
is sent to the alert channels. Nothing is deleted from the archive, and retention only removes
events from PostgreSQL that are already in it.

The Docker image contains the `alderson-logs` binary. On a systemd install, build it with
`cargo build --release --locked` in `alderson-logs/`, copy `target/release/alderson-logs` to
`/usr/local/bin/` and restart the manager. With two managers, put `ALDFLEET_ARCHIVE_DIR` on
storage that both can reach.

```bash
python -m alderson_fleet manager archive-verify                      # everything; add --day 2026-12-30 for one day
python -m alderson_fleet manager archive-restore --day 2026-12-30    # into the table events_restored
```

`events_restored` is replaced by the next restore; drop it when you are done. Copy the archive
folder to another machine regularly (`rsync -a`; the files only grow): on the same disk it does
not protect against losing that disk.

## 5. Tests and capacity

```bash
cd /opt/alderson-fleet
.venv/bin/python -m pytest tests -q          # needs ALDFLEET_PG_TEST_DSN (see tests/conftest.py); 60 tests
ALDFLEET_PG_DSN=... .venv/bin/python scripts/bench_fleet.py --agents 10 --eps 5 --seconds 20
```

The bench script enrols N synthetic agents, sends batches of `--eps` events per request, and prints accepted/errors/p50/p95/effective EPS plus the sidecar counters. Measured in the lab (4 sidecar workers, same VM as manager + PostgreSQL):

| Request shape | Demand | Effective EPS | Ingest p50 |
|---|---|---|---|
| 10 agents × 1 event/request | 10 EPS | 8.6 (1 worker) | 0.9 s |
| 40 agents × 1 event/request | 40 EPS | 12.0 | 3.1 s |
| 10 agents × 5 events/request | 50 EPS | 41.9 | 0.8 s |
| 10 agents × 10 events/request | 100 EPS | 84.8 | 0.9 s |

One-event requests are dominated by per-request overhead (scoring call + alert/correlation queries per event), so the sidecar pool shows up in batches. Agents batch events on the spool, so the batch rows are the realistic shape.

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
| scoring workers answer slowly (health check > 5 s) | `systemctl show 'alderson-serve@*' -p MemoryCurrent -p MemoryHigh`; each worker keeps ~430–500 MB of per-tenant entity state, so `MemoryHigh` below that throttles the cgroup — the unit template ships `MemoryHigh=1G` / `MemoryMax=1536M` |

## 8. Sizing notes (100–300 agents)

- **The unit of load is a request, not an event.** An agent sends at most one request per
  `collect.send_interval_sec` (default 10 s, per group) and only when it has events, so a quiet
  host sends a request or two a minute. One manager (2 vCPU / 4 GB) measured **35 requests/s**
  with single-event requests and no errors; 100 agents at 10 s interval = 10 req/s, 300 agents
  = 30 req/s.
- **Measured on the 6 vCPU lab VM** (manager + PostgreSQL + 4 sidecar workers, `--interval 10`):

  | Agents | Events/request | Demand | Accepted | Errors | p50 | p95 |
  |---|---|---|---|---|---|---|
  | 100 | 1 | 10 req/s | 300 | 0 | 2.1 s | 3.1 s |
  | 200 | 1 | 20 req/s | 600 | 0 | 3.3 s | 5.0 s |
  | 300 | 1 | 30 req/s | 900 | 0 | 4.2 s | 6.6 s |
  | 200 | 5 | 100 EPS | 2,985 | 0 | 8.2 s | 12.7 s |
  | 2 managers × 150 | 1 | 30 req/s | 900 | 0 | 3.9 s | 7.8 s |

  The latency is queueing from the bench firing every agent in the same second (a restart does
  the same); agents now add a stable per-agent jitter so the cycles spread out. Throughput
  stays flat at ~30–35 req/s whether one or two managers run, because both share the same
  sidecar pool (4 workers × 2 threads = 8 concurrent scoring calls). Raise sidecar threads or
  add workers before adding a third manager.
- **Knobs, in order:** `collect.send_interval_sec` 10 → 20–30 on chatty groups (halves or thirds
  the request rate); sidecar workers/threads; a second manager behind nginx (`upstream` with
  two `server 127.0.0.1:8100/8102`; give only one of them `ALDFLEET_WAZUH_API_PORT`); keep
  `ALDFLEET_DB_POOL_MAX` (default 16) under PostgreSQL `max_connections`.
- **Disk:** 0.66 KB per event measured (`pg_total_relation_size('events')` / rows). 100 agents
  at 0.1 EPS = 0.57 GB/day ≈ 210 GB/year; 1 EPS per agent = 5.7 GB/day ≈ 2 TB/year. Budget
  from the event rate, not the agent count, and settle the retention number with the auditor.
- **What 0.4.0 changed for scale:** ingest/report routes run in the threadpool instead of
  blocking the event loop (was ~15 req/s serialised); the alert advisory lock is per case key
  instead of global; agents coalesce all queued event items into one ingest request per send
  cycle; the per-request `set_meta` writes are throttled; the DB pool defaults to 16.
- Agent: 512 MB RAM idle is generous; FIM of `/etc` + `/usr/bin` on a typical server is a few
  thousand files.

## 9. Docker / compose (alternative to systemd on the manager host)

`deploy/docker/` ships a compose stack for the **manager plane** only: PostgreSQL 16, the
Alderson ONNX sidecar workers (upstream runtime + model bundle baked into the image), the
manager + dashboard (with `postgresql-client-16` for `pg_dump`), and nginx under the optional
`tls` profile. The agent stays on each monitored VM as the systemd unit (§3) — it reads the
host's journald, auditd, `/etc`, `/proc` and nftables, which a container only gets through
the host's root namespaces.

```bash
cd deploy/docker
cp .env.example .env      # POSTGRES_PASSWORD, ALDFLEET_ADMIN_PASSWORD, domain/TLS values
docker compose up -d --build                       # http://127.0.0.1:8100
bash gen-cert.sh fleet.office.internal             # then set FLEET_DOMAIN etc. in .env
docker compose --profile tls up -d                 # https://fleet.office.internal
```

Full guide (TLS + agents `--ca-bundle`, shell env overriding `.env`, backups, upgrades, more
sidecar workers, two managers, and the lab-only privileged agent container
`docker-compose.agent.yml`): [deploy/docker/README.md](../deploy/docker/README.md).
