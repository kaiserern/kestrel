# Docker / compose deployment

Run the **manager plane** as containers on one VM: PostgreSQL, the Alderson ONNX scoring
sidecar workers, the manager + dashboard, and optionally nginx for HTTPS. The **agent stays
on each monitored VM** as the systemd unit (`deploy/install-agent.sh`) — it reads the host's
journald, auditd, `/etc`, `/proc` and nftables, so a container would need the host's root
namespaces and still lose host fidelity. A lab-only agent container is provided at the bottom.

## What runs where

| Service | Image | Purpose | Host exposure |
|---|---|---|---|
| `db` | `postgres:16-alpine` | PostgreSQL 16, volume `alderson-pg` | none (compose network only) |
| `sidecar-1`, `sidecar-2` | built from `Dockerfile.sidecar` (upstream `alderson` runtime + model bundle from HuggingFace, baked at build) | `/v1/score` workers; manager spreads each batch across them | none |
| `manager` | built from `Dockerfile.manager` (repo code, `postgresql-client-16` for `pg_dump`) | dashboard + API on `:8100`, migrations + admin on start | `${MANAGER_BIND:-127.0.0.1}:${MANAGER_PORT:-8100}` |
| `nginx` (profile `tls`) | `nginx:1.27-alpine` | HTTPS reverse proxy, template rendered by envsubst | `${HTTP_PORT:-80}` → 80→443 redirect, `${HTTPS_PORT:-443}` → 443 |

Volumes: `alderson-pg` (database), `alderson-backups`, `alderson-state`, `alderson-archive`
(compressed logs; set `ALDFLEET_ARCHIVE_PATH` to keep them on another disk). Each sidecar is
limited to 1.5 GB (it holds ~430–500 MB of state per worker).

## Quick start (plain HTTP on loopback, 3 minutes)

```bash
cd deploy/docker
cp .env.example .env          # set POSTGRES_PASSWORD and ALDFLEET_ADMIN_PASSWORD
docker compose up -d --build
```

Open `http://127.0.0.1:8100` (user `admin`, the password you set). Verify:

```bash
curl -s http://127.0.0.1:8100/healthz
curl -s http://127.0.0.1:8100/readyz | jq '{status, db, sidecar, workers: .sidecar_detail.worker_ok}'
```

Expected: `{"status":"ok"...}` and `workers` equal to the number of sidecar services
(`2` in the default compose file).

The manager container runs `manager create-admin` on every start (migrations included), so
changing `ALDFLEET_ADMIN_PASSWORD` in `.env` and re-running `docker compose up -d` updates
the password.

## Publishing it to other VMs (HTTPS + nginx)

1. Give the host a DNS name (or use its IP as the certificate name).
2. Generate a certificate (self-signed, 825 days, SAN = domain + LAN IP) — or drop a real
   internal-CA pair at `deploy/docker/tls/fleet.crt` + `fleet.key`:

   ```bash
   bash deploy/docker/gen-cert.sh fleet.office.internal
   ```

3. In `deploy/docker/.env` set:

   ```
   FLEET_DOMAIN=fleet.office.internal
   HTTP_PORT=80
   HTTPS_PORT=443
   ALDFLEET_COOKIE_SECURE=1
   ALDFLEET_DASHBOARD_URL=https://fleet.office.internal
   ```

4. Bring it up with the TLS profile:

   ```bash
   docker compose --profile tls up -d
   curl -sk https://fleet.office.internal/healthz
   ```

5. Open the firewall (80/443) on the host if one is active.

Agents verify the server certificate: copy `deploy/docker/tls/fleet.crt` to each agent VM
and pass `--ca-bundle` to `install-agent.sh` (or install it into the VM's trust store):

```bash
git clone https://github.com/kaiserern/alderson-fleet.git && cd alderson-fleet
sudo bash deploy/install-agent.sh --manager-url https://fleet.office.internal \
  --enroll-token '<TOKEN FROM SETTINGS>' --ca-bundle ./fleet.crt --host "$(hostname -s)"
```

On a pilot network without TLS you can publish the manager port on the LAN instead
(`MANAGER_BIND=0.0.0.0`) and point agents at `http://<host-ip>:8100` — plain HTTP, dashboard
cookies and ingest visible to that network. Not for production.

## Compose gotchas

- **Shell environment beats `.env`.** `docker compose` interpolates `${VAR}` from your shell
  first, then `.env`. If `ALDFLEET_*` variables are exported in your session (for example
  from `. /etc/alderson-fleet/manager.env`), they override this project's `.env`. Check with
  `docker compose config | grep DASHBOARD`; run the command under `env -i PATH=... HOME=/root`.
- **TLS section in `.env`.** With the `tls` profile set `ALDFLEET_COOKIE_SECURE=1` and
  `ALDFLEET_DASHBOARD_URL=https://<domain>`, otherwise the session cookie is sent over plain
  HTTP and dashboard links point at the loopback URL.
- **Time zone.** Scheduled digest and retention use the process clock: `TZ` in `.env`
  (default `UTC`).
- **Upgrades.** `git pull`, bump `ALDFLEET_VERSION` in `.env` if you tag your own images,
  `docker compose up -d --build`. Schema migrations run at manager start, existing volumes
  keep the database, backups and state.
- **Retention.** `ALDFLEET_EVENT_RETENTION_DAYS` / `ALDFLEET_ALERT_RETENTION_DAYS` in `.env`
  (default 365) — quote disk with the retention when planning.
- **More sidecar workers.** Copy the `sidecar-2` block to `sidecar-3`, add its URL to
  `ALDFLEET_SIDECAR_URLS` on `manager`, `docker compose up -d`. One worker ≈ 75 EPS.
- **Two managers (HA).** Duplicate the `manager` service with a second name, the same
  `ALDFLEET_PG_DSN`, distinct `ALDFLEET_NODE_ID`/`ALDFLEET_NODE_URL`, and put both behind
  nginx (`upstream` with two `server` lines). See `docs/install.md` §2.3.
- **No host networking, no host firewall rules in containers.** Anything needing host
  netfilter (active response) belongs to the agent on the VM.

## Operating it

```bash
docker compose ps
docker compose logs -f manager
docker compose exec manager python -m alderson_fleet manager --keep 7 backup      # pg_dump inside the image
docker compose exec manager python -m alderson_fleet manager restore-drill
docker compose exec db psql -U alderson_fleet -d alderson_fleet -c '\dt'
docker compose down            # stop (volumes kept)
docker compose down -v         # stop and delete database/backups/state volumes
```

## Lab-only: agent in a container

`docker-compose.agent.yml` runs the agent privileged, with host PID and host network, to
demo enrollment without touching a VM:

```bash
cd deploy/docker
FLEET_HTTP=http://127.0.0.1:8100                  # the manager this agent connects to
ALDFLEET_ENROLL_TOKEN='<one-time token>' \
ALDFLEET_MANAGER_URL=$FLEET_HTTP \
docker compose -f docker-compose.agent.yml up -d --build
docker compose -f docker-compose.agent.yml logs -f agent
```

Mints a token from the compose manager with:

```bash
docker compose exec manager python -m alderson_fleet manager token --ttl-hours 2 --group default
```

It reads the host's journald (mounts `/var/log/journal`, `/run/systemd/journal`,
`/etc/machine-id`), so journal events flow into the manager like a host agent. Limits to
know: the host filesystem is mounted read-only at `/hostfs` and the group config paths
(`collect.files`, `fim.paths`, `sca.*`) still point at the container's own rootfs unless you
change them to `/hostfs/...`; SCA evaluates the container's Debian OS; Trivy, dpkg/rpm and
`nft` see the container's environment. Use `install-agent.sh` on the VM for real coverage.

## What was verified

- `docker compose up -d --build` (db + 2 sidecars + manager + nginx/`tls` profile): manager
  healthy, `/readyz` `db ok, sidecar ok, worker_ok 2/2`, 91 detection rules loaded.
- HTTPS through nginx on spare ports: `/healthz` 200, `/readyz` 200, `/login` 200, HTTP → 301.
- Login + Settings page over HTTPS (secure cookie), `manager backup` with `pg_dump 16`
  (58 KB dump, sha256 recorded).
- Lab agent container: enrolled (`docker-lab-agent-…`), active in `agents`, 8 `journald:sshd`
  events ingested from the host journal and scored (`tier=allow`) by the sidecar pool.
- **Bare-metal agent → compose manager over HTTPS**: `install-agent.sh --manager-url https://<host-ip>:18654 --ca-bundle fleet.crt --enroll-token …` enrolled `vm-docker-e2e`, `agents` row `active` with `agent_version` matching the image version, journald events ingested and scored (`tier=watch`), SCA scan stored (`ubuntu24-cis-l1` 61/36 pass/23 fail).
- Fresh `docker compose down -v` leaves no containers, volumes or networks behind.
