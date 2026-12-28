#!/usr/bin/env bash
# One-command install of the whole Alderson Fleet stack on a fresh host
# (Ubuntu 24.04 / RHEL 9): PostgreSQL + manager + dashboard + Alderson ONNX
# scoring sidecar pool (+ optional local agent and nginx reverse proxy).
#
#   sudo bash deploy/install-all.sh --admin-password 'AdminPassword12+'
#
# Optional flags:
#   --prefix DIR            manager path            (default /opt/alderson-fleet)
#   --port N                manager port            (default 8100)
#   --listen ADDR           manager bind address    (default 127.0.0.1; use 0.0.0.0 for plain-HTTP LAN)
#   --site NAME --tenant N  dashboard labels        (default office / fleet)
#   --pg-dsn DSN            use an existing PostgreSQL DSN instead of the local
#   --db-name NAME          local database name     (default alderson_fleet)
#   --skip-pg               do not touch PostgreSQL (requires --pg-dsn or existing env)
#   --sidecar-prefix DIR    sidecar path            (default /opt/alderson)
#   --sidecar-workers N     how many sidecar workers (default: up to 4, by CPU)
#   --sidecar-port N        first sidecar port      (default 8097, then +1, +2 ...)
#   --sidecar-source URL    upstream git repo       (default https://github.com/divergentlabsxyz/alderson.git)
#   --bundle-dir DIR        local model bundle (air-gapped; skips the HuggingFace pull)
#   --skip-sidecar          manager only
#   --skip-agent            do not install the agent on this host
#   --with-nginx --domain NAME   install nginx as an HTTPS reverse proxy; generates a
#                                self-signed certificate when none exists, sets
#                                ALDFLEET_COOKIE_SECURE / ALDFLEET_DASHBOARD_URL, opens 80/443
#   -h, --help
#
# Re-running the script is safe: it reuses the existing database, env file,
# sidecar install and admin user (its password is not changed).
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX=/opt/alderson-fleet
PORT=8100
LISTEN=127.0.0.1
SITE=office
TENANT=fleet
ADMIN_USER=admin
ADMIN_PASSWORD="${ALDFLEET_ADMIN_PASSWORD:-}"
UNIT_NAME=alderson-fleet-manager
ENV_FILE="${ALDFLEET_ENV_FILE:-/etc/alderson-fleet/manager.env}"
SIDECAR_UNIT=alderson-serve
AGENT_UNIT=alderson-fleet-agent
AGENT_PREFIX=/opt/alderson-fleet-agent
AGENT_CONFIG=/etc/alderson-fleet/agent.json
PG_DSN="${ALDFLEET_PG_DSN:-}"
DB_NAME=alderson_fleet
DB_USER=alderson_fleet
SKIP_PG=0
SIDECAR_PREFIX=/opt/alderson
SIDECAR_WORKERS=""
SIDECAR_PORT=8097
SIDECAR_SOURCE="https://github.com/divergentlabsxyz/alderson.git"
# Pinned upstream code and model; keep in sync with deploy/docker/Dockerfile.sidecar.
SIDECAR_REF="${ALDFLEET_SIDECAR_REF:-6fe0fcfc374cd11d5a041d5e261e9e0e3fa8f0f7}"
MODEL_REVISION="${ALDFLEET_MODEL_REVISION:-e61213d34cdc1f019d47b759140ec07abc5e6e5f}"
BUNDLE_DIR=""
SKIP_SIDECAR=0
SKIP_AGENT=0
WITH_NGINX=0
DOMAIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2;;
    --port) PORT="$2"; shift 2;;
    --listen) LISTEN="$2"; shift 2;;
    --site) SITE="$2"; shift 2;;
    --tenant) TENANT="$2"; shift 2;;
    --admin-user) ADMIN_USER="$2"; shift 2;;
    --admin-password) ADMIN_PASSWORD="$2"; shift 2;;
    --unit-name) UNIT_NAME="$2"; shift 2;;
    --env-file) ENV_FILE="$2"; shift 2;;
    --sidecar-unit) SIDECAR_UNIT="$2"; shift 2;;
    --agent-unit) AGENT_UNIT="$2"; shift 2;;
    --agent-prefix) AGENT_PREFIX="$2"; shift 2;;
    --agent-config) AGENT_CONFIG="$2"; shift 2;;
    --pg-dsn) PG_DSN="$2"; shift 2;;
    --db-name) DB_NAME="$2"; shift 2;;
    --db-user) DB_USER="$2"; shift 2;;
    --skip-pg) SKIP_PG=1; shift;;
    --sidecar-prefix) SIDECAR_PREFIX="$2"; shift 2;;
    --sidecar-workers) SIDECAR_WORKERS="$2"; shift 2;;
    --sidecar-port) SIDECAR_PORT="$2"; shift 2;;
    --sidecar-source) SIDECAR_SOURCE="$2"; shift 2;;
    --bundle-dir) BUNDLE_DIR="$2"; shift 2;;
    --skip-sidecar) SKIP_SIDECAR=1; shift;;
    --skip-agent) SKIP_AGENT=1; shift;;
    --with-nginx) WITH_NGINX=1; shift;;
    --domain) DOMAIN="$2"; WITH_NGINX=1; shift 2;;
    -h|--help) sed -n '2,30p' "$0"; exit 0;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done

log() { printf '\n==> %s\n' "$*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

if [[ "$(id -u)" -ne 0 ]]; then die "run as root (sudo bash $0 ...)"; fi
if [[ -z "$ADMIN_PASSWORD" ]]; then die "--admin-password is required (or set ALDFLEET_ADMIN_PASSWORD)"; fi

# ---------------------------------------------------------------- 1. packages
log "1/7 base packages"
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  PKGS=(python3 python3-venv python3-pip curl git postgresql postgresql-contrib)
  [[ "$WITH_NGINX" -eq 1 ]] && PKGS+=(nginx)
  MISSING=()
  for p in "${PKGS[@]}"; do dpkg -s "$p" >/dev/null 2>&1 || MISSING+=("$p"); done
  if [[ ${#MISSING[@]} -gt 0 ]]; then apt-get update -qq; apt-get install -y -qq "${MISSING[@]}"; fi
  pg_ctl_cluster=postgresql
elif command -v dnf >/dev/null; then
  PKGS=(python3.12 python3.12-pip git openssl)
  command -v curl >/dev/null || PKGS+=(curl)   # curl-minimal conflicts with curl
  [[ "$SKIP_AGENT" -eq 1 ]] || PKGS+=(nftables)   # active response
  if [[ "$SKIP_PG" -eq 0 && -z "$PG_DSN" ]]; then
    # EL9 defaults to PostgreSQL 13 (end of life); an installed server keeps its version
    rpm -q postgresql-server >/dev/null 2>&1 || dnf module enable -y -q postgresql:16 || true
    PKGS+=(postgresql-server)
  fi
  PKGS+=(postgresql)   # pg_dump for backups
  [[ "$WITH_NGINX" -eq 1 ]] && PKGS+=(nginx)
  MISSING=()
  for p in "${PKGS[@]}"; do rpm -q "$p" >/dev/null 2>&1 || MISSING+=("$p"); done
  if [[ ${#MISSING[@]} -gt 0 ]]; then dnf install -y -q "${MISSING[@]}"; fi
  pg_ctl_cluster=postgresql
else
  die "unsupported host: need apt-get or dnf"
fi

PYTHON_BIN=""
for cand in python3.12 python3.11 python3; do
  if command -v "$cand" >/dev/null && "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)'; then
    PYTHON_BIN="$cand"; break
  fi
done
[[ -n "$PYTHON_BIN" ]] || die "Python 3.11+ not found (RHEL 9: dnf install python3.12 python3.12-pip)"
export PYTHON_BIN
echo "python: $($PYTHON_BIN --version)"

# ------------------------------------------------------------ 2. PostgreSQL
log "2/7 PostgreSQL"
existing_dsn=""
if [[ -f "$ENV_FILE" ]]; then
  existing_dsn="$(grep -E '^ALDFLEET_PG_DSN=' "$ENV_FILE" | head -1 | cut -d= -f2- || true)"
fi

if [[ "$SKIP_PG" -eq 0 && -z "$PG_DSN" && -n "$existing_dsn" ]]; then
  PG_DSN="$existing_dsn"
  echo "reusing existing DSN from $ENV_FILE"
fi

if [[ -z "$PG_DSN" ]]; then
  [[ "$SKIP_PG" -eq 0 ]] || die "--skip-pg needs --pg-dsn or an existing $ENV_FILE"
  systemctl enable --now postgresql >/dev/null 2>&1 || true
  if command -v pg_lsclusters >/dev/null && ! pg_lsclusters -h 2>/dev/null | grep -q online; then
    pg_ctlcluster "$(pg_lsclusters -h | awk 'NR==1{print $1}')" main start || true
  fi
  # RHEL: initdb the data dir the first time
  if ! runuser -u postgres -- psql -tAc 'select 1' >/dev/null 2>&1; then
    if command -v postgresql-setup >/dev/null; then postgresql-setup --initdb >/dev/null 2>&1 || true; fi
    systemctl restart postgresql >/dev/null 2>&1 || true
  fi
  runuser -u postgres -- psql -tAc 'select 1' >/dev/null || die "cannot connect to the local PostgreSQL as the postgres OS user"

  # RHEL's default pg_hba uses ident over TCP; the DSN needs a password.
  HBA="$(runuser -u postgres -- psql -tAc 'show hba_file')"
  if grep -Eq '^host\s+all\s+all\s+127\.0\.0\.1/32\s+(ident|md5|peer)' "$HBA"; then
    sed -i -E 's#^(host\s+replication\s+all\s+127\.0\.0\.1/32\s+)\S+#\1scram-sha-256#; s#^(host\s+all\s+all\s+127\.0\.0\.1/32\s+)\S+#\1scram-sha-256#' "$HBA"
    runuser -u postgres -- psql -tAc 'select pg_reload_conf()' >/dev/null
  fi

  PG_PORT="$(runuser -u postgres -- psql -tAc 'show port' | tr -d '[:space:]')"
  PG_PORT="${PG_PORT:-5432}"
  if runuser -u postgres -- psql -tAc "select 1 from pg_roles where rolname='${DB_USER}'" | grep -q 1; then
    die "PostgreSQL role ${DB_USER} already exists with an unknown password; pass --pg-dsn (or --db-user NAME to use a separate role) instead of rotating an existing role"
  fi
  # CREATEDB: the restore drill loads the backup into a scratch database
  DB_PASS="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_urlsafe(24))')"
  runuser -u postgres -- psql -q -v ON_ERROR_STOP=1 <<<"CREATE ROLE ${DB_USER} WITH LOGIN CREATEDB PASSWORD '${DB_PASS}'"
  if ! runuser -u postgres -- psql -tAc "select 1 from pg_database where datname='${DB_NAME}'" | grep -q 1; then
    runuser -u postgres -- psql -q -c "CREATE DATABASE \"${DB_NAME}\" OWNER ${DB_USER}"
  fi
  PG_DSN="postgresql://${DB_USER}:${DB_PASS}@127.0.0.1:${PG_PORT}/${DB_NAME}"
  echo "created database ${DB_NAME} on 127.0.0.1:${PG_PORT}"
else
  echo "using supplied DSN"
fi

# --------------------------------------------------------------- 3. sidecar
SIDECAR_URLS=""
if [[ "$SKIP_SIDECAR" -eq 0 ]]; then
  log "3/7 Alderson ONNX scoring sidecar"
  if [[ ! -d "$SIDECAR_PREFIX/src/python" ]]; then
    install -d -m 0755 "$SIDECAR_PREFIX"
    git init -q "$SIDECAR_PREFIX/src"
    git -C "$SIDECAR_PREFIX/src" fetch -q --depth 1 "$SIDECAR_SOURCE" "$SIDECAR_REF"
    git -C "$SIDECAR_PREFIX/src" checkout -q FETCH_HEAD
  else
    echo "sidecar source already at $SIDECAR_PREFIX/src"
  fi

  if [[ ! -x "$SIDECAR_PREFIX/venv/bin/alderson-serve" ]]; then
    "$PYTHON_BIN" -m venv "$SIDECAR_PREFIX/venv"
    "$SIDECAR_PREFIX/venv/bin/pip" install --quiet --upgrade pip >/dev/null
    "$SIDECAR_PREFIX/venv/bin/pip" install --quiet "$SIDECAR_PREFIX/src/python"
  fi
  echo "sidecar: $("$SIDECAR_PREFIX/venv/bin/alderson-serve" --help >/dev/null 2>&1 && echo installed || echo installed)"

  BUNDLE="$SIDECAR_PREFIX/models/alderson/onnx"
  if [[ ! -f "$BUNDLE/encoder.onnx" ]]; then
    install -d -m 0755 "$SIDECAR_PREFIX/models/alderson"
    if [[ -n "$BUNDLE_DIR" ]]; then
      cp -r "$BUNDLE_DIR" "$BUNDLE"
      echo "bundle copied from $BUNDLE_DIR"
    else
      echo "pulling model bundle from HuggingFace (divergentlabs/alderson)…"
      # not alderson-pull: it cannot pin a revision
      "$SIDECAR_PREFIX/venv/bin/python" - "$MODEL_REVISION" "$SIDECAR_PREFIX/models/alderson" <<'PY' || \
        die "model pull failed; download the bundle yourself and pass --bundle-dir DIR"
import sys
from huggingface_hub import snapshot_download
snapshot_download("divergentlabs/alderson", revision=sys.argv[1], allow_patterns=["onnx/*"], local_dir=sys.argv[2])
PY
    fi
  fi
  [[ -f "$BUNDLE/encoder.onnx" ]] || die "model bundle missing: $BUNDLE/encoder.onnx"
  chmod -R a+rX "$SIDECAR_PREFIX/models"

  if [[ -z "$SIDECAR_WORKERS" ]]; then
    cpus="$(nproc || echo 4)"
    SIDECAR_WORKERS=$(( cpus >= 8 ? 4 : (cpus >= 4 ? 2 : 1) ))
  fi
  sed -e "s#/opt/alderson#$SIDECAR_PREFIX#g" "$SRC/deploy/alderson-serve@.service" \
    > "/etc/systemd/system/${SIDECAR_UNIT}@.service"
  systemctl daemon-reload
  units=()
  for i in $(seq 0 $((SIDECAR_WORKERS - 1))); do
    p=$((SIDECAR_PORT + i))
    systemctl enable --now "${SIDECAR_UNIT}@${p}.service" >/dev/null 2>&1
    units+=("${SIDECAR_UNIT}@${p}.service")
    SIDECAR_URLS="${SIDECAR_URLS:+$SIDECAR_URLS,}http://127.0.0.1:${p}"
  done
  up=0
  for _ in $(seq 1 30); do
    up=0
    for i in $(seq 0 $((SIDECAR_WORKERS - 1))); do
      p=$((SIDECAR_PORT + i))
      curl -fsS --max-time 2 "http://127.0.0.1:${p}/healthz" >/dev/null 2>&1 && up=$((up + 1))
    done
    [[ "$up" -eq "$SIDECAR_WORKERS" ]] && break
    sleep 1
  done
  [[ "$up" -eq "$SIDECAR_WORKERS" ]] || die "only $up/$SIDECAR_WORKERS sidecar workers answered /healthz"
  echo "sidecar workers up: $up ($SIDECAR_URLS)"
else
  log "3/7 sidecar skipped (--skip-sidecar)"
fi

# --------------------------------------------------------------- 4. manager
log "4/7 manager + dashboard"
export ALDFLEET_SIDECAR_URL="${SIDECAR_URLS%%,*}"
[[ -n "$SIDECAR_URLS" ]] && export ALDFLEET_SIDECAR_URLS="$SIDECAR_URLS"
ALDFLEET_PG_DSN="$PG_DSN" ALDFLEET_ADMIN_PASSWORD="$ADMIN_PASSWORD" bash "$SRC/deploy/install-manager.sh" \
  --prefix "$PREFIX" --port "$PORT" --site "$SITE" --tenant "$TENANT" \
  --admin-user "$ADMIN_USER" \
  --unit-name "$UNIT_NAME" --env-file "$ENV_FILE" --listen "$LISTEN" \
  --sidecar-url "$ALDFLEET_SIDECAR_URL"

if [[ "$SKIP_SIDECAR" -eq 0 ]]; then
  # install-manager.sh only writes the first sidecar URL; record the whole pool.
  "$PYTHON_BIN" - "$ENV_FILE" "$SIDECAR_URLS" <<'PY'
import sys
path, urls = sys.argv[1], sys.argv[2]
lines = open(path).read().splitlines()
out, seen = [], False
for line in lines:
    if line.startswith("ALDFLEET_SIDECAR_URLS="):
        line = "ALDFLEET_SIDECAR_URLS=" + urls; seen = True
    out.append(line)
if not seen:
    out.append("ALDFLEET_SIDECAR_URLS=" + urls)
open(path, "w").write("\n".join(out) + "\n")
PY
  systemctl restart "$UNIT_NAME" >/dev/null
  for _ in $(seq 1 30); do
    curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1 && break
    sleep 1
  done
fi

# ----------------------------------------------------------------- 5. agent
if [[ "$SKIP_AGENT" -eq 0 ]]; then
  log "5/7 local agent"
  TOKEN_JSON="$( cd "$PREFIX" && set -a && . "$ENV_FILE" && set +a && \
    .venv/bin/python -m alderson_fleet manager token --group default --ttl-hours 2 )"
  ENROLL_TOKEN="$("$PYTHON_BIN" -c 'import json,sys; print(json.load(sys.stdin)["token"])' <<<"$TOKEN_JSON")"
  ALDFLEET_ENROLL_TOKEN="$ENROLL_TOKEN" bash "$SRC/deploy/install-agent.sh" \
    --manager-url "http://127.0.0.1:${PORT}" \
    --prefix "$AGENT_PREFIX" --config "$AGENT_CONFIG" --unit-name "$AGENT_UNIT" \
    --host "$(hostname -s)"
else
  log "5/7 agent skipped (--skip-agent)"
fi

# ----------------------------------------------------------------- 6. nginx
LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
CERT=/etc/pki/tls/certs/fleet.crt
KEY=/etc/pki/tls/private/fleet.key
if [[ "$WITH_NGINX" -eq 1 ]]; then
  log "6/7 nginx reverse proxy (TLS)"
  [[ "$DOMAIN" == "" ]] && die "--with-nginx needs --domain NAME (the certificate's hostname; use a real DNS name or the manager's IP)"
  [[ -d /etc/nginx/conf.d ]] || install -d -m 0755 /etc/nginx/conf.d
  install -d -m 0755 "$(dirname "$CERT")" "$(dirname "$KEY")"
  if [[ ! -f "$CERT" || ! -f "$KEY" ]]; then
    echo "no certificate at $CERT — generating a self-signed one for ${DOMAIN} (valid 825 days)"
    openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
      -keyout "$KEY" -out "$CERT" -subj "/CN=${DOMAIN}" \
      -addext "subjectAltName=DNS:${DOMAIN}${LAN_IP:+,IP:${LAN_IP}}" >/dev/null 2>&1
    chmod 600 "$KEY"; chmod 644 "$CERT"
    SELF_SIGNED=1
  fi
  sed -e "s#proxy_pass http://alderson_fleet;#proxy_pass http://alderson_fleet;#" \
      -e "s#server_name fleet.office.internal;#server_name ${DOMAIN};#g" \
      -e "s#server 127.0.0.1:8100#server 127.0.0.1:${PORT}#" \
      "$SRC/deploy/nginx/alderson-fleet.conf" > /etc/nginx/conf.d/alderson-fleet.conf
  nginx -t >/dev/null 2>&1 || { nginx -t; die "nginx config test failed for /etc/nginx/conf.d/alderson-fleet.conf"; }
  # RHEL with SELinux: nginx may not connect to the manager port by default
  if command -v setsebool >/dev/null && [[ "$(getenforce 2>/dev/null)" != "Disabled" ]]; then
    setsebool -P httpd_can_network_connect 1 || echo "WARNING: run 'setsebool -P httpd_can_network_connect 1' or nginx answers 502" >&2
  fi
  systemctl enable --now nginx >/dev/null 2>&1 || true
  systemctl reload nginx 2>/dev/null || systemctl restart nginx
  # Put the manager behind https for the dashboard and notifications.
  "$PYTHON_BIN" - "$ENV_FILE" "https://${DOMAIN}" <<'PY'
import sys
path, base = sys.argv[1], sys.argv[2]
kv = {}
for line in open(path).read().splitlines():
    if "=" in line and line.split("=", 1)[0].isupper():
        k, v = line.split("=", 1); kv[k] = v
kv["ALDFLEET_COOKIE_SECURE"] = "1"
kv["ALDFLEET_DASHBOARD_URL"] = base
open(path, "w").write("\n".join(f"{k}={kv[k]}" for k in kv) + "\n")
PY
  systemctl restart "$UNIT_NAME" >/dev/null
  for _ in $(seq 1 30); do curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1 && break; sleep 1; done
  # Firewall: open 80/443 when a supported firewall is active.
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; echo "ufw: allowed 80/tcp, 443/tcp"
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-service=http --add-service=https >/dev/null && firewall-cmd --reload >/dev/null
    echo "firewalld: allowed http, https"
  fi
  echo "nginx: https://${DOMAIN}/ -> 127.0.0.1:${PORT}"
else
  log "6/7 nginx skipped (pass --with-nginx --domain NAME to serve HTTPS)"
fi

# ---------------------------------------------------------------- 7. verify
log "7/7 verify"
curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/healthz"; echo
READY="$(curl -fsS --max-time 10 "http://127.0.0.1:${PORT}/readyz" || true)"
echo "$READY" | "$PYTHON_BIN" -c '
import json,sys
d=json.load(sys.stdin)
sd=d.get("sidecar_detail") or {}
print("db:", d.get("db"), "| sidecar:", d.get("sidecar"),
      "| workers ok:", sd.get("worker_ok"), "| avg ev/s:", sd.get("avg_events_per_sec"))
' || echo "$READY"
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT}/login")"
echo "login page: HTTP $code"
echo
if [[ "$WITH_NGINX" -eq 1 ]]; then
  MANAGER_URL="https://${DOMAIN}"
  echo "Dashboard:   ${MANAGER_URL}/  (user: ${ADMIN_USER})"
elif [[ "$LISTEN" == "127.0.0.1" ]]; then
  MANAGER_URL="http://127.0.0.1:${PORT}"
  echo "Dashboard:   ${MANAGER_URL}/  (user: ${ADMIN_USER})"
else
  MANAGER_URL="http://${LAN_IP:-<host-ip>}:${PORT}"
  echo "Dashboard:   ${MANAGER_URL}/  (user: ${ADMIN_USER})"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "${PORT}/tcp" >/dev/null || true; echo "ufw: allowed ${PORT}/tcp"
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${PORT}/tcp" >/dev/null && firewall-cmd --reload >/dev/null
    echo "firewalld: allowed ${PORT}/tcp"
  fi
fi
[[ "$SKIP_SIDECAR" -eq 0 ]] && echo "Sidecar pool: ${SIDECAR_URLS}"
echo
echo "Connect a server on another VM:"
echo "  1. Dashboard -> Settings -> Connect a server -> Create token (one-time, default 24 h)"
echo "     (CLI: cd ${PREFIX} && .venv/bin/python -m alderson_fleet manager token --ttl-hours 24)"
echo "  2. On the VM:"
echo "       git clone https://github.com/kaiserern/alderson-fleet.git && cd alderson-fleet"
if [[ "$WITH_NGINX" -eq 1 ]]; then
  echo "       scp root@$(hostname -s):${CERT} ./fleet-ca.crt    # self-signed certificate"
  echo "       sudo bash deploy/install-agent.sh --manager-url ${MANAGER_URL} \\"
  echo "         --enroll-token '<TOKEN>' --ca-bundle ./fleet-ca.crt --host \"\$(hostname -s)\""
else
  echo "       sudo bash deploy/install-agent.sh --manager-url ${MANAGER_URL} \\"
  echo "         --enroll-token '<TOKEN>' --host \"\$(hostname -s)\""
fi
[[ "$WITH_NGINX" -eq 1 ]] && echo "  TLS: self-signed certificate at ${CERT} — pass it as --ca-bundle on every agent VM (or install it in their trust store)."
echo "Done."
