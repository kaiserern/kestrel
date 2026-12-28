#!/usr/bin/env bash
# Install or update the Alderson Fleet manager on this host (RHEL 9 / Ubuntu 24.04).
# Run as root:
#   sudo deploy/install-manager.sh --pg-dsn "postgresql://user:***@127.0.0.1:5432/alderson_fleet" \
#        --admin-password 'AdminPassword12+' [--sidecar-url http://127.0.0.1:8097] \
#        [--site office] [--tenant fleet] [--port 8100] [--prefix /opt/alderson-fleet]
# Existing /etc/alderson-fleet/manager.env keys that are not passed as flags are kept.
set -euo pipefail

PREFIX=/opt/alderson-fleet
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PG_DSN="${ALDFLEET_PG_DSN:-}"
SIDECAR_URL="${ALDFLEET_SIDECAR_URL:-http://127.0.0.1:8097}"
SITE="${ALDFLEET_SITE:-office}"
TENANT="${ALDFLEET_TENANT:-fleet}"
ADMIN_USER="admin"
ADMIN_PASSWORD="${ALDFLEET_ADMIN_PASSWORD:-}"
PORT="${ALDFLEET_PORT:-8100}"
LISTEN="${ALDFLEET_LISTEN:-127.0.0.1}"
SERVICE_USER=alderson-fleet   # same name as in deploy/alderson-fleet-manager.service
UNIT_NAME="${ALDFLEET_UNIT_NAME:-alderson-fleet-manager}"
ENV_FILE="${ALDFLEET_ENV_FILE:-/etc/alderson-fleet/manager.env}"
WHEELS=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2;;
    --src) SRC="$2"; shift 2;;
    --pg-dsn) PG_DSN="$2"; shift 2;;
    --sidecar-url) SIDECAR_URL="$2"; shift 2;;
    --site) SITE="$2"; shift 2;;
    --tenant) TENANT="$2"; shift 2;;
    --admin-user) ADMIN_USER="$2"; shift 2;;
    --admin-password) ADMIN_PASSWORD="$2"; shift 2;;
    --port) PORT="$2"; shift 2;;
    --listen) LISTEN="$2"; shift 2;;
    --unit-name) UNIT_NAME="$2"; shift 2;;
    --env-file) ENV_FILE="$2"; shift 2;;
    --wheels) WHEELS="$2"; shift 2;;
    -h|--help) sed -n '2,8p' "$0"; exit 0;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then echo "run as root" >&2; exit 1; fi
if [[ -z "$PG_DSN" ]]; then echo "--pg-dsn is required (or set ALDFLEET_PG_DSN)" >&2; exit 2; fi
if [[ -z "$ADMIN_PASSWORD" ]]; then echo "--admin-password is required (or set ALDFLEET_ADMIN_PASSWORD)" >&2; exit 2; fi
if [[ ${#ADMIN_PASSWORD} -lt 12 ]] || [[ ! "$ADMIN_PASSWORD" =~ [[:alpha:]] ]] || [[ ! "$ADMIN_PASSWORD" =~ [[:digit:]] ]]; then
  echo "admin password needs at least 12 characters with letters and digits" >&2; exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "$PYTHON_BIN" >/dev/null || { echo "python3 not found" >&2; exit 1; }
"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || {
  echo "Python 3.11+ is required (RHEL 9: dnf install python3.12 python3.12-pip, then PYTHON_BIN=python3.12)" >&2; exit 1; }

echo "[1/6] copying code to $PREFIX"
install -d -m 0755 "$PREFIX"
( cd "$SRC" && tar --exclude=.venv --exclude=.git --exclude=__pycache__ --exclude=.pytest_cache \
    --exclude=.env.local --exclude=.env --exclude=deploy/docker/tls --exclude='*.pyc' --exclude=.agents -cf - . ) | \
  ( cd "$PREFIX" && tar --no-same-owner --no-same-permissions -xf - )
chmod -R a+rX "$PREFIX"   # the service user must read it even when the checkout was 0700

echo "[2/6] virtualenv + dependencies"
if [[ ! -x "$PREFIX/.venv/bin/python" ]]; then "$PYTHON_BIN" -m venv "$PREFIX/.venv"; fi
if [[ -n "$WHEELS" ]]; then
  "$PREFIX/.venv/bin/pip" install --quiet --no-index --find-links "$WHEELS" -r "$PREFIX/requirements.txt"
else
  "$PREFIX/.venv/bin/pip" install --quiet -r "$PREFIX/requirements.txt"
fi

echo "[3/6] environment file $ENV_FILE"
id "$SERVICE_USER" >/dev/null 2>&1 || \
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$SERVICE_USER"
install -d -m 0750 -o root -g "$SERVICE_USER" "$(dirname "$ENV_FILE")"
declare -A KV=()
if [[ -f "$ENV_FILE" ]]; then
  while IFS= read -r line; do
    [[ "$line" =~ ^[A-Z_]+= ]] || continue
    KV["${line%%=*}"]="${line#*=}"
  done < "$ENV_FILE"
fi
KV[ALDFLEET_PG_DSN]="$PG_DSN"
KV[ALDFLEET_SIDECAR_URL]="$SIDECAR_URL"
KV[ALDFLEET_SIDECAR_URLS]="${ALDFLEET_SIDECAR_URLS:-${KV[ALDFLEET_SIDECAR_URLS]:-$SIDECAR_URL}}"
KV[ALDFLEET_IOC_FILE]="${ALDFLEET_IOC_FILE:-${KV[ALDFLEET_IOC_FILE]:-}}"
KV[ALDFLEET_WAZUH_API_PORT]="${ALDFLEET_WAZUH_API_PORT:-${KV[ALDFLEET_WAZUH_API_PORT]:-}}"
KV[ALDFLEET_NODE_URL]="${ALDFLEET_NODE_URL:-${KV[ALDFLEET_NODE_URL]:-}}"
KV[ALDFLEET_NODE_ID]="${ALDFLEET_NODE_ID:-${KV[ALDFLEET_NODE_ID]:-}}"
KV[ALDFLEET_STATE_DIR]="${ALDFLEET_STATE_DIR:-${KV[ALDFLEET_STATE_DIR]:-/var/lib/alderson-fleet}}"
KV[ALDFLEET_SITE]="$SITE"
KV[ALDFLEET_TENANT]="$TENANT"
KV[ALDFLEET_EVENT_RETENTION_DAYS]="${KV[ALDFLEET_EVENT_RETENTION_DAYS]:-${ALDFLEET_EVENT_RETENTION_DAYS:-365}}"
KV[ALDFLEET_ALERT_RETENTION_DAYS]="${KV[ALDFLEET_ALERT_RETENTION_DAYS]:-${ALDFLEET_ALERT_RETENTION_DAYS:-365}}"
KV[ALDFLEET_BACKUP_DIR]="${KV[ALDFLEET_BACKUP_DIR]:-/var/backups/alderson-fleet}"
BACKUP_DIR="${KV[ALDFLEET_BACKUP_DIR]}"; STATE_DIR="${KV[ALDFLEET_STATE_DIR]}"
install -d -m 0750 "$BACKUP_DIR"
chown -R "$SERVICE_USER:$SERVICE_USER" "$BACKUP_DIR"
# Shared with the root agent on this host: sticky, so the manager cannot replace the agent's spool.
install -d -m 1770 -o root -g "$SERVICE_USER" "$STATE_DIR"
umask 077
: > "$ENV_FILE"
for k in "${!KV[@]}"; do printf '%s=%s\n' "$k" "${KV[$k]}" >> "$ENV_FILE"; done
chmod 0600 "$ENV_FILE"
umask 022

echo "[4/6] schema migration + admin user"
( cd "$PREFIX" && set -a && . "$ENV_FILE" && set +a && \
  ALDFLEET_ADMIN_PASSWORD="$ADMIN_PASSWORD" .venv/bin/python -m alderson_fleet manager create-admin --if-absent --username "$ADMIN_USER" )
[[ ! -f "$STATE_DIR/node_id" ]] || chown "$SERVICE_USER:$SERVICE_USER" "$STATE_DIR/node_id"
for k in ALDFLEET_TELEGRAM_TOKEN_FILE ALDFLEET_SMTP_PASSWORD_FILE ALDFLEET_IOC_FILE; do
  f="${KV[$k]:-}"
  [[ -n "$f" ]] || continue
  runuser -u "$SERVICE_USER" -- test -r "$f" || \
    echo "WARNING: $k=$f is not readable by user $SERVICE_USER; run: chgrp $SERVICE_USER $f && chmod g+r $f" >&2
done

echo "[5/6] systemd unit"
sed -e "s#/root/src/alderson-fleet#$PREFIX#g" -e "s#--port 8100#--port $PORT#g" \
  -e "s#--host 127.0.0.1#--host $LISTEN#g" \
  -e "s#/etc/alderson-fleet/manager.env#$ENV_FILE#g" \
  -e "s#^ReadWritePaths=.*#ReadWritePaths=$BACKUP_DIR $STATE_DIR#" \
  "$SRC/deploy/alderson-fleet-manager.service" > "/etc/systemd/system/${UNIT_NAME}.service"
systemctl daemon-reload

echo "[6/6] start + health"
systemctl enable "${UNIT_NAME}.service" >/dev/null
systemctl restart "${UNIT_NAME}.service" >/dev/null
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
    echo "OK: manager is running on http://127.0.0.1:$PORT"
    exit 0
  fi
  sleep 1
done
journalctl -u "$UNIT_NAME" -n 30 --no-pager
echo "manager did not become healthy on port $PORT" >&2
exit 1
