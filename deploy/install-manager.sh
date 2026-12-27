#!/usr/bin/env bash
# Install / update Alderson Fleet manager on this host.
# Run as root. Usage:
#   sudo deploy/install-manager.sh --pg-dsn "postgresql://..." [--sidecar-url http://127.0.0.1:8097] \
#        --admin-password '...' [--site office] [--tenant fleet] [--port 8100] [--prefix /opt/alderson-fleet]
set -euo pipefail

PREFIX=/opt/alderson-fleet
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PG_DSN="${ALDFLEET_PG_DSN:-}"
SIDECAR_URL="http://127.0.0.1:8097"
SITE="office"
TENANT="fleet"
ADMIN_USER="admin"
ADMIN_PASSWORD="${ALDFLEET_ADMIN_PASSWORD:-}"
PORT="8100"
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
    --wheels) WHEELS="$2"; shift 2;;
    -h|--help) sed -n '2,6p' "$0"; exit 0;;
    *) echo "argumen tidak dikenal: $1" >&2; exit 2;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then echo "jalankan sebagai root" >&2; exit 1; fi
if [[ -z "$PG_DSN" ]]; then echo "--pg-dsn wajib (atau env ALDFLEET_PG_DSN)" >&2; exit 2; fi
if [[ -z "$ADMIN_PASSWORD" ]]; then echo "--admin-password wajib (atau env ALDFLEET_ADMIN_PASSWORD)" >&2; exit 2; fi
if [[ ${#ADMIN_PASSWORD} -lt 12 ]] || [[ ! "$ADMIN_PASSWORD" =~ [[:alpha:]] ]] || [[ ! "$ADMIN_PASSWORD" =~ [[:digit:]] ]]; then
  echo "password admin minimal 12 karakter, harus ada huruf dan angka" >&2; exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "$PYTHON_BIN" >/dev/null || { echo "python3 tidak ada" >&2; exit 1; }
"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || {
  echo "butuh Python 3.11+ (RHEL 9: dnf install python3.12 python3.12-pip lalu PYTHON_BIN=python3.12)" >&2; exit 1; }

echo "[1/6] copy kode ke $PREFIX"
install -d -m 0755 "$PREFIX"
( cd "$SRC" && tar --exclude=.venv --exclude=.git --exclude=__pycache__ --exclude=.pytest_cache \
    --exclude=.env.local --exclude='*.pyc' -cf - . ) | ( cd "$PREFIX" && tar -xf - )

echo "[2/6] venv + dependencies"
if [[ ! -x "$PREFIX/.venv/bin/python" ]]; then "$PYTHON_BIN" -m venv "$PREFIX/.venv"; fi
if [[ -n "$WHEELS" ]]; then
  "$PREFIX/.venv/bin/pip" install --quiet --no-index --find-links "$WHEELS" -r "$PREFIX/requirements.txt"
else
  "$PREFIX/.venv/bin/pip" install --quiet -r "$PREFIX/requirements.txt"
fi

echo "[3/6] environment file /etc/alderson-fleet/manager.env"
install -d -m 0750 /etc/alderson-fleet
install -d -m 0750 /var/backups/alderson-fleet /var/lib/alderson-fleet
umask 077
cat > /etc/alderson-fleet/manager.env <<EOF
ALDFLEET_PG_DSN=$PG_DSN
ALDFLEET_SIDECAR_URL=$SIDECAR_URL
ALDFLEET_SITE=$SITE
ALDFLEET_TENANT=$TENANT
ALDFLEET_EVENT_RETENTION_DAYS=${ALDFLEET_EVENT_RETENTION_DAYS:-3}
ALDFLEET_ALERT_RETENTION_DAYS=${ALDFLEET_ALERT_RETENTION_DAYS:-180}
ALDFLEET_BACKUP_DIR=/var/backups/alderson-fleet
EOF
chmod 0600 /etc/alderson-fleet/manager.env
umask 022

echo "[4/6] migrasi skema + user admin"
( cd "$PREFIX" && set -a && . /etc/alderson-fleet/manager.env && set +a && \
  ALDFLEET_ADMIN_PASSWORD="$ADMIN_PASSWORD" .venv/bin/python -m alderson_fleet manager create-admin --username "$ADMIN_USER" )

echo "[5/6] systemd unit"
sed -e "s#/root/src/alderson-fleet#$PREFIX#g" -e "s#--port 8100#--port $PORT#g" \
  "$SRC/deploy/alderson-fleet-manager.service" > /etc/systemd/system/alderson-fleet-manager.service
systemctl daemon-reload

echo "[6/6] start + health"
systemctl enable alderson-fleet-manager.service >/dev/null
systemctl restart alderson-fleet-manager.service >/dev/null
sleep 2
systemctl is-active --quiet alderson-fleet-manager.service || { journalctl -u alderson-fleet-manager -n 30 --no-pager; exit 1; }
curl -fsS --max-time 10 "http://127.0.0.1:$PORT/healthz" >/dev/null || { echo "healthz gagal" >&2; exit 1; }
echo "OK manager aktif di 127.0.0.1:$PORT (dashboard lewat reverse proxy TLS)"
