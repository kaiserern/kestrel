#!/usr/bin/env bash
# Install / enrol Alderson Fleet agent on this VM.
# Run as root. Usage:
#   sudo deploy/install-agent.sh --manager-url https://manager.kantor.local:8443 \
#        --enroll-token "<TOKEN>" --host "$(hostname -s)" --site office \
#        [--ca-bundle /path/kantor.crt] [--prefix /opt/alderson-fleet-agent]
set -euo pipefail

PREFIX=/opt/alderson-fleet-agent
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANAGER_URL=""
TOKEN=""
HOSTNAME_ARG="$(hostname -s 2>/dev/null || hostname)"
SITE="office"
CA_BUNDLE=""
CONFIG=/etc/alderson-fleet/agent.json
STATE_DIR=/var/lib/alderson-fleet
LOG_DIR=/var/log/alderson-fleet
WHEELS=""
PYTHON_BIN="${PYTHON_BIN:-python3}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2;;
    --manager-url) MANAGER_URL="$2"; shift 2;;
    --enroll-token) TOKEN="$2"; shift 2;;
    --host) HOSTNAME_ARG="$2"; shift 2;;
    --site) SITE="$2"; shift 2;;
    --ca-bundle) CA_BUNDLE="$2"; shift 2;;
    --config) CONFIG="$2"; shift 2;;
    --state-dir) STATE_DIR="$2"; shift 2;;
    --log-dir) LOG_DIR="$2"; shift 2;;
    --wheels) WHEELS="$2"; shift 2;;
    -h|--help) sed -n '2,8p' "$0"; exit 0;;
    *) echo "argumen tidak dikenal: $1" >&2; exit 2;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then echo "jalankan sebagai root" >&2; exit 1; fi
if [[ -z "$MANAGER_URL" ]]; then echo "--manager-url wajib" >&2; exit 2; fi
if [[ ! -f "$CONFIG" && -z "$TOKEN" ]]; then
  echo "--enroll-token wajib untuk instalasi baru (atau config sudah ada)" >&2; exit 2
fi

echo "[1/5] copy kode ke $PREFIX"
install -d -m 0755 "$PREFIX"
( cd "$SRC" && tar --exclude=.venv --exclude=.git --exclude=__pycache__ --exclude=.pytest_cache \
    --exclude=.env.local --exclude='*.pyc' --exclude='docs/screens' -cf - . ) | ( cd "$PREFIX" && tar -xf - )

echo "[2/5] venv + dependencies"
if [[ ! -x "$PREFIX/.venv/bin/python" ]]; then "$PYTHON_BIN" -m venv "$PREFIX/.venv"; fi
if [[ -n "$WHEELS" ]]; then
  "$PREFIX/.venv/bin/pip" install --quiet --no-index --find-links "$WHEELS" -r "$PREFIX/requirements-agent.txt"
else
  "$PREFIX/.venv/bin/pip" install --quiet -r "$PREFIX/requirements-agent.txt"
fi

echo "[3/5] direktori state/log + enroll"
install -d -m 0750 "$(dirname "$CONFIG")"
install -d -m 0750 "$STATE_DIR" "$LOG_DIR"
if [[ ! -f "$CONFIG" ]]; then
  ( cd "$PREFIX" && .venv/bin/python -m alderson_fleet agent enroll --config "$CONFIG" \
      --manager "$MANAGER_URL" --token "$TOKEN" --host "$HOSTNAME_ARG" --site "$SITE" \
      ${CA_BUNDLE:+--ca-bundle "$CA_BUNDLE"} )
  chmod 0600 "$CONFIG"
else
  echo "config $CONFIG sudah ada; enroll dilewati"
fi

echo "[4/5] systemd unit"
sed -e "s#/opt/alderson-fleet-agent#$PREFIX#g" -e "s#/etc/alderson-fleet/agent.json#$CONFIG#g" \
  -e "s#/var/lib/alderson-fleet#$STATE_DIR#g" -e "s#/var/log/alderson-fleet#$LOG_DIR#g" \
  "$SRC/deploy/alderson-fleet-agent.service" > /etc/systemd/system/alderson-fleet-agent.service
systemctl daemon-reload

echo "[5/5] start"
systemctl enable alderson-fleet-agent.service >/dev/null
systemctl restart alderson-fleet-agent.service >/dev/null
sleep 3
systemctl is-active --quiet alderson-fleet-agent.service || { journalctl -u alderson-fleet-agent -n 30 --no-pager; exit 1; }
journalctl -u alderson-fleet-agent -n 5 --no-pager -o cat
echo "OK agent aktif. Heartbeat akan tampil di dashboard dalam ~15 detik."
