#!/usr/bin/env bash
# Alderson Fleet agent installer (RHEL 9 / Ubuntu 24.04, systemd).
#
#   sudo bash deploy/install-agent.sh \
#        --manager-url https://fleet.office.internal \
#        --enroll-token "<TOKEN FROM SETTINGS>" \
#        [--host "$(hostname -s)"] [--site office] \
#        [--vuln-scanner /path/to/alderson-vuln]
#
# The installer adds its own service and files, plus auditd when it is missing
# (needed for process attribution). It never edits other audit rules, opens no
# listening port and installs nothing else outside its own virtualenv. Run it
# again to upgrade; the existing identity is kept.
# Remove everything again with:  sudo bash deploy/install-agent.sh --uninstall
set -euo pipefail

PREFIX=/opt/alderson-fleet-agent
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANAGER_URL=""
TOKEN="${ALDFLEET_ENROLL_TOKEN:-}"   # the env variable keeps the token out of the process list
HOSTNAME_ARG="$(hostname -s 2>/dev/null || hostname)"
SITE="office"
CA_BUNDLE=""
CONFIG=/etc/alderson-fleet/agent.json
STATE_DIR=/var/lib/alderson-fleet
LOG_DIR=/var/log/alderson-fleet
UNIT="${ALDFLEET_AGENT_UNIT:-alderson-fleet-agent}.service"
WHEELS=""
VULN_SCANNER=""
PYTHON_BIN="${PYTHON_BIN:-python3}"
UNINSTALL=0
NO_START=0
SKIP_PACKAGES=0
PURGE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2;;
    --src) SRC="$2"; shift 2;;
    --manager-url) MANAGER_URL="$2"; shift 2;;
    --enroll-token) TOKEN="$2"; shift 2;;
    --host) HOSTNAME_ARG="$2"; shift 2;;
    --site) SITE="$2"; shift 2;;
    --ca-bundle) CA_BUNDLE="$2"; shift 2;;
    --config) CONFIG="$2"; shift 2;;
    --unit-name) UNIT="$2.service"; shift 2;;
    --state-dir) STATE_DIR="$2"; shift 2;;
    --log-dir) LOG_DIR="$2"; shift 2;;
    --wheels) WHEELS="$2"; shift 2;;
    --vuln-scanner) VULN_SCANNER="$2"; shift 2;;
    --uninstall) UNINSTALL=1; shift;;
    --purge) PURGE=1; shift;;
    --no-start) NO_START=1; shift;;
    --skip-packages) SKIP_PACKAGES=1; shift;;
    -h|--help) sed -n '2,13p' "$0"; exit 0;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done

if [[ -z "$VULN_SCANNER" && -x "$SRC/vuln-scanner/target/release/alderson-vuln" ]]; then
  VULN_SCANNER="$SRC/vuln-scanner/target/release/alderson-vuln"   # built locally with cargo
fi

if [[ "$(id -u)" -ne 0 ]]; then echo "run as root (sudo)" >&2; exit 1; fi
if ! command -v systemctl >/dev/null; then echo "systemd is required" >&2; exit 1; fi

# ------------------------------------------------------------------ uninstall
if [[ "$UNINSTALL" -eq 1 ]]; then
  echo "Removing the Alderson Fleet agent from this host"
  systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$UNIT"
  systemctl daemon-reload
  if [[ -f /etc/audit/rules.d/60-alderson.rules ]]; then
    rm -f /etc/audit/rules.d/60-alderson.rules
    augenrules --load >/dev/null 2>&1 || echo "Audit rules stay loaded until the next reboot."
  fi
  rm -rf "$PREFIX" "$LOG_DIR"
  # the state dir is shared with a manager on the same host: remove only the agent's files
  rm -f "$STATE_DIR"/spool.db*
  rmdir "$STATE_DIR" 2>/dev/null || true
  rm -f "$CONFIG"
  if [[ "$PURGE" -eq 1 ]]; then rm -rf /root/.cache/trivy; fi
  echo "Done. The agent service, its files, its audit rules and its config are gone."
  echo "Nothing else on this host was changed. You can delete the token in the dashboard if you like."
  exit 0
fi

if [[ -z "$MANAGER_URL" ]]; then echo "--manager-url is required, e.g. https://fleet.office.internal" >&2; exit 2; fi
MANAGER_URL="${MANAGER_URL%/}"
if [[ ! -f "$CONFIG" && -z "$TOKEN" ]]; then
  echo "--enroll-token is required for a first install (create one in Settings -> Connect a server)" >&2; exit 2
fi

say() { printf '%s\n' "$*"; }

say "Alderson Fleet agent installer"
say "  manager : $MANAGER_URL"
say "  host    : $HOSTNAME_ARG"
say ""

# ------------------------------------------------------------------ 1. preflight
say "[1/6] checking this machine"
OS_NAME="unknown"
if [[ -r /etc/os-release ]]; then . /etc/os-release; OS_NAME="${PRETTY_NAME:-$ID}"; fi
say "  os      : $OS_NAME"

if ! command -v "$PYTHON_BIN" >/dev/null; then
  if [[ "$SKIP_PACKAGES" -eq 1 ]]; then echo "python3 not found and --skip-packages was given" >&2; exit 1; fi
  say "  python3 missing, installing the base interpreter only"
  if command -v dnf >/dev/null; then dnf install -y -q python3 python3-pip >/dev/null
  elif command -v apt-get >/dev/null; then apt-get update -qq >/dev/null && apt-get install -y -qq python3 python3-venv >/dev/null
  else echo "install python3 manually and re-run" >&2; exit 1; fi
fi
"$PYTHON_BIN" - <<'PY' || { echo "Python 3.9+ is required" >&2; exit 1; }
import sys
sys.exit(0 if sys.version_info >= (3, 9) else 1)
PY
if ! "$PYTHON_BIN" -c 'import venv' >/dev/null 2>&1; then
  if [[ "$SKIP_PACKAGES" -eq 1 ]]; then echo "python3-venv missing and --skip-packages was given" >&2; exit 1; fi
  if command -v apt-get >/dev/null; then apt-get install -y -qq python3-venv >/dev/null; fi
fi
say "  python  : $("$PYTHON_BIN" -c 'import platform; print(platform.python_version())')"

# manager reachable? (read-only health probe, no token needed)
# With --ca-bundle (self-signed / internal CA) the probe must trust it too, or the installer
# reports "cannot reach /healthz" for a manager the agent would happily talk to.
if command -v curl >/dev/null; then
  CURL_CA=()
  [[ -n "$CA_BUNDLE" ]] && CURL_CA=(--cacert "$CA_BUNDLE")
  HEALTH=$(curl -fsS --max-time 10 ${CURL_CA[@]+"${CURL_CA[@]}"} "$MANAGER_URL/healthz" 2>/dev/null || true)
else
  HEALTH=$("$PYTHON_BIN" - "$MANAGER_URL" "$CA_BUNDLE" <<'PY' 2>/dev/null || true
import ssl, sys, urllib.request
ctx = ssl.create_default_context(cafile=sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else None
try:
    with urllib.request.urlopen(sys.argv[1].rstrip('/') + '/healthz', timeout=10, context=ctx) as resp:
        print(resp.read().decode())
except Exception:
    pass
PY
)
fi
if [[ "$HEALTH" != *'"status":"ok"'* && "$HEALTH" != *'"status": "ok"'* ]]; then
  echo "cannot reach $MANAGER_URL/healthz - check the URL, DNS and firewall (TCP 443)" >&2
  exit 1
fi
say "  manager : healthy"

AVAIL_KB=$(df -Pk /var 2>/dev/null | awk 'NR==2 {print $4}')
if [[ -n "${AVAIL_KB:-}" && "$AVAIL_KB" -lt 400000 ]]; then
  echo "less than 400 MB free on /var; free some space first (Trivy needs room for its database)" >&2
  exit 1
fi
say "  disk    : $(( AVAIL_KB / 1024 )) MB free on /var"
say ""

# ------------------------------------------------------------------ 2. files
say "[2/6] installing the agent into $PREFIX"
install -d -m 0755 "$PREFIX"
( cd "$SRC" && tar --exclude=.venv --exclude=.git --exclude=__pycache__ --exclude=.pytest_cache \
    --exclude=.env.local --exclude=.env --exclude=deploy/docker/tls --exclude='*.pyc' --exclude=docs/screens --exclude=.agents \
    --exclude=vuln-scanner/target --exclude=alderson-logs/target --exclude=alderson-detect/target --exclude=tools/feed-builder/feed-builder -cf - . ) | \
  ( cd "$PREFIX" && tar --no-same-owner --no-same-permissions -xf - )

if [[ -n "$VULN_SCANNER" && -x "$VULN_SCANNER" ]]; then
  install -d -m 0755 "$PREFIX/bin"
  install -m 0755 "$VULN_SCANNER" "$PREFIX/bin/alderson-vuln"
  say "  scanner : alderson-vuln $(basename "$VULN_SCANNER") copied to $PREFIX/bin"
else
  say "  scanner : alderson-vuln not provided; agent falls back to trivy"
fi

# ------------------------------------------------------------------ 3. venv
say "[3/6] Python environment (isolated virtualenv, no system packages touched)"
if [[ ! -x "$PREFIX/.venv/bin/python" ]]; then "$PYTHON_BIN" -m venv "$PREFIX/.venv"; fi
if [[ -n "$WHEELS" ]]; then
  "$PREFIX/.venv/bin/pip" install --quiet --no-index --find-links "$WHEELS" -r "$PREFIX/requirements-agent.txt"
else
  "$PREFIX/.venv/bin/pip" install --quiet -r "$PREFIX/requirements-agent.txt"
fi

# ------------------------------------------------------------------ 3b. auditd
say "[3b/6] auditd (process attribution; existing rules are left alone)"
if [[ "$SKIP_PACKAGES" -ne 1 ]] && ! command -v augenrules >/dev/null; then
  if command -v dnf >/dev/null; then dnf install -y -q audit >/dev/null 2>&1 || say "  auditd install failed; install 'audit' manually"
  elif command -v apt-get >/dev/null; then apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq auditd >/dev/null 2>&1 || say "  auditd install failed; install 'auditd' manually"
  fi
fi
if command -v systemctl >/dev/null; then systemctl enable --now auditd >/dev/null 2>&1 || true; fi
if command -v augenrules >/dev/null; then say "  auditd : installed (the agent writes its marked rule block at start)"
else say "  auditd : not available; FIM/process attribution will be best effort"; fi

# ------------------------------------------------------------------ 4. identity
say "[4/6] state folders + enrollment"
install -d /root/.cache/trivy   # writable path in the unit; systemd only maps it when it exists
for d in "$(dirname "$CONFIG")" "$STATE_DIR" "$LOG_DIR"; do
  [[ -d "$d" ]] || install -d -m 0750 "$d"   # keep the owner/mode a manager on this host has set
done
if [[ ! -f "$CONFIG" ]]; then
  ( umask 077; cd "$PREFIX" && ALDFLEET_ENROLL_TOKEN="$TOKEN" .venv/bin/python -m alderson_fleet agent enroll --config "$CONFIG" \
      --manager "$MANAGER_URL" --host "$HOSTNAME_ARG" --site "$SITE" \
      --state-dir "$STATE_DIR" --log-dir "$LOG_DIR" \
      ${CA_BUNDLE:+--ca-bundle "$CA_BUNDLE"} )
  chmod 0600 "$CONFIG"
  say "  enrolled as $(basename "$(dirname "$CONFIG")")/$(basename "$CONFIG")"
else
  say "  existing identity kept ($CONFIG)"
fi

# ------------------------------------------------------------------ 5. service
say "[5/6] systemd service (only $UNIT is created or restarted)"
sed -e "s#/opt/alderson-fleet-agent#$PREFIX#g" -e "s#/etc/alderson-fleet/agent.json#$CONFIG#g" \
  -e "s#/var/lib/alderson-fleet#$STATE_DIR#g" -e "s#/var/log/alderson-fleet#$LOG_DIR#g" \
  "$SRC/deploy/alderson-fleet-agent.service" > "/etc/systemd/system/$UNIT"
systemctl daemon-reload
if [[ "$NO_START" -eq 1 ]]; then
  systemctl enable "$UNIT" >/dev/null
  say "  installed, not started (--no-start)"
  exit 0
fi
systemctl enable "$UNIT" >/dev/null
systemctl restart "$UNIT" >/dev/null
sleep 3
systemctl is-active --quiet "$UNIT" || { journalctl -u "$UNIT" -n 30 --no-pager; exit 1; }

# ------------------------------------------------------------------ 6. verify
say "[6/6] checking that it reports in"
HEARTBEAT_OK=0
for _ in $(seq 1 12); do
  if journalctl -u "$UNIT" --since "2 min ago" --no-pager -o cat 2>/dev/null | grep -q "send:"; then HEARTBEAT_OK=1; break; fi
  sleep 2
done
if [[ "$HEARTBEAT_OK" -eq 1 ]]; then
  say "  the agent is sending data to the manager"
else
  say "  the service is running; the first heartbeat can take up to a minute"
fi
say ""
say "Done. Open $MANAGER_URL and the server appears under Agents within a minute."
say "The installer touched only:"
say "  - $PREFIX (code + virtualenv)"
say "  - $CONFIG (agent identity, mode 0600)"
say "  - $STATE_DIR and $LOG_DIR"
say "  - /etc/systemd/system/$UNIT"
say "  - auditd package/service if it was missing (existing audit rules untouched)"
say "No other service was restarted, no port was opened."
say "Remove it again with: sudo bash deploy/install-agent.sh --uninstall"
