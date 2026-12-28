#!/usr/bin/env bash
# Roll the agent out to a list of Linux hosts, one batch at a time.
#
# Run this ON THE MANAGER HOST (it needs the manager CLI, the database and the repo):
#
#   sudo bash deploy/rollout-agents.sh --hosts hosts.txt --group ubuntu24 \
#        --manager-url https://fleet.office.internal --ssh-user root --batch 25 --apply
#
# hosts.txt: one host name or IP per line, '#' comments allowed.
#
# Per host it: (1) creates a one-use enrollment token for the group, (2) copies the repo
# tarball over ssh, (3) runs deploy/install-agent.sh with that token, (4) waits for the
# agent to report. Tokens are single-use, so a host that fails after enrollment needs a
# new token — rerun the script for that host only.
#
# Without --apply it only prints what it would do (no token is created, nothing is copied).
set -euo pipefail

HOSTS=""; GROUP="default"; MANAGER_URL=""; SSH_USER="root"; BATCH=25; APPLY=0; PREFIX="/opt/alderson-fleet-agent"
MANAGER_PREFIX="/opt/alderson-fleet"; ENV_FILE="${ALDFLEET_ENV_FILE:-/etc/alderson-fleet/manager.env}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hosts) HOSTS="$2"; shift 2;;
    --group) GROUP="$2"; shift 2;;
    --manager-url) MANAGER_URL="$2"; shift 2;;
    --ssh-user) SSH_USER="$2"; shift 2;;
    --batch) BATCH="$2"; shift 2;;
    --prefix) PREFIX="$2"; shift 2;;
    --manager-prefix) MANAGER_PREFIX="$2"; shift 2;;
    --apply) APPLY=1; shift;;
    -h|--help) sed -n '2,20p' "$0"; exit 0;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
[[ -n "$HOSTS" && -n "$MANAGER_URL" ]] || { echo "--hosts and --manager-url are required" >&2; exit 2; }
[[ -f "$HOSTS" ]] || { echo "hosts file not found: $HOSTS" >&2; exit 2; }

PY="${MANAGER_PREFIX}/.venv/bin/python"
if [[ "$APPLY" == "1" ]]; then
  [[ -x "$PY" ]] || { echo "manager not found in $MANAGER_PREFIX (use --manager-prefix)" >&2; exit 2; }
  [[ -r "$ENV_FILE" ]] || { echo "cannot read $ENV_FILE (run as root)" >&2; exit 2; }
fi

mapfile -t ALL < <(grep -vE '^\s*(#|$)' "$HOSTS" | awk '{print $1}')
echo "hosts: ${#ALL[@]}  group: ${GROUP}  batch: ${BATCH}  apply: ${APPLY}"

TARBALL="$(mktemp -t alderson-fleet-src.XXXXXX.tgz)"
trap 'rm -f "$TARBALL"' EXIT
if [[ "$APPLY" == "1" ]]; then
  tar -C "$REPO_DIR" --exclude=.venv --exclude=.git --exclude=__pycache__ --exclude=.env.local --exclude=.env --exclude=deploy/docker/tls -czf "$TARBALL" .
  echo "source tarball: $(du -h "$TARBALL" | cut -f1)"
fi

sent=0
for host in "${ALL[@]}"; do
  if [[ "$APPLY" == "1" ]]; then
    token="$(cd "$MANAGER_PREFIX" && set -a && . "$ENV_FILE" && set +a && "$PY" -m alderson_fleet manager token --group "$GROUP" | sed -n 's/.*"token": "\([^"]*\)".*/\1/p')"
    [[ -n "$token" ]] || { echo "$host: could not create an enrollment token" >&2; exit 1; }
    echo "--- $host"
    # private temp dir on the host; the token goes over stdin, never on a command line
    tmp="$(ssh -o BatchMode=yes -o ConnectTimeout=8 "${SSH_USER}@${host}" 'mktemp -d')"
    scp -o BatchMode=yes -o ConnectTimeout=8 "$TARBALL" "${SSH_USER}@${host}:${tmp}/src.tgz"
    ssh -o BatchMode=yes -o ConnectTimeout=8 "${SSH_USER}@${host}" \
      "trap 'rm -rf ${tmp}' EXIT; read -r ALDFLEET_ENROLL_TOKEN; export ALDFLEET_ENROLL_TOKEN; \
       mkdir ${tmp}/src && tar -C ${tmp}/src -xzf ${tmp}/src.tgz && \
       bash ${tmp}/src/deploy/install-agent.sh --manager-url '${MANAGER_URL}' --prefix '${PREFIX}'" <<<"$token"
    sent=$((sent + 1))
  else
    echo "would: token($GROUP) -> scp tarball -> ssh ${SSH_USER}@${host} install-agent.sh --manager-url ${MANAGER_URL}"
  fi
  if (( sent > 0 && sent % BATCH == 0 )); then
    echo "batch of ${BATCH} done; waiting 60s before the next batch (avoids one enrollment burst)"
    sleep 60
  fi
done

if [[ "$APPLY" == "1" ]]; then
  echo "enrolled ${sent} hosts; check them under Agents: ${MANAGER_URL}/agents"
else
  echo "dry run: nothing was changed. Re-run with --apply."
fi
