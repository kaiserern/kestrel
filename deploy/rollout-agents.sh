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
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hosts) HOSTS="$2"; shift 2;;
    --group) GROUP="$2"; shift 2;;
    --manager-url) MANAGER_URL="$2"; shift 2;;
    --ssh-user) SSH_USER="$2"; shift 2;;
    --batch) BATCH="$2"; shift 2;;
    --prefix) PREFIX="$2"; shift 2;;
    --apply) APPLY=1; shift;;
    -h|--help) sed -n '2,20p' "$0"; exit 0;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
[[ -n "$HOSTS" && -n "$MANAGER_URL" ]] || { echo "--hosts and --manager-url are required" >&2; exit 2; }
[[ -f "$HOSTS" ]] || { echo "hosts file not found: $HOSTS" >&2; exit 2; }

PY="${PREFIX}/.venv/bin/python"
[[ -x "$PY" ]] || PY="$(command -v python3)"

mapfile -t ALL < <(grep -vE '^\s*(#|$)' "$HOSTS" | awk '{print $1}')
echo "hosts: ${#ALL[@]}  group: ${GROUP}  batch: ${BATCH}  apply: ${APPLY}"

TARBALL="$(mktemp -t alderson-fleet-src.XXXXXX.tgz)"
trap 'rm -f "$TARBALL"' EXIT
if [[ "$APPLY" == "1" ]]; then
  tar -C "$REPO_DIR" --exclude=.venv --exclude=.git --exclude=__pycache__ --exclude=.env.local -czf "$TARBALL" .
  echo "source tarball: $(du -h "$TARBALL" | cut -f1)"
fi

sent=0
for host in "${ALL[@]}"; do
  if [[ "$APPLY" == "1" ]]; then
    token="$("$PY" -m alderson_fleet manager token --group "$GROUP" | sed -n 's/.*"token": "\([^"]*\)".*/\1/p')"
    [[ -n "$token" ]] || { echo "$host: could not create an enrollment token" >&2; exit 1; }
    echo "--- $host"
    scp -o BatchMode=yes -o ConnectTimeout=8 "$TARBALL" "${SSH_USER}@${host}:/tmp/alderson-fleet-src.tgz"
    ssh -o BatchMode=yes -o ConnectTimeout=8 "${SSH_USER}@${host}" \
      "mkdir -p /tmp/alderson-fleet-deploy && tar -C /tmp/alderson-fleet-deploy -xzf /tmp/alderson-fleet-src.tgz && \
       bash /tmp/alderson-fleet-deploy/deploy/install-agent.sh --manager-url '${MANAGER_URL}' \
            --enroll-token '${token}' --prefix '${PREFIX}' && rm -rf /tmp/alderson-fleet-deploy /tmp/alderson-fleet-src.tgz"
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
  echo "enrolled ${sent} hosts; check the fleet:"
  echo "  curl -s ${MANAGER_URL}/readyz | python3 -m json.tool | head -20"
else
  echo "dry run: nothing was changed. Re-run with --apply."
fi
