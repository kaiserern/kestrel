#!/bin/sh
# Container entrypoint for the LAB agent: enroll once with ALDFLEET_ENROLL_TOKEN, then run.
set -eu

CFG="${AGENT_CONFIG:-/config/agent.json}"
STATE="${AGENT_STATE_DIR:-/var/lib/alderson-fleet}"
LOGS="${AGENT_LOG_DIR:-/var/log/alderson-fleet}"

if [ ! -f "$CFG" ]; then
  if [ -z "${ALDFLEET_MANAGER_URL:-}" ] || [ -z "${ALDFLEET_ENROLL_TOKEN:-}" ]; then
    echo "first start needs ALDFLEET_MANAGER_URL and ALDFLEET_ENROLL_TOKEN (mint one in Settings -> Connect a server)" >&2
    exit 2
  fi
  set -- --config "$CFG" --manager "$ALDFLEET_MANAGER_URL" --token "$ALDFLEET_ENROLL_TOKEN" \
         --host "${AGENT_HOSTNAME:-$(hostname)}" --site "${ALDFLEET_SITE:-office}" \
         --state-dir "$STATE" --log-dir "$LOGS"
  if [ -n "${ALDFLEET_CA_BUNDLE:-}" ]; then set -- "$@" --ca-bundle "$ALDFLEET_CA_BUNDLE"; fi
  python -m alderson_fleet agent enroll "$@"
fi

exec python -m alderson_fleet agent run --config "$CFG"
