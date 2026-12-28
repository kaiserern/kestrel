#!/bin/sh
# Container entrypoint: apply migrations, make sure the admin user exists, run the manager.
set -eu

if [ -z "${ALDFLEET_PG_DSN:-}" ]; then
  echo "ALDFLEET_PG_DSN is not set" >&2
  exit 2
fi

# The database may still be starting even with depends_on/healthcheck; retry briefly.
i=0
until python - <<'PY' 2>/dev/null
import os, psycopg
with psycopg.connect(os.environ["ALDFLEET_PG_DSN"], connect_timeout=3) as c:
    c.execute("select 1")
PY
do
  i=$((i + 1))
  if [ "$i" -gt 30 ]; then echo "database not reachable at ALDFLEET_PG_DSN" >&2; exit 1; fi
  sleep 2
done

if [ -n "${ALDFLEET_ADMIN_PASSWORD:-}" ]; then
  python -m alderson_fleet manager create-admin --if-absent \
    --username "${ALDFLEET_ADMIN_USER:-admin}"   # password comes from the environment
fi

exec python -m alderson_fleet manager run --host 0.0.0.0 --port "${ALDFLEET_HTTP_PORT:-8100}"
