-- 014_network_and_fim.sql - process-level network telemetry and broader FIM scope.
CREATE TABLE IF NOT EXISTS network_events (
    id           bigserial PRIMARY KEY,
    agent_id     text NOT NULL,
    ts           timestamptz NOT NULL,
    pid          integer,
    ppid         integer,
    user_name    text NOT NULL DEFAULT '',
    comm         text NOT NULL DEFAULT '',
    exe          text NOT NULL DEFAULT '',
    action       text NOT NULL DEFAULT '',
    proto        text NOT NULL DEFAULT '',
    local_addr   text NOT NULL DEFAULT '',
    local_port   integer,
    remote_addr  text NOT NULL DEFAULT '',
    remote_port  integer,
    key          text NOT NULL DEFAULT '',
    raw          jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (agent_id, ts, pid, action, remote_addr, remote_port, local_port, comm)
);
CREATE INDEX IF NOT EXISTS network_events_ts_idx ON network_events (ts DESC);
CREATE INDEX IF NOT EXISTS network_events_agent_ts_idx ON network_events (agent_id, ts DESC);
CREATE INDEX IF NOT EXISTS network_events_remote_idx ON network_events (remote_addr, ts DESC) WHERE remote_addr <> '';

-- Broaden the default FIM scope with cache/build excludes so home/opt/srv scans stay bounded.
UPDATE groups
SET config = jsonb_set(
    config, '{fim,paths}',
    COALESCE(config->'fim'->'paths', '[]'::jsonb) ||
    '["/opt", "/usr/local", "/srv", "/home", "/var/backups"]'::jsonb,
    true)
WHERE NOT COALESCE((config->'fim'->'paths') ? '/opt', false);

UPDATE groups
SET config = jsonb_set(
    config, '{fim,exclude}',
    COALESCE(config->'fim'->'exclude', '[]'::jsonb) ||
    '["/home/**/node_modules", "/home/**/.git", "/home/**/.cache", "/home/**/.npm", "/home/**/.cargo", "/home/**/.rustup", "/home/**/.venv", "/home/**/venv", "/home/**/.local/share/pnpm", "/home/**/.local/share/Trash", "/opt/**/node_modules", "/opt/**/.git", "/opt/**/.venv", "/opt/**/venv", "/opt/**/target", "/opt/**/pnpm-store", "/opt/**/__pycache__", "/usr/local/**/node_modules", "/usr/local/**/.git", "/srv/**/node_modules", "/srv/**/.git"]'::jsonb,
    true)
WHERE NOT COALESCE((config->'fim'->'exclude') ? '/home/**/node_modules', false);
