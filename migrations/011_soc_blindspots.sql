-- 011_soc_blindspots.sql - process audit, availability, posture, IOC feeds and syslog support.
CREATE TABLE IF NOT EXISTS audit_events (
    id            bigserial PRIMARY KEY,
    agent_id      text NOT NULL,
    serial        bigint NOT NULL,
    ts            timestamptz NOT NULL,
    pid           integer,
    ppid          integer,
    auid          integer,
    uid           integer,
    euid          integer,
    ses           integer,
    user_name     text NOT NULL DEFAULT '',
    comm          text NOT NULL DEFAULT '',
    exe           text NOT NULL DEFAULT '',
    args          text NOT NULL DEFAULT '',
    cwd           text NOT NULL DEFAULT '',
    key           text NOT NULL DEFAULT '',
    parent_comm   text NOT NULL DEFAULT '',
    parent_exe    text NOT NULL DEFAULT '',
    syscall       text NOT NULL DEFAULT '',
    success       text NOT NULL DEFAULT '',
    path          text NOT NULL DEFAULT '',
    raw           jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (agent_id, serial)
);
CREATE INDEX IF NOT EXISTS audit_events_path_idx ON audit_events (agent_id, path, ts DESC);
CREATE INDEX IF NOT EXISTS audit_events_ts_idx ON audit_events (ts DESC);

CREATE TABLE IF NOT EXISTS source_health (
    agent_id      text NOT NULL,
    source        text NOT NULL,
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    alert_ts      timestamptz,
    PRIMARY KEY (agent_id, source)
);
CREATE INDEX IF NOT EXISTS source_health_seen_idx ON source_health (last_seen);

CREATE TABLE IF NOT EXISTS agent_health (
    agent_id      text PRIMARY KEY,
    offline_since timestamptz,
    alert_ts      timestamptz,
    online_since  timestamptz
);

CREATE TABLE IF NOT EXISTS host_posture (
    agent_id      text NOT NULL,
    kind          text NOT NULL,
    key           text NOT NULL,
    detail        jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    active        boolean NOT NULL DEFAULT true,
    PRIMARY KEY (agent_id, kind, key)
);
CREATE INDEX IF NOT EXISTS host_posture_active_idx ON host_posture (agent_id, active);

CREATE TABLE IF NOT EXISTS ioc_feed_state (
    id            integer PRIMARY KEY DEFAULT 1,
    last_run      timestamptz,
    last_ok       timestamptz,
    counts        jsonb NOT NULL DEFAULT '{}'::jsonb,
    error         text NOT NULL DEFAULT '',
    CHECK (id = 1)
);

-- Add the new default FIM, audit and posture sections to groups created before 0.27.
UPDATE groups
SET config = jsonb_set(
    config, '{fim,paths}',
    COALESCE(config->'fim'->'paths', '[]'::jsonb) ||
    '["/home/*/.ssh/authorized_keys", "/var/www", "/usr/share/nginx/html", "/etc/nginx", "/etc/apache2"]'::jsonb,
    true)
WHERE NOT COALESCE((config->'fim'->'paths') ? '/home/*/.ssh/authorized_keys', false);

UPDATE groups
SET config = jsonb_set(
    config, '{fim,exclude}',
    COALESCE(config->'fim'->'exclude', '[]'::jsonb) ||
    '["/var/www/**/node_modules", "/var/www/**/.git", "/var/www/**/vendor", "/var/www/**/cache", "/etc/nginx/ssl"]'::jsonb,
    true)
WHERE NOT COALESCE((config->'fim'->'exclude') ? '/var/www/**/node_modules', false);

UPDATE groups
SET config = jsonb_set(
    config, '{audit}',
    '{"enabled": true, "apply_rules": true, "execve": true, "fim_watch": true, "interval_sec": 5}'::jsonb,
    true)
WHERE NOT (config ? 'audit');

UPDATE groups
SET config = jsonb_set(
    config, '{posture}',
    '{"enabled": true, "interval_sec": 300}'::jsonb,
    true)
WHERE NOT (config ? 'posture');
