-- One notification per incident: alerts are collected per source IP (or per server without one).
CREATE TABLE IF NOT EXISTS incidents (
    id          bigserial PRIMARY KEY,
    key         text NOT NULL,
    opened_at   timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    due_at      timestamptz,
    sent_at     timestamptz,
    level       integer NOT NULL DEFAULT 0,
    sent_level  integer NOT NULL DEFAULT 0,
    agents      text[] NOT NULL DEFAULT '{}',
    sent_agents text[] NOT NULL DEFAULT '{}',
    tries       integer NOT NULL DEFAULT 0,
    payload     jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS incidents_key_idx ON incidents (key, id DESC);
CREATE INDEX IF NOT EXISTS incidents_due_idx ON incidents (due_at) WHERE due_at IS NOT NULL;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_id bigint;
CREATE INDEX IF NOT EXISTS alerts_incident_idx ON alerts (incident_id) WHERE incident_id IS NOT NULL;

-- IP forensics: which IP was seen on which server, per day and log type.
CREATE TABLE IF NOT EXISTS ip_activity (
    ip        text NOT NULL,
    agent_id  text NOT NULL,
    day       date NOT NULL,
    category  text NOT NULL,
    hits      bigint NOT NULL,
    first_ts  timestamptz NOT NULL,
    last_ts   timestamptz NOT NULL,
    PRIMARY KEY (ip, agent_id, day, category)
);
CREATE INDEX IF NOT EXISTS ip_activity_day_idx ON ip_activity (day);
CREATE INDEX IF NOT EXISTS alerts_entity_idx ON alerts (entity_id, ts DESC);

-- Events stored before this migration are added in the background, newest first, starting at this id.
INSERT INTO meta(key, value) SELECT 'ip_backfill_next', coalesce(max(id), 0)::text FROM events
ON CONFLICT (key) DO NOTHING;
