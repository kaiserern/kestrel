-- events becomes a table with one partition per UTC day, so old days are dropped at once
-- instead of deleted row by row. Existing rows stay where they are: the old table becomes the
-- partition events_until_YYYYMMDD (everything before that day). maintenance.ensure_partitions
-- adds the days; events_default takes whatever has no day of its own.
CREATE TABLE IF NOT EXISTS event_hours (
    hour     timestamptz NOT NULL,
    agent_id text NOT NULL,
    n        bigint NOT NULL,
    PRIMARY KEY (hour, agent_id)
);
INSERT INTO event_hours
SELECT date_trunc('hour', ts, 'UTC'), agent_id, count(*) FROM events
WHERE ts > now() - interval '2 days' GROUP BY 1, 2;

DO $$
DECLARE
    upto date := (now() AT TIME ZONE 'UTC')::date + 1;
    bound text := upto::text || ' 00:00:00+00';
    old text := 'events_until_' || to_char(upto, 'YYYYMMDD');
BEGIN
    EXECUTE format('ALTER TABLE events RENAME TO %I', old);
    EXECUTE format('CREATE TABLE events (LIKE %I INCLUDING DEFAULTS) PARTITION BY RANGE (ts)', old);
    ALTER SEQUENCE events_id_seq OWNED BY events.id;

    -- also the model for every new day: its indexes are copied
    CREATE TABLE events_default (LIKE events INCLUDING DEFAULTS);
    CREATE INDEX events_default_id_idx ON events_default(id);
    CREATE UNIQUE INDEX events_default_seq_uidx ON events_default(agent_id, seq) WHERE seq > 0;
    CREATE INDEX events_default_ts_idx ON events_default(ts DESC);
    CREATE INDEX events_default_agent_ts_idx ON events_default(agent_id, ts DESC);
    -- same conditions as in manager/correlation.py, or PostgreSQL does not use them
    CREATE INDEX events_default_auth_fail_idx ON events_default(agent_id, entity_id, ts)
        WHERE category = 'auth' AND raw ~* 'failed password|invalid user|authentication failure';
    CREATE INDEX events_default_http_4xx_idx ON events_default(agent_id, entity_id, ts)
        WHERE category = 'http' AND raw ~ '" 4[0-9][0-9] ';

    -- lines dated in the future by a wrong clock (before manager and agent corrected that)
    EXECUTE format('WITH late AS (DELETE FROM %I WHERE ts >= %L RETURNING *) '
                   'INSERT INTO events_default SELECT * FROM late', old, bound);
    DROP INDEX IF EXISTS events_category_ts_idx;
    EXECUTE format('ALTER TABLE events ATTACH PARTITION %I FOR VALUES FROM (MINVALUE) TO (%L)', old, bound);
    ALTER TABLE events ATTACH PARTITION events_default DEFAULT;
    -- the partitions already have these two, so nothing is built again
    CREATE INDEX events_all_ts_idx ON events(ts DESC);
    CREATE INDEX events_all_agent_ts_idx ON events(agent_id, ts DESC);
END $$;
