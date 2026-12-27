-- Multiple managers can share one PostgreSQL database (active/active behind a
-- load balancer). manager_nodes is the live registry shown on the Settings page
-- and in the Wazuh-compatible /cluster/nodes API. cluster_lease is a single-row
-- lease that elects exactly one manager to run the daily scheduler jobs.
CREATE TABLE IF NOT EXISTS manager_nodes (
    node_id      text PRIMARY KEY,
    hostname     text NOT NULL DEFAULT '',
    url          text NOT NULL DEFAULT '',
    version      text NOT NULL DEFAULT '',
    started_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    meta         jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS cluster_lease (
    name       text PRIMARY KEY,
    holder     text NOT NULL,
    expires_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
