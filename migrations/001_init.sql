-- Alderson Fleet initial schema (PostgreSQL 14+)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version     text PRIMARY KEY,
    applied_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS groups (
    name        text PRIMARY KEY,
    config      jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO groups(name) VALUES ('default') ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS agents (
    agent_id        text PRIMARY KEY,
    host            text NOT NULL,
    site            text NOT NULL DEFAULT '',
    group_name      text NOT NULL DEFAULT 'default' REFERENCES groups(name),
    os_family       text NOT NULL DEFAULT '',
    os_version      text NOT NULL DEFAULT '',
    agent_version   text NOT NULL DEFAULT '',
    secret_hash     text NOT NULL,
    status          text NOT NULL DEFAULT 'active',   -- active | revoked
    config_rev      integer NOT NULL DEFAULT 1,
    enrolled_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz,
    last_boot_at    timestamptz,
    heartbeat       timestamptz,
    tags            jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS agents_group_idx ON agents(group_name);
CREATE INDEX IF NOT EXISTS agents_seen_idx ON agents(last_seen_at DESC);

CREATE TABLE IF NOT EXISTS enroll_tokens (
    id          bigserial PRIMARY KEY,
    token_hash  text NOT NULL UNIQUE,
    group_name  text NOT NULL DEFAULT 'default',
    created_by  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    used_by     text
);

CREATE TABLE IF NOT EXISTS events (
    id               bigserial PRIMARY KEY,
    agent_id         text NOT NULL,
    ts               timestamptz NOT NULL,
    ingested_at      timestamptz NOT NULL DEFAULT now(),
    seq              bigint NOT NULL DEFAULT 0,
    source           text NOT NULL DEFAULT '',
    surface          text NOT NULL DEFAULT '',
    category         text NOT NULL DEFAULT 'service',
    entity_id        text NOT NULL DEFAULT '',
    tier             text NOT NULL DEFAULT 'allow',
    event_score      real,
    entity_score     real,
    syntax_hit       boolean NOT NULL DEFAULT false,
    syntax_evidence  text NOT NULL DEFAULT '',
    template_key     text NOT NULL DEFAULT '',
    raw              text NOT NULL DEFAULT '',
    alert_eligible   boolean NOT NULL DEFAULT false
);
CREATE UNIQUE INDEX IF NOT EXISTS events_agent_seq_uidx ON events(agent_id, seq) WHERE seq > 0;
CREATE INDEX IF NOT EXISTS events_ts_idx ON events(ts DESC);
CREATE INDEX IF NOT EXISTS events_agent_ts_idx ON events(agent_id, ts DESC);
CREATE INDEX IF NOT EXISTS events_category_ts_idx ON events(category, ts DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id                bigserial PRIMARY KEY,
    ts                timestamptz NOT NULL DEFAULT now(),
    agent_id          text NOT NULL,
    tier              text NOT NULL DEFAULT 'incident_page',
    severity          text NOT NULL DEFAULT 'HIGH',       -- LOW | MEDIUM | HIGH | CRITICAL
    category          text NOT NULL DEFAULT '',
    source            text NOT NULL DEFAULT '',
    surface           text NOT NULL DEFAULT '',
    entity_id         text NOT NULL DEFAULT '',
    template_key      text NOT NULL DEFAULT '',
    dedupe_key        text NOT NULL DEFAULT '',
    title             text NOT NULL DEFAULT '',
    description       text NOT NULL DEFAULT '',
    syntax_evidence   text NOT NULL DEFAULT '',
    event_score       real,
    entity_score      real,
    raw               text NOT NULL DEFAULT '',
    status            text NOT NULL DEFAULT 'new',        -- new | acked | snoozed | false_positive | resolved
    case_id           bigint,
    ack_at            timestamptz,
    ack_by            text,
    snooze_until      timestamptz,
    resolved_at       timestamptz,
    resolved_by       text,
    notes             text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS alerts_ts_idx ON alerts(ts DESC);
CREATE INDEX IF NOT EXISTS alerts_agent_ts_idx ON alerts(agent_id, ts DESC);
CREATE INDEX IF NOT EXISTS alerts_status_idx ON alerts(status, ts DESC);
CREATE INDEX IF NOT EXISTS alerts_case_idx ON alerts(case_id);

CREATE TABLE IF NOT EXISTS alert_state (
    dedupe_key     text PRIMARY KEY,
    last_alert_ts  timestamptz NOT NULL DEFAULT now(),
    suppressed     integer NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cases (
    id           bigserial PRIMARY KEY,
    ts           timestamptz NOT NULL DEFAULT now(),
    title        text NOT NULL,
    severity     text NOT NULL DEFAULT 'HIGH',
    status       text NOT NULL DEFAULT 'open',       -- open | resolved
    agent_id     text,
    alert_count  integer NOT NULL DEFAULT 0,
    assigned_to  text,
    notes        text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    resolved_at  timestamptz,
    resolved_by  text
);
CREATE INDEX IF NOT EXISTS cases_status_idx ON cases(status, ts DESC);

CREATE TABLE IF NOT EXISTS case_alerts (
    case_id   bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    alert_id  bigint NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    PRIMARY KEY (case_id, alert_id)
);

CREATE TABLE IF NOT EXISTS case_notes (
    id        bigserial PRIMARY KEY,
    case_id   bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    ts        timestamptz NOT NULL DEFAULT now(),
    author    text NOT NULL DEFAULT '',
    note      text NOT NULL
);

CREATE TABLE IF NOT EXISTS sca_scans (
    id               bigserial PRIMARY KEY,
    agent_id         text NOT NULL,
    policy_id        text NOT NULL,
    policy_version   text NOT NULL,
    started_at       timestamptz,
    finished_at      timestamptz NOT NULL DEFAULT now(),
    score            integer NOT NULL DEFAULT 0,
    total            integer NOT NULL DEFAULT 0,
    passed           integer NOT NULL DEFAULT 0,
    failed           integer NOT NULL DEFAULT 0,
    not_applicable   integer NOT NULL DEFAULT 0,
    passed_soft      integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sca_scans_agent_idx ON sca_scans(agent_id, finished_at DESC);
CREATE INDEX IF NOT EXISTS sca_scans_policy_idx ON sca_scans(policy_id, finished_at DESC);

CREATE TABLE IF NOT EXISTS sca_results (
    id              bigserial PRIMARY KEY,
    scan_id         bigint NOT NULL REFERENCES sca_scans(id) ON DELETE CASCADE,
    agent_id        text NOT NULL,
    policy_id       text NOT NULL,
    policy_version  text NOT NULL,
    check_id        text NOT NULL,
    title           text NOT NULL DEFAULT '',
    result          text NOT NULL,                  -- pass | fail | not_applicable
    severity        text NOT NULL DEFAULT 'medium',
    compliance      jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence        text NOT NULL DEFAULT '',
    remediation     text NOT NULL DEFAULT '',
    checked_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_id, check_id)
);

CREATE TABLE IF NOT EXISTS sca_policies (
    policy_id   text NOT NULL,
    version     text NOT NULL,
    os_family   text NOT NULL DEFAULT 'rhel',
    title       text NOT NULL DEFAULT '',
    sha256      text NOT NULL DEFAULT '',
    checks      integer NOT NULL DEFAULT 0,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (policy_id, version)
);

CREATE TABLE IF NOT EXISTS fim_baseline (
    agent_id    text NOT NULL,
    path        text NOT NULL,
    sha256      text NOT NULL DEFAULT '',
    size        bigint NOT NULL DEFAULT 0,
    mode        text NOT NULL DEFAULT '',
    uid         integer,
    gid         integer,
    mtime       timestamptz,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, path)
);

CREATE TABLE IF NOT EXISTS fim_changes (
    id              bigserial PRIMARY KEY,
    ts              timestamptz NOT NULL DEFAULT now(),
    received_at     timestamptz NOT NULL DEFAULT now(),
    agent_id        text NOT NULL,
    path            text NOT NULL,
    change          text NOT NULL,                 -- created | modified | deleted | permission
    sha256          text NOT NULL DEFAULT '',
    old_sha256      text NOT NULL DEFAULT '',
    size            bigint NOT NULL DEFAULT 0,
    mode            text NOT NULL DEFAULT '',
    detail          jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS fim_changes_agent_ts_idx ON fim_changes(agent_id, ts DESC);
CREATE INDEX IF NOT EXISTS fim_changes_ts_idx ON fim_changes(ts DESC);

CREATE TABLE IF NOT EXISTS inventory (
    agent_id       text NOT NULL,
    name           text NOT NULL,
    version        text NOT NULL DEFAULT '',
    arch           text NOT NULL DEFAULT '',
    source         text NOT NULL DEFAULT '',
    collected_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, name, arch, source)
);

CREATE TABLE IF NOT EXISTS vuln_scans (
    id            bigserial PRIMARY KEY,
    agent_id      text NOT NULL,
    started_at    timestamptz,
    finished_at   timestamptz NOT NULL DEFAULT now(),
    scanner       text NOT NULL DEFAULT 'trivy',
    scanner_ver   text NOT NULL DEFAULT '',
    findings      integer NOT NULL DEFAULT 0,
    critical      integer NOT NULL DEFAULT 0,
    high          integer NOT NULL DEFAULT 0,
    medium        integer NOT NULL DEFAULT 0,
    low           integer NOT NULL DEFAULT 0,
    error         text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vulns (
    id                bigserial PRIMARY KEY,
    agent_id          text NOT NULL,
    cve_id            text NOT NULL,
    package           text NOT NULL,
    installed_version text NOT NULL DEFAULT '',
    fixed_version     text NOT NULL DEFAULT '',
    severity          text NOT NULL DEFAULT 'UNKNOWN',
    cvss              real,
    title             text NOT NULL DEFAULT '',
    scanner           text NOT NULL DEFAULT 'trivy',
    detected_at       timestamptz NOT NULL DEFAULT now(),
    last_seen_at      timestamptz NOT NULL DEFAULT now(),
    resolved_at       timestamptz,
    UNIQUE (agent_id, cve_id, package)
);
CREATE INDEX IF NOT EXISTS vulns_agent_idx ON vulns(agent_id, severity);

CREATE TABLE IF NOT EXISTS agent_tasks (
    id            bigserial PRIMARY KEY,
    agent_id      text NOT NULL,
    type          text NOT NULL,                   -- sca_scan | fim_scan | vuln_scan | active_response
    payload       jsonb NOT NULL DEFAULT '{}'::jsonb,
    status        text NOT NULL DEFAULT 'pending', -- pending | delivered | done | failed | expired
    created_by    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    delivered_at  timestamptz,
    finished_at   timestamptz,
    result        jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS agent_tasks_agent_idx ON agent_tasks(agent_id, status);

CREATE TABLE IF NOT EXISTS response_actions (
    id          bigserial PRIMARY KEY,
    ts          timestamptz NOT NULL DEFAULT now(),
    agent_id    text,
    alert_id    bigint,
    action      text NOT NULL,
    target      text NOT NULL DEFAULT '',
    ttl_sec     integer NOT NULL DEFAULT 300,
    actor       text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'executed',
    detail      text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS users (
    id             bigserial PRIMARY KEY,
    username       text NOT NULL UNIQUE,
    password_hash  text NOT NULL,
    role           text NOT NULL DEFAULT 'viewer',  -- viewer | analyst | admin
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_login_at  timestamptz,
    disabled       boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash   text PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ip           text NOT NULL DEFAULT '',
    user_agent   text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id         bigserial PRIMARY KEY,
    ts         timestamptz NOT NULL DEFAULT now(),
    actor      text NOT NULL DEFAULT '',
    actor_ip   text NOT NULL DEFAULT '',
    action     text NOT NULL,
    object     text NOT NULL DEFAULT '',
    detail     jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS audit_log_ts_idx ON audit_log(ts DESC);

CREATE TABLE IF NOT EXISTS settings (
    key    text PRIMARY KEY,
    value  jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS meta (
    key    text PRIMARY KEY,
    value  text NOT NULL
);
