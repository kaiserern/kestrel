-- 005_ai_analyst.sql — optional read-only AI analyst runs and per-role steps.
-- Existing installs keep working unchanged; nothing here is server-changing.
CREATE TABLE IF NOT EXISTS ai_runs (
    id          bigserial PRIMARY KEY,
    ts          timestamptz NOT NULL DEFAULT now(),
    case_id     bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    profile     text NOT NULL DEFAULT 'core',
    status      text NOT NULL DEFAULT 'queued',
    model       text NOT NULL DEFAULT '',
    requested_by text NOT NULL DEFAULT '',
    started_at  timestamptz,
    finished_at timestamptz,
    latency_ms  integer NOT NULL DEFAULT 0,
    usage       jsonb NOT NULL DEFAULT '{}'::jsonb,
    summary     text NOT NULL DEFAULT '',
    entities    jsonb NOT NULL DEFAULT '[]'::jsonb,
    techniques  jsonb NOT NULL DEFAULT '[]'::jsonb,
    alert_count integer NOT NULL DEFAULT 0,
    error       text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ai_runs_case_idx ON ai_runs(case_id, ts DESC);
CREATE INDEX IF NOT EXISTS ai_runs_status_idx ON ai_runs(status);

CREATE TABLE IF NOT EXISTS ai_steps (
    id          bigserial PRIMARY KEY,
    run_id      bigint NOT NULL REFERENCES ai_runs(id) ON DELETE CASCADE,
    ts          timestamptz NOT NULL DEFAULT now(),
    role        text NOT NULL,
    status      text NOT NULL DEFAULT 'ok',
    model       text NOT NULL DEFAULT '',
    latency_ms  integer NOT NULL DEFAULT 0,
    usage       jsonb NOT NULL DEFAULT '{}'::jsonb,
    summary     text NOT NULL DEFAULT '',
    findings    jsonb NOT NULL DEFAULT '[]'::jsonb,
    checks      jsonb NOT NULL DEFAULT '[]'::jsonb,
    content     text NOT NULL DEFAULT '',
    error       text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ai_steps_run_idx ON ai_steps(run_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_runs_one_active_idx
    ON ai_runs(case_id) WHERE status IN ('queued', 'running');
