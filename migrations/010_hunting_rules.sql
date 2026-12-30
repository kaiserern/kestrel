-- 010_hunting_rules.sql - scheduled hunts (an AI run without a case) and rules made in the dashboard.
ALTER TABLE ai_runs ALTER COLUMN case_id DROP NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ai_runs_one_hunt_idx
    ON ai_runs((1)) WHERE case_id IS NULL AND status IN ('queued', 'running');

CREATE TABLE IF NOT EXISTS custom_rules (
    id           bigserial PRIMARY KEY,
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   text NOT NULL DEFAULT '',
    title        text NOT NULL,
    severity     text NOT NULL DEFAULT 'MEDIUM',
    category     text NOT NULL DEFAULT '',          -- empty: every log type
    words        text[] NOT NULL,                   -- all of them must be in the line, lower case
    exclude      text[] NOT NULL DEFAULT '{}',      -- none of them may be in the line
    status       text NOT NULL DEFAULT 'proposed',  -- proposed | enabled | disabled | rejected
    case_id      bigint REFERENCES cases(id) ON DELETE SET NULL,
    run_id       bigint REFERENCES ai_runs(id) ON DELETE SET NULL,
    decided_by   text NOT NULL DEFAULT '',
    decided_at   timestamptz,
    test_hits    bigint NOT NULL DEFAULT 0,
    test_hours   integer NOT NULL DEFAULT 0         -- 0: could not be measured in time
);
