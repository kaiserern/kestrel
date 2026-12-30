-- Proposals, approval, check and undo for actions on a server.
ALTER TABLE response_actions
    ADD COLUMN IF NOT EXISTS case_id bigint REFERENCES cases(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS run_id bigint,
    ADD COLUMN IF NOT EXISTS reason text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS decided_by text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS decided_at timestamptz,
    ADD COLUMN IF NOT EXISTS sent_at timestamptz,
    ADD COLUMN IF NOT EXISTS finished_at timestamptz;
CREATE INDEX IF NOT EXISTS response_actions_case ON response_actions(case_id) WHERE case_id IS NOT NULL;
