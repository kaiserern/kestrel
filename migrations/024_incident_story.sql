-- The incident page: what is known about the attack, who is on it and how it ended.
-- Whether an incident is open follows from the status of its alerts, so the two cannot disagree.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS facts jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS facts_at timestamptz;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS stage integer NOT NULL DEFAULT 0;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS sent_stage integer NOT NULL DEFAULT 0;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS likely boolean NOT NULL DEFAULT false;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS owner text NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS closed_by text NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS closed_at timestamptz;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS close_note text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS incidents_updated_idx ON incidents (updated_at);
