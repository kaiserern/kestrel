-- Which read-only lookups an AI role asked for, so a person can check where its answer came from.
ALTER TABLE ai_steps ADD COLUMN IF NOT EXISTS queries jsonb NOT NULL DEFAULT '[]'::jsonb;
