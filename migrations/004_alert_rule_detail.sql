-- Rule detail shown on alert and case pages (Wazuh CTI level, source pack,
-- MITRE/tags and the product the rule belongs to).
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS rule_level   text NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS rule_source  text NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS rule_tags    text NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS rule_product text NOT NULL DEFAULT '';
