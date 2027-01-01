-- 022: migrated-sg is a full duplicate home snapshot; exclude it from /home FIM scans.
UPDATE groups
SET config = jsonb_set(
        config, '{fim,exclude}',
        COALESCE(config->'fim'->'exclude', '[]'::jsonb) || '["/home/**/migrated-sg"]'::jsonb,
        true)
WHERE NOT COALESCE((config->'fim'->'exclude') ? '/home/**/migrated-sg', false);
UPDATE agents SET config_rev = config_rev + 1 WHERE status = 'active';
