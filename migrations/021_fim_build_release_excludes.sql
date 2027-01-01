-- 021: exclude build/release caches across /home (including migrated-sg backups and Next.js releases).
UPDATE groups
SET config = jsonb_set(
        config, '{fim,exclude}',
        COALESCE(config->'fim'->'exclude', '[]'::jsonb) ||
        '["/home/**/.next", "/home/**/dist", "/home/**/build", "/home/**/coverage", "/home/**/out", "/home/**/.turbo", "/home/**/.parcel-cache", "/home/**/target", "/home/**/releases", "/home/**/.local/state/*/releases", "/home/**/.local/state/9router-orchestrator", "/home/**/migrated-sg/home/.local/state"]'::jsonb,
        true)
WHERE NOT COALESCE((config->'fim'->'exclude') ? '/home/**/.next', false);
UPDATE agents SET config_rev = config_rev + 1 WHERE status = 'active';
