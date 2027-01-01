-- 015: migration 014 changed group configs; bump agents so they refresh config,
-- and stamp audit.network=true on groups created before the network rule existed.
UPDATE groups
SET config = jsonb_set(config, '{audit,network}', 'true'::jsonb, true)
WHERE NOT COALESCE((config->'audit') ? 'network', false);

UPDATE agents
SET config_rev = config_rev + 1
WHERE status = 'active';
