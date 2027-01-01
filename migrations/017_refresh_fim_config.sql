-- 017: ensure agents reload the realtime_paths split and relax full-scan interval to 900s.
UPDATE groups
SET config = jsonb_set(config, '{fim,interval_sec}', '900'::jsonb, true)
WHERE COALESCE((config->'fim'->>'interval_sec')::int, 900) < 900;

UPDATE agents SET config_rev = config_rev + 1 WHERE status = 'active';
