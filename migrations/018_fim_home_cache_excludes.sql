-- 018: exclude large hermes cache/install trees from /home FIM and reload agents.
UPDATE groups
SET config = jsonb_set(
        config, '{fim,exclude}',
        COALESCE(config->'fim'->'exclude', '[]'::jsonb) ||
        '["/home/**/.hermes/cache", "/home/**/.hermes/installs", "/home/**/.hermes/logs", "/home/**/.bun", "/home/**/.gem", "/home/**/.nvm", "/home/**/.pyenv", "/home/**/.local/share/uv"]'::jsonb,
        true)
WHERE NOT COALESCE((config->'fim'->'exclude') ? '/home/**/.hermes/cache', false);
UPDATE agents SET config_rev = config_rev + 1 WHERE status = 'active';
