-- 020: exclude agent/IDE plugin/session caches under /home from FIM scanning.
UPDATE groups
SET config = jsonb_set(
        config, '{fim,exclude}',
        COALESCE(config->'fim'->'exclude', '[]'::jsonb) ||
        '["/home/**/.codex/.tmp", "/home/**/.codex/sessions", "/home/**/.codex/log", "/home/**/.codex/cache", "/home/**/.claude/projects", "/home/**/.claude/debug", "/home/**/.claude/todos", "/home/**/.cursor", "/home/**/.config/Code", "/home/**/.config/Code - Insiders", "/home/**/.hermes/browser", "/home/**/.local/share/code"]'::jsonb,
        true)
WHERE NOT COALESCE((config->'fim'->'exclude') ? '/home/**/.codex/.tmp', false);
UPDATE agents SET config_rev = config_rev + 1 WHERE status = 'active';
