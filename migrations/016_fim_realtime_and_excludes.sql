-- 016: keep inotify realtime on critical trees; broad FIM trees use periodic scan and extra excludes.
UPDATE groups
SET config = jsonb_set(
        config, '{fim,realtime_paths}',
        '["/etc", "/usr/bin", "/usr/sbin", "/root/.ssh", "/var/spool/cron", "/home/*/.ssh/authorized_keys", "/var/www", "/usr/share/nginx/html", "/etc/nginx", "/etc/apache2"]'::jsonb
        || COALESCE(config->'fim'->'realtime_paths', '[]'::jsonb),
        true)
WHERE NOT COALESCE((config->'fim') ? 'realtime_paths', false);

UPDATE groups
SET config = jsonb_set(
        config, '{fim,exclude}',
        COALESCE(config->'fim'->'exclude', '[]'::jsonb) ||
        '["/home/**/.local/share/containers", "/home/**/.docker", "/home/**/.gradle", "/home/**/.m2", "/home/**/go/pkg/mod", "/home/**/.vscode*", "/opt/**/.next", "/opt/**/dist", "/opt/**/build", "/opt/**/coverage", "/opt/**/logs", "/opt/**/.docker", "/opt/**/.local/share/containers", "/opt/**/go/pkg/mod", "/usr/local/**/.next", "/usr/local/**/dist", "/usr/local/**/build"]'::jsonb,
        true)
WHERE NOT COALESCE((config->'fim'->'exclude') ? '/opt/**/.next', false);
