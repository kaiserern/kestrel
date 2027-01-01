-- 019: only critical FIM trees are SHA-256 hashed on periodic scans; broad trees use metadata.
UPDATE groups
SET config = jsonb_set(
        config, '{fim,hash_paths}',
        '["/etc", "/usr/bin", "/usr/sbin", "/root/.ssh", "/var/spool/cron", "/home/*/.ssh/authorized_keys", "/var/www", "/usr/share/nginx/html", "/etc/nginx", "/etc/apache2"]'::jsonb,
        true)
WHERE NOT COALESCE((config->'fim') ? 'hash_paths', false);
UPDATE agents SET config_rev = config_rev + 1 WHERE status = 'active';
