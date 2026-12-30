# Investigating a Linux server

- Start with who signed in before the event, from where and with which method (password or key).
- Then what that account did: sudo, new accounts or groups, new keys in authorized_keys, cron entries, systemd units, files in web roots, /tmp and /dev/shm.
- Compare with normal: did the same account, address or command appear in earlier days?
- A package update explains many changed files in /usr at the same minute. Changes in /etc/sudoers, /etc/passwd, PAM or SSH files need a named person or ticket.
- Missing logs are also evidence: a gap, a stopped agent or a cleared log belongs in the answer.
- Separate what the log lines show from what you conclude, and say what is not recorded.
