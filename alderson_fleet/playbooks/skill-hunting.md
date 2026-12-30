# Hunting beyond the alerts

Write one testable idea: "If this address or account got in, we would also see ... on ...". Then look it up.

- Startup and scheduled jobs: /etc/cron*, /var/spool/cron, /etc/systemd/system (T1053.003, T1543.002).
- New local accounts or groups: useradd, /etc/passwd, /etc/shadow (T1136.001).
- New SSH keys: authorized_keys changes (T1098.004).
- Cleared or stopped logging: truncated logs, auditd or rsyslog stopped (T1070).
- Web shells: new script files in a web root followed by requests to them (T1505.003).
- Slow password guessing: one address with a few failures on many accounts or servers (T1110.003).
- Unusual outgoing connections from a server process (T1071).

Close each idea with one outcome: confirmed, suspicious, refuted, or cannot be answered because that data is not collected. No results is not proof of absence when the log source is missing.
