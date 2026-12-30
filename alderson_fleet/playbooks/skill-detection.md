# Improving detection rules

Propose only; a person tests and enables the rule.

- Say what behaviour the rule should catch and the MITRE technique, not only the exact string in this case.
- Name the log source and field it needs. If this server does not send that log, say so first.
- Write the rule as short Sigma YAML: title, logsource, detection, condition, level.
- List the normal activity that will also match, and the narrowest exclusion for it. Never exclude a whole server or category.
- Aim for fewer than five alerts a day. If this case is a repeated false alarm, propose tuning the existing rule instead of a new one.
