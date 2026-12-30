# Wazuh-Autopilot inspiration and boundaries

Alderson Fleet takes selected **read-only** ideas from `alokemajumder/Wazuh-Autopilot` (commits `122375c1fadacfe6b74031c3559ee00270498e17`, release v3.3.2, and `6988654ff3f67927f0c7efa77c49c161e9126681`, MIT). This is a concept port into the existing Alderson manager/dashboard; it is not a code merge and does not run the Autopilot runtime.

## Taken as read-only concepts

- Command-center overview insights: **Top alert sources** and **Servers with the most alerts** (last 24 hours, SQL roll-ups on existing alerts).
- Case intelligence: deterministic entities, MITRE codes from `rule_tags`, alert timeline, and findings citing existing alert IDs.
- Playbooks: small Markdown checklists per alert category (`alderson_fleet/playbooks/`), including a generic fallback. They can guide a human even with AI off.
- Optional AI analyst role catalog: 13 SOC-role labels mapped honestly; only 4 core AI passes run by default, 7 extended passes run when chosen (four of them only when their data exists). Runtime is a bounded graph, not a free-form swarm.
- Read-only lookups the model can ask for, answered from Alderson's own database (`manager/ai_tools.py`), and five short Linux skills (`alderson_fleet/playbooks/skill-*.md`): linking alerts, forensics, hunting, response planning, detection rules.
- Run records: per-run and per-role model, status, latency, usage and error.

## Deliberately not ported

- Active response, block IP, firewall changes, quarantine, kill process, rollback.
- Policy engine, approvals, two-person rule, executor, verification agent.
- Strands `Swarm` dynamic handoffs, 13 autonomous agents, agent playground, MCP server.
- React Command Center or a second UI.
- Threat hunting schedules, detection-rule auto-deploy, auto-triage timers, external CTI lookups.
- Replacing deterministic detection, correlation, compliance or ML scoring with model agents.

## Behavioural statement

The AI analyst is advisory and read-only. It never runs a command or changes a server. Alert text is treated as untrusted, fenced inside `<alert_data>`, redacted before leaving the manager, and model output is bounded and citation-filtered. AI is off by default and can be disabled in Settings.
