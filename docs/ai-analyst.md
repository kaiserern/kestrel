# Optional AI analyst (read-only)

The AI analyst is an optional helper on a case page. It reads the case's existing alerts and writes plain-language guidance for a person:
- a short summary (`Triage`),
- what the evidence shows (`Evidence`),
- questions and checks to verify next (`Investigation`),
- a draft report (`Reporting`).

It is off by default. Existing installs keep working exactly as before: no model calls, no AI buttons, no AI cards.

## Safety and privacy

- **Read-only.** The AI analyst has no tools, no shell, no MCP tools and no database credentials. It never blocks an IP, opens a firewall, runs a command or changes a server.
- **Manager builds the evidence packet.** Only up to 20 case alerts are sent, with title/description/evidence capped and passed through the existing secret redaction. Case notes are not sent.
- **Advisory text only.** Every finding links only to alert IDs that exist in the case. Entities, MITRE codes and timeline counts are calculated by the manager, not by the model.
- **Label.** The dashboard labels every result "AI-generated guidance — verify the evidence."
- Redaction does not anonymise IP addresses, hostnames, paths or usernames. Prefer a local model endpoint; choose an external endpoint deliberately.

## Enable in Settings

1. Put the endpoint settings in `/etc/alderson-fleet/manager.env` (0600), or `deploy/docker/.env` for the Docker install, never in the dashboard or database:
   - `ALDFLEET_AI_BASE_URL` — OpenAI-compatible base URL, e.g. `http://127.0.0.1:20128/v1`
   - `ALDFLEET_AI_MODEL` — model id
   - `ALDFLEET_AI_API_KEY` — optional; stays in the environment and is never rendered
   - `ALDFLEET_AI_TIMEOUT_SEC` — default 20
2. Restart the manager (Docker: `docker compose up -d manager`).
3. Open **Settings → AI analyst**. Turn on **Enable AI analyst** and pick a profile:
   - `core` — Triage, Evidence, Investigation, Reporting (4 AI passes)
   - `extended` — also Vulnerability, Compliance, Platform and CTI when the case has relevant data
4. Open an open case and press **Run AI analyst**. The run is queued, shown as `running`, then updates when finished.

When AI is off, the case page hides the AI section and the manager makes no network calls to a model.

## 13-role catalog

Only roles tagged `AI · core` or `AI · extended` call a model. `engine` roles are existing deterministic Alderson code; inactive roles are shown in Settings for clarity and do not run.

| Role | Kind |
|---|---|
| SOC Commander coordinator | engine / orchestrator, no model call |
| Tier 1 Triage | AI · core |
| Tier 2 Evidence | AI · core |
| Tier 3 Investigation | AI · core |
| SOC Reporting | AI · core |
| Vulnerability Manager | AI · extended |
| GRC Analyst | AI · extended |
| Platform Engineer | AI · extended |
| CTI Analyst | AI · extended |
| Detection Engineer | not in this release |
| IR Lead | folded into investigation checks; no action |
| Threat Hunter | not in this release |
| SecOps Verification | not in this release |

## Run records and failures

`ai_runs` stores one row per case run (`queued`, `running`, `ok`, `partial`, `error`) with model, latency, usage, entities, techniques and alert count. `ai_steps` stores one row per role with its own status, summary, findings, checks, report draft and error. Only one active run per case is allowed. A failed role is recorded; the page stays usable. An audit event `ai.run` records actor, case, profile, status and latency.

The draft report lives in `ai_steps.content`; it is never posted as a case note automatically. The AI section and run history are hidden when the feature is off.
