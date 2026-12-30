# Optional AI analyst (read-only)

The AI analyst is an optional helper on a case page. It reads the case's existing alerts and writes plain-language guidance for a person:
- a short summary (`Triage`),
- what the evidence shows (`Evidence`),
- questions and checks to verify next (`Investigation`),
- a draft report (`Reporting`).

It is off by default. Existing installs keep working exactly as before: no model calls, no AI buttons, no AI cards.

## Safety and privacy

- **Read-only.** The AI analyst has no shell and no database credentials. It can ask the manager for eight fixed lookups (alerts, log lines, IP history, file changes, servers, CVEs, packages, failed compliance checks). It picks a lookup and filters; it never writes SQL. Each lookup runs in a read-only transaction with a 5-second limit and returns at most 20 redacted rows. A role gets 2 rounds of 3 lookups. The case page lists them under "What it looked up". It never blocks an IP, opens a firewall, runs a command or changes a server itself.
- **Proposals need a person.** In the extended profile the IR Lead can propose an action (block an address, stop a process, quarantine a file, disable a user, isolate the server). The manager drops a proposal when the target is not in the case's own alerts, is on the never-block list, or the group has `active_response` off. An administrator approves or turns it down on the case page; after 60 minutes it expires.
- **Manager builds the evidence packet.** Only up to 20 case alerts are sent, with title/description/evidence capped and passed through the existing secret redaction. Case notes are not sent.
- **Advisory text only.** Every finding links only to alert IDs that exist in the case. Entities, MITRE codes and timeline counts are calculated by the manager, not by the model.
- **Label.** The dashboard labels every result "AI-generated guidance — verify the evidence."
- Redaction does not anonymise IP addresses, hostnames, paths or usernames. Prefer a local model endpoint; choose an external endpoint deliberately.

## Enable in Settings

1. Open **Settings → AI analyst** as an administrator and fill in the model address (OpenAI-compatible, usually ending in `/v1`), the model name, the API key if it needs one, and the waiting time. **Save and test the connection** sends one tiny request. The key is stored in the manager database, so it is also in its backups; the page never shows it again, and changing the address removes it.

   The environment still works as a starting value (`/etc/alderson-fleet/manager.env`, or `deploy/docker/.env` for Docker; restart the manager after a change). What is saved in Settings wins:
   - `ALDFLEET_AI_BASE_URL` — OpenAI-compatible base URL, e.g. `http://127.0.0.1:20128/v1`
   - `ALDFLEET_AI_MODEL` — model id
   - `ALDFLEET_AI_API_KEY` — optional; never rendered
   - `ALDFLEET_AI_TIMEOUT_SEC` — default 60
2. Turn on **Enable AI analyst** and pick a profile:
   - `core` — Triage, Evidence, Investigation, Reporting (4 AI passes)
   - `extended` — also Threat Hunter, IR Lead and Detection Engineer, plus Vulnerability, Compliance, Platform and CTI when the case has relevant data
3. Open an open case and press **Run AI analyst**. The run is queued, shown as `running`, then updates when finished.

4. Optional: **Read new cases by itself** starts a run for new open cases with a High or Critical alert, Critical first, up to the number per hour you set (0 = off). It waits two minutes so the alerts of one attack are together, runs one case at a time, and pauses 15 minutes after a failed run.

5. Optional: **Daily hunt** (off by default) searches the logs of all servers once a day after 02:00 WIB, without a case. Findings go to the alert channels. **Hunt now** on the **Hunts and rules** page starts one by hand.
6. Optional: the price per million tokens, sent and received. The **Hunts and rules** page and the period report then show an estimated cost.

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
| Threat Hunter | AI · extended |
| IR Lead | AI · extended; writes a plan, starts nothing |
| Detection Engineer | AI · extended; proposes a rule, never enables it |
| SecOps Verification | engine; checks an approved action on the server and undoes it, no model call |

## Your own rules

A rule on the **Hunts and rules** page raises an alert when a log line contains all of its texts and none of the excluded ones. Capitals do not matter, and there are no patterns. The Detection Engineer role and analysts propose rules; each one is first counted against the last 24 hours of logs (or 1 hour when that takes too long). Only an administrator turns a rule on or off. At most 100 can be on. High is the highest severity a rule can have.

## Run records and failures

A hunt is an `ai_runs` row without a case; only one runs at a time.

`ai_runs` stores one row per case run (`queued`, `running`, `ok`, `partial`, `error`) with model, latency, usage, entities, techniques and alert count. `ai_steps` stores one row per role with its own status, summary, findings, checks, report draft and error. Only one active run per case is allowed. A failed role is recorded; the page stays usable. An audit event `ai.run` records actor, case, profile, status and latency.

The draft report lives in `ai_steps.content`; it is never posted as a case note automatically. The AI section and run history are hidden when the feature is off.
