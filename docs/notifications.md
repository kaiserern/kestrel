# Notifications: Telegram, Microsoft Teams and e-mail

HostKestrel pushes two kinds of messages:

1. **Alerts** — one message per new alert whose severity is at or above `ALDFLEET_NOTIFY_MIN_SEVERITY` (default `HIGH`).
2. **Daily digest** — a plain summary of the last 24 hours, sent by the manager's own scheduler (Settings → Automation and alerts) or on demand with `alderson-fleet manager digest --send`.

All three channels are independent and optional. Configure one, several, or none. Delivery is best effort: a broken webhook or an unreachable SMTP server never blocks ingest, and the alert is always stored in the dashboard.

## What a message looks like

### Incident messages

By default alerts with the same source IP are one incident, with up to three kinds of message:

1. **New incident**: a conclusion as the title, what happened, how far the attack got
   (tried to get in, signed in, became root, made new access, data going out), a short
   timeline and what to do first. Buttons: open the incident, IP trail, log and details.
2. **Update**: only what changed, for example a new server or a new stage.
3. **Closed**: who closed it, how long after the first alert and what was done.

The stages come from plain rules over the stored logs, without AI. `sudo` and new accounts carry
no IP, so they are linked by server, account and time; a link that is not certain says "probably".
"Not seen" means no evidence in the logs, not that it did not happen. `/incidents/<id>` shows the
same facts with the raw log lines, and has the buttons to take, block, resolve or reopen.

An incident without a login attack has a simpler message, and a lone alert looks like this:

Every channel uses the same content model (server, category, target, time,
case, rule origin, description, evidence line, investigation prompts, link,
footer) and the same selected fields. Telegram renders it as HTML:

```
HIGH ALERT · web-gateway-01
SSH root login via password authentication - 203.0.113.45

Category · Sign-in activity
Target · 203.0.113.45
When · 29 Dec 2026, 16:55 UTC
Case · #12
Raised by · Wazuh CTI ruleset · T1021, T1078 · linux

WHAT HAPPENED
Detects a successful SSH login as root using password authentication...

EVIDENCE
sshd[1842]: Accepted password for root from 203.0.113.45 port 51422 ssh2

WHAT TO CHECK
1. Do you know the source address and the account?
2. Was there a successful sign-in from the same address?
3. If not expected: block the address, change the password and check for new accounts or SSH keys.

Open alert in HostKestrel
```

Microsoft Teams receives an Adaptive Card with the same fields: a monospace
`HOSTKESTREL · SECURITY ALERT` kicker, a severity-coloured `High alert`
label, the title, a FactSet (Server, Category, Target, When, Case, Raised by),
the `WHAT HAPPENED` section, an emphasis block with the monospace evidence line,
the numbered `WHAT TO CHECK` list, an optional footer, and one
`Open alert in HostKestrel` action button. E-mail carries the same title as
the subject and the same fields as plain text. The daily digest text is
unchanged and is the body of the digest e-mail.

Each message is written for a person making a decision: what happened, on
which server, what the target was, the exact log line, the first checks to run
and a deep link to the alert page. No raw JSON, no rule ids.

## Alert design and customization

**Settings → Alert design and preview** (admin only, under Automation and
alerts) controls what is pushed, not just the channel credentials:

- **Minimum severity** — `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. Saves in
  `meta.notify_min_severity`; overrides `ALDFLEET_NOTIFY_MIN_SEVERITY` without a
  restart. The dashboard still stores every alert below the threshold.
- **Categories** — tick **All categories** (default, includes future
  categories) or pick specific alert categories (`auth`, `fim`, `audit`,
  `vulnerability`, `http`, `kernel`, `docker`, `correlation`, ...). Category
  `file` and `integrity` are aliases for `fim`. At least one category is
  required when All categories is off; saved in `meta.notify_categories`.
- **Message fields** — ten independent checkboxes: Server, Category, Target,
  Time, Case number, Raised by (rule source, MITRE tags and product), What
  happened, Evidence line, What to check, and Alert link. Disabled fields are
  omitted from Telegram, Teams, e-mail and the preview.
- **Evidence length** — 160, 320, 600 or 900 characters (truncated with an
  ellipsis; stored as `notify_evidence_chars`; the full log remains on the alert
  detail page).
- **Footer note** — optional static text up to 240 characters (for example an
  on-call extension), appended to every channel as `notify_footer`.

The section includes a fixed sample alert and a live preview with **Telegram**
and **Microsoft Teams** tabs. Changing any field, category, evidence length or
footer refreshes both previews through `GET /settings/alert-preview` (JSON
fragment built by the same formatter used for delivery) before saving;
`GET /settings/alert-preview` returns the same JSON for automation. The preview
is never sent. **Save alert settings** stores the values in `meta` and logs
`notify.prefs.update`; **Save and send a test** saves first and then sends the
sample alert through configured channels (Telegram and Teams). If no dashboard
address is set, the preview uses `https://fleet.example.internal` as a link
placeholder and the page says so.

## From the dashboard (easiest)

**Settings → Automation and alerts** (admin only): paste the Telegram bot token and chat id, the Teams webhook URL, or both, then **Save and send a test**. No restart needed. Set the dashboard address too, so each message links to the alert. Message fields, minimum severity, category filters, evidence length and the footer note are configured directly below in **Alert design and preview**; the preview updates live as you change them.

Values saved here win over the environment variables below. They are stored in the `meta` table, so database backups contain them. An empty token or webhook field keeps the saved one; use **Turn off** to remove it.

## Telegram

1. Create a bot with **@BotFather** (`/newbot`) and copy the token.
2. Find the chat id: send a message to the bot (or add it to a group), then open
   `https://api.telegram.org/bot<TOKEN>/getUpdates` and read `message.chat.id`
   (group ids are negative, e.g. `-1001234567890`).
3. Put both values in a root-only file:

   ```bash
   sudo install -m 600 /dev/null /etc/alderson-fleet/telegram.env
   sudo tee /etc/alderson-fleet/telegram.env >/dev/null <<'EOF'
   TELEGRAM_BOT_TOKEN=123456789:AAExampleToken
   TELEGRAM_CHAT_ID=-1001234567890
   EOF
   ```
4. Add to `/etc/alderson-fleet/manager.env`:

   ```
   ALDFLEET_TELEGRAM_TOKEN_FILE=/etc/alderson-fleet/telegram.env
   ALDFLEET_DASHBOARD_URL=https://fleet.office.internal
   ```
5. `sudo systemctl restart alderson-fleet-manager`
6. Prove it:

   ```bash
   cd /opt/alderson-fleet
   set -a; . /etc/alderson-fleet/manager.env; set +a
   .venv/bin/python -m alderson_fleet manager test-notify --channel telegram
   # {"channel": "telegram", "sent": {"telegram": true, "teams": false}}
   ```

## Microsoft Teams

Teams Incoming Webhooks are created per channel:

1. In Teams, open the channel → **Workflows** (or **Connectors → Incoming Webhook** on older tenants) → create a workflow that posts to the channel when a webhook request is received → copy the webhook URL.
2. Add it to `/etc/alderson-fleet/manager.env`:

   ```
   ALDFLEET_TEAMS_WEBHOOK=https://your-tenant.webhook.office.com/webhookb2/...
   ```
3. `sudo systemctl restart alderson-fleet-manager`
4. Prove it: `alderson-fleet manager test-notify --channel teams`.

The payload is a standard Adaptive Card (`application/vnd.microsoft.card.adaptive`) wrapped in `{"type":"message","attachments":[...]}` — the format accepted by Incoming Webhooks and the Workflows "When a webhook request is received" trigger.

## E-mail (SMTP)

Add the SMTP settings to `/etc/alderson-fleet/manager.env` (keep the password in its own 0600 file and point `ALDFLEET_SMTP_PASSWORD_FILE` at it; `ALDFLEET_SMTP_PASSWORD` also works but its value then lives in the env file):

```
ALDFLEET_SMTP_HOST=smtp.office.internal
ALDFLEET_SMTP_PORT=587
ALDFLEET_SMTP_USER=fleet@office.internal
ALDFLEET_SMTP_PASSWORD_FILE=/etc/alderson-fleet/smtp-password
ALDFLEET_SMTP_FROM=fleet@office.internal        # defaults to ALDFLEET_SMTP_USER
ALDFLEET_SMTP_TO=security@office.internal,it-lead@office.internal
ALDFLEET_SMTP_STARTTLS=1                        # default 1 (port 587)
# ALDFLEET_SMTP_SSL=1                           # port 465 instead of STARTTLS
```

Then `sudo systemctl restart alderson-fleet-manager` and prove it:

```bash
alderson-fleet manager test-notify --channel email
# {"channel": "email", "sent": {"email": true}}
```

Alerts and the digest are sent to every recipient in `ALDFLEET_SMTP_TO`.

## Severity threshold

```
ALDFLEET_NOTIFY_MIN_SEVERITY=HIGH     # LOW | MEDIUM | HIGH | CRITICAL (default HIGH)
```

Alerts below the threshold are still stored and shown in the dashboard; they are simply not pushed to chat. Setting the threshold, category filter, message fields, evidence length or footer in **Settings → Alert design and preview** stores it in `meta` and overrides the environment default without a restart. Dedupe/cooldown (`cooldown_sec`, default 600 s) and the per-agent per-minute cap (`max_alerts_per_min`, default 60; CRITICAL alerts are exempt from the cap) apply before an alert row is created, so a burst of the same event does not flood the channel and one noisy host cannot suppress another host's alerts.

## Daily digest and scheduled retention

The manager runs its own scheduler (no cron or systemd timer needed). In **Settings → Automation and alerts** pick a time for the digest and for the retention clean-up, save, and the manager runs each job once per day on the server's clock (the loop checks every 30 s; the schedule lives in the database `meta` table). Environment defaults are `ALDFLEET_DIGEST_TIME` (08:00), `ALDFLEET_RETENTION_TIME` (03:00), `ALDFLEET_DIGEST_ENABLED` / `ALDFLEET_RETENTION_SCHEDULE` (on), and `ALDFLEET_SCHEDULER=0` disables the in-process scheduler. When several managers share one database, only the lease holder (`leader` on the Settings page) runs the jobs.

On demand:

```bash
alderson-fleet manager digest           # print only
alderson-fleet manager digest --send    # print + push to every configured channel
```

`Send digest now` in Settings → Automation and alerts does the same from the browser (audited as `digest.send`).

## Troubleshooting

| Symptom | Check |
|---|---|
| `test-notify` returns `false` for Telegram | token/chat id wrong, bot not in the chat, or the host cannot reach `api.telegram.org` |
| `test-notify` returns `false` for Teams | webhook URL revoked, workflow disabled, or outbound HTTPS blocked |
| messages arrive but the link is empty | set `ALDFLEET_DASHBOARD_URL` or the dashboard address in Automation and alerts |
| messages too noisy or missing fields | adjust minimum severity, categories or message fields in **Settings → Alert design and preview**; the live preview shows the exact result before saving |
| too many messages | raise the minimum severity in Alert design and preview (or `ALDFLEET_NOTIFY_MIN_SEVERITY`) or `cooldown_sec` |
| `test-notify` returns `false` for e-mail | SMTP host/port wrong, STARTTLS/SSL mismatch, wrong password file, or the relay refuses `ALDFLEET_SMTP_FROM` |
| digest not arriving | Settings → Automation and alerts: digest enabled, time passed on the server clock, a channel configured; on a multi-manager setup only the leader sends it (check `leader` on the Managers section) |


### Microsoft Teams environment fields

Settings → Automation exposes the same two names used in a Teams/flow environment: `TEAMS_WEBHOOK_URL` and `TEAMS_DEFAULT_CONVERSATION_ID`. The manager also reads `ALDFLEET_TEAMS_WEBHOOK` / `ALDFLEET_TEAMS_DEFAULT_CONVERSATION_ID` (and the un-prefixed `TEAMS_*` names) when starting. The conversation ID is optional for a standard incoming webhook; when present it is included as `conversationId` in the JSON payload so a gateway can route by conversation. The webhook URL remains a secret and is never rendered back. The in-app **Guide → Teams** section shows these steps.
