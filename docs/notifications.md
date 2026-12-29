# Notifications: Telegram, Microsoft Teams and e-mail

Alderson Fleet pushes two kinds of messages:

1. **Alerts** — one message per new alert whose severity is at or above `ALDFLEET_NOTIFY_MIN_SEVERITY` (default `HIGH`).
2. **Daily digest** — a plain summary of the last 24 hours, sent by the manager's own scheduler (Settings → Automation and alerts) or on demand with `alderson-fleet manager digest --send`.

All three channels are independent and optional. Configure one, several, or none. Delivery is best effort: a broken webhook or an unreachable SMTP server never blocks ingest, and the alert is always stored in the dashboard.

## What a message looks like

Telegram (HTML):

```
High · File integrity: created /etc/cron.d/job

Server: vm-office-01
Category: File integrity
When: 27 Dec 2026, 08:40 UTC
Where: file:/etc/cron.d/job
Case: #7

Review in Alderson Fleet
```

Teams receives the same facts as an Adaptive Card (title, short line, fact set, description, evidence line, one button to the alert). E-mail carries the same title as the subject and the same lines in the body; the digest text is the body of the digest e-mail.

The message is written for a person: what happened, on which server, when, and a link. No raw JSON, no rule ids.

## From the dashboard (easiest)

**Settings → Automation and alerts** (admin only): paste the Telegram bot token and chat id, the Teams webhook URL, or both, then **Save and send a test**. No restart needed. Set the dashboard address too, so each message links to the alert.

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

Alerts below the threshold are still stored and shown in the dashboard; they are simply not pushed to chat. Dedupe/cooldown (`cooldown_sec`, default 600 s) and the per-agent per-minute cap (`max_alerts_per_min`, default 60; CRITICAL alerts are exempt from the cap) apply before an alert row is created, so a burst of the same event does not flood the channel and one noisy host cannot suppress another host's alerts.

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
| messages arrive but the link is empty | set `ALDFLEET_DASHBOARD_URL` to the address people actually open |
| too many messages | raise `ALDFLEET_NOTIFY_MIN_SEVERITY` or `cooldown_sec` |
| `test-notify` returns `false` for e-mail | SMTP host/port wrong, STARTTLS/SSL mismatch, wrong password file, or the relay refuses `ALDFLEET_SMTP_FROM` |
| digest not arriving | Settings → Automation and alerts: digest enabled, time passed on the server clock, a channel configured; on a multi-manager setup only the leader sends it (check `leader` on the Managers section) |
