# Notifications: Telegram and Microsoft Teams

Alderson Fleet pushes two kinds of messages:

1. **Alerts** — one message per new alert whose severity is at or above `ALDFLEET_NOTIFY_MIN_SEVERITY` (default `HIGH`).
2. **Daily digest** — a plain summary of the last 24 hours, sent when you run `alderson-fleet manager digest --send` (put it on a timer if you want it every morning).

Both channels are independent and optional. Configure one, both, or neither. Delivery is best effort: a broken webhook never blocks ingest, and the alert is always stored in the dashboard.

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

Teams receives the same facts as an Adaptive Card (title, short line, fact set, one button to the filtered alert list).

The message is written for a person: what happened, on which server, when, and a link. No raw JSON, no rule ids.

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

## Severity threshold

```
ALDFLEET_NOTIFY_MIN_SEVERITY=HIGH     # LOW | MEDIUM | HIGH | CRITICAL (default HIGH)
```

Alerts below the threshold are still stored and shown in the dashboard; they are simply not pushed to chat. Dedupe/cooldown (`cooldown_sec`, default 600 s) and the per-minute cap (`max_alerts_per_min`, default 8) apply before any message is sent, so a burst of the same event does not flood the channel.

## Daily digest

```bash
alderson-fleet manager digest           # print only
alderson-fleet manager digest --send    # print + push to every configured channel
```

Example timer (systemd):

```ini
# /etc/systemd/system/alderson-fleet-digest.service
[Unit]
Description=Alderson Fleet daily digest
[Service]
Type=oneshot
EnvironmentFile=/etc/alderson-fleet/manager.env
WorkingDirectory=/opt/alderson-fleet
ExecStart=/opt/alderson-fleet/.venv/bin/python -m alderson_fleet manager digest --send

# /etc/systemd/system/alderson-fleet-digest.timer
[Unit]
Description=Daily Alderson Fleet digest
[Timer]
OnCalendar=*-*-* 07:30:00
Persistent=true
[Install]
WantedBy=timers.target
```

## Troubleshooting

| Symptom | Check |
|---|---|
| `test-notify` returns `false` for Telegram | token/chat id wrong, bot not in the chat, or the host cannot reach `api.telegram.org` |
| `test-notify` returns `false` for Teams | webhook URL revoked, workflow disabled, or outbound HTTPS blocked |
| messages arrive but the link is empty | set `ALDFLEET_DASHBOARD_URL` to the address people actually open |
| too many messages | raise `ALDFLEET_NOTIFY_MIN_SEVERITY` or `cooldown_sec` |
| digest not arriving from the timer | `journalctl -u alderson-fleet-digest` and confirm the env file has the Telegram/Teams keys |
