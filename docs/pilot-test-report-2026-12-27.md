# Pilot test report — 27 December 2026

Lab: one Ubuntu 24.04 VM running the manager (0.3.1), PostgreSQL, four scoring sidecar
workers (systemd `alderson-serve@8093..8097`) and the Wazuh-compatible API on :55000.
Two agents: `vm-office-svc` (daemon, group `lab`) and `vm-office-02` (group `default`,
driven with `agent once`). Every row below was executed against the live stack; numbers
are copied from the database, the HTTP responses or the service log.

## Results

| Area | Test | Result |
|---|---|---|
| Test suite | `pytest tests -q` | 63 passed |
| Telegram | `manager test-notify --channel all` | delivered, `{"sent":{"telegram":true}}` |
| E-mail | `test-notify --channel email` against a local SMTP sink | message captured with subject and body |
| Teams | webhook | not tested — no Teams webhook available in the lab |
| Enrollment | `enroll-token` + `agent enroll` for `vm-office-02` | agent active, `os_family=ubuntu 24.04`, config rev 2 |
| SCA | automatic policy pick on Ubuntu | `ubuntu24-cis-l1@1.0.0`, 59 checks, 35 pass / 24 fail, score 59 |
| FIM baseline | first full scan | 4,500 files, uploaded in one request |
| FIM realtime | create `/etc/cron.d/test-aldfleet` 15:35:05 | change recorded 15:35:07, alert 15:35:08 (`created`) |
| FIM realtime | delete the same file 15:36:35 | alert 15:36:40 (`deleted`) |
| FIM from account changes | `useradd` / `userdel` | alerts for `/etc/passwd-`, `/etc/group.lock`, `/etc/gshadow-` |
| Detection — SSH | 6 invalid-user SSH attempts from 127.0.0.1 | events `journald:ssh.service`, alert `SSH login attempt for unknown user` (MEDIUM) |
| Detection — sudo | `sudo useradd -m aldfleet-test2` | alert `root changed accounts or privileges with sudo` (HIGH) |
| Correlation | 5 failed + 1 accepted sshd line through `POST /v1/ingest` | alert `Brute force then successful login from 198.51.100.60` (HIGH) |
| Inventory | package inventory | 1,593 packages |
| Vulnerability | Trivy rootfs scan | 52,662 findings in 27 chunks, 2 agents |
| Vulnerability upload time | 27 chunks, before / after batching fix | 8 min 20 s → 24 s |
| Scheduler digest | schedule set from Settings page (16:06) | fired 16:17:23, audit `schedule.digest` `{"telegram": true}` |
| Scheduler guard | second digest the same day | skipped (once per day by `last_digest_day`) |
| Wazuh API :55000 | authenticate, `/agents`, `/agents/summary/status`, `/agents/summary/os`, `/agents/groups`, `/manager/info`, `/cluster/status`, `/cluster/nodes`, `/cluster/health`, `/agents/outdated` | 200 with live data (2 agents active, groups `default`+`lab`, master active + standby disconnected); no token → 401, wrong password → 401, unknown agent → 404 |
| Backup | `manager backup --keep 3` | 2,314,153 bytes, sha256 recorded, 181 TOC entries |
| Restore drill | `manager restore-drill` | all tables `match: true` (fim_baseline 4500, vulns 52662, inventory 3186, audit_log 252, users 1), 17 s |
| Active response | block 45.33.32.156 for 60 s from the host page | `response_actions` row `executed`, audit `response.block_ip`, `nft` set element `timeout 1m expires 42s`, element gone after TTL |
| Ingest throughput | 50 / 150 / 300 new events in one request | 1.83 s / 3.36 s / 8.92 s (~25–35 ms per event) |
| HA (earlier in the same session) | standby takes the scheduler lease, primary retakes | takeover 4.3 s, no double digest, retake 42.7 s |

## Bugs found and fixed

1. `journalctl --reverse=false` is rejected by journalctl (the flag takes no value), so the
   journald reader silently returned nothing on every host. Flag removed; a unit test now
   asserts no `--reverse` argument is passed.
2. `-u <unit>` misses identifier-only logs (`sudo`, `auditd`) and Ubuntu's `ssh.service`
   unit name. The reader now uses field matches (`_SYSTEMD_UNIT=` and `SYSLOG_IDENTIFIER=`)
   joined with `+`; default units cover `sshd.service`, `ssh.service`, `cron.service`,
   `chronyd.service`, `chrony`.
3. `parse_journal_entry` preferred `_SYSTEMD_UNIT`; sudo entries live in a `user@0.service`
   scope, so they were never decoded. `SYSLOG_IDENTIFIER` now wins.
4. Program detection did not map `ssh`, so events sourced `journald:ssh.service` skipped
   the sshd decoders. `ssh` added to the program list.
5. Reports inserted one row per finding (`fim_baseline`, `fim_changes`, `inventory`,
   `vulns`). A 52k-finding scan took 8 min 20 s and kept the API at 10–16 s latency
   (connection pool starvation). All four now use `executemany`; the same scan uploads in
   24 s and `/healthz` stays under 10 ms.
6. Scoring sidecar workers were throttled by `MemoryHigh=512M` while each holds
   430–500 MB of entity state; health checks took 9–15 s. Raised to `MemoryHigh=1G` /
   `MemoryMax=1536M` in the unit template and on the host; an orphaned worker process from
   an earlier manual start was killed and `alderson-serve@8097.service` enabled.
7. Product text still contained Indonesian strings (FIM alert title, two validation
   errors). Translated.
8. `test-notify --channel email` was rejected by argparse. `email` added to the choices.
9. The `default` group config in the database still pointed at an old e2e test path
   (`/tmp/alfleet-e2e/...`) and the `lab` group collected `/var/log/audit/audit.log`, which
   produced ~80 events/s and starved the manager. Defaults restored; the lab group now
   collects journald only.

## Open items

- Teams notification has no live test (no webhook in the lab).
- The RHEL 9 SCA policy (`rhel9-cis-l1`, 65 checks) is covered by unit tests on a fake
  rootfs only; no RHEL host was available.
- One 500-event batch hit the agent's client timeout once during a large upload and was
  retried successfully (`tries=1`). In the same run the report upload started ~100 s after
  the scan finished while the manager saw no request from that agent in the window — not
  explained yet, worth watching on a busy host.
- `collect.files` is empty on the lab group on purpose: on this VM `/var/log/audit/audit.log`
  alone emits more than the manager should ingest from one host. Per-host log file choices
  belong in the onboarding checklist.
