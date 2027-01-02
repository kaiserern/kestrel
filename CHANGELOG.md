# Changelog

All notable changes to Kestrel (formerly Alderson Fleet), newest first. The dashboard Changelog page reads this file.

## [0.34.0] - 2027-01-02
**Summary:** Attacks that were missed in a RHEL 9 test round now raise an alert, and false alerts no longer push out real ones.
- **New installs read all logs again.** The default group of a new database had only the audit and posture settings, so its agents did not read the journal or `/var/log` and watched only `/etc`. Missing sections are filled in when the manager starts, and the agents fetch them by themselves.
- File monitoring follows folders that appear later, such as the `.ssh` folder of a new user, and changed group settings, without an agent restart. A mass rename of more than 1,000 files is no longer split so that it goes unseen.
- Stopping or killing auditd raises an alert; a normal shutdown does not.
- Lines from auditd, or from the kernel while auditd is down, no longer go to the model. It rated ordinary sessions and services HIGH (937 alerts in one test round). Rules, known-bad indicators and correlation still check every line.
- Alerts from the model have their own limit per minute, so they cannot use up the room of rules, file changes and known-bad matches.
- New alerts from audit records: reverse shells from scripts, a download piped into a shell, a web server or database that starts a shell, programs run from memory or temporary folders, reads of password hashes and private keys, kernel modules changed by hand, control of another process, wiped logs, clock changes and service files written outside a package.
- New alerts for port scans, a shell that connects out, password guessing over SSH and many files renamed at once.
- New alerts for `setcap`, faked file times, `nsenter` into the host and a trimmed journal. Rules for stopping auditd with `service` and deleting the history file were added.
- The agent loads its audit rules again when somebody removes them.
- The agent installs on Python 3.9 (RHEL 9) again. AlmaLinux, Rocky, CentOS and Oracle Linux use the RHEL configuration checks.
- An enrollment token for a group that does not exist is refused with a clear message.

## [0.33.3] - 2027-01-02
**Summary:** The model workers should need less memory on servers that run many commands.
- The lines auditd writes for each command (`SYSCALL`, `EXECVE`, `PATH`, `CWD`, `PROCTITLE`, `SOCKADDR`) no longer go to the model, so the model alone no longer raises alerts for them. Each command took a new place in its memory. Rules, known-bad indicators and correlation still check every line, and sign-in and account records still go to the model.
- The manager sends log lines to the model 32 at a time, so one large batch no longer makes a worker grow for good.

## [0.33.2] - 2027-01-02
**Summary:** Far fewer alerts from routine commands, and audit alerts say what ran.
- The model no longer raises an alert by itself for a command recorded by auditd, such as the `runc` calls Docker makes all day. Rules, known-bad indicators, attack patterns and correlation still check every command.
- Audit alerts have a readable title, such as `Command run: sh -c ...`, instead of a piece of the raw log line.

## [0.33.1] - 2027-01-02
**Summary:** The Teams card is readable again: shorter, and one fact per line.
- The five attack stages and the facts are lines instead of narrow columns, and stages that were not seen share one line.
- The time has its own line under the title, and the card uses the full width of the channel.
- The timeline moved behind "Show log and details", next to the log. The preview in Settings shows the same layout.

## [0.33.0] - 2027-01-02
**Summary:** The agent and the rules now cover service crashes, containers, databases, mail, DNS, VPN and root commands that were missed before.
- Root commands: auditd writes arguments in quotes or hex, so most command rules never matched them. They are now decoded first, and the alert shows the readable command.
- Program names: the name from journald is used. RHEL names such as `httpd`, `crond` and `sshd-session` reach the right rules.
- Services: alerts when a service crashes, keeps restarting, or is enabled but no longer running. Stopping logging, firewall or SSH services is HIGH.
- Server health: disk and filesystem errors, full disks and out-of-memory kills.
- Containers: the agent reads Docker and Podman events (crash, out of memory, delete; on Docker also a shell opened inside a container) and Podman container logs.
- New login and attack rules: PostgreSQL, MySQL/MariaDB, MongoDB, Redis, Postfix, Dovecot, vsftpd, Samba, BIND, OpenVPN, fail2ban and PAM.
- Logs outside `/var/log` are followed when a running program has them open (at most 200 files). Set `collect.open_logs` to `false` to turn this off.
- HAProxy, Docker and Apache rules from the Wazuh ruleset get the fields they need to match.
- Not covered: log formats no decoder knows, files a program opens only for each write, and shell built-ins typed in an interactive shell.

## [0.32.0] - 2027-01-02
**Summary:** Alerts are grouped into incidents that say what happened, how far it got and what to do.
- New incident page: a conclusion as the title, five attack stages, a timeline per server with the raw log lines, why it matters and what to do now. Block the IP on every server it reached, take, resolve or reopen in one click.
- The alert list shows one row per incident, with tabs for what needs a look, what is being handled and what is finished, and a time filter. Logs and the report export are folded.
- Teams, Telegram and e-mail: a new incident, a short update with only what changed, and a closing message.
- `sudo` and new accounts after a suspicious sign-in are linked to it by server, account and time. Links that are not certain say so.
- Alerts from before this version stay in the list as their own rows.

## [0.31.2] - 2027-01-02
**Summary:** Fixes the agent not starting on RHEL with SELinux.
- Agent: the service stopped with `status=226/NAMESPACE` because SELinux does not let systemd mount `/etc/audit`. The service may now write to `/etc` as a whole. Run `deploy/install-agent.sh` again on affected servers; the identity is kept.

## [0.31.1] - 2027-01-02
**Summary:** The repository is now `kaiserern/kestrel`, and the remaining old names in the docs are gone.
- Clone commands in the docs, the installer and the dashboard use the new address. The old GitHub address redirects, so `git pull` on existing servers keeps working.
- Exported files start with `kestrel-` instead of `alderson-fleet-`.
- README names the licence of the bundled Wazuh ruleset (GPLv2).

## [0.31.0] - 2027-01-02
**Summary:** New name and logo: the tool and agent are now Kestrel, the manager and dashboard are HostKestrel.
- Dashboard, sign-in page, Telegram, Teams, e-mail and reports show the new name. E-mail subjects now start with `[HostKestrel]`, so update any mailbox filter on the old name.
- New kestrel logo in the sidebar and on the sign-in page, and a browser tab icon. Layout, colours and fonts are unchanged.
- Package, service, folder and `ALDFLEET_` setting names are unchanged, so agents do not need to be reinstalled.

## [0.30.17] - 2027-01-02
**Summary:** Audit records are complete and kept for a year, fewer false alerts, and the IoC feed, syslog and Rust detection work in Docker.
- Audit: log rotation, a manager outage and a half-written line no longer lose records; user ids, encoded names and relative paths are read correctly.
- Audit: a reboot no longer overwrites older records with the same serial number (migration 023). Parsed audit and connection records are kept 365 days by default, was 30.
- Audit: kernel watches only on system and web paths, and connection rules only for IPv4/IPv6, so busy hosts log far less.
- File integrity: a change with a restored timestamp is noticed. Ordinary files in `/home` no longer alert; SSH keys, shell profiles and autostart files still do. Programs in `/opt`, `/srv` and `/usr/local` alert as MEDIUM or higher.
- File integrity: the alert names who changed the file also when the scan finds it later or the audit record arrives after the alert.
- Silent log source: now MEDIUM, learns how often a source normally writes, skips offline agents and covers syslog devices.
- New ports: only listening IPv6 sockets count, with readable addresses. Restarted services and an incomplete report no longer alert as new.
- Threat feed: works without `ALDFLEET_IOC_FILE`, reads URLhaus CSV, skips shared sites such as GitHub, and waits an hour after a failed download.
- Syslog: more than 1,000 lines per request are no longer cut off. `docs/install.md` shows how to add firewall and switch logs.
- Docker: the image contains `alderson-detect`, and audit, IoC, syslog and silence settings can be set in `.env`.
- MITRE page: disabled rules no longer count as coverage, and the page no longer loads every alert.
- Agent: starts on hosts without `/etc/audit`; uninstall also removes the audit rules.

## [0.30.16] - 2027-01-01
**Summary:** Only FIM baseline/changes jump the outbox queue; ordinary events/audit/network keep FIFO so event ingestion cannot starve.
- `Spool.due(prioritize=True)` now orders only `fim_baseline`/`fim_changes` first, then all other kinds by id.
- Network report drops rows with empty protocol/address (non-inet sockets).

## [0.30.15] - 2027-01-01
**Summary:** Trim audit raw event pipeline to security-relevant record types and prioritize FIM baseline delivery.
- `AUDIT_RAW_KEEP_TYPES` keeps SYSCALL/EXECVE/account/service/AVC events; drops PATH, CWD, PROCTITLE, BPRM_FCAPS noise from generic events.
- `Spool.due` orders `fim_baseline`/`fim_changes` before audit/network and `events` last, so baseline sync is not stuck behind log backlogs.

## [0.30.14] - 2027-01-01
**Summary:** On FIM scope changes, rebuild the local baseline from the current scan instead of reconciling every stale row.
- `full_scan` clears/repopulates the local baseline when paths/excludes change, avoiding O(stale_files × exclude_patterns) cleanup and keeping scope changes out of deletion alerts.

## [0.30.13] - 2027-01-01
**Summary:** Memoize directory-exclusion checks during FIM scope reconciliation; repeated ancestor prefixes no longer cost 70 fnmatch checks per row.
- `in_scope(..., excl_cache=...)` caches exclusion results per path/ancestor; `full_scan` shares one cache for stale-baseline cleanup.

## [0.30.12] - 2027-01-01
**Summary:** Cache wildcard path expansion during FIM scope reconciliation so large stale baselines delete quickly.
- `in_scope` accepts a precomputed `expanded` glob map; `full_scan` computes once per scan instead of calling `glob.glob` per baseline row.

## [0.30.11] - 2027-01-01
**Summary:** Exclude the `/home/**/migrated-sg` duplicate home snapshot from FIM; it is a copy of another host's home and dominates full-scan time.
- Migration 022 appends `/home/**/migrated-sg`, agents reload config.

## [0.30.10] - 2027-01-01
**Summary:** Do not queue raw audit records for network syscalls into the generic event pipeline.
- `AuditCollector.poll_with_raw` drops raw lines for serials reported as structured network events (`alderson_net` connect/bind/listen); they still populate `network_events`, but no longer swamp `events` and detection workers.

## [0.30.9] - 2027-01-01
**Summary:** FIM skips migrated-sg/Next.js release trees, and journald readers ignore the agent/manager's own unit logs.
- Migration 021 adds `/home/**/.next`, `dist`, `build`, `coverage`, `releases`, `9router-orchestrator`, `migrated-sg/home/.local/state` excludes.
- `parse_journal_entry` drops `alderson-fleet-agent.service` and `alderson-fleet-manager.service` entries, eliminating the manager-log → event → ingest feedback loop.

## [0.30.8] - 2027-01-01
**Summary:** Exclude Codex/Claude/Cursor/VS Code plugin and session caches under /home from FIM; they contain tens of thousands of ephemeral plugin files.
- Migration 020 appends `/home/**/.codex/.tmp`, `.codex/sessions`, `.codex/log`, `.codex/cache`, `.claude/projects`, `.claude/debug`, `.cursor`, `.config/Code*` and related caches; agents reload config.

## [0.30.7] - 2027-01-01
**Summary:** Critical FIM trees are hashed; broad `/opt` `/usr/local` `/srv` `/home` `/var/backups` trees use metadata (mtime/size/mode) on periodic scans.
- `fim.hash_paths` (migration 019) limits SHA-256 to `/etc`, system binaries, cron/SSH keys, web roots and nginx/apache; inotify still hashes changed critical files.
- `_diff` compares metadata when either side has no SHA; broad-tree baseline populates without reading every file.

## [0.30.6] - 2027-01-01
**Summary:** Batch FIM baseline writes so broad first scans do not block the agent spool.
- `Spool.fim_upsert_many`/`fim_delete_many` and batched full_scan upserts/deletes (500/1000 rows per transaction).

## [0.30.5] - 2027-01-01
**Summary:** Trim network telemetry noise and exclude Hermes cache/install trees from home FIM.
- `network_events` skips AF_UNIX sockets and loopback-only connects; keeps external IPv4/IPv6 connect and local bind/listen records.
- FIM excludes `/home/**/.hermes/cache`, `.hermes/installs`, `.hermes/logs` and extra toolchain caches; migration 018 reloads agents.

## [0.30.4] - 2027-01-01
**Summary:** FIM full scans reuse baseline hashes for unchanged files so broad home/opt/srv trees stay cheap.
- `file_entry` reuses the stored sha256 when size/mtime/mode/uid/gid match; inotify continues to hash changed critical files, periodic broad scans avoid re-reading every unchanged file.

## [0.30.3] - 2027-01-01
**Summary:** Agents reload FIM config after the realtime split and broad-tree full scans run every 900s.
- Migration 017 sets `fim.interval_sec=900` where lower and bumps active agents' config_rev; inotify returns to ~400 critical directories.

## [0.30.2] - 2027-01-01
**Summary:** Keep realtime inotify on critical trees while broad FIM roots use periodic scanning, and add build/cache excludes.
- `fim.realtime_paths` limits inotify to `/etc`, system binaries, cron/SSH keys, web roots and nginx/apache config; `/opt`, `/usr/local`, `/srv`, `/home`, `/var/backups` remain in the periodic full scan.
- Added excludes for container/IDE/Gradle/Go build caches, `.next`, `dist`, `build`, `coverage`, `logs`.

## [0.30.1] - 2027-01-01
**Summary:** Active agents refresh after the FIM/network group-config migration, and groups gain audit.network explicitly.
- Migration 015 stamps `audit.network=true` and bumps active agents' config_rev; the agent's FIM loop now picks up the broadened `/opt`, `/usr/local`, `/srv`, `/home`, `/var/backups` scope on restart.

## [0.30.0] - 2026-12-31
**Summary:** Coverage follow-up for Linux: process network telemetry, wider FIM, hash threat feeds, Wazuh ECS/audit mapping, rule-coverage audit and quieter source alerts.
- Auditd adds `connect/bind/listen` rules (`key=alderson_net`); agent joins SYSCALL + SOCKADDR, decodes IPv4/IPv6/UNIX endpoints, reports to the new `network_events` table; manager alerts on outbound connects to IoC IPs and suspicious `/tmp`/`/dev/shm` executables.
- FIM defaults now include `/opt`, `/usr/local`, `/srv`, `/home`, `/var/backups` with cache/build excludes (`node_modules`, `.git`, pnpm-store, venv, target, etc.). Migration 014 appends them to existing groups.
- IoC feeds accept hash-only lists; live feed list adds blackpot.io CC0 SHA-256 and OffSeq Mirage SHA-256 feeds in addition to Feodo/OpenPhish/urlhaus-filter.
- Wazuh ECS aliases improved: `event.code` (audit record type), `event.action` (`started` for successful audit exec), `event.dataset`, `event.category`, and `audit_syscall` decoder (comm/exe/success/key); Python and Rust stay parity.
- New `rule_coverage` module and `scripts/audit_rule_coverage.py` report enabled/disabled Wazuh products, live alerts by rule source and never-hit enabled rules.
- Source-silence alerts skip scheduled low-frequency logs (apt, dpkg, fwupdmgr, unattended-upgrades, aide, CRON/bash, backup/daily jobs); default silence threshold is 60 minutes.
- Network events retention added; Rust detector parity remains at 0 mismatches on live samples.

## [0.29.1] - 2026-12-31
**Summary:** Rust alert description keeps the full Wazuh tags suffix, matching Python exactly.
- Removed the duplicate 1000-character cut after appending rule tags; parity now passes on 250 random live events with zero mismatches.

## [0.29.0] - 2026-12-31
**Summary:** Rust detection hot path: optional persistent `alderson-detect` worker per Python detection process, with Python fallback and parity tests.
- New Rust crate `alderson-detect` evaluates decoders, 91 built-in rules, 210 enabled Wazuh rules (AND/OR/NOT, `1 of`, `all of`, modifiers, required fields), IoC IP/domain/SHA-256 matching, template formatting and alert payloads.
- Python exports the compiled bundle once per worker and talks one JSON line per batch over a persistent stdin/stdout process; no per-batch spawn or rule compile.
- `ALDFLEET_RUST_DETECT=1` enables it; missing/crashed/Rust-rejected batches fall back to the Python detector for that batch. Default remains Python.
- Uses the linear-time `regex` crate for normal patterns and `fancy-regex` only for the single lookahead built-in pattern. Parity test compares outputs to `detect_event` on representative ssh/audit/HTTP/sudo/account/cron events.
- Measured microbench on the lab host: ~0.99 ms/event Python → ~0.48 ms/event Rust (about 2.1× faster single process) on 120 mixed live events, 0 mismatches.

## [0.28.4] - 2026-12-31
**Summary:** Host posture stops raising alerts for ownerless high ephemeral IPv6/loopback helper sockets.
- Ephemeral ports (32768–65535) now alert only when the process path is suspicious (`/tmp`, `/dev/shm`, `/var/tmp`, `/run/user`); an unknown socket owner no longer makes them HIGH. Low ports and non-ephemeral services still alert.

## [0.28.3] - 2026-12-31
**Summary:** Cross-server correlation now reads only auth events plus parsed `audit_events`, so it completes in milliseconds instead of scanning thousands of service/audit rows every 30 s.
- Auth failures/success/sudo are queried through `category = 'auth'`; user creation is queried from parsed `audit_events` instead of raw audit/service lines. The 20-minute query no longer spends ~2–4 s of CPU every tick.

## [0.28.2] - 2026-12-31
**Summary:** The pre-2027 events partition now carries the category/time index the scoped correlation query needs.
- Added `events_until_20270101_category_ts_idx`; without it the 20-minute cross-server correlation query fell back to the timestamp index and regex-filtered ~28k rows, taking ~4 s every 30 s on the lab DB.

## [0.28.1] - 2026-12-31
**Summary:** Duplicate audit serials inside one batch are collapsed before the set-based audit_events upsert.
- `report_audit` keeps the last record per audit serial; previously a duplicate serial in one payload made PostgreSQL raise `ON CONFLICT DO UPDATE command cannot affect row a second time` and the whole audit report returned 500.

## [0.28.0] - 2026-12-31
**Summary:** Performance release: one audit reader, no routine raw audit storage, indexed built-in rules, category-scoped correlation, retention for audit/availability tables and database tuning guidance.
- The agent's audit collector is now the only reader of `/var/log/audit/audit.log`; it feeds both detection raw lines and joined audit_events. The generic `/var/log` collector skips audit.log, removing duplicate reads/uploads.
- Routine audit raw lines are evaluated for rules but not stored in `events` unless an alert fired or `ALDFLEET_STORE_AUDIT_RAW=1`; parsed process records remain in `audit_events`. This removes the bulk of the audit flood from the event table while keeping alert evidence.
- `audit_events` uses one set-based `unnest` INSERT per report instead of row-by-row executemany.
- Built-in rules are indexed by decoder (plus wildcard rules) so each event no longer scans all 91 built-ins.
- Cross-server correlation queries are scoped to auth/service/systemd/audit categories and use the new `events(category, ts)` index instead of regex-scanning every recent event.
- Retention now purges `audit_events` after `ALDFLEET_AUDIT_EVENT_RETENTION_DAYS` (default 30), stale `source_health` rows after 30 days and inactive `host_posture` rows after 30 days.
- Docs include live PostgreSQL tuning applied in the lab (shared_buffers, work_mem, maintenance_work_mem, effective_cache_size) and the archive-first retention rule.

## [0.27.7] - 2026-12-31
**Summary:** Severity chips match the readable label size used by the other alert/case status chips.
- `.sev-tag` raised to 9.5px; no below-9px text remains in the case cards.

## [0.27.6] - 2026-12-31
**Summary:** Dashboard CSS cleanup: the MITRE page now uses the real card/table system, long alert text wraps, mobile case columns stay bounded, and micro-labels are readable.
- MITRE page uses the shared KPI cards and a scrollable money-table layout with sticky headers; state badges are styled; it no longer expands the 390px mobile viewport.
- Alerts rows, descriptions, evidence and metadata wrap long tokens instead of clipping or creating horizontal overflow.
- Settings two-column panels collapse cleanly on phones; long hints and backup rows wrap instead of being cut inside cards.
- The case board keeps its bounded column scroll on mobile instead of producing a 70k-pixel page; card metadata is readable.
- Raised below-10px labels (nav groups, statuses, timestamps, badges) to a readable floor and regularized KPI/table/changelog spacing.

## [0.27.5] - 2026-12-31
**Summary:** Host posture no longer floods on short-lived local ephemeral ports.
- New listening sockets in the ephemeral range 32768–65535 are stored in the baseline but do not alert unless the process path is suspicious (`/tmp`, `/dev/shm`, `/var/tmp`, `/run/user`) or the owner is unknown. Low ports and non-ephemeral services still alert normally.

## [0.27.4] - 2026-12-31
**Summary:** Auditd records with binary separators are cleaned before storage so every process report is accepted.
- Strip NUL/control bytes from decoded audit args, paths and PROCTITLE on the agent and again on the manager before JSONB insert; audit arguments often use NUL as a separator, which PostgreSQL JSONB rejects.
- Sanitized audit report retries no longer fail with `Unsupported Unicode escape sequence`.

## [0.27.3] - 2026-12-31
**Summary:** `augenrules --load` can write `/etc/audit/audit.rules` inside the agent sandbox, so the new audit rules actually load.
- `ReadWritePaths` includes the whole `/etc/audit` directory (rules.d plus the compiled audit.rules) for both the service template and the installed unit.

## [0.27.2] - 2026-12-31
**Summary:** The agent service can write its marked auditd rule block under the hardened systemd sandbox.
- `ReadWritePaths` for `alderson-fleet-agent.service` now includes `/etc/audit/rules.d`; the installer template and the installed unit both carry it.

## [0.27.1] - 2026-12-31
**Summary:** Large IoC feeds stay fast: domain matching no longer scans the whole feed list for every event.
- Domain matching extracts domain-shaped tokens from the log line and checks their suffixes against a set, so a daily feed with thousands of domains does not turn ingest into a linear scan.
- The IOC feed parser accepts adblock-style markers (`||domain^`) and hosts-file lines (`0.0.0.0 domain`) used by community phishing/malware lists.

## [0.27.0] - 2026-12-31
**Summary:** SOC blind spots closed: process attribution, availability alerts, cross-server correlation, host posture, daily threat feeds, syslog intake and MITRE coverage.
- Auditd installer writes a marked rule block (`alderson_exec`, `alderson_fim`) without touching existing rules; the agent joins SYSCALL, EXECVE and PATH records by serial to record user, parent process, executable and arguments.
- File integrity alerts name the actor and login address when an auditd watch record matches the change; otherwise the alert stays an honest unattributed file change.
- Agent-offline and silent-log-source alerts are raised by the scheduler once per outage, with recovery clearing the state.
- Cross-server correlation catches one IP failing authentication on many servers and a brute-force → successful login → sudo useradd → new account chain.
- Host posture collector records listening ports, running services and kernel modules; the first report is a baseline, new entries raise alerts.
- Daily IoC feed updater validates IPv4/domain/SHA-256 from configured public feeds into `ALDFLEET_IOC_FILE`, keeping the old file if every download fails.
- FIM default scope adds `/home/*/.ssh/authorized_keys` and web roots (`/var/www`, `/usr/share/nginx/html`, nginx/apache configs) with targeted excludes.
- Optional `/v1/syslog` receiver accepts RFC 3164 / RFC 5424 from firewalls and switches behind a token and optional source-IP allowlist.
- New MITRE coverage page shows observed techniques from alerts, techniques with rules, and uncovered common techniques; sidebar link added.
- Added focused tests for audit parsing/rules, attribution, availability, posture, cross-server chains, IOC parsing/refresh, syslog normalization/API and the MITRE page.

## [0.26.0] - 2026-12-31
**Summary:** The AI analyst can hunt by itself and propose rules, you can write your own rules, and there is a report for a period.
- New page Hunts and rules under AI Analyst. The daily hunt is off until you turn it on in the AI settings; findings go to your alert channels.
- Your own rules: a log line that contains all of the texts raises an alert. Every rule is tested on old logs first, and only an administrator turns it on.
- The Detection Engineer role now proposes such a rule instead of a Sigma draft.
- AI tokens of the last 30 days, with an estimated cost when you fill in the price.
- Security report over 7, 30 or 90 days as PDF or Word.

## [0.25.1] - 2026-12-31
**Summary:** Closing and reopening a case works again.
- In 0.25.0 the Close this case and Reopen case buttons only showed an error, because the new action form used the same address.

## [0.25.0] - 2026-12-31
**Summary:** Four new actions from the case page, all off until you allow them and all approved by an administrator.
- Stop a process, quarantine a file, disable a user or isolate a server, next to blocking an address. Add them to `active_response.allowed_actions` of a group to allow them.
- Every target must be in the case's own alerts, and system services, system users, SSH keys and system folders are refused on the server itself.
- A quarantined file, a disabled user and an isolated server can be put back with Undo. A stopped process cannot.
- Isolation keeps the manager reachable, ends by itself after an hour, and is lifted at once when the manager cannot be reached.
- Update the agents first; try each action on a lab server before you allow it elsewhere.

## [0.24.0] - 2026-12-31
**Summary:** Block an address from the case page after approval, check that it works, undo it, and let the AI read urgent cases by itself.
- The case page has an Actions section: the AI analyst (extended profile) and analysts propose a temporary block, an administrator approves or turns it down.
- Only public addresses from the case's own alerts can be proposed. A never-block list, a limit of 20 blocks per hour and your own address are checked again at approval.
- The agent asks the firewall whether the block is really there, and a block can be undone early. Update the agents for this check.
- A proposal expires after 60 minutes, and a block the server does not fetch within 10 minutes is dropped instead of being carried out late.
- Optional: the AI analyst reads new High and Critical cases by itself, up to a number per hour you choose. Off by default.

## [0.23.0] - 2026-12-31
**Summary:** A lighter database: one table per day, fewer queries per log line and settings that fit an 8 GB machine.
- Log lines are stored in one table per day, so cleaning up an old day takes a moment. Existing lines stay where they are, and a day that is not fully archived is never removed.
- The rules that combine several events now need one query per batch instead of one per line.
- Event totals come from a small hourly counter instead of counting every line again.
- One index nobody needed is gone, and PostgreSQL in Docker uses memory settings for 8 GB.

## [0.22.0] - 2026-12-31
**Summary:** Search every log line, also the archived ones, without a separate search server.
- New Log search page: find words, exact phrases and beginnings of words, per server, log type and period, newest first.
- Each archive file gets a small index, so a search skips the parts that cannot match. The index is made again when it is missing or damaged.
- A search has a time limit and at most two run at once, so it cannot slow the manager down. When time is up the page says so and continues from there.
- The AI analyst can search the archive too, up to a year back, read-only.

## [0.21.0] - 2026-12-31
**Summary:** Every log line is also kept in a compressed archive that notices damage.
- New log archive next to the database: one compressed file per day and server, with checksums. Nothing is deleted from it.
- Cleaning up old data only removes log lines that are already in the archive.
- Yesterday's archive is checked every day against the database, and a problem is sent to the alert channels. Settings shows its size and the last check.
- New commands: archive-verify checks the archive, archive-restore loads one day back into a separate table.
- The disk warning also covers the disk of the archive.

## [0.20.0] - 2026-12-31
**Summary:** Set up the AI model from the dashboard, and an AI analyst that can look things up by itself.
- Settings: fill in the model address, model name, API key and waiting time, and test the connection. The key is never shown again, and changing the address removes it.
- The AI analyst can search alerts, log lines, IP history, file changes, CVEs, packages and compliance results, read-only and with fixed limits. The case page shows what it looked up.
- Three more roles in the extended profile: Threat Hunter, IR Lead (response plan) and Detection Engineer (rule draft). They only write; nothing runs or is enabled automatically.
- When the model refuses a request, the error now says why, for example a wrong key or an unknown model name.

## [0.19.0] - 2026-12-31
**Summary:** No log lines dropped when the manager is down, faster IP blocking, fairer alert limits and a warning before the disk fills.
- Agent: when its queue is full it stops reading and continues later, instead of deleting the oldest logs. Large batches are split so the manager never refuses them.
- Agent: blocking an IP no longer waits for a running scan, and a server shows as online before its first file scan is finished.
- Alerts: High alerts have their own per-minute limit, so a flood of Medium alerts cannot hide them. "File change then process" is raised once per server instead of once per process.
- A message goes to Teams, Telegram and e-mail when the manager disk reaches 80% and again at 90%.
- Compliance: SSH checks judge the value sshd really uses, including files in sshd_config.d. The inactive-account check reads the right file, and password lifetime above 365 days no longer passes. Scores can change after this update.
- One failing scheduled job no longer stops the others, old task records are cleaned up, and the nginx log in Docker no longer grows without limit.
- Tests run on GitHub for every push.

## [0.18.0] - 2026-12-30
**Summary:** One message per incident instead of one per alert, a new Teams card, and an IP Forensics page.
- Alerts from the same IP are collected for 5 minutes, also across servers, and sent as one message to Teams, Telegram and e-mail. Critical goes out at once. A single Medium alert stays on the dashboard only.
- After the message, the incident stays quiet unless it gets more severe or reaches another server. Settings has the waiting time, addresses to never group on, and a switch back to one message per alert.
- The Teams card is redesigned: severity strip, number tiles, a short timeline and the first thing to check. The log and other details open with a button.
- New IP Forensics page: type an IPv4 address to see which servers it reached, when, through which log type, its sign-in attempts, alerts and blocks. Export to PDF and Excel. Logs stored before this version are added in the background.

## [0.17.1] - 2026-12-30
**Summary:** Tidy exports in PDF, Word, Excel and CSV, and a daily digest in Indonesian.
- Charts in PDF and Word are redrawn: no overlapping labels or oversized bars, and long alert titles keep the file path at the end.
- PDF and Word start with a one-page overview; the detail table follows on landscape pages with room for the evidence.
- Excel: the charts no longer overlap, and row heights and print layout are set. CSV opens in Excel with correct characters and one line per record.
- Exports and the daily digest follow the chosen language. The compliance CSV has readable column names instead of internal ones.

## [0.17.0] - 2026-12-30
**Summary:** Clearer alert cards, every time in WIB and UTC, and Indonesian that reads like a person wrote it.
- Teams alerts have a new card: header colored by severity, facts, evidence, why it matters, what to check, and buttons for the alert and its case. The Settings preview shows the same card.
- File alerts show the path, owner, permission, size and the old and new hash. The reason and the checks now differ for sudoers, SSH, cron, account, program and system files.
- Times on the dashboard, in alerts and in exports show WIB and UTC together. Settings shows what the digest and clean-up hours mean in both.
- The Indonesian text on the dashboard, in the guide and in alerts is rewritten in everyday language.

## [0.16.1] - 2026-12-30
**Summary:** Audit fixes: no duplicate log lines, long Telegram alerts arrive, exports survive control characters, Docker can use every option.
- Agent: rotated files are no longer sent again, wildcards skip rsyslog's copies when the whole journal is collected, and busy files are read up to 5,000 lines per poll instead of 300.
- Telegram alerts that are too long are shortened block by block instead of being cut inside a tag and rejected.
- Excel and Word exports no longer fail on control characters in log text.
- Docker: AI analyst, model sampling, detection workers and language can be set in `.env`; container logs are limited to 3 × 20 MB; the Changelog page works in the image.
- AI analyst: a run interrupted by a restart no longer blocks its case; log text cannot close the data wrapper; targets are redacted.
- Login and language redirects accept local paths only; a test alert no longer freezes the manager while it waits; a crashed detection worker pool is recreated.

## [0.16.0] - 2026-12-30
**Summary:** Teams webhook fields now match the team's environment names, plus a bilingual web UI, Guide page and Indonesian alert content.
- Settings → Automation now exposes `TEAMS_WEBHOOK_URL` and `TEAMS_DEFAULT_CONVERSATION_ID` (and reads the same names from the environment, including `ALDFLEET_TEAMS_WEBHOOK` / `ALDFLEET_TEAMS_DEFAULT_CONVERSATION_ID`). When set, the conversation ID is sent as `conversationId` in Teams webhook payloads.
- Added the **Guide** menu (Panduan) with short steps for Teams webhook, Telegram, reading alerts, exports and language settings.
- Added an **EN / ID** language switch in the top bar and login page. Indonesian covers navigation, pages, buttons, forms, labels, guide and static UI copy; logs and code stay verbatim.
- Alerts and notifications are localizable: title, description, origin, severity, category, investigation steps and Telegram/Teams labels follow the alert language (default follows the web language, which this deployment sets to Indonesian). The Setting has an Alert language override.
- Added `ALDFLEET_DEFAULT_LANGUAGE`, `ALDFLEET_NOTIFY_LANGUAGE`, `TEAMS_WEBHOOK_URL` and `TEAMS_DEFAULT_CONVERSATION_ID` environment support; added bilingual and Teams-field regression tests.

## [0.15.0] - 2026-12-30
**Summary:** Report exports now carry a detailed multi-panel graphic dashboard instead of two simple bars.
- Compliance PDF/Word exports include a 2×2 graphic board: requirement-status donut, control-evidence result bars, evidence rows by server stacked bars, and top controls by result.
- Alert PDF/Word exports include a 3×2 board: severity and status donuts, alert activity over time, top categories, top servers and most frequent alert titles.
- Excel compliance exports now include four native Excel charts backed by a Report data sheet: status pie, evidence results bars, results by server and top controls by result.
- Chart typography and spacing enlarged for print, with legends kept inside the chart canvas and PDF evidence columns tuned to avoid mid-word breaks.
- Added matplotlib runtime dependency; export tests verify the workbook chart count, Word image, and template handling.

## [0.14.0] - 2026-12-30
**Summary:** Alerts becomes a top-level menu with category submenus, compliance gains filters, and both views export designed reports.
- Alerts is now its own sidebar menu with All alerts plus category submenus generated from the categories present in alerts and their counts.
- Alerts has an Export report panel for the current view or category: PDF, Word and CSV with summary charts, an audit/executive/custom template, and optional custom title, subtitle, prepared-by and footer text.
- Compliance adds requirement-status, server and search filters; the summary cards and requirement list update for the filtered view.
- Compliance export now offers PDF, Excel, Word and CSV with charts, filters applied to the report, and audit/executive/custom templates.
- Added openpyxl, reportlab, python-docx and Pillow runtime dependencies plus regression tests for navigation, filters, templates and generated files.

## [0.13.0] - 2026-12-30
**Summary:** Production-readiness upgrade for high event throughput and full VM log coverage.
- Detection now runs in a configurable process pool (`ALDFLEET_DETECT_WORKERS=6` on the 6 vCPU lab host) with per-program rule/decoder indexes; measured **2,342.6 EPS** with ML off and **1,599.8 EPS** with ML sampling every 1,000 events (20 agents x 100 events / 0.5 s, 0 errors).
- Agents collect every journald unit (`*`), every readable text log under `/var/log` recursively, and every Docker JSON log. Binary journal, compressed archives, symlinks and the agent's own log are skipped; per-file reads are capped to avoid startup floods.
- Added `ALDFLEET_INGEST_ML_MODE=all|sample|off` and `ALDFLEET_ML_SAMPLE_EVERY`; `sample` picks events by sequence number instead of scoring one event per batch.
- FIM defaults stay on safe paths (`/etc`, `/usr/bin`, `/usr/sbin`, `/root/.ssh`, `/var/spool/cron`); broad `/opt` or `/usr/local` walks are not enabled by default.
- Added regression tests for wildcard journald, recursive `/var/log` collection, symlink/compressed-file skips and default full-collect config.

## [0.12.0] - 2026-12-30
**Summary:** Added a Changelog page to the dashboard so every release from the first public version to now is visible inside the product.
- New **Changelog** link in the sidebar under System.
- Timeline of all releases with date, summary and plain-language bullet points, newest first and the current release highlighted.
- The page reads this `CHANGELOG.md` file, so future updates only need one place to be edited.

## [0.11.5] - 2026-12-30
**Summary:** Mobile select and checkbox polish on the AI settings panel.
- Shortened the AI profile option labels so the mobile dropdown fits on one line without clipping.
- Added dark browser color-scheme and orange accent for selects and checkboxes.

## [0.11.4] - 2026-12-30
**Summary:** Fixed the mobile Settings page being zoomed out because the long profile dropdown forced a 492px layout viewport.
- Fields now stay within the screen width and the AI panel fits a 390px phone.
- Larger mobile tap targets and readable labels for select, button and checkbox.

## [0.11.3] - 2026-12-30
**Summary:** Compact AI role catalog in Settings.
- Only two short chip groups show by default: AI core (4 roles) and AI extended (4 roles).
- The full 13-role explanation sits behind a disclosure, grouped by AI core, AI extended, engine/folded and not active.

## [0.11.2] - 2026-12-30
**Summary:** Cleaner Alerts, Cases and Compliance pages with consistent padding and clearer copy.
- Alerts: one aligned filter panel and full-width alert rows with no duplicate severity labels.
- Cases: Open/Resolved board with scrollable columns and consistent cards.
- Compliance: five summary cards and labeled Scope / Control / Result / Evidence columns.
- Raised text contrast, fixed button styling and aligned page padding across routes.

## [0.11.1] - 2026-12-29
**Summary:** Fixed mobile browsers keeping the old stylesheet cached.
- Stylesheet URLs now include the release version so phones load the new design immediately.
- Tighter mobile navigation spacing and the desktop-only shortcut hint hidden on phones.

## [0.11.0] - 2026-12-29
**Summary:** Warm Command Center design inspired by the Wazuh-Autopilot visual language.
- Grouped dark sidebar with line icons, top search bar, Live and AI status pills, compact user controls.
- Overview with five KPI cards, a large 24-hour Alerts/Cases chart, operational strip, Top alert sources, most-alerted servers, review queue and fleet readiness.
- Warm charcoal surfaces with an orange accent and rounded panels across all pages.
- Fixed a mobile chart overflow and retained 242 passing tests.

## [0.10.0] - 2026-12-29
**Summary:** Optional read-only AI analyst and the first Signal Desk dashboard.
- Settings toggle and core/extended AI profiles, off by default.
- Case-page AI guidance: summary, evidence explanation, next checks and a draft report.
- 13-role catalog; only AI roles call a model, deterministic engines keep facts and citations are validated.
- No tools, commands or server changes; bounded evidence, secret redaction and audit records.

## [0.9.0] - 2026-12-29
**Summary:** Redesigned Telegram and Microsoft Teams alerts with configurable fields and live preview.
- Shared alert content model with severity header, facts, what happened, evidence, what to check, link and footer.
- Settings -> Alert design and preview with minimum severity, category filter, ten field toggles, evidence length and custom footer.
- Live Telegram and Teams preview tabs; e-mail uses the same content model.

## [0.8.2] - 2026-12-29
**Summary:** Documentation release: project history and a rewritten Wazuh comparison.
- Added `docs/project-history.md` covering the design and delivery timeline from 0.2.0 to 0.8.1.
- Rewrote `docs/wazuh-vs-kestrel.md` with architecture, ruleset coverage, lab numbers, feature matrix, gaps and a decision guide.

## [0.8.1] - 2026-12-29
**Summary:** Clearer alert and case detail for the imported Wazuh ruleset.
- Alert cards show severity, rule level, plain-language description, evidence line, rule source, product and MITRE tags.
- Case pages summarise severity mix, categories, targets, opened/latest times and per-alert detail.

## [0.8.0] - 2026-12-29
**Summary:** Imported the full Wazuh 5 CTI ruleset.
- 635 rules stored; 210 enabled for Linux and agent sources.
- Detection engine supports boolean conditions, quantifiers, modifiers, field aliases and a required-field prefilter.
- Rule levels are stored alongside severity and shown in the dashboard.

## [0.7.1] - 2026-12-29
**Summary:** Added a measured Wazuh 5.0 vulnerability comparison.
- Same Amazon Linux 2023 package fixture measured against Wazuh 5.0, `alderson-vuln` and Trivy.
- Coverage 671 (Wazuh) vs 668 (Alderson and Trivy), with severity agreement and lab cost documented.

## [0.7.0] - 2026-12-29
**Summary:** Automatic vulnerability feed refresh, scanner provisioning and report filters.
- Daily feed refresh timer pulls the Trivy database, builds and atomically swaps feeds.
- Manager serves the scanner binary manifest; agents download and verify it once.
- Group config adds `vuln.ignore_unfixed` and `vuln.min_severity` filters.

## [0.6.9] - 2026-12-29
**Summary:** Edge-case fixes for the vulnerability scanner and feed builder.
- Fixed apk version comparison and unsafe UTF-8 package parsing; fuzz checks reached zero diffs against reference libraries.
- Feed builder drops unmatched advisory entries; agent falls back to Trivy if the native scanner fails.

## [0.6.8] - 2026-12-29
**Summary:** New in-house Rust vulnerability scanner and per-distro feeds.
- `alderson-vuln` matches Trivy findings on supported distributions with far lower CPU and memory.
- Go feed builder turns the Trivy database into 149 compressed per-distribution feeds with checksums.

## [0.6.7] - 2026-12-28
**Summary:** Cached vulnerability scans.
- Agent skips the scan when packages, scanner version and database metadata are unchanged.
- Manager accepts a compact cached report and refreshes open findings instead of resolving them.

## [0.6.6] - 2026-12-28
**Summary:** Capped vulnerability scan CPU use.
- Trivy runs in a transient systemd scope with a configurable CPU quota and lower I/O weight.
- Documented measured scan time and CPU trade-off on Ubuntu 24.04.

## [0.6.5] - 2026-12-28
**Summary:** Reliability and security sweep across agent, manager and deployment.
- Agent log tailer, file integrity tracking and task results made more robust; failed scans no longer resolve CVEs.
- Manager login throttling, safer enrollment secrets, bounded request bodies and agent-scoped response results.
- RHEL 9 installation fixes and wider test coverage.

## [0.6.4] - 2026-12-28
**Summary:** Correct SCA policy selection and HTTPS enrollment fixes.
- A host with no matching SCA policy is skipped instead of borrowing another OS policy.
- Agent installer honours custom CA bundles and state/log directories.

## [0.6.3] - 2026-12-28
**Summary:** Docker Compose stack for the manager plane.
- Adds PostgreSQL, scoring sidecar workers, manager/dashboard and optional nginx TLS services.
- Includes a self-signed certificate helper and a documented lab agent container.

## [0.6.2] - 2026-12-28
**Summary:** Easier manager access and agent installation.
- Manager bind/publish options, dashboard URL and secure cookie switch.
- Agent install command in Settings is ready to copy and paste.

## [0.6.1] - 2026-12-28
**Summary:** One-command full installation with `install-all.sh`.
- Installs PostgreSQL, sidecar pool, manager, dashboard, nginx and an agent in one run.

## [0.6.0] - 2026-12-28
**Summary:** Module-console dashboard and scaling benchmarks.
- Wazuh-shaped overview, agents page and KPI cards.
- Published 500-agent test rows and heavy-traffic benchmark up to 300 EPS with zero errors.

## [0.5.0] - 2026-12-28
**Summary:** Expanded detection content and production deployment helpers.
- 91 detection rules and 46 decoders with positive/near-miss fixtures.
- Production nginx config, batch agent rollout script, per-agent alert rate cap and readiness details.
- Measured detection cost around 0.55 milliseconds per event.

## [0.4.0] - 2026-12-28
**Summary:** Scaling for hundreds of agents.
- Non-blocking ingest, per-key alert locking and agent batching.

## [0.3.3] - 2026-12-28
**Summary:** Backup restore drill and configured-channel visibility.
- Restore drill compares the restored database with the dump row counts.
- Settings lists the notification channels that are actually configured.

## [0.3.2] - 2026-12-28
**Summary:** Fixed journald collection and large report uploads.
- Corrected journalctl flags and service matching so SSH, sudo, auditd and ssh.service logs are collected.
- Batched report uploads cut a 52k-finding report from minutes to seconds.
- Added the 2026-12-27 pilot test report and collection notes.

## [0.3.1] - 2026-12-27
**Summary:** Version consistency and automatic SCA policy default.
- Single version source across health, agent heartbeat and Wazuh API.
- New agents select the SCA policy for their OS automatically.

## [0.3.0] - 2026-12-27
**Summary:** Detection rules, scheduler, HA managers and Wazuh-compatible API.
- Bundled YAML decoders, rules and IoC list evaluated on every event.
- Ubuntu and RHEL SCA policies, sidecar pool, SMTP e-mail channel and daily digest/retention scheduler.
- High-availability manager support and a read-only Wazuh-compatible API subset.

## [0.2.0] - 2026-12-27
**Summary:** First public release of Alderson Fleet.
- Plain-language console, Telegram and Microsoft Teams alerts and 365-day default retention.
- Rewritten installers with preflight and uninstall options, English SCA policy and evidence.
- Full English documentation set: README, Wazuh comparison, notification and installation guides.
