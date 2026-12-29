# Detection content: decoders, rules and IoC lists

Alderson Fleet ships a small, readable ruleset in plain YAML. It runs in the manager on every ingested event, independently of the ML sidecar, so a matching event raises an alert even when the sidecar is down or the event's tier is "allow". Files live in `alderson_fleet/detection/`:

| File | What it is | Count |
|---|---|---|
| `decoders.yaml` | regex decoders that turn a raw log line into named fields (`user`, `src_ip`, `command`, `path`, …) per syslog program | 46 decoders |
| `rules.yaml` | rules that match on decoded fields and produce an alert with severity, category, entity and title | 91 rules |
| `iocs.yaml` | known-bad indicators (IPv4, domain, sha256) matched against the raw line and decoded fields; a hit raises a HIGH `ioc` alert | empty by default |
| `wazuh_rules.yaml` | Wazuh 5 CTI ruleset imported by `tools/wazuh-import/import_wazuh_rules.py` (see below) | 635 imported, 210 enabled for Linux/agent sources |

## How an event is processed

1. The manager normalises the event (source, program name, raw line) — see `alderson_fleet/manager/ingest.py`.
2. Decoders whose `program` matches the program name (or `*`) are tried in order; the first regex that matches yields fields.
3. Each rule with that decoder is evaluated: all `equals` / `in` / `not_in` / `regex` conditions must hold.
4. The strongest matching rule's severity/category/title become the event's `syntax_hit`, `template_key` and `syntax_evidence`; `alert_from_event` then creates the alert with the usual dedupe/cooldown and case grouping.
5. IOC matches are checked separately on every event (raw + fields) and raise a HIGH `ioc` alert with the indicator as the entity.

Detection never throws into ingest: a bad rule or a regex error is skipped, the event is still stored and scored.

## What the agent sends

The agent reads journald with field matches, not `-u`: every configured unit name is
expanded to `_SYSTEMD_UNIT=<name>.service` and `SYSLOG_IDENTIFIER=<name>`, joined with `+`.
That is what makes `sudo` and `auditd` (identifier only, no unit) and Ubuntu's
`ssh.service` show up at all; the source recorded for such a line is `journald:<identifier>`
(e.g. `journald:sudo`, `journald:ssh.service`), and the program name the decoders see is
derived from that identifier. A unit listed in `collect.journald_units` therefore needs no
`sshd.service`/`sshd` duplication — one entry covers both the unit and the identifier.

## Rule format

```yaml
rules:
  - id: sshd_root_login_password
    title: "Root signed in with a password from {src_ip}"
    description: "Password authentication was used for root over SSH — key-based auth is the baseline."
    severity: CRITICAL
    category: auth
    decoder: sshd_accepted
    match:
      equals: {user: root, method: password}
    entity_field: src_ip
    tags: [T1078, T1110]
```

- `match.equals` / `match.in` / `match.not_in` compare case-insensitively; `match.regex` is a case-insensitive search.
- `entity_field` picks the alert's "where" (source IP, user, path, container …).
- `title` may reference decoded fields with `{name}`; `tags` are free labels (MITRE ATT&CK ids where one fits).
- Four pseudo-fields are always available: `raw`, `program`, `category`, `source`.

## What the 91 rules cover

| Family | Rules |
|---|---|
| SSH | root login (HIGH) and root login with password (CRITICAL), unknown-user attempts, `MaxAuthTries` exhaustion, probes without an SSH banner, invalid banners, refused connections, users blocked by Allow/Deny lists, password login for non-root accounts |
| sudo / su | root shell via sudo, account change, sudoers/firewall/audit/boot rule change, failed sudo passwords, credential access (`/etc/shadow`, `/proc/*/mem`, `gcore`), service/cron changes, network rule changes, recon and cracking tools under sudo, failed `su`, successful `su` sessions |
| Accounts | user created (incl. `useradd -o -u 0`), user added to a privileged group via `usermod` or `gpasswd`, user deleted, password changed, group created/deleted, bulk `chpasswd`, auditd account-change records |
| Persistence | `authorized_keys`, `/etc/ld.so.preload`, PAM config, `sshd_config`, `/etc/passwd`/`shadow`/`group`/`sudoers`, shell profiles, systemd units written or enabled, `/etc/rc.local` and init scripts, cron files, `at` jobs |
| Command abuse | reverse shell, download-and-execute, base64/encoded execution, scripts run from `/tmp` or `/dev/shm`, crypto-miners, shell-history clearing, account-database reads, port scanners, password crackers, credential dumping, offensive frameworks (Metasploit/Cobalt Strike/Sliver), archives of sensitive paths, curl/wget uploads, paste and tunnel services, DNS tunnelling, netcat listeners, loop-based enumeration |
| Files / defences | chmod 777, setuid/setgid bit, firewall flush, auditd tampering, log deletion/truncation, kernel module load, security daemon killed, monitoring agent stopped or removed |
| Web | sensitive paths, SQL injection, path traversal, XSS, webshell paths, Log4Shell JNDI lookups, scanner user agents, WordPress endpoint probes |
| Kernel / systemd | kernel oops and panics, OOM killer, segfaults, SELinux and AppArmor denials, unit start failures, security services stopped (`auditd`, `firewalld`, `sshd`, `chronyd`), root login sessions |
| Packages / containers | offensive packages installed via dnf or dpkg, `--privileged` containers, docker socket mounts, `docker exec` |

Detection cost measured on the lab VM: **0.55 ms per event** for all 91 rules and 46 decoders
(2,400 mixed sshd/sudo/audit/HTTP events in 1.31 s) — one manager has spare CPU at 30 req/s.

Every built-in rule has a positive and a near-miss fixture in `tests/test_detection_ruleset.py`, and
`test_every_rule_has_a_fixture` fails when a local rule is added without one.

## Adding your own

- **Extra IoCs without touching the repo:** write a YAML with the same shape as `iocs.yaml` and set `ALDFLEET_IOC_FILE=/path/iocs-local.yaml` in `manager.env`. It is merged at load time and wins on duplicates. Keep the list short, dated and sourced — an empty list is honest; a guessed one produces false alerts.
- **Extra rules/decoders:** copy a rule as a template, put it in `rules.yaml`/`decoders.yaml` and restart the manager. Every rule needs a positive fixture and a near-miss fixture in `tests/test_detection_ruleset.py` (the fixture-coverage test fails otherwise); the live ingest-path test (a synthetic event through `POST /v1/ingest` producing the expected alert) is the acceptance check, not the unit fixture alone.

## Verified behaviour

In the lab, two synthetic journald lines posted through `POST /v1/ingest`:

- `sshd[4242]: Accepted password for root from 198.51.100.9 port 51022 ssh2` → CRITICAL "Root signed in with a password from 198.51.100.9" + HIGH "Root signed in over SSH from 198.51.100.9".
- `sudo: alice : TTY=pts/0 ; … COMMAND=/usr/sbin/useradd -m eve` → HIGH "alice changed accounts or privileges with sudo".

That is three rule alerts with no ML sidecar involvement; the test rows were removed afterwards. `pytest tests/test_detection.py tests/test_detection_ruleset.py` keeps the decoders/rules/near-misses pinned.

## Limits (state them plainly)

- The rules are an internal set tuned to what a Linux server logs in journald/auditd/files — not a Wazuh/Sigma-compatible engine and not a certified ruleset.
- No rule-authoring UI; YAML files + restart.
- IOC matching is literal (IPv4, domain names, sha256 hex); no CIDR matching and no hashing of unknown files.
- Rules only see events the collectors send (journald units, log files, docker logs configured per group).


## Wazuh 5 CTI ruleset pack

All 635 rules of the Wazuh 5.0 CTI ruleset snapshot are imported into
`wazuh_rules.yaml` (generated by `tools/wazuh-import/import_wazuh_rules.py` from
the `ruleset.stable.zip` JSON-lines snapshot of the indexer content manager;
re-run the importer when the snapshot updates).

- **Evaluation.** Imported rules keep their Wazuh detection block: a boolean
  `condition` (`and`/`or`/`not`, parentheses and quantifiers like `1 of
  selection_*` / `all of selection_*`) over named selections whose keys may
  carry `|contains`, `|re`, `|startswith`, `|endswith` and `|all` modifiers and
  whose values are scalars or lists.
- **Field mapping.** Wazuh ECS-style keys are mapped from our decoded fields and
  event metadata: `message`, `process.name` (program/comm), `process.command_line`
  / `process.args`, `process.executable`, `process.pid`, `user.name`,
  `user.target.name`, `source.ip`, `destination.port`, `file.path`,
  `url.original`, `http.request.method`, `event.action`, `event.kind` (`event`),
  `event.outcome` (derived success/failure), `wazuh.integration.name` (syslog /
  auditd / docker / apache-http / haproxy), `host.name`, `log.level`.
- **Levels and severity.** Each rule keeps its Wazuh `level`
  (`informational`, `low`, `medium`, `high`, `critical`) in the alert
  (`rule_level`) and maps it to our 4-band severity (`LOW`, `MEDIUM`, `HIGH`,
  `CRITICAL`; informational maps to `LOW`). Alert and case pages show both the
  severity chip and the level pill, the plain-language rule description, the
  evidence line, the rule source (Wazuh CTI ruleset / built-in / IoC), the
  product and MITRE tags.
- **Product gating.** Rules from Windows, cloud and other products our agent
  cannot collect are stored in the pack (rule catalog) but `enabled: false`:
  they are skipped at evaluation time. 210 rules are enabled for the sources we
  collect (auditd, linux/syslog, docker, apache-http, haproxy, wazuh-*,
  normalized-*); Linux rules verified live: SSH root password login and kernel
  module signature failure both fire on journald events through the agent path.
- **Cost.** With the required-field prefilter the 91 built-in + 210 enabled
  Wazuh rules evaluate in ~0.88 ms/event (was 0.55 ms/event for 91 rules);
  disabled rules cost nothing.
- **Tests.** `tests/test_wazuh_ruleset.py` checks all 635 rules load, every
  condition parses/evaluates without error, quantifier/modifier semantics,
  and real Wazuh Linux matches/near-misses. Alert and case detail rendering is
  covered by `tests/test_alert_detail_ui.py`.
- **Licence.** The Wazuh CTI ruleset is GPLv2 (Wazuh, Inc.). Review licensing
  before redistributing this pack; rules from the snapshot retain their
  upstream metadata and MITRE references.
