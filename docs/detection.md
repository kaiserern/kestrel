# Detection content: decoders, rules and IoC lists

Alderson Fleet ships a small, readable ruleset in plain YAML. It runs in the manager on every ingested event, independently of the ML sidecar, so a matching event raises an alert even when the sidecar is down or the event's tier is "allow". Files live in `alderson_fleet/detection/`:

| File | What it is | Count |
|---|---|---|
| `decoders.yaml` | regex decoders that turn a raw log line into named fields (`user`, `src_ip`, `command`, `path`, …) per syslog program | 16 decoders |
| `rules.yaml` | rules that match on decoded fields and produce an alert with severity, category, entity and title | 25 rules |
| `iocs.yaml` | known-bad indicators (IPv4, domain, sha256) matched against the raw line and decoded fields; a hit raises a HIGH `ioc` alert | empty by default |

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

## What the 25 rules cover

| Family | Rules |
|---|---|
| SSH | root login (HIGH), root login with password (CRITICAL), unknown-user attempts |
| sudo / su | root shell via sudo, account change (`useradd`/`usermod`/`passwd` via sudo), sudoers rule change |
| Accounts | user created, user added to privileged group, user deleted, password changed |
| Command abuse | reverse shell (`bash -i` / `/dev/tcp`), download-and-execute (`curl|bash`, `wget … | sh`), base64/encoded command execution |
| Files | chmod world-writable, setuid bit set, `/etc/shadow` read, `authorized_keys` changed |
| Defences | firewall flush (iptables/nftables), auditd tampering, log deletion/truncation, kernel module loaded |
| Persistence / services | cron job that downloads code, sensitive HTTP path access, `--privileged` container, audit execve on sensitive binaries |

## Adding your own

- **Extra IoCs without touching the repo:** write a YAML with the same shape as `iocs.yaml` and set `ALDFLEET_IOC_FILE=/path/iocs-local.yaml` in `manager.env`. It is merged at load time and wins on duplicates. Keep the list short, dated and sourced — an empty list is honest; a guessed one produces false alerts.
- **Extra rules/decoders:** copy a rule as a template, put it in `rules.yaml`/`decoders.yaml` and restart the manager. Every rule needs a positive fixture and a near-miss fixture in `tests/test_detection.py`; the live ingest-path test (a synthetic event through `POST /v1/ingest` producing the expected alert) is the acceptance check, not the unit fixture alone.

## Verified behaviour

In the lab, two synthetic journald lines posted through `POST /v1/ingest`:

- `sshd[4242]: Accepted password for root from 198.51.100.9 port 51022 ssh2` → CRITICAL "Root signed in with a password from 198.51.100.9" + HIGH "Root signed in over SSH from 198.51.100.9".
- `sudo: alice : TTY=pts/0 ; … COMMAND=/usr/sbin/useradd -m eve` → HIGH "alice changed accounts or privileges with sudo".

That is three rule alerts with no ML sidecar involvement; the test rows were removed afterwards. `pytest tests/test_detection.py` keeps the decoders/rules/near-misses pinned.

## Limits (state them plainly)

- The rules are an internal set tuned to what a Linux server logs in journald/auditd/files — not a Wazuh/Sigma-compatible engine and not a certified ruleset.
- No rule-authoring UI; YAML files + restart.
- IOC matching is literal (IPv4, domain names, sha256 hex); no CIDR matching and no hashing of unknown files.
- Rules only see events the collectors send (journald units, log files, docker logs configured per group).
