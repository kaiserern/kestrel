# Control-to-requirement map (internal working map)

**Status: internal working map, not audit evidence yet.** The requirement numbers below follow the official documents, but the mapping from SCA checks to requirements — and the check ids themselves — are ours. The control owner must review this before it is used in an audit.

References:

- **PCI DSS v4.0.1** — requirement 1, 2, 4, 8, 10, 11; titles in `frameworks.yaml` are taken from that document.
- **ISO/IEC 27001:2022 Annex A** — controls A.5 / A.8 per the Annex A table.
- SCA policies: `alderson_fleet/compliance/policies/rhel9-cis-l1.yaml` (version `1.1.0`, 65 checks) and `ubuntu24-cis-l1.yaml` (version `1.0.0`, 59 checks). Group config `sca.policy: "auto"` matches the host's os-release ID (`ubuntu` → `ubuntu24-cis-l1`, `rhel` → `rhel9-cis-l1`); hosts of any other family are skipped (`not_verified`) instead of running checks that do not apply — set `sca.policy` explicitly to override. Each scan records `policy_id`, `policy_version` and the policy sha256.
- Frameworks in `frameworks.yaml`: `pci_dss`, `iso_27001`, `gdpr`, `hipaa`, `nist_800_53`, `tsc`. PCI DSS and ISO use per-check `compliance:` tags; the four added frameworks map whole check-id families with a `checks:` glob list (e.g. `"*AUD-*"`) plus derived controls, so a new check of the same family is covered without retagging every scan.

> Check ids (`RHEL9-*`) are **not** official CIS Benchmark numbers. They are an internal subset of RHEL 9 Level 1 hardening; do not call them "CIS certified" in an audit document.

## How the status is calculated

`alderson_fleet/manager/compliance.py` combines two sources of evidence per requirement:

1. **SCA checks** that list the requirement in their `compliance` field (e.g. `"pci_dss:10.2.1"`). Taken from the latest scan of every `(agent, policy)`.
2. **Derived fleet controls** from `frameworks.yaml`:
   - `agent_coverage` — every active agent has a heartbeat ≤ `agent_stale_sec` (180 s).
   - `sca_fresh` — SCA scan ≤ 26 hours old.
   - `vuln_fresh` — CVE scan ≤ 49 hours old.
   - `fim_fresh` — FIM baseline ≤ 2 hours old.
   - `audit_logging` — the manager audit log has an entry in the last 24 hours.
   - `event_retention_12m` — `ALDFLEET_EVENT_RETENTION_DAYS >= 365`.
   - `backup_fresh` — last `pg_dump` backup is newer than `backup_stale_hours` (26 h), from `meta.last_backup_ts`.

Status aggregation (a requirement can have several pieces of evidence):

- `fail` if any evidence is `fail` (highest priority).
- `pass` only if every piece of evidence is `pass` **and** the agents are online (rows from an offline agent never count as `pass`).
- `not_verified` when there is no evidence, the agent is offline, the scan is stale, or there is no data yet. **A dead agent or a stale CVE feed never turns green.**
- `not_applicable` is not assigned automatically; set it per host by hand where it makes sense.

## Derived control → requirement

| Derived control | Requirement | Why it exists |
|---|---|---|
| `agent_coverage` | ISO A.8.16 | monitoring is only valid when the agent is alive on every host |
| `sca_fresh` | ISO A.8.15 | configuration evidence must be recent |
| `vuln_fresh` | PCI 11.3.1, ISO A.8.8 | periodic vulnerability scanning |
| `event_retention_12m` | PCI 10.5.1 | keep at least 12 months of logs (most recent 3 months available) |
| `audit_logging` | ISO A.8.15 | operator activity on the manager is recorded |
| `fim_fresh` | – (used in the host view) | the FIM baseline must be fresh |
| `backup_fresh` | GDPR Art.33, HIPAA 164.308(a)(7)(ii)(A), TSC A1.2 | there must be a recent restore-able backup |

## SCA check map (rhel9-cis-l1 v1.0.0)

| Check | Title | PCI DSS | ISO 27001 |
|---|---|---|---|
| RHEL9-SSH-01 | SSH root login disabled | 2.2.7, 8.2.1 | A.8.5 |
| RHEL9-SSH-02 | SSH password auth disabled | 8.3.1 | A.8.5 |
| RHEL9-SSH-03 | MaxAuthTries ≤ 4 | 8.3.1 | A.8.5 |
| RHEL9-SSH-04 | X11 forwarding off | – | A.8.20 |
| RHEL9-SSH-05 | LoginGraceTime ≤ 60 | – | A.8.5 |
| RHEL9-PWD-01 | PASS_MAX_DAYS ≤ 365 | – | A.5.17 |
| RHEL9-PWD-02 | PASS_MIN_LEN ≥ 8 | 8.3.6 | A.5.17 |
| RHEL9-PWD-03 | pwquality minlen ≥ 12 | 8.3.6 | A.5.17 |
| RHEL9-PWD-04 | PASS_MIN_DAYS ≥ 1 | – | A.5.17 |
| RHEL9-ACC-01 | pam_faillock active | 8.3.1 | A.8.5 |
| RHEL9-ACC-02 | only root has UID 0 | 2.2.1 | A.8.2 |
| RHEL9-ACC-03 | no empty password fields in shadow | 8.2.1 | A.5.16 |
| RHEL9-AUD-01 | auditd installed | 10.2.1, 10.2.2 | A.8.15 |
| RHEL9-AUD-02 | auditd active | 10.2.1 | A.8.15 |
| RHEL9-AUD-03 | audit rules for identity + execve | 10.2.2 | A.8.15 |
| RHEL9-FW-01 | firewalld installed | 1.2.1 | A.8.20 |
| RHEL9-FW-02 | firewalld active | 1.2.1 | A.8.20 |
| RHEL9-SVC-01 | cups not installed | 2.2.4 | A.8.9 |
| RHEL9-SVC-02 | avahi not installed | 2.2.4 | A.8.9 |
| RHEL9-SVC-03 | telnet-server not installed | 2.2.7, 4.2.1 | A.8.5 |
| RHEL9-KRN-01 | ip_forward = 0 | – | A.8.20 |
| RHEL9-KRN-02 | accept_redirects = 0 | – | A.8.20 |
| RHEL9-KRN-03 | accept_source_route = 0 | – | A.8.20 |
| RHEL9-KRN-04 | log_martians = 1 | – | A.8.16 |
| RHEL9-KRN-05 | randomize_va_space = 2 | – | A.8.9 |
| RHEL9-SEL-01 | SELinux enforcing | 2.2.1 | A.8.9 |
| RHEL9-TIM-01 | chronyd active | 10.6.1 | A.8.17 |
| RHEL9-FS-01 | /tmp on a separate mount | – | A.8.9 |
| RHEL9-FS-02 | /var/log on a separate mount | 10.3.2 | A.8.15 |
| RHEL9-PERM-01 | /etc/passwd ≤ 0644 | 2.2.1 | A.8.9 |
| RHEL9-PERM-02 | /etc/shadow ≤ 0000 root | 2.2.1, 8.2.1 | A.5.17 |
| RHEL9-PERM-03 | /etc/group ≤ 0644 | – | A.8.9 |
| RHEL9-PKG-01 | gpgcheck on in dnf.conf | 2.2.1 | A.8.9 |
| RHEL9-BAN-01 | login banner present | – | A.8.5 |
| RHEL9-LOG-01 | persistent journald | 10.2.2 | A.8.15 |

The table lists the original 35 RHEL checks. `rhel9-cis-l1` v1.1.0 has 65 checks and `ubuntu24-cis-l1` v1.0.0 has 59 (SSH, password policy, PAM, accounts, auditd, firewall, services, kernel sysctl, SELinux, time, mounts, file permissions, packages, banners, logging, cron, sudo); the policy files are the source of truth.

## Known gaps (state them plainly)

1. Retention defaults to 365 days, so `event_retention_12m` passes out of the box; lowering `ALDFLEET_EVENT_RETENTION_DAYS` turns it red on purpose. Plan the disk (see docs/install.md §8).
2. No MFA for the manager dashboard yet (PCI 8.3.1 is only partly covered through SSH checks).
3. SCA results are real per OS: on the Ubuntu lab host `ubuntu24-cis-l1` reported 36 pass / 23 fail. A RHEL 9 policy run on Ubuntu still fails checks that do not apply, because per-host `not_applicable` is not filled automatically.
4. No POJK / OJK mapping yet (waiting for phase 0 input).
