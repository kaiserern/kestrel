# Office baseline — phase 0 (template, fill in with real numbers)

Status: **not filled in yet**. Numbers marked "lab" come from the development VM, not the office. Do not use them for office sizing decisions. Fill this in with the control owner / manager; keep credentials out of this document.

## 1. What to collect

| # | Data | Answer | Source |
|---|---|---|---|
| 1 | Linux VM count per distro (RHEL 9, Ubuntu 24, other) | | VM inventory |
| 2 | Windows endpoint count | | inventory |
| 3 | Current average and peak EPS (Wazuh or other agent) | | indexer stats |
| 4 | Average event size (bytes) | | indexer |
| 5 | Retention promised to client / regulator | | contract / policy |
| 6 | Frameworks being audited (PCI DSS v4? ISO 27001? POJK/OJK?) | | control owner |
| 7 | Wazuh modules actually used today | | SOC team |
| 8 | Manager host specifications available | | infra |
| 9 | Internet egress from the office network | | infra |
| 10 | Who owns the controls / approves changes | | organisation |

## 2. Lab numbers (27 Dec 2026, this development VM — reference only)

- Sidecar `alderson-serve` at 127.0.0.1:8097: 2 threads, RSS ~510 MB, 8.7 ev/s, p50 67.6 ms, p99 433.8 ms; 785,003 events scored (`GET /readyz`).
- `alderson-fleet` benchmark, 10 synthetic agents × 1 EPS for 20 s (real manager + real sidecar on this VM): 179 events sent, 179 accepted, 0 errors, ingest HTTP p50 939 ms, p95 1,681 ms, 8.6 EPS effective. **Ceiling ≈ 8–9 EPS** with a 2-thread sidecar.
- SCA policy `rhel9-cis-l1` on the Ubuntu lab host: 18 pass / 17 fail (score 51%) — several fail because Ubuntu has no rpm/firewalld/SELinux; real RHEL numbers only exist once the agent runs on an office VM.
- Vulnerability scan on the lab host: 52,662 open findings (759 critical, 10,961 high), uploaded in 27 chunks and stored as one scan row.
- Backup + restore drill (`pg_dump` of the lab DB): all 10 tables `match: true`.

## 3. Sizing consequences from the lab numbers

- 8–9 EPS = one agent at 8 EPS, or ~150 agents only if the average stays below 0.06 EPS (not realistic for SSH/auth logs). **The sidecar must be tuned or replaced with a multi-worker setup before 70–150 agents.** Options: raise `--threads`/workers, larger batches, or several sidecar processes behind a queue. Re-measure with `scripts/bench_fleet.py`.
- Retention default is now **365 days** for events, alerts, scans and the audit log (PCI DSS 10.5.1). Rough sizing: 150 agents × 1 EPS × 1 KB × 86,400 = 12.9 GB/day → 365 days ≈ 4.7 TB before compression. If the office only wants 30–90 days, agree the number and the disk now — the compliance check will fail by design when retention is below 365 days.

## 4. Questions to answer before the pilot

1. Do the 70–150 VMs include Windows? (No Windows agent in this release.)
2. May the office network reach the internet for the Trivy DB and OS updates? If air-gapped, who rotates the Trivy DB snapshot and how often?
3. What does the manager host look like: a dedicated VM or bare metal? (2 vCPU / 4 GB / 40 GB is enough for a small fleet with 365-day retention; add disk for the real event rate.)
4. Internal TLS certificate: which CA, and how is it distributed to agents?
5. Priority framework and the control owner who will review `docs/compliance-mapping.md`.

## 5. Decisions already taken

- Retention default: 365 days (matches PCI DSS 10.5.1; lower it only with the auditor in the room).
- Repository: private on GitHub (`kaiserern/alderson-fleet`).
- Windows agent: out of scope for this release.
