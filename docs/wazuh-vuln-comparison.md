# Wazuh 5.0 vulnerability detection vs alderson-vuln (lab comparison)

Measured on the shared 6 vCPU / 11.9 GiB Ubuntu 24.04 lab VM on 2026-12-29.
Both tools were given the same OS package set: an Amazon Linux 2023 package
inventory (from `amazonlinux:2023.0.20230315.0`, 103 rpm packages) served by a
Wazuh 5.0.0 agent (`wazuh/wazuh-agent:5.0.0`, agent 001) connected to a fresh
single-node Wazuh 5.0.0 manager + indexer stack (Docker Compose, ports on
127.0.0.1). `alderson-vuln` 0.7.0 and `trivy 0.77` scanned the same exported
rootfs offline.

## Results

| metric | Wazuh 5.0.0 vulnerability detector | alderson-vuln (Rust) | trivy 0.77 |
|---|---:|---:|---:|
| packages scanned | 102 (64 skipped) | 103 | 103 |
| vulnerabilities | 671 | 668 | 668 |
| finding sets (CVE, package) | 671 unique | 668 unique | 668 unique |
| overlap with Wazuh | - | 668 / 668 in Wazuh; Wazuh has 3 extra | 668 / 668 in Wazuh; 3 extra |
| scan time | packages 61 ms, total ~2 s (05:47:05→07) | 1.19 s wall (incl. feed load + JSON), scanner core 0.37-0.46 s on 1603 pkgs | 18-25 s on this host (1603 pkgs) |
| scan CPU | manager 105-281% CPU (multi-process) | 91% of one core | ~122% (1+ core) |
| RSS during scan | manager 0.66 GiB + indexer 3.26 GiB baseline | 66-92 MB | 2.1 GiB |
| feed on manager | 451,154 CVE documents, 223.7 MB index + bundled 164 MB zip | 1.6 MB gz Ubuntu 24.04 feed | Trivy DB 1.9-2.0 GB |
| feed bootstrap | 46 min 28 s (04:48:49 → 05:35:17); download phase 21 min 4 s for 451,154 docs | feed fetch 0.1 s + scan 0.4-0.8 s on host | DB download once |
| CPU during bootstrap | indexer 203-300% CPU @ 3.2-3.35 GiB; manager 196-281% CPU @ 0.58-0.81 GiB | feed build from Trivy DB on manager: ~7 min CPU once per DB snapshot (149 feeds) | n/a |

Coverage detail on the vulnerable fixture (Amazon Linux 2023 packages from March
2023): the 668 findings from alderson-vuln and trivy are identical; Wazuh
reported the same 668 plus 3 newer advisories not yet in the Trivy Amazon
bucket (`CVE-2023-45918` ncurses-base / ncurses-libs, `CVE-2026-9375`
python3-pip-wheel). No finding was detected by alderson-vuln/trivy that Wazuh
missed on this fixture.

Severity labels agree on 472 / 668 (70.7%): Wazuh MEDIUM 369 / HIGH 207 / LOW 95
vs vendor (Amazon Linux) severity HIGH 349 / MEDIUM 291 / LOW 28. This is the
usual NVD-vs-vendor severity-source difference, not a detection difference.

Current-agent baseline: the stock `wazuh/wazuh-agent:5.0.0` container
(Amazon Linux 2023, 93 packages) gives 0 vulnerabilities in Wazuh (scan 205 ms)
and 0 in alderson-vuln/trivy - parity on a fully patched package set.

## Caveats

- This is a shared-VM lab, not bare metal. The Wazuh stack's idle baseline from
  the earlier Sentinel lab measurement: manager CPU mean 10.28% / PSS 95th 273
  MiB, indexer 17.33% / 3,144 MiB, dashboard 1.33% / 201 MiB, agent 4.28% / 29 MiB.
- Wazuh 5.0.0's public CTI feed bootstrap is heavy and takes ~46 minutes on
  first start (one-time per deployment; later refreshes observe offsets). The
  lab also needed the agent's rpm database swapped to the older AL2023 fixture
  to get a vulnerable package set; the stock image is already patched.
- A Wazuh 5.x agent package for Ubuntu 24.04 is not published on the public
  4.x apt repository, so a host-scale (1,603 rpm/dpkg packages) Wazuh scan was
  not measured; the 102-package Amazon Linux fixture is the apples-to-apples
  coverage comparison.
- Trivy in this table scanned with the local DB snapshot; alderson-vuln used the
  feeds refreshed from the same day's ghcr.io Trivy DB artifact.

## Lab layout used (reproducible)

Fresh Wazuh 5.0.0 single-node stack in `/tmp/wazuh-cmp` (copy of
`/root/sentinel-wazuh/wazuh-lab` compose files, freshly generated certificates
with `wazuh-certs-tool.sh -A`, fresh random credential files, project name
`wazuh-cmp`). Services: `wazuh.indexer`, `wazuh.manager`, `wazuh.agent`.
Vulnerability detection is enabled in the manager config
(`<vulnerability-detection><enabled>yes</enabled>`), the agent runs
`syscollector` (packages + OS inventory, 5 min sync). Finding documents land in
`wazuh-states-vulnerabilities-a` (fields `vulnerability.id`, `package.name`,
`package.version`, `vulnerability.severity`).
