# Vulnerability scanner

Alderson Fleet can use its own scanner for OS package vulnerabilities instead of
running Trivy on every agent. The scanner is a small Rust binary
(`alderson-vuln`) that matches the host's installed OS packages against a
compact per-distro feed. It produces the same findings as `trivy rootfs`
(`--pkg-types os`), without Trivy's 1.9 GB database on the agent and without
the CPU spike of a full Trivy scan.

## Measured difference (Ubuntu 24.04, 1603 packages)

| | trivy rootfs | alderson-vuln |
|---|---|---|
| findings | 52,721 | 52,721 (0 diff, same severity/fixed/title) |
| wall time (warm) | 18-25 s (68 s at 50% CPU quota) | 0.37-0.46 s |
| CPU | ~40 CPU-s, one core pinned | ~0.3 CPU-s |
| peak RSS | 2.1 GB | 92 MB |
| data on the host | trivy.db 1.9 GB | feed 1.6 MB gz per distro |
| binary | trivy | 0.5 MB |

Trivy is still used for one thing: its database snapshot is the input for the
feed builder (trivy-db is Apache-2.0). The agent never invokes trivy unless the
Rust scanner is not installed or has no feed for the host's distro.

## How it fits together

1. **Feed builder** (`tools/feed-builder`, Go, bbolt only) converts a Trivy DB
   snapshot into one JSON feed per distro release (e.g. `ubuntu-24.04.json.gz`)
   plus `manifest.json` with the sha256 of every file. Vulnerability details
   (severity, title, CVSS) are resolved at build time; the Red Hat bucket is
   resolved through its CPE repository index for each RHEL major (6-9).
2. **Manager** serves the feed directory to authenticated agents:
   - `GET /v1/vuln-feeds/manifest`
   - `GET /v1/vuln-feeds/<file>.json.gz`
   Set `ALDFLEET_FEEDS_DIR=/var/lib/alderson-fleet/feeds` in `manager.env`.
3. **Agent** (`vuln.backend`, default `auto`):
   - runs `alderson-vuln detect --root <vuln.target>` to find the distro bucket,
   - downloads the feed (verified against the manifest sha256) into
     `<state_dir>/feeds/`, works offline from the cached manifest when the
     manager is unreachable,
   - runs `alderson-vuln scan --root <target> --feed-dir <state_dir>/feeds`,
   - caches the report keyed by feed sha256 + package list (the usual compact
     cached report keeps the daily scan at ~0.8 s).
   `vuln.backend` can be `auto` (scanner when available, else trivy; if the
   scanner run itself fails the agent retries with trivy), `alderson` (scanner
   only) or `trivy`.

## Building and deploying

Feed builder (once per Trivy DB refresh, run anywhere with network to download
the DB snapshot):

```bash
# on the manager host, with the Trivy DB snapshot present
cd tools/feed-builder
go build -o feed-builder .
./feed-builder --db /root/.cache/trivy/db/trivy.db --out /var/lib/alderson-fleet/feeds
# refresh the DB snapshot itself (the only thing trivy is needed for):
trivy image --download-db-only --cache-dir /root/.cache/trivy
```

Then set `ALDFLEET_FEEDS_DIR=/var/lib/alderson-fleet/feeds` in
`/etc/alderson-fleet/manager.env` and restart the manager.

Scanner binary (build once, copy to agents; Rust 1.75+):

```bash
cd vuln-scanner
cargo build --release          # -> target/release/alderson-vuln (~0.5 MB)
```

Agent install/upgrade picks up a locally built binary automatically, or pass
an explicit path:

```bash
sudo bash deploy/install-agent.sh --manager-url https://... --enroll-token ... \
     --vuln-scanner /path/to/alderson-vuln
```

Without the binary (or without a feed) the agent falls back to trivy; group
config `vuln.backend` forces the choice.

## Supported distributions

The scanner detects the distro from `os-release` (same IDs Trivy maps) and
reads the native package database:

- `dpkg`: `/var/lib/dpkg/status`
- `apk`: `/lib/apk/db/installed`
- `rpm`: the **rpm CLI** (`rpm --dbpath <root>/var/lib/rpm -qa ...`), so sqlite,
  ndb and Berkeley DB rpm databases all work (RHEL/Rocky/Alma/Oracle/Amazon/
  Photon/Azure Linux/CBL-Mariner/SLES/openSUSE). The `rpm` binary exists on
  every rpm-based system.

| os-release ID | feed bucket | engine |
|---|---|---|
| ubuntu | `ubuntu <version>` | deb |
| debian | `debian <major>` | deb |
| echo | `echo` | deb |
| alpine | `alpine <major.minor>` | apk |
| wolfi, chainguard, minimos | `wolfi`, `chainguard`, `minimos` | apk (fixed only) |
| rocky, almalinux | `rocky <major>`, `alma <major>` | rpm + arch/modular rules |
| ol | `Oracle Linux <major>` | rpm + arch + package flavour |
| rhel, centos, centos stream | `red hat <major>` | Red Hat OVAL/CPE matching |
| amazon (`/etc/system-release`) | `amazon linux <version>` | deb-version compare (as Trivy) |
| azurelinux, mariner | `Azure Linux <minor>`, `CBL-Mariner <minor>` | rpm, source package, unfixed included |
| photon | `Photon OS <version>` | rpm, source package |
| sles, sle-micro, opensuse-leap, opensuse-tumbleweed | SUSE buckets | rpm |
| bottlerocket | `bottlerocket` | rpm |
| coreos | `coreos` | no detection (Trivy reports none) |

Notes:

- OS versions are not EOL-gated: if the Trivy DB has a bucket for an older
  release, the scanner still reports its CVEs (Trivy stops at EOL).
- CentOS Stream maps to the RHEL major feed (Trivy itself reports
  "unsupported" for CentOS Stream and finds nothing).
- Fedora and Arch have no OS vulnerability buckets in the Trivy DB, so neither
  tool can scan them; vendor image buckets (rapidfort/rootio/seal) are not host
  Linux distros.

## Parity tests

`tools/vuln-parity/run.sh` pulls distro images with Docker, exports their
rootfs, runs `trivy rootfs` and `alderson-vuln scan` on the same tree and diffs
the finding sets (CVE, package, installed, fixed, severity). Results on the lab
host (Trivy 0.77, DB 2026-12-28):

```
ubuntu2404  OK  trivy=53    mine=53    missing=0 extra=0
debian12    OK  trivy=213   mine=213   missing=0 extra=0
alpine320   OK  trivy=2     mine=2     missing=0 extra=0
rocky9      OK  trivy=97    mine=97    missing=0 extra=0
alma9       OK  trivy=85    mine=85    missing=0 extra=0
oracle9     OK  trivy=7     mine=7     missing=0 extra=0
amazon2023  OK  trivy=0     mine=0     missing=0 extra=0
sles156     OK  trivy=114   mine=114   missing=0 extra=0
opensuse156 OK  trivy=0     mine=0     missing=0 extra=0
tumbleweed  OK  trivy=0     mine=0     missing=0 extra=0
photon5     OK  trivy=121   mine=121   missing=0 extra=0
azurelinux3 OK  trivy=28    mine=28    missing=0 extra=0
ubi9 (rhel) OK  trivy=200   mine=200   missing=0 extra=0
centos7     OK  trivy=1865  mine=1865  missing=0 extra=0
wolfi       OK  trivy=0     mine=0     missing=0 extra=0
centos9     ours only: 640 findings (Trivy refuses CentOS Stream)
```
