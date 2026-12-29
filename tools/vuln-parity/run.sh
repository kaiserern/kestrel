#!/usr/bin/env bash
# Parity check: run Trivy and alderson-vuln on the same distro rootfs and diff
# the findings (CVE, package, installed version, fixed version, severity).
#
#   sudo tools/vuln-parity/run.sh                     # all default images
#   sudo tools/vuln-parity/run.sh ubuntu2404 alpine320
#
# Requirements on the machine running this: docker, trivy (with a vulnerability
# DB snapshot in ~/.cache/trivy), the alderson-vuln binary and a built feed
# directory. Override paths with env vars:
#   SCANNER=/path/to/alderson-vuln
#   FEEDS=/path/to/feeds
#   TRIVY_CACHE=/root/.cache/trivy
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SCANNER="${SCANNER:-$ROOT/vuln-scanner/target/release/alderson-vuln}"
FEEDS="${FEEDS:-/var/lib/alderson-fleet/feeds}"
TRIVY_CACHE="${TRIVY_CACHE:-$HOME/.cache/trivy}"
WORK="${WORK:-/tmp/vuln-parity}"

IMAGES=(
  "ubuntu:24.04=ubuntu2404"
  "debian:12-slim=debian12"
  "alpine:3.20=alpine320"
  "rockylinux:9-minimal=rocky9"
  "almalinux:9-minimal=alma9"
  "oraclelinux:9-slim=oracle9"
  "amazonlinux:2023=amazon2023"
  "amazonlinux:2=amazon2"
  "opensuse/leap:15.6=opensuse156"
  "opensuse/tumbleweed:latest=tumbleweed"
  "registry.suse.com/suse/sle15:15.6=sles156"
  "photon:5.0=photon5"
  "mcr.microsoft.com/azurelinux/base/core:3.0=azurelinux3"
  "registry.access.redhat.com/ubi9/ubi-minimal=ubi9"
  "centos:7=centos7"
  "quay.io/centos/centos:stream9=centos9"
  "cgr.dev/chainguard/wolfi-base:latest=wolfi"
)

if [[ ! -x "$SCANNER" ]]; then
  echo "scanner binary not found: $SCANNER (build with: cd vuln-scanner && cargo build --release)" >&2
  exit 1
fi
if [[ ! -f "$FEEDS/manifest.json" ]]; then
  echo "feed manifest not found in $FEEDS (build with tools/feed-builder)" >&2
  exit 1
fi

mkdir -p "$WORK"
selected=0
pass=0
fail=0

for entry in "${IMAGES[@]}"; do
  image="${entry%%=*}"
  name="${entry##*=}"
  if [[ $# -gt 0 ]]; then
    hit=0
    for want in "$@"; do [[ "$want" == "$name" ]] && hit=1; done
    [[ $hit -eq 1 ]] || continue
  fi
  selected=1
  root="$WORK/rootfs/$name"
  if [[ ! -d "$root/." || ! -f "$root/etc/os-release" && ! -f "$root/usr/lib/system-release" ]]; then
    rm -rf "$root"; mkdir -p "$root"
    cid=$(docker create "$image" 2>/dev/null || true)
    if [[ -z "$cid" ]]; then
      # distroless images refuse a create without a command
      cid=$(docker create "$image" /bin/true 2>/dev/null || true)
    fi
    if [[ -z "$cid" ]]; then
      echo "$name        MISSING  (docker image $image unavailable)"
      fail=$((fail + 1))
      continue
    fi
    docker export "$cid" | tar -x -C "$root" 2>/dev/null || true
    docker rm -f "$cid" >/dev/null 2>&1 || true
  fi
  if ! timeout 280 trivy rootfs "$root" --scanners vuln --pkg-types os --offline-scan --format json \
       --quiet --no-progress --cache-dir "$TRIVY_CACHE" > "$WORK/$name.trivy.json" 2> "$WORK/$name.trivy.err"; then
    echo "$name        TRIVY-FAILED (see $WORK/$name.trivy.err)"
    fail=$((fail + 1))
    continue
  fi
  if ! "$SCANNER" scan --root "$root" --feed-dir "$FEEDS" > "$WORK/$name.mine.json" 2> "$WORK/$name.mine.err"; then
    echo "$name        SCAN-FAILED ($(head -1 "$WORK/$name.mine.err"))"
    fail=$((fail + 1))
    continue
  fi
  verdict=$(python3 - "$WORK/$name.trivy.json" "$WORK/$name.mine.json" <<'PY'
import json, sys, collections
trivy = set()
for r in json.load(open(sys.argv[1])).get("Results") or []:
    for v in r.get("Vulnerabilities") or []:
        trivy.add((v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion", ""),
                   v.get("FixedVersion") or "", (v.get("Severity") or "UNKNOWN").upper()))
mine = {(f["cve_id"], f["package"], f["installed_version"], f["fixed_version"], f["severity"])
        for f in json.load(open(sys.argv[2])).get("findings", [])}
missing, extra = trivy - mine, mine - trivy
flag = "OK  " if not missing and not extra else "DIFF"
print(f"{flag} trivy={len(trivy):6d} mine={len(mine):6d} missing={len(missing):5d} extra={len(extra):5d}")
if missing:
    print("  missing:", sorted(missing)[:3])
if extra:
    print("  extra:  ", sorted(extra)[:3])
PY
)
  echo "$name        $verdict"
  if [[ "$verdict" == OK* ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); fi
done

if [[ $selected -eq 0 ]]; then echo "no matching image names" >&2; exit 2; fi
echo "done: $pass OK, $fail not OK (work dir $WORK)"
[[ $fail -eq 0 ]]
