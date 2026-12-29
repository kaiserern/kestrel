#!/usr/bin/env bash
# Refresh the vulnerability feeds served by the manager.
#
# 1. feed-builder --fetch-db pulls the latest Trivy DB OCI artifact from
#    ghcr.io/aquasecurity/trivy-db:2 (no trivy binary needed) into the cache dir.
# 2. It converts that snapshot into per-distro feeds in a staging directory.
# 3. The staging directory replaces the served one atomically; agents detect the
#    new manifest sha256 on their next scan and download the changed feed.
#
# Installed as a daily systemd timer by deploy/alderson-fleet-feeds.timer.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILDER="${FEED_BUILDER:-/opt/alderson-fleet/bin/feed-builder}"
if [[ ! -x "$BUILDER" && -x "$HERE/feed-builder" ]]; then BUILDER="$HERE/feed-builder"; fi
CACHE_DIR="${TRIVY_CACHE:-/root/.cache/trivy}"
OUT_DIR="${FEEDS_DIR:-/var/lib/alderson-fleet/feeds}"

if [[ ! -x "$BUILDER" ]]; then
  echo "feed-builder binary not found: $BUILDER" >&2
  exit 1
fi

# Do not run two refreshes at once (timer + manual run).
exec 9>/run/alderson-fleet-feeds.lock
if ! flock -n 9; then
  echo "another feed refresh is already running"
  exit 0
fi

PARENT="$(dirname "$OUT_DIR")"
BASE="$(basename "$OUT_DIR")"
mkdir -p "$PARENT"
STAGE="$PARENT/.$BASE.new.$$"
OLD="$PARENT/.$BASE.old.$$"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

echo "[$(date -u +%FT%TZ)] building feeds from Trivy DB snapshot"
"$BUILDER" --fetch-db --cache-dir "$CACHE_DIR" --out "$STAGE"

python3 - "$STAGE" <<'PY'
import gzip, hashlib, json, os, sys
stage = sys.argv[1]
manifest = json.load(open(os.path.join(stage, "manifest.json")))
feeds = manifest.get("feeds") or []
if len(feeds) < 50:
    raise SystemExit(f"refusing to publish: only {len(feeds)} feeds built")
for f in feeds:
    path = os.path.join(stage, f["file"])
    if not os.path.isfile(path):
        raise SystemExit(f"missing feed file {f['file']}")
    if hashlib.sha256(open(path, "rb").read()).hexdigest() != f["sha256"]:
        raise SystemExit(f"sha mismatch for {f['file']}")
print(f"verified {len(feeds)} feeds")
PY

chmod 0755 "$STAGE"
chmod 0644 "$STAGE"/* 2>/dev/null || true
if [[ -d "$OUT_DIR" ]]; then mv "$OUT_DIR" "$OLD"; fi
mv "$STAGE" "$OUT_DIR"
rm -rf "$OLD"
trap - EXIT
echo "[$(date -u +%FT%TZ)] feeds refreshed: $OUT_DIR ($(ls "$OUT_DIR" | wc -l) files, $(du -sh "$OUT_DIR" | cut -f1))"
