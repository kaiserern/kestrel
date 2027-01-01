"""Daily threat-intelligence feeds for the existing IoC matcher.

The matcher already reads IPs/domains/sha256 from ``ALDFLEET_IOC_FILE``.  This
module refreshes that file from public, plain-text/CSV feeds, validates every
entry before it can raise an alert, and keeps the previous good file if all
downloads fail.  No secret or API key is required for the default public feeds;
sources can be replaced with ``ALDFLEET_IOC_FEED_URLS``.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import yaml

from ..config import Settings
from ..store import Store

MAX_BYTES = 8 * 1024 * 1024
MAX_ITEMS = 100_000
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
FEED_FIELDS = ("url", "domain", "host", "ip", "ip_address", "sha256_hash", "sha256", "hash")
# URL feeds list files on these; the site itself is not an indicator and would match daily work.
# ponytail: short fixed list; move it to the settings when a feed brings in another shared site.
SHARED_SITES = {"github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gitlab.com", "bitbucket.org",
                "drive.google.com", "docs.google.com", "drive.usercontent.google.com", "www.dropbox.com", "dropbox.com",
                "onedrive.live.com", "1drv.ms", "cdn.discordapp.com", "pastebin.com", "archive.org"}
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
HEX64 = re.compile(r"^[a-f0-9]{64}$", re.I)


def _valid_domain(value: str) -> bool:
    value = value.strip().strip(".").lower()
    if value.startswith(("http://", "https://")):
        from urllib.parse import urlsplit
        value = urlsplit(value).hostname or ""
    if not DOMAIN_RE.match(value):
        return False
    return value not in SHARED_SITES and not value.endswith((".local", ".internal", ".example"))


def _host_of(value: str) -> str:
    value = (value or "").strip().lower()
    if value.startswith(("http://", "https://")):
        from urllib.parse import urlsplit
        return (urlsplit(value).hostname or "").lower()
    return value


def parse_feed(text: str, source: str = "") -> dict:
    """Extract validated IPv4 / domain / sha256 indicators from text or CSV."""
    out = {"ips": set(), "domains": set(), "hashes": set()}
    text = text or ""
    # CSV feed (URLhaus-style): header has url/domain/ip/hash fields.
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", ";"))]
    # URLhaus puts the CSV header in the last comment line above the data
    comment = ""
    for ln in text.splitlines():
        if ln.strip() and not ln.lstrip().startswith(("#", ";")):
            break
        comment = ln.lstrip("#; \t") or comment
    if lines and "," in comment and any(f.strip(' "').lower() in FEED_FIELDS for f in comment.split(",")):
        lines.insert(0, comment)
    header = None
    if lines and ("," in lines[0] or "\t" in lines[0]):
        try:
            delimiter = "\t" if "\t" in lines[0] and "," not in lines[0] else ","
            reader = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delimiter)
            fields = [str(f or "").strip().lower() for f in (reader.fieldnames or [])]
            if any(f in fields for f in FEED_FIELDS):
                header = fields
                for row in reader:
                    vals = {str(k or "").lower(): (v or "") for k, v in row.items()}
                    url = vals.get("url") or vals.get("uri") or ""
                    host = _host_of(vals.get("host") or vals.get("domain") or vals.get("hostname") or url)
                    if host:
                        if IP_RE.match(host):
                            try:
                                ipaddress.IPv4Address(host)
                                out["ips"].add(host)
                            except ValueError:
                                pass
                        elif _valid_domain(host):
                            out["domains"].add(host.strip("."))
                    for key in ("ip", "ip_address", "ipaddress", "ip_address"):
                        if vals.get(key):
                            v = vals[key].strip()
                            try:
                                ipaddress.IPv4Address(v)
                                out["ips"].add(v)
                            except ValueError:
                                pass
                    for key in ("sha256_hash", "sha256", "hash"):
                        h = (vals.get(key) or "").strip().lower()
                        if HEX64.match(h):
                            out["hashes"].add(h)
                    if len(out["ips"]) + len(out["domains"]) + len(out["hashes"]) >= MAX_ITEMS:
                        break
                return out
        except Exception:  # noqa: BLE001 - malformed CSV falls back to plain lines
            out = {"ips": set(), "domains": set(), "hashes": set()}
    for line in lines[:MAX_ITEMS]:
        token = line.strip()
        if not token:
            continue
        # strip common comment prefixes / CSV first column / adblock-style markers
        token = token.split(",")[0].strip().strip("\"'")
        token = token.lstrip("|").rstrip("^").strip()
        if len(token.split()) > 1:
            # hosts-file syntax: "0.0.0.0 bad.example" or "127.0.0.1 bad.example"
            parts = token.split()
            token = parts[-1]
        if token.startswith(("http://", "https://")):
            token = _host_of(token)
        if IP_RE.match(token):
            try:
                ipaddress.IPv4Address(token)
                out["ips"].add(token)
            except ValueError:
                pass
        elif HEX64.match(token):
            out["hashes"].add(token.lower())
        elif _valid_domain(token):
            out["domains"].add(token.strip(".").lower())
    return out


def _download(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "alderson-fleet/ioc-feed-updater (security telemetry)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("feed larger than 8 MB")
    return raw.decode("utf-8", "replace")


def refresh(store: Store, settings: Settings, *, fetcher=None, force: bool = False, now: datetime | None = None) -> dict:
    """Fetch all configured feeds, write the merged YAML, record health."""
    now = now or datetime.now(timezone.utc)
    state = store.query_one("SELECT * FROM ioc_feed_state WHERE id = 1") or {}
    urls = list(getattr(settings, "ioc_feed_urls", []) or [])
    if not getattr(settings, "ioc_feed_enabled", False) or not urls:
        return {"skipped": True, "reason": "IOC feed disabled or no URLs", "counts": {}}
    last_run = state.get("last_run")
    if not force and last_run and (now - last_run).total_seconds() < 20 * 3600:
        return {"skipped": True, "reason": "refreshed within 20 hours", "last_run": last_run.isoformat(), "counts": state.get("counts") or {}}
    fetcher = fetcher or _download
    merged = {"ips": set(), "domains": set(), "hashes": set()}
    errors: list[str] = []
    used: list[str] = []
    for url in urls:
        try:
            parsed = parse_feed(fetcher(url), url)
            for key in merged:
                merged[key].update(parsed[key])
            used.append(url)
        except Exception as exc:  # noqa: BLE001 - one dead feed must not stop the others
            errors.append(f"{url}: {type(exc).__name__}: {exc}"[:300])
    target = Path(getattr(settings, "ioc_file", "") or (Path(getattr(settings, "state_dir", "/var/lib/alderson-fleet")) / "iocs.yaml"))
    counts = {k: len(v) for k, v in merged.items()}
    ok = bool(used)
    error = "; ".join(errors)[:1000]
    if ok and (sum(counts.values()) > 0):
        payload = {
            "version": 1,
            "updated": now.strftime("%Y-%m-%d"),
            "source": "feed:" + ",".join(used),
            "ips": sorted(merged["ips"]),
            "domains": sorted(merged["domains"]),
            "hashes": sorted(merged["hashes"]),
        }
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(".tmp")
            tmp.write_text(yaml.safe_dump(payload, sort_keys=False, width=120), encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, target)
        except Exception as exc:  # noqa: BLE001
            ok = False
            error = f"write {target}: {type(exc).__name__}: {exc}"[:500]
    else:
        ok = False
        error = error or "all feeds returned no valid indicators"
    store.execute(
        "INSERT INTO ioc_feed_state(id, last_run, last_ok, counts, error) VALUES (1, %s, %s, %s::jsonb, %s) "
        "ON CONFLICT (id) DO UPDATE SET last_run=now(), last_ok=CASE WHEN %s THEN now() ELSE ioc_feed_state.last_ok END, "
        "counts=EXCLUDED.counts, error=EXCLUDED.error",
        (now, now if ok else None, json.dumps(counts), error, ok),
    )
    return {"skipped": False, "ok": ok, "counts": counts, "errors": errors, "file": str(target), "used": used}


def ensure_daily(store: Store, settings: Settings) -> dict:
    """Scheduler hook: refresh if the last successful run is older than a day."""
    if not getattr(settings, "ioc_feed_enabled", False):
        return {"skipped": True}
    state = store.query_one("SELECT last_ok, last_run FROM ioc_feed_state WHERE id = 1")
    now = datetime.now(timezone.utc)
    last_ok = (state or {}).get("last_ok")
    last_run = (state or {}).get("last_run")
    if last_ok and (now - last_ok).total_seconds() < 24 * 3600:
        return {"skipped": True, "last_run": last_ok.isoformat()}
    # a failed attempt may retry after an hour; a successful one waits a full day
    if last_run and (now - last_run).total_seconds() < 3600:
        return {"skipped": True, "last_run": last_run.isoformat(), "failed_recently": True}
    return refresh(store, settings, force=True, now=now)
