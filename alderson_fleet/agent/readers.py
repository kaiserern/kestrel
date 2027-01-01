"""Log readers: file tailing, journald, docker json logs."""
from __future__ import annotations

import glob
import itertools
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

from .spool import Spool

MAX_LINE_BYTES = 4000


def _decode_line(raw: bytes, maxlen: int = MAX_LINE_BYTES) -> str:
    text = raw.decode("utf-8", "replace").replace("\x00", " ")
    return text.rstrip("\r\n")[:maxlen]


def _read_chunk(path: str, offset: int, max_bytes: int, max_lines: int, final: bool = False) -> tuple[list[str], int]:
    """Read up to max_lines whole lines from offset; the returned offset covers only what was consumed."""
    with open(path, "rb") as fh:
        fh.seek(offset)
        data = fh.read(max_bytes)
    # keep an incomplete last line for the next poll, unless nothing more will be
    # appended (rotated file) or one line alone fills the whole buffer
    cut = data.rfind(b"\n") + 1
    if len(data) < max_bytes and final or len(data) == max_bytes and not cut:
        cut = len(data)
    raw = data[:cut].splitlines(keepends=True)[:max_lines]
    lines = [_decode_line(x) for x in raw]
    return [x for x in lines if x.strip()], offset + sum(len(x) for x in raw)


def _rotated_path(path: str, inode: int) -> str | None:
    """Where logrotate/docker moved the file we were reading (secure.1, secure-20261228, ...)."""
    # ponytail: a file already compressed or moved to another directory is not followed;
    # use delaycompress, or read .gz here if that ever matters
    stem = os.path.basename(path).split(".")[0]
    try:
        with os.scandir(os.path.dirname(path) or ".") as entries:
            for entry in entries:
                if entry.name.startswith(stem) and entry.path != path and entry.stat().st_ino == inode:
                    return entry.path
    except OSError:
        pass
    return None


def read_new_lines(spool: Spool, path: str, max_bytes: int = 2_000_000, max_lines: int = 10_000,
                   first_bytes: int | None = None) -> list[str]:
    """Read appended lines from a log file, tracking inode+offset in spool state.

    At most max_lines per call; the rest stays for the next poll, nothing is skipped.
    first_bytes limits the history read from a file seen for the first time.
    """
    key = f"off:{path}"
    try:
        st = os.stat(path)
    except OSError:
        return []
    inode, offset = None, 0
    try:
        parsed = json.loads(spool.get_state(key) or "{}")
        inode, offset = parsed.get("ino"), int(parsed.get("off", 0))
    except Exception:
        pass
    try:
        if inode is None:
            offset = max(0, st.st_size - (first_bytes or max_bytes))  # first sight: recent history only
        elif inode != st.st_ino:
            old = _rotated_path(path, inode)
            if old:
                lines, new_offset = _read_chunk(old, offset, max_bytes, max_lines, final=True)
                if new_offset > offset:
                    spool.set_state(key, json.dumps({"ino": inode, "off": new_offset}))
                    return lines
            offset = 0
        elif st.st_size < offset:
            offset = 0  # truncated
        lines, new_offset = _read_chunk(path, offset, max_bytes, max_lines)
    except OSError:
        return []
    if inode != st.st_ino or new_offset != offset or offset == 0:
        spool.set_state(key, json.dumps({"ino": st.st_ino, "off": new_offset}))
    return lines


_SKIP_LOG_EXT = (".gz", ".xz", ".bz2", ".zst", ".zip", ".lz4", ".sqlite", ".db", ".journal", ".rpm", ".deb", ".so", ".pcap")
# secure-20261228, messages.1: read_new_lines already finishes these through the live file's
# inode; reading them under their own name sent the same lines (and alerts) again.
# app-20261228.log is still read: many applications name their live file like that.
_ROTATED_LOG = re.compile(r"(\.\d+|-\d{8}(-?\d{1,10})?)$")
_SYSSTAT_BINARY = re.compile(r"/(sa|sysstat)/sa\d+$")
# What rsyslog writes from the journal on RHEL and Debian/Ubuntu.
_SYSLOG_COPIES = {f"/var/log/{n}" for n in (
    "messages", "secure", "cron", "maillog", "spooler",
    "syslog", "auth.log", "kern.log", "mail.log", "daemon.log", "user.log", "cron.log")}
# Per file and poll (2 s). The old 32 KB/300 lines let any file above 150 lines/s lag forever.
_TAIL_LIMITS = {"max_bytes": 1_000_000, "max_lines": 5_000, "first_bytes": 32_000}


def _is_collectable_log(path: str) -> bool:
    low = path.lower()
    if any(low.endswith(ext) for ext in _SKIP_LOG_EXT):
        return False
    if "/var/log/journal/" in low or low.endswith(("/wtmp", "/btmp", "/lastlog", "/tallylog", "/faillog")):
        return False
    if _ROTATED_LOG.search(low) or _SYSSTAT_BINARY.search(low):
        return False
    if low == "/var/log/alderson-fleet/agent.log":
        return False
    # The auditd collector reads this file once and feeds both detection (raw
    # lines) and audit_events (joined records); reading it here too duplicated
    # every audit line and saturated the manager on busy hosts.
    if low == "/var/log/audit/audit.log":
        return False
    return True


def _glob_files(pattern: str) -> list[str]:
    if "**" not in pattern:
        return sorted(p for p in glob.glob(pattern) if os.path.isfile(p) and _is_collectable_log(p))
    # Avoid expanding the binary journal store or other skipped subtrees at all.
    prefix = pattern.split("**", 1)[0].rstrip("/") or "/"
    found: list[str] = []
    for root, dirs, files in os.walk(prefix):
        dirs[:] = sorted(d for d in dirs if not (os.path.join(root, d) == "/var/log/journal" or os.path.join(root, d) == "/var/log/private"))
        for name in sorted(files):
            path = os.path.join(root, name)
            if not os.path.islink(path) and _is_collectable_log(path):
                found.append(path)
    return found


def tail_files(spool: Spool, patterns: list[str], kind: str = "file", journal_all: bool = False) -> list[dict]:
    """New lines of every matching file.

    journal_all: the whole journal is collected too, so wildcards skip rsyslog's copies of it.
    """
    # ponytail: a host that receives remote syslog into these files must list them by name
    # in collect.files (an exact path is never skipped)
    events = []
    seen: set[str] = set()
    for pattern in patterns:
        for path in _glob_files(pattern):
            if path in seen or (journal_all and "*" in pattern and path in _SYSLOG_COPIES):
                continue
            seen.add(path)
            for line in read_new_lines(spool, path, **_TAIL_LIMITS):
                events.append({"source": f"file:{path}", "raw": line, "ts": time.time(), "kind": kind})
    return events


def tail_docker(spool: Spool) -> list[dict]:
    # rotated *-json.log.1 is finished by read_new_lines; globbing it too would send it twice
    patterns = ["/var/lib/docker/containers/*/*-json.log"]
    events = []
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)):
            container = Path(path).parent.name[:12]
            for line in read_new_lines(spool, path, **_TAIL_LIMITS):
                raw = line
                try:
                    obj = json.loads(line)
                    raw = str(obj.get("log") or line).rstrip()
                except Exception:
                    pass
                if raw.strip():
                    events.append({"source": f"docker:{container}", "raw": raw, "ts": time.time(), "kind": "docker"})
    return events


SKIP_JOURNAL_UNITS = {"alderson-fleet-agent.service", "alderson-fleet-manager.service"}


def parse_journal_entry(obj: dict) -> dict | None:
    """Convert one `journalctl -o json` object to an event dict."""
    if not isinstance(obj, dict):
        return None
    # Never ingest our own agent/manager logs: every ingested batch would make the
    # manager log another request line, creating a feedback loop and spool backlog.
    if str(obj.get("_SYSTEMD_UNIT") or "") in SKIP_JOURNAL_UNITS:
        return None
    msg = obj.get("MESSAGE")
    if isinstance(msg, list):
        try:
            msg = bytes(msg).decode("utf-8", "replace")
        except Exception:
            msg = " ".join(str(x) for x in msg)
    msg = str(msg or "").strip()
    if not msg:
        return None
    ts_usec = obj.get("__REALTIME_TIMESTAMP")
    ts = float(ts_usec) / 1_000_000 if str(ts_usec or "").isdigit() else time.time()
    # SYSLOG_IDENTIFIER first: sudo logs inside a session scope whose _SYSTEMD_UNIT is
    # user@0.service; the identifier (sudo, sshd, CRON) is what the decoders key on.
    unit = obj.get("SYSLOG_IDENTIFIER") or obj.get("_SYSTEMD_UNIT") or obj.get("_COMM") or "journal"
    return {"source": f"journald:{unit}", "raw": msg[:MAX_LINE_BYTES], "ts": ts, "kind": "journald"}


def journal_terms(units: list[str]) -> list[str]:
    """journalctl match terms for the configured units.

    A unit name matches both the systemd unit and the syslog identifier: on RHEL sshd
    logs as `sshd.service`/`sshd`, on Ubuntu as `ssh.service` and sudo/auditd have no
    unit of their own (identifier only). `-u` alone misses those, so use field matches
    joined with `+` (OR between terms). A single `*` or `all` means every journal entry.
    """
    terms: list[str] = []
    if any(str(raw or "").strip().lower() in ("*", "all") for raw in units or []):
        return []
    for raw in units:
        unit = str(raw or "").strip()
        if not unit:
            continue
        name = unit[:-8] if unit.endswith(".service") else unit
        for term in (f"_SYSTEMD_UNIT={name}.service", f"SYSLOG_IDENTIFIER={name}"):
            if term not in terms:
                terms.append(term)
    return terms


def tail_journald(spool: Spool, units: list[str], max_lines: int = 5000) -> list[dict]:
    """Poll new journal entries since the last cursor. No-op when journalctl is unavailable.

    Oldest first, at most max_lines per call; the cursor covers only what was read, so the
    rest of a burst stays for the next poll. `-n` would keep the newest lines and skip the rest.
    """
    journalctl = shutil.which("journalctl")
    if not journalctl:
        return []
    cursor = spool.get_state("journal_cursor") or ""
    # journalctl's --reverse is a flag without a value; "--reverse=false" fails with
    # "option '--reverse' doesn't allow an argument" and the reader silently returned [].
    cmd = [journalctl, "-o", "json", "--no-pager"]
    if cursor:
        cmd.append(f"--after-cursor={cursor}")
    else:
        cmd.append("--since=-5 minutes")
    terms = journal_terms(units)
    all_units = any(str(raw or "").strip().lower() in ("*", "all") for raw in units or [])
    if not terms and not all_units:
        return []
    if terms:
        cmd.append(terms[0])
        for term in terms[1:]:
            cmd += ["+", term]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return []
    timer = threading.Timer(20, proc.kill)
    timer.start()
    try:
        lines = list(itertools.islice(proc.stdout, max_lines))
    finally:
        timer.cancel()
        proc.kill()
        proc.stdout.close()
        proc.wait()
    events = []
    last_cursor = cursor
    for line in lines:
        try:
            obj = json.loads(line)
        except Exception:
            continue
        cursor_val = obj.get("__CURSOR")
        if cursor_val:
            last_cursor = cursor_val
        ev = parse_journal_entry(obj)
        if ev:
            events.append(ev)
    if last_cursor and last_cursor != cursor:
        spool.set_state("journal_cursor", last_cursor)
    return events
