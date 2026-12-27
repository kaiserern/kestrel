"""Log readers: file tailing, journald, docker json logs."""
from __future__ import annotations

import glob
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from .spool import Spool

MAX_LINE_BYTES = 4000


def _decode_line(raw: bytes, maxlen: int = MAX_LINE_BYTES) -> str:
    text = raw.decode("utf-8", "replace").replace("\x00", " ")
    return text.rstrip("\r\n")[:maxlen]


def read_new_lines(spool: Spool, path: str, max_bytes: int = 2_000_000, max_lines: int = 1000) -> list[str]:
    """Read appended lines from a log file, tracking inode+offset in spool state."""
    key = f"off:{path}"
    try:
        st = os.stat(path)
    except OSError:
        return []
    saved = spool.get_state(key)
    inode, offset = (None, 0)
    if saved:
        try:
            parsed = json.loads(saved)
            inode, offset = parsed.get("ino"), int(parsed.get("off", 0))
        except Exception:
            inode, offset = None, 0
    if inode != st.st_ino or st.st_size < offset:
        offset = 0  # rotated or truncated
    if st.st_size == offset:
        return []
    to_read = min(max_bytes, st.st_size - offset)
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(to_read)
    except OSError:
        return []
    new_offset = offset + len(data)
    if b"\n" in data and not data.endswith(b"\n"):
        # keep the incomplete last line for the next poll
        cut = data.rfind(b"\n") + 1
        new_offset = offset + cut
        data = data[:cut]
    spool.set_state(key, json.dumps({"ino": st.st_ino, "off": new_offset}))
    lines = [_decode_line(x) for x in data.splitlines()]
    lines = [x for x in lines if x.strip()]
    return lines[-max_lines:]


def tail_files(spool: Spool, patterns: list[str], kind: str = "file") -> list[dict]:
    events = []
    seen: set[str] = set()
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)):
            if path in seen or not os.path.isfile(path):
                continue
            seen.add(path)
            for line in read_new_lines(spool, path):
                events.append({"source": f"file:{path}", "raw": line, "ts": time.time(), "kind": kind})
    return events


def tail_docker(spool: Spool) -> list[dict]:
    patterns = ["/var/lib/docker/containers/*/*-json.log", "/var/lib/docker/containers/*/*-json.log.*"]
    events = []
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)):
            container = Path(path).parent.name[:12]
            for line in read_new_lines(spool, path):
                raw = line
                try:
                    obj = json.loads(line)
                    raw = str(obj.get("log") or line).rstrip()
                except Exception:
                    pass
                if raw.strip():
                    events.append({"source": f"docker:{container}", "raw": raw, "ts": time.time(), "kind": "docker"})
    return events


def parse_journal_entry(obj: dict) -> dict | None:
    """Convert one `journalctl -o json` object to an event dict."""
    if not isinstance(obj, dict):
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
    unit = obj.get("_SYSTEMD_UNIT") or obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or "journal"
    return {"source": f"journald:{unit}", "raw": msg[:MAX_LINE_BYTES], "ts": ts, "kind": "journald"}


def tail_journald(spool: Spool, units: list[str], max_lines: int = 500) -> list[dict]:
    """Poll new journal entries since the last cursor. No-op when journalctl is unavailable."""
    journalctl = shutil.which("journalctl")
    if not journalctl:
        return []
    cursor = spool.get_state("journal_cursor") or ""
    cmd = [journalctl, "-o", "json", "--no-pager", "-n", str(max_lines), "--reverse=false"]
    if cursor:
        cmd.append(f"--after-cursor={cursor}")
    else:
        cmd.append("--since=-5 minutes")
    for unit in units:
        cmd += ["-u", unit]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except Exception:
        return []
    if proc.returncode != 0:
        return []
    events = []
    last_cursor = cursor
    for line in proc.stdout.splitlines():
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
