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


_open_logs: dict = {"at": 0.0, "paths": set()}
MAX_OPEN_LOGS = 200


def _is_open_log(path: str) -> bool:
    """A log by its name or folder that the /var/log and container readers do not already cover."""
    # 000123.log is a database or queue segment (RocksDB, Kafka), not a log
    if "/." in path:  # editors and caches in home folders
        return False
    if path.startswith(("/var/log/", "/var/lib/docker/", "/var/lib/containers/", "/proc/", "/dev/", "/run/")):
        return False
    name, folder = os.path.basename(path), os.path.basename(os.path.dirname(path))
    return (name.endswith(".log") or folder in ("log", "logs")) and not re.fullmatch(r"\d+\.log", name) \
        and _is_collectable_log(path)


def _real_files(paths: set[str]) -> list[str]:
    """These folders can belong to normal users: a log swapped for a link to /etc/shadow is not read."""
    return sorted(p for p in paths if os.path.isfile(p) and os.path.realpath(p) == p)


def open_log_files(proc: str = "/proc", every: float = 60.0) -> list[str]:
    """Log files outside /var/log that a running program has open for writing (PostgreSQL on RHEL, /opt apps)."""
    # ponytail: a program that opens its file only for each write can be missed, and at most
    # MAX_OPEN_LOGS files are followed; list the path in collect.files for those
    if time.monotonic() - _open_logs["at"] < every and _open_logs["at"]:
        return _real_files(_open_logs["paths"])
    _open_logs["at"] = time.monotonic()
    paths: set[str] = set(_real_files(_open_logs["paths"]))
    _open_logs["paths"] = paths
    for fd in glob.iglob(f"{proc}/[0-9]*/fd/*"):
        try:
            path = os.readlink(fd)
            if path in paths or not path.startswith("/") or not _is_open_log(path):
                continue
            pid_dir, number = fd.rsplit("/fd/", 1)
            flags = re.search(r"flags:\s*(\d+)", Path(f"{pid_dir}/fdinfo/{number}").read_text())
            if not flags or not int(flags.group(1), 8) & 3:
                continue  # read-only
            # inside a container the same path is another file
            if not os.path.samestat(os.stat(fd), os.stat(path)) or not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                if b"\x00" in fh.read(1024):
                    continue
        except (OSError, ValueError):
            continue
        if len(paths) >= MAX_OPEN_LOGS:
            break
        paths.add(path)
    return _real_files(paths)


# What the docker_event decoder knows; health checks, attach, resize and the like are noise.
_CONTAINER_ACTIONS = {"create", "start", "die", "kill", "oom", "destroy", "remove", "pull", "delete", "untag", "commit",
                      "archive-path", "extract-to-dir", "unpause", "pause", "export", "connect", "exec"}
_SHELL = re.compile(r"^(?:/usr)?(/bin/)?(bash|sh|dash|zsh|fish)$")
_docker_poll: dict = {"at": 0.0, "stopping": {}}


def container_event(kind: str, action: str, name: str, *, image: str = "", network: str = "", shell: str = "",
                    exit_code: str = "", stopped: bool = False, ts: float | None = None) -> dict | None:
    """One container event as a line for the docker_event decoder."""
    if action not in _CONTAINER_ACTIONS or not name:
        return None
    line = f"dockerd: {kind} {action} {name}"
    for key, value in (("image", image), ("network", network), ("shell", shell), ("exit", exit_code)):
        if value:
            line += f" {key}={value}"
    return {"source": "docker:events", "raw": line + (" stopped" if stopped else ""), "ts": ts or time.time(), "kind": "docker"}


def parse_docker_event(obj: dict, stopping: dict) -> dict | None:
    """One line of `docker events --format {{json .}}`; stopping remembers who was asked to stop."""
    actor = obj.get("Actor") or {}
    attrs = actor.get("Attributes") or {}
    kind, action = str(obj.get("Type") or ""), str(obj.get("Action") or "")
    ident = str(actor.get("ID") or "")
    ts = float(obj.get("timeNano") or 0) / 1e9 or float(obj.get("time") or 0)
    shell = ""
    if action.startswith("exec_start:"):
        # only somebody opening a shell: health checks run an exec every few seconds
        match = _SHELL.match(action[11:].strip())
        if not match:
            return None
        action, shell = "exec", (match.group(1) or "") + match.group(2)
    if kind == "container" and action == "kill" and str(attrs.get("signal")) not in ("1", "10", "12"):  # reload signals
        stopping[ident] = ts
    name = str(attrs.get("name") or ident)
    image = str(attrs.get("image") or "")
    if kind == "image":
        name = image = str(attrs.get("name") or ident)
    elif kind == "network" and action == "connect":
        return container_event("container", action, str(attrs.get("container") or "")[:12], network=name, ts=ts)
    stopped = action == "die" and stopping.pop(ident, None) is not None
    return container_event(kind, action, name, image=image, shell=shell,
                           exit_code=str(attrs.get("exitCode") or "") if action == "die" else "", stopped=stopped, ts=ts)


def docker_events(spool: Spool, every: float = 10.0) -> list[dict]:
    """Container start/stop/crash/exec events since the last poll. Podman's arrive through the journal."""
    # dockerd too: on RHEL the docker command can be podman
    docker = shutil.which("docker")
    if not docker or not shutil.which("dockerd") or time.monotonic() - _docker_poll["at"] < every and _docker_poll["at"]:
        return []
    _docker_poll["at"] = time.monotonic()
    now = f"{time.time():.6f}"
    since = spool.get_state("docker_events_since")
    if not since:
        spool.set_state("docker_events_since", now)
        return []
    try:
        proc = subprocess.run([docker, "events", "--since", since, "--until", now, "--format", "{{json .}}"],
                              capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []  # the same window is asked again next time
    spool.set_state("docker_events_since", now)
    events = []
    for line in proc.stdout.splitlines():
        try:
            event = parse_docker_event(json.loads(line), _docker_poll["stopping"])
        except (ValueError, TypeError, AttributeError):
            continue
        if event:
            events.append(event)
    if len(_docker_poll["stopping"]) > 1000:
        _docker_poll["stopping"].clear()
    return events


def _docker_root() -> str:
    try:
        return str(json.loads(Path("/etc/docker/daemon.json").read_text(encoding="utf-8")).get("data-root") or "/var/lib/docker")
    except (OSError, ValueError, AttributeError):
        return "/var/lib/docker"


_CTR_LOG = re.compile(r"^\d{4}-\d\d-\d\dT\S+ (?:stdout|stderr) [FP] ")


def tail_docker(spool: Spool) -> list[dict]:
    # rotated *-json.log.1 is finished by read_new_lines; globbing it too would send it twice
    patterns = [f"{_docker_root()}/containers/*/*-json.log",
                "/var/lib/containers/storage/overlay-containers/*/userdata/ctr.log"]
    events = []
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)):
            folder = Path(path).parent
            container = (folder.parent if folder.name == "userdata" else folder).name[:12]
            for line in read_new_lines(spool, path, **_TAIL_LIMITS):
                raw = _CTR_LOG.sub("", line)
                try:
                    obj = json.loads(line)
                    if "log" in obj:
                        raw = str(obj["log"] or line).rstrip()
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
    if obj.get("PODMAN_EVENT"):
        action = {"died": "die"}.get(str(obj["PODMAN_EVENT"]), str(obj["PODMAN_EVENT"]))
        code = str(obj.get("PODMAN_EXIT_CODE") or "") if action == "die" else ""
        # ponytail: podman does not say who ended it; 137/143 (kill/term) counts as a normal stop
        # exec stays a plain log line: podman also writes one for every health check
        event = None if action == "exec" else container_event(
            str(obj.get("PODMAN_TYPE") or "container"), action,
            str(obj.get("PODMAN_NAME") or obj.get("PODMAN_ID") or ""), image=str(obj.get("PODMAN_IMAGE") or ""),
            exit_code=code, stopped=code in ("137", "143"), ts=ts)
        if event:
            return event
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
