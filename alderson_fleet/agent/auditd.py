"""Auditd process collector and a small, additive rule installer.

The agent runs as root on the monitored host.  It writes one marked file in
``/etc/audit/rules.d`` (never edits other rules), asks auditd to load it, then
tails the audit log.  Records of one audit serial are joined so an alert can
name the user, the executable, its parent and the arguments instead of only a
raw log line.  Every failure is reported to the agent log and never stops the
log collector or the sender.
"""
from __future__ import annotations

import hashlib
import json
import glob
import os
import platform
import pwd
import re
import shutil
import subprocess
import time
from pathlib import Path

from .fim import expand_paths

RULES_PATH = "/etc/audit/rules.d/60-alderson.rules"
AUDIT_LOG = "/var/log/audit/audit.log"
MARKER = "# Managed by Alderson Fleet - do not edit this block by hand"
EXECVE_SYSCALLS = {"59", "221", "322", "11", "281"}  # x86_64, aarch64, i386, arm
NETWORK_SYSCALLS = {
    # connect, accept, accept4, bind, listen across x86_64, aarch64 and i386/arm
    "42": "connect", "43": "accept", "288": "accept4", "49": "bind", "50": "listen",
    "203": "connect", "202": "accept", "242": "accept", "200": "bind", "201": "listen",
    "362": "connect", "289": "accept4", "361": "bind", "284": "listen",
}
SOCKADDR_RE = re.compile(r"saddr=([0-9A-Fa-f]+)")
AUDIT_RAW_KEEP_TYPES = {
    "SYSCALL", "EXECVE", "USER_CMD", "USER_LOGIN", "USER_START", "LOGIN", "ADD_USER", "DEL_USER",
    "USER_MGMT", "GRP_MGMT", "SERVICE_START", "SERVICE_STOP", "CONFIG_CHANGE", "AVC", "ANOM_ABEND",
    "SECCOMP", "USER_ACCT", "CRED_ACQ", "CRED_DISP", "SYSTEM_BOOT", "SYSTEM_SHUTDOWN",
    "USER_AUTH", "USER_ERR", "USER_END", "USER_LOGOUT", "USER_CHAUTHTOK", "ADD_GROUP", "DEL_GROUP",
    "USER_ROLE_CHANGE", "MAC_STATUS", "MAC_POLICY_LOAD", "KERN_MODULE", "ANOM_PROMISCUOUS",
    "DAEMON_START", "DAEMON_END", "DAEMON_ABORT", "DAEMON_CONFIG",
}
# Only these paths get a kernel watch: a recursive watch on /home, /opt or /srv logs every write of
# every application there. FIM scans still cover them.
WATCH_PREFIXES = ("/etc", "/boot", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
                  "/usr/lib/systemd", "/root/.ssh", "/var/spool/cron", "/var/www", "/usr/share/nginx/html")
# Reading one of these gives an attacker passwords or a login. The manager skips sshd, sudo and the like.
SECRET_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/ssh/ssh_host_*_key", "/root/.ssh/id_*", "/home/*/.ssh/id_*")
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash"}
NET_TOOLS = re.compile(r"(?:python|perl|ruby|php|lua|node|nc|ncat|socat|telnet|openssl)[0-9.]*$")
BARE_SHELL_RE = re.compile(r"(?:sudo\s+(?:-\S+\s+)*)?(?:/\S*/)?(?:ba|da|z|k|a)?sh(?:\s+-\S*)*\s*$")
MAX_ROTATED = 20

_LINE_RE = re.compile(r"^type=([A-Z0-9_]+)\s+msg=audit\((?P<ts>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*(?P<body>.*)$")
_FIELD_RE = re.compile(r'([A-Za-z0-9_]+(?:\[\d+\])?)=("(?:[^"\\]|\\.)*"|\S+)')
# auditd writes these strings as "quoted" or, with unusual characters, as bare hex. Every other bare
# value is a number: uid=1000 must not be read as hex.
_HEX_FIELD_RE = re.compile(r"a\d+|comm|exe|name|proctitle|cwd|key|acct|cmd")
_PATH_RANK = {"CREATE": 0, "NORMAL": 1, "DELETE": 2, "PARENT": 3}
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(value) -> str:
    return _CTRL_RE.sub("", str(value or ""))


def _unquote(value: str, is_text: bool) -> str:
    value = value or ""
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return _clean(value[1:-1].replace('\\"', '"').replace("\\\\", "\\"))
    if value == "(null)":
        return ""
    if is_text and len(value) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", value):
        try:
            return _clean(bytes.fromhex(value).replace(b"\0", b" ").decode("utf-8", "replace"))
        except ValueError:
            pass
    return _clean(value)


def _fields(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _FIELD_RE.finditer(body or ""):
        name, _, part = m.group(1).partition("[")
        value = _unquote(m.group(2), bool(_HEX_FIELD_RE.fullmatch(name)))
        # a long argument is split over a1[0]=, a1[1]=, ...
        out[name] = out.get(name, "") + value if part else value
    return out


def _int(value, default: int | None = None):
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return default


def _id(value) -> int | None:
    """A uid or session id; 4294967295 means "not set" (a daemon or kernel action)."""
    number = _int(value)
    return number if number is not None and 0 <= number < 2**31 else None


def _username(auid: int | None, uid: int | None) -> str:
    for value in (auid, uid):
        if value is not None:
            try:
                return pwd.getpwuid(value).pw_name
            except KeyError:
                continue
    return ""


def _proc_parent(ppid: int | None, cache: dict[int, dict]) -> tuple[str, str]:
    if not ppid or ppid <= 0:
        return "", ""
    cached = cache.get(ppid)
    if cached:
        return cached.get("comm", ""), cached.get("exe", "")
    try:
        comm = Path(f"/proc/{ppid}/comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        comm = ""
    try:
        exe = os.readlink(f"/proc/{ppid}/exe")
    except OSError:
        exe = ""
    if comm or exe:
        cache[ppid] = {"comm": comm[:120], "exe": exe[:300]}
    return comm[:120], exe[:300]


def _parse_sockaddr(body: str) -> tuple[str, str, int | None, str]:
    """Decode auditd SOCKADDR hex into (proto, address, port, raw_family)."""
    m = SOCKADDR_RE.search(body or "")
    if not m:
        return "", "", None, ""
    try:
        raw = bytes.fromhex(m.group(1))
    except ValueError:
        return "", "", None, ""
    if len(raw) < 4:
        return "", "", None, ""
    family = int.from_bytes(raw[:2], "little")
    port = int.from_bytes(raw[2:4], "big")
    if family == 2 and len(raw) >= 8:  # AF_INET
        addr = ".".join(str(b) for b in raw[4:8])
        return "tcp", addr, port, "inet"
    if family == 10 and len(raw) >= 24:  # AF_INET6
        try:
            import socket
            addr = socket.inet_ntop(socket.AF_INET6, raw[8:24])
        except Exception:  # noqa: BLE001
            addr = raw[8:24].hex()
        return "tcp6", addr, port, "inet6"
    if family == 1:  # AF_UNIX
        addr = raw[2:].split(b"\0", 1)[0].decode("utf-8", "replace").strip("\x00")
        return "unix", addr[:300], None, "unix"
    return "", "", None, str(family)


def _link_shell(ev: dict, cache: dict) -> None:
    """Mark a shell without a command that gets its input from the network.

    Two cases no single record shows: a script that connected out and then became or started a shell
    (reverse shell), and a download piped into a shell (two programs with the same parent)."""
    pid, ppid, ts = ev["pid"], ev["ppid"], float(ev["ts"])
    if ev.get("kind") == "network":
        if ev["action"] == "connect" and ev["proto"] in ("tcp", "tcp6") and NET_TOOLS.match(ev["exe"].rsplit("/", 1)[-1]):
            cache[("net", pid)] = (ts, f"{ev['addr']}:{ev['port']}")
        return
    if not ev["args"]:
        return
    name = ev["exe"].rsplit("/", 1)[-1]
    if name in ("curl", "wget"):
        cache[("get", ppid)] = (ts, ev["args"][:300])
    elif (name in SHELLS or name == "sudo") and BARE_SHELL_RE.match(ev["args"]):
        net = cache.get(("net", pid)) or cache.get(("net", ppid))
        if net and name in SHELLS and 0 <= ts - net[0] <= 300:
            ev["raw"]["shell_remote"] = net[1]
        got = cache.get(("get", ppid))
        # ponytail: the download has to start first; a shell that starts a moment earlier is missed
        if got and abs(ts - got[0]) <= 2:
            ev["raw"]["piped_from"] = got[1]

def build_event(buf: dict, cache: dict[int, dict] | None = None) -> dict | None:
    """Turn the collected audit records of one serial into a report row."""
    cache = cache if cache is not None else {}
    sys = buf.get("SYSCALL") or {}
    key = sys.get("key", "")
    syscall = sys.get("syscall", "")
    is_network = key == "alderson_net" or syscall in NETWORK_SYSCALLS
    if not (key.startswith("alderson") or syscall in EXECVE_SYSCALLS or buf.get("EXECVE") or buf.get("PATHS") or is_network):
        return None
    execve = buf.get("EXECVE") or {}
    argc = _int(execve.get("argc"), 0) or 0
    args = [execve.get(f"a{i}", "") for i in range(min(argc, 64)) if f"a{i}" in execve]
    if not args:
        args = [v for k, v in sorted(execve.items(), key=lambda kv: kv[0]) if re.fullmatch(r"a\d+", k)]
    argv = _clean(" ".join(a for a in args if a))[:3000]
    # the changed file first: auditd lists the parent directory before it, and a name can be relative
    cwd = buf.get("CWD") or ""
    paths = [os.path.normpath(os.path.join(cwd, name)) if cwd else name
             for _, name in sorted(buf.get("PATHS") or [], key=lambda p: p[0]) if name]
    path = _clean(paths[0] if paths else "")
    pid = _int(sys.get("pid"))
    ppid = _int(sys.get("ppid"))
    comm = _clean(sys.get("comm") or "")[:120]
    exe = _clean(sys.get("exe") or (args[0] if args else ""))[:300]
    if pid:
        if len(cache) > 20000:
            cache.clear()
        cache[pid] = {"comm": comm, "exe": exe}
    if key == "alderson_read" and os.getpid() in (pid, ppid):
        return None  # our own file scan
    parent_comm, parent_exe = _proc_parent(ppid, cache)
    parent_comm, parent_exe = _clean(parent_comm), _clean(parent_exe)
    auid, uid, euid = _id(sys.get("auid")), _id(sys.get("uid")), _id(sys.get("euid"))
    ev = {
        "serial": buf["serial"],
        "ts": buf["ts"],
        "pid": pid,
        "ppid": ppid,
        "auid": auid,
        "uid": uid,
        "euid": euid,
        "ses": _id(sys.get("ses")),
        "user_name": _username(auid, uid)[:100],
        "comm": comm,
        "exe": exe,
        "args": argv,
        "cwd": cwd[:300],
        "key": key[:64],
        "parent_comm": parent_comm,
        "parent_exe": parent_exe,
        "syscall": syscall[:16],
        "success": (sys.get("success") or "")[:16],
        "path": path[:500],
        "raw": {
            "type": "EXECVE" if buf.get("EXECVE") else "SYSCALL",
            "paths": paths[:8],
            "proctitle": _clean(buf.get("PROCTITLE") or "")[:500],
            "key": key,
        },
    }
    if is_network:
        action = NETWORK_SYSCALLS.get(syscall, "") or ("connect" if key == "alderson_net" and not buf.get("SOCKADDR") else "")
        proto, addr, port, family = _parse_sockaddr(buf.get("SOCKADDR") or "")
        ev["kind"] = "network"
        ev["action"] = action
        ev["proto"] = proto
        ev["addr"] = addr
        ev["port"] = port
        ev["family"] = family
        if action == "connect":
            ev["remote_addr"], ev["remote_port"] = addr, port
        else:
            ev["local_addr"], ev["local_port"] = addr, port
        ev["raw"]["sockaddr"] = _clean(buf.get("SOCKADDR") or "")[:300]
    _link_shell(ev, cache)
    return ev


def parse_records(lines: list[str], cache: dict[int, dict] | None = None, *,
                  pending: dict[int, dict] | None = None, flush: bool = False,
                  now: float | None = None) -> list[dict]:
    """Join audit records by serial.  Returns completed process events.

    ``pending``/``flush`` make this usable both for a batch test and for the
    streaming collector (keeping the last serial until the next one arrives).
    """
    cache = cache if cache is not None else {}
    pending = pending if pending is not None else {}
    out: list[dict] = []
    now = time.time() if now is None else now
    current: int | None = None
    for line in lines:
        m = _LINE_RE.match((line or "").strip())
        if not m:
            continue
        serial = int(m.group("serial"))
        if current is None:
            current = serial
        elif serial != current:
            old = pending.pop(current, None)
            if old:
                ev = build_event(old, cache)
                if ev:
                    out.append(ev)
            current = serial
        buf = pending.setdefault(serial, {"serial": serial, "ts": float(m.group("ts")),
                                          "first": now, "last": now})
        buf["last"] = now
        typ = m.group(1)
        body = m.group("body")
        if typ == "SYSCALL":
            buf["SYSCALL"] = _fields(body)
        elif typ == "EXECVE":
            part = _fields(body)
            args = buf.setdefault("EXECVE", part)
            if args is not part:  # many arguments: one serial, several EXECVE records
                for k, v in part.items():
                    args[k] = args.get(k, "") + v if f"{k}[" in body else v
        elif typ == "PATH":
            f = _fields(body)
            buf.setdefault("PATHS", []).append((_PATH_RANK.get(f.get("nametype", ""), 1), f.get("name", "")))
        elif typ == "CWD":
            buf["CWD"] = _fields(body).get("cwd", "")
        elif typ == "SOCKADDR":
            buf["SOCKADDR"] = body
        elif typ == "PROCTITLE":
            f = _fields(body)
            buf["PROCTITLE"] = f.get("proctitle", "")
    if flush:
        for serial in list(pending):
            ev = build_event(pending.pop(serial), cache)
            if ev:
                out.append(ev)
    else:
        # Flush stale partial events, but leave the newest serial open for its
        # remaining records (auditd writes PATH/EXECVE after SYSCALL).
        for serial, buf in list(pending.items()):
            if serial != current and now - float(buf.get("last", now)) > 5:
                ev = build_event(pending.pop(serial), cache)
                if ev:
                    out.append(ev)
    return out


class AuditCollector:
    """Incrementally read /var/log/audit/audit.log and join records."""

    def __init__(self, spool=None, path: str = AUDIT_LOG):
        self.spool = spool
        self.path = path
        self.pending: dict[int, dict] = {}
        self.cache: dict[int, dict] = {}
        self.offset = int(self._get_state("audit_offset", "0") or 0)
        self.inode = int(self._get_state("audit_inode", "0") or 0)
        self.behind = False
        self._next = (self.inode, self.offset)

    def _get_state(self, key: str, default: str = "") -> str:
        if self.spool is None:
            return default
        return self.spool.get_state(key, default) or default

    def _set_state(self, key: str, value) -> None:
        if self.spool is not None:
            self.spool.set_state(key, value)

    def poll_with_raw(self, max_bytes: int = 512 * 1024) -> tuple[list[str], list[dict]]:
        """Read new audit lines once: return raw lines and joined process events.

        The raw lines feed the normal detection pipeline; the joined events feed
        audit_events.  The generic /var/log collector skips audit.log, so the
        file is never read or uploaded twice.

        The position moves only on commit(), after the caller queued the result.
        """
        self.behind = False
        files = []  # audit.log first, then audit.log.1, .2, ... (older)
        for name in [self.path] + [f"{self.path}.{i}" for i in range(1, MAX_ROTATED)]:
            try:
                files.append((name, os.stat(name)))
            except OSError:
                continue
        if not files:
            return [], []
        inode, offset = self.inode, self.offset
        at = next((i for i, (_, st) in enumerate(files) if st.st_ino == inode), None)
        if at is None:  # first start: the current log; rotated out of reach: the oldest one left
            at, offset = (len(files) - 1 if inode else 0), 0
        elif files[at][1].st_size < offset:
            offset = 0
        while at > 0 and files[at][1].st_size <= offset:  # this rotated file is done, go to the newer one
            at, offset = at - 1, 0
        name, st = files[at]
        raw = b""
        if st.st_size > offset:
            try:
                with open(name, "rb") as fh:
                    if os.fstat(fh.fileno()).st_ino == st.st_ino:  # else rotated just now: next poll
                        fh.seek(offset)
                        raw = fh.read(max_bytes)
            except OSError:
                raw = b""
        # auditd may still be writing the last line: leave it for the next poll
        if at == 0 and len(raw) < max_bytes:
            raw = raw[:raw.rfind(b"\n") + 1]
        elif b"\n" in raw and len(raw) == max_bytes:
            raw = raw[:raw.rfind(b"\n") + 1]
        self._next = (st.st_ino, offset + len(raw))
        self.behind = bool(raw) and (at > 0 or offset + len(raw) < st.st_size)
        lines = raw.decode("utf-8", "replace").splitlines()
        events = parse_records(lines, self.cache, pending=self.pending, flush=False)
        # Network syscalls are reported as structured network_events; do not also queue
        # their raw audit records for the generic event pipeline (connect storms would
        # swamp the spool and detection workers).
        net_serials = {str(e.get("serial")) for e in events if e.get("kind") == "network"}
        for serial, buf in self.pending.items():
            sys_rec = buf.get("SYSCALL") or {}
            if sys_rec.get("key") == "alderson_net" or sys_rec.get("syscall") in NETWORK_SYSCALLS:
                net_serials.add(str(serial))

        def keep_raw(line: str) -> bool:
            m = _LINE_RE.match((line or "").strip())
            if not m:
                return False
            if m.group("serial") in net_serials:
                return False
            return m.group(1) in AUDIT_RAW_KEEP_TYPES

        return [line for line in lines if keep_raw(line)], events

    def commit(self) -> None:
        """Remember the position; call it once the last poll's result is safely queued."""
        if self._next != (self.inode, self.offset):
            self.inode, self.offset = self._next
            self._set_state("audit_offset", str(self.offset))
            self._set_state("audit_inode", str(self.inode))

    def poll(self, max_bytes: int = 512 * 1024) -> list[dict]:
        events = self.poll_with_raw(max_bytes)[1]
        self.commit()
        return events

    def flush(self) -> list[dict]:
        return parse_records([], self.cache, pending=self.pending, flush=True)


def raw_event_ts(line: str) -> float | None:
    """Timestamp of an audit record line, if present."""
    m = _LINE_RE.match((line or "").strip())
    if not m:
        return None
    try:
        return float(m.group("ts"))
    except (TypeError, ValueError):
        return None


def rules_text(fim_paths: list[str], *, execve: bool = True, fim_watch: bool = True,
               network: bool = True) -> str:
    lines = [MARKER, "# Rule keys: alderson_exec (process start), alderson_fim (watched file writes), alderson_net (connect/bind/listen)"]
    if execve:
        lines += [
            "-a always,exit -F arch=b64 -S execve -S execveat -F key=alderson_exec",
            "-a always,exit -F arch=b32 -S execve -S execveat -F key=alderson_exec",
        ]
        # Things a command line does not show. Few of these happen on a quiet server.
        x86 = platform.machine() == "x86_64"  # arm64 has only the *at calls
        lines += [
            "-a always,exit -F arch=b64 -S init_module -S finit_module -S delete_module -F key=alderson_module",
            "-a always,exit -F arch=b64 -S clock_settime -S settimeofday -F key=alderson_time",
            # attach, seize, write memory
            *(f"-a always,exit -F arch=b64 -S ptrace -F a0={n} -F key=alderson_ptrace" for n in (16, 16902, 4, 5)),
            "-a always,exit -F arch=b64 -S unlinkat -S renameat -S renameat2 -S truncate"
            + (" -S unlink -S rename" if x86 else "") + " -F dir=/var/log -F key=alderson_log",
            # 512 = O_TRUNC, the "> file" of a shell
            "-a always,exit -F arch=b64 -S openat -F a2&512 -F dir=/var/log -F key=alderson_log",
        ]
        lines += [f"-a always,exit -F arch=b64 -S openat{' -S open' if x86 else ''} -F path={p} -F perm=r -F key=alderson_read"
                  for pattern in SECRET_FILES for p in sorted(glob.glob(pattern))[:50]
                  if not p.endswith(".pub") and not any(ch.isspace() for ch in p)]
    if network:
        lines += [
            "-a always,exit -F arch=b64 -S bind -S listen -F key=alderson_net",
            "-a always,exit -F arch=b32 -S bind -S listen -F key=alderson_net",
        ]
        # Most connect() calls go to local unix sockets (dbus, journald, nscd) and were thrown away later.
        # a2 is the address size: 16 = IPv4, 28 = IPv6, 128 = sockaddr_storage.
        lines += [f"-a always,exit -F arch={arch} -S connect -F a2={size} -F key=alderson_net"
                  for arch in ("b64", "b32") for size in (16, 28, 128)]
    if fim_watch:
        seen: set[str] = set()
        for path in expand_paths([*(fim_paths or []), "/usr/lib/systemd/system"])[:400]:
            if not path.startswith("/") or any(ch.isspace() for ch in path) or path in seen:
                continue
            if not (path.rstrip("/") + "/").startswith(tuple(p + "/" for p in WATCH_PREFIXES)) and "/.ssh/" not in path:
                continue
            if not os.path.exists(path):
                continue
            # Watching a directory in auditd covers the directory entry itself;
            # recursive FIM still covers files that never had an audit watch.
            seen.add(path)
            lines.append(f"-w {path} -p wa -k alderson_fim")
    return "\n".join(lines) + "\n"


def sync_rules(fim_paths: list[str], *, execve: bool = True, fim_watch: bool = True,
               network: bool = True, rules_path: str = RULES_PATH, runner=None, which=None) -> dict:
    """Install/update the marked rule file and ask auditd to load it.

    Loads when the content changes or when somebody removed the rules (auditctl -D).  Existing non-Alderson rules are never
    removed; a failed load restores the previous file."""
    runner = runner or subprocess.run
    which = which or shutil.which
    if not which("augenrules") or not which("auditctl"):
        return {"ok": False, "changed": False, "error": "auditd/augenrules is not installed"}
    text = rules_text(fim_paths, execve=execve, fim_watch=fim_watch, network=network)
    path = Path(rules_path)
    try:
        old = path.read_text(encoding="utf-8") if path.exists() else ""
    except OSError:
        old = ""
    sig = hashlib.sha256(text.encode()).hexdigest()[:16]
    changed = text != old
    try:
        gone = not changed and "alderson_" not in (
            runner(["auditctl", "-l"], capture_output=True, text=True, timeout=10).stdout or "")
    except Exception:  # noqa: BLE001
        gone = False
    if changed:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    try:
        if changed or gone:
            res = runner(["augenrules", "--load"], capture_output=True, text=True, timeout=30)
            if res.returncode != 0:
                # restore the previous rules and reload so a broken block never stays active
                if old:
                    path.write_text(old, encoding="utf-8")
                    runner(["augenrules", "--load"], capture_output=True, text=True, timeout=30)
                else:
                    path.unlink(missing_ok=True)
                return {"ok": False, "changed": False, "error": (res.stderr or res.stdout or "augenrules failed")[-300:]}
        # best effort: make sure the daemon is running and enabled
        if which("systemctl"):
            runner(["systemctl", "enable", "--now", "auditd"], capture_output=True, text=True, timeout=20)
        listed = runner(["auditctl", "-l"], capture_output=True, text=True, timeout=10)
        active = "alderson_exec" in (listed.stdout or "") or "alderson_fim" in (listed.stdout or "")
        return {"ok": bool(active), "changed": changed, "sig": sig,
                "rules": len([x for x in text.splitlines() if x.startswith("-")]),
                "reloaded": gone, "error": "" if active else "rule key not visible in auditctl -l"}
    except Exception as exc:  # noqa: BLE001 - audit setup must never crash the agent
        return {"ok": False, "changed": changed, "error": f"{type(exc).__name__}: {exc}"[:300]}
