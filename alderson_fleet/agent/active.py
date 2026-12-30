"""Active response executor (agent-side): block an address, stop a process, quarantine a file, disable a user, isolate."""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.parse

FAMILY = "inet"
TABLE = "alderson_fleet"
SET = "blocked"
CHAIN = "input"


def _run(argv: list[str], timeout: int = 10) -> tuple[int, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout or proc.stderr or "").strip()[:400]
    except Exception as exc:  # noqa: BLE001
        return 127, f"{type(exc).__name__}: {exc}"


def validate_target(ip: str, ttl_sec: int, max_ttl: int = 900) -> str | None:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "not a valid IP address"
    if addr.version != 4 or not addr.is_global or addr.is_multicast:
        return "only public IPv4 addresses can be blocked"
    if not (30 <= int(ttl_sec) <= max_ttl):
        return f"TTL must be 30-{max_ttl} seconds"
    return None


def ensure_table(run=_run) -> tuple[bool, str]:
    rc_table, _ = run(["nft", "list", "table", FAMILY, TABLE])
    rc_set, _ = run(["nft", "list", "set", FAMILY, TABLE, SET])
    rc_chain, chain_out = run(["nft", "list", "chain", FAMILY, TABLE, CHAIN])
    if rc_table == 0 and rc_set == 0 and rc_chain == 0 and f"@{SET}" in chain_out:
        return True, ""
    lines = []
    if rc_table != 0:
        lines.append(f"add table {FAMILY} {TABLE}")
    if rc_set != 0:
        lines.append(f"add set {FAMILY} {TABLE} {SET} {{ type ipv4_addr; flags timeout; }}")
    if rc_chain != 0:
        lines.append(f"add chain {FAMILY} {TABLE} {CHAIN} {{ type filter hook input priority -10; policy accept; }}")
    if rc_chain != 0 or f"@{SET}" not in chain_out:
        lines.append(f"add rule {FAMILY} {TABLE} {CHAIN} ip saddr @{SET} drop")
    script = "\n".join(lines) + "\n"
    try:
        proc = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or "").strip()[:300]
        return True, ""
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


def is_blocked(ip: str, run=_run) -> bool | None:
    """Ask nftables itself. None means it gave no clear answer; that is never turned into a guess."""
    rc, out = run(["nft", f"get element {FAMILY} {TABLE} {SET} {{ {ip} }}"])
    if rc == 0:
        return True
    return False if "No such file" in out or "does not exist" in out else None


def block_ip(ip: str, ttl_sec: int, max_ttl: int = 900, run=_run) -> dict:
    err = validate_target(ip, ttl_sec, max_ttl)
    if err:
        return {"ok": False, "error": err}
    ok, detail = ensure_table(run)
    if not ok:
        return {"ok": False, "error": f"nft setup failed: {detail}"}
    rc, out = run(
        ["nft", f"add element {FAMILY} {TABLE} {SET} {{ {ip} timeout {int(ttl_sec)}s }}"]
    )
    blocked = is_blocked(ip, run) if rc == 0 else None
    out = {"ok": rc == 0 and blocked is not False, "verified": blocked, "detail": out, "target": ip, "ttl_sec": int(ttl_sec)}
    return out if out["ok"] else {**out, "error": out["detail"] or "nftables does not list the address"}


def unblock_ip(ip: str, run=_run) -> dict:
    rc, out = run(["nft", f"delete element {FAMILY} {TABLE} {SET} {{ {ip} }}"])
    blocked = is_blocked(ip, run)
    gone = None if blocked is None else not blocked
    # already gone (the time was up) is what was asked for
    ok = gone is True or (rc == 0 and gone is None)
    return {"ok": ok, "verified": gone, "detail": out, "target": ip, **({} if ok else {"error": out or "still blocked"})}


# ---------------------------------------------------------------- process, file, user, whole server
# Off until an administrator adds the action to the group's allowed_actions, and each one is approved by a person.
KEEP_RUNNING = {"systemd", "sshd", "dbus-broker", "dbus-daemon", "auditd", "rsyslogd", "dockerd", "containerd",
                "postgres", "NetworkManager", "firewalld", "crond", "cron", "agetty", "login"}
MOVABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/opt/", "/srv/", "/var/www/", "/usr/local/",
           "/etc/cron.d/")
USER_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
MAX_FILE = 512 * 1024 * 1024
ISOLATE = "alderson_isolate"
RELEASE_UNIT = "alderson-isolate-release"


def can_move(path: str) -> bool:
    """Only places where programs of the system itself do not live, never SSH keys or Alderson's own files."""
    return (path.startswith(MOVABLE) and posixpath.normpath(path) == path and "/.ssh/" not in path
            and not path.startswith("/opt/alderson")
            and "$" not in path  # systemd would fill in a variable
            and path.isprintable() and len(path) <= 1000)


def _on_host(argv: list[str], run=_run) -> tuple[int, str]:
    """Run outside the agent's own sandbox (read-only /etc and /home, private /tmp) through systemd."""
    if run is _run and not os.path.isdir("/run/systemd/system"):
        return 127, "this action needs systemd on the server"
    return run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect", *argv], 60)


def kill_process(target: str, before: float) -> dict:
    """Stop one process. The pidfd stays bound to this process, so a reused number is never hit."""
    pid_text, _, name = str(target).partition(" ")
    if not pid_text.isdecimal() or not name:
        return {"ok": False, "error": "the target must be a process number and a name"}
    pid = int(pid_text)
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return {"ok": False, "error": "the process is no longer running"}
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            stat_text = f.read()
        comm = stat_text[stat_text.index("(") + 1:stat_text.rindex(")")]
        fields = stat_text[stat_text.rindex(")") + 2:].split()
        with open("/proc/stat", encoding="utf-8") as f:
            boot = next(int(line.split()[1]) for line in f if line.startswith("btime "))
        started = boot + int(fields[19]) / os.sysconf("SC_CLK_TCK")
        if comm != name[:15] or started > float(before) + 2:
            return {"ok": False, "error": "this number now belongs to another process"}
        if pid in (1, 2, os.getpid(), os.getppid()) or int(fields[1]) == 2 or comm in KEEP_RUNNING:
            return {"ok": False, "error": "this process is needed by the server and is never stopped"}
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        gone = bool(select.select([fd], [], [], 5)[0])
        return {"ok": gone, "verified": gone, "target": target, **({} if gone else {"error": "the process did not stop"})}
    except (FileNotFoundError, ProcessLookupError):
        return {"ok": False, "error": "the process is no longer running"}
    finally:
        os.close(fd)


def _parent(path: str) -> int:
    """Open the folder of a path without following a symlink anywhere on the way."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    for part in path.strip("/").split("/")[:-1]:
        nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        os.close(fd)
        fd = nxt
    return fd


def _copy(src: int, dst: int) -> str:
    digest = hashlib.sha256()
    while chunk := os.read(src, 1 << 20):
        digest.update(chunk)
        view = memoryview(chunk)
        while view:
            view = view[os.write(dst, view):]
    os.fsync(dst)
    return digest.hexdigest()


def move_file(path: str, folder: str, key: int) -> dict:
    """Copy into quarantine, make sure the copy is on disk, and only then remove the original."""
    if not can_move(path):
        return {"ok": False, "error": "files in this place are never moved"}
    parent, name = _parent(path), posixpath.basename(path)
    src = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    st = os.fstat(src)
    if not stat.S_ISREG(st.st_mode):
        return {"ok": False, "error": "not a normal file"}
    os.makedirs(folder, mode=0o700, exist_ok=True)
    if st.st_size > min(MAX_FILE, shutil.disk_usage(folder).free // 2):
        return {"ok": False, "error": "the file is too large for quarantine"}
    kept, note = os.path.join(folder, f"{int(key)}.bin"), os.path.join(folder, f"{int(key)}.json")
    dst = os.open(kept, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        sha = _copy(src, dst)
        # ponytail: owner, mode and time are kept; ACLs and extended attributes are not
        with open(note, "w", encoding="utf-8") as f:
            json.dump({"path": path, "sha256": sha, "uid": st.st_uid, "gid": st.st_gid,
                       "mode": stat.S_IMODE(st.st_mode), "mtime_ns": st.st_mtime_ns}, f)
            f.flush()
            os.fsync(f.fileno())
        now = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) != (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns):
            raise OSError("the file changed while it was being copied")
        os.unlink(name, dir_fd=parent)
    except OSError as exc:
        for leftover in (kept, note):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(leftover)
        return {"ok": False, "error": f"nothing was moved: {exc}"[:200]}
    return {"ok": True, "verified": True, "sha256": sha}


def put_back(folder: str, key: int) -> dict:
    """Undo move_file. Never overwrites a file that has appeared there since; the kept copy stays."""
    with open(os.path.join(folder, f"{int(key)}.json"), encoding="utf-8") as f:
        note = json.load(f)
    if not can_move(note["path"]):
        return {"ok": False, "error": "files in this place are never moved"}
    parent, name = _parent(note["path"]), posixpath.basename(note["path"])
    src = os.open(os.path.join(folder, f"{int(key)}.bin"), os.O_RDONLY)
    dst = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    if _copy(src, dst) != note["sha256"]:
        os.unlink(name, dir_fd=parent)
        return {"ok": False, "error": "the copy in quarantine is damaged"}
    os.fchown(dst, note["uid"], note["gid"])
    os.fchmod(dst, note["mode"])
    os.utime(dst, ns=(note["mtime_ns"], note["mtime_ns"]))
    if shutil.which("restorecon"):
        _run(["restorecon", note["path"]])
    return {"ok": True, "verified": True, "sha256": note["sha256"]}


def file_action(op: str, path: str, state_dir: str, key, run=_run) -> dict:
    rc, out = _on_host([sys.executable, "-I", os.path.abspath(__file__), op, path,
                        os.path.join(state_dir, "quarantine"), str(int(key))], run)
    try:
        return {**json.loads(out), "target": path}
    except (ValueError, TypeError):
        return {"ok": False, "error": out or f"exit code {rc}", "target": path}


def account_end(user: str, shadow: str = "/etc/shadow") -> str | None:
    """The account's expiry day as text, "" when it has none, None when it is not a local account."""
    with open(shadow, encoding="utf-8") as f:
        for line in f:
            fields = line.rstrip("\n").split(":")
            if fields[0] == user and len(fields) > 7:
                return fields[7]
    return None


def set_user(user: str, end: str, run=_run, shadow: str = "/etc/shadow") -> dict:
    """End the account (day 0) or put the old day back. It stops new logins with a password and with a key."""
    rc, out = _on_host(["chage", "-E", end or "-1", user], run)
    done = account_end(user, shadow) == end
    return {"ok": rc == 0 and done, "verified": done, "target": user,
            **({} if rc == 0 and done else {"error": out or "the account did not change"})}


def disable_user(user: str, keep: list[str], save, run=_run) -> dict:
    import pwd  # Linux only

    if not USER_NAME.fullmatch(user):
        return {"ok": False, "error": "not a valid user name"}
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return {"ok": False, "error": "this user does not exist on the server"}
    end = account_end(user)
    if end is None:
        return {"ok": False, "error": "only local users can be disabled"}
    if uid < 1000 or uid == 65534 or user in keep:
        return {"ok": False, "error": "system users and protected users are never disabled"}
    if end.isdecimal() and int(end) * 86400 <= time.time():
        return {"ok": False, "error": "this user is already disabled"}
    save(end)  # before the change, so the undo always knows the old value
    return set_user(user, "0", run)


def release_host(run=_run) -> dict:
    run(["systemctl", "stop", f"{RELEASE_UNIT}.timer"])
    run(["nft", "delete", "table", "inet", ISOLATE])
    rc, out = run(["nft", "list", "tables"])
    gone = rc == 0 and ISOLATE not in out
    return {"ok": gone, "verified": gone, **({} if gone else {"error": out or "the server is still isolated"})}


def isolation_rules(manager: str, port: int, allow: list[str]) -> str:
    def fam(net) -> str:
        return "ip" if ipaddress.ip_network(net).version == 4 else "ip6"

    # own connections only: an allowed admin can come in, the server cannot start anything towards them
    allow = [str(ipaddress.ip_network(n, strict=False)) for n in allow]
    inbound = "".join(f"  {fam(n)} saddr {n} accept\n" for n in allow)
    outbound = "".join(f"  {fam(n)} daddr {n} ct state established,related accept\n" for n in allow)
    return (
        f"add table inet {ISOLATE}\ndelete table inet {ISOLATE}\ntable inet {ISOLATE} {{\n"
        " chain input {\n  type filter hook input priority -20; policy drop;\n  iif lo accept\n"
        f"  {fam(manager)} saddr {manager} tcp sport {port} ct state established accept\n{inbound} }}\n"
        " chain output {\n  type filter hook output priority -20; policy drop;\n  oif lo accept\n"
        f"  {fam(manager)} daddr {manager} tcp dport {port} accept\n{outbound} }}\n"
        " chain forward {\n  type filter hook forward priority -20; policy drop;\n }\n}\n")


def isolate_host(manager_url: str, allow: list[str], ttl_sec: int, reach_manager, run=_run) -> dict:
    """Cut the network except for the manager. systemd lifts it when the time is up, even if the agent is dead."""
    url = urllib.parse.urlsplit(manager_url)
    try:
        manager = ipaddress.ip_address(url.hostname or "")
    except ValueError:
        # ponytail: a name would also need DNS while isolated; allow the resolver if someone needs that
        return {"ok": False, "error": "the agent must reach the manager by IP address, not by name"}
    with socket.socket(socket.AF_INET if manager.version == 4 else socket.AF_INET6) as s:
        try:
            s.bind((str(manager), 0))
            return {"ok": False, "error": "the manager runs on this server, so it is never isolated"}
        except OSError:
            pass
    rules = isolation_rules(str(manager), url.port or (443 if url.scheme == "https" else 80), allow)
    ttl = max(60, min(int(ttl_sec), 86400))
    if run is _run and not os.path.isdir("/run/systemd/system"):
        return {"ok": False, "error": "this action needs systemd on the server"}
    run(["systemctl", "stop", f"{RELEASE_UNIT}.timer"])
    nft = shutil.which("nft") or "/usr/sbin/nft"
    rc, out = run(["systemd-run", "--quiet", "--collect", f"--unit={RELEASE_UNIT}", f"--on-active={ttl}",
                   "--timer-property=AccuracySec=1s", nft, "delete", "table", "inet", ISOLATE])
    if rc != 0:
        return {"ok": False, "error": f"no timer to lift it again, so nothing was changed: {out}"[:300]}
    rc, out = run(["nft", rules])
    if rc == 0:
        for _ in range(3):
            try:
                reach_manager()
                return {"ok": True, "verified": True, "ttl_sec": ttl}
            except Exception as exc:  # noqa: BLE001
                out = f"the manager could not be reached any more, so it was lifted again: {exc}"
    release_host(run)
    return {"ok": False, "error": (out or "nftables refused the rules")[:300]}


if __name__ == "__main__":  # started by file_action through systemd-run
    _op, _path, _folder, _key = sys.argv[1:5]
    try:
        _out = move_file(_path, _folder, int(_key)) if _op == "quarantine_file" else put_back(_folder, int(_key))
    except FileExistsError:
        _out = {"ok": False, "error": "a file with this name is already there"}
    except OSError as _exc:
        _out = {"ok": False, "error": (_exc.strerror or type(_exc).__name__)[:200]}
    print(json.dumps(_out))
