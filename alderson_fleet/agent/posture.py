"""Host posture collector: listening ports, running services and kernel modules.

The manager stores the first snapshot as a baseline and alerts when a new port,
service or module appears.  Collection is read-only, uses /proc where possible
and is deliberately cheap (run every five minutes, not per second).
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
from pathlib import Path


def _ipv4_hex(value: str) -> str:
    try:
        raw = bytes.fromhex(value)
        return socket.inet_ntoa(raw[::-1])
    except Exception:  # noqa: BLE001
        return value


def _ipv6_hex(value: str) -> str:
    """/proc/net/tcp6 prints the address as four little-endian 32-bit words."""
    try:
        raw = bytes.fromhex(value)
        return socket.inet_ntop(socket.AF_INET6, b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
    except Exception:  # noqa: BLE001
        return value


def _sock_table(path: str, proto: str) -> list[dict]:
    rows: list[dict] = []
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()[1:]
    except OSError:
        return rows
    for line in lines:
        parts = line.split()
        if len(parts) < 10:
            continue
        local, state, inode = parts[1], parts[3], parts[9]
        if state != "0A" and proto.startswith("tcp"):
            continue
        if proto.startswith("udp") and state not in ("07", "0A"):
            continue
        if ":" not in local:
            continue
        addr_hex, port_hex = local.rsplit(":", 1)
        try:
            port = int(port_hex, 16)
            inode = int(inode)
        except ValueError:
            continue
        addr = _ipv4_hex(addr_hex) if proto in ("tcp", "udp") else _ipv6_hex(addr_hex)
        rows.append({"proto": proto, "addr": addr, "port": port, "inode": inode})
    return rows


def _inode_owner(inodes: set[int]) -> dict[int, dict]:
    """Map socket inodes to pid/comm/exe through /proc/<pid>/fd."""
    found: dict[int, dict] = {}
    if not inodes:
        return found
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            fds = list((entry / "fd").iterdir())
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if not target.startswith("socket:["):
                continue
            try:
                ino = int(target[8:-1])
            except ValueError:
                continue
            if ino not in inodes or ino in found:
                continue
            comm = ""
            exe = ""
            try:
                comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()[:120]
            except OSError:
                pass
            try:
                exe = os.readlink(entry / "exe")[:300]
            except OSError:
                pass
            found[ino] = {"pid": pid, "comm": comm, "exe": exe}
            if len(found) == len(inodes):
                return found
    return found


def collect_ports() -> list[dict]:
    rows: list[dict] = []
    for path, proto in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6"),
                        ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp6")):
        rows += _sock_table(path, proto)
    owners = _inode_owner({r["inode"] for r in rows if r["inode"]})
    out: list[dict] = []
    seen: set[str] = set()
    for r in rows:
        owner = owners.get(r["inode"], {})
        key = f"{r['proto']}:{r['addr']}:{r['port']}"
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "kind": "port", "key": key,
            "detail": {"proto": r["proto"], "addr": r["addr"], "port": r["port"],
                       "pid": owner.get("pid"), "comm": owner.get("comm", ""), "exe": owner.get("exe", "")},
        })
    return out


def _enabled_services() -> set[str]:
    """Services that start at boot: one of these that is gone was not supposed to stop."""
    try:
        proc = subprocess.run(
            ["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--plain", "--no-pager"],
            capture_output=True, text=True, timeout=8,
        )
    except Exception:  # noqa: BLE001
        return set()
    return {line.split()[0] for line in (proc.stdout or "").splitlines() if line.strip()}

def collect_services() -> list[dict]:
    try:
        proc = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager"],
            capture_output=True, text=True, timeout=8,
        )
    except Exception:  # noqa: BLE001
        return []
    if proc.returncode != 0:
        return []
    out: list[dict] = []
    enabled = _enabled_services()
    for line in (proc.stdout or "").splitlines():
        unit = (line.split() or [""])[0].strip()
        if not unit or not re.fullmatch(r"[A-Za-z0-9@_.\-]+\.service", unit):
            continue
        out.append({"kind": "service", "key": unit, "detail": {"unit": unit, "state": "running", "enabled": unit in enabled}})
    return out


def collect_modules() -> list[dict]:
    out: list[dict] = []
    try:
        lines = Path("/proc/modules").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if not parts:
            continue
        name = parts[0]
        out.append({"kind": "module", "key": name,
                    "detail": {"module": name, "size": parts[1] if len(parts) > 1 else "",
                               "used": parts[3] if len(parts) > 3 else ""}})
    return out


def collect() -> list[dict]:
    return collect_ports() + collect_services() + collect_modules()
