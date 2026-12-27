"""Active response executor: temporary nftables block with TTL (agent-side)."""
from __future__ import annotations

import ipaddress
import subprocess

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
        return "bukan alamat IP yang valid"
    if addr.version != 4 or not addr.is_global:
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
    return {"ok": rc == 0, "detail": out, "target": ip, "ttl_sec": int(ttl_sec)}


def unblock_ip(ip: str, run=_run) -> dict:
    rc, out = run(["nft", f"delete element {FAMILY} {TABLE} {SET} {{ {ip} }}"])
    return {"ok": rc == 0, "detail": out, "target": ip}
