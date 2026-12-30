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
