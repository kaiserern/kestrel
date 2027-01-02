"""SCA: load a YAML policy and evaluate its checks on the local host."""
from __future__ import annotations

import glob
import grp
import hashlib
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import time
from pathlib import Path

import yaml

POLICY_DIR = Path(__file__).resolve().parent.parent / "compliance" / "policies"


def load_policy(name_or_path: str) -> dict:
    path = Path(name_or_path)
    if not path.exists():
        path = POLICY_DIR / f"{name_or_path}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"policy {name_or_path} not found")
    policy = yaml.safe_load(path.read_text(encoding="utf-8"))
    policy["_path"] = str(path)
    policy["_sha256"] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return policy


def available_policies() -> list[str]:
    return sorted(p.stem for p in POLICY_DIR.glob("*.yaml"))


def auto_policy_for(os_family: str) -> str:
    """Policy whose os_family matches the host; empty when none does.

    Never fall back to another family's policy: RHEL checks evaluated on a Debian host
    report fails/passes that look like compliance evidence but verify nothing. Callers
    must skip the scan (and say so) until the group sets an explicit `sca.policy`.
    """
    family = (os_family or "").lower()
    family = "rhel" if family in ("almalinux", "rocky", "centos", "ol") else family  # rebuilds of RHEL
    if not family:
        return ""
    for path in sorted(POLICY_DIR.glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001 - a broken policy file must not stop the scan
            continue
        if str(data.get("os_family") or "").lower() == family:
            return path.stem
    return ""


def _read(root: str, path: str) -> str | None:
    try:
        with open(os.path.join(root, path.lstrip("/")), "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(512 * 1024)
    except OSError:
        return None


def _sshd_options(root: str, path: str = "/etc/ssh/sshd_config", depth: int = 0):
    """(file, keyword, value) in the order sshd reads them, Include expanded in place.

    ponytail: stops at the first Match block, so per-user or per-address overrides are not judged.
    """
    for line in (_read(root, path) or "").splitlines():
        m = re.match(r"\s*(\w+)(?:\s*=\s*|\s+)(.*)", line)
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2)
        if key == "match":
            return
        if key != "include":
            yield path, key, value.split("#")[0].strip().strip('"')
        elif depth < 16:
            for pattern in shlex.split(value, comments=True):
                full = os.path.join(root, os.path.join("/etc/ssh", pattern).lstrip("/"))
                for found in sorted(glob.glob(full)):
                    yield from _sshd_options(root, "/" + os.path.relpath(found, root), depth + 1)


def _cmd_runner(argv: list[str], timeout: int = 10) -> tuple[int, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout or proc.stderr or "")[:400]
    except Exception as exc:  # noqa: BLE001
        return 127, f"{type(exc).__name__}: {exc}"


def detect_pkg_tools() -> list[str]:
    tools = []
    if shutil.which("rpm"):
        tools.append("rpm")
    if shutil.which("dpkg-query"):
        tools.append("dpkg-query")
    return tools


def _package_installed(name: str, run=_cmd_runner, tools: list[str] | None = None) -> tuple[bool | None, str]:
    tools = tools if tools is not None else detect_pkg_tools()
    if "rpm" in tools:
        rc, out = run(["rpm", "-q", name])
        if rc == 0:
            return True, out.strip()
        if "not installed" in out.lower() or rc == 1:
            return False, "not installed"
    if "dpkg-query" in tools:
        rc, out = run(["dpkg-query", "-W", "-f=${Status}", name])
        if rc == 0 and "install ok installed" in out:
            return True, "installed"
        if rc != 0 or "not-installed" in out:
            return False, "not installed"
    return None, "rpm/dpkg not available"


def evaluate(check: dict, root: str = "/", run=_cmd_runner) -> dict:
    """Evaluate one check dict; returns {result, evidence}."""
    ctype = check.get("type")
    try:
        if ctype == "file_exists":
            ok = os.path.exists(os.path.join(root, check["path"].lstrip("/")))
            return {"result": "pass" if ok else "fail", "evidence": f"{check['path']} {'exists' if ok else 'missing'}"}
        if ctype == "file_not_exists":
            ok = not os.path.exists(os.path.join(root, check["path"].lstrip("/")))
            return {"result": "pass" if ok else "fail", "evidence": f"{check['path']} {'missing' if ok else 'exists'}"}
        if ctype == "file_regex":
            text = _read(root, check["path"])
            if text is None:
                return {"result": "fail", "evidence": f"{check['path']} not readable"}
            match = re.search(check["pattern"], text)
            return {"result": "pass" if match else "fail",
                    "evidence": f"match: {match.group(0).strip()[:120]}" if match else f"no matching line in {check['path']}"}
        if ctype == "file_not_regex":
            text = _read(root, check["path"])
            if text is None:
                return {"result": "fail", "evidence": f"{check['path']} not readable"}
            match = re.search(check["pattern"], text)
            return {"result": "pass" if not match else "fail",
                    "evidence": f"no match in {check['path']}" if not match else f"found: {match.group(0).strip()[:120]}"}
        if ctype == "file_glob_regex":
            for candidate in check.get("paths") or []:
                for path in sorted(glob.glob(os.path.join(root, candidate.lstrip("/")))):
                    text = _read(root, "/" + os.path.relpath(path, root))
                    if text is None:
                        continue
                    match = re.search(check["pattern"], text)
                    if match:
                        return {"result": "pass", "evidence": f"{'/' + os.path.relpath(path, root)}: {match.group(0).strip()[:120]}"}
            return {"result": "fail", "evidence": f"no match in {', '.join(check.get('paths') or [])[:200]}"}
        if ctype == "sshd_option":
            # sshd keeps the first value it reads, so only that one counts
            for path, key, value in _sshd_options(root):
                if key == check["key"].lower():
                    ok = re.fullmatch(check["pattern"], value, re.IGNORECASE)
                    return {"result": "pass" if ok else "fail", "evidence": f"{path}: {check['key']} {value[:120]}"}
            return {"result": "fail", "evidence": f"{check['key']} is not set in sshd_config"}
        if ctype == "file_mode":
            full = os.path.join(root, check["path"].lstrip("/"))
            try:
                st = os.stat(full)
            except OSError:
                return {"result": "fail", "evidence": f"{check['path']} missing"}
            mode = stat.S_IMODE(st.st_mode)
            max_mode = int(str(check.get("max_mode", "0777")), 8)
            mode_ok = (mode & ~max_mode) == 0
            owner_ok = True
            owner_name = ""
            if check.get("owner"):
                try:
                    owner_name = pwd.getpwuid(st.st_uid).pw_name
                except KeyError:
                    owner_name = str(st.st_uid)
                owner_ok = owner_name == check["owner"]
            ok = mode_ok and owner_ok
            return {"result": "pass" if ok else "fail",
                    "evidence": f"mode {oct(mode)[2:].zfill(4)} (max {check.get('max_mode')}), owner {owner_name or st.st_uid}"}
        if ctype == "pam_contains":
            for name in check.get("files") or ["system-auth"]:
                text = _read(root, f"/etc/pam.d/{name}")
                if text and re.search(check["pattern"], text):
                    return {"result": "pass", "evidence": f"/etc/pam.d/{name} matched"}
            return {"result": "fail", "evidence": "no matching PAM file"}
        if ctype == "passwd_uid0_unique":
            text = _read(root, "/etc/passwd") or ""
            uid0 = [line.split(":")[0] for line in text.splitlines() if len(line.split(":")) > 2 and line.split(":")[2] == "0"]
            ok = uid0 == ["root"]
            return {"result": "pass" if ok else "fail", "evidence": f"UID 0 accounts: {', '.join(uid0) or '-'}"}
        if ctype == "shadow_no_empty":
            text = _read(root, "/etc/shadow") or ""
            empty = [line.split(":")[0] for line in text.splitlines() if len(line.split(":")) > 1 and line.split(":")[1] == ""]
            ok = not empty
            return {"result": "pass" if ok else "fail", "evidence": f"accounts without a password hash: {', '.join(empty[:10]) or '-'}"}
        if ctype in ("package_installed", "package_not_installed"):
            installed, detail = _package_installed(check["package"], run)
            if installed is None:
                return {"result": "fail", "evidence": f"{check['package']}: {detail}"}
            ok = installed if ctype == "package_installed" else not installed
            return {"result": "pass" if ok else "fail", "evidence": f"{check['package']}: {detail}"}
        if ctype == "service_active":
            rc, out = run(["systemctl", "is-active", check["unit"]])
            ok = rc == 0 and out.strip() == "active"
            return {"result": "pass" if ok else "fail", "evidence": f"systemctl is-active {check['unit']}: {out.strip()}"}
        if ctype == "sysctl":
            key = check["key"].replace(".", "/")
            proc_path = "/proc/sys/" + key
            if root != "/":
                text = _read(root, proc_path)
            else:
                text = _read("/", proc_path)
            if text is None:
                return {"result": "fail", "evidence": f"{proc_path} not readable"}
            ok = text.strip() == str(check["value"])
            return {"result": "pass" if ok else "fail", "evidence": f"{check['key']} = {text.strip()}"}
        if ctype == "selinux_enforcing":
            enforce = _read(root, "/sys/fs/selinux/enforce")
            if root == "/" and enforce is not None:
                ok = enforce.strip() == "1"
                return {"result": "pass" if ok else "fail", "evidence": f"/sys/fs/selinux/enforce = {enforce.strip()}"}
            config = _read(root, "/etc/selinux/config") or ""
            match = re.search(r"(?m)^\s*SELINUX\s*=\s*(\w+)", config)
            value = match.group(1) if match else "-"
            return {"result": "pass" if value == "enforcing" else "fail", "evidence": f"SELINUX={value}"}
        if ctype == "mount_separate":
            text = _read(root, "/proc/mounts") or ""
            mounts = {line.split()[1] for line in text.splitlines() if len(line.split()) > 1}
            ok = check["path"] in mounts
            return {"result": "pass" if ok else "fail", "evidence": f"mount point {check['path']}: {'present' if ok else 'missing'}"}
        if ctype == "mount_option":
            text = _read(root, "/proc/mounts") or ""
            options: set[str] = set()
            for line in text.splitlines():
                parts = line.split()
                if len(parts) > 3 and parts[1] == check["path"]:
                    options.update(parts[3].split(","))
            ok = check["option"] in options
            return {"result": "pass" if ok else "fail",
                    "evidence": f"{check['path']} options: {', '.join(sorted(options)) or '-'}"}
        if ctype == "dir_regex_any":
            base = os.path.join(root, check["dir"].lstrip("/"))
            found = ""
            if os.path.isdir(base):
                for name in sorted(os.listdir(base)):
                    text = _read(root, "/" + os.path.relpath(os.path.join(base, name), root))
                    if text and re.search(check["pattern"], text):
                        found = name
                        break
            return {"result": "pass" if found else "fail", "evidence": f"match in {check['dir']}/{found}" if found else f"no match in {check['dir']}"}
        return {"result": "fail", "evidence": f"unknown check type: {ctype}"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "fail", "evidence": f"evaluation error: {type(exc).__name__}: {exc}"[:300]}


def run_policy(policy: dict, root: str = "/", run=_cmd_runner) -> dict:
    started = time.time()
    checks = []
    passed = failed = not_applicable = 0
    for check in policy.get("checks") or []:
        outcome = evaluate(check, root=root, run=run)
        if outcome["result"] == "pass":
            passed += 1
        elif outcome["result"] == "fail":
            failed += 1
        else:
            not_applicable += 1
        checks.append(
            {
                "id": check["id"],
                "title": check.get("title", check["id"]),
                "result": outcome["result"],
                "severity": check.get("severity", "medium"),
                "compliance": check.get("compliance") or [],
                "evidence": outcome["evidence"][:500],
                "remediation": check.get("remediation", ""),
            }
        )
    total = passed + failed + not_applicable
    score = round(100 * passed / (passed + failed)) if (passed + failed) else 0
    return {
        "policy_id": policy.get("id"),
        "policy_version": str(policy.get("version", "0")),
        "os_family": policy.get("os_family", "linux"),
        "title": policy.get("title", ""),
        "policy_sha256": policy.get("_sha256", ""),
        "started_at": started,
        "finished_at": time.time(),
        "score": score,
        "total": total,
        "passed": passed,
        "failed": failed,
        "not_applicable": not_applicable,
        "checks": checks,
    }
