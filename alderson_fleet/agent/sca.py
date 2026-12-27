"""SCA: load a YAML policy and evaluate its checks on the local host."""
from __future__ import annotations

import glob
import grp
import hashlib
import os
import pwd
import re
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
        raise FileNotFoundError(f"policy {name_or_path} tidak ditemukan")
    policy = yaml.safe_load(path.read_text(encoding="utf-8"))
    policy["_path"] = str(path)
    policy["_sha256"] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return policy


def available_policies() -> list[str]:
    return sorted(p.stem for p in POLICY_DIR.glob("*.yaml"))


def _read(root: str, path: str) -> str | None:
    try:
        with open(os.path.join(root, path.lstrip("/")), "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(512 * 1024)
    except OSError:
        return None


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
            return False, "tidak terinstal"
    if "dpkg-query" in tools:
        rc, out = run(["dpkg-query", "-W", "-f=${Status}", name])
        if rc == 0 and "install ok installed" in out:
            return True, "terinstal"
        if rc != 0 or "not-installed" in out:
            return False, "tidak terinstal"
    return None, "rpm/dpkg tidak tersedia"


def evaluate(check: dict, root: str = "/", run=_cmd_runner) -> dict:
    """Evaluate one check dict; returns {result, evidence}."""
    ctype = check.get("type")
    try:
        if ctype == "file_exists":
            ok = os.path.exists(os.path.join(root, check["path"].lstrip("/")))
            return {"result": "pass" if ok else "fail", "evidence": f"{check['path']} {'ada' if ok else 'tidak ada'}"}
        if ctype == "file_not_exists":
            ok = not os.path.exists(os.path.join(root, check["path"].lstrip("/")))
            return {"result": "pass" if ok else "fail", "evidence": f"{check['path']} {'tidak ada' if ok else 'ada'}"}
        if ctype == "file_regex":
            text = _read(root, check["path"])
            if text is None:
                return {"result": "fail", "evidence": f"{check['path']} tidak dapat dibaca"}
            match = re.search(check["pattern"], text)
            return {"result": "pass" if match else "fail",
                    "evidence": f"cocok: {match.group(0).strip()[:120]}" if match else f"tidak ada baris yang cocok di {check['path']}"}
        if ctype == "file_glob_regex":
            for candidate in check.get("paths") or []:
                for path in sorted(glob.glob(os.path.join(root, candidate.lstrip("/")))):
                    text = _read(root, "/" + os.path.relpath(path, root))
                    if text is None:
                        continue
                    match = re.search(check["pattern"], text)
                    if match:
                        return {"result": "pass", "evidence": f"{'/' + os.path.relpath(path, root)}: {match.group(0).strip()[:120]}"}
            return {"result": "fail", "evidence": f"tidak ada kecocokan pada {', '.join(check.get('paths') or [])[:200]}"}
        if ctype == "file_mode":
            full = os.path.join(root, check["path"].lstrip("/"))
            try:
                st = os.stat(full)
            except OSError:
                return {"result": "fail", "evidence": f"{check['path']} tidak ada"}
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
                    "evidence": f"mode {oct(mode)[2:].zfill(4)} (maks {check.get('max_mode')}), owner {owner_name or st.st_uid}"}
        if ctype == "pam_contains":
            for name in check.get("files") or ["system-auth"]:
                text = _read(root, f"/etc/pam.d/{name}")
                if text and re.search(check["pattern"], text):
                    return {"result": "pass", "evidence": f"/etc/pam.d/{name} cocok"}
            return {"result": "fail", "evidence": "tidak ada file PAM yang cocok"}
        if ctype == "passwd_uid0_unique":
            text = _read(root, "/etc/passwd") or ""
            uid0 = [line.split(":")[0] for line in text.splitlines() if len(line.split(":")) > 2 and line.split(":")[2] == "0"]
            ok = uid0 == ["root"]
            return {"result": "pass" if ok else "fail", "evidence": f"akun UID 0: {', '.join(uid0) or '-'}"}
        if ctype == "shadow_no_empty":
            text = _read(root, "/etc/shadow") or ""
            empty = [line.split(":")[0] for line in text.splitlines() if len(line.split(":")) > 1 and line.split(":")[1] == ""]
            ok = not empty
            return {"result": "pass" if ok else "fail", "evidence": f"akun tanpa hash: {', '.join(empty[:10]) or '-'}"}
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
                return {"result": "fail", "evidence": f"{proc_path} tidak dapat dibaca"}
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
            return {"result": "pass" if ok else "fail", "evidence": f"mount point {check['path']}: {'ada' if ok else 'tidak ada'}"}
        if ctype == "dir_regex_any":
            base = os.path.join(root, check["dir"].lstrip("/"))
            found = ""
            if os.path.isdir(base):
                for name in sorted(os.listdir(base)):
                    text = _read(root, "/" + os.path.relpath(os.path.join(base, name), root))
                    if text and re.search(check["pattern"], text):
                        found = name
                        break
            return {"result": "pass" if found else "fail", "evidence": f"cocok di {check['dir']}/{found}" if found else f"tidak ada kecocokan di {check['dir']}"}
        return {"result": "fail", "evidence": f"tipe check tidak dikenal: {ctype}"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "fail", "evidence": f"error evaluasi: {type(exc).__name__}: {exc}"[:300]}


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
