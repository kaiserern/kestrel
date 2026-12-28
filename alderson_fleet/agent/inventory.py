"""Software inventory (rpm/dpkg) and vulnerability scan via Trivy."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
from pathlib import Path


def parse_packages(text: str, source: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2 or not parts[0]:
            continue
        out.append(
            {
                "name": parts[0][:200],
                "version": parts[1][:120] if len(parts) > 1 else "",
                "arch": (parts[2][:32] if len(parts) > 2 else ""),
                "source": source,
            }
        )
    return out


def collect_packages() -> list[dict]:
    if shutil.which("rpm"):
        proc = subprocess.run(
            ["rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode == 0:
            return parse_packages(proc.stdout, "rpm")
    if shutil.which("dpkg-query"):
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\n"],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode == 0:
            return parse_packages(proc.stdout, "dpkg")
    return []


def trivy_version() -> str:
    if not shutil.which("trivy"):
        return ""
    proc = subprocess.run(["trivy", "--version", "--format", "json"], capture_output=True, text=True, timeout=30)
    try:
        data = json.loads(proc.stdout)
        # Trivy 0.50+: {"Version": "0.x"}; older output is plain text.
        return str(data.get("Version") or "")[:40]
    except Exception:
        return (proc.stdout or "").strip().splitlines()[0][:60] if proc.stdout else ""


def parse_trivy_report(report: dict) -> list[dict]:
    findings = []
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            cve = str(vuln.get("VulnerabilityID") or "")
            pkg = str(vuln.get("PkgName") or "")
            if not cve or not pkg:
                continue
            cvss = None
            for key in ("CVSS",):
                scores = vuln.get(key) or {}
                if isinstance(scores, dict):
                    for source in scores.values():
                        if isinstance(source, dict):
                            for field in ("V3Score", "V2Score"):
                                if source.get(field) is not None:
                                    try:
                                        cvss = float(source[field])
                                    except (TypeError, ValueError):
                                        pass
                                    break
                        if cvss is not None:
                            break
                if cvss is not None:
                    break
            if cvss is None and vuln.get("CVSS") is not None and isinstance(vuln.get("CVSS"), (int, float)):
                cvss = float(vuln["CVSS"])
            findings.append(
                {
                    "cve_id": cve[:40],
                    "package": pkg[:200],
                    "installed_version": str(vuln.get("InstalledVersion") or "")[:120],
                    "fixed_version": str(vuln.get("FixedVersion") or "")[:120],
                    "severity": str(vuln.get("Severity") or "UNKNOWN").upper()[:16],
                    "cvss": cvss,
                    "title": str(vuln.get("Title") or "")[:400],
                    "scanner": "trivy",
                }
            )
    return findings


DEFAULT_SKIP_DIRS = (
    "/proc", "/sys", "/dev", "/run", "/tmp", "/boot",
    "/var/lib/docker", "/var/lib/containerd", "/var/cache", "/var/log",
    "/root/.cache", "/root/.hermes", "/home", "/nonexistent",
)


def _db_signature(cache_dir: str) -> dict:
    """Identity of the vulnerability database the scan would read."""
    base = Path(cache_dir) if cache_dir else Path.home() / ".cache" / "trivy"
    try:
        meta = json.loads((base / "db" / "metadata.json").read_text(encoding="utf-8"))
        return {"version": meta.get("Version"), "updated": meta.get("UpdatedAt"), "downloaded": meta.get("DownloadedAt")}
    except Exception:  # noqa: BLE001
        try:
            st = (base / "db" / "trivy.db").stat()
            return {"size": st.st_size, "mtime": int(st.st_mtime)}
        except OSError:
            return {"db": None}


def scan_fingerprint(target: str = "/", skip_dirs: list[str] | None = None, cache_dir: str = "") -> str:
    """Hash of everything a scan result depends on.

    Same installed packages, scanner version, DB snapshot, target and skip list
    give the same findings, so the agent can reuse the cached report instead of
    running trivy again.
    """
    skipped = [d for d in (skip_dirs if skip_dirs is not None else DEFAULT_SKIP_DIRS) if d]
    digest = hashlib.sha256()
    digest.update(f"trivy={trivy_version()}|target={target}|skip={','.join(skipped)}|".encode())
    digest.update(json.dumps(_db_signature(cache_dir), sort_keys=True).encode())
    for pkg in sorted(collect_packages(), key=lambda p: (p.get("name", ""), p.get("version", ""), p.get("arch", ""))):
        digest.update(f"\n{pkg.get('name', '')}\t{pkg.get('version', '')}\t{pkg.get('arch', '')}".encode())
    return digest.hexdigest()


SYSTEMD_RUN_DIR = Path("/run/systemd/system")


def _throttle_prefix(cpu_quota: str) -> list[str]:
    """Command prefix that caps the scan's CPU: a systemd scope with CPUQuota.

    Trivy matches every installed package against its vulnerability database in
    one tight loop, so an unthrottled scan pins a core at ~100% for the whole
    run. The scope keeps the CPU share at the quota (and lowers IO weight and
    nice), at the cost of a proportionally longer wall time. Without systemd
    (containers) it falls back to nice only.
    """
    nice = shutil.which("nice")
    systemd_run = shutil.which("systemd-run")
    if cpu_quota and systemd_run and SYSTEMD_RUN_DIR.is_dir():
        probe = [systemd_run, "--scope", "--quiet", "--collect", "-p", f"CPUQuota={cpu_quota}", "true"]
        try:
            if subprocess.run(probe, capture_output=True, timeout=15).returncode == 0:
                return [systemd_run, "--scope", "--quiet", "--collect", "-p", f"CPUQuota={cpu_quota}",
                        "-p", "IOWeight=10"]
        except Exception:  # noqa: BLE001
            pass
    return [nice, "-n", "10"] if nice else []


def run_trivy_scan(target: str = "/", timeout: int = 900, cache_dir: str = "", skip_dirs: list[str] | None = None,
                   cpu_quota: str = "50%") -> dict:
    started = time.time()
    result = {
        "scanner": "trivy",
        "scanner_version": trivy_version(),
        "started_at": started,
        "finished_at": time.time(),
        "findings": [],
        "error": "",
    }
    if not shutil.which("trivy"):
        result["error"] = "trivy not installed"
        return result
    skipped = [d for d in (skip_dirs if skip_dirs is not None else DEFAULT_SKIP_DIRS) if d]
    # Trivy's own default --timeout is 5 minutes; a full rootfs scan needs more.
    trivy_timeout = f"{max(1, int(timeout) // 60)}m"
    args = [shutil.which("trivy") or "trivy", "rootfs", "--scanners", "vuln", "--format", "json", "--quiet",
            "--no-progress", "--offline-scan", "--parallel", "1", "--timeout", trivy_timeout, "--pkg-types", "os"]
    if skipped:
        args += ["--skip-dirs", ",".join(skipped)]
    if cache_dir:
        args += ["--cache-dir", cache_dir]
    args.append(target)
    args = _throttle_prefix(cpu_quota) + args
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return result
    if proc.returncode != 0:
        result["error"] = (proc.stderr or proc.stdout or "")[-300:]
        return result
    try:
        report = json.loads(proc.stdout or "{}")
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"invalid trivy json: {exc}"[:300]
        return result
    result["findings"] = parse_trivy_report(report)
    result["finished_at"] = time.time()
    return result
