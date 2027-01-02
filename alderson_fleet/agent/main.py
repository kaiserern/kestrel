"""Agent daemon: enrollment, heartbeat, log collection, spool sending, FIM/SCA/vuln tasks."""
from __future__ import annotations

import contextlib
import glob
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import platform
import signal
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from ..version import __version__
from . import active, auditd, fim, inventory, posture, readers, sca
from .config import AgentConfig
from .spool import Spool


class ApiError(RuntimeError):
    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status}: {detail[:300]}")
        self.status = status
        self.detail = detail


def _ssl_context(cfg: AgentConfig) -> ssl.SSLContext:
    if not cfg.manager_url.startswith("https://"):
        return ssl.create_default_context()
    if cfg.ca_bundle:
        return ssl.create_default_context(cafile=cfg.ca_bundle)
    ctx = ssl.create_default_context()
    if not cfg.tls_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Client:
    def __init__(self, cfg: AgentConfig):
        self.cfg = cfg
        self.ctx = _ssl_context(cfg)

    def _request(self, method: str, path: str, payload: dict | None = None, *, auth: bool = True,
                 gzip_body: bool = False, timeout: float = 30.0) -> dict:
        url = self.cfg.manager_url.rstrip("/") + path
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": f"alderson-fleet-agent/{__version__}"}
        if auth:
            headers["X-Agent-Id"] = self.cfg.agent_id
            headers["X-Agent-Secret"] = self.cfg.secret
        if gzip_body:
            body = gzip.compress(body)
            headers["Content-Encoding"] = "gzip"
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raise ApiError(exc.code, exc.read().decode("utf-8", "replace")) from exc
        except urllib.error.URLError as exc:
            raise ApiError(0, str(exc.reason)) from exc
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    def enroll(self, token: str) -> dict:
        os_family, os_version = os_release()
        return self._request(
            "POST", "/v1/enroll",
            {
                "token": token, "host": self.cfg.host, "site": self.cfg.site, "os_family": os_family,
                "os_version": os_version, "agent_version": __version__,
            },
            auth=False,
        )

    def heartbeat(self) -> dict:
        os_family, os_version = os_release()
        return self._request(
            "POST", "/v1/heartbeat",
            {"agent_version": __version__, "os_family": os_family, "os_version": os_version,
             "boot_time": iso_boot_time()},
        )

    def config(self) -> dict:
        return self._request("GET", "/v1/config")

    def healthz(self) -> dict:
        url = self.cfg.manager_url.rstrip("/") + "/healthz"
        req = urllib.request.Request(url, headers={"User-Agent": f"alderson-fleet-agent/{__version__}"}, method="GET")
        with urllib.request.urlopen(req, timeout=10, context=self.ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def fetch_bytes(self, path: str, timeout: float = 60.0) -> bytes:
        url = self.cfg.manager_url.rstrip("/") + path
        headers = {"User-Agent": f"alderson-fleet-agent/{__version__}", "X-Agent-Id": self.cfg.agent_id,
                   "X-Agent-Secret": self.cfg.secret}
        req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp:
            return resp.read()

    def tasks(self) -> list[dict]:
        return self._request("GET", "/v1/tasks").get("tasks") or []

    def task_result(self, task_id: int, status: str, result: dict, task_type: str = "") -> None:
        self._request("POST", f"/v1/tasks/{task_id}/result",
                      {"status": status, "result": result, "type": task_type})

    def ingest(self, events: list[dict]) -> dict:
        return self._request("POST", "/v1/ingest", {"events": events}, gzip_body=len(events) > 50)

    def report(self, kind: str, payload: dict) -> dict:
        return self._request("POST", f"/v1/report/{kind}", payload, gzip_body=True, timeout=120.0)


def os_release() -> tuple[str, str]:
    family, version = "", ""
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("ID="):
                family = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("VERSION_ID="):
                version = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    family = family or sys.platform
    try:
        version = version or platform.release()
    except Exception:  # noqa: BLE001
        pass
    return family[:40], version[:120]


def iso_boot_time() -> str | None:
    try:
        with open("/proc/stat") as fh:
            for line in fh:
                if line.startswith("btime "):
                    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(line.split()[1])))
    except Exception:  # noqa: BLE001
        pass
    return None


def _version_tuple(value: str) -> tuple[int, ...]:
    parts = []
    for part in str(value or "").strip().lstrip("vV").split(".")[:3]:
        digits = "".join(ch for ch in part if ch.isdigit())
        if not digits:
            return ()
        parts.append(int(digits))
    return tuple(parts)


def _split_events(events: list[dict], max_items: int = 2000, max_bytes: int = 6 * 1024 * 1024) -> list[list[dict]]:
    """Slices the manager accepts: at most 2000 events and well under its 8 MiB body limit."""
    out: list[list[dict]] = [[]]
    size = 0
    for ev in events:
        n = len(json.dumps(ev, ensure_ascii=False).encode("utf-8", "replace")) + 2
        if out[-1] and (len(out[-1]) >= max_items or size + n > max_bytes):
            out.append([])
            size = 0
        out[-1].append(ev)
        size += n
    return out


def _chunk_findings(findings: list[dict], max_items: int = 2000, max_bytes: int = 2 * 1024 * 1024) -> list[list[dict]]:
    """Split findings into chunks small enough for one report request.

    Uses a cheap size estimate (field lengths + per-item JSON overhead) instead of
    serialising every finding to measure it: 52k findings are chunked by the
    max_items cap in practice, and the manager body limit (8 MiB) sits well above
    the 2 MiB estimate.
    """
    out: list[list[dict]] = []
    cur: list[dict] = []
    size = 0
    for f in findings:
        item_size = 96 + sum(len(v) for v in (
            f.get("cve_id") or "", f.get("package") or "", f.get("installed_version") or "",
            f.get("fixed_version") or "", f.get("severity") or "", f.get("title") or ""))
        if cur and (len(cur) >= max_items or size + item_size > max_bytes):
            out.append(cur)
            cur, size = [], 0
        cur.append(f)
        size += item_size
    if cur:
        out.append(cur)
    return out


class Agent:
    def __init__(self, cfg: AgentConfig, cfg_path: str, dry_run: bool = False):
        self.cfg = cfg
        self.cfg_path = cfg_path
        self.dry_run = dry_run
        cfg.state_path.mkdir(parents=True, exist_ok=True)
        Path(cfg.log_dir).mkdir(parents=True, exist_ok=True)
        self.spool = Spool(str(cfg.state_path / "spool.db"))
        self.client = Client(cfg)
        self.stop = threading.Event()
        self._task_lock = threading.Lock()
        self._active_tasks: set[int] = set()
        self._vuln_lock = threading.Lock()
        self._fim_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self.log_lock = threading.Lock()
        self._fim_watcher: fim.InotifyWatcher | None = None
        self._last_sca = float(self.spool.get_state("last_sca_ts", "0") or 0)
        self._last_inventory = float(self.spool.get_state("last_inventory_ts", "0") or 0)
        self._last_vuln = float(self.spool.get_state("last_vuln_ts", "0") or 0)
        self._last_full_fim = float(self.spool.get_state("last_fim_ts", "0") or 0)
        self._last_baseline_push = 0.0
        self._last_posture = float(self.spool.get_state("last_posture_ts", "0") or 0)
        self._last_audit_rules = 0.0
        self._audit_collector = auditd.AuditCollector(self.spool)
        self._audit_rules_sig = self.spool.get_state("audit_rules_sig", "") or ""

    # ---------------------------------------------------------------- logging
    def log(self, message: str) -> None:
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {message}"
        with self.log_lock:
            try:
                with open(Path(self.cfg.log_dir) / "agent.log", "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass
        print(line, flush=True)

    # ---------------------------------------------------------------- setup
    def ensure_identity(self) -> None:
        if self.cfg.agent_id and self.cfg.secret:
            return
        if not self.cfg.enroll_token:
            raise RuntimeError("agent not enrolled and enroll_token is empty")
        out = self.client.enroll(self.cfg.enroll_token)
        self.cfg.agent_id = out["agent_id"]
        self.cfg.secret = out["secret"]
        self.cfg.group = out.get("group", "")
        self.cfg.config_rev = int(out.get("config_rev") or 0)
        self.cfg.enroll_token = ""
        self.cfg.save(self.cfg_path)
        self.log(f"enrolled as {self.cfg.agent_id}")
        self.refresh_config(force=True)

    def refresh_config(self, force: bool = False) -> None:
        data = self.client.config()
        rev = int(data.get("config_rev") or 0)
        if force or rev != self.cfg.config_rev or not self.cfg.group_config:
            old_sca_policy = (self.group_cfg("sca") or {}).get("policy") or "auto"
            self.cfg.config_rev = rev
            self.cfg.group = data.get("group") or self.cfg.group
            self.cfg.group_config = data.get("config") or {}
            if self.group_cfg("sca").get("policy", "auto") != old_sca_policy:
                # A changed SCA policy (e.g. auto -> rhel9-cis-l1 after a skipped scan) must
                # run on the next compliance tick, not after the 24 h interval.
                self._last_sca = 0
            try:
                self.cfg.save(self.cfg_path)
            except OSError as exc:
                self.log(f"config kept in memory; could not write {self.cfg_path}: {exc}")
            self.log(f"config updated rev={rev} group={self.cfg.group}")

    def group_cfg(self, section: str) -> dict:
        return (self.cfg.group_config or {}).get(section) or {}

    # ---------------------------------------------------------------- events
    def next_seq(self, count: int) -> list[int]:
        # Lost spool: start from the clock, not 0. The manager drops (agent_id, seq) pairs it has seen.
        base = int(self.spool.get_state("event_seq") or time.time() * 1000)
        seqs = [base + i + 1 for i in range(count)]
        self.spool.set_state("event_seq", base + count)
        return seqs

    def collect_events(self) -> list[dict]:
        cfg = self.group_cfg("collect")
        events: list[dict] = []
        units = cfg.get("journald_units") or []
        if units:
            events += readers.tail_journald(self.spool, units)
        files = list(cfg.get("files") or [])
        if files and cfg.get("open_logs", True):
            files += [glob.escape(p) for p in readers.open_log_files()]
        if files:
            journal_all = any(str(u or "").strip().lower() in ("*", "all") for u in units) and bool(shutil.which("journalctl"))
            events += readers.tail_files(self.spool, files, journal_all=journal_all)
        if cfg.get("docker"):
            events += readers.tail_docker(self.spool)
            events += readers.docker_events(self.spool)
        return events

    def enqueue_events(self, events: list[dict]) -> int:
        if not events:
            return 0
        seqs = self.next_seq(len(events))
        batch = []
        for ev, seq in zip(events, seqs):
            batch.append({"seq": seq, "ts": ev.get("ts") or time.time(), "source": ev.get("source") or "service",
                          "raw": ev.get("raw") or "", "kind": ev.get("kind") or ""})
        # split so each outbox item stays below ~500 events
        for i in range(0, len(batch), 250):
            self.spool.enqueue("events", {"events": batch[i : i + 250]})
        return len(batch)

    # ---------------------------------------------------------------- sender
    def send_pending(self, limit: int = 20) -> dict:
        # send_loop and task threads may call this concurrently; without the lock the
        # same outbox rows get fetched twice and uploaded twice.
        with self._send_lock:
            return self._send_pending_locked(limit)

    def _send_pending_locked(self, limit: int = 20) -> dict:
        sent = 0
        failed = 0
        items = self.spool.due(limit=limit, prioritize=True)
        # One ingest request per send cycle. A busy host queues an outbox item every
        # collect tick; sending one request per item multiplies the manager's request
        # rate by the number of items, and request count (not event count) is what
        # saturates the manager when hundreds of agents report at once.
        event_items = [it for it in items if it["kind"] == "events"]
        if event_items:
            merged: list[dict] = []
            for it in event_items:
                merged.extend(it["payload"].get("events") or [])
            ok = True
            for part in _split_events(merged):
                try:
                    self.client.ingest(part)
                except ApiError as exc:
                    ok = False
                    if exc.status in (401, 403):
                        self.log(f"send auth error: {exc}")
                    for it in event_items:
                        self.spool.mark_failed(it["id"], f"auth: {exc}" if exc.status in (401, 403) else str(exc))
                    failed += 1
                    break
                except Exception as exc:  # noqa: BLE001
                    ok = False
                    for it in event_items:
                        self.spool.mark_failed(it["id"], f"{type(exc).__name__}: {exc}")
                    failed += 1
                    break
            if ok:
                for it in event_items:
                    self.spool.mark_done(it["id"])
                sent += 1
        vulns_blocked = False
        for item in items:
            kind = item["kind"]
            payload = item["payload"]
            if kind == "events" or (kind == "vulns" and vulns_blocked):
                continue
            try:
                if kind == "sca":
                    self.client.report("sca", payload)
                elif kind == "fim_baseline":
                    self.client.report("fim_baseline", payload)
                elif kind == "fim_changes":
                    self.client.report("fim_changes", payload)
                elif kind == "inventory":
                    self.client.report("inventory", payload)
                elif kind == "vulns":
                    self.client.report("vulns", payload)
                elif kind == "audit":
                    self.client.report("audit", payload)
                elif kind == "network":
                    self.client.report("network", payload)
                elif kind == "posture":
                    self.client.report("posture", payload)
                elif kind == "task_result":
                    self.client.task_result(**payload)
                else:
                    self.log(f"unknown spool kind {kind}; dropping")
                self.spool.mark_done(item["id"])
                sent += 1
            except ApiError as exc:
                failed += 1
                vulns_blocked |= kind == "vulns"
                if exc.status in (401, 403):
                    self.spool.mark_failed(item["id"], f"auth: {exc}")
                    self.log(f"send auth error: {exc}")
                else:
                    self.spool.mark_failed(item["id"], str(exc))
            except Exception as exc:  # noqa: BLE001
                failed += 1
                vulns_blocked |= kind == "vulns"
                self.spool.mark_failed(item["id"], f"{type(exc).__name__}: {exc}")
        return {"sent": sent, "failed": failed}

    # ---------------------------------------------------------------- FIM
    def fim_config(self) -> tuple[list[str], list[str], int, int, bool]:
        cfg = self.group_cfg("fim")
        return (
            cfg.get("paths") or ["/etc"],
            cfg.get("exclude") or [],
            int(cfg.get("max_file_bytes") or 5 * 1024 * 1024),
            int(cfg.get("interval_sec") or 900),
            bool(cfg.get("realtime", True)),
        )

    FIM_HASH_PATHS = ("/etc", "/usr/bin", "/usr/sbin", "/root/.ssh", "/var/spool/cron",
                      "/home/*/.ssh/authorized_keys", "/var/www", "/usr/share/nginx/html",
                      "/etc/nginx", "/etc/apache2")

    def fim_hash_paths(self, paths: list[str]) -> list[str]:
        cfg = self.group_cfg("fim") or {}
        hp = cfg.get("hash_paths")
        if isinstance(hp, list) and hp:
            return hp
        return [p for p in paths if p in self.FIM_HASH_PATHS] or list(self.FIM_HASH_PATHS)

    def run_fim_scan(self, push_baseline: bool = True) -> dict:
        cfg = self.group_cfg("fim")
        if not cfg.get("enabled", True):
            return {"enabled": False, "files": 0, "changes": 0}
        paths, exclude, max_bytes, _interval, _realtime = self.fim_config()
        hash_paths = self.fim_hash_paths(paths)
        # a second scan during the first one would see half a baseline and report the rest as created
        with self._fim_lock:
            entries, changes = fim.full_scan(self.spool, paths, exclude, max_bytes, hash_paths)
        if push_baseline:
            self.push_baseline(entries)
        self.push_fim_changes(changes)
        self._last_full_fim = time.time()
        self._last_baseline_push = time.time()
        self.spool.set_state("last_fim_ts", self._last_full_fim)
        return {"enabled": True, "files": len(entries), "changes": len(changes)}

    def push_baseline(self, entries: list[dict]) -> None:
        payload_entries = [
            {k: e.get(k) for k in ("path", "sha256", "size", "mode", "uid", "gid", "mtime")} for e in entries
        ]
        payload_entries.sort(key=lambda e: e["path"])
        # each chunk replaces only its own slice (after, upto] of the sorted paths
        after = ""
        for i in range(0, len(payload_entries), 10000):
            chunk = payload_entries[i : i + 10000]
            upto = chunk[-1]["path"] if i + 10000 < len(payload_entries) else ""
            self.spool.enqueue("fim_baseline", {"files": chunk, "replace": True, "after": after, "upto": upto})
            after = upto

    def push_fim_changes(self, changes: list[dict]) -> None:
        if not changes:
            return
        clean = [{k: ch.get(k) for k in ("ts", "path", "change", "sha256", "old_sha256", "size", "mode",
                                         "uid", "gid", "mtime")} for ch in changes]
        clean.sort(key=lambda ch: ch["path"] or "")  # a renamed file's old and new name stay in one report
        for i in range(0, len(clean), 1000):
            self.spool.enqueue("fim_changes", {"changes": clean[i : i + 1000]})

    def fim_realtime_paths(self, fallback: list[str]) -> list[str]:
        cfg = self.group_cfg("fim") or {}
        rp = cfg.get("realtime_paths")
        return list(rp) if isinstance(rp, list) and rp else fallback

    def fim_realtime_loop(self) -> None:
        cfg = self.group_cfg("fim")
        if not cfg.get("enabled", True):
            return
        paths, exclude, max_bytes, interval, realtime = self.fim_config()
        watch_paths = self.fim_realtime_paths(paths)
        self._fim_watcher = None
        if realtime:
            try:
                self._fim_watcher = fim.InotifyWatcher(watch_paths, exclude)
                self.log(f"inotify watcher active on {len(self._fim_watcher.wd_to_dir)} directories")
                if self._fim_watcher.missed:
                    self.log(f"inotify: {self._fim_watcher.missed} directories not watched (limit reached); "
                             f"changes there are found by the full scan every {interval}s")
            except Exception as exc:  # noqa: BLE001
                self.log(f"inotify unavailable ({exc}); falling back to periodic polling")
        # before the first change is handled: check_path needs the baseline. inotify queues meanwhile.
        try:
            self.log(f"fim initial scan: {self.run_fim_scan(push_baseline=True)}")
        except Exception as exc:  # noqa: BLE001
            self.log(f"fim initial scan error: {exc}")
        pending: set[str] = set()
        last_flush = last_paths = time.time()
        while not self.stop.is_set():
            if time.time() - last_paths >= 30:
                last_paths = time.time()
                if (self.fim_config(), self.fim_realtime_paths(self.fim_config()[0])) != (
                        (paths, exclude, max_bytes, interval, realtime), watch_paths):
                    self.log("fim settings changed; starting the watcher again")
                    if self._fim_watcher:
                        self._fim_watcher.close()
                    return self.fim_realtime_loop()
                if self._fim_watcher:
                    pending.update(self._fim_watcher.add_new())
            if self._fim_watcher:
                try:
                    pending.update(self._fim_watcher.drain(timeout=1.0))
                    if self._fim_watcher.overflow:
                        self._fim_watcher.overflow = False
                        self._fim_watcher.add_all()
                        self._last_full_fim = 0
                        self.log("inotify queue overflow; running a full scan")
                except Exception as exc:  # noqa: BLE001
                    self.log(f"inotify error: {exc}; falling back to periodic polling")
                    self._fim_watcher.close()
                    self._fim_watcher = None
            else:
                self.stop.wait(1.0)
            now = time.time()
            if pending and now - last_flush >= 1.0:
                changes = []
                for path in sorted(pending):
                    ch = fim.check_path(self.spool, path, max_bytes)
                    if ch:
                        changes.append(ch)
                pending.clear()
                last_flush = now
                if changes:
                    self.push_fim_changes(changes)
            if now - self._last_full_fim >= interval:
                try:
                    out = self.run_fim_scan(push_baseline=False)
                    self.log(f"fim full scan: {out}")
                except Exception as exc:  # noqa: BLE001
                    self.log(f"fim full scan error: {exc}")
        if self._fim_watcher:
            self._fim_watcher.close()
            self._fim_watcher = None

    # ---------------------------------------------------------------- SCA / inventory / vuln
    def run_sca(self) -> dict:
        cfg = self.group_cfg("sca")
        policy_name = cfg.get("policy") or "auto"
        if policy_name == "auto":
            family, _ = os_release()
            policy_name = sca.auto_policy_for(family)
            if not policy_name:
                # No policy for this OS family: store nothing rather than evaluating another
                # family's checks (that would be false compliance evidence). The manager shows
                # configuration assessment as not verified until sca.policy is set explicitly.
                self._last_sca = time.time()
                self.spool.set_state("last_sca_ts", self._last_sca)
                self.log(
                    f"sca skipped: no policy for os family '{family}' — set sca.policy in the "
                    f"group config ({', '.join(sca.available_policies())})"
                )
                return {"policy": None, "score": None, "passed": 0, "failed": 0,
                        "skipped": f"no policy for os family {family}"}
        policy = sca.load_policy(policy_name)
        result = sca.run_policy(policy)
        self.spool.enqueue("sca", result)
        self._last_sca = time.time()
        self.spool.set_state("last_sca_ts", self._last_sca)
        self.log(f"sca {result['policy_id']}@{result['policy_version']} score={result['score']} pass={result['passed']} fail={result['failed']}")
        return {"policy": result["policy_id"], "score": result["score"], "passed": result["passed"], "failed": result["failed"]}

    def run_inventory(self) -> dict:
        packages = inventory.collect_packages()
        self.spool.enqueue("inventory", {"packages": packages})
        self._last_inventory = time.time()
        self.spool.set_state("last_inventory_ts", self._last_inventory)
        return {"packages": len(packages)}

    def run_vuln(self) -> dict:
        if not self._vuln_lock.acquire(blocking=False):
            return {"findings": 0, "error": "vuln scan lain masih berjalan"}
        try:
            return self._run_vuln_locked()
        finally:
            self._vuln_lock.release()

    def _vuln_cache_path(self) -> Path:
        return self.cfg.state_path / "vuln-cache.json.gz"

    def _load_vuln_cache(self, fingerprint: str) -> dict | None:
        if not fingerprint:
            return None
        try:
            with gzip.open(self._vuln_cache_path(), "rt", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or data.get("fingerprint") != fingerprint:
            return None
        result = data.get("result")
        return result if isinstance(result, dict) else None

    def _save_vuln_cache(self, fingerprint: str, result: dict) -> None:
        path = self._vuln_cache_path()
        tmp = path.with_suffix(".tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with gzip.open(tmp, "wt", encoding="utf-8") as fh:
                json.dump({"fingerprint": fingerprint, "result": result}, fh)
            os.replace(tmp, path)
        except OSError as exc:
            self.log(f"vuln cache save error: {type(exc).__name__}: {exc}")
            try:
                tmp.unlink()
            except OSError:
                pass

    def _manager_supports_cached_reports(self) -> bool:
        """Compact cached report (no findings payload) needs manager 0.6.7+."""
        try:
            info = self.client.healthz()
        except Exception:  # noqa: BLE001
            return False
        return _version_tuple(str(info.get("version") or "")) >= (0, 6, 7)

    def _vuln_scanner_bin(self, cfg: dict) -> str:
        """Locate the alderson-vuln scanner; if missing, fetch it from the manager."""
        cand = str(cfg.get("scanner_bin") or os.environ.get("ALDERSON_VULN_BIN") or "")
        cands = [cand] if cand else []
        cands += ["/opt/alderson-fleet-agent/bin/alderson-vuln", "/opt/alderson-fleet/bin/alderson-vuln"]
        found = shutil.which("alderson-vuln")
        if found:
            cands.append(found)
        for path in cands:
            if path and os.path.isfile(path) and os.access(path, os.X_OK):
                return path
        # Not installed locally: pull the binary from the manager (agent auth, sha verified).
        local = self.cfg.state_path / "bin" / "alderson-vuln"
        # verified when it was downloaded; good enough while the manager cannot serve a newer one
        previous = str(local) if local.is_file() and os.access(local, os.X_OK) else ""
        try:
            manifest = json.loads(self.client.fetch_bytes("/v1/vuln-scanner/manifest", timeout=15).decode("utf-8"))
        except Exception:  # noqa: BLE001
            return previous
        if not manifest.get("available"):
            return ""
        want = str(manifest.get("sha256") or "")

        def sha_of(path: Path) -> str:
            digest = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
            return digest.hexdigest()

        try:
            if local.is_file() and want and sha_of(local) == want:
                return str(local)
            raw = self.client.fetch_bytes("/v1/vuln-scanner/alderson-vuln", timeout=60)
        except Exception:  # noqa: BLE001
            return previous
        if not want or hashlib.sha256(raw).hexdigest() != want:
            self.log("vuln scanner download: sha256 mismatch")
            return previous
        try:
            local.parent.mkdir(parents=True, exist_ok=True)
            tmp = local.with_suffix(".tmp")
            tmp.write_bytes(raw)
            tmp.chmod(0o755)
            os.replace(tmp, local)
            self.log(f"vuln scanner downloaded from manager ({len(raw)} bytes) to {local}")
            return str(local)
        except OSError as exc:
            self.log(f"vuln scanner install error: {exc}")
            return ""

    def _vuln_detect_bucket(self, scanner_bin: str, root: str) -> str:
        proc = subprocess.run([scanner_bin, "detect", "--root", root], capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            return ""
        try:
            return str((json.loads(proc.stdout or "{}") or {}).get("bucket") or "")
        except ValueError:
            return ""

    def _vuln_feed_dir(self) -> Path:
        return self.cfg.state_path / "feeds"

    def _vuln_feed_manifest(self) -> dict:
        """Latest feed manifest from the manager, falling back to the local copy."""
        feeds_dir = self._vuln_feed_dir()
        local = feeds_dir / "manifest.json"
        try:
            raw = self.client.fetch_bytes("/v1/vuln-feeds/manifest", timeout=15)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("feeds"), list):
                feeds_dir.mkdir(parents=True, exist_ok=True)
                tmp = local.with_suffix(".tmp")
                tmp.write_bytes(raw)
                os.replace(tmp, local)
                return data
        except Exception:  # noqa: BLE001 - offline: use the cached manifest
            pass
        try:
            return json.loads(local.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _vuln_ensure_feed(self, bucket: str) -> tuple[str, str]:
        """Download + verify the feed for bucket. Returns (feed_dir, sha256) or ("", "")."""
        feeds_dir = self._vuln_feed_dir()
        manifest = self._vuln_feed_manifest()
        entry = next((f for f in manifest.get("feeds") or [] if isinstance(f, dict) and f.get("bucket") == bucket), None)
        if not entry:
            return "", ""
        file = str(entry.get("file") or "")
        want = str(entry.get("sha256") or "")
        if not file or "/" in file or not want:
            return "", ""
        target = feeds_dir / file

        def sha_of(path: Path) -> str:
            digest = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
            return digest.hexdigest()

        state_key = f"feed_sha:{file}"
        have = ""
        try:
            have = sha_of(target) if target.is_file() else ""
        except OSError:
            pass
        if have == want:
            self.spool.set_state(state_key, want)
            return str(feeds_dir), want
        try:
            raw = self.client.fetch_bytes("/v1/vuln-feeds/" + file, timeout=120)
            if hashlib.sha256(raw).hexdigest() != want:
                raise ValueError("sha256 mismatch")
        except Exception as exc:  # noqa: BLE001
            # an older feed that was verified before still beats no scan at all
            if have and have == self.spool.get_state(state_key):
                self.log(f"vuln feed download failed ({type(exc).__name__}); using the previous feed")
                return str(feeds_dir), have
            return "", ""
        feeds_dir.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(raw)
        os.replace(tmp, target)
        self.spool.set_state(state_key, want)
        return str(feeds_dir), want

    def _run_alderson_vuln(self, scanner_bin: str, target: str, feed_dir: str) -> dict:
        started = time.time()
        result = {"scanner": "alderson-vuln", "scanner_version": "", "started_at": started, "finished_at": time.time(),
                  "findings": [], "error": ""}
        try:
            proc = subprocess.run([scanner_bin, "scan", "--root", target, "--feed-dir", feed_dir],
                                  capture_output=True, text=True, timeout=300)
        except Exception as exc:  # noqa: BLE001
            result["error"] = f"{type(exc).__name__}: {exc}"[:300]
            return result
        if proc.returncode != 0:
            result["error"] = (proc.stderr or proc.stdout or "scanner failed")[-300:]
            return result
        try:
            data = json.loads(proc.stdout or "{}")
        except ValueError as exc:
            result["error"] = f"invalid scanner json: {exc}"[:300]
            return result
        # The scanner already emits the exact report schema (keys + limits); pass the
        # findings through instead of rebuilding 52k dicts in Python.
        raw_findings = data.get("findings") or []
        findings = [f for f in raw_findings
                    if isinstance(f, dict) and f.get("cve_id") and f.get("package")
                    and isinstance(f.get("severity"), str)]
        result["findings"] = findings
        result["finished_at"] = time.time()
        return result

    @staticmethod
    def _filter_vuln_findings(findings: list, cfg: dict) -> list:
        """Group-level noise filter: vuln.ignore_unfixed / vuln.min_severity."""
        ignore_unfixed = bool(cfg.get("ignore_unfixed"))
        min_rank = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(
            str(cfg.get("min_severity") or "").strip().upper(), 0)
        if not ignore_unfixed and min_rank == 0:
            return findings
        ranks = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        out = []
        for f in findings:
            if ignore_unfixed and not str(f.get("fixed_version") or ""):
                continue
            if ranks.get(str(f.get("severity") or "UNKNOWN").upper(), 0) < min_rank:
                continue
            out.append(f)
        return out

    def _run_vuln_locked(self) -> dict:
        cfg = self.group_cfg("vuln")
        target = cfg.get("target", "/")
        cache_dir = cfg.get("cache_dir", "") or ""
        skip_dirs = cfg.get("skip_dirs")
        backend = str(cfg.get("backend") or "auto").lower()
        scanner_bin = ""
        bucket = ""
        feed_dir = ""
        feed_sha = ""
        if backend in ("auto", "alderson", "rust"):
            scanner_bin = self._vuln_scanner_bin(cfg)
            if scanner_bin:
                try:
                    bucket = self._vuln_detect_bucket(scanner_bin, target)
                    if bucket:
                        feed_dir, feed_sha = self._vuln_ensure_feed(bucket)
                except Exception as exc:  # noqa: BLE001
                    self.log(f"vuln scanner setup error: {type(exc).__name__}: {exc}")
        use_scanner = bool(scanner_bin and bucket and feed_dir and feed_sha)
        cached = False
        fingerprint = ""
        result: dict | None = None
        if backend in ("alderson", "rust") and not use_scanner:
            result = {"scanner": "alderson-vuln", "scanner_version": "", "started_at": time.time(),
                      "finished_at": time.time(), "findings": [],
                      "error": f"alderson-vuln unavailable (bin={bool(scanner_bin)} bucket={bucket or '-'} feed={bool(feed_sha)})"}
        else:
            # The scanner fingerprint hashes the host's package list; for a non-root
            # vuln.target that package list does not describe the target rootfs, so a
            # cached result could be stale. Skip the cache in that case.
            cacheable = not (use_scanner and target != "/")
            try:
                if cacheable:
                    base_fp = inventory.scan_fingerprint(target=target, skip_dirs=skip_dirs, cache_dir=cache_dir)
                    fingerprint = hashlib.sha256((feed_sha + "|" + base_fp).encode()).hexdigest() if use_scanner else base_fp
                    result = self._load_vuln_cache(fingerprint)
            except Exception as exc:  # noqa: BLE001
                self.log(f"vuln cache read error: {type(exc).__name__}: {exc}")
            cached = result is not None
            if not cached:
                if use_scanner:
                    result = self._run_alderson_vuln(scanner_bin, target, feed_dir)
                    if result.get("error") and backend == "auto":
                        # auto: a broken scanner run must not hide findings trivy can produce
                        fallback = inventory.run_trivy_scan(
                            target=target,
                            timeout=int(cfg.get("timeout_sec") or 900),
                            cache_dir=cache_dir,
                            skip_dirs=skip_dirs,
                            cpu_quota=str(cfg.get("cpu_quota", "50%") or ""),
                        )
                        if not fallback.get("error"):
                            self.log(f"vuln scanner failed ({result.get('error', '')[:120]}), fell back to trivy")
                            result = fallback
                else:
                    result = inventory.run_trivy_scan(
                        target=target,
                        timeout=int(cfg.get("timeout_sec") or 900),
                        cache_dir=cache_dir,
                        skip_dirs=skip_dirs,
                        cpu_quota=str(cfg.get("cpu_quota", "50%") or ""),
                    )
                if fingerprint and not result.get("error"):
                    self._save_vuln_cache(fingerprint, result)
        findings = self._filter_vuln_findings(result.get("findings") or [], cfg)
        sev_counts: dict[str, int] = {}
        for f in findings:
            key = str(f.get("severity") or "UNKNOWN").upper()
            sev_counts[key] = sev_counts.get(key, 0) + 1
        base = {
            "started_at": result.get("started_at"), "finished_at": result.get("finished_at"),
            "scanner": result.get("scanner") or "trivy", "scanner_version": result.get("scanner_version") or "",
            "error": result.get("error") or "", "total_findings": len(findings), "severity_counts": sev_counts,
        }
        # Same packages and DB/feed snapshot as last scan: nothing to recompute. The manager
        # only needs the scan timestamp refreshed, so it accepts a compact body for it.
        # A changed noise filter changes the findings, so that needs a full report.
        filter_key = f"{bool(cfg.get('ignore_unfixed'))}|{str(cfg.get('min_severity') or '').strip().upper()}"
        # an unsent older report is replaced by this one, so this one must be complete
        pending = self.spool.has_kind("vulns")
        compact = (cached and not pending and self.spool.get_state("vuln_filter") == filter_key
                   and self._manager_supports_cached_reports())
        if compact:
            chunks = [[]]
        else:
            # Manager rejects bodies > 8 MiB after decompression; a full rootfs scan can carry
            # tens of thousands of findings, so upload them in bounded chunks.
            chunks = list(_chunk_findings(findings)) or [[]]
        if pending and not result.get("error"):
            self.spool.drop_kind("vulns")
        for i, chunk in enumerate(chunks):
            payload = dict(base)
            payload.update({"findings": chunk, "chunk": i + 1, "chunks": len(chunks), "partial": i < len(chunks) - 1,
                            "cached": compact})
            self.spool.enqueue("vulns", payload)
        if not result.get("error"):
            self.spool.set_state("vuln_filter", filter_key)
        self._last_vuln = time.time()
        if result.get("error"):  # retry in an hour, not after a full interval
            self._last_vuln -= max(0, int(cfg.get("interval_sec") or 86400) - 3600)
        self.spool.set_state("last_vuln_ts", self._last_vuln)
        if result.get("error"):
            self.log(f"vuln scan error: {result['error'][:160]}")
        self.log(f"vuln scan: findings={len(findings)} chunks={len(chunks)} cached={cached} "
                 f"backend={'alderson-vuln' if use_scanner else 'trivy'} error={result.get('error') or '-'}")
        return {"findings": len(findings), "error": result.get("error", ""), "cached": cached}

    # ---------------------------------------------------------------- tasks
    def handle_tasks(self) -> int:
        """Fetch tasks and run each in its own thread so a slow scan never blocks heartbeats."""
        # the manager hands a scan out again after 2 h; skip one that is still queued or running here
        tasks = [t for t in self.client.tasks() if int(t["id"]) not in self._active_tasks]
        for task in tasks:
            self._active_tasks.add(int(task["id"]))
            threading.Thread(target=self._run_task, args=(task,), name="task", daemon=True).start()
        return len(tasks)

    def _run_task(self, task: dict) -> None:
        # scans run one at a time; blocking an IP cannot wait for them
        with contextlib.nullcontext() if task.get("type") == "active_response" else self._task_lock:
            ttype = task.get("type")
            payload = task.get("payload") or {}
            status, result = "done", {}
            try:
                if ttype == "sca_scan":
                    result = self.run_sca()
                    self.send_pending()
                elif ttype == "fim_scan":
                    result = self.run_fim_scan()
                elif ttype == "vuln_scan":
                    result = self.run_vuln()
                    self.send_pending()
                elif ttype == "inventory":
                    result = self.run_inventory()
                    self.send_pending()
                elif ttype == "active_response":
                    result = self.execute_active_response(payload)
                    status = "done" if result.get("ok") else "failed"
                else:
                    status, result = "failed", {"error": f"unknown task: {ttype}"}
            except Exception as exc:  # noqa: BLE001
                status, result = "failed", {"error": f"{type(exc).__name__}: {exc}"[:300]}
            # through the spool, so a manager that is down right now still gets the result later
            self.spool.enqueue("task_result", {"task_id": int(task["id"]), "status": status, "result": result,
                                               "task_type": ttype or ""})
            self._active_tasks.discard(int(task["id"]))
            self.send_pending()
            self.log(f"task {task['id']} {ttype} -> {status}")

    def execute_active_response(self, payload: dict) -> dict:
        ar = self.group_cfg("active_response")
        action = payload.get("action")
        target, key = str(payload.get("target") or ""), int(payload.get("response_action_id") or 0)
        # undoing our own action stays possible after the group was switched off
        if action not in ("unblock_ip", "restore_file", "enable_user", "release_host") and (not ar.get("enabled") or action not in (ar.get("allowed_actions") or [])):
            return {"ok": False, "error": "active response not allowed"}
        max_ttl = int(ar.get("max_ttl_sec") or 900)
        if action == "block_ip":
            out = active.block_ip(target, int(payload.get("ttl_sec") or 300), max_ttl)
        elif action == "unblock_ip":
            out = active.unblock_ip(target)
        elif action == "kill_process":
            out = active.kill_process(target, float(payload.get("before") or 0))
        elif action in ("quarantine_file", "restore_file"):
            out = active.file_action(action, target, self.cfg.state_dir, key)
        elif action == "disable_user":
            out = active.disable_user(target, ar.get("protected_users") or [],
                                      lambda end: self.spool.set_state(f"user_end:{key}", end))
        elif action == "enable_user":
            end = self.spool.get_state(f"user_end:{key}")
            out = {"ok": False, "error": "the old value is not known here"} if end is None else active.set_user(target, end)
        elif action == "isolate_host":
            out = active.isolate_host(self.cfg.manager_url, ar.get("isolate_allow") or [],
                                      int(payload.get("ttl_sec") or 3600), self.client.healthz)
        elif action == "release_host":
            out = active.release_host()
        else:
            out = {"ok": False, "error": "action not supported"}
        if payload.get("response_action_id"):
            out["response_action_id"] = payload["response_action_id"]
        return out

    # ---------------------------------------------------------------- auditd / posture
    def sync_audit_rules(self) -> dict:
        cfg = self.group_cfg("audit")
        if not cfg.get("enabled", True) or not cfg.get("apply_rules", True):
            return {"enabled": False, "changed": False}
        paths = self.fim_config()[0]
        out = auditd.sync_rules(paths, execve=bool(cfg.get("execve", True)),
                                fim_watch=bool(cfg.get("fim_watch", True)),
                                network=bool(cfg.get("network", True)))
        if out.get("changed") or out.get("reloaded") or out.get("error"):
            self.log(f"auditd rules: {out}")
        if out.get("ok") and out.get("sig"):
            self._audit_rules_sig = out["sig"]
            self.spool.set_state("audit_rules_sig", out["sig"])
        return out

    def collect_audit(self) -> int:
        cfg = self.group_cfg("audit")
        if not cfg.get("enabled", True):
            return 0
        lines, events = self._audit_collector.poll_with_raw()
        if lines:
            raw_events = [{
                "source": "file:/var/log/audit/audit.log",
                "raw": line,
                "ts": auditd.raw_event_ts(line) or time.time(),
                "kind": "file",
            } for line in lines]
            self.enqueue_events(raw_events)
        audit_events = [e for e in events if e.get("kind") != "network"]
        network_events = [e for e in events if e.get("kind") == "network"]
        for i in range(0, len(audit_events), 500):
            self.spool.enqueue("audit", {"events": audit_events[i:i + 500]})
        for i in range(0, len(network_events), 500):
            self.spool.enqueue("network", {"events": network_events[i:i + 500]})
        self._audit_collector.commit()
        return len(events)

    def audit_loop(self) -> None:
        while not self.stop.is_set():
            try:
                cfg = self.group_cfg("audit")
                if cfg.get("enabled", True):
                    now = time.time()
                    if now - self._last_audit_rules >= 300:
                        self._last_audit_rules = now
                        self.sync_audit_rules()
                    if not self.spool.is_full():  # same pause as collect_loop: audit.log keeps the lines
                        self.collect_audit()
                        if self._audit_collector.behind:
                            self.stop.wait(0.5)
                            continue
            except Exception as exc:  # noqa: BLE001
                self.log(f"audit loop error: {type(exc).__name__}: {exc}")
            self.stop.wait(max(2, int(self.group_cfg("audit").get("interval_sec") or 5)))

    def run_posture(self) -> dict:
        cfg = self.group_cfg("posture")
        if not cfg.get("enabled", True):
            return {"enabled": False, "entries": 0}
        entries = posture.collect()
        self.spool.enqueue("posture", {"entries": entries[:5000], "ts": time.time()})
        self._last_posture = time.time()
        self.spool.set_state("last_posture_ts", self._last_posture)
        self.log(f"posture: {len(entries)} entries (ports/services/modules)")
        return {"enabled": True, "entries": len(entries)}

    # ---------------------------------------------------------------- loops
    def _beat(self) -> None:
        beat = self.client.heartbeat()
        if int(beat.get("config_rev") or 0) != int(self.cfg.config_rev or 0):
            self.refresh_config(force=True)

    def control_loop(self) -> None:
        steps = (("heartbeat", self._beat), ("task", self.handle_tasks), ("config", self.refresh_config))
        due = {name: 0.0 for name, _ in steps}
        while not self.stop.is_set():
            for name, step in steps:
                if time.time() < due[name]:
                    continue
                # one try per step: a failing config or task call must not make the host look offline
                try:
                    step()
                    due[name] = time.time() + getattr(self.cfg, f"interval_{name}_sec")
                except Exception as exc:  # noqa: BLE001
                    due[name] = time.time() + 15
                    self.log(f"{name} error: {type(exc).__name__}: {exc}")
            self.stop.wait(1)

    def collect_loop(self) -> None:
        paused = False
        while not self.stop.is_set():
            try:
                if self.spool.is_full():
                    if not paused:
                        self.log("spool full: reading paused, nothing dropped; it resumes once the manager takes data")
                    paused = True
                else:
                    paused = False
                    self.enqueue_events(self.collect_events())
            except Exception as exc:  # noqa: BLE001
                self.log(f"collect error: {type(exc).__name__}: {exc}")
            self.stop.wait(2)

    def send_jitter_sec(self) -> float:
        """Stable per-agent offset so a fleet does not fire its send cycle in lockstep.

        Without it every agent that restarted together keeps arriving in the same
        second, which is the burst that fills the manager queue.
        """
        import zlib

        span = float(self.send_interval_sec())
        return (zlib.crc32((self.cfg.agent_id or self.cfg.host or "agent").encode()) % 1000) / 1000.0 * span

    def send_interval_sec(self) -> int:
        """Group setting collect.send_interval_sec wins over the agent config file."""
        try:
            value = int((self.group_cfg("collect") or {}).get("send_interval_sec") or 0)
        except (TypeError, ValueError):
            value = 0
        return value if value > 0 else max(1, int(self.cfg.interval_send_sec))

    def send_loop(self) -> None:
        while not self.stop.is_set():
            try:
                out = self.send_pending()
                if out["sent"] or out["failed"]:
                    self.log(f"send: {out} pending={self.spool.pending_count()}")
            except Exception as exc:  # noqa: BLE001
                self.log(f"send loop error: {type(exc).__name__}: {exc}")
            self.stop.wait(self.send_interval_sec() + self.send_jitter_sec())

    def compliance_loop(self) -> None:
        jobs = (("sca", "_last_sca", self.run_sca), ("inventory", "_last_inventory", self.run_inventory),
                ("vuln", "_last_vuln", self.run_vuln), ("posture", "_last_posture", self.run_posture))
        while not self.stop.is_set():
            for section, last_attr, job in jobs:
                # one try per job: a broken SCA policy must not stop inventory and vulnerability scans
                try:
                    cfg = self.group_cfg(section)
                    last = getattr(self, last_attr)
                    if section == "inventory":
                        interval = 86400
                    elif section == "posture":
                        interval = int(cfg.get("interval_sec") or 300)
                    else:
                        interval = int(cfg.get("interval_sec") or 86400)
                    if cfg.get("enabled", True) and (last == 0 or time.time() - last >= interval):
                        job()
                        self.send_pending()
                except Exception as exc:  # noqa: BLE001
                    self.log(f"{section} error: {type(exc).__name__}: {exc}")
            self.stop.wait(30)

    def run(self) -> int:
        self.ensure_identity()
        try:
            self.refresh_config()
        except Exception as exc:  # noqa: BLE001
            self.log(f"initial config refresh failed: {type(exc).__name__}: {exc}")
        self.log(f"agent {self.cfg.agent_id} starting; manager={self.cfg.manager_url}")
        threads = [
            threading.Thread(target=self.control_loop, name="control", daemon=True),
            threading.Thread(target=self.collect_loop, name="collect", daemon=True),
            threading.Thread(target=self.send_loop, name="send", daemon=True),
            threading.Thread(target=self.compliance_loop, name="compliance", daemon=True),
            threading.Thread(target=self.fim_realtime_loop, name="fim", daemon=True),
            threading.Thread(target=self.audit_loop, name="audit", daemon=True),
        ]
        for t in threads:
            t.start()
        while not self.stop.is_set():
            time.sleep(0.5)
        self.log("agent stopped")
        return 0

    def once(self, with_vuln: bool = False) -> dict:
        if self.dry_run:
            events = self.collect_events()
            return {"readers": {"events": len(events)}, "dry_run": True, "sample": events[:3]}
        self.ensure_identity()
        self.refresh_config(force=True)
        out = {"heartbeat": self.client.heartbeat()}
        out["events"] = self.enqueue_events(self.collect_events())
        out["sca"] = self.run_sca()
        out["fim"] = self.run_fim_scan()
        out["inventory"] = self.run_inventory()
        if with_vuln:
            out["vuln"] = self.run_vuln()
        out["send"] = self.send_pending(limit=200)
        return out


def install_signal_handlers(agent: Agent) -> None:
    def _stop(_signum, _frame):
        agent.stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
