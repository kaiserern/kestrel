"""Persistent Rust detection worker client.

Python workers keep one ``alderson-detect`` process alive; rules are sent once
at startup and each batch is one JSON line round trip.  If the binary is
missing, fails, or the optional switch is off, callers fall back to the Python
detector in ``detection.py``.
"""
from __future__ import annotations

import atexit
import json
import logging
import os
import subprocess
from datetime import datetime
from pathlib import Path

from .detection import export_rules

log = logging.getLogger(__name__)

_DETECTOR: "RustDetector | None" = None
_DETECTOR_KEY: tuple | None = None


def enabled() -> bool:
    return str(os.environ.get("ALDFLEET_RUST_DETECT", "0")).lower() in ("1", "true", "yes", "on")


def binary_path() -> str:
    return os.environ.get("ALDFLEET_RUST_DETECT_BIN", "") or "/usr/local/bin/alderson-detect"


def _event_for_json(item: dict) -> dict:
    out = {}
    for key in ("seq", "ts", "source", "surface", "category", "entity_id", "raw", "kind",
                "event_score", "entity_score", "syntax_hit", "syntax_evidence", "template_key", "host"):
        if key in item:
            value = item[key]
            if isinstance(value, datetime):
                value = value.isoformat()
            out[key] = value
    return out


class RustDetector:
    def __init__(self, settings, binary: str | None = None):
        self.settings = settings
        self.binary = binary or binary_path()
        self.path = getattr(settings, "ioc_file", "") or ""
        self._ioc_key = self._key()
        self._proc: subprocess.Popen | None = None
        self._start()

    def _key(self):
        if not self.path:
            return (0, 0)
        try:
            st = Path(self.path).stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return (0, 0)

    def _start(self):
        self.close()
        rules = export_rules(self.settings)
        proc = subprocess.Popen(
            [self.binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        proc.stdin.write(json.dumps(rules, separators=(",", ":")) + "\n")
        proc.stdin.flush()
        ready = proc.stdout.readline()
        if not ready or '"ready"' not in ready:
            err = proc.stderr.read()[:300] if proc.stderr else ""
            proc.kill()
            raise RuntimeError(f"rust detector did not start: {err}")
        self._proc = proc
        self._ioc_key = self._key()

    def detect(self, agent_id: str, items: list[dict]) -> list[list[dict]]:
        if self._proc is None or self._proc.poll() is not None or self._key() != self._ioc_key:
            self._start()
        assert self._proc and self._proc.stdin and self._proc.stdout
        request = {"agent_id": agent_id, "events": [_event_for_json(x) for x in items]}
        self._proc.stdin.write(json.dumps(request, separators=(",", ":")) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            err = self._proc.stderr.read()[:300] if self._proc.stderr else ""
            self.close()
            raise RuntimeError(f"rust detector stopped: {err}")
        response = json.loads(line)
        if "error" in response:
            raise RuntimeError(str(response["error"])[:300])
        results = response.get("results") or []
        if len(results) != len(items):
            raise RuntimeError(f"rust detector returned {len(results)} results for {len(items)} events")
        for idx, alerts in enumerate(results):
            for alert in alerts:
                alert.setdefault("ts", items[idx].get("ts"))
                alert["agent_id"] = agent_id
        return results

    def close(self):
        proc, self._proc = self._proc, None
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                proc.terminate()
                proc.wait(timeout=1)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass


def detect_batch(settings, agent_id: str, items: list[dict]) -> list[list[dict]]:
    """Use the persistent Rust detector in this worker process."""
    global _DETECTOR, _DETECTOR_KEY
    binary = binary_path()
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        raise RuntimeError(f"rust detector binary not found: {binary}")
    path = getattr(settings, "ioc_file", "") or ""
    key = (binary, path)
    if _DETECTOR is None or _DETECTOR_KEY != key:
        if _DETECTOR is not None:
            _DETECTOR.close()
        _DETECTOR = RustDetector(settings, binary)
        _DETECTOR_KEY = key
    return _DETECTOR.detect(agent_id, items)


def close_global():
    global _DETECTOR, _DETECTOR_KEY
    if _DETECTOR is not None:
        _DETECTOR.close()
    _DETECTOR = None
    _DETECTOR_KEY = None


atexit.register(close_global)
