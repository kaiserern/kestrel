"""File integrity monitoring: baseline scan, hashing and an inotify watcher."""
from __future__ import annotations

import ctypes
import errno
import fnmatch
import glob
import hashlib
import json
import os
import select
import stat
import struct
import time
from pathlib import Path

from .spool import Spool

IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0x00000800
IN_CLOEXEC = 0x00080000
WATCH_MASK = (
    IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE
    | IN_DELETE_SELF | IN_MOVE_SELF
)
EVENT_STRUCT = struct.Struct("iIII")


def is_excluded(path: str, exclude: list[str]) -> bool:
    for pattern in exclude:
        if path == pattern or path.startswith(pattern.rstrip("/") + "/") or fnmatch.fnmatch(path, pattern):
            return True
    return False


def expand_paths(paths: list[str]) -> list[str]:
    """Expand simple glob patterns (for example /home/*/.ssh/authorized_keys)."""
    out: list[str] = []
    seen: set[str] = set()
    for base in paths:
        if not base:
            continue
        matches = glob.glob(base, recursive=True) if glob.has_magic(base) else [base]
        for match in matches:
            if match not in seen:
                seen.add(match)
                out.append(match)
    return out


def in_scope(path: str, paths: list[str], exclude: list[str], expanded: dict[str, list[str]] | None = None,
             excl_cache: dict[str, bool] | None = None) -> bool:
    """True when iter_files(paths, exclude) would visit path."""
    def excluded(candidate: str) -> bool:
        if excl_cache is not None and candidate in excl_cache:
            return excl_cache[candidate]
        val = is_excluded(candidate, exclude)
        if excl_cache is not None:
            excl_cache[candidate] = val
        return val

    if excluded(path):
        return False
    for base in paths:
        if path == base:
            return True
        if glob.has_magic(base):
            if fnmatch.fnmatch(path, base):
                return True
            matches = expanded.get(base) if expanded is not None else None
            if matches is None:
                matches = glob.glob(base, recursive=True)
            # a directory match under a directory glob still makes its children in scope
            if any(path.startswith(m.rstrip("/") + "/") for m in matches if os.path.isdir(m)):
                return True
            continue
        root = base.rstrip("/") + "/"
        if path.startswith(root):
            parts = path[len(root):].split("/")[:-1]
            if not any(excluded(root + "/".join(parts[: i + 1])) for i in range(len(parts))):
                return True
    return False


def hash_file(path: str, max_bytes: int = 5 * 1024 * 1024) -> str | None:
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def file_entry(path: str, max_bytes: int = 5 * 1024 * 1024, old: dict | None = None,
               hash_it: bool = True) -> dict | None:
    """Metadata plus hash; files above max_bytes get sha256 "" and are compared by size+mtime.

    When the stored baseline matches size/mtime/ctime/mode/uid/gid, reuse the old sha256 and
    skip re-reading unchanged files on broad trees; inotify keeps hashing critical trees.
    """
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    mode = oct(stat.S_IMODE(st.st_mode))[2:].zfill(4)
    if (old and old.get("sha256") is not None and old.get("size") == st.st_size
            and float(old.get("mtime") or 0) == st.st_mtime and old.get("mode") == mode
            and old.get("uid") == st.st_uid and old.get("gid") == st.st_gid
            # touch can put mtime back, not ctime. 0 = baseline from before 0.30.17, filled in by this scan.
            and (not old.get("ctime") or old["ctime"] == st.st_ctime)):
        sha = old.get("sha256") or ""
    elif not hash_it or st.st_size > max_bytes:
        sha = ""
    else:
        sha = hash_file(path, max_bytes)
    if sha is None:
        return None
    return {
        "path": path,
        "sha256": sha,
        "size": st.st_size,
        "mode": mode,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime": st.st_mtime,
        "ctime": st.st_ctime,
    }


def _in_hash_scope(path: str, hash_paths: list[str] | None) -> bool:
    if not hash_paths:
        return True
    for base in hash_paths:
        if path == base or path.startswith(base.rstrip("/") + "/"):
            return True
        if glob.has_magic(base) and fnmatch.fnmatch(path, base):
            return True
    return False


def iter_files(paths: list[str], exclude: list[str], max_bytes: int, baseline: dict | None = None,
               hash_paths: list[str] | None = None):
    baseline = baseline or {}
    for base in expand_paths(paths):
        if os.path.isfile(base):
            if not is_excluded(base, exclude):
                entry = file_entry(base, max_bytes, baseline.get(base), hash_paths is None or _in_hash_scope(base, hash_paths))
                if entry:
                    yield entry
            continue
        if not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base, followlinks=False):
            dirs[:] = [d for d in dirs if not is_excluded(os.path.join(root, d), exclude)]
            for name in files:
                path = os.path.join(root, name)
                if is_excluded(path, exclude):
                    continue
                hash_it = hash_paths is None or _in_hash_scope(path, hash_paths)
                entry = file_entry(path, max_bytes, baseline.get(path), hash_it)
                if entry:
                    yield entry


def full_scan(spool: Spool, paths: list[str], exclude: list[str], max_bytes: int = 5 * 1024 * 1024,
              hash_paths: list[str] | None = None) -> tuple[list[dict], list[dict]]:
    """Compare the filesystem against the stored baseline; update the baseline.

    Returns (entries, changes). Each change: {ts, path, change, sha256, old_sha256, size, mode}.
    """
    now = time.time()
    baseline = spool.fim_rows()
    seen: set[str] = set()
    entries: list[dict] = []
    changes: list[dict] = []
    first_run = not baseline
    # baselines written before oversize files were tracked: add those files silently, once
    absorb_oversize = spool.get_state("fim_oversize") is None
    # a config change is not a file change: files entering or leaving the scope are not reported
    scope_obj = [paths, exclude]
    scope = json.dumps(scope_obj)
    old_scope = json.loads(spool.get_state("fim_scope") or scope)
    pending_upserts: list[dict] = []

    def flush_upserts() -> None:
        if pending_upserts:
            spool.fim_upsert_many(pending_upserts)
            pending_upserts.clear()

    for entry in iter_files(paths, exclude, max_bytes, baseline, hash_paths):
        if first_run:
            # baseline pertama kali: catat semua file, jangan dilaporkan sebagai "created"
            entries.append(entry)
            pending_upserts.append(entry)
            if len(pending_upserts) >= 500:
                flush_upserts()
            continue
        path = entry["path"]
        seen.add(path)
        entries.append(entry)
        old = baseline.get(path)
        kind = _diff(old, entry)
        if not kind:
            if old and old.get("ctime") != entry["ctime"]:  # same content: remember it, or every scan hashes it again
                pending_upserts.append(entry)
                if len(pending_upserts) >= 500:
                    flush_upserts()
            continue
        silent = old is None and (absorb_oversize and not entry["sha256"] or not in_scope(path, *old_scope))
        if not silent:
            changes.append(_change(now, path, kind, entry["sha256"], old["sha256"] if old else "", entry))
        pending_upserts.append(entry)
        if len(pending_upserts) >= 500:
            flush_upserts()
    flush_upserts()
    spool.set_state("fim_oversize", 1)
    if first_run:
        spool.set_state("fim_scope", scope)
        return entries, []
    if scope_obj != old_scope:
        # Paths/excludes changed: rebuild the local baseline from this scan instead of
        # reconciling every stale row through the exclude matcher. Scope changes are
        # not file-deletion events.
        spool.fim_clear()
        spool.fim_upsert_many(entries)
        spool.set_state("fim_scope", scope)
        return entries, changes
    delete_paths: list[str] = []
    expanded = {base: glob.glob(base, recursive=True) for base in set(paths) if glob.has_magic(base)}
    excl_cache: dict[str, bool] = {}
    for path, old in baseline.items():
        if path in seen:
            continue
        if not in_scope(path, paths, exclude, expanded, excl_cache):
            delete_paths.append(path)
            if len(delete_paths) >= 1000:
                spool.fim_delete_many(delete_paths)
                delete_paths.clear()
            continue
        changes.append(
            {"ts": now, "path": path, "change": "deleted", "sha256": "", "old_sha256": old["sha256"],
             "size": 0, "mode": old.get("mode", "")}
        )
        delete_paths.append(path)
        if len(delete_paths) >= 1000:
            spool.fim_delete_many(delete_paths)
            delete_paths.clear()
    spool.fim_delete_many(delete_paths)
    spool.set_state("fim_scope", scope)
    return entries, changes


def _diff(old: dict | None, entry: dict) -> str | None:
    if old is None:
        return "created"
    old_sha = old.get("sha256") or ""
    new_sha = entry.get("sha256") or ""
    if old_sha and new_sha:
        if old_sha != new_sha:
            return "modified"
    elif (old.get("size"), old.get("mtime")) != (entry.get("size"), entry.get("mtime")):
        return "modified"
    if (old["mode"], old["uid"], old["gid"]) != (entry["mode"], entry["uid"], entry["gid"]):
        return "permission"
    return None

def _change(ts: float, path: str, kind: str, sha: str, old_sha: str, entry: dict) -> dict:
    return {"ts": ts, "path": path, "change": kind, "sha256": sha, "old_sha256": old_sha,
            "size": entry.get("size", 0), "mode": entry.get("mode", ""), "uid": entry.get("uid"),
            "gid": entry.get("gid"), "mtime": entry.get("mtime"), "ctime": entry.get("ctime")}


def check_path(spool: Spool, path: str, max_bytes: int = 5 * 1024 * 1024) -> dict | None:
    """Compare a single path to the baseline (used after an inotify event)."""
    old = spool.fim_rows(path).get(path)
    now = time.time()
    if not os.path.lexists(path):
        if not old:
            return None
        spool.fim_delete(path)
        return {"ts": now, "path": path, "change": "deleted", "sha256": "", "old_sha256": old["sha256"], "size": 0,
                "mode": old.get("mode", "")}
    entry = file_entry(path, max_bytes)
    if entry is None:
        return None
    kind = _diff(old, entry)
    if not kind:
        if old and old.get("ctime") != entry["ctime"]:
            spool.fim_upsert(entry)
        return None
    spool.fim_upsert(entry)
    return _change(now, path, kind, entry["sha256"], old["sha256"] if old else "", entry)

class InotifyWatcher:
    """Minimal recursive inotify watcher using libc through ctypes (no extra deps)."""

    def __init__(self, paths: list[str], exclude: list[str], max_watches: int = 20000):
        self.libc = ctypes.CDLL("libc.so.6", use_errno=True)
        self.fd = self.libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self.wd_to_dir: dict[int, str] = {}
        self.exclude = exclude
        self.max_watches = max_watches
        self.paths = paths
        self.missed = 0  # directories without a watch: only the periodic scan covers them
        self.overflow = False  # kernel queue overflowed: caller must run a full scan
        self.known = {p for p in expand_paths(paths) if os.path.exists(p)}
        self.add_all()

    def add_new(self) -> list[str]:
        """Watch paths that did not exist before, such as the .ssh folder of a new user; returns their files."""
        found: list[str] = []
        now = {p for p in expand_paths(self.paths) if os.path.exists(p)}
        for base in now - self.known:
            if os.path.isdir(base):
                found += self._add_tree(base)
            else:
                self._add_watch(os.path.dirname(base) or "/")
                found.append(base)
        self.known = now
        return [p for p in found if not is_excluded(p, self.exclude)]

    def add_all(self) -> None:
        self.missed = 0
        for base in expand_paths(self.paths):
            if os.path.isdir(base):
                self._add_tree(base)
            elif os.path.isfile(base):
                self._add_watch(os.path.dirname(base) or "/")

    def _add_watch(self, directory: str) -> int:
        if len(self.wd_to_dir) >= self.max_watches:
            self.missed += 1
            return -1
        wd = self.libc.inotify_add_watch(self.fd, directory.encode(), WATCH_MASK)
        if wd < 0:
            self.missed += 1
            return -1
        self.wd_to_dir[wd] = directory
        return wd

    def _add_tree(self, base: str) -> list[str]:
        """Watch base recursively; returns the files already in it."""
        found: list[str] = []
        for root, dirs, files in os.walk(base, followlinks=False):
            dirs[:] = [d for d in dirs if not is_excluded(os.path.join(root, d), self.exclude)]
            self._add_watch(root)
            found += [os.path.join(root, f) for f in files]
        return found

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass

    def drain(self, timeout: float = 0.5) -> list[str]:
        """Return paths touched within the timeout window."""
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return []
        touched: list[str] = []
        while True:
            try:
                buf = os.read(self.fd, 65536)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                break
            if not buf:
                break
            offset = 0
            while offset < len(buf):
                if len(buf) - offset < EVENT_STRUCT.size:
                    break
                wd, mask, _cookie, name_len = EVENT_STRUCT.unpack_from(buf, offset)
                offset += EVENT_STRUCT.size
                name_raw = buf[offset : offset + name_len]
                offset += name_len
                name = name_raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
                if mask & IN_Q_OVERFLOW:
                    self.overflow = True
                    continue
                if mask & IN_IGNORED:  # directory gone: free its slot
                    self.wd_to_dir.pop(wd, None)
                    continue
                directory = self.wd_to_dir.get(wd)
                if not directory:
                    continue
                if name:
                    full = os.path.join(directory, name)
                else:
                    full = directory
                if mask & IN_ISDIR:
                    if mask & (IN_CREATE | IN_MOVED_TO) and name and not is_excluded(full, self.exclude):
                        # files written before the watch existed produce no event of their own
                        touched += [p for p in self._add_tree(full) if not is_excluded(p, self.exclude)]
                    continue
                if not is_excluded(full, self.exclude):
                    touched.append(full)
        return touched
