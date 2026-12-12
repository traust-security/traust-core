"""The Go caches: GOCACHE and GOMODCACHE under one root with an LRU size cap, evicted before
a run, so a long-lived worker can never fill the node's disk with build and module caches."""

from __future__ import annotations

import fcntl
import logging
import os
import stat
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path
from typing import IO

log = logging.getLogger(__name__)

_DEFAULT_MAX_BYTES = 8 << 30
_EVICT_EVERY_SECONDS = 600.0
# never evict what a build running now is using (also papers over noatime mounts)
_MIN_AGE_SECONDS = 30 * 60


class GoCache:
    """Go's build and module caches under one LRU size cap, trimmed before a run; a planted
    or unwritable root is refused loudly, never adopted."""

    def __init__(self, root: Path | None = None, *, max_bytes: int = _DEFAULT_MAX_BYTES) -> None:
        self._root = (
            Path(tempfile.gettempdir()) / f"traust-go-cache-{os.getuid()}" if root is None else root
        )
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._next_evict = 0.0  # the first run of a process always trims
        self._usable = self._ensure_root()

    def environment(self) -> dict[str, str]:
        """The env that keeps Go's caches inside this root, or nothing when it is unusable
        and Go must fall back to its own default cache."""
        if not self._usable:
            return {}
        return {
            "GOCACHE": str(self._root / "go-build"),
            "GOMODCACHE": str(self._root / "go-mod"),
        }

    def evict(self) -> None:
        """Trim to the cap, LRU first; skips entirely while another worker holds the lock."""
        if not self._usable:
            return
        held: IO[str] | None = None
        try:
            held = (self._root / ".lock").open("a+")
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            if held is not None:
                held.close()
            return  # another worker is evicting this root right now
        try:
            self._trimmed()
        finally:
            held.close()

    def _ensure_root(self) -> bool:
        """A real private directory we created, or none at all: a symlink or a foreign-owned
        root would have us write into it and evict inside it."""
        try:
            self._root.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self._root.is_symlink() or self._root.stat().st_uid != os.getuid():
                raise OSError("symlinked, or not ours")
            self._root.chmod(0o700)  # Go would create it world-listable otherwise
            (self._root / ".lock").touch()
            return True
        except OSError as e:
            log.warning(
                "go cache root %s is unusable (%s): tools run on Go's default cache",
                self._root,
                e,
            )
            return False

    def _trimmed(self) -> None:
        files: list[tuple[float, int, Path]] = []
        total = 0
        now = time.time()
        for path in _real_entries(self._root):
            if path.name == ".lock" or not path.is_file():
                continue
            try:
                stat = path.stat()
            except OSError:
                continue  # Go's own GC races on this root; the entry is already gone
            total += stat.st_size
            if now - stat.st_atime < _MIN_AGE_SECONDS:
                continue
            files.append((stat.st_atime, stat.st_size, path))
        removed = 0
        for _, size, path in sorted(files):
            if total - removed <= self._max_bytes:
                break
            if _unlink(path, root=self._root):
                removed += size
            else:
                log.warning("go cache eviction could not remove %s", path)
        if total - removed > self._max_bytes:
            log.warning(
                "go cache over its cap: %d bytes remain (freshest entries shielded or unwritable)",
                total - removed,
            )
        _prune_empty(self._root)

    def evicted_if_due(self) -> None:
        """`evict` amortised: once on the first run, then at most once per interval. The
        schedule advances even when eviction fails, so one bad entry wedges no runs."""
        with self._lock:
            if time.monotonic() < self._next_evict:
                return
            try:
                self.evict()
            finally:
                self._next_evict = time.monotonic() + _EVICT_EVERY_SECONDS


def _real_entries(root: Path) -> Iterator[Path]:
    """Every real file and directory under `root`, symlinks skipped entirely, never
    followed -- a planted directory link can point neither entries nor deletions outside
    the cache."""
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        with suppress(OSError):
            for entry in current.iterdir():
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    stack.append(entry)
                yield entry


def _unlink(path: Path, *, root: Path) -> bool:
    """Unlink one entry, and only inside `root`: Go's module cache is read-only (0555 dirs),
    so the parent is made writable for one retry. False when the entry stays."""
    if not path.resolve().is_relative_to(root.resolve()):
        log.warning("go cache eviction refuses a path outside its root: %s", path)
        return False
    try:
        path.unlink(missing_ok=True)
        return True
    except OSError:
        with suppress(OSError):
            parent = path.parent
            parent.chmod(parent.stat().st_mode | stat.S_IWUSR)
            path.unlink(missing_ok=True)
            return True
        return False


def _prune_empty(root: Path) -> None:
    """Drop directories the eviction emptied, deepest first."""
    dirs = [p for p in _real_entries(root) if p.is_dir()]
    for path in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
        with suppress(OSError):
            path.rmdir()
