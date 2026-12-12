"""The checkout scratch: checkouts live under one locked directory per OS process, so a
worker killed mid-claim leaks nothing past the next claim's first checkout."""

from __future__ import annotations

import fcntl
import logging
import os
import re
import stat
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path
from typing import IO

from traust_core.v1.errors import ServiceError

log = logging.getLogger(__name__)

_PREFIX = "traust-checkouts-"
# <uid>-<pid>: this uid's roots only, and never a name that isn't a pid pair
_ROOT_NAME = re.compile(rf"{re.escape(_PREFIX)}(\d+)-(\d+)")
_OWN_ATTEMPTS = 50
_OWN_RETRY_SECONDS = 0.1
# one handle per process: every scratch instance of this process shares it
_HELD: dict[Path, IO[str]] = {}
_HELD_GUARD = threading.Lock()


class ProcessScratch:
    """One scratch directory per OS process; the flock its owner holds on the root's lock
    file is the root's only liveness, so a dead owner's root goes under the next claim."""

    def __init__(self, tmp: Path | None = None) -> None:
        self._tmp = tmp
        self._root: Path | None = None

    def root(self) -> Path:
        """This process's scratch directory, swept of dead owners' roots, then locked."""
        if self._root is None:
            base = Path(tempfile.gettempdir()) if self._tmp is None else self._tmp
            self._sweep(base)
            self._root = base / f"{_PREFIX}{os.getuid()}-{os.getpid()}"
            _own(self._root)
        return self._root

    def checkout(self) -> Path:
        """A fresh checkout directory under this process's root."""
        return Path(tempfile.mkdtemp(prefix="checkout-", dir=self.root()))

    @staticmethod
    def _sweep(base: Path) -> None:
        try:
            entries = list(base.iterdir())
        except OSError:
            return
        for entry in entries:
            if (found := _ROOT_NAME.fullmatch(entry.name)) is None:
                continue
            if int(found.group(1)) != os.getuid():
                continue  # another uid's root: never ours to judge or delete
            _reap(entry)


def _reap(entry: Path) -> None:
    """Claim a root no live process owns and delete the tree under the claim, removing the
    lock file last -- so no owner can adopt a half-deleted root mid-sweep."""
    if entry.is_symlink():
        entry.unlink(missing_ok=True)  # never follow a symlink
        return
    lock = entry / ".lock"
    try:
        handle = lock.open("a+")
    except OSError as e:
        log.warning("scratch sweep cannot probe %s: %s", entry, e)
        return
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return  # a live owner, or another sweep mid-claim, holds it
    try:
        failed = _clear(entry, spare=lock)
        with suppress(OSError):
            lock.unlink(missing_ok=True)  # the claim ends with the root's last entry
            entry.rmdir()
    finally:
        handle.close()
    if failed:
        log.warning(
            "scratch sweep left %d path(s) under %s, first: %s", len(failed), entry, failed[0]
        )


def _own(root: Path) -> None:
    """Hold this root's lock for the process's life. A planted root (a symlink, or another
    owner's directory) is refused, never adopted; one being swept is retried."""
    with _HELD_GUARD:
        if root in _HELD:
            return
    lock = root / ".lock"
    for _ in range(_OWN_ATTEMPTS):
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.is_symlink() or root.stat().st_uid != os.getuid():
            raise ServiceError(
                f"refusing an unowned checkout scratch {root}", operation="scratch.root"
            )
        handle = lock.open("a+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:  # a sweep is finishing with this recycled root
            handle.close()
            time.sleep(_OWN_RETRY_SECONDS)
            continue
        if lock.exists():  # nobody swept the lock out from under this hold
            with suppress(OSError):
                root.chmod(0o700)  # a recycled root keeps whatever mode it died with
            with _HELD_GUARD:
                _HELD[root] = handle
            return
        handle.close()
    raise ServiceError(f"cannot own the checkout scratch {root}", operation="scratch.root")


def _clear(root: Path, *, spare: Path) -> list[str]:
    """Everything under `root` but `spare`, read-only trees included; symlinks are unlinked,
    never followed. `spare` is the caller's to remove, last."""
    failed: list[str] = []
    files, dirs = [], []
    for entry in _real_entries(root):
        (dirs if entry.is_dir() and not entry.is_symlink() else files).append(entry)
    for entry in files:
        if entry != spare and not _force_unlink(entry):
            failed.append(str(entry))
    for entry in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
        if not _force_rmdir(entry):
            failed.append(str(entry))
    return failed


def _real_entries(root: Path) -> Iterator[Path]:
    """Every real entry under `root`: directory symlinks are yielded once, never followed."""
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        with suppress(OSError):
            for entry in current.iterdir():
                if entry.is_symlink():
                    yield entry
                elif entry.is_dir():
                    stack.append(entry)
                    yield entry
                else:
                    yield entry


def _force_unlink(path: Path) -> bool:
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


def _force_rmdir(path: Path) -> bool:
    try:
        path.rmdir()
        return True
    except OSError:
        with suppress(OSError):
            parent = path.parent
            parent.chmod(parent.stat().st_mode | stat.S_IWUSR)
            path.chmod(0o700)  # a read-only tree's dirs go once their children are gone
            path.rmdir()
            return True
        return False
