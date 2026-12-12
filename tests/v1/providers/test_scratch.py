"""The checkout scratch: one locked directory per OS process, swept of dead processes'
leftovers."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from traust_core.v1.errors import ServiceError
from traust_core.v1.providers.scratch import ProcessScratch

_OWNED = f"traust-checkouts-{os.getuid()}-"

# holds the lock file for its lifetime, as a live checkout worker would
_HOLDER = """
import fcntl, sys, time
handle = open(sys.argv[1], "w")
fcntl.flock(handle, fcntl.LOCK_EX)
print("held", flush=True)
time.sleep(60)
"""


def _leaked(tmp: Path, suffix: str, name: str = "checkout-leaked") -> Path:
    root = tmp / f"{_OWNED}{suffix}"
    work = root / name
    work.mkdir(parents=True)
    (root / ".lock").touch()
    (work / "go.sum").write_text("a checkout a killed worker never released\n")
    return root


def _holder(lock: Path) -> subprocess.Popen[str]:
    process = subprocess.Popen(
        [sys.executable, "-c", _HOLDER, str(lock)],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == "held"
    return process


def test_a_root_without_a_live_owner_is_removed_at_start(tmp_path: Path) -> None:
    leaked = _leaked(tmp_path, "4711")
    ProcessScratch(tmp_path).root()
    assert not leaked.exists()
    assert list(tmp_path.glob("traust-checkouts-*/checkout-*")) == []


def test_a_live_processs_root_is_kept_until_it_releases_the_lock(tmp_path: Path) -> None:
    live = _leaked(tmp_path, "4815")
    holder = _holder(live / ".lock")
    try:
        ProcessScratch(tmp_path).root()
        assert live.is_dir() and (live / "checkout-leaked" / "go.sum").is_file()
    finally:
        holder.kill()
        holder.wait()
    ProcessScratch(tmp_path).root()
    assert not live.exists()


def test_a_sweep_never_touches_anything_outside_its_own_uids_prefix(
    tmp_path: Path,
) -> None:
    _leaked(tmp_path, "4816")
    alien = tmp_path / "checkout-12345"
    alien.mkdir()
    other_uid = tmp_path / "traust-checkouts-999999-4816"
    other_uid.mkdir()
    (tmp_path / "precious").write_text("not ours\n")
    ProcessScratch(tmp_path).root()
    assert alien.is_dir() and other_uid.is_dir()
    assert (tmp_path / "precious").read_text() == "not ours\n"


def test_a_sweep_removes_a_symlink_without_following_it(tmp_path: Path) -> None:
    root = _leaked(tmp_path, "4817")
    not_a_pid = tmp_path / f"{_OWNED}4817-weekly"
    not_a_pid.mkdir()
    target = tmp_path / "precious"
    target.write_text("the symlink's target must survive\n")
    (root / "checkout-leaked" / "escape").symlink_to(target)
    ProcessScratch(tmp_path).root()
    assert not root.exists()
    assert target.read_text() == "the symlink's target must survive\n"
    assert not_a_pid.is_dir()  # not a pid name: never ours to remove


def test_checkouts_live_under_one_locked_directory_per_process(tmp_path: Path) -> None:
    scratch = ProcessScratch(tmp_path)
    first, second = scratch.checkout(), scratch.checkout()
    assert first.parent == second.parent == tmp_path / f"{_OWNED}{os.getpid()}"
    assert first.name.startswith("checkout-") and (first.parent / ".lock").is_file()
    assert (first.parent.stat().st_mode & 0o777) == 0o700


def test_read_only_checkout_trees_are_removed_eagerly(tmp_path: Path) -> None:
    root = _leaked(tmp_path, "4818")
    pkg = root / "checkout-leaked" / "go" / "pkg"
    pkg.mkdir(parents=True)
    sealed = pkg / "sealed.go"
    sealed.write_text("package pkg\n")
    sealed.chmod(0o444)
    pkg.chmod(0o555)
    ProcessScratch(tmp_path).root()
    assert not root.exists(), "a read-only tree must not outlive its dead owner"


def test_a_dead_roots_lock_file_is_removed_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the claim is held through the delete and the lock file is removed last: that is what
    # keeps a creator from adopting a half-deleted root mid-sweep
    root = _leaked(tmp_path, "4820", name="a-deep/checkout")
    unlinked: list[str] = []
    real_unlink = os.unlink

    def recording(path: str) -> None:
        real_unlink(path)
        unlinked.append(Path(path).name)

    monkeypatch.setattr(os, "unlink", recording)
    ProcessScratch(tmp_path).root()
    monkeypatch.undo()
    assert ".lock" in unlinked and Path(unlinked[-1]) == Path(".lock")
    assert not root.exists()


def test_a_symlinked_root_entry_is_unlinked_without_following(tmp_path: Path) -> None:
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "loot").write_text("an attacker's dir" + chr(10))
    root = tmp_path / f"{_OWNED}4821"
    root.symlink_to(planted)
    ProcessScratch(tmp_path).root()
    assert not root.exists() and not root.is_symlink()
    assert (planted / "loot").is_file()  # the symlink is gone, its target untouched


def test_a_planted_scratch_root_is_never_adopted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "bait").write_text("checkouts of private source would land in here" + chr(10))
    mine = tmp_path / f"{_OWNED}{os.getpid()}"
    mine.symlink_to(planted)
    # even when the sweep has not seen the plant, ownership is refused at the door
    monkeypatch.setattr(ProcessScratch, "_sweep", staticmethod(lambda base: None))
    with pytest.raises(ServiceError):
        ProcessScratch(tmp_path).root()
    assert mine.is_symlink() and (planted / "bait").is_file()


def test_a_root_whose_lock_cannot_be_probed_is_kept_and_logged(tmp_path: Path, caplog) -> None:
    root = _leaked(tmp_path, "4819")
    (root / ".lock").chmod(0)
    with caplog.at_level(logging.WARNING, logger="traust_core.v1.providers.scratch"):
        ProcessScratch(tmp_path).root()
    assert root.is_dir()
    assert str(root) in caplog.text
