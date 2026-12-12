"""The per-tool memory cap: one tool can never take the worker down with it."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

import pytest

import traust_core.v1.providers.process as process
from traust_core.v1.providers.process import (
    ProcessMemoryCap,
    ProcessOutputLimit,
    ProcessRunner,
    ProcessTimeout,
    tool_memory_cap,
)

# hold the allocation so the cap watcher must sample a live, oversized tree
_HOG = "import time; data = bytearray({}); time.sleep(30)"
_HOLDS_THEN_ENDS = (
    "import sys, time; data = bytearray({})\ntime.sleep(1.2)\nsys.stdout.write('done')\n"
)
# a descendant that double-forks away from its parent (keeping the run's process group)
_DOUBLE_FORK = """
import os, sys, time
if os.fork() == 0:
    if os.fork() == 0:
        with open(sys.argv[1], "w") as held:
            held.write(str(os.getpid()))
        time.sleep(60)
    os._exit(0)
time.sleep(0.5)
data = bytearray({})
time.sleep(60)
"""
_KIDS_THEN_HOG = """
import os, sys, time
if os.fork() == 0:
    with open(sys.argv[1], "w") as held:
        held.write(str(os.getpid()))
    time.sleep(60)
    os._exit(0)
{}
"""


def runner(cap_bytes: int) -> ProcessRunner:
    return ProcessRunner(
        [Path(sys.executable).name], timeout_seconds=60, memory_cap_bytes=cap_bytes
    )


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_a_run_past_the_cap_is_killed_with_a_note_naming_the_cap() -> None:
    with pytest.raises(ProcessMemoryCap) as raised:
        runner(96 << 20).run([sys.executable, "-c", _HOG.format(512 << 20)])
    error = raised.value
    assert error.cap_bytes == 96 << 20
    assert error.operation == "process.run"
    assert "memory cap" in str(error) and "96 MiB" in str(error)


def test_the_worker_survives_a_capped_run() -> None:
    capped = runner(96 << 20)
    with pytest.raises(ProcessMemoryCap):
        capped.run([sys.executable, "-c", _HOG.format(1 << 30)])
    alive = capped.run([sys.executable, "-c", "print('alive')"])
    assert alive.returncode == 0 and alive.stdout.strip() == b"alive"


def test_a_run_under_the_cap_is_untouched() -> None:
    result = runner(512 << 20).run([sys.executable, "-c", _HOLDS_THEN_ENDS.format(64 << 20)])
    assert result.returncode == 0
    assert result.stdout == b"done"


def test_a_capped_run_still_returns_what_the_tool_had_written() -> None:
    script = (
        "import sys, time; sys.stdout.write('partial'); sys.stdout.flush(); "
        f"data = bytearray({512 << 20}); time.sleep(30)"
    )
    with pytest.raises(ProcessMemoryCap) as raised:
        runner(96 << 20).run([sys.executable, "-c", script])
    assert raised.value.result.stdout == b"partial"
    assert raised.value.result.returncode != 0


def test_gomemlimit_is_set_at_the_cap_and_not_caller_overridable() -> None:
    capped = runner(256 << 20)
    shown = capped.run([sys.executable, "-c", "import os; print(os.environ['GOMEMLIMIT'])"])
    assert shown.stdout.strip() == str(256 << 20).encode()
    hijacked = capped.run(
        [sys.executable, "-c", "import os; print(os.environ['GOMEMLIMIT'])"],
        env={"GOMEMLIMIT": "1GiB"},
    )
    assert hijacked.stdout.strip() == str(256 << 20).encode()


def test_a_double_forking_past_the_cap_is_killed_with_its_descendants(
    tmp_path: Path,
) -> None:
    pid_file = tmp_path / "grandchild.pid"
    with pytest.raises(ProcessMemoryCap) as raised:
        runner(96 << 20).run(
            [sys.executable, "-c", _DOUBLE_FORK.format(512 << 20), str(pid_file)],
            timeout_seconds=30,
        )
    assert raised.value.cap_bytes == 96 << 20
    escaped = int(pid_file.read_text())
    for _ in range(40):  # the group kill lands with the sample cadence; wait for the reaper
        if not _alive(escaped):
            break
        time.sleep(0.25)
    assert not _alive(escaped), "a re-parented descendant escaped the cap"


def test_a_timeout_kills_the_whole_process_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    timeout = ProcessRunner(
        [Path(sys.executable).name], timeout_seconds=1, memory_cap_bytes=1 << 30
    )
    with pytest.raises(ProcessTimeout):
        timeout.run(
            [
                sys.executable,
                "-c",
                _KIDS_THEN_HOG.format("time.sleep(60)"),
                str(pid_file),
            ]
        )
    child = int(pid_file.read_text())
    for _ in range(40):
        if not _alive(child):
            break
        time.sleep(0.25)
    assert not _alive(child), "a timeout must not leave the tool's children running"


def test_output_overflow_kills_the_whole_process_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    flood = "import sys, time\nwhile True: sys.stdout.buffer.write(b'x' * 4096)"
    with pytest.raises(ProcessOutputLimit):
        runner(1 << 30).run(
            [sys.executable, "-c", _KIDS_THEN_HOG.format(flood), str(pid_file)],
            max_output_bytes=1024,
        )
    child = int(pid_file.read_text())
    for _ in range(40):
        if not _alive(child):
            break
        time.sleep(0.25)
    assert not _alive(child), "an output cap must not leave the tool's children running"


def test_a_killed_group_reports_its_capped_verdict_before_returning() -> None:
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True
    )
    try:
        watch = process._MemoryWatch(child.pid, 1)
        with watch:
            time.sleep(0.8)  # one sample cadence passes before the verdict is asked for
            watch.finish()
        assert watch.capped is True
        assert child.wait(timeout=10) == -signal.SIGKILL
    finally:
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(child.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            child.wait(timeout=10)


def test_a_host_without_a_process_table_is_never_silently_uncapped(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(process, "_process_table", lambda: None)
    capped = runner(96 << 20)
    with caplog.at_level("WARNING", logger="traust_core.v1.providers.process"):
        first = capped.readiness(Path(sys.executable).name)
        second = capped.readiness(Path(sys.executable).name)
    assert first.ready is False and "uncapped" in first.detail
    assert second == first
    warnings = [r for r in caplog.records if r.levelno == 30]
    assert len(warnings) == 1 and "process table" in warnings[0].message


def test_a_run_past_the_cap_counts_when_output_is_bounded_too() -> None:
    capped = runner(96 << 20)
    with pytest.raises(ProcessMemoryCap) as raised:
        capped.run([sys.executable, "-c", _HOG.format(512 << 20)], max_output_bytes=1024)
    assert raised.value.cap_bytes == 96 << 20


def _cgroup(tmp_path: Path, name: str, content: str | None) -> Path:
    path = tmp_path / name
    if content is not None:
        path.write_text(content)
    return path


def test_the_cap_is_a_share_of_the_cgroup_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(process, "_CGROUP_V2", _cgroup(tmp_path, "memory.max", str(4 << 30)))
    assert tool_memory_cap() == (4 << 30) * 3 // 4


def test_an_unlimited_or_absent_cgroup_falls_back_to_a_code_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(process, "_CGROUP_V2", _cgroup(tmp_path, "max-v2", "max"))
    assert tool_memory_cap() == process._FALLBACK_CAP
    monkeypatch.setattr(process, "_CGROUP_V2", tmp_path / "absent-v2")
    monkeypatch.setattr(
        process,
        "_CGROUP_V1",
        _cgroup(tmp_path, "limit-v1", str(2 << 30)),
    )
    assert tool_memory_cap() == (2 << 30) * 3 // 4
    monkeypatch.setattr(process, "_CGROUP_V1", tmp_path / "absent-v1")
    assert tool_memory_cap() == process._FALLBACK_CAP
