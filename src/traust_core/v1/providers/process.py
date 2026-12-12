from __future__ import annotations

import logging
import os
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Self

from traust_core.v1.errors import ServiceError, ValidationError
from traust_core.v1.providers.base import Readiness, on_path
from traust_core.v1.providers.correlation import REQUEST_ID_ENV, current_correlation
from traust_core.v1.providers.go_cache import GoCache

_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "env"})
_DEFAULT_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
_UPSTREAM_WAIT_SECONDS = 5
_OUTPUT_POLL_SECONDS = 0.01

# The cap is a share of the worker's own cgroup limit (v2 then v1), enforced by sampling a
# run's process group and SIGKILLing it: RLIMIT_AS breaks the Go runtime's reservations.
_CGROUP_V2 = Path("/sys/fs/cgroup/memory.max")
_CGROUP_V1 = Path("/sys/fs/cgroup/memory/memory.limit_in_bytes")
_CGROUP_TOOL_SHARE = 0.75
_NO_LIMIT = 1 << 40
_FALLBACK_CAP = 8 << 30
_MEM_SAMPLE_SECONDS = 0.25
log = logging.getLogger(__name__)
_no_table_warned = False


def _human_bytes(size: int) -> str:
    for unit, step in (("KiB", 1 << 10), ("MiB", 1 << 20), ("GiB", 1 << 30), ("TiB", 1 << 40)):
        if size < step << 10:
            return f"{size / step:.0f} {unit}"
    return f"{size} bytes"


def _cgroup_limit_bytes() -> int | None:
    """The worker's own cgroup memory limit, v2 or v1; None when none is published."""
    for path in (_CGROUP_V2, _CGROUP_V1):
        try:
            raw = path.read_text().strip()
        except OSError:
            continue
        if not raw.isdigit() or int(raw) >= _NO_LIMIT:
            return None
        return int(raw)
    return None


def tool_memory_cap() -> int:
    """The memory a single tool run may hold: most of the worker's cgroup limit, with enough
    left for the worker itself; a code default where no limit is published."""
    if limit := _cgroup_limit_bytes():
        return int(limit * _CGROUP_TOOL_SHARE)
    return _FALLBACK_CAP


def _warn_no_table() -> None:
    """Say once that this host exposes no process table, so runs are never silently uncapped."""
    global _no_table_warned
    if not _no_table_warned:
        _no_table_warned = True
        log.warning("no process table on this host: tool runs cannot be memory-capped")


def _process_table() -> dict[int, tuple[int, int, int]] | None:
    """pid -> (ppid, pgrp, rss bytes) of every process; None when the platform has none."""
    if Path("/proc").is_dir():
        page = os.sysconf("SC_PAGE_SIZE")
        table: dict[int, tuple[int, int, int]] = {}
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                fields = (entry / "stat").read_text().rpartition(")")[2].split()
            except OSError:
                continue
            table[int(entry.name)] = (int(fields[1]), int(fields[2]), int(fields[21]) * page)
        return table or None
    try:
        listing = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,pgid=,rss="], capture_output=True, timeout=5, check=True
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    table = {}
    for line in listing.decode(errors="replace").splitlines():
        try:
            pid, ppid, pgrp, rss = (int(field) for field in line.split())
        except ValueError:
            continue
        table[pid] = (ppid, pgrp, rss * 1024)
    return table or None


def _group_members(pid: int, table: Mapping[int, tuple[int, int, int]]) -> set[int]:
    """The run's process group (it leads its own session) plus every member's spawn chain;
    a process that calls setsid() again leaves the accounted set."""
    members = {pid} | {m for m, (_, group, _) in table.items() if group == pid}
    children: dict[int, list[int]] = {}
    for member, (parent, _, _) in table.items():
        children.setdefault(parent, []).append(member)
    stack = list(members)
    while stack:
        for child in children.get(stack.pop(), ()):
            if child not in members:
                members.add(child)
                stack.append(child)
    return members


def _group_rss(pid: int, table: Mapping[int, tuple[int, int, int]]) -> int:
    """Resident memory of this run's process group and all it spawned."""
    return sum(table[member][2] for member in _group_members(pid, table))


def _kill_group(pgid: int) -> bool:
    """SIGKILL a whole process group, never our own; True when it was alive to signal."""
    try:
        if os.getpgid(pgid) == os.getpgid(0):
            return False  # never left our group: a killpg would take the worker with it
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        return False
    return True


def _kill_pipeline(procs: Sequence[subprocess.Popen[bytes]]) -> None:
    """Every segment's process group dies with the pipeline, never just its leader."""
    for process in procs:
        if not _kill_group(process.pid):
            process.kill()


def _captured(*files: IO[bytes]) -> int:
    return sum(os.fstat(f.fileno()).st_size for f in files)


def _log_process(
    operation: str, outcome: str, duration_ms: float, returncode: int | None = None
) -> None:
    message = "process %s outcome=%s returncode=%s duration_ms=%.1f"
    args = (operation, outcome, returncode, duration_ms)
    extra = {
        "operation": operation,
        "outcome": outcome,
        "returncode": returncode,
        "duration_ms": duration_ms,
    }
    (log.info if outcome == "completed" else log.warning)(message, *args, extra=extra)


@dataclass(frozen=True, slots=True)
class ProcessResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes
    seconds: float


class ProcessError(ServiceError):
    def __init__(self, result: ProcessResult) -> None:
        tail = result.stderr.decode(errors="replace").strip()[-500:]
        super().__init__(
            f"{result.argv[0]} exited {result.returncode}: {tail}", operation="process.run"
        )
        self.result = result


class ProcessOutputLimit(ServiceError):
    """A run exceeding its combined stdout and stderr capture budget."""

    def __init__(self, result: ProcessResult, max_output_bytes: int) -> None:
        super().__init__("process output exceeded its capture limit", operation="process.run")
        self.result = result
        self.max_output_bytes = max_output_bytes


class ProcessTimeout(ServiceError):
    """A run killed at its timeout, with what it had written by then."""

    def __init__(
        self,
        argv: tuple[str, ...],
        e: subprocess.TimeoutExpired,
        *,
        operation: str = "process.run",
    ) -> None:
        super().__init__(f"{argv[0]} failed to run: {e}", operation=operation)
        self.stdout: bytes = e.stdout or b""
        self.stderr: bytes = e.stderr or b""


class ProcessMemoryCap(ServiceError):
    """A run killed at its memory cap, with what it had written by then."""

    def __init__(self, result: ProcessResult, cap_bytes: int) -> None:
        super().__init__(
            f"{result.argv[0]} stopped at the memory cap ({_human_bytes(cap_bytes)}); "
            "its output is not a scan result",
            operation="process.run",
        )
        self.result = result
        self.cap_bytes = cap_bytes


class _MemoryWatch:
    """Watches one run's process group and kills it past the runner's cap, so an oversized
    tool run degrades instead of taking the worker with it."""

    def __init__(self, pid: int, cap: int) -> None:
        self._pid, self._cap = pid, cap
        self._stop = threading.Event()
        self.capped = False
        self._thread = threading.Thread(target=self._watch, daemon=True)

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def finish(self) -> None:
        """Stop sampling and wait for the verdict: `capped` is final once this returns."""
        self._stop.set()
        self._thread.join()

    def __exit__(self, *exc: object) -> None:
        self.finish()

    def _watch(self) -> None:
        while not self._stop.wait(_MEM_SAMPLE_SECONDS):
            table = _process_table()
            if table is None:
                _warn_no_table()
                return
            if self._pid not in table:
                return  # the run finished before this sample
            if _group_rss(self._pid, table) > self._cap:
                if _kill_group(self._pid):
                    self.capped = True
                return


class ProcessRunner:
    def __init__(
        self,
        allowed: Iterable[str],
        *,
        keep_env: Iterable[str] = _DEFAULT_ENV,
        timeout_seconds: float = 600.0,
        memory_cap_bytes: int | None = None,
        go_cache: GoCache | None = None,
    ) -> None:
        self._allowed = frozenset(allowed) - _SHELLS
        self._keep_env = tuple(keep_env)
        self._timeout = timeout_seconds
        # the worker's own cgroup limit by default (no config key): deploy images set it
        self._cap = tool_memory_cap() if memory_cap_bytes is None else memory_cap_bytes
        self._go_cache = go_cache
        self._watchable: bool | None = None

    def allows(self, binary: str) -> bool:
        """Whether `binary` may run here (the deployment's allowlist, never a shell)."""
        return Path(binary).name in self._allowed

    def readiness(self, binary: str) -> Readiness:
        """Ready when the allowlist grants `binary`, capping is possible, and it is on PATH."""
        if not self.allows(binary):
            return Readiness(
                ready=False,
                detail=(
                    f"{binary} is not in the tool allowlist (a declaration in "
                    "external-tools.yaml, a base binary, or process.allowed_binaries)"
                ),
            )
        if self._watchable is None:
            self._watchable = _process_table() is not None
            if not self._watchable:
                _warn_no_table()
        if not self._watchable:
            return Readiness(
                ready=False,
                detail=f"{binary} would run uncapped: this host exposes no process table",
            )
        return on_path(binary, missing=" not on PATH")

    def _validate(self, argv: Sequence[str]) -> tuple[str, ...]:
        if not argv or not all(isinstance(a, str) for a in argv):
            raise ValidationError(f"argv must be a non-empty list of strings: {argv!r}")
        head = Path(argv[0]).name
        if head in _SHELLS:
            raise ValidationError(f"shells are never allowed: {head}")
        if head not in self._allowed:
            raise ValidationError(f"binary not allowed: {head}")
        return tuple(argv)

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        stdin: bytes | None = None,
        check: bool = True,
        timeout_seconds: float | None = None,
        max_output_bytes: int | None = None,
    ) -> ProcessResult:
        """Run a command, optionally limiting combined captured stdout and stderr bytes."""
        args = self._validate(argv)
        if max_output_bytes is not None and (
            not isinstance(max_output_bytes, int)
            or isinstance(max_output_bytes, bool)
            or max_output_bytes <= 0
        ):
            raise ValidationError("max_output_bytes must be a positive integer")
        start = time.monotonic()
        try:
            if self._go_cache is not None:
                self._go_cache.evicted_if_due()
            result = self._run_bounded(
                args,
                cwd=cwd,
                env=env,
                stdin=stdin,
                seconds=self._seconds(timeout_seconds),
                max_output_bytes=max_output_bytes,
                start=start,
            )
        except (ProcessOutputLimit, ProcessMemoryCap) as e:
            outcome = "output_limit" if isinstance(e, ProcessOutputLimit) else "memory_cap"
            _log_process("process.run", outcome, e.result.seconds * 1000, e.result.returncode)
            raise
        except subprocess.TimeoutExpired as e:
            _log_process("process.run", "timeout", (time.monotonic() - start) * 1000)
            raise ProcessTimeout(args, e) from e
        except OSError as e:
            _log_process("process.run", "failed", (time.monotonic() - start) * 1000)
            raise ServiceError(f"{args[0]} failed to run: {e}", operation="process.run") from e
        _log_process("process.run", "completed", result.seconds * 1000, result.returncode)
        if check and result.returncode != 0:
            raise ProcessError(result)
        return result

    def _run_bounded(
        self,
        args: tuple[str, ...],
        *,
        cwd: Path | None,
        env: Mapping[str, str] | None,
        stdin: bytes | None,
        seconds: float,
        max_output_bytes: int | None,
        start: float,
    ) -> ProcessResult:
        with ExitStack() as resources:
            stdout = resources.enter_context(tempfile.TemporaryFile())
            stderr = resources.enter_context(tempfile.TemporaryFile())
            source = None
            if stdin is not None:
                source = resources.enter_context(tempfile.TemporaryFile())
                source.write(stdin)
                source.seek(0)
            # containment is best-effort over the run's private process group: the pinned
            # tools do not daemonize; beyond it, the pod's cgroup is the hard backstop
            with (
                subprocess.Popen(
                    args,
                    cwd=cwd,
                    env=self._child_env(env),
                    stdin=source,
                    stdout=stdout,
                    stderr=stderr,
                    start_new_session=True,
                ) as process,
                _MemoryWatch(process.pid, self._cap) as watch,
            ):
                deadline = time.monotonic() + seconds
                timed_out = False
                try:
                    while process.poll() is None:
                        if (
                            max_output_bytes is not None
                            and _captured(stdout, stderr) > max_output_bytes
                        ):
                            break
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            timed_out = True
                            break
                        with suppress(subprocess.TimeoutExpired):
                            process.wait(timeout=min(_OUTPUT_POLL_SECONDS, remaining))
                finally:
                    if process.poll() is None and not _kill_group(process.pid):
                        process.kill()
                    process.wait()
                watch.finish()
                overflow = (
                    max_output_bytes is not None and _captured(stdout, stderr) > max_output_bytes
                )
                stdout.seek(0)
                stderr.seek(0)
                out = stdout.read(max_output_bytes)
                err = stderr.read(
                    max_output_bytes - len(out) if max_output_bytes is not None else -1
                )
                result = ProcessResult(args, process.returncode, out, err, time.monotonic() - start)
                if watch.capped:
                    raise ProcessMemoryCap(result, self._cap)
                if overflow:
                    raise ProcessOutputLimit(result, max_output_bytes)
                if timed_out:
                    raise subprocess.TimeoutExpired(args, seconds, output=out, stderr=err)
                return result

    def pipeline(
        self,
        segments: Sequence[Sequence[str]],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        stdin: bytes | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[ProcessResult, ...]:
        """Each segment's stdout piped into the next, no shell: one result per segment, the
        output and stderr on the last one. Without `stdin` the first segment inherits ours."""
        argvs = [self._validate(segment) for segment in segments]
        if not argvs:
            raise ValidationError("a pipeline needs at least one segment")
        child_env = self._child_env(env)
        seconds = self._seconds(timeout_seconds)
        start = time.monotonic()
        first_stdin = subprocess.PIPE if stdin is not None else None
        procs: list[subprocess.Popen[bytes]] = []
        try:
            for args in argvs:
                source = procs[-1].stdout if procs else first_stdin
                procs.append(
                    subprocess.Popen(
                        args,
                        stdin=source,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        cwd=cwd,
                        env=child_env,
                        start_new_session=True,
                    )
                )
                if len(procs) > 1 and procs[-2].stdout:
                    procs[-2].stdout.close()  # the upstream segment sees SIGPIPE when we stop
            single = len(procs) == 1
            if stdin is not None and not single and procs[0].stdin:
                procs[0].stdin.write(stdin)
                procs[0].stdin.close()
            out, err = procs[-1].communicate(stdin if single else None, timeout=seconds)
            for p in procs[:-1]:
                p.wait(timeout=_UPSTREAM_WAIT_SECONDS)
        except subprocess.TimeoutExpired as e:
            _kill_pipeline(procs)
            _log_process("process.pipeline", "timeout", (time.monotonic() - start) * 1000)
            raise ProcessTimeout(argvs[-1], e, operation="process.pipeline") from e
        except OSError as e:
            _kill_pipeline(procs)
            _log_process("process.pipeline", "failed", (time.monotonic() - start) * 1000)
            raise ServiceError(
                f"pipeline from {argvs[0][0]} failed to run: {e}", operation="process.pipeline"
            ) from e
        taken = time.monotonic() - start
        upstream = [
            ProcessResult(a, p.returncode, b"", b"", taken)
            for a, p in zip(argvs[:-1], procs[:-1], strict=True)
        ]
        _log_process("process.pipeline", "completed", taken * 1000, procs[-1].returncode)
        return (*upstream, ProcessResult(argvs[-1], procs[-1].returncode, out, err, taken))

    def _child_env(self, env: Mapping[str, str] | None) -> dict[str, str]:
        child_env = {k: os.environ[k] for k in self._keep_env if k in os.environ}
        child_env.update(env or {})
        # ours after the caller's: no caller relaxes the runner's limits or repoints the
        # caches, and Go keeps its heap inside the cap instead of racing the SIGKILL
        child_env["GOMEMLIMIT"] = str(self._cap)
        if self._go_cache is not None:
            child_env.update(self._go_cache.environment())
        child_env.pop(REQUEST_ID_ENV, None)
        if correlation := current_correlation():
            child_env[REQUEST_ID_ENV] = correlation.request_id
        return child_env

    def _seconds(self, timeout_seconds: float | None) -> float:
        return min(timeout_seconds or self._timeout, self._timeout)
