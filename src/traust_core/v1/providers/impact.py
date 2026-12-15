"""The impact analysis steps over a checkout — govulncheck reachability for Go, and source
scans (imports, includes, the advisory's symbols) for the ecosystems with no reachability
tool — and the pipeline registry they register into."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from traust_core.v1.errors import ServiceError, ValidationError
from traust_core.v1.models.candidate_formats import govulncheck_records
from traust_core.v1.models.dependencies import (
    ImpactEvidence,
    ImpactQuery,
)
from traust_core.v1.models.vocabulary import (
    DependencyEvidenceLevel,
    Ecosystem,
    ImpactGovulncheck,
    ImpactSourceImportScan,
    ImpactSymbolUsageScan,
    ImpactTier,
)
from traust_core.v1.providers.analysis import AnalysisRequest, Step, StepResult
from traust_core.v1.providers.base import Readiness
from traust_core.v1.providers.clock import Clock
from traust_core.v1.providers.process import (
    ProcessMemoryCap,
    ProcessOutputLimit,
    ProcessRunner,
)
from traust_core.v1.providers.tools.govulncheck import (
    REACH_ORDER,
    classify,
    go_mods,
    scan_failure,
)

_SKIPPED_DIRS = frozenset({"vendor", "node_modules", ".git"})
# Reflection, unsafe pointers and cgo hide call edges from govulncheck.
_HIDDEN_EDGES = re.compile(
    r'unsafe\.Pointer|reflect\.(Value|Type|DeepEqual|ValueOf|TypeOf)|import\s+"C"'
)
_C_SOURCES = (".c", ".h", ".cc", ".cpp", ".hpp")


def source_files(root: Path, suffixes: tuple[str, ...]) -> Iterator[Path]:
    """Files under `root` with these suffixes, outside vendored and dependency trees."""
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).parts
        if path.suffix in suffixes and path.is_file() and not _SKIPPED_DIRS & set(rel[:-1]):
            yield path


def any_file_matches(root: Path, suffixes: tuple[str, ...], pattern: re.Pattern[str]) -> bool:
    return any(
        pattern.search(path.read_text(encoding="utf-8", errors="replace"))
        for path in source_files(root, suffixes)
    )


# The release tags a Go build answers; anything else names a configuration the analysis ran
# without, so files guarded by it were never scanned.
_GOOS_TAGS = frozenset(
    (
        "aix",
        "android",
        "darwin",
        "dragonfly",
        "freebsd",
        "hurd",
        "illumos",
        "ios",
        "js",
        "linux",
        "nacl",
        "netbsd",
        "openbsd",
        "plan9",
        "solaris",
        "wasip1",
        "windows",
        "zos",
        # not yet in the recorded toolchain's own syslist: named anyway, so a file
        # carrying it never reads as scanned
        "wasip2",
    )
)
_GOARCH_TAGS = frozenset(
    (
        "386",
        "amd64",
        "amd64p32",
        "arm",
        "armbe",
        "arm64",
        "arm64be",
        "loong64",
        "mips",
        "mipsle",
        "mips64",
        "mips64p32",
        "mips64le",
        "mips64p32le",
        "ppc",
        "ppc64",
        "ppc64le",
        "riscv",
        "riscv64",
        "s390",
        "s390x",
        "sparc",
        "sparc64",
        "wasm",
    )
)
# both constraint spellings: `//go:build` and the legacy `// +build`
_BUILD_CONSTRAINT = re.compile(r"^[ \t]*//([ \t]*\+build|go:build)\s+(.+)$", re.M)
_TAG_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
_GO_RELEASE_TAG = re.compile(r"go\d+(\.\d+)*")
_CONSTRAINT_TOKEN = re.compile(r"\s*(&&|\|\||[!()]|[A-Za-z_][A-Za-z0-9_.]*)")
# the GOOS values the `unix` release tag answers for
_UNIX_OS = frozenset(
    (
        "aix",
        "android",
        "darwin",
        "dragonfly",
        "freebsd",
        "hurd",
        "illumos",
        "ios",
        "linux",
        "netbsd",
        "openbsd",
        "solaris",
    )
)


@dataclass(frozen=True)
class _Toolchain:
    """What the scan builds with: its target platform, cgo setting, GOFLAGS-set tags, the
    workspace `go env GOWORK` names, and the toolchain release that decides go1.x tags."""

    goos: str
    goarch: str
    goflags: str
    cgo: bool | None
    gowork: str
    toolchain: str | None = None


def _holds(tag: str, toolchain: _Toolchain) -> bool:
    """Whether a build tag is true for the scan's configuration; anything it never set —
    another OS or arch, an editor tag, purego — is false."""
    if tag == toolchain.goos or tag == toolchain.goarch:
        return True
    if tag == "unix":
        return toolchain.goos in _UNIX_OS
    if tag == "cgo":
        return toolchain.cgo is True
    if tag == "gc":
        return True
    if _GO_RELEASE_TAG.fullmatch(tag):
        return _release_at_least(tag, toolchain.toolchain)
    return False


def _release_at_least(tag: str, toolchain: str | None) -> bool:
    """Whether the toolchain satisfies a go1.x release tag; assumed when the config record
    named no toolchain (the file was scanned by something, so releases it demands hold)."""
    if toolchain is None:
        return True
    want = tuple(int(part) for part in re.findall(r"\d+", tag))
    have = tuple(int(part) for part in re.findall(r"\d+", toolchain))
    return have[: len(want)] >= want


def _either(a: bool | None, b: bool | None) -> bool | None:
    """or over true/false/unknown: a known True decides, unknown never does."""
    if a is True or b is True:
        return True
    return None if a is None or b is None else False


def _both(a: bool | None, b: bool | None) -> bool | None:
    """and over true/false/unknown: a known False decides, unknown never does."""
    if a is False or b is False:
        return False
    return None if a is None or b is None else True


def _negate(a: bool | None) -> bool | None:
    return None if a is None else not a


def _go_build_satisfied(
    tokens: list[str], at: int, toolchain: _Toolchain
) -> tuple[bool | None, int]:
    """A `//go:build` expression from `tokens[at:]` (or of or/and/unary): its value, and
    where it ended; None when the expression cannot be parsed."""
    if at >= len(tokens):
        return None, at
    token = tokens[at]
    if token == "!":
        value, end = _go_build_satisfied(tokens, at + 1, toolchain)
        return _negate(value), end
    if token == "(":
        value, end = _or_expression(tokens, at + 1, toolchain)
        if value is None or end >= len(tokens) or tokens[end] != ")":
            return None, len(tokens)
        return value, end + 1
    if token not in ("&&", "||", ")") and _TAG_NAME.fullmatch(token):
        return _holds(token, toolchain), at + 1
    return None, at


def _and_expression(tokens: list[str], at: int, toolchain: _Toolchain) -> tuple[bool | None, int]:
    value, at = _go_build_satisfied(tokens, at, toolchain)
    while at + 1 < len(tokens) and tokens[at] == "&&":
        right, end = _go_build_satisfied(tokens, at + 2, toolchain)
        value, at = _both(value, right), end if end else at + 2
        if value is None:
            break
    return value, at


def _or_expression(tokens: list[str], at: int, toolchain: _Toolchain) -> tuple[bool | None, int]:
    value, at = _and_expression(tokens, at, toolchain)
    while at + 1 < len(tokens) and tokens[at] == "||":
        right, end = _and_expression(tokens, at + 2, toolchain)
        value, at = _either(value, right), end if end else at + 2
        if value is None:
            break
    return value, at


def _constraint_satisfied(kind: str, text: str, toolchain: _Toolchain) -> bool | None:
    """A build constraint's value under the scan's configuration, Go's grammar — `!`,
    `&&`, `||`, parentheses; for legacy `+build` lines, comma-joined tags AND within an
    option, space-separated options OR across one line, and lines AND together (the
    caller checks each line). None when it cannot be parsed: an unreadable constraint
    cannot prove its file was scanned."""
    if kind.strip() == "+build":
        if not text.strip():
            return None
        value: bool | None = None
        for option in text.split():
            joined: bool | None = True
            for tag in option.split(","):
                negated = tag.startswith("!")
                name = tag[1:] if negated else tag
                if not name or not _TAG_NAME.fullmatch(name):
                    return None
                holds = _negate(_holds(name, toolchain)) if negated else _holds(name, toolchain)
                joined = _both(joined, holds)
                if joined is False:
                    break
            value = _either(value, joined)
            if value is True:
                break
        return value
    tokens: list[str] | None = []
    position = 0
    stripped = text.strip()
    while position < len(stripped) and tokens is not None:
        found = _CONSTRAINT_TOKEN.match(stripped, position)
        if found is None:
            tokens = None
        else:
            tokens.append(found.group(1))
            position = found.end()
    if tokens is None:
        return None
    value, end = _or_expression(tokens, 0, toolchain)
    return value if end == len(tokens) else None


def _build_guard(path: Path, toolchain: _Toolchain) -> str | None:
    """What kept this file out of the scan: a build constraint the configuration does not
    satisfy (named as written), or an OS/arch filename suffix the target does not match.
    Both mean the file was never analyzed, so its silence proves nothing."""
    constraints = _BUILD_CONSTRAINT.findall(path.read_text(encoding="utf-8", errors="replace"))
    if any(kind.strip() == "go:build" for kind, _ in constraints):
        # a go:build line supersedes any +build lines, as the toolchain reads them
        constraints = [pair for pair in constraints if pair[0].strip() == "go:build"]
    for kind, text in constraints:
        if _constraint_satisfied(kind, text, toolchain) is not True:
            return " ".join(text.split())
    for token in path.stem.split("_")[1:]:
        if token in _GOOS_TAGS and token != toolchain.goos:
            return token
        if token in _GOARCH_TAGS and token != toolchain.goarch:
            return token
    return None


_PACKAGE_CLAUSE = re.compile(r"(?m)^\s*package\s+[A-Za-z_][A-Za-z0-9_]*")


def _unpacked_directories(root: Path) -> tuple[str, ...]:
    """The '.'- or '_'-named directories holding Go packages: a scan pattern like ./...
    never reaches them, though a build still can — their code went unscanned."""
    skipped = set()
    for path in source_files(root, (".go",)):
        if path.name.endswith("_test.go"):
            continue
        parts = path.relative_to(root).parts
        for index, part in enumerate(parts[:-1]):
            if part.startswith((".", "_")):
                text = path.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
                if _PACKAGE_CLAUSE.search(text):
                    skipped.add(str(Path(*parts[: index + 1])) + "/")
                break
    return tuple(sorted(skipped))


def _unscanned_sources(root: Path, toolchain: _Toolchain) -> tuple[str, ...]:
    """What kept first-party Go files out of the scan (a build constraint the
    configuration does not satisfy, or an OS/arch filename suffix it does not match) —
    their silence proves nothing."""
    guards = set()
    for path in source_files(root, (".go",)):
        # the go tool never compiles a file named with a leading '.' or '_', for any
        # target: a call in one cannot reach a built binary, so it proves nothing
        if path.name.startswith((".", "_")):
            continue
        if guard := _build_guard(path, toolchain):
            guards.add(guard)
    return tuple(sorted(guards))


def _unscanned_note(guards: tuple[str, ...], skipped: tuple[str, ...]) -> str:
    """The one sentence a record carries for the first-party code the scan never analyzed."""
    reasons = []
    if guards:
        reasons.append(f"the first-party files guarded by {', '.join(guards)}")
    if skipped:
        reasons.append(
            f"the first-party packages in {', '.join(skipped)} — a scan pattern like "
            "./... never reaches directories beginning with '.' or '_', which a build "
            "still can"
        )
    return "the scan never analyzed " + " and ".join(reasons) + "; reachability unobserved"


def _is_object_stream(records: list[Any]) -> bool:
    """Whether every record is a JSON object carrying objects where the scanner writes them
    (osv, finding, SBOM, config) and lists where it writes lists (trace, modules): anything
    below that bar is not govulncheck's output."""
    for record in records:
        if not isinstance(record, dict):
            return False
        if any(
            key in record and not isinstance(record[key], dict)
            for key in ("osv", "finding", "SBOM", "config")
        ):
            return False
        finding = record.get("finding")
        if (
            isinstance(finding, dict)
            and "trace" in finding
            and not isinstance(finding["trace"], (list, tuple))
        ):
            return False
        sbom = record.get("SBOM")
        if (
            isinstance(sbom, dict)
            and "modules" in sbom
            and not isinstance(sbom["modules"], (list, tuple))
        ):
            return False
    return True


def _named_osv_ids(records: list[Any], query: ImpactQuery) -> set[str]:
    """The stream's advisory ids that name this advisory: an id or alias in its OSV record."""
    names = {query.advisory.identifier, *query.advisory.aliases}
    ids = set()
    for record in records:
        osv = record.get("osv") if isinstance(record, dict) else None
        if not isinstance(osv, dict) or not isinstance(osv.get("id"), str):
            continue
        aliases = osv.get("aliases")
        if not isinstance(aliases, (list, tuple, type(None))):
            continue
        if names & {osv["id"], *(a for a in aliases or () if isinstance(a, str))}:
            ids.add(osv["id"])
    return ids


def _scanned_modules(records: list[Any]) -> set[str]:
    """The module paths the scan actually loaded, from its SBOM record."""
    out = set()
    for record in records:
        sbom = record.get("SBOM") if isinstance(record, dict) else None
        if not isinstance(sbom, dict):
            continue
        modules = sbom.get("modules")
        for module in modules if isinstance(modules, (list, tuple)) else ():
            if isinstance(module, dict) and isinstance(module.get("path"), str):
                out.add(module["path"])
    return out


def _replaces_module(text: str, module: str) -> bool:
    """Whether a go.mod or go.work body replaces `module` with other code, in any directive
    form: single line, versioned left side, or parenthesized block."""
    for directive in re.findall(r"(?m)^[ \t]*replace\s*(\([^)]*\)|[^\n(]+)", text):
        for line in directive.replace("(", "\n").replace(")", "\n").splitlines():
            fields = line.split()
            # only the left side names what is replaced
            if fields and fields[0] == module and "=>" in fields:
                return True
    return False


def _replaced_in(workspace: Path, module: str, gowork: str = "") -> bool:
    """Whether the manifests the scan reads — every go.mod it covers, and the go.work it
    uses (named by `go env GOWORK`, else the checkout's own) — replace `module`."""
    workspace_file = Path(gowork) if gowork else (workspace / "go.work")
    manifests = [*go_mods(workspace), workspace_file]
    return any(
        (
            manifest.is_file()
            and _replaces_module(manifest.read_text(encoding="utf-8", errors="replace"), module)
        )
        for manifest in manifests
    )


def _silent_scan_note(records: list[Any], query: ImpactQuery) -> str | None:
    """Why a run that named no finding for this advisory cannot read as not affected: the
    config record pins the database snapshot the silence came from, and a module the graph
    loaded proves the graph, not the data, is not the reason."""
    if _named_osv_ids(records, query):
        return None
    if query.package.name in _scanned_modules(records):
        return (
            f"govulncheck's snapshot carries no finding for {query.advisory.identifier}: the "
            "advisory, module or toolchain range is outside it; reachability unobserved"
        )
    return None


def _scan_config(records: list[Any]) -> dict[str, Any]:
    """The run's config record (its scanner, toolchain and database), empty when it printed
    none."""
    return next(
        (
            record["config"]
            for record in records
            if isinstance(record, dict) and isinstance(record.get("config"), dict)
        ),
        {},
    )


def _module_scope(workspace: Path, gowork: str = "") -> str:
    """The module scope analyzed: the checkout's own go.mod, else its modules one directory
    down, keeping the workspace in view (the one `go env GOWORK` names, else the
    checkout's own go.work)."""
    mods = go_mods(workspace)
    if not mods:
        return "no go.mod"
    scope = ", ".join(sorted(str(mod.relative_to(workspace)) for mod in mods))
    workspace_there = Path(gowork) if gowork else (workspace / "go.work")
    return f"{scope} (go.work)" if workspace_there.is_file() else scope


def _db_identity(raw: Any) -> str:
    """The database's identity as scheme, host and path: a mirror URL can carry credentials
    that must never land in recorded evidence."""
    if not isinstance(raw, str):
        return "unknown database"
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "unknown database"
    if not parts.scheme or (not parts.netloc and not parts.path):
        return "unknown database"
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"


def _build_config_note(
    config: dict[str, Any],
    workspace: Path,
    request: AnalysisRequest,
    toolchain: _Toolchain,
) -> str:
    """The build configuration this analysis holds: what scanned, on which toolchain, for
    which target and tags, against which database, over which module scope, at which commit."""
    goos, goarch, goflags = toolchain.goos, toolchain.goarch, toolchain.goflags
    snapshot = config.get("db_last_modified") or "no snapshot time"
    tags = f"set by GOFLAGS {goflags}" if goflags else "none set by the scan"
    return (
        f"govulncheck {config.get('scanner_version') or 'unknown version'}"
        f", Go {config.get('go_version') or 'unknown'} {goos}/{goarch}"
        f", build tags {tags}"
        f", db {_db_identity(config.get('db'))} (snapshot {snapshot})"
        f", scope {_module_scope(workspace, toolchain.gowork)}"
        f", commit {request.commit or 'unknown'}"
    )


def _no_scan_note(
    workspace: Path, request: AnalysisRequest, toolchain: _Toolchain, module: str
) -> str:
    """What a module-level read without a scan holds: the module, why no scan ran (the
    package graph the toolchain itself reported), and the same scope and commit a scanned
    read records."""
    return (
        f"module {module}, imported by no package under ./... (go list package graph)"
        f", no scan run"
        f", target {toolchain.goos}/{toolchain.goarch}"
        f", scope {_module_scope(workspace, toolchain.gowork)}"
        f", commit {request.commit or 'unknown'}"
    )


# The standard library is its own module name in an advisory; every package links it, so a
# stdlib question never shrinks the scan.
STDLIB = "stdlib"
GO_ROOTS = ("go", "list", "-f", "{{.ImportPath}}", "./...")
GO_GRAPH = (
    "go",
    "list",
    "-deps",
    "-f",
    '{{.ImportPath}} {{join .Imports " "}}',
    "./...",
)
_IMPORT_PATH = re.compile(r"[\w~+.\-:@/]+")
# a hostile checkout steers go list's error text: C0/escape bytes never reach evidence notes
_CONTROL_BYTES = re.compile(r"[\x00-\x1f\x7f]")
# A listing past this size is unbounded work no capped worker can hold or parse; reading
# it as a smaller scope would decide, so a tree this large is a tool gap.
GO_LIST_MAX_OUTPUT_BYTES = 128 * 1024 * 1024


def _listed_paths(text: str) -> tuple[list[str], str | None]:
    """One `go list` output's package paths, or why it is not a package listing at all — a
    broken listing is a gap, never something to read a scope out of."""
    paths = []
    for line in text.splitlines():
        if not (path := line.strip()):
            continue
        if not _IMPORT_PATH.fullmatch(path):
            return [], f"go list output is not a package list: {path[:100]!r}"
        paths.append(path)
    return paths, None


def go_packages_for(roots: str, graph: str, module: str) -> tuple[list[str], str | None]:
    """The packages a scan of this checkout must analyze for `module`: the roots `./...`
    resolves that can reach the module through the import graph — any call path into the
    module starts in a package that depends on it, so a scan of just these sees every call
    path a scan of everything would. The second element names the gap when the listings
    cannot be read; an empty scope means no listed package reaches the module, which reads
    module level without running a scan."""
    root_paths, gap = _listed_paths(roots)
    if gap:
        return [], gap
    if not root_paths:
        return [], "go list resolved no packages under ./..."
    if not module:
        return [], "the advisory names no module to scope the scan to"
    imports_of: dict[str, list[str]] = {}
    for line in graph.splitlines():
        paths = line.split()
        if not paths:
            continue
        if not _IMPORT_PATH.fullmatch(paths[0]):
            return [], f"go list output is not a package list: {paths[0][:100]!r}"
        imports_of[paths[0]] = paths[1:]
    importers: dict[str, list[str]] = {}
    for path, imports in imports_of.items():
        for imported in imports:
            importers.setdefault(imported, []).append(path)
    # Reverse reachability from the module's packages: independent of the order the listing
    # printed its lines, so soundness rests on the graph alone, not on print order.
    reaches = {path for path in imports_of if path == module or path.startswith(module + "/")}
    stack = list(reaches)
    while stack:
        for importer in importers.get(stack.pop(), ()):
            if importer not in reaches:
                reaches.add(importer)
                stack.append(importer)
    return [root for root in root_paths if root in reaches], None


class GovulncheckAnalyzer:
    """govulncheck source mode: the strongest tier, symbol reachability."""

    name = "govulncheck"
    tier = ImpactTier.GOVULNCHECK
    ecosystems = frozenset({Ecosystem.GO})
    level = DependencyEvidenceLevel.SYMBOL
    cost = 1  # spawns the scanner over the whole checkout

    def __init__(self, process: ProcessRunner, clock: Clock) -> None:
        self._process = process
        self._clock = clock

    def ready(self) -> Readiness:
        return self._process.readiness(self.name)

    def _go_env(self) -> _Toolchain:
        """What the toolchain builds with here, from the toolchain itself; unknown where it
        cannot be asked (missing or not allowed in this runner) — an unknown target can
        prove nothing was scanned."""
        unknown = _Toolchain(goos="unknown", goarch="unknown", goflags="", cgo=None, gowork="")
        try:
            run = self._process.run(
                ["go", "env", "GOOS", "GOARCH", "GOFLAGS", "CGO_ENABLED", "GOWORK"],
                check=False,
            )
        except (ServiceError, ValidationError):
            return unknown
        lines = [line.strip() for line in run.stdout.decode(errors="replace").splitlines()]
        if (
            len(lines) < 2
            or not re.fullmatch(r"[a-z0-9]+", lines[0])
            or not re.fullmatch(r"[a-z0-9]+", lines[1])
        ):
            return unknown
        goflags = lines[2] if len(lines) > 2 else ""
        cgo = lines[3] if len(lines) > 3 else ""
        gowork = lines[4] if len(lines) > 4 else ""
        return _Toolchain(
            goos=lines[0],
            goarch=lines[1],
            goflags=goflags if re.fullmatch(r"[-\w=.,@]+", goflags) else "",
            cgo=cgo == "1" if cgo in ("0", "1") else None,
            gowork=gowork if re.fullmatch(r"[-\w=.,/@:]+", gowork) else "",
        )

    def _scope(self, workspace: Path, module: str) -> tuple[list[str], str | None]:
        """The packages the scan analyzes, or why the scope is unknown: the roots that reach
        `module` in the graph `go list` reports — the same build configuration the scan holds,
        since both read the toolchain's own target. A gap here names itself and the scan
        never runs, so a broken listing can't read as a smaller scan."""
        if module == STDLIB:
            return ["./..."], None
        try:
            roots = self._process.run(
                GO_ROOTS,
                cwd=workspace,
                check=False,
                max_output_bytes=GO_LIST_MAX_OUTPUT_BYTES,
            )
            graph = self._process.run(
                GO_GRAPH,
                cwd=workspace,
                check=False,
                max_output_bytes=GO_LIST_MAX_OUTPUT_BYTES,
            )
        except ProcessOutputLimit:
            return [], (
                f"go list wrote past its output cap ({GO_LIST_MAX_OUTPUT_BYTES} bytes): the "
                "package graph is unbounded work the runner refuses to hold"
            )
        except ProcessMemoryCap as e:
            return [], str(e)
        except (ServiceError, ValidationError) as e:
            return [], f"go list did not run: {e}"
        for listing in (roots, graph):
            if listing.returncode != 0:
                # a hostile checkout steers go list's error text: control bytes never reach
                # recorded evidence
                tail = (
                    _CONTROL_BYTES.sub("", listing.stderr.decode(errors="replace").strip())[-300:]
                    or "no stderr"
                )
                return [], f"go list did not finish (exit {listing.returncode}): {tail}"
        return go_packages_for(
            roots.stdout.decode(errors="replace"),
            graph.stdout.decode(errors="replace"),
            module,
        )

    def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult:
        workspace, query = request.checkout, request.query
        env = self._go_env()
        scope, gap = self._scope(workspace, query.package.name)
        if gap:
            # the scope is unknown, so the scan was not run: its silence would be unattributable
            note = f"{gap}; the scan was not run; reachability unobserved"
            return StepResult(
                evidence=ImpactEvidence(notes=note), level=None, decided=False, note=note
            )
        if not scope:
            # imported by no package the toolchain loads: no call path can start anywhere,
            # so the read is module level — a scan would report the same and decide nothing more
            reach = ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED
            build_config = _no_scan_note(workspace, request, env, query.package.name)
            return self._conclude(workspace, env, query, request, [], reach, (), build_config)
        try:
            run = self._process.run([self.name, "-json", "-C", str(workspace), *scope], check=False)
        except ProcessMemoryCap as e:
            # a run the cap killed read nothing: a note naming the cap, never a clean absence
            return StepResult(
                evidence=ImpactEvidence(notes=str(e)), level=None, decided=False, note=str(e)
            )
        records = list(govulncheck_records(run.stdout.decode(errors="replace")))
        stderr = run.stderr.decode(errors="replace")
        findings = any(
            isinstance(record, dict) and isinstance(record.get("finding"), dict)
            for record in records
        )
        if failure := scan_failure(run.returncode, stderr, findings=findings):
            # The config record alone is not a scan: a run that did not finish is no evidence.
            # Raising would record nothing at all, leaving the failure undiscoverable from the
            # answer; the note names it instead.
            note = f"{failure}; reachability unobserved"
            return StepResult(
                evidence=ImpactEvidence(notes=note), level=None, decided=False, note=note
            )
        if not _is_object_stream(records):
            # a record the scanner never writes means the stream is not its output
            note = (
                "govulncheck emitted a record that is not a JSON object: its output is not a "
                "scan result; reachability unobserved"
            )
            return StepResult(
                evidence=ImpactEvidence(notes=note), level=None, decided=False, note=note
            )
        config = _scan_config(records)
        if not config:
            # exit 0 without a config record is not a scan: its silence is attributable to
            # no database snapshot, so it decides nothing
            note = (
                "govulncheck finished with no config record: its output is not attributable "
                "to a database snapshot; reachability unobserved"
            )
            return StepResult(
                evidence=ImpactEvidence(notes=note), level=None, decided=False, note=note
            )
        if not (
            findings
            or any("SBOM" in record for record in records)
            or any("osv" in record for record in records)
        ):
            # a completed source-mode scan always prints its SBOM record: a config with
            # neither that nor a finding watched no graph
            note = (
                "config without its SBOM or findings: not attributable to a completed scan; "
                "reachability unobserved"
            )
            return StepResult(
                evidence=ImpactEvidence(notes=note), level=None, decided=False, note=note
            )
        toolchain = replace(env, toolchain=config.get("go_version") or None)
        build_config = _build_config_note(config, workspace, request, toolchain)
        reach, trace = govulncheck_reach(records, query)
        return self._conclude(
            workspace, toolchain, query, request, records, reach, trace, build_config
        )

    def _conclude(
        self,
        workspace: Path,
        toolchain: _Toolchain,
        query: ImpactQuery,
        request: AnalysisRequest,
        records: list[Any],
        reach: ImpactGovulncheck,
        trace: tuple[str, ...],
        build_config: str,
    ) -> StepResult:
        """Turn one reachability observation into a result, degraded exactly where the
        observation is not attributable: sources the pattern never covered, a replaced
        module, a silence the database never asserted."""
        degraded: str | None = None
        manual_trace = False
        if reach != ImpactGovulncheck.SYMBOL_REACHABLE:
            guards = _unscanned_sources(workspace, toolchain)
            skipped = _unpacked_directories(workspace)
            if guards or skipped:
                # files and directories the scan's pattern and build configuration never
                # analyzed: their silence is unobserved, never proof the symbol is uncalled
                degraded = _unscanned_note(guards, skipped)
                manual_trace = True
            elif _replaced_in(workspace, query.package.name, toolchain.gowork):
                # the scan read other code than the advisory's module: its silence has no
                # author, so it cannot clear the module
                degraded = (
                    f"govulncheck reported nothing for {query.package.name}: a go.mod or "
                    "go.work replace directive points the scan at other code, so its silence "
                    "is unattributable; reachability unobserved"
                )
            elif note := _silent_scan_note(records, query):
                # a negative the scanner never actually asserted is worse than none
                degraded = note
        if degraded is not None:
            note = "; ".join((degraded, build_config))
            return StepResult(
                evidence=ImpactEvidence(needs_manual_trace=manual_trace or None, notes=note),
                level=None,
                decided=False,
                note=note,
            )
        hidden = reach != ImpactGovulncheck.SYMBOL_REACHABLE and any_file_matches(
            workspace, (".go",), _HIDDEN_EDGES
        )
        notes = "; ".join(
            text
            for text in (
                "unsafe/reflect/cgo usage detected; manual trace advised" if hidden else None,
                build_config,
            )
            if text
        )
        evidence = ImpactEvidence(
            govulncheck=reach,
            govulncheck_trace=trace or None,
            needs_manual_trace=hidden or None,
            notes=notes or None,
        )
        return StepResult(
            evidence=evidence,
            level=evidence.observed_level(),
            # a stated govulncheck level — reachable, or a named negative — settles the read
            decided=evidence.govulncheck is not None,
            note=evidence.notes,
        )


def govulncheck_reach(
    records: list[Any], query: ImpactQuery
) -> tuple[ImpactGovulncheck, tuple[str, ...]]:
    """How far the advisory reaches by govulncheck's findings: called, imported, or only required.
    A finding counts when its OSV id or aliases name the advisory, or its module is the package."""
    named = _named_osv_ids(records, query)
    best, trace = REACH_ORDER[0], ()
    for finding in (
        record["finding"]
        for record in records
        if isinstance(record, dict) and isinstance(record.get("finding"), dict)
    ):
        raw = finding.get("trace")
        frames = (
            [frame for frame in raw if isinstance(frame, dict)]
            if isinstance(raw, (list, tuple))
            else []
        )
        frames = frames or [{}]
        # a finding with no usable advisory id cannot speak for any advisory
        if not isinstance(finding.get("osv"), (str, type(None))):
            continue
        if finding.get("osv") not in named and frames[0].get("module") != query.package.name:
            continue
        reach = classify(finding)
        if REACH_ORDER.index(reach) > REACH_ORDER.index(best):
            best = reach
            trace = tuple(
                f"{f.get('package') or f.get('module')}.{f['function']}"
                for f in reversed(frames)
                if f.get("function")
            )
    return best, trace


# Per ecosystem: the source files to read, and how a file imports the package.
_IMPORTS: dict[Ecosystem, tuple[tuple[str, ...], Any]] = {
    Ecosystem.PYPI: (
        (".py",),
        lambda n: rf"^\s*(from|import)\s+{re.escape(n.split('.')[0].replace('-', '_'))}\b",
    ),
    Ecosystem.CARGO: ((".rs",), lambda n: rf"\buse\s+{re.escape(n.replace('-', '_'))}(::|\s|;)"),
    Ecosystem.NPM: (
        (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
        lambda n: rf"(require\(['\"]{re.escape(n)}|from\s+['\"]{re.escape(n)})",
    ),
    Ecosystem.MAVEN: (
        (".java", ".kt", ".scala", ".groovy"),
        lambda n: rf"^\s*import\s+{re.escape(n.rpartition(':')[0] or n)}",
    ),
    Ecosystem.RUBY: ((".rb",), lambda n: rf"require\s+['\"]{re.escape(n)}"),
    Ecosystem.RPM: (_C_SOURCES, lambda n: rf"#\s*include\s*[<\"]{re.escape(n)}[/.]"),
    Ecosystem.DEB: (_C_SOURCES, lambda n: rf"#\s*include\s*[<\"]{re.escape(n)}[/.]"),
    Ecosystem.APK: (_C_SOURCES, lambda n: rf"#\s*include\s*[<\"]{re.escape(n)}[/.]"),
}
# A NuGet package id doesn't predict its C# namespaces: symbol usage only, no import scan.
_SYMBOLS_ONLY: dict[Ecosystem, tuple[str, ...]] = {Ecosystem.NUGET: (".cs", ".fs", ".vb")}


class SourceScanAnalyzer:
    """Imports (or C includes) of the package, and calls to the advisory's symbols, in source:
    stronger than a pin, weaker than reachability."""

    name = "source-scan"
    tier = ImpactTier.SOURCE_SCAN
    ecosystems = frozenset(_IMPORTS) | frozenset(_SYMBOLS_ONLY)
    level = DependencyEvidenceLevel.SYMBOL_USAGE
    cost = 0  # reads the checkout's own files; no subprocess

    def __init__(self, clock: Clock) -> None:
        self._clock = clock

    def ready(self) -> Readiness:
        return Readiness(ready=True)

    def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult:
        query, root = request.query, request.checkout
        ecosystem = query.package.ecosystem
        if ecosystem in _IMPORTS:
            suffixes, pattern = _IMPORTS[ecosystem]
            imported = any_file_matches(
                root, suffixes, re.compile(pattern(query.package.name), re.M)
            )
            imports = (
                ImpactSourceImportScan.IMPORTS_FOUND
                if imported
                else ImpactSourceImportScan.IMPORTS_NOT_FOUND
            )
        else:
            suffixes, imports = _SYMBOLS_ONLY[ecosystem], None
        usage = None
        looked_for = symbols or query.symbols
        if names := sorted({re.split(r"[.:#]+", s)[-1] for s in looked_for if s}):
            called = re.compile(r"\b(" + "|".join(map(re.escape, names)) + r")\s*\(")
            usage = (
                ImpactSymbolUsageScan.SYMBOLS_USED
                if any_file_matches(root, suffixes, called)
                else ImpactSymbolUsageScan.SYMBOLS_NOT_FOUND
            )
        evidence = ImpactEvidence(source_import_scan=imports, symbol_usage_scan=usage)
        # a stated import or call settles what source analysis can tell; a negative leaves
        # the pipeline open for a stronger step
        decided = (
            imports == ImpactSourceImportScan.IMPORTS_FOUND
            or usage == ImpactSymbolUsageScan.SYMBOLS_USED
        )
        return StepResult(
            evidence=evidence,
            level=evidence.observed_level(),
            decided=decided,
            note=evidence.notes,
        )


# The registry: every step the analysis dispatches through, cheapest first. The runner still
# sorts by (cost, name), so a step's cost decides where it runs; this tuple is the readable
# claim of that order, and adding a step here is a reviewed change.
PIPELINE: tuple[Callable[[ProcessRunner, Clock], Step], ...] = (
    lambda process, clock: SourceScanAnalyzer(clock),
    lambda process, clock: GovulncheckAnalyzer(process, clock),
)


def pipeline(process: ProcessRunner, clock: Clock) -> tuple[Step, ...]:
    """Every registered step, built for this process and clock, cheapest first."""
    return tuple(build(process, clock) for build in PIPELINE)
