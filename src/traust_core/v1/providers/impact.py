"""The impact analysis steps over a checkout — govulncheck reachability for Go, and source
scans (imports, includes, the advisory's symbols) for the ecosystems with no reachability
tool — and the pipeline registry they register into."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from traust_core.v1.errors import ServiceError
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
from traust_core.v1.providers.process import ProcessMemoryCap, ProcessRunner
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
_BUILD_TAGS = _GOOS_TAGS | _GOARCH_TAGS | frozenset(("cgo", "gc", "gccgo", "purego", "unix"))
# both constraint spellings: `//go:build` and the legacy `// +build`
_BUILD_CONSTRAINT = re.compile(r"^[ \t]*//([ \t]*\+build|go:build)\s+(.+)$", re.M)
_TAG_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_GO_RELEASE_TAG = re.compile(r"go\d+(\.\d+)*")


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


def _excluded_build_tags(root: Path) -> tuple[str, ...]:
    """Build tags guarding first-party Go files that the scan's configuration never sets:
    those files were never analyzed, so their silence proves nothing."""
    tags: set[str] = set()
    for path in source_files(root, (".go",)):
        # the go tool never compiles a file named with a leading '.' or '_', for any
        # target: a call in one cannot reach a built binary, so it proves nothing
        if path.name.startswith((".", "_")):
            continue
        text = path.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
        for _, constraint in _BUILD_CONSTRAINT.findall(text):
            named = {
                tag for tag in _TAG_NAME.findall(constraint) if not _GO_RELEASE_TAG.fullmatch(tag)
            }
            tags |= named - _BUILD_TAGS
    return tuple(sorted(tags))


def _unscanned_note(tags: tuple[str, ...], skipped: tuple[str, ...]) -> str:
    """The one sentence a record carries for the first-party code the scan never analyzed."""
    reasons = []
    if tags:
        reasons.append(f"the first-party files guarded by {', '.join(tags)}")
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


def _replaced_in(workspace: Path, module: str) -> bool:
    """Whether the checkout's manifests — every go.mod the scan covers, and its go.work —
    replace `module` with other code."""
    manifests = [
        *go_mods(workspace),
        *((workspace / "go.work"),),
    ]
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

    def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult:
        workspace, query = request.checkout, request.query
        try:
            run = self._process.run(
                [self.name, "-json", "-C", str(workspace), "./..."], check=False
            )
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
            raise ServiceError(failure)
        degraded: str | None = None
        manual_trace = False
        if not _is_object_stream(records):
            # a record the scanner never writes means the stream is not its output
            degraded = (
                "govulncheck emitted a record that is not a JSON object: its output is not "
                "a scan result; reachability unobserved"
            )
        elif not _scan_config(records):
            # exit 0 without a config record is not a scan: its silence is attributable to
            # no database snapshot, so it decides nothing
            degraded = (
                "govulncheck finished with no config record: its output is not attributable "
                "to a database snapshot; reachability unobserved"
            )
        elif not (
            findings
            or any("SBOM" in record for record in records)
            or any("osv" in record for record in records)
        ):
            # a completed source-mode scan always prints its SBOM record: a config with
            # neither that nor a finding watched no graph
            degraded = (
                "config without its SBOM or findings: not attributable to a completed scan; "
                "reachability unobserved"
            )
        else:
            reach, trace = govulncheck_reach(records, query)
            if reach != ImpactGovulncheck.SYMBOL_REACHABLE:
                tags = _excluded_build_tags(workspace)
                skipped = _unpacked_directories(workspace)
                if tags or skipped:
                    # files and directories the scan's pattern and configuration never
                    # analyzed: their silence is unobserved, never proof the symbol is
                    # uncalled
                    degraded = _unscanned_note(tags, skipped)
                    manual_trace = True
                elif _replaced_in(workspace, query.package.name):
                    # the scan read other code than the advisory's module: its silence has
                    # no author, so it cannot clear the module
                    degraded = (
                        f"govulncheck reported nothing for {query.package.name}: a go.mod "
                        "or go.work replace directive points the scan at other code, so its "
                        "silence is unattributable; reachability unobserved"
                    )
                elif note := _silent_scan_note(records, query):
                    # a negative the scanner never actually asserted is worse than none
                    degraded = note
            if degraded is None:
                hidden = reach != ImpactGovulncheck.SYMBOL_REACHABLE and any_file_matches(
                    workspace, (".go",), _HIDDEN_EDGES
                )
                evidence = ImpactEvidence(
                    govulncheck=reach,
                    govulncheck_trace=trace or None,
                    needs_manual_trace=hidden or None,
                    notes="unsafe/reflect/cgo usage detected; manual trace advised"
                    if hidden
                    else None,
                )
                return StepResult(
                    evidence=evidence,
                    level=evidence.observed_level(),
                    # a stated govulncheck level — reachable, or a named negative — settles
                    # the read
                    decided=evidence.govulncheck is not None,
                    note=evidence.notes,
                )
        return StepResult(
            evidence=ImpactEvidence(needs_manual_trace=manual_trace or None, notes=degraded),
            level=None,
            decided=False,
            note=degraded,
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
