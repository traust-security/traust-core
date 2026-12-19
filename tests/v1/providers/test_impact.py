from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.v1.providers.conftest import write
from traust_core.v1.errors import ServiceError, ValidationError
from traust_core.v1.models.candidate_formats import govulncheck_records
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    ImpactQuery,
)
from traust_core.v1.models.vocabulary import (
    DependencyEvidenceLevel,
    Ecosystem,
    ImpactClassification,
)
from traust_core.v1.providers.analysis import AnalysisRequest
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.impact import (
    GO_LIST_MAX_OUTPUT_BYTES,
    UNSEARCHED,
    GovulncheckAnalyzer,
    SourceScanAnalyzer,
    call_name,
    go_packages_for,
    govulncheck_reach,
    source_files,
)
from traust_core.v1.providers.process import (
    ProcessMemoryCap,
    ProcessOutputLimit,
    ProcessResult,
    ProcessRunner,
)

FIXTURES = Path(__file__).parents[2] / "fixtures" / "dependencies"
SAMPLE = (FIXTURES / "govulncheck-sample.jsonl").read_bytes()
AT = datetime(2026, 10, 23, tzinfo=UTC)


def query(
    name: str = "google.golang.org/grpc",
    ecosystem: Ecosystem = Ecosystem.GO,
    identifier: str = "GHSA-m425-mq94-257g",
    aliases: tuple[str, ...] = ("GO-2023-2153",),
    symbols: tuple[str, ...] = (),
) -> ImpactQuery:
    return ImpactQuery(
        advisory=AdvisoryRecord(
            identifier=AdvisoryIdentifier(identifier),
            aliases=tuple(AdvisoryIdentifier(a) for a in aliases),
            source="s",
        ),
        package=AffectedPackage(ecosystem=ecosystem, name=name),
        symbols=symbols,
    )


class Runner:
    """Serves the recorded stream for the scan and cans the listings the scope comes from:
    `go env` (the scanned target) and the two `go list` calls. The served graph reaches the
    queried module only through another package, so every scan the tests run is scoped."""

    GO_ENV = b"linux\narm64\n\n1\n\n"
    GO_ROOTS = b"example.test/sample\n"
    GO_GRAPH = (
        b"google.golang.org/grpc\n"
        b"example.test/muddle google.golang.org/grpc\n"
        b"example.test/sample example.test/muddle\n"
    )

    def __init__(
        self,
        stdout: bytes,
        returncode: int = 0,
        stderr: bytes = b"",
        *,
        go_rc: int = 0,
        go_stderr: bytes = b"",
    ) -> None:
        self.result = (stdout, returncode, stderr)
        self.go_rc = go_rc
        self.go_stderr = go_stderr
        self.argv: list[str] = []
        self.argvs: list[list[str]] = []

    def run(
        self,
        argv: list[str],
        *,
        check: bool = True,
        cwd: Path | None = None,
        max_output_bytes: int | None = None,
    ) -> ProcessResult:
        self.argv = argv
        self.argvs.append(argv)
        if argv[0] == "go":
            if "env" in argv:
                return ProcessResult(tuple(argv), 0, self.GO_ENV, b"", 0.01)
            out = self.GO_GRAPH if "-deps" in argv else self.GO_ROOTS
            return ProcessResult(tuple(argv), self.go_rc, out, self.go_stderr, 0.01)
        out, code, err = self.result
        return ProcessResult(tuple(argv), code, out, err, 0.1)


def govulncheck(runner: Runner) -> GovulncheckAnalyzer:
    return GovulncheckAnalyzer(runner, FixedClock(AT))  # type: ignore[arg-type]


def test_a_real_run_finds_the_advisorys_symbol_called_by_alias(tmp_path: Path) -> None:
    runner = Runner(SAMPLE)
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ())
    # only the package whose import chain reaches the module is scanned — not ./...
    assert runner.argv == ["govulncheck", "-json", "-C", str(tmp_path), "--", "example.test/sample"]
    assert found.evidence.govulncheck == "symbol_reachable"
    assert found.evidence.govulncheck_trace is not None
    assert found.evidence.govulncheck_trace[0] == "example.test/sample.main"
    assert found.evidence.needs_manual_trace is None


def test_a_scan_whose_only_path_runs_through_an_indirect_importer_stays_scoped_and_affected(
    tmp_path: Path,
) -> None:
    # `example.test/sample` imports the module only through `example.test/muddle`: the
    # scope keeps the root (any call path starts in a package that depends on the module)
    # and the recorded scan reads affected — the indirect importer itself is not a root
    runner = Runner(SAMPLE)
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ())
    assert found.evidence.govulncheck == "symbol_reachable"
    assert "example.test/muddle" not in " ".join(runner.argvs[-1])


def test_a_standard_library_advisory_scans_everything(tmp_path: Path) -> None:
    runner = Runner(SAMPLE)
    found = govulncheck(runner).run(AnalysisRequest(query(name="stdlib"), tmp_path), ()).evidence
    # stdlib is linked into every package: there is no smaller scope to scan
    assert runner.argvs == [
        ["go", "env", "GOOS", "GOARCH", "GOFLAGS", "CGO_ENABLED", "GOWORK"],
        ["govulncheck", "-json", "-C", str(tmp_path), "--", "./..."],
    ]
    assert found.govulncheck is not None


def test_reach_is_the_strongest_finding_for_this_advisory_only() -> None:
    records = list(govulncheck_records(SAMPLE.decode()))
    by_module = query(identifier="CVE-2099-0001", aliases=())
    assert govulncheck_reach(records, by_module)[0] == "symbol_reachable"
    other = query(name="example.com/unused", identifier="CVE-2099-0001", aliases=())
    assert govulncheck_reach(records, other) == ("module_required_not_observed", ())
    imported_only = [
        r for r in records if "finding" not in r or not r["finding"]["trace"][0].get("function")
    ]
    assert govulncheck_reach(imported_only, query())[0] == "package_imported_not_observed"


# a real source-mode run always prints its config and SBOM records; findings are optional
CONFIG_RECORD = b'{"config": {"scanner_name": "govulncheck", "scanner_version": "v1.6.0"}}\n'
SCAN_WITHOUT_FINDINGS = (
    CONFIG_RECORD + b'{"SBOM": {"go_version": "go1.26.8", "modules": ['
    b'{"path": "example.test/probe"}, {"path": "stdlib", "version": "v1.26.8"}],'
    b' "roots": ["example.test/probe"]}}\n'
)


def test_unsafe_reflect_or_cgo_asks_for_a_manual_trace(tmp_path: Path) -> None:
    write(tmp_path, {"pkg/a.go": 'import "unsafe"\nvar p = unsafe.Pointer(nil)\n'})
    write(tmp_path, {"vendor/x/b.go": "reflect.ValueOf(x)"})
    found = (
        govulncheck(Runner(SCAN_WITHOUT_FINDINGS))
        .run(AnalysisRequest(query(), tmp_path), ())
        .evidence
    )
    assert (found.govulncheck, found.needs_manual_trace) == ("module_required_not_observed", True)
    assert found.notes is not None and "manual trace" in found.notes


def test_vendored_unsafe_doesnt_count(tmp_path: Path) -> None:
    write(tmp_path, {"vendor/x/b.go": "reflect.ValueOf(x)", "main.go": "package main"})
    found = (
        govulncheck(Runner(SCAN_WITHOUT_FINDINGS))
        .run(AnalysisRequest(query(), tmp_path), ())
        .evidence
    )
    assert found.needs_manual_trace is None


def test_an_exit_zero_stream_without_its_config_record_is_not_a_scan(tmp_path: Path) -> None:
    # exit 0 and an empty stream is the runner trusting silence: without the config record
    # there is no snapshot to hold the silence to, so the run decides nothing
    found = govulncheck(Runner(b"")).run(AnalysisRequest(query(), tmp_path), ()).evidence
    assert found.govulncheck is None
    assert "not attributable to a database snapshot" in (found.notes or "")


def test_a_config_record_without_its_sbom_or_findings_is_not_a_scan(
    tmp_path: Path,
) -> None:
    # the config record names the snapshot but nothing watched the graph: a completed
    # source-mode scan always prints its SBOM record, and this has neither that nor findings
    found = govulncheck(Runner(CONFIG_RECORD)).run(AnalysisRequest(query(), tmp_path), ()).evidence
    assert found.govulncheck is None
    note = found.notes or ""
    assert "not attributable to a completed scan" in note and "unobserved" in note


def test_reach_ignores_records_that_are_not_objects() -> None:
    assert govulncheck_reach([None, [1], "junk", {"osv": "bogus"}], query()) == (
        "module_required_not_observed",
        (),
    )


def test_a_run_that_printed_its_config_but_did_not_finish_is_no_evidence(tmp_path: Path) -> None:
    # govulncheck prints its config record, then fails to load packages: the config alone
    # must not read as "no reachable symbols" — the note names the failure instead.
    config = b'{"config": {"scanner_name": "govulncheck", "scanner_version": "v1.7.0"}}\n'
    stderr = (
        b"govulncheck: Loading packages failed, possibly due to a mismatch between the Go version"
    )
    result = govulncheck(Runner(config, 1, stderr)).run(AnalysisRequest(query(), tmp_path), ())
    notes = result.evidence.notes or ""
    assert "did not finish (exit 1)" in notes and "Loading packages failed" in notes
    assert (result.evidence.govulncheck, result.level, result.decided) == (None, None, False)


def test_an_exit_3_run_with_no_output_is_no_evidence(tmp_path: Path) -> None:
    result = govulncheck(Runner(b"", 3, b"boom")).run(AnalysisRequest(query(), tmp_path), ())
    notes = result.evidence.notes or ""
    assert "did not finish (exit 3)" in notes and "boom" in notes
    assert (result.evidence.govulncheck, result.decided) == (None, False)


def test_an_exit_3_run_with_only_its_config_is_no_evidence(tmp_path: Path) -> None:
    config = b'{"config": {"scanner_name": "govulncheck", "scanner_version": "v1.7.0"}}\n'
    result = govulncheck(Runner(config, 3, b"stopped")).run(AnalysisRequest(query(), tmp_path), ())
    assert "did not finish (exit 3)" in (result.evidence.notes or "")
    assert result.evidence.govulncheck is None


def test_a_failed_run_names_its_gap_and_bad_output_is_rejected(tmp_path: Path) -> None:
    result = govulncheck(Runner(b"", 1, b"no go.mod")).run(AnalysisRequest(query(), tmp_path), ())
    notes = result.evidence.notes or ""
    assert "did not finish (exit 1)" in notes and "no go.mod" in notes
    assert result.evidence.classification(Ecosystem.GO) == ImpactClassification.INCONCLUSIVE
    with pytest.raises(ValidationError):
        govulncheck(Runner(b"{broken")).run(AnalysisRequest(query(), tmp_path), ())


def test_a_failed_runs_note_carries_no_control_bytes(tmp_path: Path) -> None:
    # a hostile checkout steers the tool's stderr: escape sequences never reach evidence
    stderr = b"baked \x1b]52;c;SGVsbG8=\x07\x1b[31mred\x1b[0m \x00\x0b text\r\n"
    result = govulncheck(Runner(b"", 4, stderr)).run(AnalysisRequest(query(), tmp_path), ())
    notes = result.evidence.notes or ""
    assert "did not finish (exit 4)" in notes and "baked" in notes
    assert not re.search(r"[\x00-\x1f\x7f]", notes)


def test_govulncheck_is_ready_only_when_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = GovulncheckAnalyzer(ProcessRunner(["govulncheck"]), FixedClock(AT))
    monkeypatch.setattr("shutil.which", lambda _: None)
    assert allowed.ready().ready is False
    monkeypatch.setattr("shutil.which", lambda _: "/bin/govulncheck")
    assert allowed.ready().ready is True


def test_govulncheck_the_allowlist_doesnt_grant_is_not_ready(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda _: "/bin/govulncheck")
    ready = GovulncheckAnalyzer(ProcessRunner(["syft"]), FixedClock(AT)).ready()
    assert ready.ready is False and "process.allowed_binaries" in ready.detail


class CappedRunner:
    """Every run dies at the cap, as a tool the runner killed for its memory would."""

    def __init__(self, cap_bytes: int) -> None:
        self._cap = cap_bytes

    def run(
        self,
        argv: list[str],
        *,
        check: bool = True,
        cwd: Path | None = None,
        max_output_bytes: int | None = None,
    ) -> ProcessResult:
        raise ProcessMemoryCap(ProcessResult(tuple(argv), -9, b"", b"", 0.5), self._cap)


def test_a_run_killed_at_the_cap_is_degraded_evidence_not_an_absence(
    tmp_path: Path,
) -> None:
    analyzer = GovulncheckAnalyzer(CappedRunner(3 << 30), FixedClock(AT))  # type: ignore[arg-type]
    found = analyzer.run(AnalysisRequest(query(), tmp_path), ())
    assert found.evidence.govulncheck is None
    assert found.evidence.notes is not None
    assert "memory cap" in found.evidence.notes and "3 GiB" in found.evidence.notes


def test_a_module_no_package_imports_reads_module_level_without_running_the_scan(
    tmp_path: Path,
) -> None:
    write(tmp_path, {"go.mod": "module example.test/sample\n"})
    runner = Runner(SAMPLE)
    runner.GO_GRAPH = b"google.golang.org/grpc\nexample.test/sample\n"
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ()).evidence
    assert found.govulncheck == "module_required_not_observed"
    assert found.observed_level() is DependencyEvidenceLevel.SYMBOL
    assert all(argv[0] != "govulncheck" for argv in runner.argvs), runner.argvs
    notes = found.notes or ""
    assert "no scan run" in notes and "imported by no package" in notes
    assert "unobserved" not in notes and "scope go.mod" in notes


def test_a_go_listing_that_cannot_finish_is_a_gap_never_a_smaller_scan(
    tmp_path: Path,
) -> None:
    runner = Runner(SAMPLE, go_rc=1, go_stderr=b"go: go.mod file not found\n")
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ()).evidence
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "go list did not finish (exit 1)" in notes and "unobserved" in notes
    assert all(argv[0] != "govulncheck" for argv in runner.argvs), runner.argvs


def test_a_failing_listings_stderr_carries_no_control_bytes_into_the_notes(
    tmp_path: Path,
) -> None:
    # a hostile checkout can steer go list's error text; terminal escapes must not land in
    # the recorded evidence
    runner = Runner(SAMPLE, go_rc=1, go_stderr=b"go: \x1b[31mno go.mod file\x1b[0m\r\n\tboom\n")
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ()).evidence
    notes = found.notes or ""
    assert "no go.mod file" in notes and "boom" in notes
    assert "\x1b" not in notes and "\t" not in notes and "\r" not in notes


def test_a_go_listing_that_cannot_run_is_a_gap_never_a_smaller_scan(
    tmp_path: Path,
) -> None:
    class Gone(Runner):
        def run(
            self,
            argv: list[str],
            *,
            check: bool = True,
            cwd: Path | None = None,
            max_output_bytes: int | None = None,
        ) -> ProcessResult:
            if argv[0] == "go" and "env" not in argv:
                raise ServiceError("go list vanished mid-run")
            return super().run(argv, check=check, cwd=cwd)

    runner = Gone(SAMPLE)
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ()).evidence
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "go list did not run" in notes and "unobserved" in notes
    assert all(argv[0] != "govulncheck" for argv in runner.argvs), runner.argvs


def test_go_packages_for_reads_reachability_out_of_the_listings() -> None:
    root = "example.test/main\n"
    graph = (
        "lib.test/vuln/sub\n"
        "example.test/dep lib.test/vuln/sub\n"
        "example.test/main example.test/dep\n"
    )
    # a subpackage of the module counts, deep chains count
    assert go_packages_for(root, graph, "lib.test/vuln") == (["example.test/main"], None)
    empty = go_packages_for("", graph, "lib.test/vuln")
    assert empty == ([], "go list resolved no packages under ./...")
    assert go_packages_for(root, graph, "") == (
        [],
        "the advisory names no module to scope the scan to",
    )
    garbage = go_packages_for(root, '{"config": 1}\n', "lib.test/vuln")
    assert garbage == ([], "go list output is not a package list: '{\"config\":'")


def test_a_listing_that_is_not_a_package_list_is_a_gap(
    tmp_path: Path,
) -> None:
    runner = Runner(SAMPLE)
    runner.GO_ROOTS = b'{"config": "not a path"}\n'
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ()).evidence
    assert found.govulncheck is None
    assert "not a package list" in (found.notes or "")


def test_a_listing_past_its_output_cap_is_a_gap_never_a_decision(
    tmp_path: Path,
) -> None:
    class Overlong(Runner):
        def run(
            self,
            argv: list[str],
            *,
            check: bool = True,
            cwd: Path | None = None,
            max_output_bytes: int | None = None,
        ) -> ProcessResult:
            if argv[0] == "go" and "env" not in argv:
                # a very large tree can write a listing no bounded worker should hold
                raise ProcessOutputLimit(
                    ProcessResult(tuple(argv), -9, b"", b"", 0.1), GO_LIST_MAX_OUTPUT_BYTES
                )
            return super().run(argv, check=check, cwd=cwd)

    runner = Overlong(SAMPLE)
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ()).evidence
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "output cap" in notes and "unobserved" in notes
    assert all(argv[0] != "govulncheck" for argv in runner.argvs), runner.argvs


def test_go_packages_for_finds_the_indirect_importer_in_any_line_order() -> None:
    # the graph comes from a listing whose print order is an undocumented toolchain
    # behaviour: the importer chain must be found however the lines arrive
    root = "example.test/main\n"
    lines = [
        "lib.test/vuln\n",
        "example.test/main example.test/mid\n",
        "example.test/mid lib.test/vuln\n",
    ]
    rotations = [lines, list(reversed(lines)), lines[1:] + lines[:1], lines[2:] + lines[:2]]
    for rotated in rotations:
        assert go_packages_for(root, "".join(rotated), "lib.test/vuln") == (
            ["example.test/main"],
            None,
        ), rotated


@pytest.mark.parametrize(
    ("ecosystem", "name", "files", "imports"),
    [
        (
            Ecosystem.PYPI,
            "django-rest",
            {"app/v.py": "from django_rest import x\n"},
            "imports_found",
        ),
        (Ecosystem.PYPI, "django", {"app/v.py": "import flask\n"}, "imports_not_found"),
        (Ecosystem.NPM, "lodash", {"web/a.ts": "import _ from 'lodash'\n"}, "imports_found"),
        (Ecosystem.NPM, "lodash", {"web/a.js": "const _ = require('lodash')\n"}, "imports_found"),
        (
            Ecosystem.NPM,
            "lodash",
            {"node_modules/x/a.js": "require('lodash')"},
            "imports_not_found",
        ),
        (
            Ecosystem.MAVEN,
            "org.apache.logging.log4j:log4j-core",
            {"src/A.java": "import org.apache.logging.log4j.Logger;\n"},
            "imports_found",
        ),
        (
            Ecosystem.CARGO,
            "serde-json",
            {"src/lib.rs": "use serde_json::Value;\n"},
            "imports_found",
        ),
        (Ecosystem.RUBY, "rack", {"lib/a.rb": "require 'rack'\n"}, "imports_found"),
        (Ecosystem.RPM, "openssl", {"src/tls.c": "#include <openssl/ssl.h>\n"}, "imports_found"),
        (Ecosystem.DEB, "zlib", {"src/z.c": '#include "zlib.h"\n'}, "imports_found"),
        (Ecosystem.APK, "zlib", {"src/z.py": "#include <zlib.h>\n"}, "imports_not_found"),
    ],
)
def test_source_scan_looks_for_imports_where_the_ecosystem_writes_them(
    tmp_path: Path, ecosystem: Ecosystem, name: str, files: dict[str, str], imports: str
) -> None:
    write(tmp_path, files)
    found = SourceScanAnalyzer(FixedClock(AT)).run(
        AnalysisRequest(query(name=name, ecosystem=ecosystem), tmp_path), ()
    )
    assert found.evidence.source_import_scan == imports
    assert found.evidence.symbol_usage_scan is None


def test_symbol_usage_matches_the_bare_callable_name(tmp_path: Path) -> None:
    write(tmp_path, {"web/a.js": "const t = _.template (input)\n"})
    scan = SourceScanAnalyzer(FixedClock(AT))
    used = query(name="lodash", ecosystem=Ecosystem.NPM, symbols=("lodash.template", ""))
    assert scan.run(AnalysisRequest(used, tmp_path), ()).evidence.symbol_usage_scan == (
        "symbols_used"
    )
    unused = query(name="lodash", ecosystem=Ecosystem.NPM, symbols=("Foo#merge",))
    assert scan.run(AnalysisRequest(unused, tmp_path), ()).evidence.symbol_usage_scan == (
        "symbols_not_found"
    )


@pytest.mark.parametrize(
    ("source", "imports", "usage"),
    [
        ("use smallvec::SmallVec;\nfn f(v: &mut SmallVec<[u8; 4]>) { v.insert_many(0, it); }\n",
         "imports_found", "symbols_used"),
        ("fn f() { smallvec::SmallVec::insert_many(&mut v, 0, it); }\n",
         "imports_not_found", "symbols_used"),
        ("use smallvec::SmallVec;\nfn f(v: &mut SmallVec<[u8; 4]>) { v.push(1); }\n",
         "imports_found", "symbols_not_found"),
    ],
)  # fmt: skip
def test_a_rustsec_path_is_matched_by_its_last_segment_and_the_crate_is_the_import(
    tmp_path: Path, source: str, imports: str, usage: str
) -> None:
    write(tmp_path, {"src/main.rs": source})
    rust = query(
        name="smallvec", ecosystem=Ecosystem.CARGO, symbols=("smallvec::SmallVec::insert_many",)
    )
    found = SourceScanAnalyzer(FixedClock(AT)).run(AnalysisRequest(rust, tmp_path), ())
    assert (found.evidence.source_import_scan, found.evidence.symbol_usage_scan) == (
        imports,
        usage,
    )


def test_nuget_has_no_import_scan_only_symbol_usage(tmp_path: Path) -> None:
    write(tmp_path, {"src/A.cs": "JsonConvert.DeserializeObject(x);\n"})
    found = SourceScanAnalyzer(FixedClock(AT)).run(
        AnalysisRequest(
            query(
                name="Newtonsoft.Json", ecosystem=Ecosystem.NUGET, symbols=("DeserializeObject",)
            ),
            tmp_path,
        ),
        (),
    )
    assert (found.evidence.source_import_scan, found.evidence.symbol_usage_scan) == (
        None,
        "symbols_used",
    )


def test_source_files_skip_vendored_trees(tmp_path: Path) -> None:
    write(tmp_path, {"a.go": "", "vendor/b.go": "", "x/.git/c.go": "", "x/node_modules/d.go": ""})
    assert [p.name for p in source_files(tmp_path, (".go",))] == ["a.go"]


@pytest.mark.parametrize(
    ("symbol", "name"),
    [
        ("org.lib.Parser#parse", "parse"),
        ("org.lib.Parser#<init>", "Parser"),
        ("org.lib.Outer$Inner#<init>", "Inner"),
        ("org.lib.Parser#<clinit>", None),
        ("Rack::Utils#[]", None),
        ("Rack::Utils#==", None),
        ("Rack::Utils.escape", "escape"),
        ("Hash#empty?", "empty?"),
        ("Exiv2::Reader::operator()", None),
        ("Exiv2::Reader::~Reader", None),
        ("smallvec::SmallVec::insert_many", "insert_many"),
        ("lib.jquery.$", "$"),
        ("lib.util.$get", "$get"),
        ("Model#save!", "save!"),
        ("Model#valid?", "valid?"),
        ("pkg.mod.λ", "λ"),
        ("pkg.mod.naïve_parse", "naïve_parse"),
        ("Rack::Utils#?", None),
        ("Model#name=", None),
        ("pkg.mod.", None),
    ],
)
def test_call_name_is_how_a_call_to_the_symbol_is_written(symbol: str, name: str | None) -> None:
    assert call_name(symbol) == name


def test_symbols_with_no_call_syntax_are_noted_and_never_searched(tmp_path: Path) -> None:
    write(tmp_path, {"lib/a.rb": "require 'rack'\nx = params[:id]\nputs x == 1\n"})
    rack = query(
        name="rack", ecosystem=Ecosystem.RUBY, symbols=("Rack::Utils#[]", "Rack::Utils#==")
    )
    found = SourceScanAnalyzer(FixedClock(AT)).run(AnalysisRequest(rack, tmp_path), ())
    assert found.evidence.symbol_usage_scan is None
    assert found.note == f"{UNSEARCHED}: Rack::Utils#[], Rack::Utils#=="


@pytest.mark.parametrize(
    ("source", "usage"),
    [
        ("class Parser {\n    public Parser(String s) { }\n}\n", "symbols_not_found"),
        ("class App { Object f() { return new Parser(x); } }\n", "symbols_used"),
        ("class App { Object f() { return new org.lib.Parser(x); } }\n", "symbols_used"),
        ("class App { Object f() { return new Parser<>(x); } }\n", "symbols_used"),
        ("class App { Object f() { return new Parser<Map<K, V>>(x); } }\n", "symbols_used"),
        ("class App { Object f() { return xs.map(Parser::new); } }\n", "symbols_used"),
        ("class App { Object f() { return parser(x); } }\n", "symbols_not_found"),
    ],
)
def test_a_constructor_is_matched_by_its_invocation_never_a_same_named_declaration(
    tmp_path: Path, source: str, usage: str
) -> None:
    write(tmp_path, {"src/App.java": source})
    java = query(name="org.lib:lib", ecosystem=Ecosystem.MAVEN, symbols=("org.lib.Parser#<init>",))
    found = SourceScanAnalyzer(FixedClock(AT)).run(AnalysisRequest(java, tmp_path), ())
    assert found.evidence.symbol_usage_scan == usage


@pytest.mark.parametrize(
    ("symbol", "source"),
    [("pkg.mod.λ", "from lib import λ\nλ(1)\n"), ("lib.$get", "$get(1)\n")],
)
def test_unicode_and_dollar_names_are_searched(tmp_path: Path, symbol: str, source: str) -> None:
    write(tmp_path, {"app/a.py": source, "web/a.js": source})
    for name, ecosystem in (("lib", Ecosystem.PYPI), ("lib", Ecosystem.NPM)):
        scan = query(name=name, ecosystem=ecosystem, symbols=(symbol,))
        found = SourceScanAnalyzer(FixedClock(AT)).run(AnalysisRequest(scan, tmp_path), ())
        assert found.evidence.symbol_usage_scan == "symbols_used", (symbol, ecosystem)
