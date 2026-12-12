from __future__ import annotations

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
from traust_core.v1.models.vocabulary import Ecosystem
from traust_core.v1.providers.analysis import AnalysisRequest
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.impact import (
    GovulncheckAnalyzer,
    SourceScanAnalyzer,
    govulncheck_reach,
    source_files,
)
from traust_core.v1.providers.process import (
    ProcessMemoryCap,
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
    def __init__(self, stdout: bytes, returncode: int = 0, stderr: bytes = b"") -> None:
        self.result = (stdout, returncode, stderr)
        self.argv: list[str] = []

    def run(self, argv: list[str], *, check: bool = True) -> ProcessResult:
        self.argv = argv
        out, code, err = self.result
        return ProcessResult(tuple(argv), code, out, err, 0.1)


def govulncheck(runner: Runner) -> GovulncheckAnalyzer:
    return GovulncheckAnalyzer(runner, FixedClock(AT))  # type: ignore[arg-type]


def test_a_real_run_finds_the_advisorys_symbol_called_by_alias(tmp_path: Path) -> None:
    runner = Runner(SAMPLE)
    found = govulncheck(runner).run(AnalysisRequest(query(), tmp_path), ())
    assert runner.argv == ["govulncheck", "-json", "-C", str(tmp_path), "./..."]
    assert found.evidence.govulncheck == "symbol_reachable"
    assert found.evidence.govulncheck_trace is not None
    assert found.evidence.govulncheck_trace[0] == "example.test/sample.main"
    assert found.evidence.needs_manual_trace is None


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
CONFIG_RECORD = b'{"config": {"scanner_name": "govulncheck", "scanner_version": "v1.9.0"}}\n'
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
    # must not read as "no reachable symbols".
    config = b'{"config": {"scanner_name": "govulncheck", "scanner_version": "v1.7.0"}}\n'
    stderr = (
        b"govulncheck: Loading packages failed, possibly due to a mismatch between the Go version"
    )
    with pytest.raises(ServiceError, match=r"did not finish \(exit 1\).*Loading packages failed"):
        govulncheck(Runner(config, 1, stderr)).run(AnalysisRequest(query(), tmp_path), ())


def test_an_exit_3_run_with_no_output_is_no_evidence(tmp_path: Path) -> None:
    with pytest.raises(ServiceError, match=r"did not finish \(exit 3\).*boom"):
        govulncheck(Runner(b"", 3, b"boom")).run(AnalysisRequest(query(), tmp_path), ())


def test_an_exit_3_run_with_only_its_config_is_no_evidence(tmp_path: Path) -> None:
    config = b'{"config": {"scanner_name": "govulncheck", "scanner_version": "v1.7.0"}}\n'
    with pytest.raises(ServiceError, match=r"did not finish \(exit 3\)"):
        govulncheck(Runner(config, 3, b"stopped")).run(AnalysisRequest(query(), tmp_path), ())


def test_a_failed_run_raises_and_bad_output_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ServiceError, match=r"did not finish \(exit 1\).*no go\.mod"):
        govulncheck(Runner(b"", 1, b"no go.mod")).run(AnalysisRequest(query(), tmp_path), ())
    with pytest.raises(ValidationError):
        govulncheck(Runner(b"{broken")).run(AnalysisRequest(query(), tmp_path), ())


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

    def run(self, argv: list[str], *, check: bool = True) -> ProcessResult:
        raise ProcessMemoryCap(ProcessResult(tuple(argv), -9, b"", b"", 0.5), self._cap)


def test_a_run_killed_at_the_cap_is_degraded_evidence_not_an_absence(
    tmp_path: Path,
) -> None:
    analyzer = GovulncheckAnalyzer(CappedRunner(3 << 30), FixedClock(AT))  # type: ignore[arg-type]
    found = analyzer.run(AnalysisRequest(query(), tmp_path), ())
    assert found.evidence.govulncheck is None
    assert found.evidence.notes is not None
    assert "memory cap" in found.evidence.notes and "3 GiB" in found.evidence.notes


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
