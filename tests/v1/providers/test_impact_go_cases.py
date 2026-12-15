"""How the Go analysis reads each real govulncheck outcome, pinned over recorded runs so CI
needs no binary; every incomplete case must read degraded, never as a clean not-affected."""

from __future__ import annotations

import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from tests.v1.providers.conftest import write
from traust_core.v1.context.config import SHIPPED_EXTERNAL_TOOLS
from traust_core.v1.models.candidate_formats import govulncheck_records
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    ImpactEvidence,
    ImpactManifestScan,
    ImpactQuery,
)
from traust_core.v1.models.vocabulary import (
    DependencyEvidenceLevel,
    Ecosystem,
    ImpactClassification,
    ImpactGovulncheck,
)
from traust_core.v1.providers.analysis import AnalysisRequest
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.impact import GO_GRAPH, GovulncheckAnalyzer
from traust_core.v1.providers.process import ProcessResult, ProcessRunner

FIXTURES = Path(__file__).parents[2] / "fixtures" / "dependencies"
AT = datetime(2026, 12, 11, tzinfo=UTC)
GRPC = "google.golang.org/grpc"
PINNED_IN_RANGE = ImpactEvidence(
    l1_depends_on=True, manifest_scan=ImpactManifestScan.MODULE_PINNED_IN_RANGE
)
CLEAN = (
    ImpactClassification.NOT_OBSERVED,
    ImpactClassification.NOT_IMPORTED,
    ImpactClassification.VERSION_NOT_IN_RANGE,
)


HELPERS = 'package main\n\nimport "google.golang.org/grpc"\n\nfunc h() { _ = grpc.NewServer() }\n'


def recorded(name: str) -> bytes:
    return (FIXTURES / f"govulncheck-{name}.jsonl").read_bytes()


def test_every_recorded_golden_carries_the_declared_scanner_pin() -> None:
    """The recorded goldens are the only scan evidence the analyzer is validated against, so
    each must carry the scanner the tools image installs — the external-tools.yaml pin — or
    the validated stream and the production binary drift apart silently."""
    rows = yaml.safe_load(SHIPPED_EXTERNAL_TOOLS.read_text(encoding="utf-8"))["tools"]
    pin = f"v{next(row['expected'] for row in rows if row['name'] == 'govulncheck')}"
    goldens = sorted(FIXTURES.glob("govulncheck-*.jsonl"))
    assert goldens, "the recorded golden set is gone"
    for golden in goldens:
        config = next(
            (
                record["config"]
                for record in govulncheck_records(golden.read_text(encoding="utf-8"))
                if isinstance(record, dict) and isinstance(record.get("config"), dict)
            ),
            None,
        )
        assert config is not None, f"{golden.name} records no scanner config"
        assert config.get("scanner_version") == pin, (
            f"{golden.name} was recorded with {config.get('scanner_version')}, not the "
            f"declared pin {pin} — re-record it with the pinned scanner"
        )


def query(
    name: str = GRPC,
    identifier: str = "GHSA-m425-mq94-257g",
    aliases: tuple[str, ...] = ("GO-2023-2153",),
) -> ImpactQuery:
    return ImpactQuery(
        advisory=AdvisoryRecord(
            identifier=AdvisoryIdentifier(identifier),
            aliases=tuple(AdvisoryIdentifier(a) for a in aliases),
            source="osv/" + identifier,
        ),
        package=AffectedPackage(ecosystem=Ecosystem.GO, name=name),
    )


class Runner:
    """Serves the recorded stream for the scan, a canned `go env` (the scanned target) and
    the two `go list` listings the scope comes from. The served graph reaches the queried
    module only through `example.test/keeper` — an indirect importer — so every scan the
    tests run reads a fixture that was scoped, never `./...`."""

    GO_ENV = b"linux\narm64\n\n1\n\n"
    GO_ROOTS = b"example.test/imported\n"

    def __init__(
        self,
        stdout: bytes = b"",
        returncode: int = 0,
        stderr: bytes = b"",
        go_env: bytes | None = None,
        *,
        module: str = "google.golang.org/grpc",
        graph: bytes | None = None,
        go_rc: int = 0,
        go_stderr: bytes = b"",
    ) -> None:
        self.result = (stdout, returncode, stderr)
        self.go_env = go_env
        self.module = module
        self.graph = graph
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
                return ProcessResult(tuple(argv), 0, self.go_env or self.GO_ENV, b"", 0.01)
            if "-deps" in argv:
                served = self.graph or (
                    f"{self.module}\n"
                    f"example.test/keeper {self.module}\n"
                    "example.test/imported example.test/keeper\n"
                )
                served = served.encode() if isinstance(served, str) else served
            else:
                served = self.GO_ROOTS
            return ProcessResult(tuple(argv), self.go_rc, served, self.go_stderr, 0.01)
        out, code, err = self.result
        return ProcessResult(tuple(argv), code, out, err, 0.1)


def analyzer(runner: Runner) -> GovulncheckAnalyzer:
    return GovulncheckAnalyzer(runner, FixedClock(AT))  # type: ignore[arg-type]


def analysis(
    looked_for: ImpactQuery,
    stream: bytes,
    tree: Path,
    *,
    returncode: int = 0,
    stderr: bytes = b"",
    commit: str | None = None,
    go_env: bytes | None = None,
) -> ImpactEvidence:
    runner = Runner(stream, returncode, stderr, go_env, module=looked_for.package.name)
    return analyzer(runner).run(AnalysisRequest(looked_for, tree, commit), ()).evidence


def target(goos: str, goarch: str, *, cgo: str = "1", gowork: str = "") -> bytes:
    """The 'go env' lines a scan on that target answers with."""
    return f"{goos}\n{goarch}\n\n{cgo}\n{gowork}\n".encode()


def with_a_pinned_dependence(found: ImpactEvidence) -> ImpactClassification:
    """The verdict the service records when its first tier already pinned the package in
    range: an analysis that observed nothing must never clear that pin."""
    return PINNED_IN_RANGE.model_copy(
        update=found.model_dump(exclude_none=True, exclude={"notes"})
    ).classification(Ecosystem.GO)


def not_degraded(found: ImpactEvidence) -> bool:
    return "unobserved" not in (found.notes or "")


def test_a_required_module_no_package_loads_reads_module_level_not_reachable(
    tmp_path: Path,
) -> None:
    found = analysis(query(), recorded("module-required"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED
    assert found.observed_level() is DependencyEvidenceLevel.SYMBOL
    assert found.classification(Ecosystem.GO) is ImpactClassification.NOT_OBSERVED
    assert not_degraded(found)


def test_a_scan_runs_only_over_the_packages_that_reach_the_module(tmp_path: Path) -> None:
    # the server's graph reaches the module only through an indirect importer, yet the scan
    # pattern names just the root: the root is where any call path starts
    runner = Runner(recorded("sample"))
    found = analyzer(runner).run(AnalysisRequest(query(), tmp_path), ())
    assert found.evidence.govulncheck == ImpactGovulncheck.SYMBOL_REACHABLE
    assert found.evidence.classification(Ecosystem.GO) is ImpactClassification.AFFECTED
    assert runner.argv == ["govulncheck", "-json", "-C", str(tmp_path), "example.test/imported"]
    assert tuple(GO_GRAPH) in runner.argvs


def test_a_module_imported_by_no_package_reads_module_level_without_running_the_scan(
    tmp_path: Path,
) -> None:
    write(tmp_path, {"go.mod": "module example.test/imported\ngo 1.21\n"})
    runner = Runner(recorded("sample"), graph=b"example.test/imported\n")
    found = analyzer(runner).run(AnalysisRequest(query(), tmp_path), ())
    assert found.evidence.govulncheck == ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED
    assert found.evidence.observed_level() is DependencyEvidenceLevel.SYMBOL
    assert found.evidence.classification(Ecosystem.GO) is ImpactClassification.NOT_OBSERVED
    # the scanner never ran: the listing itself answered the question
    assert all(argv[0] != "govulncheck" for argv in runner.argvs), runner.argvs
    assert not_degraded(found.evidence)


def test_an_imported_package_whose_vulnerable_symbols_stay_uncalled_stops_at_package_level(
    tmp_path: Path,
) -> None:
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED
    assert found.observed_level() is DependencyEvidenceLevel.SYMBOL
    assert found.classification(Ecosystem.GO) is ImpactClassification.NOT_OBSERVED
    assert not_degraded(found)


def test_a_called_vulnerable_symbol_reads_symbol_level_affected(tmp_path: Path) -> None:
    found = analysis(query(), recorded("sample"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.SYMBOL_REACHABLE
    assert found.observed_level() is DependencyEvidenceLevel.SYMBOL
    assert found.classification(Ecosystem.GO) is ImpactClassification.AFFECTED
    assert found.govulncheck_trace is not None
    assert not_degraded(found)


def test_a_call_through_an_interface_still_reaches_the_symbol(tmp_path: Path) -> None:
    found = analysis(query(), recorded("interface-call"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.SYMBOL_REACHABLE
    assert found.observed_level() is DependencyEvidenceLevel.SYMBOL
    assert found.classification(Ecosystem.GO) is ImpactClassification.AFFECTED
    # the recorded chain starts at the interface call site in main and ends in the
    # vulnerable transport constructor the Serve call eventually reaches
    assert found.govulncheck_trace is not None
    assert found.govulncheck_trace[0] == "example.test/iface.main"
    assert found.govulncheck_trace[-1] == (
        "google.golang.org/grpc/internal/transport.NewServerTransport"
    )
    assert not_degraded(found)


def test_a_standard_library_advisory_matches_the_scanned_toolchains_stdlib(
    tmp_path: Path,
) -> None:
    toolchain_current = query(name="stdlib", identifier="GO-2026-6599", aliases=("CVE-2026-94448",))
    found = analysis(toolchain_current, recorded("module-required"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED
    assert found.observed_level() is DependencyEvidenceLevel.SYMBOL
    assert found.classification(Ecosystem.GO) is ImpactClassification.NOT_OBSERVED
    assert not_degraded(found)


def test_a_standard_library_advisory_fixed_at_the_scanned_toolchain_reads_unobserved(
    tmp_path: Path,
) -> None:
    toolchain_fixed = query(name="stdlib", identifier="GO-2023-2102", aliases=("CVE-2023-39325",))
    found = analysis(toolchain_fixed, recorded("module-required"), tmp_path)
    assert found.govulncheck is None
    assert "unobserved" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_replaced_module_the_scan_could_not_attribute_reads_unobserved(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "go.mod": (
                "module example.test/replace\n\ngo 1.21\n\n"
                "require google.golang.org/grpc v1.56.2\n\n"
                "replace google.golang.org/grpc => ../grpcsrc\n"
            )
        },
    )
    found = analysis(query(), recorded("replaced"), tmp_path)
    assert found.govulncheck is None
    assert "unobserved" in (found.notes or "") and "replace" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_parenthesized_replace_block_still_reads_unobserved(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "go.mod": (
                "module example.test/replace\n\ngo 1.21\n\n"
                "require google.golang.org/grpc v1.56.2\n\n"
                "replace (\n\tgoogle.golang.org/grpc => ../grpcsrc\n)\n"
            )
        },
    )
    found = analysis(query(), recorded("replaced"), tmp_path)
    assert found.govulncheck is None
    assert "unobserved" in (found.notes or "") and "replace" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_replace_with_a_versioned_left_side_still_reads_unobserved(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "go.mod": (
                "module example.test/replace\n\ngo 1.21\n\n"
                "require google.golang.org/grpc v1.56.2\n\n"
                "replace google.golang.org/grpc v1.56.2 => ../grpcsrc\n"
            )
        },
    )
    found = analysis(query(), recorded("replaced"), tmp_path)
    assert found.govulncheck is None
    assert "unobserved" in (found.notes or "") and "replace" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_an_indented_replace_directive_still_reads_unobserved(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "go.mod": (
                "module example.test/replace\n\ngo 1.21\n\n"
                "require google.golang.org/grpc v1.56.2\n\n"
                "\treplace google.golang.org/grpc => ../grpcsrc\n"
            )
        },
    )
    found = analysis(query(), recorded("replaced"), tmp_path)
    assert found.govulncheck is None
    assert "unobserved" in (found.notes or "") and "replace" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_go_work_replace_still_reads_unobserved(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "go.mod": (
                "module example.test/replace\n\ngo 1.21\n\nrequire google.golang.org/grpc v1.56.2\n"
            ),
            "go.work": ("go 1.21\n\nreplace google.golang.org/grpc => ../grpcsrc\n"),
        },
    )
    found = analysis(query(), recorded("replaced"), tmp_path)
    assert found.govulncheck is None
    assert "unobserved" in (found.notes or "") and "replace" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_replaced_module_reads_unobserved_even_when_the_advisory_is_named(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {"go.mod": ("module example.test/replace\n\ngo 1.21\n\nreplace stdlib => ../stdlibsrc\n")},
    )
    named = query(name="stdlib", identifier="GO-2026-6599", aliases=("CVE-2026-94448",))
    found = analysis(named, recorded("module-required"), tmp_path)
    assert found.govulncheck is None
    assert "unobserved" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_vendored_dependencys_reachable_symbol_still_reaches(tmp_path: Path) -> None:
    found = analysis(query(), recorded("vendored"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.SYMBOL_REACHABLE
    assert found.observed_level() is DependencyEvidenceLevel.SYMBOL
    assert found.classification(Ecosystem.GO) is ImpactClassification.AFFECTED
    assert not_degraded(found)


def test_files_under_vendor_never_read_as_unscanned(tmp_path: Path) -> None:
    write(tmp_path, {"vendor/golang.org/x/a.go": "//go:build acmetag\n\npackage a\nreflect()\n"})
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED
    assert found.needs_manual_trace is None
    assert not_degraded(found)


def test_files_excluded_by_build_tags_read_unobserved_never_clean(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "tagged.go": (
                "//go:build acmetag\n\npackage main\n\n"
                'import (\n\t"net"\n\n\t"google.golang.org/grpc"\n)\n\n'
                "func run() {\n\ts := grpc.NewServer()\n"
                '\tl, _ := net.Listen("tcp", "127.0.0.1:0")\n\t_ = s.Serve(l)\n}\n'
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    assert found.needs_manual_trace is True
    notes = found.notes or ""
    # the degraded reason and the build-config note say the same thing about tags
    assert "unobserved" in notes and "guarded by acmetag" in notes
    assert "build tags none set by the scan" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_legacy_plus_build_constraint_line_still_reads_unobserved(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "tagged.go": (
                "// +build legacytag\n\npackage main\n\n"
                'import (\n\t"net"\n\n\t"google.golang.org/grpc"\n)\n\n'
                "func run() {\n\ts := grpc.NewServer()\n"
                '\tl, _ := net.Listen("tcp", "127.0.0.1:0")\n\t_ = s.Serve(l)\n}\n'
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    assert "guarded by legacytag" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_an_os_arch_suffixed_file_the_target_never_builds_reads_unobserved(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "helper_windows.go": HELPERS,
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    assert "guarded by windows" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_an_os_arch_suffixed_file_matching_the_target_stays_scanned(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "helper_linux_arm64.go": HELPERS,
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED
    assert not_degraded(found)


@pytest.mark.parametrize(
    "garbage",
    [
        b"\n[]\n",
        b'\n"garbage"\n',
        b"\nnull\n",
        b'\n{"SBOM": {"modules": 5}}\n',
        b'\n{"SBOM": {"modules": "grpc"}}\n',
        b'\n{"finding": {"osv": "GO-2023-2153", "trace": 5}}\n',
        b'\n{"finding": {"osv": "GO-2023-2153", "trace": "caller"}}\n',
    ],
)
def test_a_stream_with_non_object_records_fails_closed(garbage: bytes, tmp_path: Path) -> None:
    found = analysis(query(), recorded("imported-only") + garbage, tmp_path)
    assert found.govulncheck is None
    assert "not a scan result" in (found.notes or "")


def test_a_credentialed_database_url_records_only_its_identity(tmp_path: Path) -> None:
    stream = recorded("imported-only").replace(
        b'"db": "https://vuln.go.dev"', b'"db": "https://reader:hunter2@vuln.mirror.test/db"'
    )
    assert b"hunter2" in stream
    found = analysis(query(), stream, tmp_path)
    notes = found.notes or ""
    assert "hunter2" not in notes and "reader:hunter2" not in notes
    assert "db https://vuln.mirror.test/db (snapshot" in notes


def test_a_build_constraint_excluding_the_target_reads_unobserved(
    tmp_path: Path,
) -> None:
    # the calling file is never compiled for linux/arm64: its absence cannot prove the
    # symbol uncalled
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "notbuilt.go": (
                "//go:build !linux\n\npackage main\n\n"
                'import (\n\t"net"\n\n\t"google.golang.org/grpc"\n)\n\n'
                "func init() {\n\ts := grpc.NewServer()\n"
                '\tl, _ := net.Listen("tcp", "127.0.0.1:0")\n\t_ = s.Serve(l)\n}\n'
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "unobserved" in notes and "guarded by !linux" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_unix_constraint_on_a_non_unix_target_reads_unobserved(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "portable.go": (
                "//go:build unix\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func u() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(
        query(), recorded("imported-only"), tmp_path, go_env=target("windows", "amd64")
    )
    assert found.govulncheck is None
    assert "guarded by unix" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_js_or_wasm_constraint_on_linux_reads_unobserved(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "browser.go": (
                "//go:build js && wasm\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func b() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
            "browsers.go": (
                "//go:build js || wasm\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func b2() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "guarded by js && wasm" in notes and "js || wasm" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_cgo_constraint_on_a_cgo_disabled_scan_reads_unobserved(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "native.go": (
                "//go:build cgo\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func n() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(
        query(), recorded("imported-only"), tmp_path, go_env=target("linux", "arm64", cgo="0")
    )
    assert found.govulncheck is None
    assert "guarded by cgo" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_cgo_constraint_on_a_scan_with_cgo_stays_scanned(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "native.go": (
                "//go:build cgo\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func n() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED
    assert not_degraded(found)


def test_a_legacy_negated_target_constraint_reads_unobserved(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "untagged.go": (
                "// +build !linux\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func u() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    assert "guarded by !linux" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_replace_in_the_go_work_the_env_names_outside_the_checkout_reads_unobserved(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "app"
    workspace.mkdir()
    write(
        workspace,
        {
            "go.mod": (
                "module example.test/nested\n\ngo 1.21\n\nrequire google.golang.org/grpc v1.56.2\n"
            ),
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
        },
    )
    go_work = tmp_path / "ws" / "go.work"
    go_work.parent.mkdir()
    go_work.write_text("go 1.21\n\nreplace google.golang.org/grpc => /elsewhere/grpcsrc\n")
    found = analysis(
        query(),
        recorded("replaced"),
        workspace,
        go_env=target("linux", "arm64", gowork=str(go_work)),
    )
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "unobserved" in notes and "replace" in notes and "(go.work)" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_buildable_package_in_a_dot_or_underscore_named_directory_reads_unobserved(
    tmp_path: Path,
) -> None:
    # the reviewer's input shape: ./... never reaches these directories, but a build can
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "_gen/stub.go": (
                "package main\n\n"
                'import (\n\t"net"\n\n\t"google.golang.org/grpc"\n)\n\n'
                "func main() {\n\ts := grpc.NewServer()\n"
                '\tl, _ := net.Listen("tcp", "127.0.0.1:0")\n\t_ = s.Serve(l)\n}\n'
            ),
            ".scratch/tool.go": (
                "package tool\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func run() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "unobserved" in notes and "_gen/" in notes and ".scratch/" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_files_named_with_a_leading_dot_or_underscore_are_never_compiled_so_never_degrade(
    tmp_path: Path,
) -> None:
    # the go tool ignores such files for every target: a call in one cannot reach a
    # built binary, so their constraints prove nothing
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "_never.go": (
                "//go:build acmetag\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func n() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
            ".dotpoint.go": (
                "//go:build acmetag\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func d() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED
    assert found.needs_manual_trace is None
    assert not_degraded(found)


def test_an_indented_or_bom_prefixed_go_build_line_still_binds(tmp_path: Path) -> None:
    # go/build honors a constraint with leading whitespace and strips a UTF-8 BOM first
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "indented.go": (
                "    //go:build acmetag\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func i() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
            "bom.go": (
                "\ufeff//go:build acmetag\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func b() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "unobserved" in notes and "acmetag" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_wasip2_or_big_endian_arch_named_file_the_target_never_builds_reads_unobserved(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "helper_wasip2.go": (
                "package main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func w2() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
            "helper_armbe.go": (
                "package main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func be() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "unobserved" in notes and "wasip2" in notes and "armbe" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_unix_constraint_on_wasip1_reads_unobserved(tmp_path: Path) -> None:
    # go/build's UnixOS does not answer "unix" for wasip1: the file is never compiled here
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "wasiserve.go": (
                "//go:build unix\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func s() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path, go_env=target("wasip1", "wasm"))
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "unobserved" in notes and "guarded by unix" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_legacy_plus_build_line_ors_its_space_separated_options(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "either.go": (
                "// +build linux darwin\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func e() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    on_linux = analysis(query(), recorded("imported-only"), tmp_path)
    assert on_linux.govulncheck == ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED
    assert not_degraded(on_linux)
    on_windows = analysis(
        query(), recorded("imported-only"), tmp_path, go_env=target("windows", "amd64")
    )
    assert on_windows.govulncheck is None
    assert "guarded by linux darwin" in (on_windows.notes or "")
    assert with_a_pinned_dependence(on_windows) not in CLEAN


def test_a_legacy_plus_build_line_ands_its_comma_joined_tags(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "both.go": (
                "// +build linux,windows\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func b() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "unobserved" in notes and "guarded by linux,windows" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_negated_legacy_constraint_on_a_satisfying_target_stays_scanned(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "main.go": 'package main\n\nimport "google.golang.org/grpc"\n',
            "elsewhere.go": (
                "// +build !linux\n\npackage main\n\n"
                'import "google.golang.org/grpc"\n\n'
                "func w() { _ = grpc.NewServer().Serve(nil) }\n"
            ),
        },
    )
    found = analysis(query(), recorded("imported-only"), tmp_path, go_env=target("darwin", "arm64"))
    assert found.govulncheck == ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED
    assert not_degraded(found)


def test_a_scan_over_a_workspace_root_with_no_go_mod_fails_closed_never_clean(
    tmp_path: Path,
) -> None:
    # the listings succeed and the scan fails: the workspace-root case still refuses to
    # read anything out of a stream a stopped run printed — the note names the failure
    stderr = (
        b"govulncheck: no go.mod file\n\n"
        b"govulncheck only works with Go modules. Try navigating to your module directory.\n"
        b"Otherwise, run go mod init to make your project a module.\n"
    )
    found = (
        analyzer(Runner(recorded("workspace-failure"), 1, stderr))
        .run(AnalysisRequest(query(), tmp_path), ())
        .evidence
    )
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "did not finish (exit 1)" in notes and "no go.mod file" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_workspace_root_whose_listing_fails_reads_unobserved_never_clean(
    tmp_path: Path,
) -> None:
    # the same workspace root, failing one step earlier: go list cannot resolve a package
    # tree over it, so the scan never runs and the read carries the gap
    runner = Runner(
        recorded("workspace-failure"),
        1,
        b"govulncheck: no go.mod file\n",
        go_rc=1,
        go_stderr=b"go: go.mod file not found in current directory\n",
    )
    result = analyzer(runner).run(AnalysisRequest(query(), tmp_path), ())
    assert result.evidence.govulncheck is None
    notes = result.evidence.notes or ""
    assert "go list did not finish" in notes and "unobserved" in notes
    assert all(argv[0] != "govulncheck" for argv in runner.argvs), runner.argvs


def test_a_scan_that_cannot_load_packages_fails_closed(tmp_path: Path) -> None:
    stderr = (
        b"govulncheck: loading packages: \n"
        b"There are errors with the provided package patterns:\n\n"
        b"/sample/main.go:4:2: undefined: undefinedSymbol\n"
    )
    found = (
        analyzer(Runner(recorded("load-failure"), 1, stderr))
        .run(AnalysisRequest(query(), tmp_path), ())
        .evidence
    )
    assert found.govulncheck is None
    notes = found.notes or ""
    assert "did not finish (exit 1)" in notes and "undefinedSymbol" in notes
    assert with_a_pinned_dependence(found) not in CLEAN


def test_an_advisory_the_scan_database_doesnt_carry_reads_unobserved(
    tmp_path: Path,
) -> None:
    database_lacks = query(identifier="CVE-2099-4242", aliases=())
    found = analysis(database_lacks, recorded("imported-only"), tmp_path)
    assert found.govulncheck is None
    assert "unobserved" in (found.notes or "") and "CVE-2099-4242" in (found.notes or "")
    assert with_a_pinned_dependence(found) not in CLEAN


def test_a_module_the_scan_never_loaded_still_reads_module_level_unless_the_data_gaps(
    tmp_path: Path,
) -> None:
    """The other side of the missing-data coin: absent findings for a module the graph never
    loads read module level (not reachable), not as a database gap."""
    database_lacks = query(identifier="CVE-2099-4242", aliases=())
    found = analysis(database_lacks, recorded("module-required"), tmp_path)
    assert found.govulncheck == ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED
    assert not_degraded(found)


def test_each_go_analysis_records_its_build_configuration(tmp_path: Path) -> None:
    write(tmp_path, {"go.mod": "module example.test/stub\n"})
    found = analysis(query(), recorded("imported-only"), tmp_path, commit="deadbee0")
    notes = found.notes or ""
    # what scanned, on which toolchain, for which target and tags, against which database
    assert "govulncheck v1.6.0" in notes
    assert "Go go1.26.8 linux/arm64" in notes
    assert "build tags none set by the scan" in notes
    assert "db https://vuln.go.dev (snapshot 2026-12-11T21:51:05Z)" in notes
    # over which module scope, at which commit
    assert "scope go.mod" in notes
    assert "commit deadbee0" in notes


def test_a_multi_module_scope_and_a_go_work_are_named(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "go.work": "go 1.21\n\nuse (\n\t./alpha\n\t./beta\n)\n",
            "alpha/go.mod": "module example.test/alpha\n",
            "beta/go.mod": "module example.test/beta\n",
        },
    )
    found = analysis(query(), recorded("module-required"), tmp_path)
    assert "scope alpha/go.mod, beta/go.mod (go.work)" in (found.notes or "")


@pytest.mark.skipif(shutil.which("govulncheck") is None, reason="govulncheck is not on PATH")
@pytest.mark.skipif(shutil.which("go") is None, reason="go is not on PATH")
def test_the_real_toolchain_scopes_to_the_real_listings_and_a_never_imported_module_skips_the_scan(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "go.mod": "module example.test/probe\n\ngo 1.21\n",
            "main.go": "package main\n\nfunc main() {}\n",
        },
    )
    # both the toolchain and the scanner are allowed: the real `go list` listings decide the
    # scope, and a module no package imports reads module level without any scan at all
    real = GovulncheckAnalyzer(ProcessRunner(["govulncheck", "go"]), FixedClock(AT))
    found = real.run(AnalysisRequest(query(identifier="CVE-2099-4242", aliases=()), tmp_path), ())
    assert found.evidence.govulncheck is ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED
    assert not_degraded(found.evidence)
    notes = found.evidence.notes or ""
    assert "no scan run" in notes and re.search(r"target \S+/\S+", notes)
    assert "scope go.mod" in notes


@pytest.mark.skipif(shutil.which("govulncheck") is None, reason="govulncheck is not on PATH")
def test_the_real_binarys_output_still_parses(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "go.mod": "module example.test/probe\n\ngo 1.21\n",
            "main.go": 'package main\n\nimport "net/http"\n\nfunc main() { _ = http.Get }\n',
        },
    )
    # the scanner really runs over the probe's own module (a module the database cannot
    # carry a finding for), so its stream — config, SBOM — parses, and the database gap
    # reads unobserved rather than clean
    real = GovulncheckAnalyzer(ProcessRunner(["govulncheck", "go"]), FixedClock(AT))
    own = query(name="example.test/probe", identifier="CVE-2099-4242", aliases=())
    found = real.run(AnalysisRequest(own, tmp_path), ())
    notes = found.evidence.notes or ""
    assert "govulncheck v1." in notes
    assert "unobserved" in notes
