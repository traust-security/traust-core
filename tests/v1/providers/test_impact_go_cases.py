"""How the Go analysis reads each real govulncheck outcome, pinned over recorded runs so CI
needs no binary; every incomplete case must read degraded, never as a clean not-affected."""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.v1.providers.conftest import write
from traust_core.v1.errors import ServiceError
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
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.impact import GovulncheckAnalyzer
from traust_core.v1.providers.process import ProcessResult, ProcessRunner
from traust_core.v1.providers.tools import ToolRequest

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


def recorded(name: str) -> bytes:
    return (FIXTURES / f"govulncheck-{name}.jsonl").read_bytes()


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
    """Serves one recorded stream for whatever the analyzer runs."""

    def __init__(self, stdout: bytes = b"", returncode: int = 0, stderr: bytes = b"") -> None:
        self.result = (stdout, returncode, stderr)
        self.argv: list[str] = []

    def run(self, argv: list[str], *, check: bool = True) -> ProcessResult:
        self.argv = argv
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
) -> ImpactEvidence:
    runner = Runner(stream, returncode, stderr)
    return analyzer(runner).evidence(looked_for, ToolRequest(workspace=tree)).data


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
    assert found.govulncheck_trace == (
        "example.test/iface.main",
        "google.golang.org/grpc.NewServer",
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
    assert "unobserved" in notes and "guarded by acmetag" in notes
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


def test_a_multi_module_workspace_root_fails_closed_never_clean(tmp_path: Path) -> None:
    stderr = (
        b"govulncheck: no go.mod file\n\n"
        b"govulncheck only works with Go modules. Try navigating to your module directory.\n"
        b"Otherwise, run go mod init to make your project a module.\n"
    )
    with pytest.raises(ServiceError) as raised:
        analyzer(Runner(recorded("workspace-failure"), 1, stderr)).evidence(
            query(), ToolRequest(workspace=tmp_path)
        )
    assert "did not finish" in str(raised.value) and "no go.mod file" in str(raised.value)


def test_a_scan_that_cannot_load_packages_fails_closed(tmp_path: Path) -> None:
    stderr = (
        b"govulncheck: loading packages: \n"
        b"There are errors with the provided package patterns:\n\n"
        b"/sample/main.go:4:2: undefined: undefinedSymbol\n"
    )
    with pytest.raises(ServiceError) as raised:
        analyzer(Runner(recorded("load-failure"), 1, stderr)).evidence(
            query(), ToolRequest(workspace=tmp_path)
        )
    assert "did not finish" in str(raised.value) and "undefinedSymbol" in str(raised.value)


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


@pytest.mark.skipif(shutil.which("govulncheck") is None, reason="govulncheck is not on PATH")
def test_the_real_binarys_output_still_parses_and_a_never_loaded_module_reads_module_level(
    tmp_path: Path,
) -> None:
    write(
        tmp_path,
        {
            "go.mod": "module example.test/probe\n\ngo 1.21\n",
            "main.go": "package main\n\nfunc main() {}\n",
        },
    )
    real = GovulncheckAnalyzer(ProcessRunner(["govulncheck"]), FixedClock(AT))
    found = real.evidence(
        query(identifier="CVE-2099-4242", aliases=()), ToolRequest(workspace=tmp_path)
    )
    assert found.data.govulncheck is ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED
    assert not_degraded(found.data)
