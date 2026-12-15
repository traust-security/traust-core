"""The scanners' advisory matches, each read by the module that already reads that output:
copied, never inferred, and a candidate with no installed version is a lead (CVSS plan step 3)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError as PydanticValidationError

from traust_core.v1.errors import ValidationError
from traust_core.v1.models.dependencies import (
    FailureReason,
    ImpactState,
    LeadReason,
    MatchScanner,
    ScannerGap,
)
from traust_core.v1.models.vocabulary import Ecosystem
from traust_core.v1.providers.tools.govulncheck import candidate_matches as from_govulncheck
from traust_core.v1.providers.tools.grype import scanner_matches as from_grype
from traust_core.v1.providers.tools.osv import candidate_matches as from_osv
from traust_core.v1.services.exposure import ExposureService

read_matches = ExposureService.scanner_matches
read_inputs = ExposureService.scanner_inputs


def test_osv_locked_and_sbom_versions_are_matches_floors_and_resolutions_are_leads() -> None:
    doc = {
        "candidates": [
            {
                "osv_id": "GHSA-a",
                "ecosystem": "npm",
                "package": "lodash",
                "found_version": "4.17.20",
                "version_basis": "locked",
            },
            {
                "osv_id": "GO-2023-1",
                "ecosystem": "Go",
                "package": "golang.org/x/net",
                "found_version": "v0.17.0",
                "version_basis": "sbom",
            },
            {
                "osv_id": "PYSEC-1",
                "ecosystem": "PyPI",
                "package": "requests",
                "found_version": "2.0",
                "version_basis": "manifest-floor",
            },
            {
                "osv_id": "GHSA-b",
                "ecosystem": "npm",
                "package": "minimist",
                "found_version": "1.2.0",
                "version_basis": "resolved",
            },
            {"osv_id": "GHSA-c", "ecosystem": "npm", "package": "qs", "found_version": "6.0"},
            {
                "osv_id": "RHSA-2026:0001",
                "ecosystem": "npm",
                "package": "x",
                "found_version": "1.0",
                "version_basis": "locked",
            },
        ]
    }
    matches, leads = from_osv(doc)
    assert [(m.advisory, m.ecosystem, m.module, m.installed_version) for m in matches] == [
        ("GHSA-a", Ecosystem.NPM, "lodash", "4.17.20"),
        ("GO-2023-1", Ecosystem.GO, "golang.org/x/net", "v0.17.0"),
    ]
    assert {m.scanner for m in matches} == {MatchScanner.OSV}
    # a missing basis is not an installed version: a lead, never a guess; the tool's own
    # basis is kept as stated (None when it gave none)
    assert [(lead.advisory, lead.version_basis, lead.reason) for lead in leads] == [
        ("PYSEC-1", "manifest-floor", LeadReason.NO_INSTALLED_VERSION),
        ("GHSA-b", "resolved", LeadReason.NO_INSTALLED_VERSION),
        ("GHSA-c", None, LeadReason.NO_INSTALLED_VERSION),
        ("RHSA-2026:0001", "locked", LeadReason.ADVISORY_ID_UNMODELLED),
    ]


def test_grype_matches_take_the_package_from_the_purl() -> None:
    doc = {
        "matches": [
            {
                "vulnerability": {"id": "GHSA-x"},
                "artifact": {
                    "name": "net",
                    "version": "v0.17.0",
                    "purl": "pkg:golang/golang.org/x/net@v0.17.0",
                },
            },
            {
                "vulnerability": {"id": "CVE-2026-0007"},
                "artifact": {
                    "name": "openssl",
                    "version": "3.0.7-27.el9",
                    "purl": "pkg:rpm/redhat/openssl@3.0.7-27.el9?arch=x86_64",
                },
            },
            {"vulnerability": {"id": "CVE-2026-1"}, "artifact": {"name": "nopurl"}},
            {"vulnerability": {"id": "CVE-2026-2"}, "artifact": {"purl": "pkg:generic/thing@1.0"}},
        ]
    }
    matches, leads = from_grype(doc)
    assert [(m.advisory, m.ecosystem, m.module, m.installed_version) for m in matches] == [
        ("GHSA-x", Ecosystem.GO, "golang.org/x/net", "v0.17.0"),
        ("CVE-2026-0007", Ecosystem.RPM, "openssl", "3.0.7-27.el9"),
    ]
    assert {m.scanner for m in matches} == {MatchScanner.GRYPE}
    # an unreadable package is recorded as a lead, never dropped or guessed (D7)
    assert [(lead.advisory, lead.reason) for lead in leads] == [
        ("CVE-2026-1", LeadReason.PACKAGE_UNIDENTIFIED),
        ("CVE-2026-2", LeadReason.PACKAGE_UNIDENTIFIED),
    ]


def test_govulncheck_candidates_name_the_vulnerable_module() -> None:
    doc = {
        "candidates": [
            {
                "osv_id": "GO-2024-1",
                "module": "golang.org/x/net",
                "found_version": "v0.17.0",
                "reachability": "symbol",
            },
            {"osv_id": "GO-2024-2", "module": "stdlib", "found_version": "v1.21.0"},
            {"osv_id": "GO-2024-3", "module": "", "found_version": "v1"},
        ]
    }
    matches, leads = from_govulncheck(doc)
    assert [(m.advisory, m.module, m.installed_version) for m in matches] == [
        ("GO-2024-1", "golang.org/x/net", "v0.17.0"),
        ("GO-2024-2", "stdlib", "v1.21.0"),
    ]
    assert {m.ecosystem for m in matches} == {Ecosystem.GO}
    # a frame missing its module never disappears: it is a lead
    [lead] = leads
    assert (lead.advisory, lead.reason) == ("GO-2024-3", LeadReason.PACKAGE_UNIDENTIFIED)


def test_read_matches_joins_every_given_output_and_refuses_a_malformed_one() -> None:
    osv = {
        "candidates": [
            {
                "osv_id": "GHSA-a",
                "ecosystem": "npm",
                "package": "lodash",
                "found_version": "4.17.20",
                "version_basis": "locked",
            }
        ]
    }
    grype = {
        "matches": [
            {"vulnerability": {"id": "GHSA-a"}, "artifact": {"purl": "pkg:npm/lodash@4.17.20"}}
        ]
    }
    matches, leads = read_matches(osv=osv, grype=grype)
    assert [m.scanner for m in matches] == [MatchScanner.OSV, MatchScanner.GRYPE]
    assert leads == [] and read_inputs(osv=osv, grype=grype) == (matches, leads, [])
    with pytest.raises(ValidationError, match="not a list"):
        read_matches(grype={"matches": {"oops": 1}})


def test_a_malformed_nested_field_is_a_lead_and_a_non_object_entry_is_refused() -> None:
    matches, leads = from_grype(
        {"matches": [{"vulnerability": ["CVE-2026-3"], "artifact": "pkg:npm/x@1"}]}
    )
    assert matches == []
    [lead] = leads
    assert lead.reason is LeadReason.ADVISORY_ID_UNMODELLED
    with pytest.raises(ValidationError, match="JSON object"):
        read_matches(osv={"candidates": ["GHSA-a"]})


@pytest.mark.parametrize("doc", [{}, {"candidates": None}, {"metadata": {}}])
def test_an_output_without_its_list_is_refused_never_read_as_clean(doc: dict) -> None:
    with pytest.raises(ValidationError, match="no candidates list"):
        read_matches(osv=doc)
    with pytest.raises(ValidationError, match="no matches list"):
        read_matches(grype={k: v for k, v in doc.items() if k != "candidates"})


def failed_osv(key: str, reason: object = "coverage_unknown") -> dict:
    return {
        key: {
            "source": "osv-scanner",
            "status": "failed",
            "failure": {"status": reason, "detail": "no package source (exit 128)"},
        },
        "candidates": [],
    }


GRYPE_MATCH = {
    "matches": [{"vulnerability": {"id": "GHSA-a"}, "artifact": {"purl": "pkg:npm/lodash@4.17.20"}}]
}


@pytest.mark.parametrize("key", ["provenance", "metadata"])
def test_an_osv_run_that_scanned_nothing_is_refused_by_its_reader_and_the_two_value_read(
    key: str,
) -> None:
    with pytest.raises(ValidationError, match=r"did not scan \(failed: coverage_unknown\)"):
        from_osv(failed_osv(key))
    with pytest.raises(ValidationError, match=r"did not scan \(failed: coverage_unknown\)"):
        read_matches(osv=failed_osv(key), grype=GRYPE_MATCH)


@pytest.mark.parametrize("key", ["provenance", "metadata"])
def test_a_failed_osv_run_is_a_coverage_gap_beside_the_other_scanners_matches(key: str) -> None:
    matches, leads, gaps = read_inputs(osv=failed_osv(key), grype=GRYPE_MATCH)
    assert [(m.scanner, m.module) for m in matches] == [(MatchScanner.GRYPE, "lodash")]
    assert leads == []
    assert gaps == [
        ScannerGap(
            scanner=MatchScanner.OSV,
            gap=ImpactState.COVERAGE_UNKNOWN,
            failure=FailureReason.COVERAGE_UNKNOWN,
        )
    ]


def test_a_failed_osv_run_alone_is_its_gap_never_zero_matches() -> None:
    matches, leads, [gap] = read_inputs(osv=failed_osv("metadata", "unreachable"))
    assert matches == [] and leads == []
    assert (gap.gap, gap.failure) == (ImpactState.COVERAGE_UNKNOWN, FailureReason.UNREACHABLE)


@pytest.mark.parametrize("status", ["complete", "degraded"])
def test_an_osv_run_that_scanned_keeps_its_candidates_whatever_its_coverage(status: str) -> None:
    doc = {
        "metadata": {"status": status},
        "candidates": [
            {
                "osv_id": "GHSA-a",
                "ecosystem": "npm",
                "package": "lodash",
                "found_version": "4.17.20",
                "version_basis": "locked",
            }
        ],
    }
    [match], leads = read_matches(osv=doc)
    assert match.module == "lodash" and leads == []
    assert read_inputs(osv=doc) == ([match], [], [])


@pytest.mark.parametrize(
    "reason", ["private-detail-marker", ["private-detail-marker"], {"k": "private-detail-marker"}]
)
def test_an_unrecognised_failure_reason_is_read_as_unknown_without_being_echoed(
    reason: object,
) -> None:
    failed = {"metadata": {"status": "failed", "failure": {"status": reason}}, "candidates": []}
    with pytest.raises(ValidationError, match=r"did not scan \(failed: unknown\)") as raised:
        from_osv(failed)
    assert "private-detail-marker" not in str(raised.value)
    _, _, [gap] = read_inputs(osv=failed)
    assert gap.failure is FailureReason.UNKNOWN
    assert "private-detail-marker" not in gap.model_dump_json()


@pytest.mark.parametrize(
    "verdict", [ImpactState.NOT_IMPORTED, ImpactState.AFFECTED, "undetermined"]
)
def test_a_scanner_gap_carries_only_the_coverage_gap_never_a_verdict(verdict: object) -> None:
    with pytest.raises(PydanticValidationError):
        ScannerGap(scanner=MatchScanner.OSV, gap=verdict, failure=FailureReason.ERROR)
    gap = ScannerGap(scanner=MatchScanner.OSV, failure=FailureReason.ERROR)
    assert gap.model_dump(mode="json")["gap"] == "coverage_unknown"


def _osv(**more: object) -> dict[str, object]:
    stated = {
        "osv_id": "GHSA-a",
        "ecosystem": "npm",
        "package": "example-widget",
        "found_version": "1.0.0",
        "version_basis": "locked",
    }
    return {"candidates": [stated | more]}


@pytest.mark.parametrize("sources", [7, "lockfile", {"path": "package-lock.json"}, None])
def test_an_osv_candidate_states_locations_only_as_a_list_of_paths(sources: object) -> None:
    """`sources` is untyped data: only a list's non-empty strings are locations. A number, a
    string (never split into characters) or an object leaves none, and never stops the read."""
    [match], _ = from_osv(_osv(sources=sources))
    assert match.locations == ()
    [listed], _ = from_osv(_osv(sources=["package-lock.json", 7, "", "package-lock.json"]))
    assert listed.locations == ("package-lock.json",)


@pytest.mark.parametrize(
    "purl",
    [7, "not a purl", "pkg:npm/another-widget@1.0.0", "pkg:pypi/example-widget@1.0.0"],
)
def test_a_scanner_purl_naming_no_package_of_the_match_is_left_out(purl: object) -> None:
    """A purl is carried only when it parses and names the matched package in its ecosystem:
    anything else would be refused by report intake once copied to the dependency block."""
    [match], _ = from_osv(_osv(purl=purl))
    assert match.purl is None
    [named], _ = from_osv(_osv(purl="pkg:npm/Example-Widget@1.0.0"))
    assert named.purl == "pkg:npm/Example-Widget@1.0.0"  # npm names ignore case
