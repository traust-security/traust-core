"""Advisory range rules, ported from traust-engine tests/test_osv_ranges.py and the
version tests of tests/test_run_impact_analysis.py (traust-engine main)."""

from __future__ import annotations

from datetime import UTC, datetime
from itertools import pairwise
from uuid import uuid4

import pydantic
import pytest

from traust_core.v1 import contracts
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.cvss import cvss_base_score
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedDependency,
    AffectedPackage,
    AffectedSpan,
    Dependency,
    ImpactEvidence,
    ImpactInput,
    Version,
    parse_advisory_identifier,
    repo_label,
    version_key,
)
from traust_core.v1.models.findings import (
    DependencyGap,
    FindingContext,
    FindingDependency,
    SubjectRef,
)
from traust_core.v1.models.vocabulary import (
    BelowRangeVerdict,
    Ecosystem,
    ImpactBinaryStringScan,
    ImpactClassification,
    ImpactGovulncheck,
    ImpactManifestScan,
)

GO, NPM, PYPI, MAVEN = Ecosystem.GO, Ecosystem.NPM, Ecosystem.PYPI, Ecosystem.MAVEN


def span(introduced: str, fixed: str | None = None, last: str | None = None) -> AffectedSpan:
    return AffectedSpan(
        introduced=Version(introduced),
        fixed=Version(fixed) if fixed else None,
        last_affected=Version(last) if last else None,
    )


def package(*spans: AffectedSpan, ecosystem: Ecosystem = GO, versions: tuple[str, ...] = ()):
    return AffectedPackage(
        ecosystem=ecosystem,
        name="example-lib",
        spans=spans,
        versions=tuple(Version(v) for v in versions),
    )


TWO_SPANS = package(span("0", "1.5.0"), span("2.0.0", "2.3.0"))


@pytest.mark.parametrize(
    ("version", "ecosystem", "same_as"),
    [
        ("v1.64.1", GO, "1.64.1"),
        ("v1.2.3+incompatible", GO, "1.2.3"),
        ("v1.2.3", NPM, "1.2.3"),
        ("1.2.3.4", NPM, "1.2.3"),
        ("1.0.0.Final", MAVEN, "1"),
        ("5.3.2-RELEASE", MAVEN, "5.3.2"),
        ("1!2.3.4", PYPI, "2.3.4"),
        ("2.3.4+local.7", PYPI, "2.3.4"),
        ("1.2.0", PYPI, "1.2"),
        ("13.0.1", Ecosystem.NUGET, "13.0.1"),
    ],
)
def test_version_key_normalises_per_ecosystem(version: str, ecosystem: Ecosystem, same_as: str):
    assert version_key(version, ecosystem) == version_key(same_as, ecosystem) is not None


@pytest.mark.parametrize("ecosystem", [GO, NPM, MAVEN, PYPI, Ecosystem.RUBY, Ecosystem.CARGO])
@pytest.mark.parametrize("version", ["latest", "", "  "])
def test_unorderable_versions_have_no_key(version: str, ecosystem: Ecosystem) -> None:
    assert version_key(version, ecosystem) is None


@pytest.mark.parametrize("ecosystem", [GO, NPM, PYPI, Ecosystem.RUBY])
def test_a_release_component_past_the_int_digit_limit_is_unorderable(
    ecosystem: Ecosystem,
) -> None:
    # int() refuses >4300-digit strings: such a version reads unorderable, never a crash
    # that would loop the order it was ordered for
    assert version_key("v1." + "0" * 5000 + ".0", ecosystem) is None


@pytest.mark.parametrize(
    ("version", "ecosystem"),
    [("1.2.3-rc." + "9" * 5000, GO), ("1.2.3rc" + "9" * 5000, PYPI)],
)
def test_a_prerelease_segment_past_the_int_digit_limit_is_unorderable(
    version: str, ecosystem: Ecosystem
) -> None:
    # the stage segment's int() refuses >4300-digit strings just as the release's does
    assert version_key(version, ecosystem) is None


@pytest.mark.parametrize(
    ("ecosystem", "ascending"),
    [
        (GO, ["v1.2.3", "v1.2.4-0.20210101000000-abcdef123456", "v1.2.4-rc.1", "v1.2.4"]),
        (NPM, ["2.0.0-alpha", "2.0.0-alpha.1", "2.0.0-alpha.beta", "2.0.0-beta.2"]),
        (NPM, ["2.0.0-beta.2", "2.0.0-beta.11", "2.0.0-rc.1", "2.0.0", "2.0.1-rc.1"]),
        (Ecosystem.CARGO, ["1.0.0-alpha", "1.0.0"]),
        (Ecosystem.NUGET, ["1.0.0-beta.1", "1.0.0"]),
        (PYPI, ["2.0.dev1", "2.0a1.dev1", "2.0a1", "2.0b1", "2.0rc1", "2.0"]),
        (PYPI, ["2.0rc1", "2.0rc1.post1.dev1", "2.0rc1.post1", "2.0"]),
        (PYPI, ["2.0", "2.0.post1.dev1", "2.0.post1", "2.0.1"]),
    ],
)
def test_pre_releases_sort_below_their_release(ecosystem: Ecosystem, ascending: list[str]) -> None:
    keys = [version_key(v, ecosystem) for v in ascending]
    assert all(a < b for a, b in pairwise(keys))  # type: ignore[operator]


@pytest.mark.parametrize(
    ("version", "ecosystem", "same_as"),
    [
        ("2.0-1", PYPI, "2.0.post1"),
        ("2.0r1", PYPI, "2.0.post1"),
        ("2.0.0RC1", PYPI, "2.0rc1"),
        ("1.0.0-RC1", Ecosystem.NUGET, "1.0.0-rc1"),  # NuGet compares pre-release case-blind
    ],
)
def test_spellings_of_one_version_are_equal(
    version: str, ecosystem: Ecosystem, same_as: str
) -> None:
    assert version_key(version, ecosystem) == version_key(same_as, ecosystem)


def test_a_pre_release_of_the_fix_is_still_affected() -> None:
    fixed_in_2 = package(span("0", "2.0.0"), ecosystem=NPM)
    assert fixed_in_2.affects(Version("2.0.0-rc.1")) is True
    assert fixed_in_2.affects(Version("2.0.0")) is False


def test_a_pre_release_fixed_with_its_own_post_release_still_affects_the_pre_release() -> None:
    """A PyPI fix at 2.0rc1.post1 must not treat an installed 2.0rc1 as fixed (its key
    ordered equal before the post segment joined the pre-release's stage)."""
    fixed_at = package(span("0", "2.0rc1.post1"), ecosystem=PYPI)
    assert fixed_at.affects(Version("2.0rc1")) is True
    assert fixed_at.affects(Version("2.0rc1.post1")) is False
    assert fixed_at.affects(Version("2.0rc1.post1.dev1")) is True


def test_semver_pre_release_case_still_orders_outside_nuget() -> None:
    assert version_key("1.0.0-RC1", NPM) < version_key("1.0.0-rc1", NPM)  # type: ignore[operator]


def test_go_needs_three_components_and_orders_numerically() -> None:
    assert version_key("1.64", GO) is None
    assert version_key("v1.10.0", GO) > version_key("1.9.3", GO)  # type: ignore[operator]


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("1.2.0", True),
        ("v1.4.9", True),
        ("1.5.0", False),
        ("1.9.0", False),
        ("2.0.0", True),
        ("2.3.0", False),
        ("latest", None),
    ],
)
def test_affects_every_span(version: str, affected: bool | None) -> None:
    assert TWO_SPANS.affects(Version(version)) is affected


def test_last_affected_is_inclusive() -> None:
    pkg = package(span("1.0.0", last="1.4.0"))
    assert pkg.affects(Version("1.4.0")) is True
    assert pkg.affects(Version("1.4.1")) is False
    assert pkg.affects(Version("0.9.0")) is False


def test_listed_versions_are_affected_even_without_a_span() -> None:
    pkg = package(versions=("1.0.0-custom",))
    assert pkg.affects(Version("1.0.0-custom")) is True
    assert pkg.affects(Version("1.0.0")) is False


def test_an_unorderable_bound_leaves_the_answer_undecided() -> None:
    assert package(span("0", "next")).affects(Version("1.0.0")) is None
    assert package(span("0", "next"), span("1.0.0", "1.2.0")).affects(Version("1.1.0")) is True


@pytest.mark.parametrize(
    ("installed", "fix"), [("1.2.0", "1.5.0"), ("2.1.0", "2.3.0"), ("v2.1.0", "2.3.0")]
)
def test_fix_is_the_one_for_the_installed_span(installed: str, fix: str) -> None:
    assert TWO_SPANS.fixed_in(Version(installed)) == fix


def test_last_affected_only_has_no_fix_and_a_later_span_supplies_one() -> None:
    assert package(span("1.0.0", last="1.4.0")).fixed_in(Version("1.2.0")) is None
    later = package(span("1.0.0", last="1.4.0"), span("2.0.0", "2.3.0"))
    assert later.fixed_in(Version("1.2.0")) == "2.3.0"


def test_a_fix_inside_another_span_is_skipped() -> None:
    pkg = package(span("0", "1.5.0"), span("1.4.0", "1.6.0"))
    assert pkg.fixed_in(Version("1.4.5")) == "1.6.0"


def test_overlapping_spans_take_the_covering_span_fix() -> None:
    pkg = package(span("3.6.5"), span("3.7.0", "3.7.14"))
    assert pkg.fixed_in(Version("3.7.11")) == "3.7.14"
    assert pkg.fixed_in(Version("3.6.6")) is None


def test_open_ended_span_above_every_fix_has_no_fix() -> None:
    assert package(span("0", "1.5.0"), span("3.0.0")).fixed_in(Version("3.1.0")) is None


def test_unorderable_installed_version_keeps_the_first_fix() -> None:
    assert TWO_SPANS.fixed_in(Version("latest")) == "1.5.0"
    assert TWO_SPANS.fixed_in(None) == "1.5.0"
    assert package(span("1.0.0", last="2.0.0")).fixed_in(None) is None


def test_pypi_fixes_follow_release_numbers() -> None:
    pkg = package(span("0", "2.20"), span("2.25.0", "2.32.0"), ecosystem=PYPI)
    assert pkg.fixed_in(Version("2.19.1")) == "2.20"
    assert pkg.fixed_in(Version("2.31.0")) == "2.32.0"


def test_vulnerable_range_states_each_span() -> None:
    pkg = package(span("0", "1.5.0"), span("2.0.0", last="2.2.0"), span("3.0.0"), span("0"))
    assert pkg.vulnerable_range == "<1.5.0 || >=2.0.0 <=2.2.0 || >=3.0.0 || *"
    assert package().vulnerable_range == ""


@pytest.mark.parametrize(
    "good",
    [
        "CVE-2026-1234",
        "GHSA-abcd-efgh-ijkl",
        "MAL-2025-0001",
        "PYSEC-2024-1",
        "GO-2024-1234",
        "RUSTSEC-2021-0001",
        "OSV-2023-1",
    ],
)
def test_advisory_identifiers_of_the_osv_family_parse(good: str) -> None:
    assert parse_advisory_identifier(good) == good


@pytest.mark.parametrize(
    "bad", ["foo; rm -rf", "../etc", "a b", "", "CVE_2026_1", "ghsa-lower", "CVE-2026-1/x"]
)
def test_injection_and_junk_are_not_advisory_identifiers(bad: str) -> None:
    with pytest.raises(ValidationError, match="not an advisory id"):
        parse_advisory_identifier(bad)


G, B, M = ImpactGovulncheck, ImpactBinaryStringScan, ImpactManifestScan
C = ImpactClassification


@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        ({"l1_depends_on": False, "govulncheck": G.SYMBOL_REACHABLE}, C.NOT_IMPORTED),
        ({"l1_version_in_range": False, "govulncheck": G.SYMBOL_REACHABLE}, C.VERSION_NOT_IN_RANGE),
        ({"l1_version_in_range": True, "govulncheck": G.SYMBOL_REACHABLE}, C.AFFECTED),
        ({"l1_version_in_range": True, "feature_pattern_matches": 3}, C.AFFECTED),
        (
            {"govulncheck": G.PACKAGE_IMPORTED_NOT_OBSERVED, "feature_pattern_matches": 3},
            C.LIKELY_AFFECTED,
        ),
        (
            {"govulncheck": G.MODULE_REQUIRED_NOT_OBSERVED, "feature_pattern_matches": 1},
            C.LIKELY_AFFECTED,
        ),
        ({"binary_string_scan": B.PACKAGE_PATH_PRESENT}, C.LIKELY_AFFECTED),
        ({"govulncheck": G.PACKAGE_IMPORTED_NOT_OBSERVED}, C.NOT_OBSERVED),
        ({"binary_string_scan": B.PACKAGE_PATH_ABSENT}, C.NOT_OBSERVED),
        ({"l1_depends_on": True, "l1_version_in_range": True}, C.INCONCLUSIVE),
        ({}, C.INCONCLUSIVE),
        ({"manifest_scan": M.MODULE_PINNED_IN_RANGE}, C.LIKELY_AFFECTED),
        ({"manifest_scan": M.MODULE_PINNED_OUT_OF_RANGE}, C.VERSION_NOT_IN_RANGE),
        (
            {"manifest_scan": M.MODULE_NOT_IN_MANIFESTS, "source_import_scan": "imports_not_found"},
            C.NOT_OBSERVED,
        ),
        (
            {"manifest_scan": M.MODULE_NOT_IN_MANIFESTS, "source_import_scan": "imports_found"},
            C.LIKELY_AFFECTED,
        ),
        ({"binary_linked_library": "linked"}, C.LIKELY_AFFECTED),
        (
            {"binary_linked_library": "not_linked", "source_import_scan": "imports_not_found"},
            C.NOT_OBSERVED,
        ),
        (
            {
                "govulncheck": G.PACKAGE_IMPORTED_NOT_OBSERVED,
                "manifest_scan": M.MODULE_PINNED_IN_RANGE,
            },
            C.NOT_OBSERVED,
        ),
        (
            {"symbol_usage_scan": "symbols_used", "manifest_scan": M.MODULE_NOT_IN_MANIFESTS},
            C.LIKELY_AFFECTED,
        ),
        (
            {
                "symbol_usage_scan": "symbols_used",
                "manifest_scan": M.MODULE_NOT_IN_MANIFESTS,
                "source_import_scan": "imports_not_found",
            },
            C.LIKELY_AFFECTED,
        ),
        ({"sbom_scan": "shipped_in_range", "sbom_shipped_version": "1.0.0"}, C.INCONCLUSIVE),
    ],
)
def test_the_classification_rubric(evidence: dict[str, object], expected: ImpactClassification):
    assert ImpactEvidence.model_validate(evidence).classification() == expected


@pytest.mark.parametrize(
    ("declared", "severity"),
    [
        ("CRITICAL", "critical"),
        ("HIGH", "high"),
        ("MODERATE", "medium"),
        ("LOW", "low"),
        (None, "unrated"),
        ("weird", "unrated"),
    ],
)
def test_severity_is_what_the_source_declares(declared: str | None, severity: str) -> None:
    record = AdvisoryRecord(
        identifier=AdvisoryIdentifier("GO-2023-1"), source="s", declared_severity=declared
    )
    assert record.severity == severity


def impact_input(evidence: ImpactEvidence, **kw: object) -> ImpactInput:
    package = AffectedPackage(
        ecosystem=GO, name="google.golang.org/grpc", spans=(span("0", "1.56.3"),)
    )
    dependency = Dependency(
        id=uuid4(), sbom_id=uuid4(), package_id=uuid4(), version="v1.56.2", direct=True
    )
    return ImpactInput(
        subject=SubjectRef(
            repository_id=uuid4(),
            repository_url="https://forge.example/org/app",
            repository_ref_id=uuid4(),
            sha="a" * 40,
        ),
        findings=FindingContext(),
        prepared_at=datetime(2026, 10, 23, 12, tzinfo=UTC),
        advisory=AdvisoryRecord(
            identifier=AdvisoryIdentifier("GHSA-m425-mq94-257g"),
            affected=(package,),
            source="https://osv.test/v1/vulns/GHSA-m425-mq94-257g",
        ),
        package=package,
        dependencies=(
            AffectedDependency(repository_ref_id=uuid4(), dependency=dependency, vulnerable=True),
        ),
        evidence=evidence,
        **kw,
    )


def test_the_document_is_a_valid_impact_analysis_of_one_commit() -> None:
    evidence = ImpactEvidence(
        l1_depends_on=True, l1_version_in_range=True, govulncheck=G.SYMBOL_REACHABLE
    )
    doc = impact_input(evidence, products=("product-a",)).document("1.2.3-abc1234")
    assert doc.metadata.cve == "GHSA-m425-mq94-257g"
    assert (doc.metadata.vulnerable_range, doc.metadata.fixed_version) == ("<1.56.3", "1.56.3")
    assert doc.metadata.generated_at == "2026-10-23T12:00:00Z"
    assert doc.metadata.tiers_executed == ("L1",)
    assert (doc.summary.affected, doc.summary.inconclusive, doc.summary.version_in_range) == (
        1,
        0,
        1,
    )
    [entry] = doc.repos
    assert (entry.repo, entry.classification, entry.version, entry.direct) == (
        "repo:forge.example/org/app",
        "affected",
        "v1.56.2",
        True,
    )
    assert entry.products == ("product-a",)
    assert entry.evidence.govulncheck == "symbol_reachable"
    assert entry.evidence.sbom_scan is None


def test_an_out_of_range_commit_counts_as_not_in_range() -> None:
    doc = impact_input(ImpactEvidence(l1_depends_on=True, l1_version_in_range=False)).document("1")
    assert (doc.summary.version_not_in_range, doc.summary.version_in_range) == (1, 0)


def test_repo_label_drops_the_scheme() -> None:
    assert repo_label("https://github.com/org/repo") == "repo:github.com/org/repo"


@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        ({"l4_package_imported": False}, C.NOT_OBSERVED),
        ({"l4_package_imported": True}, C.LIKELY_AFFECTED),
        ({"l4_packages_found": ["google.golang.org/grpc"]}, C.INCONCLUSIVE),
        (
            {"l4_package_imported": False, "govulncheck": G.SYMBOL_REACHABLE},
            C.AFFECTED,
        ),
        ({"l4_package_imported": False, "feature_pattern_matches": 1}, C.AFFECTED),
        (
            {"l4_package_imported": False, "binary_string_scan": B.PACKAGE_PATH_PRESENT},
            C.NOT_OBSERVED,
        ),
        (
            {"l4_package_imported": True, "binary_string_scan": B.PACKAGE_PATH_ABSENT},
            C.NOT_OBSERVED,
        ),
        (
            {"l4_package_imported": True, "govulncheck": G.PACKAGE_IMPORTED_NOT_OBSERVED},
            C.NOT_OBSERVED,
        ),
        ({"l4_package_imported": True, "feature_pattern_matches": 0}, C.NOT_OBSERVED),
        (
            {
                "l4_package_imported": True,
                "feature_pattern_matches": 0,
                "binary_string_scan": B.PACKAGE_PATH_PRESENT,
            },
            C.LIKELY_AFFECTED,
        ),
        (
            {"l4_package_imported": False, "symbol_usage_scan": "symbols_used"},
            C.NOT_OBSERVED,
        ),
        (
            {"l4_package_imported": True, "l1_version_in_range": False},
            C.VERSION_NOT_IN_RANGE,
        ),
    ],
)
def test_l4_evidence_keeps_legacy_rubric_precedence(
    evidence: dict[str, object], expected: ImpactClassification
) -> None:
    assert ImpactEvidence.model_validate(evidence).classification() == expected


@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        # An installed dependency loads through other libraries (urllib3 decodes `br`
        # through any installed brotli): no first-party import is not absence.
        ({"l4_package_imported": False}, C.INCONCLUSIVE),
        (
            {"l4_package_imported": False, "manifest_scan": "module_pinned_in_range"},
            C.LIKELY_AFFECTED,
        ),
        (
            {"l4_package_imported": True, "manifest_scan": "module_pinned_out_of_range"},
            C.VERSION_NOT_IN_RANGE,
        ),
        (
            {"l4_package_imported": True, "manifest_scan": "module_not_in_manifests"},
            C.LIKELY_AFFECTED,
        ),
    ],
)
@pytest.mark.parametrize("ecosystem", [PYPI, NPM, MAVEN])
def test_l4_import_absence_demotes_only_in_go(
    evidence: dict[str, object], expected: ImpactClassification, ecosystem: Ecosystem
) -> None:
    assert ImpactEvidence.model_validate(evidence).classification(ecosystem) == expected


def test_a_manifest_ecosystem_document_keeps_its_pin_verdict() -> None:
    evidence = ImpactEvidence(
        l1_depends_on=True,
        l1_version_in_range=True,
        l4_package_imported=False,
        manifest_scan="module_pinned_in_range",
    )
    brotli = AffectedPackage(ecosystem=PYPI, name="brotli", spans=(span("1.0.3", "1.2.1"),))
    prepared = impact_input(evidence)
    doc = prepared.model_copy(update={"package": brotli}).document("1")
    assert doc.repos[0].classification == C.LIKELY_AFFECTED


def test_l4_packages_are_retained_in_the_schema_document() -> None:
    evidence = ImpactEvidence(
        l4_package_imported=True, l4_packages_found=("google.golang.org/grpc",)
    )
    doc = impact_input(evidence).document("1")
    assert doc.repos[0].classification == "likely_affected"
    assert doc.repos[0].evidence.l4_package_imported is True
    assert doc.repos[0].evidence.l4_packages_found == evidence.l4_packages_found


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None),
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", None),
        ("CVSS:3.1/AV:X", None),
        ("CVSS:3.1/garbage", None),
        ("", None),
    ],
)
def test_cvss_v3_base_score(vector: str, score: float | None) -> None:
    assert cvss_base_score(vector) == score


def test_an_advisorys_cvss_score_is_its_highest_v3_vector() -> None:
    def record(*vectors: str) -> AdvisoryRecord:
        return AdvisoryRecord(
            identifier=AdvisoryIdentifier("GHSA-x"), cvss_vectors=vectors, source="t"
        )

    assert (
        record(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        ).cvss_score
        == 9.8
    )
    assert record("CVSS:4.0/AV:N").cvss_score is None
    assert record().cvss_score is None


def test_the_adjudicators_dependency_block_is_the_reports_finding_dependency() -> None:
    from traust_core.v1 import contracts
    from traust_core.v1.models.dependencies import MatchDependency

    block = contracts.schema("report")["$defs"]["finding"]["properties"]["dependency"]
    assert set(MatchDependency.model_fields) <= set(block["properties"])
    assert set(block["required"]) <= set(MatchDependency.model_fields)


def test_a_rows_dependency_block_reads_every_field_the_report_contract_states() -> None:
    """`FindingDependency` forbids extra fields, so a contract field it lacks (#215's `fork`)
    would read a valid row as unreadable in a prepared triage item."""
    from traust_core.v1 import contracts
    from traust_core.v1.models.findings import FindingDependency

    block = contracts.schema("report")["$defs"]["finding"]["properties"]["dependency"]
    assert set(FindingDependency.model_fields) == set(block["properties"])


def _block(**fields: object) -> dict[str, object]:
    return {"advisory": "CVE-2026-0001", "module": "example.com/widget/lib", **fields}


@pytest.mark.parametrize("ecosystem", contracts.enum_values("ecosystem"))
def test_a_dependency_reads_every_contract_ecosystem(ecosystem: str) -> None:
    dependency = FindingDependency.model_validate(_block(ecosystem=ecosystem))
    assert dependency.ecosystem is Ecosystem(ecosystem)
    assert dependency.model_dump(mode="json")["ecosystem"] == ecosystem


@pytest.mark.parametrize("ecosystem", ["golang", "Go", "pip", "crates.io", "", " go"])
def test_a_dependency_refuses_an_ecosystem_outside_the_contract(ecosystem: str) -> None:
    with pytest.raises(pydantic.ValidationError, match="ecosystem"):
        FindingDependency.model_validate(_block(ecosystem=ecosystem))


def test_a_dependency_reads_the_undetermined_gap_and_no_gap() -> None:
    gapped = FindingDependency.model_validate(_block(gap="undetermined"))
    assert gapped.gap is DependencyGap.UNDETERMINED
    assert gapped.gap == BelowRangeVerdict.UNDETERMINED  # the contract's review verdict
    assert gapped.model_dump(mode="json")["gap"] == "undetermined"
    assert FindingDependency.model_validate(_block()).gap is None
    assert FindingDependency.model_validate(_block(gap=None)).gap is None


@pytest.mark.parametrize(
    "gap", ["stale", "coverage_unknown", "UNDETERMINED", "", "applicable", "not_applicable"]
)
def test_a_dependency_refuses_any_other_gap(gap: str) -> None:
    # the report contract's gap admits only `undetermined`, never a settled verdict
    with pytest.raises(pydantic.ValidationError, match="gap"):
        FindingDependency.model_validate(_block(gap=gap))


def test_the_gap_vocabulary_is_the_verdicts_the_report_contract_admits() -> None:
    block = contracts.schema("report")["$defs"]["finding"]["properties"]["dependency"]
    assert [g.value for g in DependencyGap] == block["properties"]["gap"]["enum"]
    assert {g.value for g in DependencyGap} <= set(contracts.enum_values("below-range-verdict"))


def test_a_gap_the_contract_admits_that_is_no_verdict_refuses_to_load(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import copy

    from traust_core.v1.errors import ConfigError
    from traust_core.v1.models import vocabulary

    report = copy.deepcopy(contracts.schema("report"))
    gap = report["$defs"]["finding"]["properties"]["dependency"]["properties"]["gap"]
    gap["enum"] = [*gap["enum"], "partially_applicable"]
    monkeypatch.setattr(
        vocabulary.contracts, "schema", lambda name: report if name == "report" else {}
    )
    with pytest.raises(ConfigError, match="partially_applicable"):
        vocabulary._dependency_gap()


def test_the_gap_vocabulary_lives_beside_the_verdict_and_keeps_its_findings_path() -> None:
    from traust_core.v1.models import findings, vocabulary

    assert findings.DependencyGap is vocabulary.DependencyGap
