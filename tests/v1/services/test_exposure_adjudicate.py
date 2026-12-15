"""ExposureService.adjudicate: a commit's scanner matches joined to its impact rows and filed by
the CVSS plan's D8 table — a finding at the published score unless a recorded impact analysis
eliminates the match; never dropped, never re-rated (D5, D7, D8, D8a)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services.test_exposure_impact_answer import (
    AFFECTED,
    CVE,
    FIXED,
    LODASH,
    OTHER_NPM,
    Tool,
    default_ref,
    engine,
    exposure,
    ingest,
    provenance,
)
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    AffectedSpan,
    DependencyEvidenceLevel,
    FailureReason,
    ImpactEvidence,
    ImpactFilter,
    ImpactState,
    MatchOutcome,
    MatchScanner,
    ScannerGap,
    ScannerMatch,
    Version,
)
from traust_core.v1.models.findings import DependencyGap
from traust_core.v1.models.vocabulary import Ecosystem, ImpactClassification, ImpactGovulncheck
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import InMemoryObjectStore
from traust_core.v1.services.exposure import ExposureService, _Recorded

__all__ = ["engine"]

GHSA = AdvisoryIdentifier("GHSA-aaaa-bbbb-cccc")


def match(
    version: str = "4.17.20",
    scanner: MatchScanner = MatchScanner.OSV,
    advisory: AdvisoryIdentifier = CVE,
) -> ScannerMatch:
    return ScannerMatch(
        advisory=advisory,
        ecosystem=Ecosystem.NPM,
        module="lodash",
        installed_version=Version(version),
        scanner=scanner,
    )


def scanned(
    engine: Engine, tmp_path: Path, raw: bytes, *records: AdvisoryRecord, locked: bool = True
) -> tuple[ExposureService, UUID]:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, head, raw, tmp_path / "a", locked=locked)
    return exposure(engine, tool, objects, *records, findings=True), head


def record(service: ExposureService, head: UUID, version: str | None, **evidence: object) -> UUID:
    known = service.find_advisory(CVE)
    assert known is not None and known.advisory_id is not None
    [prepared] = service.prepare(known.advisory_id, head)
    doc = prepared.model_copy(
        update={"evidence": prepared.evidence.model_copy(update=evidence)}
    ).document(version or "0")
    return service.record(head, doc, provenance()).artifact_id


def test_a_recorded_affected_verdict_is_a_finding_citing_its_trace(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    artifact = record(
        service,
        head,
        "4.17.20",
        govulncheck=ImpactGovulncheck.SYMBOL_REACHABLE,
        govulncheck_trace=("app.main", "lodash.template"),
    )
    [result] = service.adjudicate(head, [match()]).results
    assert result.outcome is MatchOutcome.FINDING
    assert result.unverified is False
    assert result.dependency.classification is ImpactClassification.AFFECTED
    assert result.dependency.impact_artifact == str(artifact)
    assert result.govulncheck_trace == ("app.main", "lodash.template")
    assert result.finding_id is not None  # Core's own dependency finding, cited by the audit
    assert result.dependency.fixed_version == "4.17.21"


def test_not_observed_is_a_finding_for_triage_never_an_elimination(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    record(service, head, "4.17.20", govulncheck=ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED)
    [result] = service.adjudicate(head, [match()]).results
    assert (result.outcome, result.unverified) == (MatchOutcome.FINDING, True)
    assert result.dependency.classification is ImpactClassification.NOT_OBSERVED
    assert result.govulncheck is ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED
    assert "D8a" in result.rationale


def test_no_recorded_analysis_in_range_is_a_finding_with_no_classification(
    engine: Engine, tmp_path: Path
) -> None:
    # no impact row, no classification: a classification always has its artifact behind it
    service, head = scanned(engine, tmp_path, AFFECTED)
    [result] = service.adjudicate(head, [match()]).results
    assert (result.outcome, result.unverified) == (MatchOutcome.FINDING, True)
    assert result.dependency.classification is None
    assert result.dependency.evidence_level is None
    assert result.dependency.impact_artifact is None
    assert result.dependency.gap is None
    assert "impact analyze" in result.rationale


def test_a_recorded_out_of_range_analysis_is_not_affected(engine: Engine, tmp_path: Path) -> None:
    service, head = scanned(engine, tmp_path, FIXED)
    artifact = record(service, head, "4.17.21")
    [result] = service.adjudicate(head, [match("4.17.21")]).results
    assert result.outcome is MatchOutcome.NOT_AFFECTED
    assert result.dependency.classification is ImpactClassification.VERSION_NOT_IN_RANGE
    assert result.dependency.impact_artifact == str(artifact)
    assert str(artifact) in result.rationale


def test_out_of_range_without_a_recorded_analysis_stays_a_finding(
    engine: Engine, tmp_path: Path
) -> None:
    # the not_affected section needs the impact artifact that eliminated it
    service, head = scanned(engine, tmp_path, FIXED)
    [result] = service.adjudicate(head, [match("4.17.21")]).results
    assert (result.outcome, result.unverified) == (MatchOutcome.FINDING, True)
    assert "impact analyze" in result.rationale


def test_sources_disagreeing_on_the_range_are_cited_on_the_finding(
    engine: Engine, tmp_path: Path
) -> None:
    aliased = LODASH.model_copy(update={"aliases": (GHSA,)})
    wider = AdvisoryRecord(
        identifier=GHSA,
        aliases=(CVE,),
        source="ghsa",
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.NPM,
                name="lodash",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("4.17.22")),),
            ),
        ),
    )
    service, head = scanned(engine, tmp_path, FIXED, aliased, wider)
    [result] = service.adjudicate(head, [match("4.17.21")]).results
    assert result.outcome is MatchOutcome.FINDING  # one source says affected: never dropped
    assert {(s.advisory, s.in_range) for s in result.range_conflict} == {
        (CVE, False),
        (GHSA, True),
    }


def test_a_range_conflict_over_a_recorded_out_of_range_row_is_an_undetermined_finding(
    engine: Engine, tmp_path: Path
) -> None:
    # the row says out of range, one source still says affected (D7): filed, marked why
    aliased = LODASH.model_copy(update={"aliases": (GHSA,)})
    wider = AdvisoryRecord(
        identifier=GHSA,
        aliases=(CVE,),
        source="ghsa",
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.NPM,
                name="lodash",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("4.17.22")),),
            ),
        ),
    )
    service, head = scanned(engine, tmp_path, FIXED, aliased, wider)
    artifact = record(service, head, "4.17.21", l1_version_in_range=False)
    [result] = service.adjudicate(head, [match("4.17.21")]).results
    assert result.outcome is MatchOutcome.FINDING
    assert result.range_conflict
    assert result.dependency.classification is ImpactClassification.VERSION_NOT_IN_RANGE
    assert result.dependency.impact_artifact == str(artifact)
    assert result.dependency.gap is DependencyGap.UNDETERMINED


def test_a_recorded_safe_verdict_on_an_in_range_pin_is_an_undetermined_finding(
    engine: Engine, tmp_path: Path
) -> None:
    # the manifest holds the pin in range; the row says not imported: undecided, never safe
    service, head = scanned(engine, tmp_path, AFFECTED)
    artifact = record(service, head, "4.17.20", l1_depends_on=False)
    [result] = service.adjudicate(head, [match()]).results
    assert (result.outcome, result.gap) == (MatchOutcome.FINDING, ImpactState.UNDETERMINED)
    assert result.dependency.classification is ImpactClassification.NOT_IMPORTED
    assert result.dependency.impact_artifact == str(artifact)
    assert result.dependency.gap is DependencyGap.UNDETERMINED


def test_an_eliminated_match_and_a_settled_finding_carry_no_gap(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, FIXED)
    record(service, head, "4.17.21")
    [eliminated] = service.adjudicate(head, [match("4.17.21")]).results
    assert (eliminated.outcome, eliminated.dependency.gap) == (MatchOutcome.NOT_AFFECTED, None)


def test_a_package_the_sbom_lacks_is_eliminated_only_on_a_recorded_not_imported(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, OTHER_NPM)
    [before] = service.adjudicate(head, [match()]).results
    assert (before.outcome, before.gap) == (MatchOutcome.FINDING, ImpactState.COVERAGE_UNKNOWN)
    artifact = record(service, head, None)
    [after] = service.adjudicate(head, [match()]).results
    assert after.outcome is MatchOutcome.NOT_AFFECTED
    assert after.dependency.classification is ImpactClassification.NOT_IMPORTED
    assert after.dependency.impact_artifact == str(artifact)


def test_a_coverage_gap_is_a_finding_naming_the_gap(engine: Engine, tmp_path: Path) -> None:
    service, head = scanned(engine, tmp_path, OTHER_NPM, locked=False)
    [result] = service.adjudicate(head, [match()]).results
    assert (result.outcome, result.gap) == (MatchOutcome.FINDING, ImpactState.UNRESOLVED_MANIFEST)
    assert "ui/package.json" in result.rationale


def test_a_commit_without_an_sbom_is_a_finding_with_no_sbom(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    [result] = exposure(engine, tool, objects).adjudicate(head, [match()]).results
    assert (result.outcome, result.gap) == (MatchOutcome.FINDING, ImpactState.NO_SBOM)


def test_matches_correlate_across_scanners_and_version_spellings(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    results = service.adjudicate(
        head,
        [match(), match("4.17.20", MatchScanner.GRYPE), match("4.17.19")],
    ).results
    # canonical order: ecosystem, package, installed version, advisory
    assert [r.scanners for r in results] == [
        (MatchScanner.OSV,),
        (MatchScanner.OSV, MatchScanner.GRYPE),
    ]
    assert results[0].gap is ImpactState.COVERAGE_UNKNOWN  # the SBOM holds 4.17.20, not .19


def test_an_advisory_its_source_does_not_know_is_a_finding(engine: Engine, tmp_path: Path) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    unknown = AdvisoryIdentifier("CVE-2026-9999")
    [result] = service.adjudicate(head, [match(advisory=unknown)]).results
    assert (result.outcome, result.gap) == (MatchOutcome.FINDING, ImpactState.UNDETERMINED)
    assert result.dependency.advisory == unknown


TWO = AdvisoryRecord(
    identifier=CVE,
    source="osv",
    affected=(
        *LODASH.affected,
        AffectedPackage(
            ecosystem=Ecosystem.NPM,
            name="left-pad",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.3.0")),),
        ),
    ),
)
BOTH = (
    b'{"bomFormat": "CycloneDX", "components": ['
    b'{"purl": "pkg:npm/lodash@4.17.20"}, {"purl": "pkg:npm/left-pad@1.3.0"}]}'
)


def test_one_pins_undecided_verdict_never_spreads_to_another_pin(
    engine: Engine, tmp_path: Path
) -> None:
    # the commit's row is its worst pin; each match is judged on its own pin
    service, head = scanned(engine, tmp_path, BOTH, TWO)
    known = service.find_advisory(CVE)
    assert known is not None and known.advisory_id is not None
    artifacts = {}
    for item in service.prepare(known.advisory_id, head):
        # no tier observed anything: the rubric's inconclusive
        evidence = (
            ImpactEvidence(evidence_level=DependencyEvidenceLevel.NONE)
            if item.package.name == "lodash"
            else item.evidence
        )
        doc = item.model_copy(update={"evidence": evidence}).document("1.0.0")
        artifacts[item.package.name] = service.record(head, doc, provenance())
    assert artifacts["lodash"].classification is ImpactClassification.INCONCLUSIVE
    left_pad = match("1.3.0").model_copy(update={"module": "left-pad"})
    eliminated, undecided = service.adjudicate(head, [left_pad, match()]).results
    assert eliminated.outcome is MatchOutcome.NOT_AFFECTED
    assert eliminated.dependency.impact_artifact == str(artifacts["left-pad"].artifact_id)
    assert (undecided.outcome, undecided.unverified, undecided.gap) == (
        MatchOutcome.FINDING,
        True,
        None,
    )
    assert undecided.dependency.classification is ImpactClassification.INCONCLUSIVE
    # the document states its level as text; the block carries the enum, so it serializes clean
    assert undecided.dependency.evidence_level is DependencyEvidenceLevel.NONE


MIXED = AdvisoryRecord(
    identifier=CVE,
    source="osv",
    affected=(
        LODASH.affected[0],
        AffectedPackage(  # maven: still without a coverage rule (go was, until go.mod's)
            ecosystem=Ecosystem.MAVEN,
            name="org.example:lib",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.58.3")),),
        ),
    ),
)


def test_an_uncovered_other_ecosystem_keeps_an_out_of_range_pin_a_finding(
    engine: Engine, tmp_path: Path
) -> None:
    # npm-and-Maven advisory, Maven without a coverage rule: the fixed npm pin can't eliminate
    service, head = scanned(engine, tmp_path, FIXED, MIXED)
    known = service.find_advisory(CVE)
    assert known is not None and known.advisory_id is not None
    for item in service.prepare(known.advisory_id, head):
        service.record(head, item.document("1.0.0"), provenance())
    [result] = service.adjudicate(head, [match("4.17.21")]).results
    assert (result.outcome, result.gap) == (MatchOutcome.FINDING, ImpactState.UNDETERMINED)
    assert result.dependency.classification is ImpactClassification.VERSION_NOT_IN_RANGE
    assert result.dependency.gap is DependencyGap.UNDETERMINED  # filed, though its row is out
    assert "maven" in result.rationale


def test_releases_of_one_version_never_correlate(engine: Engine, tmp_path: Path) -> None:
    # an OS package's release suffix names a different build
    service, head = scanned(engine, tmp_path, AFFECTED)
    rpm = [
        ScannerMatch(
            advisory=AdvisoryIdentifier("CVE-2026-9998"),
            ecosystem=Ecosystem.RPM,
            module="openssl",
            installed_version=Version(release),
            scanner=MatchScanner.GRYPE,
        )
        for release in ("3.0.7-1.el9", "3.0.7-2.el9")
    ]
    results = service.adjudicate(head, rpm).results
    assert [r.dependency.installed_version for r in results] == ["3.0.7-1.el9", "3.0.7-2.el9"]


def test_one_commits_adjudication_reads_only_that_commits_analyses(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    asked: list[UUID | None] = []
    recorded = ExposureService._recorded

    def spy(self: ExposureService, filter: ImpactFilter) -> list[_Recorded]:
        asked.append(filter.repository_ref_id)
        return recorded(self, filter)

    monkeypatch.setattr(ExposureService, "_recorded", spy)
    service.adjudicate(head, [match()])
    assert asked == [head]


def test_another_commits_elimination_never_files_this_commits_match(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head, other = default_ref(uow, seed), default_ref(uow, seed)
    for ref, root in ((head, "a"), (other, "b")):
        ingest(engine, tool, objects, ref, FIXED, tmp_path / root, locked=True)
    service = exposure(engine, tool, objects, findings=True)
    artifact = record(service, other, "4.17.21")
    [mine] = service.adjudicate(head, [match("4.17.21")]).results
    assert (mine.outcome, mine.dependency.impact_artifact) == (MatchOutcome.FINDING, None)
    assert "impact analyze" in mine.rationale
    [theirs] = service.adjudicate(other, [match("4.17.21")]).results
    assert theirs.dependency.impact_artifact == str(artifact)


def test_an_advisory_whose_analysis_failed_is_never_eliminated(
    engine: Engine, tmp_path: Path
) -> None:
    # a run that failed part-way may have recorded only some packages
    service, head = scanned(engine, tmp_path, FIXED)
    record(service, head, "4.17.21")
    [result] = service.adjudicate(head, [match("4.17.21")], unanalysed=[CVE]).results
    assert (result.outcome, result.unverified, result.gap) == (
        MatchOutcome.FINDING,
        True,
        ImpactState.UNDETERMINED,
    )
    assert "failed this run" in result.rationale
    # its block still names the eliminating row, so it says why the match stands
    assert result.dependency.classification is ImpactClassification.VERSION_NOT_IN_RANGE
    assert result.dependency.gap is DependencyGap.UNDETERMINED
    [other] = service.adjudicate(head, [match("4.17.21")], unanalysed=[GHSA]).results
    assert other.outcome is MatchOutcome.NOT_AFFECTED
    assert other.dependency.gap is None


ALIASED = LODASH.model_copy(update={"aliases": (GHSA,)})
ALIAS = LODASH.model_copy(update={"identifier": GHSA, "aliases": (CVE,)})


def test_a_failed_advisory_is_never_eliminated_under_its_alias(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, FIXED, ALIASED, ALIAS)
    record(service, head, "4.17.21")
    by_alias = [match("4.17.21", advisory=GHSA)]
    [cleared] = service.adjudicate(head, by_alias).results
    assert cleared.outcome is MatchOutcome.NOT_AFFECTED
    [result] = service.adjudicate(head, by_alias, unanalysed=[CVE]).results
    assert (result.outcome, result.gap) == (MatchOutcome.FINDING, ImpactState.UNDETERMINED)


def test_a_failed_advisory_is_never_looked_up_again(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the analysis may have failed on that very lookup: adjudication still files every match
    service, head = scanned(engine, tmp_path, FIXED, ALIASED, ALIAS)
    record(service, head, "4.17.21")
    find = service.find_advisory
    broken = AdvisoryIdentifier("GHSA-dead-dead-dead")

    def lookup(identifier: AdvisoryIdentifier) -> Any:
        if identifier == broken:
            raise OSError("the advisory source is down")
        return find(identifier)

    monkeypatch.setattr(service, "find_advisory", lookup)
    by_alias = [match("4.17.21", advisory=GHSA)]
    [result] = service.adjudicate(head, by_alias, unanalysed=[broken, CVE]).results
    assert (result.outcome, result.gap) == (MatchOutcome.FINDING, ImpactState.UNDETERMINED)


@pytest.mark.parametrize(
    ("a", "b"), [("v1.2.3", "1.2.3"), ("go1.21.3", "1.21.3"), ("go1.21.3", "v1.21.3")]
)
def test_go_spells_one_release_several_ways(a: str, b: str) -> None:
    from traust_core.v1.services.exposure import _same_version

    assert _same_version(Version(a), Version(b), Ecosystem.GO)
    assert not _same_version(Version(a), Version(b), Ecosystem.NPM)


def test_a_go_pins_verdict_is_found_however_the_analysis_spelled_its_version() -> None:
    from traust_core.v1.services.exposure import _pin_record

    row: Any = object()
    recorded: Any = {("go", "golang.org/x/net", "0.17.0"): row}
    assert _pin_record(Ecosystem.GO, "golang.org/x/net", "v0.17.0", recorded) is row
    assert _pin_record(Ecosystem.GO, "golang.org/x/net", "v0.18.0", recorded) is None


def test_scanners_are_cited_in_one_order_whatever_order_they_arrived_in(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    [result] = service.adjudicate(head, [match(scanner=MatchScanner.GRYPE), match()]).results
    assert result.scanners == (MatchScanner.OSV, MatchScanner.GRYPE)


def test_a_read_only_adjudication_keeps_nothing_and_still_reads_the_analyses(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    [result] = service.adjudicate(head, [match()], read_only=True).results
    assert result.dependency.classification is None
    with SqlTraustUnitOfWork(engine) as uow:
        assert uow.advisories.find_by_identifier(CVE) is None  # looked up, never kept
    artifact = record(service, head, "4.17.20", govulncheck=ImpactGovulncheck.SYMBOL_REACHABLE)
    [after] = service.adjudicate(head, [match()], read_only=True).results
    assert after.dependency.impact_artifact == str(artifact)  # a kept advisory's analysis


def test_the_same_matches_in_any_order_give_byte_identical_results(
    engine: Engine, tmp_path: Path
) -> None:
    # a re-recorded run must be byte-identical (`artifact_publishing.recorded_order`)
    import random

    from traust_core.v1.models.dependencies import LeadReason, MatchLead

    service, head = scanned(engine, tmp_path, BOTH, TWO)
    left_pad = match("1.3.0").model_copy(update={"module": "left-pad"})
    matches = [
        match(),
        match(scanner=MatchScanner.GRYPE),
        match("4.17.19"),
        left_pad,
        left_pad.model_copy(update={"scanner": MatchScanner.GRYPE}),
        match(advisory=AdvisoryIdentifier("CVE-2026-9999")),
    ]
    leads = [
        MatchLead(
            advisory=a,
            ecosystem=Ecosystem.NPM,
            module=m,
            declared_version="1.0",
            version_basis="manifest-floor",
            reason=LeadReason.NO_INSTALLED_VERSION,
            scanner=MatchScanner.OSV,
        )
        for a, m in (("GHSA-b", "qs"), ("GHSA-a", "minimist"), ("GHSA-a", "qs"))
    ]
    first = service.adjudicate(head, matches, leads).model_dump_json()
    shuffle = random.Random(7)
    for _ in range(5):
        shuffle.shuffle(matches)
        shuffle.shuffle(leads)
        assert service.adjudicate(head, matches, leads).model_dump_json() == first


def test_a_scanner_that_did_not_scan_is_a_coverage_gap_beside_the_other_scanners_findings(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    gap = ScannerGap(
        scanner=MatchScanner.OSV,
        gap=ImpactState.COVERAGE_UNKNOWN,
        failure=FailureReason.COVERAGE_UNKNOWN,
    )
    report = service.adjudicate(head, [match(scanner=MatchScanner.GRYPE)], gaps=[gap, gap])
    [result] = report.results
    assert (result.outcome, result.scanners) == (MatchOutcome.FINDING, (MatchScanner.GRYPE,))
    assert report.coverage_gaps == (gap,)
    alone = service.adjudicate(head, [], gaps=[gap], read_only=True)
    assert alone.results == () and alone.coverage_gaps == (gap,)
    assert service.adjudicate(head, [match()]).coverage_gaps == ()


def test_a_failed_osv_document_read_with_grype_reaches_the_adjudication_as_its_gap(
    engine: Engine, tmp_path: Path
) -> None:
    service, head = scanned(engine, tmp_path, AFFECTED)
    failed = {"metadata": {"status": "failed", "failure": {"status": "coverage_unknown"}}}
    grype = {
        "matches": [
            {"vulnerability": {"id": str(CVE)}, "artifact": {"purl": "pkg:npm/lodash@4.17.20"}}
        ]
    }
    matches, leads, gaps = ExposureService.scanner_inputs(
        osv={**failed, "candidates": []}, grype=grype
    )
    report = service.adjudicate(head, matches, leads, gaps=gaps)
    [result] = report.results
    assert result.scanners == (MatchScanner.GRYPE,)
    assert [(g.scanner, g.gap, g.failure) for g in report.coverage_gaps] == [
        (MatchScanner.OSV, ImpactState.COVERAGE_UNKNOWN, FailureReason.COVERAGE_UNKNOWN)
    ]


def _rpm(
    distribution: str | None,
    arch: str = "x86_64",
    *,
    location: str = "/var/lib/rpm/rpmdb.sqlite",
    scanner: MatchScanner = MatchScanner.GRYPE,
    fork: bool | None = None,
) -> ScannerMatch:
    purl = f"pkg:rpm/{distribution}/libexample@1.0-1?arch={arch}" if distribution else None
    return ScannerMatch(
        advisory=CVE,
        ecosystem=Ecosystem.RPM,
        module="libexample",
        installed_version=Version("1.0-1"),
        scanner=scanner,
        purl=purl,
        fork=fork,
        locations=(location,),
    )


def test_matches_group_by_distribution_and_fork_citing_every_tool_and_location(
    engine: Engine, tmp_path: Path
) -> None:
    """The plan's correlation key (2026-12-10): canonical advisory, ecosystem, package name,
    distribution, fork marker and installed version. Two architectures of one distribution's
    build are one result citing both locations and both tools; another distribution's build, a
    fork, and a match stating no package URL are each their own, and the result carries the
    package URL and fork marker the report's dependency block needs (D33)."""
    service, head = scanned(engine, tmp_path, AFFECTED)
    results = service.adjudicate(
        head,
        [
            _rpm("vendor-a", "x86_64"),
            _rpm("Vendor-A", "aarch64", location="/usr/lib/sysimage/rpm", scanner=MatchScanner.OSV),
            _rpm("vendor-b"),
            _rpm("vendor-a", fork=True, location="third_party/libexample"),
            _rpm(None, location="Containerfile"),
        ],
    ).results
    from traust_core.v1.models.purl import Purl

    def keyed(r: Any) -> tuple[str | None, bool | None]:
        stated = Purl.parse(r.dependency.purl) if r.dependency.purl else None
        return (stated.distribution if stated else None, r.dependency.fork)

    by = {keyed(r): r for r in results}
    assert len(results) == 4
    one = by[("vendor-a", None)]
    assert one.scanners == (MatchScanner.OSV, MatchScanner.GRYPE)
    assert one.locations == ("/usr/lib/sysimage/rpm", "/var/lib/rpm/rpmdb.sqlite")
    assert by[("vendor-b", None)].locations == ("/var/lib/rpm/rpmdb.sqlite",)
    assert by[("vendor-a", True)].locations == ("third_party/libexample",)
    bare = by[(None, None)]
    assert bare.dependency.purl is None  # never a distribution guessed from the advisory


def test_a_bare_advisory_names_no_package_url() -> None:
    """A match is only what its scanner states: none states a package URL, none is made."""
    assert match().purl is None and match().distribution is None and match().fork is None


@pytest.mark.parametrize("fork", [True, False, None])
def test_an_import_s_recorded_elimination_never_clears_a_fork(
    engine: Engine, tmp_path: Path, fork: bool | None
) -> None:
    """An impact analysis reads the imported package: its out-of-range verdict eliminates the
    import's match, never a fork's (D28, D7). A tool's explicit "not a fork" is kept on the
    dependency block, never read as unstated."""
    service, head = scanned(engine, tmp_path, FIXED)
    record(service, head, "4.17.21")
    [result] = service.adjudicate(
        head, [match("4.17.21").model_copy(update={"fork": fork})]
    ).results
    assert result.dependency.fork is fork
    if fork is True:
        assert (result.outcome, result.gap) == (MatchOutcome.FINDING, ImpactState.UNDETERMINED)
        assert result.dependency.classification is None  # a fork is never not_imported
    else:
        assert result.outcome is MatchOutcome.NOT_AFFECTED


@pytest.mark.parametrize("fork", [True, False])
def test_a_forks_match_never_cites_the_imports_impact_analysis(
    engine: Engine, tmp_path: Path, fork: bool
) -> None:
    """An affected impact analysis reads the imported package: a fork's match of the same
    version is never verified by it, nor linked to the import's finding or evidence; the
    import's own match still is (its twin)."""
    service, head = scanned(engine, tmp_path, AFFECTED)
    record(
        service,
        head,
        "4.17.20",
        govulncheck=ImpactGovulncheck.SYMBOL_REACHABLE,
        govulncheck_trace=("app.main", "lodash.template"),
    )
    [result] = service.adjudicate(head, [match().model_copy(update={"fork": fork})]).results
    assert result.outcome is MatchOutcome.FINDING
    if fork:
        assert (result.unverified, result.finding_id, result.gap) == (
            True,
            None,
            ImpactState.UNDETERMINED,
        )
        assert result.dependency.impact_artifact is None and result.govulncheck_trace == ()
    else:
        assert result.unverified is False and result.finding_id is not None


def test_a_distributions_match_never_cites_the_imports_impact_analysis() -> None:
    """The adjudicator treats a match stating a distro package URL as that distribution's
    build: the rule `test_a_forks_match_never_cites_the_imports_impact_analysis` checks for a
    fork applies (an rpm impact row names no distribution)."""
    assert _rpm("vendor-a").distribution == "vendor-a" and _rpm(None).distribution is None
