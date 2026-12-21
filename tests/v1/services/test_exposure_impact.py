"""ExposureService.prepare and record on SQLite and Postgres: the recorded syft sample against the
real grpc advisory, then each piece of evidence and what record files."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed
from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    NotFoundError,
    RepositoryError,
    ServiceError,
    ValidationError,
)
from traust_core.v1.models.artifacts import ImpactAnalysisArtifact
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    AffectedSpan,
    ImpactEvidence,
    ImpactInput,
    ImpactQuery,
    NoManifestSbomError,
    SymbolResolution,
    Version,
    ghsa_names,
)
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.inventory import RepositoryRef
from traust_core.v1.models.observation import ComparisonStatus
from traust_core.v1.models.values import GitSha, HttpsRepoUrl, RepoPath
from traust_core.v1.models.vocabulary import (
    DependencyEvidenceLevel,
    Ecosystem,
    ImpactBinaryStringScan,
    ImpactClassification,
    ImpactGovulncheck,
    ImpactManifestScan,
    ImpactTier,
    SourceType,
)
from traust_core.v1.providers.analysis import AnalysisRequest, StepResult
from traust_core.v1.providers.base import Acquisition, ProviderRegistry, Readiness, Result
from traust_core.v1.providers.changed_functions import ChangedFunctions
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.feeds import FeedProvider, FeedSource
from traust_core.v1.providers.impact import UNSEARCHED, GovulncheckAnalyzer, SourceScanAnalyzer
from traust_core.v1.providers.osv import OSV_NAMES, parse_osv
from traust_core.v1.providers.process import ProcessResult
from traust_core.v1.providers.sources import Commit, CommitFile, SourceError
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import (
    InMemoryObjectStore,
    LocalObjectStore,
    ObjectKey,
    ObjectStore,
)
from traust_core.v1.services.exposure import (
    FILING_RULE,
    IMPACT_ANALYSIS_VERSION,
    MAX_KEPT_NAMES,
    NOT_KEPT,
    REACHED_THROUGH,
    SHARED_FIX,
    UNKNOWN_COVERAGE,
    UNSEARCHABLE,
    ExposureService,
    StoredPackages,
)
from traust_core.v1.services.findings import FindingIntake, IdentityPolicy, TaxonomyPolicy
from traust_core.v1.services.portfolio import PortfolioPolicy, PortfolioService
from traust_core.v1.services.reporting import ReportingService

FIXTURES = Path(__file__).parents[2] / "fixtures" / "dependencies"
AT = datetime(2026, 10, 23, 12, tzinfo=UTC)
GHSA = AdvisoryIdentifier("GHSA-m425-mq94-257g")
GRPC = parse_osv((FIXTURES / "osv-GHSA-m425-mq94-257g.json").read_bytes(), f"osv/{GHSA}")
SAMPLE = (FIXTURES / "syft-sample.cdx.json").read_bytes()


class Lookup:
    name = "osv"

    def __init__(self, *records: AdvisoryRecord) -> None:
        self.records = {r.identifier: r for r in records}

    def record(self, identifier: AdvisoryIdentifier) -> Result[AdvisoryRecord | None]:
        return Result(self.records.get(identifier), Acquisition(provider="osv", acquired_at=AT))

    def related(self, record: AdvisoryRecord) -> Result[tuple[AdvisoryRecord, ...]]:
        names = {record.identifier, *record.aliases}
        related = tuple(
            other
            for other in self.records.values()
            if other != record and names.intersection((other.identifier, *other.aliases))
        )
        return Result(related, Acquisition(provider="osv", acquired_at=AT))


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as eng:
        yield eng


def service(
    engine: Engine,
    *records: AdvisoryRecord,
    analyzers: tuple[object, ...] = (),
    uow: SqlTraustUnitOfWork | None = None,
    objects: ObjectStore | None = None,
) -> ExposureService:
    from tests.v1.services.findings.test_reads import service as finding_service

    uow = uow or SqlTraustUnitOfWork(engine)
    return ExposureService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy(), packages=StoredPackages()),
        feeds=ProviderRegistry[FeedProvider]("feed"),
        objects=objects or InMemoryObjectStore(),
        advisories=Lookup(*(records or (GRPC,))),  # type: ignore[arg-type]
        portfolio=PortfolioService(uow, PortfolioPolicy()),
        clock=FixedClock(AT),
        findings=finding_service(engine),  # Context always wires it: filed verdicts link it
        analyzers=analyzers,  # type: ignore[arg-type]
    )


def refs(engine: Engine, count: int) -> list[RepositoryRef]:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        made = [seed.repository_ref() for _ in range(count)]
        uow.commit()
    return made


def sbom(*components: tuple[str, str]) -> bytes:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": f"pkg:golang/{n}@{v}"} for n, v in components],
        }
    ).encode()


def provenance() -> Provenance:
    return Provenance(run_id=uuid4(), source=SourceType("impact_report"), occurred_at=AT)


def one(prepared: tuple[ImpactInput, ...]) -> ImpactInput:
    """The commit's only package input (these advisories name one package)."""
    [item] = prepared
    return item


def advisory_id(exposure: ExposureService) -> UUID:
    record = exposure.find_advisory(GHSA)
    assert record is not None and record.advisory_id is not None
    return record.advisory_id


def record_counts(engine: Engine) -> dict[str, int]:
    with SqlTraustUnitOfWork(engine) as uow:
        tables = {
            "assessments": uow.assessments.table,
            "artifacts": uow.artifacts.table,
            "findings": uow.findings.table,
            "occurrences": uow.occurrences.table,
            "decisions": uow.decisions.table,
            "finding_labels": uow.finding_labels.table,
            "locations": uow.locations.table,
            "events": uow.events.table,
        }
        return {
            name: uow.connection.execute(sa.select(sa.func.count()).select_from(table)).scalar_one()
            for name, table in tables.items()
        }


@contextmanager
def refuse_impact_occurrence(engine: Engine) -> Iterator[None]:
    with SqlTraustUnitOfWork(engine) as uow:
        formatter = engine.dialect.identifier_preparer.format_table
        assessment, artifact, finding, occurrence = (
            formatter(table)
            for table in (
                uow.assessments.table,
                uow.artifacts.table,
                uow.findings.table,
                uow.occurrences.table,
            )
        )
    earlier_writes = (
        f"EXISTS (SELECT 1 FROM {assessment} a "
        f"JOIN {artifact} art ON art.assessment_id = a.id "
        f"JOIN {finding} f ON f.id = NEW.finding_id "
        "WHERE a.id = NEW.assessment_id AND a.kind = 'impact' "
        "AND art.kind = 'impact-analysis')"
    )
    message = "impact occurrence refused after earlier writes"
    with engine.begin() as connection:
        if engine.dialect.name == "sqlite":
            connection.exec_driver_sql(
                f"CREATE TRIGGER reject_impact_occurrence BEFORE INSERT ON {occurrence} "
                f"FOR EACH ROW WHEN {earlier_writes} "
                f"BEGIN SELECT RAISE(ABORT, '{message}'); END"
            )
        else:
            connection.exec_driver_sql(
                "CREATE FUNCTION traust.reject_impact_occurrence() RETURNS trigger "
                f"LANGUAGE plpgsql AS $$ BEGIN IF {earlier_writes} THEN "
                f"RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = '{message}'; "
                "END IF; RETURN NEW; END; $$"
            )
            connection.exec_driver_sql(
                f"CREATE TRIGGER reject_impact_occurrence BEFORE INSERT ON {occurrence} "
                "FOR EACH ROW EXECUTE FUNCTION traust.reject_impact_occurrence()"
            )
    try:
        yield
    finally:
        with engine.begin() as connection:
            if engine.dialect.name == "sqlite":
                connection.exec_driver_sql("DROP TRIGGER reject_impact_occurrence")
            else:
                connection.exec_driver_sql(f"DROP TRIGGER reject_impact_occurrence ON {occurrence}")
                connection.exec_driver_sql("DROP FUNCTION traust.reject_impact_occurrence()")


def test_the_recorded_sample_against_the_real_grpc_advisory(engine: Engine) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    found = advisory_id(exposure)
    [prepared] = exposure.prepare(found, app.id)
    assert prepared.evidence == ImpactEvidence(
        l1_depends_on=True, l1_version_in_range=True, manifest_version="v1.56.2"
    )
    assert prepared.package.name == "google.golang.org/grpc"
    assert (prepared.subject.repository_ref_id, prepared.prepared_at) == (app.id, AT)
    doc = prepared.document("1.0.0-abc1234")
    assert doc.repos[0].classification == "inconclusive"
    assert doc.metadata.fixed_version == "1.56.3"
    recorded = exposure.record(app.id, doc, provenance())
    assert (recorded.classification, recorded.advisory_id) == ("inconclusive", found)
    assert recorded.finding_id is not None  # an undecided verdict files unverified (CVSS D8)
    assert exposure.record(app.id, doc, provenance()) == recorded
    with SqlTraustUnitOfWork(engine) as uow:
        assessment = uow.assessments.get(recorded.assessment_id)
        # the analysis version core stamps; the harness's stays in the document's metadata
        assert (assessment.kind, assessment.assessor, assessment.assessor_version) == (
            "impact",
            "impact-analysis",
            IMPACT_ANALYSIS_VERSION,
        )
        artifact = uow.artifacts.get(recorded.artifact_id)
        assert (artifact.assessment_id, artifact.kind) == (assessment.id, "impact-analysis")


@pytest.mark.parametrize("strict", [False, True])
def test_impact_without_a_report_repository_validates_and_records(
    engine: Engine, tmp_path: Path, strict: bool
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    doc = one(exposure.prepare(advisory_id(exposure), app.id)).document("1.0.0-abc1234")
    assert "repository" not in json.loads(doc.payload)["metadata"]
    path = tmp_path / "app-impact-analysis.json"
    path.write_bytes(doc.payload)

    (result,) = ReportingService((), None, clock=FixedClock(AT)).validate_reports(
        path, strict=strict
    )

    assert result.passed, result.errors
    assert not any("metadata.repository" in warning for warning in result.warnings)
    recorded = exposure.record(app.id, doc, provenance())
    assert recorded.classification == doc.repos[0].classification
    assert path.read_bytes() == doc.payload


def test_replayed_impact_does_not_log_another_outcome(
    engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    doc = one(exposure.prepare(advisory_id(exposure), app.id)).document("1.0.0-abc1234")
    logger = logging.getLogger("traust_core.v1.services.exposure")
    with caplog.at_level(logging.INFO, logger=logger.name):
        logger.addHandler(caplog.handler)
        try:
            assert exposure.record(app.id, doc, provenance()) == exposure.record(
                app.id, doc, provenance()
            )
        finally:
            logger.removeHandler(caplog.handler)
    events = [
        record
        for record in caplog.records
        if record.name == logger.name and record.getMessage().startswith("impact of advisory ")
    ]
    assert len({id(record) for record in events}) == 1


def test_a_fixed_version_is_not_in_range(engine: Engine) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(sbom(("google.golang.org/grpc", "v1.58.3")), app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id)
    assert prepared.evidence.l1_version_in_range is False
    assert prepared.document("1").repos[0].classification == "version_not_in_range"


def test_images_built_from_the_commit_are_cross_checked(engine: Engine) -> None:
    app, other = refs(engine, 2)
    assert app.id is not None and other.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(sbom(("google.golang.org/grpc", "v1.56.2")), app.id)
    shipped = exposure.ingest_sbom(sbom(("google.golang.org/grpc", "v1.58.0")), other.id)
    clean = exposure.ingest_sbom(sbom(("example.com/other", "v1.0.0")), other.id)
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        seed.image(repository_ref_id=app.id, sbom_id=shipped.id)
        seed.image(repository_ref_id=other.id, sbom_id=clean.id)
        uow.commit()
    found = advisory_id(exposure)
    [on_app] = exposure.prepare(found, app.id)
    assert (on_app.evidence.sbom_scan, on_app.evidence.sbom_shipped_version) == (
        "shipped_in_range",
        "v1.58.0",
    )
    assert on_app.tiers == ("L1", "sbom_cross_check")
    assert one(exposure.prepare(found, other.id)).evidence.sbom_scan == "module_not_in_sbom"


def test_a_document_sbom_lacking_the_package_leaves_it_unknown(engine: Engine) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(sbom(("example.com/other", "v1.0.0")), app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id)
    assert prepared.evidence == ImpactEvidence(l1_depends_on=None, notes=UNKNOWN_COVERAGE)
    assert prepared.document("1").repos[0].classification == "inconclusive"
    assert prepared.package == GRPC.affected[0]


def test_a_commit_reached_through_an_internal_library_says_so(engine: Engine) -> None:
    lib, app = refs(engine, 2)
    assert lib.id is not None and app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(sbom(("google.golang.org/grpc", "v1.56.2")), lib.id)
    exposure.ingest_sbom(sbom(("example.com/lib", "v0.1.0")), app.id)
    with SqlTraustUnitOfWork(engine) as uow:
        library = uow.packages.find("go", "example.com/lib")
        assert library is not None
        uow.packages.update(library.model_copy(update={"source_repository_id": lib.repository_id}))
        uow.commit()
    [prepared] = exposure.prepare(advisory_id(exposure), app.id)
    assert prepared.evidence == ImpactEvidence(l1_depends_on=True, notes=REACHED_THROUGH)
    assert [d.vulnerable for d in prepared.dependencies] == [False]


def test_products_shipping_the_commit_are_named(engine: Engine) -> None:
    [app] = refs(engine, 1)
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        for slug in ("product-b", "product-a"):
            seed.component(seed.release(seed.product(slug=slug)), app)
        uow.commit()
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(sbom(("example.com/other", "v1.0.0")), app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id)
    assert prepared.products == ("product-a", "product-b")


def test_a_commit_with_no_manifest_sbom_is_unknown_not_unimported(engine: Engine) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    with pytest.raises(NoManifestSbomError):
        one(exposure.prepare(advisory_id(exposure), app.id))


def test_an_advisory_naming_no_package_cant_be_prepared(engine: Engine) -> None:
    bare = AdvisoryRecord(identifier=AdvisoryIdentifier("GHSA-2223-cccc-cccc"), source="s")
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine, bare)
    record = exposure.find_advisory(bare.identifier)
    assert record is not None and record.advisory_id is not None
    with pytest.raises(NotFoundError, match="names no package"):
        one(exposure.prepare(record.advisory_id, app.id))


def test_a_cve_asked_first_is_analyzed_through_its_aliases_packages(engine: Engine) -> None:
    cve, go, ghsa = (
        parse_osv((FIXTURES / f"osv-{i}.json").read_bytes(), f"osv/{i}")
        for i in ("CVE-2023-39325", "GO-2023-2102", "GHSA-4374-p667-p6c8")
    )
    [app, fixed] = refs(engine, 2)
    assert app.id is not None and fixed.id is not None
    exposure = service(engine, cve, go, ghsa)
    exposure.ingest_sbom(sbom(("golang.org/x/net", "v0.8.0")), app.id)
    exposure.ingest_sbom(sbom(("golang.org/x/net", "v0.17.0")), fixed.id)
    found = exposure.find_advisory(cve.identifier)
    assert found is not None and found.advisory_id is not None
    assert {r.repository_ref_id for r in exposure.affected(found.advisory_id)} == {app.id, fixed.id}
    # the SBOMs are documents: stdlib, which they don't list, is unknown rather than absent
    by_module = {p.package.name: p for p in exposure.prepare(found.advisory_id, app.id)}
    assert set(by_module) == {"golang.org/x/net", "stdlib"}
    doc = by_module["golang.org/x/net"].document("1")
    assert doc.repos[0].classification == "inconclusive"
    assert doc.metadata.advisory_sources[0] == "osv/CVE-2023-39325"
    assert set(doc.metadata.advisory_sources[1:]) == {ghsa.source, go.source}
    assert by_module["stdlib"].evidence.l1_depends_on is None
    later = exposure.find_advisory(go.identifier)
    assert later is not None and later.advisory_id == found.advisory_id
    out = {p.package.name: p for p in exposure.prepare(found.advisory_id, fixed.id)}
    assert out["golang.org/x/net"].document("1").repos[0].classification == "version_not_in_range"


def affected_doc(prepared: ImpactInput) -> ImpactAnalysisArtifact:
    evidence = prepared.evidence.model_copy(
        update={"govulncheck": ImpactGovulncheck.SYMBOL_REACHABLE}
    )
    return prepared.model_copy(update={"evidence": evidence}).document("1.0.0")


def test_an_affected_commit_gets_one_dependency_finding(engine: Engine) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    found = advisory_id(exposure)
    doc = affected_doc(one(exposure.prepare(found, app.id)))
    recorded = exposure.record(app.id, doc, provenance())
    assert recorded.finding_id is not None
    assert exposure.record(app.id, doc, provenance()).finding_id == recorded.finding_id
    with SqlTraustUnitOfWork(engine) as uow:
        finding = uow.findings.get(recorded.finding_id)
        assert (finding.advisory_id, finding.advisory_match, finding.fingerprint_algo) == (
            found,
            "confirmed",
            "exposure-v1",
        )
        assert finding.title.startswith("GHSA-m425-mq94-257g in google.golang.org/grpc")
        [occurrence] = uow.occurrences.list_for_finding(recorded.finding_id)
        assert (occurrence.assessment_id, occurrence.severity) == (recorded.assessment_id, "high")
        labels = [(fl.taxonomy, fl.label) for fl in uow.finding_labels.list_for_finding(finding.id)]
        assert labels == [("category", "supply-chain")]


def test_record_refuses_a_document_for_another_commit_or_advisory(engine: Engine) -> None:
    app, other = refs(engine, 2)
    assert app.id is not None and other.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    doc = one(exposure.prepare(advisory_id(exposure), app.id)).document("1")
    with pytest.raises(ValidationError, match="not https://"):
        exposure.record(other.id, doc, provenance())
    with pytest.raises(NotFoundError, match="unknown to its source"):
        service(
            engine, AdvisoryRecord(identifier=AdvisoryIdentifier("CVE-2099-1"), source="s")
        ).record(app.id, doc, provenance())
    two = json.loads(doc.payload)
    two["repos"].append(two["repos"][0])
    with pytest.raises(ValidationError, match="covers 2 commits"):
        exposure.record(app.id, ImpactAnalysisArtifact.from_document(two), provenance())
    with SqlTraustUnitOfWork(engine) as uow:
        assert [a for a in uow.assessments.list_for_ref(other.id) if a.kind == "impact"] == []


@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        (ImpactEvidence(l1_depends_on=False), "not_imported"),
        (ImpactEvidence(l1_version_in_range=False), "version_not_in_range"),
        (
            ImpactEvidence(govulncheck=ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED),
            "not_observed",
        ),
        (ImpactEvidence(), "inconclusive"),
        (
            ImpactEvidence(manifest_scan=ImpactManifestScan.MODULE_PINNED_IN_RANGE),
            "likely_affected",
        ),
        (ImpactEvidence(govulncheck=ImpactGovulncheck.SYMBOL_REACHABLE), "affected"),
    ],
)
def test_record_refuses_promotions_and_demotions_without_partial_state(
    engine: Engine, evidence: ImpactEvidence, expected: str
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id)
    original = prepared.model_copy(update={"evidence": evidence}).document("1.0.0")
    assert original.repos[0].classification == expected
    before = record_counts(engine)

    for claimed in (
        "not_imported",
        "version_not_in_range",
        "not_observed",
        "inconclusive",
        "likely_affected",
        "affected",
    ):
        if claimed == expected:
            continue
        document = json.loads(original.payload)
        document["repos"][0]["classification"] = claimed
        document["summary"][expected] = 0
        document["summary"][claimed] = 1
        document["summary"]["version_in_range"] = int(
            claimed not in ("not_imported", "version_not_in_range")
        )
        contradiction = ImpactAnalysisArtifact.from_document(document)
        with pytest.raises(ValidationError, match="contradicts evidence"):
            exposure.record(app.id, contradiction, provenance())
        assert record_counts(engine) == before


def test_a_late_occurrence_database_refusal_rolls_back_and_can_be_retried(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    objects = LocalObjectStore(tmp_path / "objects")
    exposure = service(engine, objects=objects)
    exposure.ingest_sbom(SAMPLE, app.id)
    found = advisory_id(exposure)
    doc = affected_doc(one(exposure.prepare(found, app.id)))
    reported = provenance().model_copy(update={"occurred_at": AT - timedelta(days=2)})
    before = record_counts(engine)

    with refuse_impact_occurrence(engine):
        with pytest.raises(
            RepositoryError, match="SqlOccurrenceRepository: constraint violation"
        ) as refused:
            exposure.record(app.id, doc, reported)
        assert isinstance(refused.value.__cause__, sa.exc.IntegrityError)
        assert "impact occurrence refused after earlier writes" not in str(refused.value)
        assert record_counts(engine) == before

    recorded = exposure.record(app.id, doc, reported)
    assert recorded.classification == "affected"
    assert recorded.finding_id is not None
    after = record_counts(engine)
    assert after == before | {
        "assessments": before["assessments"] + 1,
        "artifacts": before["artifacts"] + 1,
        "findings": before["findings"] + 1,
        "occurrences": before["occurrences"] + 1,
        "finding_labels": before["finding_labels"] + 1,
    }
    with SqlTraustUnitOfWork(engine) as uow:
        assessment = uow.assessments.get(recorded.assessment_id)
        assert (assessment.repository_ref_id, assessment.occurred_at) == (
            app.id,
            reported.occurred_at,
        )
        artifact = uow.artifacts.get(recorded.artifact_id)
        assert artifact.assessment_id == recorded.assessment_id
        assert artifact.digest == sha256_hex(doc.payload)
        stored = LocalObjectStore(tmp_path / "objects")
        assert stored.get(stored.stat(ObjectKey.parse(artifact.uri))) == doc.payload
        finding = uow.findings.get(recorded.finding_id)
        assert (finding.repository_id, finding.advisory_id, finding.kind) == (
            app.repository_id,
            found,
            None,
        )
        [occurrence] = uow.occurrences.list_for_finding(recorded.finding_id)
        assert (occurrence.assessment_id, occurrence.severity) == (
            recorded.assessment_id,
            GRPC.severity,
        )
        assert uow.decisions.list_for_finding(recorded.finding_id) == []
    assert exposure.record(app.id, doc, provenance()) == recorded
    assert record_counts(engine) == after


def test_nested_intake_cannot_commit_an_uncommitted_caller_transaction(engine: Engine) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    shared = SqlTraustUnitOfWork(engine)
    exposure = service(engine, uow=shared)
    exposure.ingest_sbom(SAMPLE, app.id)
    doc = affected_doc(one(exposure.prepare(advisory_id(exposure), app.id)))
    before = record_counts(engine)

    with shared as outer:
        recorded = exposure.record(app.id, doc, provenance())
        assert recorded.classification == "affected"
        assert recorded.finding_id is not None
        assert outer.assessments.get(recorded.assessment_id).repository_ref_id == app.id
        assert outer.artifacts.get(recorded.artifact_id).assessment_id == recorded.assessment_id
        assert outer.findings.get(recorded.finding_id).repository_id == app.repository_id
        [occurrence] = outer.occurrences.list_for_finding(recorded.finding_id)
        assert occurrence.assessment_id == recorded.assessment_id
        assert outer.decisions.list_for_finding(recorded.finding_id) == []
        assert record_counts(engine) == before

    assert record_counts(engine) == before
    with SqlTraustUnitOfWork(engine) as independent:
        with pytest.raises(NotFoundError):
            independent.assessments.get(recorded.assessment_id)
        with pytest.raises(NotFoundError):
            independent.artifacts.get(recorded.artifact_id)
        with pytest.raises(NotFoundError):
            independent.findings.get(recorded.finding_id)


@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        (
            ImpactEvidence(l4_package_imported=False, l4_packages_found=()),
            "not_observed",
        ),
        (
            ImpactEvidence(
                l4_package_imported=True,
                l4_packages_found=("google.golang.org/grpc",),
            ),
            "likely_affected",
        ),
        (
            ImpactEvidence(
                l1_depends_on=False,
                l4_package_imported=True,
                l4_packages_found=("google.golang.org/grpc",),
                govulncheck=ImpactGovulncheck.SYMBOL_REACHABLE,
            ),
            "not_imported",
        ),
        (
            ImpactEvidence(
                l1_version_in_range=False,
                l4_package_imported=True,
                l4_packages_found=("google.golang.org/grpc",),
                govulncheck=ImpactGovulncheck.SYMBOL_REACHABLE,
            ),
            "version_not_in_range",
        ),
        (
            ImpactEvidence(
                l4_package_imported=False,
                l4_packages_found=(),
                govulncheck=ImpactGovulncheck.SYMBOL_REACHABLE,
            ),
            "affected",
        ),
        (
            ImpactEvidence(
                l4_package_imported=False,
                l4_packages_found=(),
                feature_pattern_matches=2,
            ),
            "affected",
        ),
        (
            ImpactEvidence(
                l4_package_imported=False,
                l4_packages_found=(),
                govulncheck=ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED,
                feature_pattern_matches=2,
            ),
            "likely_affected",
        ),
        (
            ImpactEvidence(
                l4_package_imported=True,
                l4_packages_found=("google.golang.org/grpc",),
                govulncheck=ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED,
            ),
            "not_observed",
        ),
        (
            ImpactEvidence(
                l4_package_imported=True,
                l4_packages_found=("google.golang.org/grpc",),
                binary_string_scan=ImpactBinaryStringScan.PACKAGE_PATH_ABSENT,
            ),
            "not_observed",
        ),
        (
            ImpactEvidence(
                l4_package_imported=False,
                l4_packages_found=(),
                binary_string_scan=ImpactBinaryStringScan.PACKAGE_PATH_PRESENT,
            ),
            "not_observed",
        ),
        (
            ImpactEvidence(
                l4_package_imported=True,
                l4_packages_found=("google.golang.org/grpc",),
                feature_pattern_matches=0,
                binary_string_scan=ImpactBinaryStringScan.PACKAGE_PATH_PRESENT,
            ),
            "likely_affected",
        ),
        (
            ImpactEvidence(
                l4_package_imported=True,
                l4_packages_found=("google.golang.org/grpc",),
                feature_pattern_matches=0,
                manifest_scan=ImpactManifestScan.MODULE_PINNED_IN_RANGE,
            ),
            "not_observed",
        ),
    ],
)
def test_record_retains_supported_l4_evidence_and_legacy_precedence(
    engine: Engine, tmp_path: Path, evidence: ImpactEvidence, expected: str
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    objects = LocalObjectStore(tmp_path / "objects")
    exposure = service(engine, objects=objects)
    exposure.ingest_sbom(SAMPLE, app.id)
    found = advisory_id(exposure)
    [prepared] = exposure.prepare(found, app.id)
    doc = prepared.model_copy(update={"evidence": evidence}).document("1.0.0-l4")
    assert doc.repos[0].classification == expected
    assert doc.repos[0].evidence.l4_package_imported is evidence.l4_package_imported
    assert doc.repos[0].evidence.l4_packages_found == evidence.l4_packages_found
    before = record_counts(engine)
    reported = provenance()

    recorded = exposure.record(app.id, doc, reported)
    assert recorded.classification == expected
    # the filing rule (CVSS D8): every verdict but an elimination files a finding
    filed = int(FILING_RULE[ImpactClassification(expected)] is not None)
    assert record_counts(engine) == before | {
        "assessments": before["assessments"] + 1,
        "artifacts": before["artifacts"] + 1,
        "findings": before["findings"] + filed,
        "occurrences": before["occurrences"] + filed,
        "finding_labels": before["finding_labels"] + filed,
    }
    with SqlTraustUnitOfWork(engine) as uow:
        assessment = uow.assessments.get(recorded.assessment_id)
        assert (assessment.assessor_version, assessment.occurred_at) == (
            IMPACT_ANALYSIS_VERSION,
            reported.occurred_at,
        )
        artifact = uow.artifacts.get(recorded.artifact_id)
        assert artifact.assessment_id == assessment.id
        assert artifact.digest == sha256_hex(doc.payload)
        persisted = LocalObjectStore(tmp_path / "objects")
        stored = persisted.stat(ObjectKey.parse(artifact.uri))
        payload = persisted.get(stored)
        assert payload == doc.payload
        saved = ImpactAnalysisArtifact.parse(payload)
        assert saved.repos[0].evidence.l4_package_imported is evidence.l4_package_imported
        assert saved.repos[0].evidence.l4_packages_found == evidence.l4_packages_found
        assert json.loads(payload)["repos"][0]["evidence"] == evidence.model_dump(
            mode="json", exclude_none=True
        )
        if FILING_RULE[ImpactClassification(expected)] is not None:
            # every verdict but an elimination files its finding (confirmed | probable)
            assert recorded.finding_id is not None
            finding = uow.findings.get(recorded.finding_id)
            assert (finding.advisory_id, finding.kind) == (found, None)
            [occurrence] = uow.occurrences.list_for_finding(recorded.finding_id)
            assert (occurrence.assessment_id, occurrence.severity) == (
                assessment.id,
                GRPC.severity,
            )
            assert uow.decisions.list_for_finding(recorded.finding_id) == []
        else:
            assert recorded.finding_id is None
            assert uow.occurrences.list_for_assessment(recorded.assessment_id) == []


class Analyzer:
    """A step double: reports `found` for Go, and records each checkout it looked at."""

    name = "govulncheck"
    tier = ImpactTier.GOVULNCHECK
    ecosystems = frozenset({Ecosystem.GO})
    level = DependencyEvidenceLevel.SYMBOL
    cost = 1

    def __init__(self, found: ImpactEvidence, available: bool = True) -> None:
        self.found, self.available, self.seen = found, available, []

    def ready(self) -> Readiness:
        return Readiness(ready=self.available, detail="" if self.available else "not on PATH")

    def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult:
        self.seen.append(request.checkout)
        return StepResult(
            evidence=self.found,
            level=self.found.observed_level(),
            decided=self.found.govulncheck is not None,
            note=self.found.notes,
        )


def analyzing(
    engine: Engine, *analyzers: object, records: tuple[AdvisoryRecord, ...] = ()
) -> ExposureService:
    return service(engine, *records, analyzers=analyzers)


REACHED = ImpactEvidence(
    govulncheck=ImpactGovulncheck.SYMBOL_REACHABLE, govulncheck_trace=("app.main", "grpc.Serve")
)


def test_with_a_checkout_the_go_tier_decides(engine: Engine, tmp_path: Path) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    tier = Analyzer(REACHED)
    exposure = analyzing(engine, tier, SourceScanAnalyzer(FixedClock(AT)))
    exposure.ingest_sbom(SAMPLE, app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id, tmp_path)
    assert tier.seen == [tmp_path]
    assert prepared.evidence.govulncheck == "symbol_reachable"
    assert prepared.evidence.evidence_level == "symbol"
    assert prepared.tiers == ("L1", "govulncheck")
    doc = prepared.document("1")
    assert (doc.repos[0].classification, doc.metadata.options.govulncheck) == ("affected", True)


def test_prepared_go_evidence_records_the_commit_and_module_scope_of_its_analysis(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    (tmp_path / "go.mod").write_text("module example.test/app\n")

    class ServesTheRecordedRun:
        GO_ENV = b"linux\narm64\n\n1\n\n"
        GO_ROOTS = b"example.test/sample\n"
        GO_GRAPH = (
            b"google.golang.org/grpc\n"
            b"example.test/muddle google.golang.org/grpc\n"
            b"example.test/sample example.test/muddle\n"
        )

        def readiness(self, binary: str) -> Readiness:
            return Readiness(ready=True)

        def run(
            self,
            argv: list[str],
            *,
            check: bool = True,
            cwd: Path | None = None,
            max_output_bytes: int | None = None,
        ) -> ProcessResult:
            if argv[0] == "go":
                if "env" in argv:
                    out, rc = self.GO_ENV, 0
                else:
                    out = self.GO_GRAPH if "-deps" in argv else self.GO_ROOTS
                    rc = 0
                return ProcessResult(tuple(argv), rc, out, b"", 0.01)
            return ProcessResult(
                tuple(argv), 0, (FIXTURES / "govulncheck-sample.jsonl").read_bytes(), b"", 0.1
            )

    exposure = service(
        engine,
        GRPC,
        analyzers=(  # type: ignore[arg-type]
            GovulncheckAnalyzer(ServesTheRecordedRun(), FixedClock(AT)),
        ),
    )
    exposure.ingest_sbom(SAMPLE, app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id, tmp_path)
    assert f"commit {app.sha}" in (prepared.evidence.notes or "")
    assert "scope go.mod" in (prepared.evidence.notes or "")


def test_a_tier_that_cant_run_says_so_and_decides_nothing(engine: Engine, tmp_path: Path) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    tier = Analyzer(REACHED, available=False)
    exposure = analyzing(engine, tier)
    exposure.ingest_sbom(SAMPLE, app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id, tmp_path)
    assert tier.seen == []
    assert prepared.evidence.notes == "govulncheck skipped: not on PATH"
    assert (prepared.evidence.evidence_level, prepared.tiers) == ("none", ("L1",))
    assert prepared.document("1").repos[0].classification == "inconclusive"


def test_a_tool_killed_at_the_memory_cap_records_a_gap_never_a_safe_verdict(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    capped = Analyzer(ImpactEvidence(notes="govulncheck stopped at the memory cap (3 GiB)"))
    exposure = analyzing(engine, capped)
    exposure.ingest_sbom(SAMPLE, app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id, tmp_path)
    assert capped.seen == [tmp_path]
    assert prepared.evidence.notes == "govulncheck stopped at the memory cap (3 GiB)"
    # a capped tool stated nothing: it contributed no tier and no verdict
    assert (prepared.evidence.evidence_level, prepared.tiers) == ("none", ("L1",))
    assert prepared.evidence.classification(Ecosystem.GO) not in (
        ImpactClassification.NOT_IMPORTED,
        ImpactClassification.NOT_OBSERVED,
        ImpactClassification.VERSION_NOT_IN_RANGE,
    )
    assert prepared.document("1").repos[0].classification == "inconclusive"


def test_a_commit_the_sboms_rule_out_isnt_scanned(engine: Engine, tmp_path: Path) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    tier = Analyzer(REACHED)
    exposure = analyzing(engine, tier)
    exposure.ingest_sbom(sbom(("google.golang.org/grpc", "v1.58.3")), app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id, tmp_path)
    assert (tier.seen, prepared.evidence.evidence_level) == ([], None)


LODASH = AdvisoryRecord(
    identifier=AdvisoryIdentifier("GHSA-35jh-r3h4-6jhm"),
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.NPM,
            name="lodash",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("4.17.21")),),
        ),
    ),
    declared_severity="HIGH",
    source="osv/GHSA-35jh-r3h4-6jhm",
)


def test_a_pinned_package_without_reachability_is_likely_affected(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = analyzing(engine, SourceScanAnalyzer(FixedClock(AT)), records=(LODASH,))
    exposure.ingest_sbom(SAMPLE, app.id)
    record = exposure.find_advisory(LODASH.identifier)
    assert record is not None and record.advisory_id is not None
    [graph] = exposure.prepare(record.advisory_id, app.id)
    assert (graph.evidence.manifest_scan, graph.tiers) == (
        "module_pinned_in_range",
        ("L1", "manifest_scan"),
    )
    assert graph.document("1").repos[0].classification == "likely_affected"
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "a.js").write_text("const _ = require('lodash')\n")
    [scanned] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    # An import is a first-party code reference: the scan that found it observes at its
    # declared level (symbol-usage), where the old field-chain graded it manifest.
    assert (scanned.evidence.source_import_scan, scanned.evidence.evidence_level) == (
        "imports_found",
        "symbol-usage",
    )
    assert scanned.tiers == ("L1", "manifest_scan", "source_scan")


def test_an_undecided_range_is_not_recorded_as_a_pinned_in_range_claim(
    engine: Engine,
) -> None:
    """A version that can't be ordered against the advisory's spans is undecided, not
    in range: the manifest tier must say nothing, never assert a pin it could not check."""
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = analyzing(engine, SourceScanAnalyzer(FixedClock(AT)), records=(LODASH,))
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/lodash@next"}]}
        ).encode(),
        app.id,
    )
    record = exposure.find_advisory(LODASH.identifier)
    assert record is not None and record.advisory_id is not None
    [graph] = exposure.prepare(record.advisory_id, app.id)
    assert graph.evidence.manifest_scan is None
    assert graph.document("1").repos[0].classification == "inconclusive"


def test_a_manifest_surface_says_it_has_no_reachability(engine: Engine) -> None:
    checkout = AdvisoryRecord(
        identifier=AdvisoryIdentifier("GHSA-222q-cccc-cccc"),
        affected=(AffectedPackage(ecosystem=Ecosystem.ACTIONS, name="actions/checkout"),),
        source="s",
    )
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = analyzing(engine, records=(checkout,))
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:github/actions/checkout@v4"}]}
        ).encode(),
        app.id,
    )
    record = exposure.find_advisory(checkout.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id)
    assert prepared.evidence.notes == "actions surface: manifest-level, no reachability"


class Forge:
    """A source double: commit patches by sha (one parent each) and file texts by sha and path;
    a sha it doesn't know can't be read."""

    name = "forge"

    def __init__(
        self,
        patches: dict[str, list[tuple[str, str]]],
        files: dict[tuple[str, str], str] | None = None,
    ) -> None:
        self.patches, self.files, self.asked = patches, files or {}, []

    def commit(self, repo: HttpsRepoUrl, sha: str) -> Result[Commit]:
        self.asked.append((str(repo), sha))
        if sha not in self.patches:
            raise SourceError("not found", ComparisonStatus.ERROR)
        files = tuple(CommitFile(filename=f, patch=p) for f, p in self.patches[sha])
        commit = Commit(sha=FIXED, parents=(PARENT,), files=files)
        return Result(commit, Acquisition(provider="forge", acquired_at=AT))

    def file(self, repo: HttpsRepoUrl, path: RepoPath, sha: GitSha) -> Result[str | None]:
        return Result(
            self.files.get((str(sha), str(path))), Acquisition(provider="forge", acquired_at=AT)
        )


FIX = "https://github.com/org/lib/commit/abc1234"
FIXED, PARENT = "a" * 40, "b" * 40
PARSER = "src/main/java/org/lib/Parser.java"
LIB_PATCH = [
    (
        PARSER,
        "@@ -3,5 +3,5 @@\n class Parser {\n-    Node parse(String s) {\n"
        "+    public Node parse(String s) {\n         return null;\n     }",
    )
]


def parser_text(modifier: str) -> str:
    return f"package org.lib;\n\nclass Parser {{\n    {modifier}Node parse(String s) {{\n" + (
        "        return null;\n    }\n}\n"
    )


LIB_FILES = {(PARENT, PARSER): parser_text(""), (FIXED, PARSER): parser_text("public ")}


OSV_TEMPLATE = "https://osv.test/v1/vulns/{ident}"
_STORES: dict[int, InMemoryObjectStore] = {}


def unkept(name: str, source: str) -> str:
    return f"{name}: no {source} document kept (keep_documents first); never fetched"


def osv_document(record: AdvisoryRecord) -> bytes:
    """A record as OSV serves it, for the kept-document sources: names, references, and each
    package's ranges and published functions."""

    def events(span: AffectedSpan) -> list[dict[str, str]]:
        return [
            {"introduced": str(span.introduced)},
            *([{"fixed": str(span.fixed)}] if span.fixed else []),
        ]

    return json.dumps(
        {
            "id": record.identifier,
            "aliases": list(record.aliases),
            "upstream": list(record.upstream),
            "references": [{"type": "WEB", "url": url} for url in record.references],
            "affected": [
                {
                    "package": {"ecosystem": OSV_NAMES[p.ecosystem], "name": p.name},
                    "ranges": [{"type": "ECOSYSTEM", "events": events(s)} for s in p.spans],
                    "ecosystem_specific": {"affects": {"functions": list(p.symbols)}},
                }
                for p in record.affected
            ],
        }
    ).encode()


class OsvHttp:
    """Serves kept-document fetches: each record's document by its id; anything else is a 404.
    `asked` lists every URL fetched."""

    def __init__(self, documents: Mapping[str, bytes]) -> None:
        self.documents = {OSV_TEMPLATE.format(ident=i): d for i, d in documents.items()}
        self.asked: list[str] = []

    def get(self, url: str, headers: object = None, **_: object) -> bytes:
        self.asked.append(url)
        if url not in self.documents:
            raise ServiceError("HTTP 404", status=404)
        return self.documents[url]


def kept_sources(http: OsvHttp) -> ProviderRegistry[FeedSource]:
    sources: ProviderRegistry[FeedSource] = ProviderRegistry("feed-source")
    for name, ident in (("ghsa", "ghsa"), ("osv-record", "osv")):
        source = FeedSource(
            name,
            OSV_TEMPLATE,
            template=OSV_TEMPLATE,
            ident=ident,
            post=False,
            probe=None,
            http=http,  # type: ignore[arg-type]
            probe_http=http,  # type: ignore[arg-type]
            clock=FixedClock(AT),
        )
        sources.register(name, lambda source=source: source)
    return sources


def mining(
    engine: Engine,
    forge: Forge | None,
    *records: AdvisoryRecord,
    lookup: Lookup | None = None,
    kept: Mapping[str, bytes] | None = None,
    served: Mapping[str, bytes] | None = None,
) -> ExposureService:
    """An exposure service whose advisory documents are kept: by default each record's, as OSV
    serves it; `kept` names exactly which documents are, `served` what OSV would answer later."""
    uow = SqlTraustUnitOfWork(engine)
    documents = kept if kept is not None else {r.identifier: osv_document(r) for r in records}
    http = OsvHttp({**documents, **(served or {})})
    exposure = ExposureService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy(), packages=StoredPackages()),
        feeds=ProviderRegistry[FeedProvider]("feed"),
        feed_sources=kept_sources(http),
        # one store per database, as in a deployment: a second service reads what the first kept
        objects=_STORES.setdefault(id(engine), InMemoryObjectStore()),
        advisories=lookup or Lookup(*records),  # type: ignore[arg-type]
        portfolio=PortfolioService(uow, PortfolioPolicy()),
        clock=FixedClock(AT),
        analyzers=(SourceScanAnalyzer(FixedClock(AT)),),
        changed_functions=ChangedFunctions(forge) if forge else None,  # type: ignore[arg-type]
    )
    ghsas = ghsa_names(documents)
    others = [i for i in documents if i not in ghsas]
    for source, ids in (("ghsa", ghsas), ("osv-record", others)):
        if ids:
            exposure.refresh_documents(source, list(ids))
    exposure.osv_http = http  # type: ignore[attr-defined]
    return exposure


def maven(identifier: str, *, aliases: tuple[str, ...] = (), references: tuple[str, ...] = ()):
    return AdvisoryRecord(
        identifier=AdvisoryIdentifier(identifier),
        aliases=tuple(AdvisoryIdentifier(a) for a in aliases),
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.MAVEN,
                name="org.lib:lib",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("2.0.0")),),
            ),
        ),
        references=references,
        source=f"osv/{identifier}",
    )


def resolved(
    exposure: ExposureService, identifier: str, include_fix_commits: bool = False
) -> SymbolResolution:
    record = exposure.find_advisory(AdvisoryIdentifier(identifier))
    assert record is not None and record.advisory_id is not None
    return exposure.resolve_symbols(record.advisory_id, include_fix_commits=include_fix_commits)


GO_PUBLISHED = GRPC.model_copy(
    update={"affected": (GRPC.affected[0].model_copy(update={"symbols": ("grpc.Server.Serve",)}),)}
)


def test_published_symbols_are_the_answer_and_no_fix_commit_is_read(engine: Engine) -> None:
    forge = Forge({})
    found = resolved(mining(engine, forge, GO_PUBLISHED), GHSA)
    assert (found.status, [(s.symbol, s.source) for s in found.symbols], forge.asked) == (
        "resolved",
        [("grpc.Server.Serve", "published")],
        [],
    )
    assert (found.symbols[0].ecosystem, found.symbols[0].package, found.gaps) == (
        "go",
        "google.golang.org/grpc",
        (unkept("GO-2023-2153", "osv-record"),),
    )


def test_including_fix_commits_reads_them_beside_published_symbols_with_their_gaps(
    engine: Engine,
) -> None:
    forge = Forge({})
    found = resolved(mining(engine, forge, GO_PUBLISHED), GHSA, include_fix_commits=True)
    assert [(s.symbol, s.source) for s in found.symbols] == [("grpc.Server.Serve", "published")]
    [(_, sha)] = forge.asked
    assert found.gaps == (
        unkept("GO-2023-2153", "osv-record"),
        f"https://github.com/grpc/grpc-go/commit/{sha}: commit unreadable (not found)",
    )


def test_the_fix_commit_on_an_alias_supplies_the_symbols(engine: Engine) -> None:
    forge = Forge({"abc1234": LIB_PATCH}, LIB_FILES)
    exposure = mining(
        engine,
        forge,
        maven("GHSA-2227-cccc-cccc", aliases=("CVE-2026-10001",)),
        maven("CVE-2026-10001", references=(FIX,)),
    )
    found = resolved(exposure, "GHSA-2227-cccc-cccc")
    assert found.status == "resolved" and found.fix_commits == (FIX,)
    assert [
        (s.symbol, s.source, s.confidence, s.reference, s.language, s.side, s.package)
        for s in found.symbols
    ] == [("org.lib.Parser#parse", "fix_commit", "medium", FIX, "java", "old", "org.lib:lib")]
    assert (found.module_changes, found.gaps) == ((), ())
    assert forge.asked == [("https://github.com/org/lib", "abc1234")]


def test_unresolved_says_why_never_none(engine: Engine) -> None:
    pull = "https://github.com/org/lib/pull/9"
    no_fix = resolved(
        mining(engine, Forge({}), maven("GHSA-222f-cccc-cccc", references=(pull,))),
        "GHSA-222f-cccc-cccc",
    )
    assert (no_fix.status, no_fix.note) == (
        "no_fix_commit",
        "1 pull request reference(s), not followed",
    )
    data_fix = resolved(
        mining(
            engine,
            Forge({"abc1234": [("src/deny.json", "+bad")]}),
            maven("GHSA-2224-cccc-cccc", references=(FIX,)),
        ),
        "GHSA-2224-cccc-cccc",
    )
    assert data_fix.status == "no_symbols_in_diff" and "data fix" in (data_fix.note or "")


class FlakyLookup(Lookup):
    def record(self, identifier: AdvisoryIdentifier) -> Result[AdvisoryRecord | None]:
        if identifier == "CVE-2026-10009":
            raise ServiceError("osv down", status=503)
        return super().record(identifier)


def test_unreadable_aliases_or_commits_are_degraded_not_empty(engine: Engine) -> None:
    flaky = FlakyLookup(maven("GHSA-2225-cccc-cccc", aliases=("CVE-2026-10009",)))
    exposure = mining(engine, Forge({}), lookup=flaky)
    assert resolved(exposure, "GHSA-2225-cccc-cccc").status == "degraded"
    other = "https://git.example.org/cgit/lib.git/commit/?id=deadbeef1"
    unread = resolved(
        mining(engine, Forge({}), maven("GHSA-222w-cccc-cccc", references=(FIX, other))),
        "GHSA-222w-cccc-cccc",
    )
    assert unread.status == "degraded"
    assert set(unread.gaps) == {
        f"{FIX}: commit unreadable (not found)",
        f"{other}: not a readable forge repository (repo host not allowed: 'git.example.org')",
    }


def test_mining_needs_a_source_provider(engine: Engine) -> None:
    with pytest.raises(ConfigError, match="source provider"):
        resolved(
            mining(engine, None, maven("GHSA-222g-cccc-cccc", references=(FIX,))),
            "GHSA-222g-cccc-cccc",
        )


class RecordedForge(Forge):
    """A source double serving one recorded public fix commit (tests/fixtures/dependencies)."""

    def __init__(self, case: str) -> None:
        self.doc = json.loads((FIXTURES / "fix_commits" / f"{case}.json").read_text())
        super().__init__(
            {self.doc["sha"]: [(f["filename"], f["patch"]) for f in self.doc["files"]]}
        )

    def commit(self, repo: HttpsRepoUrl, sha: str) -> Result[Commit]:
        self.asked.append((str(repo), sha))
        files = tuple(CommitFile(filename=f, patch=p) for f, p in self.patches[sha])
        commit = Commit(sha=sha, parents=tuple(self.doc["parents"]), files=files)
        return Result(commit, Acquisition(provider="forge", acquired_at=AT))

    def file(self, repo: HttpsRepoUrl, path: RepoPath, sha: GitSha) -> Result[str | None]:
        text = self.doc["contents"].get(f"{sha}/{path}")
        return Result(text, Acquisition(provider="forge", acquired_at=AT))


def recorded_osv(identifier: str) -> AdvisoryRecord:
    raw = (FIXTURES / f"osv-{identifier}.json").read_bytes()
    return parse_osv(raw, f"https://osv.test/v1/vulns/{identifier}")


def test_a_recorded_fix_commit_yields_its_method_attributed_to_the_package(
    engine: Engine,
) -> None:
    forge = RecordedForge("requests-CVE-2023-32681")
    ghsa = "GHSA-j8r2-6x86-q33q"
    kept = {ghsa: (FIXTURES / f"osv-{ghsa}.json").read_bytes()}  # the real record, kept
    found = resolved(mining(engine, forge, recorded_osv(ghsa), kept=kept), ghsa)
    url = forge.doc["url"]
    # its aliases' records were never kept: each is a named gap, the GHSA's still answers
    assert (found.status, found.fix_commits, found.gaps, found.module_changes) == (
        "resolved",
        (url,),
        (unkept("CVE-2023-32681", "osv-record"), unkept("PYSEC-2023-74", "osv-record")),
        (),
    )
    assert [(s.symbol, s.source, s.side, s.ecosystem, s.package) for s in found.symbols] == [
        (
            "requests.sessions.SessionRedirectMixin.rebuild_proxies",
            "fix_commit",
            "old",
            "pypi",
            "requests",
        )
    ]


def test_published_and_fix_commit_candidates_come_back_together_each_with_its_source(
    engine: Engine,
) -> None:
    forge = RecordedForge("smallvec-RUSTSEC-2021-0003")
    rustsec = recorded_osv("RUSTSEC-2021-0003")
    record = rustsec.model_copy(update={"references": (*rustsec.references, forge.doc["url"])})
    exposure = mining(engine, forge, record)
    assert [s.source for s in resolved(exposure, "RUSTSEC-2021-0003").symbols] == ["published"]
    found = resolved(exposure, "RUSTSEC-2021-0003", include_fix_commits=True)
    assert found.status == "resolved"
    assert found.gaps == (
        unkept("GHSA-43w2-9j62-hq99", "ghsa"),
        unkept("CVE-2021-25900", "osv-record"),
    )
    assert [(s.symbol, s.source, s.side, s.language, s.package) for s in found.symbols] == [
        ("smallvec::SmallVec::insert_many", "published", None, None, "smallvec"),
        ("SmallVec::insert_many", "fix_commit", "old", "rust", "smallvec"),
        ("SmallVec::insert_many", "fix_commit", "new", "rust", "smallvec"),
    ]
    assert {s.reference for s in found.symbols[1:]} == {forge.doc["url"]}


def test_a_module_level_fix_is_reported_apart_with_the_gaps_its_files_left(
    engine: Engine,
) -> None:
    forge = RecordedForge("pyyaml-CVE-2020-14343")
    record = AdvisoryRecord(
        identifier=AdvisoryIdentifier("GHSA-8q59-q68h-6hv4"),
        affected=(AffectedPackage(ecosystem=Ecosystem.PYPI, name="pyyaml"),),
        references=(forge.doc["url"],),
        source="osv/GHSA-8q59-q68h-6hv4",
    )
    found = resolved(mining(engine, forge, record), "GHSA-8q59-q68h-6hv4")
    assert (found.status, found.symbols, found.note) == ("degraded", (), None)
    assert {(m.scope, m.side) for m in found.module_changes} == {
        ("yaml.constructor", "old"),
        ("yaml.constructor", "new"),
    }
    assert len(found.gaps) == 2 and all("lib/yaml/constructor.py" in g for g in found.gaps)


def test_module_level_changes_alone_say_so(engine: Engine) -> None:
    patch = "@@ -1 +1,2 @@\n import os\n+import sys"
    forge = Forge(
        {"abc1234": [("pkg/mod.py", patch)]}, {(FIXED, "pkg/mod.py"): "import os\nimport sys\n"}
    )
    found = resolved(
        mining(engine, forge, maven("GHSA-222c-cccc-cccc", references=(FIX,))),
        "GHSA-222c-cccc-cccc",
    )
    assert (found.status, found.note, [m.scope for m in found.module_changes]) == (
        "no_symbols_in_diff",
        "module-level changes only",
        ["pkg.mod"],
    )


def test_fix_commit_candidates_of_a_several_package_advisory_name_no_package(
    engine: Engine,
) -> None:
    single = maven("GHSA-222j-cccc-cccc", references=(FIX,))
    other = single.affected[0].model_copy(update={"name": "org.other:other"})
    advisory = single.model_copy(update={"affected": (*single.affected, other)})
    found = resolved(
        mining(engine, Forge({"abc1234": LIB_PATCH}, LIB_FILES), advisory), "GHSA-222j-cccc-cccc"
    )
    assert [(s.symbol, s.package) for s in found.symbols] == [("org.lib.Parser#parse", None)]


def test_fix_commits_past_the_cap_are_a_gap(engine: Engine) -> None:
    urls = tuple(f"https://github.com/org/lib/commit/{n}bc1234" for n in range(6))
    found = resolved(
        mining(engine, Forge({}), maven("GHSA-2229-cccc-cccc", references=urls)),
        "GHSA-2229-cccc-cccc",
    )
    assert found.status == "degraded" and len(found.fix_commits) == 4
    assert "2 fix commit(s) past the first 4 unread" in found.gaps


def test_a_checkout_scan_uses_the_mined_symbols_and_records_them(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    advisory = maven("GHSA-222m-cccc-cccc", references=(FIX,))
    exposure = mining(engine, Forge({"abc1234": LIB_PATCH}, LIB_FILES), advisory)
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.lib/lib@1.0.0"}]}
        ).encode(),
        app.id,
    )
    (tmp_path / "App.java").write_text(
        "import org.lib.Parser;\nclass App { void f() { p.parse(x); } }\n"
    )
    record = exposure.find_advisory(advisory.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    assert prepared.evidence.symbol_usage_scan == "symbols_used"
    assert prepared.evidence.evidence_level == "symbol-usage"
    doc = prepared.document("1")
    assert doc.metadata.vulnerable_symbols == ("org.lib.Parser#parse",)
    assert doc.metadata.advisory_sources == ("osv/GHSA-222m-cccc-cccc", FIX)


def test_rustsec_functions_reach_the_source_scan_and_never_the_fix_commits(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    forge = Forge({})
    exposure = mining(engine, forge, recorded_osv("RUSTSEC-2021-0003"))
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:cargo/smallvec@1.6.0"}]}
        ).encode(),
        app.id,
    )
    (tmp_path / "main.rs").write_text(
        "fn f() { smallvec::SmallVec::insert_many(&mut v, 0, it); }\n"
    )
    record = exposure.find_advisory(AdvisoryIdentifier("RUSTSEC-2021-0003"))
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    assert (prepared.evidence.symbol_usage_scan, prepared.evidence.evidence_level) == (
        "symbols_used",
        "symbol-usage",
    )
    assert prepared.evidence.classification(Ecosystem.CARGO) == "likely_affected"
    assert prepared.document("1").metadata.vulnerable_symbols == (
        "smallvec::SmallVec::insert_many",
    )
    assert forge.asked == []


def test_judged_symbols_join_the_mined_ones_and_the_feature_description_is_kept(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    advisory = maven("GHSA-2226-cccc-cccc", references=(FIX,))
    exposure = mining(engine, Forge({"abc1234": LIB_PATCH}, LIB_FILES), advisory)
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.lib/lib@1.0.0"}]}
        ).encode(),
        app.id,
    )
    record = exposure.find_advisory(advisory.identifier)
    assert record is not None and record.advisory_id is not None
    judged = ("org.lib.Binder#bind", "org.lib.Parser#parse", "")
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path, judged=judged)
    assert prepared.symbols is not None
    assert [(s.symbol, s.source) for s in prepared.symbols.symbols] == [
        ("org.lib.Parser#parse", "fix_commit"),
        ("org.lib.Binder#bind", "judged"),
    ]
    doc = prepared.document("1", feature_description="data binding of request parameters")
    assert doc.metadata.vulnerable_symbols == ("org.lib.Parser#parse", "org.lib.Binder#bind")
    assert doc.metadata.feature_description == "data binding of request parameters"


def test_judged_symbols_are_recorded_without_a_checkout(engine: Engine) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(sbom(("example.com/other", "v1.0.0")), app.id)
    found = advisory_id(exposure)
    [prepared] = exposure.prepare(found, app.id, judged=("grpc.Server.Serve",))
    assert prepared.symbols is not None and prepared.symbols.status == "resolved"
    assert prepared.document("1").metadata.vulnerable_symbols == ("grpc.Server.Serve",)
    assert one(exposure.prepare(found, app.id)).symbols is None


def test_fix_commits_are_not_mined_for_one_package_of_several(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    single = maven("GHSA-222r-cccc-cccc", references=(FIX,))
    other = single.affected[0].model_copy(update={"name": "org.other:other"})
    advisory = single.model_copy(update={"affected": (*single.affected, other)})
    forge = Forge({"abc1234": LIB_PATCH}, LIB_FILES)
    exposure = mining(engine, forge, advisory)
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.lib/lib@1.0.0"}]}
        ).encode(),
        app.id,
    )
    record = exposure.find_advisory(advisory.identifier)
    assert record is not None and record.advisory_id is not None
    prepared = {
        p.package.name: p
        for p in exposure.prepare(record.advisory_id, app.id, tmp_path, judged=("org.lib.X#y",))
    }
    held = prepared["org.lib:lib"]
    assert held.symbols is not None and held.symbols.note == SHARED_FIX
    assert [(s.symbol, s.source) for s in held.symbols.symbols] == [("org.lib.X#y", "judged")]
    assert forge.asked == []


def test_a_scan_landing_while_a_commit_is_prepared_is_refused(engine: Engine) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(sbom(("google.golang.org/grpc", "v1.56.2")), app.id)
    found = advisory_id(exposure)
    walk = exposure._reach

    def overtaken(start: set[UUID], version: str | None = None):  # type: ignore[no-untyped-def]
        exposure.ingest_sbom(sbom(("google.golang.org/grpc", "v1.58.3")), app.id)
        return walk(start, version)

    exposure._reach = overtaken  # type: ignore[method-assign]
    with pytest.raises(ConflictError, match="changed while it was prepared"):
        exposure.prepare(found, app.id)


class StubProcess:
    """A ProcessRunner double: one argv prefix, one stdout document."""

    def __init__(self, stdout: bytes, returncode: int = 0) -> None:
        self.stdout, self.returncode = stdout, returncode
        self.argv: list[str] = []

    def readiness(self, binary: str) -> Readiness:
        return Readiness(ready=True, detail="")

    def run(self, argv: Sequence[str], **kw: object) -> object:
        self.argv = list(argv)
        return type(
            "R",
            (),
            {
                "argv": tuple(argv),
                "returncode": self.returncode,
                "stdout": self.stdout,
                "stderr": b"",
                "seconds": 0.0,
            },
        )()


class _Unlevelled:
    """An analyzer missing the protocol's evidence level."""

    name = "legacy-tier"
    tier = ImpactTier.SOURCE_SCAN
    ecosystems = frozenset({Ecosystem.NPM})

    def ready(self) -> Readiness:
        return Readiness(ready=True)

    def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult:
        return StepResult(ImpactEvidence(), None, False)


class _Uncosted:
    """An analyzer missing the protocol's cost."""

    name = "unpriced-tier"
    tier = ImpactTier.SOURCE_SCAN
    ecosystems = frozenset({Ecosystem.NPM})
    level = DependencyEvidenceLevel.SYMBOL_USAGE

    def ready(self) -> Readiness:
        return Readiness(ready=True)

    def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult:
        return StepResult(ImpactEvidence(), None, False)


def test_an_analyzer_without_an_evidence_level_is_refused_when_wired(engine: Engine) -> None:
    with pytest.raises(ConfigError, match="declares no evidence level"):
        analyzing(engine, _Unlevelled())


def test_an_analyzer_without_a_cost_is_refused_when_wired(engine: Engine) -> None:
    with pytest.raises(ConfigError, match=r"unpriced-tier.*declares no cost"):
        analyzing(engine, _Uncosted())


class _Empty(Analyzer):
    """A tier that runs and observes nothing (no symbols to search, an empty document)."""

    ecosystems = frozenset({Ecosystem.NPM})
    level = DependencyEvidenceLevel.SYMBOL


def test_an_analyzer_observing_nothing_grades_nothing(engine: Engine, tmp_path: Path) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = analyzing(engine, _Empty(ImpactEvidence(notes="ran")), records=(LODASH,))
    exposure.ingest_sbom(SAMPLE, app.id)
    record = exposure.find_advisory(LODASH.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    # the manifest pin floors it; the empty run claims no symbol depth
    assert prepared.evidence.evidence_level == "manifest"


def test_a_nuget_scan_with_no_symbols_to_search_grades_nothing(tmp_path: Path) -> None:
    query = ImpactQuery(
        advisory=LODASH, package=AffectedPackage(ecosystem=Ecosystem.NUGET, name="Newtonsoft.Json")
    )
    found = SourceScanAnalyzer(FixedClock(AT)).run(AnalysisRequest(query, tmp_path), ())
    assert found.evidence.observed_level() is None


def test_a_query_carries_the_installed_version_it_was_prepared_for(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    seen: list[ImpactQuery] = []

    class Recording(_Empty):
        def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult:
            seen.append(request.query)
            return super().run(request, symbols)

    exposure = analyzing(engine, Recording(ImpactEvidence()), records=(LODASH,))
    exposure.ingest_sbom(SAMPLE, app.id)
    record = exposure.find_advisory(LODASH.identifier)
    assert record is not None and record.advisory_id is not None
    exposure.prepare(record.advisory_id, app.id, tmp_path)
    assert [str(q.version) for q in seen] == ["4.17.20"]


def test_shared_alias_preparation_keeps_ecosystem_version_fix_scope_and_record_identity(
    engine: Engine,
) -> None:
    first = AdvisoryRecord(
        identifier=AdvisoryIdentifier("GHSA-aaaa-bbbb-cccc"),
        aliases=(AdvisoryIdentifier("CVE-2099-0001"),),
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.GO,
                name="lib",
                spans=(AffectedSpan(introduced=Version("1.0.0")),),
            ),
        ),
        source="osv/first",
    )
    second = AdvisoryRecord(
        identifier=AdvisoryIdentifier("GO-2099-0001"),
        aliases=first.aliases,
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.NPM,
                name="lib",
                spans=(AffectedSpan(introduced=Version("2.0.0"), fixed=Version("2.2.0")),),
            ),
        ),
        source="osv/second",
    )
    exposure = service(engine, first, second)
    [ref] = refs(engine, 1)
    assert ref.id is not None
    exposure.ingest_sbom(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {"purl": "pkg:golang/lib@1.0.5"},
                    {"purl": "pkg:npm/lib@2.0.5"},
                    {"purl": "pkg:npm/lib@2.3.0"},
                ],
            }
        ).encode(),
        ref.id,
    )
    record = exposure.find_advisory(first.identifier)
    assert record is not None and record.advisory_id is not None
    prepared = exposure.prepare(record.advisory_id, ref.id)
    by_version = {(item.package.ecosystem, item.installed_version): item for item in prepared}
    assert set(by_version) == {
        (Ecosystem.GO, "1.0.5"),
        (Ecosystem.NPM, "2.0.5"),
        (Ecosystem.NPM, "2.3.0"),
    }
    assert len(prepared) == 3
    [scope] = {item.preparation_scope for item in prepared}
    assert scope is not None and set(scope.members) == {item.scope_member for item in prepared}
    documents = {key: item.document("1") for key, item in by_version.items()}
    assert documents[Ecosystem.GO, "1.0.5"].metadata.fixed_version is None
    npm = documents[Ecosystem.NPM, "2.0.5"]
    assert (npm.metadata.ecosystem, npm.metadata.vulnerable_range, npm.metadata.fixed_version) == (
        "npm",
        ">=2.0.0 <2.2.0",
        "2.2.0",
    )
    assert documents[Ecosystem.NPM, "2.3.0"].repos[0].classification == "version_not_in_range"
    before = record_counts(engine)
    items = list(by_version.values())
    saved = exposure.record_scope(ref.id, items, [documents[key] for key in by_version])
    assert exposure.record_scope(ref.id, items, [documents[key] for key in by_version]) == saved
    after = record_counts(engine)
    assert after["assessments"] == before["assessments"] + 3
    assert after["artifacts"] == before["artifacts"] + 3
    assert len(exposure.packages_affected(record.advisory_id)) == 2


def test_repeated_resolutions_read_each_fix_commit_once(engine: Engine) -> None:
    forge = Forge({"abc1234": LIB_PATCH}, LIB_FILES)
    exposure = mining(engine, forge, maven("GHSA-222h-cccc-cccc", references=(FIX,)))
    first = resolved(exposure, "GHSA-222h-cccc-cccc")
    assert resolved(exposure, "GHSA-222h-cccc-cccc") == first
    assert forge.asked == [("https://github.com/org/lib", "abc1234")]


def test_published_symbols_with_a_data_only_fix_commit_carry_no_data_fix_note(
    engine: Engine,
) -> None:
    rustsec = recorded_osv("RUSTSEC-2021-0003")
    record = rustsec.model_copy(update={"references": (*rustsec.references, FIX)})
    forge = Forge({"abc1234": [("deny.json", "@@ -1 +1 @@\n-a\n+b")]})
    found = resolved(mining(engine, forge, record), "RUSTSEC-2021-0003", include_fix_commits=True)
    assert (found.status, found.note, found.fix_commits) == ("resolved", None, (FIX,))
    assert [s.source for s in found.symbols] == ["published"]


def zlib_with_a_parsed_file() -> Forge:
    """zlib's CVE-2022-37434 fix (K&R behind macros: brace-fallback, low) plus a clean C file
    the grammar parses (medium), in one commit."""
    zlib = json.loads((FIXTURES / "fix_commits" / "zlib-CVE-2022-37434.json").read_text())
    parent_sha, fixed_sha = zlib["parents"][0], zlib["sha"]
    files = {
        (PARENT, "inflate.c"): zlib["contents"][f"{parent_sha}/inflate.c"],
        (FIXED, "inflate.c"): zlib["contents"][f"{fixed_sha}/inflate.c"],
        (PARENT, "src/ok.c"): "int parsed(int x) {\n    return x + 1;\n}\n",
        (FIXED, "src/ok.c"): "int parsed(int x) {\n    return x + 2;\n}\n",
    }
    patches = [
        ("inflate.c", zlib["files"][0]["patch"]),
        ("src/ok.c", "@@ -2 +2 @@\n-    return x + 1;\n+    return x + 2;"),
    ]
    return Forge({"abc1234": patches}, files)


@pytest.mark.parametrize(
    ("call", "usage"), [("inflate", "symbols_not_found"), ("parsed", "symbols_used")]
)
def test_a_low_confidence_fallback_name_never_reaches_the_source_scan(
    engine: Engine, tmp_path: Path, call: str, usage: str
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    advisory = maven("GHSA-2228-cccc-cccc", references=(FIX,))
    exposure = mining(engine, zlib_with_a_parsed_file(), advisory)
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.lib/lib@1.0.0"}]}
        ).encode(),
        app.id,
    )
    (tmp_path / "App.java").write_text(f"class App {{ void f() {{ {call}(1); }} }}\n")
    record = exposure.find_advisory(advisory.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    assert prepared.symbols is not None
    assert [(s.symbol, s.confidence) for s in prepared.symbols.symbols] == [("parsed", "medium")]
    assert prepared.evidence.symbol_usage_scan == usage
    assert prepared.document("1").metadata.vulnerable_symbols == ("parsed",)


def prepared_with(engine: Engine, tmp_path: Path, forge: Forge, source: str) -> ImpactInput:
    [app] = refs(engine, 1)
    assert app.id is not None
    advisory = maven("GHSA-222p-cccc-cccc", references=(FIX,))
    exposure = mining(engine, forge, advisory)
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.lib/lib@1.0.0"}]}
        ).encode(),
        app.id,
    )
    (tmp_path / "App.java").write_text(source)
    record = exposure.find_advisory(advisory.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    return prepared


def test_a_fallback_only_fix_records_no_guessed_name_as_a_vulnerable_symbol(
    engine: Engine, tmp_path: Path
) -> None:
    zlib = zlib_with_a_parsed_file()
    zlib.patches["abc1234"] = zlib.patches["abc1234"][:1]
    prepared = prepared_with(engine, tmp_path, zlib, "class App { void f() { inflate(1); } }\n")
    assert prepared.symbols is not None
    assert (prepared.symbols.status, prepared.symbols.symbols) == ("degraded", ())
    assert prepared.evidence.symbol_usage_scan is None
    assert prepared.document("1").metadata.vulnerable_symbols == ()


def parser_fix(old: str, new: str) -> Forge:
    """org.lib.Parser with one changed line inside `old` -> `new` (a constructor or initializer)."""
    text = "package org.lib;\n\nclass Parser {{\n    static int n;\n    {}\n}}\n"
    patch = f"@@ -5 +5 @@\n-    {old}\n+    {new}"
    files = {(PARENT, PARSER): text.format(old), (FIXED, PARSER): text.format(new)}
    return Forge({"abc1234": [(PARSER, patch)]}, files)


def test_a_constructor_only_java_fix_is_searched_as_new_of_its_class(
    engine: Engine, tmp_path: Path
) -> None:
    forge = parser_fix("Parser(String s) { n = 1; }", "Parser(String s) { n = 2; }")
    app = "import org.lib.Parser;\nclass App { Object f() { return new Parser(x); } }\n"
    prepared = prepared_with(engine, tmp_path, forge, app)
    assert prepared.evidence.symbol_usage_scan == "symbols_used"
    assert prepared.document("1").metadata.vulnerable_symbols == ("org.lib.Parser#<init>",)


def test_a_static_initializer_fix_is_noted_unsearched_and_never_recorded_as_searched(
    engine: Engine, tmp_path: Path
) -> None:
    forge = parser_fix("static { n = 1; }", "static { n = 2; }")
    prepared = prepared_with(engine, tmp_path, forge, "class App { void f() { g(); } }\n")
    assert prepared.evidence.symbol_usage_scan is None
    assert f"{UNSEARCHED}: org.lib.Parser#<clinit>" in (prepared.evidence.notes or "")
    assert prepared.document("1").metadata.vulnerable_symbols == ()


def test_a_unicode_named_python_function_from_a_fix_is_found_called_in_a_checkout(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    path = "uni/__init__.py"
    patch = "@@ -1,2 +1,2 @@\n def λ(x):\n-    return x\n+    return x + 1"
    files = {
        (PARENT, path): "def λ(x):\n    return x\n",
        (FIXED, path): "def λ(x):\n    return x + 1\n",
    }
    advisory = AdvisoryRecord(
        identifier=AdvisoryIdentifier("GHSA-222v-cccc-cccc"),
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.PYPI,
                name="uni",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("2.0.0")),),
            ),
        ),
        references=(FIX,),
        source="osv/GHSA-222v-cccc-cccc",
    )
    exposure = mining(engine, Forge({"abc1234": [(path, patch)]}, files), advisory)
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:pypi/uni@1.0.0"}]}
        ).encode(),
        app.id,
    )
    (tmp_path / "app.py").write_text("from uni import λ\nλ(1)\n", encoding="utf-8")
    record = exposure.find_advisory(advisory.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    assert prepared.evidence.symbol_usage_scan == "symbols_used"
    assert prepared.document("1").metadata.vulnerable_symbols == ("uni.λ",)


class CountingLookup(Lookup):
    def __init__(self, *records: AdvisoryRecord) -> None:
        super().__init__(*records)
        self.asked: list[str] = []

    def record(self, identifier: AdvisoryIdentifier) -> Result[AdvisoryRecord | None]:
        self.asked.append(identifier)
        return super().record(identifier)


def test_a_kept_rustsec_record_publishes_its_functions_citing_the_kept_document(
    engine: Engine,
) -> None:
    raw = (FIXTURES / "osv-RUSTSEC-2021-0003.json").read_bytes()
    exposure = mining(
        engine, Forge({}), recorded_osv("RUSTSEC-2021-0003"), kept={"RUSTSEC-2021-0003": raw}
    )
    found = resolved(exposure, "RUSTSEC-2021-0003")
    [symbol] = found.symbols
    assert (symbol.symbol, symbol.source, symbol.package) == (
        "smallvec::SmallVec::insert_many",
        "published",
        "smallvec",
    )
    assert symbol.reference == f"osv-record:RUSTSEC-2021-0003@{sha256_hex(raw)}"


def test_an_advisory_with_no_kept_document_is_a_named_gap_and_nothing_is_fetched(
    engine: Engine,
) -> None:
    advisory = maven("GHSA-2232-cccc-cccc", references=(FIX,))
    lookup = CountingLookup(advisory)
    forge = Forge({"abc1234": LIB_PATCH}, LIB_FILES)
    exposure = mining(engine, forge, advisory, lookup=lookup, kept={})
    record = exposure.find_advisory(advisory.identifier)  # the advisory row, read once
    assert record is not None and record.advisory_id is not None
    lookup.asked.clear()
    found = exposure.resolve_symbols(record.advisory_id, include_fix_commits=True)
    assert (found.status, found.symbols, found.fix_commits) == ("degraded", (), ())
    assert found.gaps == (unkept("GHSA-2232-cccc-cccc", "ghsa"),)
    # no live record read, no document fetch, and no fix commit without a kept reference
    assert (lookup.asked, exposure.osv_http.asked, forge.asked) == ([], [], [])  # type: ignore[attr-defined]


# moved from test_exposure_advisories with the alias reads: each record now comes from its kept
# document, so a symbol cites the document that published it


def test_symbols_filled_from_an_alias_cite_that_aliass_kept_document(engine: Engine) -> None:
    ids = ("CVE-2023-39325", "GO-2023-2102", "GHSA-4374-p667-p6c8")
    kept = {i: (FIXTURES / f"osv-{i}.json").read_bytes() for i in ids}
    exposure = mining(engine, Forge({}), *map(recorded_osv, ids), kept=kept)
    found = resolved(exposure, "CVE-2023-39325")
    assert found.symbols
    go = f"osv-record:GO-2023-2102@{sha256_hex(kept['GO-2023-2102'])}"
    assert {s.reference for s in found.symbols} == {go}


def test_each_symbol_cites_the_alias_document_that_published_it(engine: Engine) -> None:
    def alias(identifier: str, *symbols: str) -> AdvisoryRecord:
        lib = AffectedPackage(ecosystem=Ecosystem.GO, name="example.com/lib", symbols=symbols)
        return AdvisoryRecord(
            identifier=AdvisoryIdentifier(identifier), affected=(lib,), source=f"osv/{identifier}"
        )

    ghsa, go = "GHSA-2233-cccc-cccc", "GO-2026-0002"
    cve = AdvisoryRecord(
        identifier=AdvisoryIdentifier("CVE-2026-0002"),
        aliases=(AdvisoryIdentifier(ghsa), AdvisoryIdentifier(go)),
        source="osv/CVE-2026-0002",
    )
    records = (cve, alias(ghsa, "lib.A", "lib.B"), alias(go, "lib.B", "lib.C"))
    kept = {r.identifier: osv_document(r) for r in records}
    found = resolved(mining(engine, Forge({}), *records, kept=kept), "CVE-2026-0002")
    by_ghsa = f"ghsa:{ghsa}@{sha256_hex(kept[ghsa])}"
    by_go = f"osv-record:{go}@{sha256_hex(kept[go])}"
    assert {s.symbol: s.reference for s in found.symbols} == {
        "lib.A": by_ghsa,
        "lib.B": by_ghsa,
        "lib.C": by_go,
    }


OTHER_GHSA, OTHER_OSV = "GHSA-2234-cccc-cccc", "RUSTSEC-2026-0001"
# the daily refresh has run for both sources, with other advisories' documents
DAILY = {
    OTHER_GHSA: json.dumps({"id": OTHER_GHSA}).encode(),
    OTHER_OSV: json.dumps({"id": OTHER_OSV}).encode(),
}


def prepared_from(
    engine: Engine,
    tmp_path: Path,
    advisory: AdvisoryRecord,
    *,
    kept: Mapping[str, bytes],
    served: Mapping[str, bytes],
) -> tuple[ImpactInput, ExposureService]:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = mining(
        engine, Forge({"abc1234": LIB_PATCH}, LIB_FILES), advisory, kept=kept, served=served
    )
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.lib/lib@1.0.0"}]}
        ).encode(),
        app.id,
    )
    (tmp_path / "App.java").write_text(
        "import org.lib.Parser;\nclass App { void f() { p.parse(x); } }\n"
    )
    record = exposure.find_advisory(advisory.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    return prepared, exposure


def test_the_impact_path_keeps_an_unkept_advisory_then_mines_it_as_the_live_path_did(
    engine: Engine, tmp_path: Path
) -> None:
    advisory = maven("GHSA-2235-cccc-cccc", references=(FIX,))
    served = {advisory.identifier: osv_document(advisory)}
    prepared, exposure = prepared_from(engine, tmp_path, advisory, kept=DAILY, served=served)
    # development's live read gave exactly this for the same fix commit
    assert prepared.evidence.symbol_usage_scan == "symbols_used"
    assert prepared.document("1").metadata.vulnerable_symbols == ("org.lib.Parser#parse",)
    assert prepared.symbols is not None and prepared.symbols.gaps == ()
    assert prepared.symbols.note is None  # kept: no fallback mark
    assert exposure.stored_document("ghsa", advisory.identifier) is not None


def test_a_failed_keep_mines_the_in_hand_record_marked_never_kept(
    engine: Engine, tmp_path: Path
) -> None:
    advisory = maven("GHSA-2236-cccc-cccc", references=(FIX,))
    prepared, _ = prepared_from(engine, tmp_path, advisory, kept=DAILY, served={})
    # owner decision: the record prepare read stands in, its fix commit mined as development did
    assert prepared.evidence.symbol_usage_scan == "symbols_used"
    assert prepared.document("1").metadata.vulnerable_symbols == ("org.lib.Parser#parse",)
    assert prepared.symbols is not None and prepared.symbols.note == NOT_KEPT
    assert prepared.symbols.gaps == (
        "GHSA-2236-cccc-cccc: not kept in ghsa (HTTP 404)",
        unkept("GHSA-2236-cccc-cccc", "ghsa"),
    )


def test_no_manifest_before_the_first_daily_refresh_is_a_gap(
    engine: Engine, tmp_path: Path
) -> None:
    advisory = maven("GHSA-2237-cccc-cccc", references=(FIX,))
    served = {advisory.identifier: osv_document(advisory)}
    prepared, exposure = prepared_from(engine, tmp_path, advisory, kept={}, served=served)
    assert prepared.symbols is not None and prepared.symbols.note == NOT_KEPT
    assert [s.symbol for s in prepared.symbols.symbols] == ["org.lib.Parser#parse"]
    [not_kept, unread] = prepared.symbols.gaps
    assert not_kept.startswith("GHSA-2237-cccc-cccc: not kept (ghsa: no documents kept yet")
    assert unread == unkept("GHSA-2237-cccc-cccc", "ghsa")
    assert exposure.osv_http.asked == []  # type: ignore[attr-defined]


def test_an_alias_a_kept_record_states_is_kept_then_read(engine: Engine, tmp_path: Path) -> None:
    cve = "CVE-2026-20001"
    live = maven("GHSA-2238-cccc-cccc")  # the live record names no alias and no fix
    served = {
        live.identifier: osv_document(maven(live.identifier, aliases=(cve,))),
        cve: osv_document(maven(cve, references=(FIX,))),
    }
    prepared, exposure = prepared_from(engine, tmp_path, live, kept=DAILY, served=served)
    assert prepared.document("1").metadata.vulnerable_symbols == ("org.lib.Parser#parse",)
    assert prepared.symbols is not None and prepared.symbols.gaps == ()
    assert exposure.stored_document("osv-record", cve) is not None


def lib_record(identifier: str, *symbols: str, aliases: tuple[str, ...] = ()) -> AdvisoryRecord:
    return maven(identifier, aliases=aliases).model_copy(
        update={
            "affected": tuple(
                p.model_copy(update={"symbols": symbols}) for p in maven(identifier).affected
            )
        }
    )


def test_a_kept_document_stating_another_record_is_a_gap_never_its_symbols(
    engine: Engine,
) -> None:
    asked, other = "RUSTSEC-2026-0002", "RUSTSEC-2026-0009"
    stranger = maven(other, references=(FIX,)).model_copy(
        update={
            "affected": (AffectedPackage(ecosystem=Ecosystem.CARGO, name="x", symbols=("x::f",)),)
        }
    )
    forge = Forge({"abc1234": LIB_PATCH}, LIB_FILES)
    exposure = mining(engine, forge, maven(asked), kept={asked: osv_document(stranger)})
    found = resolved(exposure, asked, include_fix_commits=True)
    assert (found.symbols, found.fix_commits, forge.asked) == ((), (), [])
    assert found.gaps == (f"{asked}: its kept osv-record document states {other}, not {asked}",)


def test_an_alias_chain_is_followed_to_a_budget_and_the_rest_is_a_gap(engine: Engine) -> None:
    chain = [f"GO-2026-{1000 + n}" for n in range(20)]
    records = [
        lib_record(c, f"org.lib.Parser#m{n}", aliases=(chain[n + 1],) if n + 1 < len(chain) else ())
        for n, c in enumerate(chain)
    ]
    exposure = mining(engine, Forge({}), *records, lookup=Lookup(records[0]))
    found = resolved(exposure, chain[0])
    assert len(found.symbols) == MAX_KEPT_NAMES
    assert found.gaps[-1] == (
        f"1 alias or upstream id(s) past {MAX_KEPT_NAMES} unread: {chain[MAX_KEPT_NAMES]}"
    )


def test_a_damaged_manifest_is_a_gap_and_prepare_still_returns(
    engine: Engine, tmp_path: Path
) -> None:
    advisory = maven("GHSA-2239-cccc-cccc", references=(FIX,))
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = mining(engine, Forge({"abc1234": LIB_PATCH}, LIB_FILES), advisory, kept=DAILY)
    store = _STORES[id(engine)]
    for key in list(store.list("feeds/ghsa/manifests/")):
        store.put(key, b'{"damaged": true}')  # its bytes no longer match the recorded digest
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.lib/lib@1.0.0"}]}
        ).encode(),
        app.id,
    )
    record = exposure.find_advisory(advisory.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    assert prepared.symbols is not None and prepared.symbols.note == NOT_KEPT
    assert [s.symbol for s in prepared.symbols.symbols] == ["org.lib.Parser#parse"]
    keep_gap, read_gap = prepared.symbols.gaps
    assert keep_gap.startswith("GHSA-2239-cccc-cccc: not kept in ghsa (")
    assert read_gap.startswith("GHSA-2239-cccc-cccc: its kept ghsa document is unreadable (")


def test_the_impact_path_uses_the_kept_documents_published_symbols_not_the_live_ones(
    engine: Engine, tmp_path: Path
) -> None:
    live = lib_record("GHSA-223c-cccc-cccc", "org.lib.Parser#live")
    kept = {live.identifier: osv_document(lib_record(live.identifier, "org.lib.Parser#parse"))}
    prepared, _ = prepared_from(engine, tmp_path, live, kept={**DAILY, **kept}, served={})
    assert prepared.evidence.symbol_usage_scan == "symbols_used"  # `p.parse(x)` in the checkout
    assert prepared.document("1").metadata.vulnerable_symbols == ("org.lib.Parser#parse",)


def test_a_symbol_published_only_by_a_kept_alias_reaches_the_scan(
    engine: Engine, tmp_path: Path
) -> None:
    cve = "CVE-2026-30001"
    live = maven("GHSA-223f-cccc-cccc", aliases=(cve,))  # publishes nothing itself
    served = {
        live.identifier: osv_document(live),
        cve: osv_document(lib_record(cve, "org.lib.Parser#parse")),
    }
    prepared, _ = prepared_from(engine, tmp_path, live, kept=DAILY, served=served)
    assert prepared.evidence.symbol_usage_scan == "symbols_used"
    assert prepared.document("1").metadata.vulnerable_symbols == ("org.lib.Parser#parse",)
    assert prepared.symbols is not None and prepared.symbols.symbols[0].source == "published"


def test_a_failed_keep_for_a_go_advisory_keeps_its_published_symbols_marked_never_kept(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = mining(engine, Forge({}), GO_PUBLISHED, kept={})  # no manifest yet
    exposure.ingest_sbom(sbom(("google.golang.org/grpc", "v1.56.2")), app.id)
    record = exposure.find_advisory(AdvisoryIdentifier(GHSA))
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    assert prepared.symbols is not None and prepared.symbols.note == NOT_KEPT
    assert [(s.symbol, s.source) for s in prepared.symbols.symbols] == [
        ("grpc.Server.Serve", "published")
    ]
    gaps = prepared.symbols.gaps
    assert gaps[0].startswith(f"{GHSA}: not kept (ghsa: no documents kept yet")
    assert unkept(GHSA, "ghsa") in gaps  # the record itself was never kept, nor read live


def test_the_stored_impact_record_says_fallback_symbols_were_not_kept(
    engine: Engine, tmp_path: Path
) -> None:
    advisory = maven("GHSA-223g-cccc-cccc", references=(FIX,))
    prepared, _ = prepared_from(engine, tmp_path, advisory, kept=DAILY, served={})
    doc = prepared.document("1")
    assert doc.metadata.vulnerable_symbols == ("org.lib.Parser#parse",)
    [repo] = doc.repos
    assert (
        f"{NOT_KEPT} (2 keep gap(s), first: GHSA-223g-cccc-cccc: not kept in ghsa (HTTP 404))"
        in repo.evidence.notes
    )


def test_a_kept_advisorys_stored_impact_record_carries_no_not_kept_note(
    engine: Engine, tmp_path: Path
) -> None:
    advisory = maven("GHSA-223h-cccc-cccc", references=(FIX,))
    served = {advisory.identifier: osv_document(advisory)}
    prepared, _ = prepared_from(engine, tmp_path, advisory, kept=DAILY, served=served)
    [repo] = prepared.document("1").repos
    assert NOT_KEPT not in (repo.evidence.notes or "")


def prepared_through(
    engine: Engine,
    tmp_path: Path,
    live: AdvisoryRecord,
    forge: Forge,
    served: Mapping[str, bytes],
    source: str = "import org.lib.Parser;\nclass App { void f() { p.parse(x); } }\n",
) -> ImpactInput:
    [app] = refs(engine, 1)
    assert app.id is not None
    exposure = mining(engine, forge, live, kept=DAILY, served=served)
    exposure.ingest_sbom(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.lib/lib@1.0.0"}]}
        ).encode(),
        app.id,
    )
    (tmp_path / "App.java").write_text(source)
    record = exposure.find_advisory(live.identifier)
    assert record is not None and record.advisory_id is not None
    [prepared] = exposure.prepare(record.advisory_id, app.id, tmp_path)
    return prepared


def test_symbols_a_kept_alias_publishes_never_carry_the_not_kept_mark(
    engine: Engine, tmp_path: Path
) -> None:
    cve = "CVE-2026-40001"
    live = maven("GHSA-223j-cccc-cccc", aliases=(cve,))  # unkept below, and supplies nothing
    served = {cve: osv_document(lib_record(cve, "org.lib.Parser#parse"))}
    prepared = prepared_through(engine, tmp_path, live, Forge({}), served)
    assert prepared.symbols is not None
    assert [s.symbol for s in prepared.symbols.symbols] == ["org.lib.Parser#parse"]
    assert prepared.symbols.note is None
    assert NOT_KEPT not in (prepared.evidence.notes or "")
    assert prepared.symbols.gaps  # the advisory's own document still wasn't kept


def test_an_unkept_fallback_with_only_unsearchable_candidates_still_says_so(
    engine: Engine, tmp_path: Path
) -> None:
    live = maven("GHSA-223m-cccc-cccc", references=(FIX,))  # unkept: OSV serves nothing
    forge = parser_fix("static { n = 1; }", "static { n = 2; }")
    prepared = prepared_through(engine, tmp_path, live, forge, served={})
    assert prepared.symbols is not None and prepared.symbols.symbols == ()
    assert prepared.symbols.note == f"{NOT_KEPT}; {UNSEARCHABLE}"
    assert NOT_KEPT in (prepared.evidence.notes or "")
    assert f"{UNSEARCHED}: org.lib.Parser#<clinit>" in (prepared.evidence.notes or "")


def test_a_kept_alias_for_another_package_never_supplies_this_packages_fix_symbols(
    engine: Engine, tmp_path: Path
) -> None:
    cve = "CVE-2026-40002"
    live = maven("GHSA-223p-cccc-cccc", aliases=(cve,))
    other = AdvisoryRecord(
        identifier=AdvisoryIdentifier(cve),
        affected=(AffectedPackage(ecosystem=Ecosystem.MAVEN, name="org.other:other"),),
        references=(FIX,),
        source=f"osv/{cve}",
    )
    forge = Forge({"abc1234": LIB_PATCH}, LIB_FILES)
    prepared = prepared_through(engine, tmp_path, live, forge, {cve: osv_document(other)})
    assert prepared.symbols is not None and prepared.symbols.symbols == ()
    assert f"{cve}: fix commits not mined; it names maven/org.other:other" in prepared.symbols.gaps
    assert prepared.evidence.symbol_usage_scan is None  # `p.parse(x)` is never searched for
    assert forge.asked == []
