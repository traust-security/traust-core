"""ExposureService.prepare and record on SQLite and Postgres: the recorded syft sample against the
real grpc advisory, then each piece of evidence and what record files."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator, Sequence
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
)
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.inventory import RepositoryRef
from traust_core.v1.models.observation import ComparisonStatus
from traust_core.v1.models.values import HttpsRepoUrl
from traust_core.v1.models.vocabulary import (
    DependencyEvidenceLevel,
    Ecosystem,
    ImpactBinaryStringScan,
    ImpactGovulncheck,
    ImpactManifestScan,
    ImpactTier,
    SourceType,
)
from traust_core.v1.providers.base import Acquisition, ProviderRegistry, Readiness, Result
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.feeds import FeedProvider
from traust_core.v1.providers.impact import CommandAnalyzer, SourceScanAnalyzer
from traust_core.v1.providers.osv import parse_osv
from traust_core.v1.providers.process import ProcessOutputLimit, ProcessRunner
from traust_core.v1.providers.sources import Commit, CommitFile, SourceError
from traust_core.v1.providers.tools import ToolRequest
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import (
    InMemoryObjectStore,
    LocalObjectStore,
    ObjectKey,
    ObjectStore,
)
from traust_core.v1.services.exposure import (
    REACHED_THROUGH,
    SHARED_FIX,
    UNKNOWN_COVERAGE,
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
    uow = uow or SqlTraustUnitOfWork(engine)
    return ExposureService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy(), packages=StoredPackages()),
        feeds=ProviderRegistry[FeedProvider]("feed"),
        objects=objects or InMemoryObjectStore(),
        advisories=Lookup(*(records or (GRPC,))),  # type: ignore[arg-type]
        portfolio=PortfolioService(uow, PortfolioPolicy()),
        clock=FixedClock(AT),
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
    assert (recorded.classification, recorded.finding_id, recorded.advisory_id) == (
        "inconclusive",
        None,
        found,
    )
    assert exposure.record(app.id, doc, provenance()) == recorded
    with SqlTraustUnitOfWork(engine) as uow:
        assessment = uow.assessments.get(recorded.assessment_id)
        assert (assessment.kind, assessment.assessor, assessment.assessor_version) == (
            "impact",
            "impact-analysis",
            "1.0.0-abc1234",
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
    bare = AdvisoryRecord(identifier=AdvisoryIdentifier("GHSA-bare-0000-0000"), source="s")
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
    affected = int(expected == "affected")
    assert record_counts(engine) == before | {
        "assessments": before["assessments"] + 1,
        "artifacts": before["artifacts"] + 1,
        "findings": before["findings"] + affected,
        "occurrences": before["occurrences"] + affected,
        "finding_labels": before["finding_labels"] + affected,
    }
    with SqlTraustUnitOfWork(engine) as uow:
        assessment = uow.assessments.get(recorded.assessment_id)
        assert (assessment.assessor_version, assessment.occurred_at) == (
            "1.0.0-l4",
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
        if expected == "affected":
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
    """A tier double: reports `found` for Go, and records each checkout it looked at."""

    name = "govulncheck"
    tier = ImpactTier.GOVULNCHECK
    ecosystems = frozenset({Ecosystem.GO})
    level = DependencyEvidenceLevel.SYMBOL

    def __init__(self, found: ImpactEvidence, ready: bool = True) -> None:
        self.found, self.ready, self.seen = found, ready, []

    def check(self) -> Readiness:
        return Readiness(ready=self.ready, detail="" if self.ready else "not on PATH")

    def evidence(self, query: ImpactQuery, request: ToolRequest) -> Result[ImpactEvidence]:
        self.seen.append(request.workspace)
        return Result(self.found, Acquisition(provider=self.name, acquired_at=AT))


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


def test_a_tier_that_cant_run_says_so_and_decides_nothing(engine: Engine, tmp_path: Path) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    tier = Analyzer(REACHED, ready=False)
    exposure = analyzing(engine, tier)
    exposure.ingest_sbom(SAMPLE, app.id)
    [prepared] = exposure.prepare(advisory_id(exposure), app.id, tmp_path)
    assert tier.seen == []
    assert prepared.evidence.notes == "govulncheck skipped: not on PATH"
    assert (prepared.evidence.evidence_level, prepared.tiers) == ("none", ("L1",))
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
        identifier=AdvisoryIdentifier("GHSA-surf-0000-0000"),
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
    """A source double: commit patches by sha; a sha it doesn't know can't be read."""

    name = "forge"

    def __init__(self, patches: dict[str, list[tuple[str, str]]]) -> None:
        self.patches, self.asked = patches, []

    def commit(self, repo: HttpsRepoUrl, sha: str) -> Result[Commit]:
        self.asked.append((str(repo), sha))
        if sha not in self.patches:
            raise SourceError("not found", ComparisonStatus.ERROR)
        files = tuple(CommitFile(filename=f, patch=p) for f, p in self.patches[sha])
        return Result(Commit(sha=sha, files=files), Acquisition(provider="forge", acquired_at=AT))


FIX = "https://github.com/org/lib/commit/abc1234"
LIB_PATCH = [("src/main/java/org/lib/Parser.java", "+    public Node parse(String s) {")]


def mining(
    engine: Engine, forge: Forge | None, *records: AdvisoryRecord, lookup: Lookup | None = None
) -> ExposureService:
    uow = SqlTraustUnitOfWork(engine)
    return ExposureService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy(), packages=StoredPackages()),
        feeds=ProviderRegistry[FeedProvider]("feed"),
        objects=InMemoryObjectStore(),
        advisories=lookup or Lookup(*records),  # type: ignore[arg-type]
        portfolio=PortfolioService(uow, PortfolioPolicy()),
        clock=FixedClock(AT),
        analyzers=(SourceScanAnalyzer(FixedClock(AT)),),
        sources=forge,  # type: ignore[arg-type]
    )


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


def resolved(exposure: ExposureService, identifier: str) -> SymbolResolution:
    record = exposure.find_advisory(AdvisoryIdentifier(identifier))
    assert record is not None and record.advisory_id is not None
    return exposure.resolve_symbols(record.advisory_id)


def test_go_symbols_are_what_the_advisory_publishes(engine: Engine) -> None:
    go = GRPC.model_copy(
        update={
            "affected": (GRPC.affected[0].model_copy(update={"symbols": ("grpc.Server.Serve",)}),)
        }
    )
    forge = Forge({})
    found = resolved(mining(engine, forge, go), GHSA)
    assert (found.status, [s.symbol for s in found.symbols], forge.asked) == (
        "resolved",
        ["grpc.Server.Serve"],
        [],
    )
    assert found.symbols[0].source == "published"


def test_the_fix_commit_on_an_alias_supplies_the_symbols(engine: Engine) -> None:
    forge = Forge({"abc1234": LIB_PATCH})
    exposure = mining(
        engine,
        forge,
        maven("GHSA-lib0-0000-0000", aliases=("CVE-2026-1",)),
        maven("CVE-2026-1", references=(FIX,)),
    )
    found = resolved(exposure, "GHSA-lib0-0000-0000")
    assert found.status == "resolved" and found.fix_commits == (FIX,)
    assert [(s.symbol, s.confidence, s.reference) for s in found.symbols] == [
        ("org.lib.Parser#parse", "high", FIX)
    ]
    assert forge.asked == [("https://github.com/org/lib", "abc1234")]


def test_unresolved_says_why_never_none(engine: Engine) -> None:
    pull = "https://github.com/org/lib/pull/9"
    no_fix = resolved(
        mining(engine, Forge({}), maven("GHSA-none-0000-0000", references=(pull,))),
        "GHSA-none-0000-0000",
    )
    assert (no_fix.status, no_fix.note) == (
        "no_fix_commit",
        "1 pull request reference(s), not followed",
    )
    data_fix = resolved(
        mining(
            engine,
            Forge({"abc1234": [("src/deny.json", "+bad")]}),
            maven("GHSA-data-0000-0000", references=(FIX,)),
        ),
        "GHSA-data-0000-0000",
    )
    assert data_fix.status == "no_symbols_in_diff" and "data fix" in (data_fix.note or "")


class FlakyLookup(Lookup):
    def record(self, identifier: AdvisoryIdentifier) -> Result[AdvisoryRecord | None]:
        if identifier == "CVE-2026-9":
            raise ServiceError("osv down", status=503)
        return super().record(identifier)


def test_unreadable_aliases_or_commits_are_degraded_not_empty(engine: Engine) -> None:
    flaky = FlakyLookup(maven("GHSA-flak-0000-0000", aliases=("CVE-2026-9",)))
    exposure = mining(engine, Forge({}), lookup=flaky)
    assert resolved(exposure, "GHSA-flak-0000-0000").status == "degraded"
    other = "https://example.org/x/y/commit/abc1234"
    unread = resolved(
        mining(engine, Forge({}), maven("GHSA-unrd-0000-0000", references=(FIX, other))),
        "GHSA-unrd-0000-0000",
    )
    assert unread.status == "degraded" and FIX in (unread.note or "")


def test_mining_needs_a_source_provider(engine: Engine) -> None:
    with pytest.raises(ConfigError, match="source provider"):
        resolved(
            mining(engine, None, maven("GHSA-nsrc-0000-0000", references=(FIX,))),
            "GHSA-nsrc-0000-0000",
        )


def test_a_checkout_scan_uses_the_mined_symbols_and_records_them(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    advisory = maven("GHSA-scan-0000-0000", references=(FIX,))
    exposure = mining(engine, Forge({"abc1234": LIB_PATCH}), advisory)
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
    assert doc.metadata.advisory_sources == ("osv/GHSA-scan-0000-0000", FIX)


def test_judged_symbols_join_the_mined_ones_and_the_feature_description_is_kept(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    advisory = maven("GHSA-jdgd-0000-0000", references=(FIX,))
    exposure = mining(engine, Forge({"abc1234": LIB_PATCH}), advisory)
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
    single = maven("GHSA-twoo-0000-0000", references=(FIX,))
    other = single.affected[0].model_copy(update={"name": "org.other:other"})
    advisory = single.model_copy(update={"affected": (*single.affected, other)})
    forge = Forge({"abc1234": LIB_PATCH})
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


def test_a_command_plugin_feeds_evidence_through_the_interface() -> None:
    doc = json.dumps({"source_import_scan": "imports_found", "notes": "site scan"}).encode()
    process = StubProcess(doc)
    plugin = CommandAnalyzer(
        name="site-scanner",
        ecosystem=Ecosystem.NPM,
        level=DependencyEvidenceLevel.SYMBOL_USAGE,
        tier=ImpactTier.SOURCE_SCAN,
        run=["site-scanner", "--json"],
        process=process,  # type: ignore[arg-type]
        clock=FixedClock(AT),
    )
    found = None
    for version in ("4.17.20", "4.17.15"):  # one query per installed version
        query = ImpactQuery(
            advisory=LODASH,
            package=AffectedPackage(ecosystem=Ecosystem.NPM, name="lodash"),
            version=Version(version),
        )
        found = plugin.evidence(query, ToolRequest(workspace=Path("/tmp/checkout"))).data
        # the query's operands follow `--`; the version sits in its documented place
        assert process.argv == [
            "site-scanner",
            "--json",
            "--",
            "npm",
            "lodash",
            version,
            "/tmp/checkout",
        ]
    assert found is not None and found.source_import_scan == "imports_found"


def _plugin(doc: bytes, level: DependencyEvidenceLevel) -> CommandAnalyzer:
    return CommandAnalyzer(
        name="site-scanner",
        ecosystem=Ecosystem.NPM,
        level=level,
        tier=ImpactTier.SOURCE_SCAN,
        run=["site-scanner"],
        process=StubProcess(doc),  # type: ignore[arg-type]
        clock=FixedClock(AT),
    )


_NPM_QUERY = ImpactQuery(
    advisory=LODASH, package=AffectedPackage(ecosystem=Ecosystem.NPM, name="lodash")
)


def test_invalid_plugin_output_never_echoes_what_it_printed() -> None:
    secret = "sk-live-0123456789abcdef"
    doc = json.dumps({"symbol_usage_scan": secret}).encode()
    with pytest.raises(ValidationError) as error:
        _plugin(doc, DependencyEvidenceLevel.SYMBOL).evidence(
            _NPM_QUERY, ToolRequest(workspace=Path("/tmp/checkout"))
        )
    assert secret not in str(error.value)
    assert error.value.__cause__ is not None  # kept for the logs, out of the answer


@pytest.mark.parametrize(
    ("level", "printed"),
    [
        (DependencyEvidenceLevel.MANIFEST, {"symbol_usage_scan": "symbols_used"}),
        (DependencyEvidenceLevel.BINARY, {"feature_pattern_matches": 3}),
        (DependencyEvidenceLevel.SYMBOL_USAGE, {"feature_pattern_matches": 1}),
        (DependencyEvidenceLevel.SYMBOL, {"l1_version_in_range": False}),  # core's own field
    ],
    ids=["manifest emits symbol usage", "binary emits a feature match",
         "symbol-usage emits a feature match", "any plug-in states the L1 range"],
)  # fmt: skip
def test_a_plugin_emitting_above_its_level_is_refused(
    level: DependencyEvidenceLevel, printed: dict[str, object]
) -> None:
    with pytest.raises(ValidationError, match="can never claim more than its declared level"):
        _plugin(json.dumps(printed).encode(), level).evidence(
            _NPM_QUERY, ToolRequest(workspace=Path("/tmp/checkout"))
        )


def test_plugin_output_past_its_cap_fails_without_buffering_it(tmp_path: Path) -> None:
    # `yes` repeats its operands forever: the bounded runner stops it at the cap
    plugin = CommandAnalyzer(
        name="flood",
        ecosystem=Ecosystem.NPM,
        level=DependencyEvidenceLevel.SYMBOL,
        tier=ImpactTier.SOURCE_SCAN,
        run=["yes"],
        process=ProcessRunner(["yes"], timeout_seconds=20),
        clock=FixedClock(AT),
    )
    with pytest.raises(ProcessOutputLimit):
        plugin.evidence(_NPM_QUERY, ToolRequest(workspace=tmp_path))


def test_a_sub_symbol_plugin_cannot_emit_reachability() -> None:
    doc = json.dumps({"govulncheck": "symbol_reachable"}).encode()
    plugin = CommandAnalyzer(
        name="site-scanner",
        ecosystem=Ecosystem.NPM,
        level=DependencyEvidenceLevel.MANIFEST,
        tier=ImpactTier.SOURCE_SCAN,
        run=["site-scanner"],
        process=StubProcess(doc),  # type: ignore[arg-type]
        clock=FixedClock(AT),
    )
    query = ImpactQuery(
        advisory=LODASH,
        package=AffectedPackage(ecosystem=Ecosystem.NPM, name="lodash"),
    )
    with pytest.raises(ValidationError, match="can never claim"):
        plugin.evidence(query, ToolRequest(workspace=Path("/tmp/checkout")))


class _Unlevelled:
    """An analyzer missing the protocol's evidence level."""

    name = "legacy-tier"
    tier = ImpactTier.SOURCE_SCAN
    ecosystems = frozenset({Ecosystem.NPM})

    def check(self) -> Readiness:
        return Readiness(ready=True)

    def evidence(self, query: ImpactQuery, request: ToolRequest) -> Result[ImpactEvidence]:
        return Result(ImpactEvidence(), Acquisition(provider=self.name, acquired_at=AT))


def test_an_analyzer_without_an_evidence_level_is_refused_when_wired(engine: Engine) -> None:
    with pytest.raises(ConfigError, match="declares no evidence level"):
        analyzing(engine, _Unlevelled())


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
    found = SourceScanAnalyzer(FixedClock(AT)).evidence(query, ToolRequest(workspace=tmp_path))
    assert found.data.observed_level() is None


def test_a_query_carries_the_installed_version_it_was_prepared_for(
    engine: Engine, tmp_path: Path
) -> None:
    [app] = refs(engine, 1)
    assert app.id is not None
    seen: list[ImpactQuery] = []

    class Recording(_Empty):
        def evidence(self, query: ImpactQuery, request: ToolRequest) -> Result[ImpactEvidence]:
            seen.append(query)
            return super().evidence(query, request)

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
    for document in documents.values():
        saved = exposure.record(ref.id, document, provenance())
        assert exposure.record(ref.id, document, provenance()) == saved
    after = record_counts(engine)
    assert after["assessments"] == before["assessments"] + 3
    assert after["artifacts"] == before["artifacts"] + 3
    assert len(exposure.packages_affected(record.advisory_id)) == 2
