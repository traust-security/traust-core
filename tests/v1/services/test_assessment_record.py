"""`AssessmentService.record` as a caller outside core reaches it (`Context.services()`): the
document published when provenance names none, the assessment of its kind on the commit."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from typing import Any
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed
from traust_core.v1 import contracts
from traust_core.v1.context import Config, Context
from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    ForbiddenError,
    IntegrityError,
    NotFoundError,
    ValidationError,
)
from traust_core.v1.models.artifacts import (
    ArtifactDocument,
    CloudConfigAuditArtifact,
    FuzzReportArtifact,
    IsolationReviewArtifact,
    PrivProfileArtifact,
    ReportArtifact,
    RepoStateArtifact,
    SecurityAuditArtifact,
    ThreatModelArtifact,
    VulnFindingsArtifact,
)
from traust_core.v1.models.assessment import (
    ASSESSMENT_COMPLETED,
    ASSESSMENT_DEGRADED,
    RECORDED_SCHEMAS,
    REPORT_PROFILES,
    Assessment,
    AssessmentKind,
)
from traust_core.v1.models.common import ArtifactRef, Provenance
from traust_core.v1.models.findings import FindingCandidate
from traust_core.v1.models.identity import IdentitySource, Principal
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.operations import OrderRequest, RunOrder, WorkerId
from traust_core.v1.models.vocabulary import ActorKind, SourceType
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectKey
from traust_core.v1.repositories.objects.store import ObjectRef
from traust_core.v1.services.artifact_publishing import AssessmentLog, PublishSpec, PublishSpecs
from traust_core.v1.services.assessment import AssessmentService
from traust_core.v1.services.ledger import LedgerConfig
from traust_core.v1.services.reporting import ReportingService, ReportValidation
from traust_core.v1.services.reporting.checks import HARNESS_VERSION_SINCE

FIXTURES = Path(__file__).parents[2] / "fixtures"
WHEN = datetime(2026, 10, 23, 9, tzinfo=UTC)


def fixture(path: str) -> bytes:
    return (FIXTURES / path).read_bytes()


def widget_report() -> dict[str, Any]:
    """`reporting/widget-report.json` as a report states it now, with no finding fingerprints
    (D40); the file keeps its synthetic stamps for the SARIF golden."""
    body: dict[str, Any] = json.loads(fixture("reporting/widget-report.json"))
    for finding in body["findings"]:
        finding.pop("fingerprint", None)
        finding.pop("fingerprint_algo", None)
    return body


REPORT_CHECKS = ReportingService((), None)


@pytest.fixture
def unchecked(monkeypatch: pytest.MonkeyPatch) -> None:
    """Record as Core did before it ran the report checks, when a report's rows could share a
    label: the stores still hold such reports."""
    monkeypatch.setattr(ReportingService, "check", lambda _, doc: ReportValidation(doc.name))


def checked(body: dict[str, Any]) -> dict[str, Any]:
    """`body` as Core's report checks accept it: a repository, the summaries and roadmap its
    findings imply, a disposition's validity on its finding, and the sections its harness
    version may require."""
    body = copy.deepcopy(body)
    findings = body["findings"]
    severities = ("critical", "high", "medium", "low", "informational")
    ids = {s: [f["id"] for f in findings if f["severity"] == s] for s in severities}
    for finding in findings:
        if "disposition" in finding:
            finding["validation_status"] = finding["disposition"]["validity"]
    body["metadata"] = {"repository": "https://github.com/example/widget", **body["metadata"]}
    body["executive_summary"] = {
        **body["executive_summary"],
        "severity_counts": {s: len(ids[s]) for s in severities},
    }
    body["findings_summary"] = [
        {"severity": s, "count": len(ids[s]), "finding_ids": ids[s]}
        for s in severities
        if s != "informational" or ids[s]
    ]
    if addresses := list(dict.fromkeys(f["id"] for f in findings)):
        body["remediation_roadmap"] = [
            {**item, "addresses": addresses} for item in body["remediation_roadmap"]
        ]
    body.setdefault("peach_isolation_review", {"applicable": False, "rationale": "One tenant."})
    if body["metadata"].get("audit_profile") == "code":
        body.setdefault(
            "review_surface_coverage",
            {
                surface: {"status": "not_applicable", "note": "Not exposed by the widget."}
                for surface in contracts.enum_values("review-surface")
            },
        )
    return body


IMAGE_DIGEST = "0123456789abcdef" * 4
REPOSITORIES = {
    AssessmentKind.SECURE_CODE_CANONICAL: "https://github.com/example/widget",
    AssessmentKind.CONTAINER: f"registry.example.test/widget/widget-operator@sha256:{IMAGE_DIGEST}",
    AssessmentKind.RPM: "https://git.example.test/rpms/widget",
}


def profiled(doc: ReportArtifact, kind: AssessmentKind) -> ReportArtifact:
    """`doc` as `kind`'s skill writes it (`REPORT_PROFILES`): its profile and repository, and
    for a container audit its image digest as the commit and no git ref; other kinds as is."""
    if kind not in REPORT_PROFILES:
        return doc
    body = json.loads(doc.payload)
    metadata = {
        **body["metadata"],
        "audit_profile": str(REPORT_PROFILES[kind]),
        "repository": REPOSITORIES[kind],
    }
    if kind == AssessmentKind.CONTAINER:
        metadata = {k: v for k, v in metadata.items() if k not in ("ref", "ref_kind")}
        metadata["commit"] = IMAGE_DIGEST
    body["metadata"] = metadata
    return type(doc).from_document(body)


ISOLATION = IsolationReviewArtifact.parse(fixture("assessments/widget-isolation-review.json"))
_report_body = json.loads(fixture("assessments/widget-audit-report.json"))
REPORT = ReportArtifact.from_document(
    checked(
        {
            **_report_body,
            "remediation_roadmap": [
                {**item, "priority": "p3", "effort": None}
                for item in _report_body["remediation_roadmap"]
            ],
        }
    )
)
CONTAINER_REPORT = profiled(REPORT, AssessmentKind.CONTAINER)
PROFILE = PrivProfileArtifact.parse(fixture("assessments/widget-operator-priv-profile.json"))
_threat_body = json.loads(fixture("assessments/widget-threat-model.json"))
THREATS = ThreatModelArtifact.from_document(
    {
        **_threat_body,
        "mitigations": [{**m, "effort": "s"} for m in _threat_body["mitigations"]],
    }
)

RECORDABLE: list[tuple[AssessmentKind, ArtifactDocument]] = [
    (AssessmentKind.SECURE_CODE_CANONICAL, SecurityAuditArtifact.parse(REPORT.payload)),
    (AssessmentKind.CONTAINER, CONTAINER_REPORT),
    (AssessmentKind.RPM, profiled(SecurityAuditArtifact.parse(REPORT.payload), AssessmentKind.RPM)),
    (AssessmentKind.BENCHMARK_AUDIT, SecurityAuditArtifact.parse(REPORT.payload)),
    (
        AssessmentKind.VULN_SCAN_CANONICAL,
        VulnFindingsArtifact.parse(fixture("assessments/widget-vuln-findings.json")),
    ),
    (AssessmentKind.THREAT_MODEL_CANONICAL, THREATS),
    (AssessmentKind.ISOLATION_REVIEW_CANONICAL, ISOLATION),
    (AssessmentKind.PRIV_PROFILE_CANONICAL, PROFILE),
    (
        AssessmentKind.CLOUD_CONFIG_CANONICAL,
        CloudConfigAuditArtifact.parse(fixture("cloud_config/myrepo-cloud-config-audit.json")),
    ),
    (AssessmentKind.FUZZ, FuzzReportArtifact.parse(fixture("assessments/widget-fuzz-report.json"))),
]
REPORT_KINDS = [
    AssessmentKind.SECURE_CODE_CANONICAL,
    AssessmentKind.CONTAINER,
    AssessmentKind.RPM,
    AssessmentKind.BENCHMARK_AUDIT,
]
DEPRECATED_VALIDITY = ["not_verified", "corrected", "hardening", "true_positive"]


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as eng:
        yield eng


@pytest.fixture
def context(engine: Engine, tmp_path: Path) -> Context:
    ctx = Context(Config(home=tmp_path))
    ctx.__dict__["database"] = engine
    return ctx


def ledger_writer(context: Context) -> Context:
    writer = Context(context.config.model_copy(update={"ledger": LedgerConfig()}))
    writer.__dict__["database"] = context.database
    return writer


@pytest.fixture
def ref(engine: Engine) -> UUID:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        # Onboarded (a default line), so the subject gate admits orders for the repository;
        # the repository the fixture report names.
        repository = seed.repository(url=REPOSITORIES[AssessmentKind.SECURE_CODE_CANONICAL])
        saved = seed.repository_ref(repository, is_default=True)
        uow.commit()
    assert saved.id is not None
    return saved.id


def provenance(artifact: ArtifactRef | None = None) -> Provenance:
    return Provenance(
        run_id=uuid4(), artifact=artifact, source=SourceType.INTERACTIVE, occurred_at=WHEN
    )


def record(
    context: Context,
    doc: ArtifactDocument,
    ref: UUID,
    kind: AssessmentKind,
    artifact: ArtifactRef | None = None,
    status: str = ASSESSMENT_COMPLETED,
) -> Assessment:
    return context.services().assessment.record(
        doc,  # type: ignore[arg-type]
        ref,
        kind,
        "skill:test",
        "0.1.0",
        provenance(artifact),
        status=status,
    )


def publish(context: Context, doc: ArtifactDocument) -> ArtifactRef:
    return context.artifact_publisher(PublishSpecs(PublishSpec(type(doc)))).publish_ref(doc)


def test_every_audit_kind_is_exercised() -> None:
    # tool_scan (code-facts) and repo-state run through record in their owners' tests
    owned = {AssessmentKind.TOOL_SCAN, AssessmentKind.REPO_STATE_CANONICAL}
    assert {k for k, _ in RECORDABLE} == set(RECORDED_SCHEMAS) - owned


@pytest.mark.parametrize(("kind", "doc"), RECORDABLE, ids=[k for k, _ in RECORDABLE])
def test_an_unpublished_document_is_published_and_held_by_the_assessment(
    context: Context, ref: UUID, kind: AssessmentKind, doc: ArtifactDocument
) -> None:
    assessment = record(context, doc, ref, kind)

    assert (assessment.repository_ref_id, assessment.kind, assessment.status) == (
        ref,
        kind,
        ASSESSMENT_COMPLETED,
    )
    assert (assessment.assessor, assessment.assessor_version, assessment.occurred_at) == (
        "skill:test",
        "0.1.0",
        WHEN,
    )
    with SqlTraustUnitOfWork(context.database) as uow:
        [held] = uow.artifacts.list_for_assessment(assessment.id, kind=doc.schema)  # type: ignore[arg-type]
        published = uow.artifacts.find(None, sha256_hex(doc.payload))
    assert (held.kind, held.digest) == (doc.schema, sha256_hex(doc.payload))
    assert published is not None and published.uri == held.uri
    stored = context.object_store.get(context.object_store.stat(ObjectKey.parse(held.uri)))
    assert stored == doc.payload


def test_the_same_run_again_is_the_same_assessment(context: Context, ref: UUID) -> None:
    first = record(context, ISOLATION, ref, AssessmentKind.ISOLATION_REVIEW_CANONICAL)
    again = record(context, ISOLATION, ref, AssessmentKind.ISOLATION_REVIEW_CANONICAL)

    assert again == first
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == [first]
        assert len(uow.artifacts.list_for_assessment(first.id)) == 1  # type: ignore[arg-type]


def test_the_same_document_from_a_later_run_is_a_new_assessment(
    context: Context, ref: UUID
) -> None:
    first = record(context, ISOLATION, ref, AssessmentKind.ISOLATION_REVIEW_CANONICAL)
    later = context.services().assessment.record(
        ISOLATION,
        ref,
        AssessmentKind.ISOLATION_REVIEW_CANONICAL,
        "skill:test",
        "0.1.0",
        provenance().model_copy(update={"occurred_at": WHEN + timedelta(days=1)}),
    )

    assert later.id != first.id
    assert (
        context.services().assessment.latest(ref, AssessmentKind.ISOLATION_REVIEW_CANONICAL)
        == later
    )


def test_one_report_recorded_as_two_kinds_is_two_assessments_over_one_published_copy(
    context: Context, ref: UUID
) -> None:
    container = record(context, CONTAINER_REPORT, ref, AssessmentKind.CONTAINER)
    benchmark = record(context, CONTAINER_REPORT, ref, AssessmentKind.BENCHMARK_AUDIT)

    assert container.id != benchmark.id
    with SqlTraustUnitOfWork(context.database) as uow:
        uris = {
            row.uri
            for a in (container, benchmark)
            for row in uow.artifacts.list_for_assessment(a.id)  # type: ignore[arg-type]
        }
    assert len(uris) == 1


def test_a_secure_code_report_records_its_findings_and_a_rerecord_adds_nothing(
    context: Context, ref: UUID
) -> None:
    doc = authored_report()
    body = json.loads(doc.payload)

    saved = record(context, doc, ref, AssessmentKind.SECURE_CODE_CANONICAL)

    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
        findings = uow.findings.list_for_repository(repository_id)
        occurrences = uow.occurrences.list_for_assessment(saved.id)
    assert len(findings) == len(occurrences) == len(body["findings"])
    titles = {f.title for f in findings}
    assert titles == {finding["title"] for finding in body["findings"]}
    assert {o.severity for o in occurrences} <= {
        finding["severity"] for finding in body["findings"]
    }
    with SqlTraustUnitOfWork(context.database) as uow:
        where = uow.locations.list_for_occurrences([o.id for o in occurrences])  # type: ignore[arg-type]
    assert where, "a report finding keeps its locations"

    again = record(context, doc, ref, AssessmentKind.SECURE_CODE_CANONICAL)
    assert again.id == saved.id  # the same document is the same run
    with SqlTraustUnitOfWork(context.database) as uow:
        assert len(uow.findings.list_for_repository(repository_id)) == len(body["findings"])
        assert len(uow.occurrences.list_for_assessment(saved.id)) == len(body["findings"])


def test_a_document_published_earlier_is_recorded_by_its_reference(
    context: Context, ref: UUID
) -> None:
    published = publish(context, PROFILE)

    assessment = record(
        context,
        PROFILE,
        ref,
        AssessmentKind.PRIV_PROFILE_CANONICAL,
        published,
        ASSESSMENT_DEGRADED,
    )

    assert assessment.status == ASSESSMENT_DEGRADED
    with SqlTraustUnitOfWork(context.database) as uow:
        [held] = uow.artifacts.list_for_assessment(assessment.id)  # type: ignore[arg-type]
    assert held.digest == published.digest


def test_a_reference_to_other_bytes_links_nothing(context: Context, ref: UUID) -> None:
    other = publish(context, THREATS)
    claimed = ArtifactRef(id=other.id, name=ISOLATION.name, digest=sha256_hex(ISOLATION.payload))

    with pytest.raises(IntegrityError, match="doc digest"):
        record(context, ISOLATION, ref, AssessmentKind.ISOLATION_REVIEW_CANONICAL, claimed)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


@pytest.mark.parametrize(
    ("kind", "doc", "error", "match"),
    [
        (AssessmentKind.IMPACT, ISOLATION, ConfigError, "recorded by their owner's door"),
        (AssessmentKind.TRIAGE, REPORT, ConfigError, "recorded by their owner's door"),
        (
            AssessmentKind.PRIV_PROFILE_CANONICAL,
            THREATS,
            ValidationError,
            "holds a operator-priv-profile",
        ),
        (
            AssessmentKind.SECURE_CODE_CANONICAL,
            ISOLATION,
            ValidationError,
            "holds a report document",
        ),
        (
            AssessmentKind.REPO_STATE_CANONICAL,
            RepoStateArtifact.from_document({"observed_at": WHEN.isoformat(), "status": "ok"}),
            ConfigError,
            "unknown artifact 'repo-state'",
        ),
    ],
    ids=["no-schema-kind", "owned-elsewhere", "wrong-schema", "report-kind-wrong-doc", "unwired"],
)
def test_refused_documents_record_nothing(
    context: Context,
    ref: UUID,
    kind: AssessmentKind,
    doc: ArtifactDocument,
    error: type[Exception],
    match: str,
) -> None:
    with pytest.raises(error, match=match):
        record(context, doc, ref, kind)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


def test_an_unknown_commit_publishes_nothing(context: Context) -> None:
    with pytest.raises(NotFoundError):
        record(context, ISOLATION, uuid4(), AssessmentKind.ISOLATION_REVIEW_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.artifacts.find(None, sha256_hex(ISOLATION.payload)) is None


@pytest.mark.parametrize("published_first", [False, True])
def test_new_threat_mitigation_writes_reject_historical_effort_before_recording(
    context: Context, ref: UUID, published_first: bool
) -> None:
    legacy = ThreatModelArtifact.parse(fixture("assessments/widget-threat-model.json"))
    artifact = publish(context, legacy) if published_first else None
    with pytest.raises(ValidationError):
        record(context, legacy, ref, AssessmentKind.THREAT_MODEL_CANONICAL, artifact)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        if not published_first:
            assert uow.artifacts.find(None, sha256_hex(legacy.payload)) is None


def test_unknown_mitigation_size_is_recordable_without_erasing_external_blocking(
    context: Context, ref: UUID
) -> None:
    body = json.loads(THREATS.payload)
    body["mitigations"][0].update(effort=None, blocked_external=True)
    doc = ThreatModelArtifact.from_document(body)
    saved = record(context, doc, ref, AssessmentKind.THREAT_MODEL_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        [held] = uow.artifacts.list_for_assessment(saved.id)
    assert held.id is not None
    restored = context.artifact_publisher(PublishSpecs(PublishSpec(ThreatModelArtifact))).get(
        held.id
    )
    assert restored.payload == doc.payload
    assert restored.mitigations[0].effort is None
    assert restored.mitigations[0].blocked_external is True


@pytest.mark.parametrize("microsecond", [0, 654321])
def test_stored_historical_threat_model_replays_but_cannot_start_a_new_legacy_run(
    context: Context, ref: UUID, microsecond: int
) -> None:
    legacy = ThreatModelArtifact.parse(fixture("assessments/widget-threat-model.json"))
    artifact = publish(context, legacy)
    original = provenance(artifact).model_copy(
        update={"occurred_at": WHEN.replace(microsecond=microsecond)}
    )
    historical, _ = AssessmentLog(SqlTraustUnitOfWork(context.database)).add(
        Assessment(
            repository_ref_id=ref,
            kind=AssessmentKind.THREAT_MODEL,
            status=ASSESSMENT_COMPLETED,
            assessor="skill:test",
            assessor_version="0.1.0",
            occurred_at=original.occurred_at,
        ),
        artifact.id,
        artifact.digest,
    )
    replay = context.services().assessment.record(
        legacy, ref, AssessmentKind.THREAT_MODEL_CANONICAL, "skill:test", "0.1.0", original
    )
    assert replay.id == historical.id
    assert replay.kind == AssessmentKind.THREAT_MODEL_CANONICAL
    with pytest.raises(ValidationError):
        context.services().assessment.record(
            legacy,
            ref,
            AssessmentKind.THREAT_MODEL_CANONICAL,
            "skill:test",
            "0.1.0",
            original.model_copy(
                update={"occurred_at": original.occurred_at + timedelta(milliseconds=1)}
            ),
        )
    with SqlTraustUnitOfWork(context.database) as uow:
        assert [a.id for a in uow.assessments.list_for_ref(ref)] == [historical.id]
    restored = context.artifact_publisher(PublishSpecs(PublishSpec(ThreatModelArtifact))).get(
        artifact.id
    )
    assert restored.payload == legacy.payload
    assert restored.mitigations[0].effort == "S"


def test_mitigation_write_gate_validates_the_actual_bytes_not_a_forged_view(
    context: Context, ref: UUID
) -> None:
    class AlternateThreatDocument(ArtifactDocument, schema=ThreatModelArtifact.schema):
        pass

    legacy = fixture("assessments/widget-threat-model.json")
    forged = AlternateThreatDocument(legacy, json.loads(THREATS.payload))
    assert forged.mitigations[0].effort == "s"
    with pytest.raises(ValidationError):
        record(context, forged, ref, AssessmentKind.THREAT_MODEL_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.artifacts.find(None, sha256_hex(legacy)) is None


def held_roadmap_priorities(context: Context, saved: Assessment) -> list[str]:
    with SqlTraustUnitOfWork(context.database) as uow:
        [held] = uow.artifacts.list_for_assessment(saved.id, kind="report")
    assert held.id is not None
    restored = context.artifact_publisher(PublishSpecs(PublishSpec(ReportArtifact))).get(held.id)
    return [r.priority for r in restored.remediation_roadmap]


def _uppercase_priorities() -> ReportArtifact:
    body = json.loads(CONTAINER_REPORT.payload)
    body["remediation_roadmap"] = [{**i, "priority": "P3"} for i in body["remediation_roadmap"]]
    return ReportArtifact.from_document(body)


def test_a_new_report_records_uppercase_priorities_in_lowercase(
    context: Context, ref: UUID
) -> None:
    uppercase = _uppercase_priorities()
    saved = record(context, uppercase, ref, AssessmentKind.CONTAINER)
    assert held_roadmap_priorities(context, saved) == ["p3"]
    assert record(context, uppercase, ref, AssessmentKind.CONTAINER).id == saved.id
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.artifacts.find(None, sha256_hex(uppercase.payload)) is None


def test_a_report_published_with_uppercase_priorities_is_recorded_as_published(
    context: Context, ref: UUID
) -> None:
    uppercase = _uppercase_priorities()
    saved = record(context, uppercase, ref, AssessmentKind.CONTAINER, publish(context, uppercase))
    assert held_roadmap_priorities(context, saved) == ["P3"]


def stated_repository(context: Context, ref: UUID) -> str:
    """The URL a report recorded on `ref` names in `metadata.repository`."""
    return context.services().portfolio.inventory.resolve(ref)[1].url


def authored_report(
    repository: str = REPOSITORIES[AssessmentKind.SECURE_CODE_CANONICAL],
) -> SecurityAuditArtifact:
    body = widget_report()
    body["metadata"]["repository"] = repository
    body["remediation_roadmap"] = [
        {**item, "priority": "p3", "effort": None} for item in body["remediation_roadmap"]
    ]
    return SecurityAuditArtifact.from_document(checked(body))


@pytest.mark.parametrize("kind", REPORT_KINDS)
@pytest.mark.parametrize("validity", [None, "confirmed", "false_positive", "not_affected"])
def test_report_validity_is_preserved_without_inferring_a_finding_decision(
    context: Context, ref: UUID, kind: AssessmentKind, validity: str | None
) -> None:
    body = json.loads(authored_report().payload)
    for finding in body["findings"]:
        finding.pop("validation_status", None)
        finding.pop("disposition", None)
        if validity is not None:
            finding["validation_status"] = validity
    doc = profiled(SecurityAuditArtifact.from_document(body), kind)

    saved = record(context, doc, ref, kind)

    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
        findings = uow.findings.list_for_repository(repository_id)
        occurrences = uow.occurrences.list_for_assessment(saved.id)
        [held] = uow.artifacts.list_for_assessment(saved.id, kind="report")
        assert all(not uow.decisions.list_for_finding(finding.id) for finding in findings)
    takes_findings = kind in (
        AssessmentKind.SECURE_CODE_CANONICAL,
        AssessmentKind.CONTAINER,
        AssessmentKind.RPM,
    )
    assert len(findings) == len(occurrences) == (len(body["findings"]) if takes_findings else 0)
    views = context.services().findings.list_by_ids([finding.id for finding in findings])
    assert all(view.disposition is None or view.disposition.validity is None for view in views)
    assert all(view.is_open() for view in views)
    restored = context.artifact_publisher(PublishSpecs(PublishSpec(ReportArtifact))).get(held.id)
    assert restored.payload == doc.payload
    for finding in json.loads(restored.payload)["findings"]:
        assert ("validation_status" in finding) is (validity is not None)
        assert finding.get("validation_status") == validity


@pytest.mark.parametrize("kind", REPORT_KINDS)
@pytest.mark.parametrize("validity", DEPRECATED_VALIDITY)
@pytest.mark.parametrize("published_first", [False, True])
def test_new_report_validity_rejects_deprecated_members_without_partial_records(
    context: Context,
    ref: UUID,
    kind: AssessmentKind,
    validity: str,
    published_first: bool,
) -> None:
    body = json.loads(authored_report().payload)
    body["findings"][-1]["validation_status"] = validity
    doc = SecurityAuditArtifact.from_document(body)
    artifact = publish(context, doc) if published_first else None

    with pytest.raises(ValidationError):
        record(context, doc, ref, kind, artifact)

    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.findings.list_for_repository(repository_id) == []
        published = uow.artifacts.find(None, sha256_hex(doc.payload))
        assert tuple(
            uow.connection.scalar(sa.select(sa.func.count()).select_from(table))
            for table in (uow.assessments.table, uow.artifacts.table, uow.occurrences.table)
        ) == (0, int(published_first), 0)
    if artifact is None:
        assert published is None
    else:
        assert published is not None and published.id == artifact.id
        assert (
            context.artifact_publisher(PublishSpecs(PublishSpec(ReportArtifact)))
            .get(artifact.id)
            .payload
            == doc.payload
        )


@pytest.mark.parametrize("kind", [AssessmentKind.CONTAINER, AssessmentKind.RPM])
@pytest.mark.parametrize("validity", DEPRECATED_VALIDITY)
@pytest.mark.parametrize("microsecond", [0, 654321])
def test_recorded_historical_report_validity_replays_exactly_but_cannot_start_a_new_run(
    context: Context, ref: UUID, kind: AssessmentKind, validity: str, microsecond: int
) -> None:
    body = json.loads(authored_report().payload)
    body["findings"][0]["validation_status"] = validity
    body["remediation_roadmap"][0]["priority"] = "P3"
    legacy = SecurityAuditArtifact.from_document(body)
    artifact = publish(context, legacy)
    original = provenance(artifact).model_copy(
        update={"occurred_at": WHEN.replace(microsecond=microsecond)}
    )
    old, held = AssessmentLog(SqlTraustUnitOfWork(context.database)).add(
        Assessment(
            repository_ref_id=ref,
            kind=kind,
            status=ASSESSMENT_COMPLETED,
            assessor="skill:historical",
            assessor_version="0.0.1",
            occurred_at=original.occurred_at,
        ),
        artifact.id,
        artifact.digest,
    )
    services = context.services()
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
        old = uow.assessments.get(old.id)
    services.findings.intake.accept(
        old.id, FindingCandidate.of_report(legacy.findings, repository_id)
    )
    before = services.findings.occurrences(assessment_id=old.id)
    assert len(before) == len(legacy.findings)

    for published in (original, original.model_copy(update={"artifact": None})):
        replay = services.assessment.record(
            legacy, ref, kind, "skill:new-caller", "9.0.0", published
        )
        assert replay == old
        assert services.findings.occurrences(assessment_id=replay.id) == before
    with pytest.raises(ValidationError):
        services.assessment.record(
            legacy,
            ref,
            kind,
            "skill:new-caller",
            "9.0.0",
            original.model_copy(
                update={"occurred_at": original.occurred_at + timedelta(milliseconds=1)}
            ),
        )

    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == [old]
        assert uow.artifacts.list_for_assessment(old.id) == [held]
        assert all(not uow.decisions.list_for_finding(o.finding_id) for o in before)
        assert uow.occurrences.list_for_assessment(old.id) == before
    restored = context.artifact_publisher(PublishSpecs(PublishSpec(ReportArtifact))).get(held.id)
    assert restored.payload == legacy.payload
    assert restored.findings[0].validation_status == validity
    assert restored.remediation_roadmap[0].priority == "P3"


@pytest.mark.parametrize("kind", [AssessmentKind.CONTAINER, AssessmentKind.RPM])
def test_authored_finding_kinds_survive_intake_without_creating_decisions(
    context: Context, ref: UUID, kind: AssessmentKind
) -> None:
    body = json.loads(authored_report().payload)
    body["findings"][0]["kind"] = "weakness"
    body["findings"][1]["kind"] = "vulnerability"
    doc = profiled(SecurityAuditArtifact.from_document(body), kind)

    saved = record(context, doc, ref, kind)

    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
        findings = uow.findings.list_for_repository(repository_id)
        by_title = {finding.title: finding for finding in findings}
        assert by_title[body["findings"][0]["title"]].kind == "weakness"
        assert by_title[body["findings"][1]["title"]].kind == "vulnerability"
        assert by_title[body["findings"][2]["title"]].kind is None
        assert all(not uow.decisions.list_for_finding(finding.id) for finding in findings)
        [held] = uow.artifacts.list_for_assessment(saved.id, kind="report")
    views = context.services().findings.list_by_ids([finding.id for finding in findings])
    assert {view.finding.id: view.finding.kind for view in views} == {
        finding.id: finding.kind for finding in findings
    }
    assert (
        context.object_store.get(context.object_store.stat(ObjectKey.parse(held.uri)))
        == doc.payload
    )
    assert record(context, doc, ref, kind).id == saved.id


def test_report_sizes_priorities_and_independent_blocking_survive_recording(
    context: Context, ref: UUID
) -> None:
    body = json.loads(authored_report().payload)
    for finding, effort, blocking in zip(
        body["findings"],
        ("s", "xl", None),
        ({"blocked_external": False}, {"blocked_external": True}, {}),
        strict=True,
    ):
        finding.update(remediation_effort=effort, **blocking)
    body["remediation_roadmap"] = [
        {
            "priority": "p0",
            "action": "Use parameterized database queries.",
            "addresses": [body["findings"][0]["id"]],
            "effort": None,
            "blocked_external": True,
        },
        {
            "priority": "p4",
            "action": "Retain the independent follow-up action.",
            "addresses": [body["findings"][1]["id"]],
            "effort": "s",
            "blocked_external": False,
        },
    ]
    doc = SecurityAuditArtifact.from_document(body)
    saved = record(context, doc, ref, AssessmentKind.SECURE_CODE_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        [held] = uow.artifacts.list_for_assessment(saved.id, kind="report")
    assert held.id is not None
    restored = context.artifact_publisher(PublishSpecs(PublishSpec(ReportArtifact))).get(held.id)
    assert restored.payload == doc.payload
    assert [f.remediation_effort for f in restored.findings] == ["s", "xl", None]
    assert [f.blocked_external for f in restored.findings] == [False, True, None]
    assert [r.priority for r in restored.remediation_roadmap] == ["p0", "p4"]
    assert [r.effort for r in restored.remediation_roadmap] == [None, "s"]
    assert [r.blocked_external for r in restored.remediation_roadmap] == [True, False]


def _duplicated() -> SecurityAuditArtifact:
    body = json.loads(authored_report().payload)
    body["findings"][1]["id"] = body["findings"][0]["id"]
    return SecurityAuditArtifact.from_document(body)


def test_a_secure_code_report_failing_the_report_checks_records_nothing(
    context: Context, ref: UUID
) -> None:
    doc = _duplicated()
    with pytest.raises(ValidationError, match="Duplicate finding ID: WIDGET-0123456-001"):
        record(context, doc, ref, AssessmentKind.SECURE_CODE_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.artifacts.find(None, sha256_hex(doc.payload)) is None
    assert tuple(context.object_store.list()) == ()


@pytest.mark.parametrize("kind", sorted(REPORT_PROFILES))
def test_a_new_audit_without_a_harness_version_records_nothing(
    context: Context, ref: UUID, kind: AssessmentKind
) -> None:
    body = json.loads(profiled(authored_report(), kind).payload)
    body["metadata"]["date"] = HARNESS_VERSION_SINCE
    del body["metadata"]["additional"]["harness_version"]
    doc = SecurityAuditArtifact.from_document(body)
    with pytest.raises(ValidationError, match=r"metadata\.additional\.harness_version None"):
        record(context, doc, ref, kind)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.artifacts.find(None, sha256_hex(doc.payload)) is None


def test_a_clean_secure_code_report_records(context: Context, ref: UUID) -> None:
    clean = SecurityAuditArtifact.parse(REPORT.payload)
    assert json.loads(clean.payload)["findings"] == []
    assert record(context, clean, ref, AssessmentKind.SECURE_CODE_CANONICAL).id is not None


def test_recording_a_secure_code_report_needs_the_report_checks(
    context: Context, ref: UUID
) -> None:
    services = context.services()
    unchecked = AssessmentService(
        SqlTraustUnitOfWork(context.database),
        services.findings.intake,
        publisher=context.artifact_publisher(PublishSpecs(PublishSpec(SecurityAuditArtifact))),
        findings=services.findings,
    )
    with pytest.raises(ConfigError, match="needs Core's report checks"):
        unchecked.record(
            authored_report(),
            ref,
            AssessmentKind.SECURE_CODE_CANONICAL,
            "skill:test",
            "0.1.0",
            provenance(),
        )
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


@pytest.mark.parametrize(
    ("collection", "field", "value"),
    [
        ("findings", "remediation_effort", "trivial"),
        ("findings", "blocked_external", "false"),
        ("remediation_roadmap", "priority", "immediate"),
        ("remediation_roadmap", "effort", "two sprints"),
    ],
)
def test_report_write_gate_checks_actual_bytes_without_partial_records(
    context: Context, ref: UUID, collection: str, field: str, value: str
) -> None:
    good = authored_report()
    raw = json.loads(good.payload)
    raw[collection][0][field] = value

    class AlternateReportDocument(ArtifactDocument, schema=ReportArtifact.schema):
        pass

    forged = AlternateReportDocument(json.dumps(raw).encode(), json.loads(good.payload))
    with pytest.raises(ValidationError):
        record(context, forged, ref, AssessmentKind.SECURE_CODE_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.artifacts.find(None, sha256_hex(forged.payload)) is None


def test_historical_report_roadmap_replay_preserves_raw_values_and_original_provenance(
    context: Context, ref: UUID
) -> None:
    raw = json.loads(fixture("assessments/widget-audit-report.json"))
    raw["remediation_roadmap"][0]["effort"] = "three days after upstream"
    legacy = ReportArtifact.from_document(raw)
    artifact = publish(context, legacy)
    original = provenance(artifact).model_copy(
        update={"occurred_at": WHEN.replace(microsecond=654321)}
    )
    old, _ = AssessmentLog(SqlTraustUnitOfWork(context.database)).add(
        Assessment(
            repository_ref_id=ref,
            kind=AssessmentKind.CONTAINER,
            status=ASSESSMENT_COMPLETED,
            assessor="skill:test",
            assessor_version="0.1.0",
            occurred_at=original.occurred_at,
        ),
        artifact.id,
        artifact.digest,
    )
    replay = context.services().assessment.record(
        legacy, ref, AssessmentKind.CONTAINER, "skill:test", "0.1.0", original
    )
    assert replay.id == old.id
    with pytest.raises(ValidationError):
        context.services().assessment.record(
            legacy,
            ref,
            AssessmentKind.CONTAINER,
            "skill:test",
            "0.1.0",
            original.model_copy(
                update={"occurred_at": original.occurred_at + timedelta(milliseconds=1)}
            ),
        )
    with SqlTraustUnitOfWork(context.database) as uow:
        assert [a.id for a in uow.assessments.list_for_ref(ref)] == [old.id]
    restored = context.artifact_publisher(PublishSpecs(PublishSpec(ReportArtifact))).get(
        artifact.id
    )
    assert restored.payload == legacy.payload
    assert restored.remediation_roadmap[0].priority == "P3"
    assert restored.remediation_roadmap[0].effort == "three days after upstream"


def test_report_effort_cutover_does_not_tighten_unrelated_severity_override_notes(
    context: Context, ref: UUID
) -> None:
    body = json.loads(authored_report().payload)
    body["findings"][0]["disposition"] = {
        "validity": "confirmed",
        "resolution": "open",
        "last_updated": WHEN.isoformat(),
        "events": [],
    }
    body["disposition_summary"] = {
        "layer_ref": "retained-layer.json",
        "generated_at": WHEN.isoformat(),
        "by_resolution": {
            "open": 1,
            "fix_in_progress": 0,
            "resolved": 1,
            "partially_resolved": 0,
            "risk_accepted": 1,
            "regression_introduced": 0,
        },
        "by_validity": {"confirmed": 2, "corrected": 0, "false_positive": 1, "not_verified": 0},
        "severity_overrides": [
            {
                "finding": body["findings"][0]["id"],
                "from": "retained source-specific severity",
                "severity": "low",
                "by": "human:test",
                "at": WHEN.isoformat(),
            }
        ],
    }
    doc = SecurityAuditArtifact.from_document(body)
    saved = record(context, doc, ref, AssessmentKind.SECURE_CODE_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        [held] = uow.artifacts.list_for_assessment(saved.id, kind="report")
    assert held.id is not None
    restored = context.artifact_publisher(PublishSpecs(PublishSpec(ReportArtifact))).get(held.id)
    assert restored.payload == doc.payload
    override = restored.disposition_summary.severity_overrides[0]
    assert getattr(override, "from") == "retained source-specific severity"


OPERATOR = Principal(
    identity="operator@example.com",
    kind=ActorKind.HUMAN,
    display="operator@example.com",
    verified_by=IdentitySource.LOCAL_USER,
)


def order(
    context: Context, ref: UUID | None, *, lease: bool = True, expired: bool = False
) -> RunOrder:
    """An order on `ref`'s repository (None: fleet-wide), leased unless `lease` is false; an
    `expired` lease is still marked leased, as it is until the engine requeues it."""
    services = context.services()
    repository_id = None if ref is None else services.portfolio.inventory.get_ref(ref).repository_id
    submitted = services.ops.submit(
        OrderRequest(asset="full_audit", priority=1, repository_id=repository_id), OPERATOR
    )
    assert submitted.id is not None
    services.ops.admit(submitted.id)  # the engine's admission tick queues the planned order
    if not lease:
        return submitted
    held = services.ops.claim(
        WorkerId("machine:runner"), timedelta(minutes=5), order_id=submitted.id
    )
    assert held is not None
    if expired:
        with SqlTraustUnitOfWork(context.database) as uow:
            leased = uow.run_orders.get(submitted.id)
            uow.run_orders.update(
                leased.model_copy(update={"lease_expires_at": datetime(2000, 1, 1, tzinfo=UTC)})
            )
            uow.commit()
    return held


def test_an_assessment_recorded_for_a_leased_order_is_that_orders_result(
    context: Context, ref: UUID
) -> None:
    run = order(context, ref)
    saved = context.services().assessment.record(
        CONTAINER_REPORT,
        ref,
        AssessmentKind.CONTAINER,
        "skill:test",
        "0.1.0",
        provenance(),
        run_order_id=run.id,
        worker=WorkerId("machine:runner"),
        lease_generation=run.lease_generation,
    )
    with pytest.raises(ConflictError, match=f"belongs to order {run.id}"):
        record(context, CONTAINER_REPORT, ref, AssessmentKind.CONTAINER)
    assert saved.run_order_id == run.id
    assert [a.id for a in context.services().assessment.list_for_order(run.id)] == [saved.id]


def test_an_order_that_is_not_running_or_ran_elsewhere_takes_no_assessment(
    context: Context, ref: UUID, engine: Engine
) -> None:
    services = context.services()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        other = seed.repository_ref(
            seed.repository(url="https://github.com/org/elsewhere"), is_default=True
        )
        uow.commit()
    assert other.id is not None
    queued = order(context, ref, lease=False)
    cases = [
        (queued, ConflictError, "not leased"),
        (order(context, other.id), ForbiddenError, "outside its scope"),
        (order(context, None), ForbiddenError, "outside its scope"),
        (order(context, ref, expired=True), ConflictError, "lease expired"),
        (queued.model_copy(update={"id": uuid4()}), NotFoundError, ""),
    ]
    for run, error, match in cases:
        with pytest.raises(error, match=match):
            services.assessment.record(
                REPORT,
                ref,
                AssessmentKind.CONTAINER,
                "skill:test",
                "0.1.0",
                provenance(),
                run_order_id=run.id,
                worker=WorkerId("machine:runner"),
                lease_generation=run.lease_generation or 1,
            )
    with SqlTraustUnitOfWork(engine) as uow:
        assert uow.assessments.list_for_ref(ref) == []


@pytest.mark.parametrize("audit", [False, True], ids=["record", "record-audit"])
@pytest.mark.parametrize(
    ("has_order", "has_worker", "has_generation"),
    [
        (True, False, False),
        (False, True, False),
        (False, False, True),
        (True, True, False),
        (True, False, True),
        (False, True, True),
    ],
)
def test_partial_lease_credentials_never_stage_an_assessment(
    context: Context,
    ref: UUID,
    audit: bool,
    has_order: bool,
    has_worker: bool,
    has_generation: bool,
) -> None:
    service = context.services().assessment
    credentials = {
        "run_order_id": uuid4() if has_order else None,
        "worker": WorkerId("machine:runner") if has_worker else None,
        "lease_generation": 1 if has_generation else None,
    }
    with pytest.raises(ValidationError):
        if audit:
            doc = CloudConfigAuditArtifact.parse(
                fixture("cloud_config/myrepo-cloud-config-audit.json")
            )
            service.record_audit(doc, ref, provenance(), **credentials)
        else:
            service.record(
                REPORT,
                ref,
                AssessmentKind.CONTAINER,
                "skill:test",
                "1",
                provenance(),
                **credentials,
            )
    assert not list(context.object_store.list())
    with SqlTraustUnitOfWork(context.database) as uow:
        assert not uow.assessments.list_for_ref(ref)


@pytest.mark.parametrize("kind", [AssessmentKind.FUZZ, AssessmentKind.CLOUD_CONFIG_CANONICAL])
@pytest.mark.parametrize("reclaim", [False, True])
def test_slow_object_upload_does_not_hold_the_orders_write_lock(
    context: Context,
    engine: Engine,
    ref: UUID,
    kind: AssessmentKind,
    reclaim: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = ledger_writer(context)
    subject = (
        FuzzReportArtifact.parse(fixture("assessments/widget-fuzz-report.json"))
        if kind == AssessmentKind.FUZZ
        else CloudConfigAuditArtifact.parse(fixture("cloud_config/myrepo-cloud-config-audit.json"))
    )
    with SqlTraustUnitOfWork(engine) as uow:
        target = uow.repository_refs.get(ref)
        order = Seed(uow).run_order(
            repository_id=target.repository_id,
            state="leased",
            lease_holder="stager",
            lease_generation=1,
            lease_expires_at=context.clock.now() + timedelta(minutes=10),
            started_at=context.clock.now(),
        )
        uow.commit()
    uploading, release = Event(), Event()
    original = context.object_store.put

    def blocked(key: ObjectKey, payload: bytes) -> ObjectRef:
        uploading.set()
        assert release.wait(timeout=10)
        return original(key, payload)

    monkeypatch.setattr(context.object_store, "put", blocked)

    def publish() -> Assessment:
        owner = context.services().assessment
        if kind == AssessmentKind.FUZZ:
            return owner.record(
                subject,
                ref,
                kind,
                "skill:fuzz",
                "1",
                provenance(),
                run_order_id=order.id,
                worker=WorkerId("stager"),
                lease_generation=order.lease_generation,
            )
        return owner.record_audit(
            subject,
            ref,
            provenance(),
            run_order_id=order.id,
            worker=WorkerId("stager"),
            lease_generation=order.lease_generation,
        )[0]

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(publish)
        try:
            assert uploading.wait(timeout=10)
            with SqlTraustUnitOfWork(engine) as contender:
                if engine.dialect.name == "postgresql":
                    contender.connection.exec_driver_sql("SET LOCAL lock_timeout = '250ms'")
                else:
                    contender.connection.exec_driver_sql("PRAGMA busy_timeout = 250")
                locked = contender.run_orders.get_for_update(order.id)
                changes = (
                    {"lease_expires_at": locked.started_at}
                    if reclaim
                    else {"priority": locked.priority + 1}
                )
                contender.run_orders.update(locked.model_copy(update=changes))
                assert contender.artifacts.latest_imported(subject.schema) is None
                contender.commit()
            if reclaim:
                replacement = context.services().ops.claim(
                    WorkerId("stager"), timedelta(minutes=5), order_id=order.id
                )
                assert replacement is not None
                assert replacement.lease_generation == order.lease_generation + 1
        finally:
            release.set()
        if reclaim:
            with pytest.raises(ConflictError):
                pending.result(timeout=20)
            with SqlTraustUnitOfWork(engine) as uow:
                assert not uow.assessments.list_for_run_order(order.id)
                assert uow.artifacts.latest_imported(subject.schema) is None
                assert not uow.findings.list_for_repository(order.repository_id)
            return
        recorded = pending.result(timeout=20)
    assert recorded.run_order_id == order.id
    assert context.services().assessment.get(recorded.id).id == recorded.id
    with SqlTraustUnitOfWork(engine) as uow:
        decisions = uow.decisions.list_for_assessments([recorded.id])
        assert decisions
        assert all(uow.events.find_by_decision(d.id) is not None for d in decisions)
