from __future__ import annotations

from datetime import timedelta
from unittest.mock import Mock
from uuid import uuid4

import pytest
import sqlalchemy as sa

from tests.v1.repositories.tables import conftest as table_fixtures
from tests.v1.repositories.tables.conftest import T0, Seed
from traust_core.v1.errors import (
    DocumentError,
    IntegrityError,
    NotFoundError,
    RepositoryError,
    ValidationError,
)
from traust_core.v1.models.artifacts import RepoStateArtifact
from traust_core.v1.models.assessment import AssessmentFilter, AssessmentKind
from traust_core.v1.models.common import ArtifactRef, Cursor, PageRequest, Provenance
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.vocabulary import SourceType
from traust_core.v1.repositories import InMemoryObjectStore
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.traust.assessments import SqlArtifactRepository
from traust_core.v1.services.artifact_publishing import (
    ArtifactPublisher,
    PublishSpec,
    PublishSpecs,
)
from traust_core.v1.services.assessment import AssessmentService

engine, uow, seed = table_fixtures.engine, table_fixtures.uow, table_fixtures.seed

DOC = RepoStateArtifact.from_document({"observed_at": "2026-10-05T00:00:00+00:00", "status": "ok"})


@pytest.fixture
def service(uow: SqlTraustUnitOfWork) -> AssessmentService:
    return AssessmentService(uow)


def provenance(artifact_id: object | None, *, occurred_at: object = T0) -> Provenance:
    ref = (
        None
        if artifact_id is None
        else ArtifactRef(id=artifact_id, name="repo-state", digest="sha256:x")
    )
    return Provenance(
        run_id=uuid4(), artifact=ref, source=SourceType.INTERACTIVE, occurred_at=occurred_at
    )


def test_record_creates_assessment_and_links_a_new_artifact_row(
    service: AssessmentService, seed: Seed
) -> None:
    ref = seed.repository_ref()
    published = seed.artifact(
        assessment_id=None,
        kind="repo-state",
        uri="file:///a.json",
        digest=sha256_hex(DOC.payload),
    )

    assessment = service.record(
        DOC,
        ref.id,
        AssessmentKind.REPO_STATE_CANONICAL,
        "tool:gitlab-observer",
        "1.4.0",
        provenance(published.id),
    )

    assert assessment.repository_ref_id == ref.id
    assert assessment.kind == AssessmentKind.REPO_STATE_CANONICAL
    assert assessment.assessor == "tool:gitlab-observer"
    assert assessment.assessor_version == "1.4.0"
    assert assessment.occurred_at == T0
    linked = seed.uow.artifacts.list_for_assessment(assessment.id)
    assert len(linked) == 1
    assert linked[0].id != published.id  # a new row, not the imported one
    assert linked[0].digest == published.digest
    assert linked[0].kind == published.kind
    assert linked[0].uri == published.uri


def test_record_rejects_a_deprecated_kind_without_writing(
    service: AssessmentService, seed: Seed
) -> None:
    ref = seed.repository_ref()
    published = seed.artifact(
        assessment_id=None,
        kind="repo-state",
        digest=sha256_hex(DOC.payload),
    )
    with pytest.raises(DocumentError):
        service.record(
            DOC,
            ref.id,
            AssessmentKind.REPO_STATE,
            "tool:observer",
            "1.0",
            provenance(published.id),
        )
    assert seed.uow.assessments.list_for_ref(ref.id) == []
    assert seed.uow.artifacts.get(published.id).assessment_id is None


def test_record_without_a_published_artifact_raises(service: AssessmentService, seed: Seed) -> None:
    ref = seed.repository_ref()
    with pytest.raises(ValidationError):
        service.record(
            DOC, ref.id, AssessmentKind.REPO_STATE_CANONICAL, "tool:x", "1.0", provenance(None)
        )


def test_record_with_an_unknown_artifact_reference_raises_not_found(
    service: AssessmentService, seed: Seed
) -> None:
    ref = seed.repository_ref()
    with pytest.raises(NotFoundError):
        service.record(
            DOC, ref.id, AssessmentKind.REPO_STATE_CANONICAL, "tool:x", "1.0", provenance(uuid4())
        )


def test_record_rejects_a_reference_whose_bytes_dont_match_doc(
    service: AssessmentService, seed: Seed
) -> None:
    ref = seed.repository_ref()
    stale = seed.artifact(assessment_id=None, kind="repo-state", digest="sha256:unrelated")
    with pytest.raises(IntegrityError):
        service.record(
            DOC, ref.id, AssessmentKind.REPO_STATE_CANONICAL, "tool:x", "1.0", provenance(stale.id)
        )


def test_record_rolls_back_the_assessment_if_the_artifact_write_fails(
    engine: sa.Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Standalone uow, not the shared `uow`/`seed` fixture: SqlUnitOfWork is re-entrant and
    only the outermost `with` owns the rollback (repositories/sql.py), so a nested one (the
    fixture's) would swallow this. Patched on the class, not the instance: `_open_repositories`
    rebuilds `unit.artifacts` on every `with`, so an instance-level patch is discarded on
    `record`'s own re-entry."""
    unit = SqlTraustUnitOfWork(engine)
    with unit:
        setup = Seed(unit)
        ref = setup.repository_ref()
        published = setup.artifact(
            assessment_id=None,
            kind="repo-state",
            uri="file:///a.json",
            digest=sha256_hex(DOC.payload),
        )
        unit.commit()
    failing_add = Mock(side_effect=RepositoryError("artifact write failed"))
    monkeypatch.setattr(SqlArtifactRepository, "get_or_add", failing_add)
    with pytest.raises(RepositoryError, match="artifact write failed"):
        AssessmentService(unit).record(
            DOC,
            ref.id,
            AssessmentKind.REPO_STATE_CANONICAL,
            "tool:x",
            "1.0",
            provenance(published.id),
        )
    failing_add.assert_called_once()
    monkeypatch.undo()  # a fresh transaction, read with the real repository
    with unit:
        assert unit.assessments.list_for_ref(ref.id) == []


def test_get_returns_the_recorded_assessment(service: AssessmentService, seed: Seed) -> None:
    saved = seed.assessment()
    assert service.get(saved.id) == saved


def test_get_normalizes_a_historical_kind_without_rewriting_the_row(
    service: AssessmentService, seed: Seed
) -> None:
    saved = seed.assessment(kind=AssessmentKind.REPO_STATE)
    assert service.get(saved.id) == saved.model_copy(
        update={"kind": AssessmentKind.REPO_STATE_CANONICAL}
    )
    assert seed.uow.assessments.get(saved.id) == saved


def test_get_missing_raises_not_found(service: AssessmentService) -> None:
    with pytest.raises(NotFoundError):
        service.get(uuid4())


def test_latest_is_none_without_assessments(service: AssessmentService, seed: Seed) -> None:
    ref = seed.repository_ref()
    assert service.latest(ref.id, AssessmentKind.SECURE_CODE) is None


def test_latest_returns_the_newest_by_occurred_at(service: AssessmentService, seed: Seed) -> None:
    ref = seed.repository_ref()
    seed.assessment(ref, kind="secure-code", occurred_at=T0)
    newest = seed.assessment(ref, kind="secure-code", occurred_at=T0 + timedelta(days=7))
    seed.assessment(ref, kind="threat-model", occurred_at=T0 + timedelta(days=30))
    loaded = service.latest(ref.id, AssessmentKind.SECURE_CODE)
    assert loaded is not None and loaded.id == newest.id
    assert loaded.kind == AssessmentKind.SECURE_CODE_CANONICAL
    assert seed.uow.assessments.get(newest.id) == newest


@pytest.mark.parametrize("kind", [AssessmentKind.SECURE_CODE, AssessmentKind.SECURE_CODE_CANONICAL])
def test_list_filters_by_repository_ref_kind_and_status(
    service: AssessmentService, seed: Seed, kind: AssessmentKind
) -> None:
    ref = seed.repository_ref()
    other_ref = seed.repository_ref()
    match = seed.assessment(ref, kind=AssessmentKind.SECURE_CODE_CANONICAL, status="completed")
    seed.assessment(ref, kind="threat-model", status="completed")  # wrong kind
    seed.assessment(ref, kind="secure-code", status="degraded")  # wrong status
    seed.assessment(other_ref, kind="secure-code", status="completed")  # wrong ref

    page = service.list(
        AssessmentFilter(repository_ref_id=ref.id, kind=kind, status="completed"),
        PageRequest(),
    )

    assert page.items == (match,)
    assert page.next is None


def test_list_combines_historical_and_canonical_kinds_across_pages(
    service: AssessmentService, seed: Seed
) -> None:
    ref = seed.repository_ref()
    historical = seed.assessment(ref, kind=AssessmentKind.SECURE_CODE, occurred_at=T0)
    canonical = seed.assessment(
        ref, kind=AssessmentKind.SECURE_CODE_CANONICAL, occurred_at=T0 + timedelta(days=1)
    )
    filter = AssessmentFilter(repository_ref_id=ref.id, kind=AssessmentKind.SECURE_CODE_CANONICAL)

    first = service.list(filter, PageRequest(limit=1))
    assert first.items == (canonical,)
    assert first.next is not None

    second = service.list(filter, PageRequest(limit=1, cursor=first.next))
    assert second.items == (
        historical.model_copy(update={"kind": AssessmentKind.SECURE_CODE_CANONICAL}),
    )
    assert second.next is None
    assert seed.uow.assessments.get(historical.id) == historical


def test_list_for_repository_combines_historical_and_canonical_kinds_without_rewriting(
    service: AssessmentService, seed: Seed
) -> None:
    repository = seed.repository()
    older_ref = seed.repository_ref(repository)
    newer_ref = seed.repository_ref(repository, sha="b" * 40)
    historical = seed.assessment(older_ref, kind=AssessmentKind.REPO_STATE, occurred_at=T0)
    canonical = seed.assessment(
        newer_ref, kind=AssessmentKind.REPO_STATE_CANONICAL, occurred_at=T0 + timedelta(days=1)
    )
    seed.assessment(newer_ref, kind=AssessmentKind.SECURE_CODE_CANONICAL)
    seed.assessment(kind=AssessmentKind.REPO_STATE_CANONICAL)

    assert service.list_for_repository(repository.id, AssessmentKind.REPO_STATE_CANONICAL) == [
        historical.model_copy(update={"kind": AssessmentKind.REPO_STATE_CANONICAL}),
        canonical,
    ]
    assert seed.uow.assessments.get(historical.id) == historical


def test_held_in_reads_every_ref_of_the_repositories_before_a_cutoff(
    service: AssessmentService, seed: Seed
) -> None:
    repository, other = seed.repository(), seed.repository()
    head = seed.repository_ref(repository)
    branch = seed.repository_ref(repository, sha="b" * 40)
    elsewhere = seed.repository_ref(other)
    early = seed.assessment(head, occurred_at=T0)
    branched = seed.assessment(branch, occurred_at=T0 + timedelta(days=1))
    late = seed.assessment(head, occurred_at=T0 + timedelta(days=2))
    seed.assessment(elsewhere, occurred_at=T0)  # another repository: out of scope
    assert service.held_in([]) == {}
    held = service.held_in([repository.id])  # type: ignore[list-item]
    assert set(held) == {repository.id}
    assert set(held[repository.id]) == {early.id, branched.id, late.id}  # type: ignore[index]
    assert service.held_in([repository.id], until=T0 + timedelta(days=1)) == {  # type: ignore[list-item]
        repository.id: {early.id: early, branched.id: branched}  # type: ignore[index]
    }


def test_list_with_no_matches_is_empty(service: AssessmentService, seed: Seed) -> None:
    ref = seed.repository_ref()
    page = service.list(AssessmentFilter(repository_ref_id=ref.id), PageRequest())
    assert page.items == ()
    assert page.next is None


def test_list_paginates_newest_first_and_the_cursor_continues(
    service: AssessmentService, seed: Seed
) -> None:
    ref = seed.repository_ref()
    oldest = seed.assessment(ref, occurred_at=T0)
    middle = seed.assessment(ref, occurred_at=T0 + timedelta(days=1))
    newest = seed.assessment(ref, occurred_at=T0 + timedelta(days=2))

    first = service.list(AssessmentFilter(repository_ref_id=ref.id), PageRequest(limit=2))
    assert first.items == (newest, middle)
    assert first.next is not None

    second = service.list(
        AssessmentFilter(repository_ref_id=ref.id), PageRequest(limit=2, cursor=first.next)
    )
    assert second.items == (oldest,)
    assert second.next is None


@pytest.mark.parametrize("limit", [0, -1])
def test_list_rejects_a_non_positive_limit(
    service: AssessmentService, seed: Seed, limit: int
) -> None:
    ref = seed.repository_ref()
    seed.assessment(ref)  # a nonempty result set is what used to crash on limit=0
    with pytest.raises(ValidationError):
        service.list(AssessmentFilter(repository_ref_id=ref.id), PageRequest(limit=limit))


def test_list_without_a_repository_ref_id_raises(service: AssessmentService) -> None:
    with pytest.raises(ValidationError):
        service.list(AssessmentFilter(), PageRequest())


@pytest.mark.parametrize("cursor", ["not-a-cursor", "2026-99-99|not-a-uuid", "2026-10-05|"])
def test_list_rejects_a_malformed_cursor(
    service: AssessmentService, seed: Seed, cursor: str
) -> None:
    ref = seed.repository_ref()
    with pytest.raises(ValidationError):
        service.list(AssessmentFilter(repository_ref_id=ref.id), PageRequest(cursor=Cursor(cursor)))


def test_list_with_tied_occurred_at_has_no_duplicates_or_gaps_across_pages(
    service: AssessmentService, seed: Seed
) -> None:
    ref = seed.repository_ref()
    tied = {seed.assessment(ref, occurred_at=T0).id for _ in range(3)}

    first = service.list(AssessmentFilter(repository_ref_id=ref.id), PageRequest(limit=2))
    assert len(first.items) == 2
    assert first.next is not None

    second = service.list(
        AssessmentFilter(repository_ref_id=ref.id), PageRequest(limit=2, cursor=first.next)
    )
    assert len(second.items) == 1
    assert second.next is None

    assert {a.id for a in (*first.items, *second.items)} == tied


def test_repo_state_flows_through_publish_then_record_like_any_other_kind(
    engine: sa.Engine, service: AssessmentService, seed: Seed
) -> None:
    """The plan's repo-state addendum: record/latest take kind repo-state with a
    RepoStateArtifact "like any other kind" once something has published it."""
    ref = seed.repository_ref()
    seed.uow.commit()  # Release SQLite's write lock before the publisher's unit of work.
    publisher = ArtifactPublisher(
        PublishSpecs(PublishSpec(artifact=RepoStateArtifact)),
        InMemoryObjectStore(),
        SqlTraustUnitOfWork(engine),
    )
    result = publisher.publish_artifact(DOC)
    assert result.artifact_id is not None

    assessment = service.record(
        DOC,
        ref.id,
        AssessmentKind.REPO_STATE_CANONICAL,
        "tool:gitlab-observer",
        "1.4.0",
        provenance(result.artifact_id),
    )
    assert assessment.kind == AssessmentKind.REPO_STATE_CANONICAL
    assert service.latest(ref.id, AssessmentKind.REPO_STATE) == assessment
