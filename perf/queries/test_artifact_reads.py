from __future__ import annotations

from datetime import UTC, datetime

import pytest
import sqlalchemy as sa

from perf.harness import Profile
from perf.queries.test_ledger import fast
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork


def test_latest_assessment_uses_ref_kind_index(engine: sa.Engine, explained: Profile) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        c = unit.assessments.table.c
        ref_id, kind = unit.connection.execute(
            sa.select(c.repository_ref_id, c.kind).limit(1)
        ).one()
    (latest,) = explained(lambda unit: unit.assessments.latest(ref_id, kind))
    fast(latest, "idx_assessment_ref_kind_occurred", 5)


@pytest.mark.parametrize("max_records", [None, 1])
def test_artifact_kind_read_stays_scoped_to_one_assessment(
    engine: sa.Engine, explained: Profile, max_records: int | None
) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        c = unit.artifacts.table.c
        assessment_id = unit.connection.execute(
            sa.select(c.assessment_id).where(c.assessment_id.is_not(None)).limit(1)
        ).scalar_one()
    budget = RecordBudget(max_records, "scorecards") if max_records is not None else None
    (artifacts,) = explained(
        lambda unit: unit.artifacts.list_for_assessment(
            assessment_id, kind="code-facts", read_budget=budget
        )
    )
    fast(artifacts, "idx_artifact_assessment", 5)


def test_published_artifact_dedupe_uses_the_imported_digest_index(
    engine: sa.Engine, explained: Profile
) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        c = unit.artifacts.table.c
        digest = unit.connection.execute(
            sa.select(c.digest).where(c.assessment_id.is_(None)).limit(1)
        ).scalar_one()
    (artifact,) = explained(lambda unit: unit.artifacts.find(None, digest))
    fast(artifact, "uq_artifact_imported", 5)


def test_artifact_id_read_uses_the_primary_key(engine: sa.Engine, explained: Profile) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        artifact_id = unit.connection.execute(
            sa.select(unit.artifacts.table.c.id).limit(1)
        ).scalar_one()
    (artifact,) = explained(lambda unit: unit.artifacts.get(artifact_id))
    fast(artifact, "artifact_pkey", 5)


def test_atomic_artifact_retry_reads_the_winner_by_digest(
    engine: sa.Engine, explained: Profile
) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        c = unit.artifacts.table.c
        existing = unit.connection.execute(
            sa.select(c.id).where(c.assessment_id.is_(None)).limit(1)
        ).scalar_one()
        row = unit.artifacts.get(existing)
    write, read = explained(
        lambda unit: unit.artifacts.get_or_add(
            Artifact(
                digest=row.digest,
                kind=row.kind,
                uri=row.uri,
            )
        )
    )
    fast(write, "idx_artifact_imported_kind", 5)
    fast(read, "uq_artifact_imported", 5)


def test_latest_imported_document_of_a_kind_uses_the_kind_index(explained: Profile) -> None:
    (latest,) = explained(lambda unit: unit.artifacts.latest_imported("code-facts"))
    fast(latest, "idx_artifact_imported_kind", 5)


def test_imported_history_uses_the_time_ordered_kind_index(explained: Profile) -> None:
    (history,) = explained(lambda unit: unit.artifacts.list_imported("code-facts", limit=100))
    fast(history, "idx_artifact_imported_kind", 5)


def test_batch_review_evidence_reads_all_companions_by_assessment_index(
    engine: sa.Engine, explained: Profile
) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        c = unit.artifacts.table.c
        assessment_id = unit.connection.execute(
            sa.select(c.assessment_id).where(c.assessment_id.is_not(None)).limit(1)
        ).scalar_one()
    (artifacts,) = explained(
        lambda unit: unit.artifacts.list_for_assessments([assessment_id], None)
    )
    fast(artifacts, "idx_artifact_assessment", 5)


def test_review_artifact_metadata_batch_uses_the_primary_key(
    engine: sa.Engine, explained: Profile
) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        ids = set(unit.connection.execute(sa.select(unit.artifacts.table.c.id).limit(2)).scalars())
    assert len(ids) == 2
    (artifacts,) = explained(lambda unit: unit.artifacts.list_by_ids(ids))
    fast(artifacts, "artifact_pkey", 5)


def test_latest_imported_document_as_of_uses_the_kind_index(explained: Profile) -> None:
    at = datetime.now(UTC)
    (latest,) = explained(lambda unit: unit.artifacts.latest_imported("code-facts", at))
    fast(latest, "idx_artifact_imported_kind", 5)


def test_retention_expired_page_walks_the_time_ordered_kind_index(explained: Profile) -> None:
    # Retention's candidate page: imported rows of a kind before the cutoff, oldest first,
    # 500 at a time — the kind index read backwards, never a scan of the kind's history.
    (expired,) = explained(
        lambda unit: unit.artifacts.list_imported_before("report", datetime.now(UTC), limit=500)
    )
    fast(expired, "idx_artifact_imported_kind", 20)


def test_orphan_pass_reads_every_uri_in_one_statement(explained: Profile) -> None:
    # The orphan pass's one database read: the whole table's uris, once per pass (an operator's
    # maintenance command, never a request path), so a scan is its plan; the budget bounds it.
    (uris,) = explained(lambda unit: unit.artifacts.names())
    assert uris.execution_ms < 2_000, uris.plan


def test_orphan_batch_rereads_its_candidates_in_one_statement(
    engine: sa.Engine, explained: Profile
) -> None:
    # Under the bytes lock, a batch (50 at most) rereads which candidates a row now names:
    # candidates are the rare unnamed objects, so this runs only when there are orphans.
    with SqlTraustUnitOfWork(engine) as unit:
        uris = list(
            unit.connection.execute(sa.select(unit.artifacts.table.c.uri).limit(50)).scalars()
        )
    (named,) = explained(lambda unit: unit.artifacts.names_among(uris))
    assert named.execution_ms < 2_000, named.plan


def test_orphan_catalog_fingerprint_is_one_statement(explained: Profile) -> None:
    (oldest,) = explained(lambda unit: unit.artifacts.oldest_id())
    assert oldest.execution_ms < 2_000, oldest.plan
