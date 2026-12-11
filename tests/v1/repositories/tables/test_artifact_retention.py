"""Retention's two reads on the artifact table: the expired imported rows, and what survives."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables import conftest as table_fixtures
from tests.v1.repositories.tables.conftest import Seed, apart
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

engine, uow, seed = table_fixtures.engine, table_fixtures.uow, table_fixtures.seed

KIND = "repo-liveness"


def _imported(seed: Seed, uri: str, kind: str = KIND) -> Artifact:
    return seed.artifact(assessment_id=None, kind=kind, digest=f"sha256:{uri}", uri=uri)


def _held(seed: Seed, uri: str, kind: str = KIND) -> Artifact:
    return seed.artifact(kind=kind, digest=f"sha256:{uri}", uri=uri)


def _midpoint(first, second) -> datetime:
    assert first.created_at is not None and second.created_at is not None
    return first.created_at + (second.created_at - first.created_at) / 2


def test_the_expired_read_is_imported_rows_of_one_kind_oldest_first(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    older = _imported(seed, "artifacts/repo-liveness/older.json")
    apart()
    newer = _imported(seed, "artifacts/repo-liveness/newer.json")
    _imported(seed, "artifacts/insight-builds/other.json", kind="insight-builds")
    _held(seed, "artifacts/repo-liveness/held.json")

    rows = uow.artifacts.list_imported_before(KIND, datetime.now(UTC) + timedelta(days=1), limit=10)

    assert [row.id for row in rows] == [older.id, newer.id]


def test_the_expired_read_stops_at_the_cutoff_and_resumes_after_the_cursor(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    older = _imported(seed, "artifacts/repo-liveness/older.json")
    apart()
    newer = _imported(seed, "artifacts/repo-liveness/newer.json")
    cutoff = _midpoint(older, newer)

    assert [row.id for row in uow.artifacts.list_imported_before(KIND, cutoff, limit=10)] == [
        older.id
    ]
    assert [
        row.id
        for row in uow.artifacts.list_imported_before(
            KIND,
            datetime.now(UTC) + timedelta(days=1),
            limit=10,
            after=(older.created_at, older.id),
        )
    ] == [newer.id]


def test_the_expired_read_pages_by_the_limit(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    first = _imported(seed, "artifacts/repo-liveness/first.json")
    apart()
    second = _imported(seed, "artifacts/repo-liveness/second.json")
    far = datetime.now(UTC) + timedelta(days=1)

    assert [row.id for row in uow.artifacts.list_imported_before(KIND, far, limit=1)] == [first.id]
    assert [
        row.id
        for row in uow.artifacts.list_imported_before(
            KIND, far, limit=1, after=(first.created_at, first.id)
        )
    ] == [second.id]


def test_uris_kept_is_the_rows_retention_would_not_remove(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    expired = _imported(seed, "artifacts/repo-liveness/expired.json")
    apart()
    current = _imported(seed, "artifacts/repo-liveness/current.json")
    held = _held(seed, "artifacts/repo-liveness/held.json")
    _imported(seed, "artifacts/insight-builds/other.json", kind="insight-builds")
    cutoff = _midpoint(expired, current)

    kept = uow.artifacts.uris_kept(KIND, cutoff)

    assert kept == {current.uri, held.uri}
    assert expired.uri not in kept


def test_names_are_every_rows_uri_and_digest(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    imported = _imported(seed, "artifacts/repo-liveness/imported.json")
    held = _held(seed, "artifacts/security-audit/held.json", kind="security-audit")

    names = uow.artifacts.names()

    assert {imported.uri, imported.digest, held.uri, held.digest} <= names
    assert "artifacts/repo-liveness/unnamed.json" not in names


def test_names_among_narrows_to_the_uris_and_digests_rows_name(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    by_key = _imported(seed, "artifacts/repo-liveness/named.json")
    absolute = seed.artifact(
        assessment_id=None, kind=KIND, digest="a" * 64, uri="s3://bucket/elsewhere.json"
    )
    asked = [by_key.uri, "a" * 64, "b" * 64, "artifacts/repo-liveness/unnamed.json"]

    assert uow.artifacts.names_among(asked) == {by_key.uri, absolute.digest}
    assert uow.artifacts.names_among([]) == set()


def test_oldest_id_is_the_first_row_written(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    assert uow.artifacts.oldest_id() is None
    first = _imported(seed, "artifacts/repo-liveness/first.json")
    apart()
    _held(seed, "artifacts/repo-liveness/second.json")

    assert uow.artifacts.oldest_id() == first.id


def test_the_bytes_lock_excludes_writers_while_the_orphan_pass_holds_it(engine: Engine) -> None:
    with SqlTraustUnitOfWork(engine) as sweeper, sweeper.write():
        sweeper.artifacts.lock_bytes(exclusive=True)
        if engine.dialect.name != "postgresql":
            return  # SQLite: the write intent is the lock, and only one writer holds it
        with engine.connect() as writer:
            taken = writer.execute(
                sa.select(
                    sa.func.pg_try_advisory_xact_lock_shared(
                        sa.func.hashtext("traust.artifact.bytes"), 0
                    )
                )
            ).scalar_one()
    assert taken is False
    with SqlTraustUnitOfWork(engine) as one, one.write():
        one.artifacts.lock_bytes(exclusive=False)
        with SqlTraustUnitOfWork(engine) as two, two.write():
            two.artifacts.lock_bytes(exclusive=False)  # writers share it
