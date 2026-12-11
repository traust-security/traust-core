"""Artifact retention: a configured kind's expired bytes go, its rows stay, other kinds don't."""

from __future__ import annotations

import importlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import boto3
import pytest
from moto import mock_aws
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables import conftest as table_fixtures
from tests.v1.repositories.tables.conftest import Seed, apart
from tests.v1.services import test_artifact_publishing as publishing
from tests.v1.services.test_remediation import REPORT as REMEDIATION
from traust_core.v1.errors import (
    ConfigError,
    IntegrityError,
    NotFoundError,
    RepositoryError,
    ValidationError,
)
from traust_core.v1.models.analysis_results import ResultKind
from traust_core.v1.models.artifacts import RemediationArtifact, TriageArtifact
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.repositories import InMemoryObjectStore, LocalObjectStore
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects.s3 import S3ObjectStore
from traust_core.v1.repositories.objects.store import ObjectKey, ObjectStore
from traust_core.v1.services.artifact_publishing import (
    ArtifactPublisher,
    Companion,
    PublishSpec,
    PublishSpecs,
)
from traust_core.v1.services.retention import (
    _CURSOR,
    ORPHAN_GRACE,
    ArtifactRetention,
    OrphanedObjects,
)

engine, uow, seed = table_fixtures.engine, table_fixtures.uow, table_fixtures.seed
retention_module = importlib.import_module("traust_core.v1.services.retention")

LIVENESS = "repo-liveness"
BUILDS = "insight-builds"
WEEK = timedelta(days=7)


def _document(seed: Seed, store: ObjectStore, uri: str, kind: str, **kw: object) -> Artifact:
    body = f'{{"uri": "{uri}"}}'.encode()
    store.put(ObjectKey.parse(uri), body)
    return seed.artifact(kind=kind, digest=f"sha256:{body.hex()}", uri=uri, **kw)


def _imported(seed: Seed, store: ObjectStore, uri: str, kind: str = LIVENESS) -> Artifact:
    return _document(seed, store, uri, kind, assessment_id=None)


def _retention(
    uow: SqlTraustUnitOfWork,
    store: ObjectStore,
    at: datetime,
    **windows: timedelta,
) -> ArtifactRetention:
    return ArtifactRetention(store, uow, FixedClock(at), windows)


class _CountingStore(InMemoryObjectStore):
    """An in-memory store that counts existence probes: a pass's cost is its probes."""

    def __init__(self) -> None:
        super().__init__()
        self.probes = 0

    def exists(self, key: ObjectKey) -> bool:
        self.probes += 1
        return super().exists(key)


def _after(row: Artifact, by: timedelta) -> datetime:
    assert row.created_at is not None
    return row.created_at + by


def _before(row: Artifact, by: timedelta) -> datetime:
    assert row.created_at is not None
    return row.created_at - by


def test_a_kind_past_its_window_loses_its_bytes_and_keeps_its_rows(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    new = _imported(seed, store, "artifacts/repo-liveness/new.json")

    pruned = _retention(uow, store, _after(new, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    assert pruned is not None and pruned.deleted == 1 and pruned.retained == 0
    assert not store.exists(ObjectKey.parse(old.uri))
    assert store.exists(ObjectKey.parse(new.uri))
    # The row is the tombstone: identity, digest and uri survive a pruned document.
    assert uow.artifacts.get(old.id) == old


def test_a_kind_without_a_window_is_never_pruned(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    store = InMemoryObjectStore()
    build = _imported(seed, store, "artifacts/insight-builds/build.json", kind=BUILDS)
    retention = _retention(uow, store, _after(build, WEEK), **{LIVENESS: WEEK})

    assert retention.prune(BUILDS) is None
    assert store.exists(ObjectKey.parse(build.uri))


def test_the_window_boundary_keeps_a_document_exactly_at_the_cutoff(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    older = _imported(seed, store, "artifacts/repo-liveness/older.json")
    apart()
    edge = _imported(seed, store, "artifacts/repo-liveness/edge.json")
    assert edge.created_at is not None
    # The cutoff is exactly the newer row's publication: it is kept, the older one is not.
    retention = _retention(uow, store, edge.created_at + WEEK, **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.deleted == 1
    assert not store.exists(ObjectKey.parse(older.uri))
    assert store.exists(ObjectKey.parse(edge.uri))


def test_an_assessment_held_document_is_the_audit_record_and_is_never_pruned(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    held = _document(seed, store, "artifacts/repo-liveness/held.json", LIVENESS)
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")

    pruned = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    # Not a candidate at all: retention walks imported documents, never assessment evidence.
    assert pruned is not None and pruned.deleted == 0 and pruned.retained == 0
    assert store.exists(ObjectKey.parse(held.uri))


def test_bytes_a_surviving_row_still_references_are_retained(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    shared = _imported(seed, store, "artifacts/repo-liveness/shared.json")
    # The same bytes attached to an assessment: pruning them would break that document's door.
    _document(seed, store, "artifacts/repo-liveness/shared.json", LIVENESS)
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")

    pruned = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    assert pruned is not None and pruned.deleted == 0 and pruned.retained == 1
    assert store.exists(ObjectKey.parse(shared.uri))


def test_a_row_whose_uri_is_not_a_store_key_is_counted_and_the_pass_continues(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    # A uri the port cannot address (an adopter's own scheme, a hand-edited row): the pass
    # counts it, never hands it to the store, and keeps going with the rest of the kind.
    seed.artifact(assessment_id=None, kind=LIVENESS, digest="sha256:broken", uri="file:///nope")
    apart()
    good = _imported(seed, store, "artifacts/repo-liveness/good.json")
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")

    pruned = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    assert pruned is not None and pruned.unreadable == 1 and pruned.deleted == 1
    assert not store.exists(ObjectKey.parse(good.uri))
    assert store.exists(ObjectKey.parse(newest.uri))


def test_a_store_refusal_stops_the_kind_and_the_next_pass_retries(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class Refusing(InMemoryObjectStore):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def delete(self, key: ObjectKey) -> None:
            self.calls += 1
            if self.calls > 1:
                raise RepositoryError(f"delete {key} failed")
            super().delete(key)

    store = Refusing()
    first = _imported(seed, store, "artifacts/repo-liveness/first.json")
    apart()
    second = _imported(seed, store, "artifacts/repo-liveness/second.json")
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")
    retention = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK})

    stopped = retention.prune(LIVENESS)
    assert stopped is not None and stopped.deleted == 1
    assert stopped.stopped == "RepositoryError" and not stopped.complete
    assert store.exists(ObjectKey.parse(second.uri))

    healed = InMemoryObjectStore()
    for row in (first, second, newest):
        healed.put(ObjectKey.parse(row.uri), b"{}")
    assert (
        _retention(uow, healed, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS).deleted
        == 2
    )


def test_a_second_pass_over_the_same_window_deletes_nothing(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")
    retention = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK})

    assert retention.prune(LIVENESS).deleted == 1
    assert retention.prune(LIVENESS).deleted == 0
    assert not store.exists(ObjectKey.parse(old.uri))


def test_sweep_covers_every_configured_kind_and_nothing_else(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    liveness = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    builds = _imported(seed, store, "artifacts/insight-builds/old.json", kind=BUILDS)
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK, BUILDS: WEEK})

    swept = retention.sweep()

    assert [pruned.kind for pruned in swept.kinds] == [BUILDS, LIVENESS]
    assert [pruned.deleted for pruned in swept.kinds] == [1, 1]
    assert not store.exists(ObjectKey.parse(liveness.uri))
    assert not store.exists(ObjectKey.parse(builds.uri))


def test_the_service_is_a_no_op_with_no_windows(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    store = InMemoryObjectStore()
    row = _imported(seed, store, "artifacts/repo-liveness/row.json")
    retention = _retention(uow, store, datetime.now(UTC) + timedelta(days=3650))

    assert retention.sweep().kinds == ()
    assert store.exists(ObjectKey.parse(row.uri))


def test_a_missing_document_reads_as_not_found_never_as_unverified_bytes(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    """The serving door's degradation, at the store: a pruned document's bytes are gone."""
    store = InMemoryObjectStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")
    _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    with pytest.raises(NotFoundError):
        store.stat(ObjectKey.parse(old.uri))


def test_a_probe_failure_stops_its_kind_and_the_sweep_keeps_going(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class Unreachable(InMemoryObjectStore):
        def __init__(self) -> None:
            super().__init__()
            self.deleted: list[str] = []

        def exists(self, key: ObjectKey) -> bool:
            if key.value.startswith("artifacts/insight-builds/"):
                raise RepositoryError(f"head {key} failed")
            return super().exists(key)

        def delete(self, key: ObjectKey) -> None:
            self.deleted.append(key.value)
            super().delete(key)

    store = Unreachable()
    builds = _imported(seed, store, "artifacts/insight-builds/old.json", kind=BUILDS)
    apart()
    liveness = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK, BUILDS: WEEK})

    swept = retention.sweep()

    assert not swept.complete
    assert [pruned.kind for pruned in swept.kinds] == [BUILDS, LIVENESS]
    assert [pruned.stopped for pruned in swept.kinds] == ["RepositoryError", None]
    assert [pruned.deleted for pruned in swept.kinds] == [0, 1]
    assert store.deleted == [liveness.uri]  # the failed kind's bytes were never touched
    assert builds.uri not in store.deleted


def test_an_absent_store_fails_the_kind_instead_of_pruning_nothing(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class Lost(InMemoryObjectStore):
        def ready(self) -> None:
            raise RepositoryError("the artifact volume is not there")

    store = Lost()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.stopped == "RepositoryError" and pruned.deleted == 0
    assert store.exists(ObjectKey.parse(old.uri))  # nothing was pruned on a suspicion


@pytest.mark.parametrize("versioning", [None, "Enabled", "Suspended"])
def test_s3_retention_removes_bytes_only_in_an_unversioned_bucket(
    uow: SqlTraustUnitOfWork, seed: Seed, versioning: str | None
) -> None:
    bucket = "retained-artifacts"
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=bucket)
        if versioning is not None:
            client.put_bucket_versioning(
                Bucket=bucket, VersioningConfiguration={"Status": "Enabled"}
            )
        store = S3ObjectStore(bucket, client=client)
        row = _imported(seed, store, "artifacts/repo-liveness/old.json")
        if versioning == "Suspended":
            client.put_bucket_versioning(
                Bucket=bucket, VersioningConfiguration={"Status": "Suspended"}
            )
        sweep_at = _after(row, WEEK + timedelta(seconds=1))
        retention = _retention(uow, store, sweep_at, **{LIVENESS: WEEK})

        swept = retention.sweep(full=True)
        versions = client.list_object_versions(Bucket=bucket, Prefix=row.uri)
        assert not versions.get("DeleteMarkers")
        if versioning is None:
            assert swept.complete and swept.kinds[0].deleted == 1
            assert not versions.get("Versions")
            assert not store.exists(ObjectKey.parse(row.uri))
        else:
            assert not swept.complete and swept.kinds[0].deleted == 0
            assert len(versions["Versions"]) == 1
            assert store.exists(ObjectKey.parse(row.uri))


@pytest.mark.parametrize("failure", ["listing_denied", "versioning_changed"])
def test_s3_retention_does_not_count_failed_reclamation_or_advance(
    uow: SqlTraustUnitOfWork, seed: Seed, failure: str
) -> None:
    bucket = "retained-artifacts"
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=bucket)
        store = S3ObjectStore(bucket, client=client)
        row = _imported(seed, store, "artifacts/repo-liveness/old.json")
        sweep_at = _after(row, WEEK + timedelta(seconds=1))
        retention = _retention(uow, store, sweep_at, **{LIVENESS: WEEK})

        if failure == "listing_denied":
            from botocore.exceptions import ClientError

            def deny_listing(**_: object) -> None:
                raise ClientError({"Error": {"Code": "AccessDenied"}}, "ListObjectsV2")

            client.meta.events.register("before-call.s3.ListObjectsV2", deny_listing)
        else:

            def enable_versioning(**_: object) -> None:
                client.put_bucket_versioning(
                    Bucket=bucket, VersioningConfiguration={"Status": "Enabled"}
                )

            client.meta.events.register("before-call.s3.DeleteObject", enable_versioning)

        swept = retention.sweep()

        assert not swept.complete
        assert swept.kinds[0].deleted == 0
        versions = client.list_object_versions(Bucket=bucket, Prefix=row.uri)
        assert len(versions["Versions"]) == 1
        assert bool(versions.get("DeleteMarkers")) is (failure == "versioning_changed")
        cursor = client.list_object_versions(Bucket=bucket, Prefix=_CURSOR.format(kind=LIVENESS))
        assert not cursor.get("Versions")


def test_a_pass_resumes_where_the_last_one_stopped(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    """The rows' bytes are gone for good, so a pass must not re-walk them: append-only rows can
    never be marked pruned, which is why the pass leaves a cursor in the store."""
    store = _CountingStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    assert retention.prune(LIVENESS).deleted == 1
    store.probes = 0

    second = retention.prune(LIVENESS)

    assert second is not None and second.deleted == 0
    assert store.probes == 0  # the already-pruned rows are never probed again
    assert not store.exists(ObjectKey.parse(old.uri))


def test_a_full_pass_walks_the_kind_again_from_its_oldest_row(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = _CountingStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})
    assert retention.prune(LIVENESS).deleted == 1
    store.put(ObjectKey.parse(old.uri), b"{}")  # a restored volume: the bytes came back

    assert retention.prune(LIVENESS).deleted == 0  # the cursor says this row is done
    assert retention.prune(LIVENESS, full=True).deleted == 1  # --full says do not trust it


def test_an_unreadable_cursor_costs_a_walk_and_nothing_else(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})
    assert retention.prune(LIVENESS).deleted == 1
    store.put(ObjectKey.parse(_CURSOR.format(kind=LIVENESS)), b"not json")

    assert retention.prune(LIVENESS).deleted == 0  # the row is already pruned
    assert retention.prune(LIVENESS, full=True).deleted == 0


def test_protection_is_refreshed_for_each_page(
    uow: SqlTraustUnitOfWork, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row that a surviving reference claims between two pages is kept: the protected set is
    read per page, not once for the whole pass."""
    store = InMemoryObjectStore()
    first_page = _imported(seed, store, "artifacts/repo-liveness/first.json")
    apart()
    claimed = _imported(seed, store, "artifacts/repo-liveness/claimed.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})
    pages = [[], [claimed.uri]]

    def kept(kind: str, cutoff: datetime) -> set[str]:
        return set(pages.pop(0))

    monkeypatch.setattr(ArtifactRetention, "_kept", staticmethod(kept))
    monkeypatch.setattr(retention_module, "_BATCH", 1)

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.retained == 1
    assert not store.exists(ObjectKey.parse(first_page.uri))
    assert store.exists(ObjectKey.parse(claimed.uri))


def test_a_key_that_escapes_the_store_is_counted_never_deleted(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class Escaping(InMemoryObjectStore):
        blobs = property(lambda self: self._blobs)  # what the store still holds, escaping key too

        def exists(self, key: ObjectKey) -> bool:
            if key.value.endswith("escaped.json"):
                raise ValidationError(f"object key {key} resolves outside the store")
            return super().exists(key)

    store = Escaping()
    escaped = _imported(seed, store, "artifacts/repo-liveness/escaped.json")
    apart()
    good = _imported(seed, store, "artifacts/repo-liveness/good.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.complete and pruned.unreadable == 1
    assert pruned.deleted == 1
    assert ObjectKey.parse(good.uri) not in store.blobs  # the addressable row went
    assert ObjectKey.parse(escaped.uri) in store.blobs  # the escaping row was never touched


def test_a_cursor_that_cannot_be_saved_never_fails_the_pass(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class ReadOnly(InMemoryObjectStore):
        def put(self, key: ObjectKey, data: bytes):
            if key.value.startswith("state/"):
                raise RepositoryError(f"put {key} failed")
            return super().put(key, data)

    store = ReadOnly()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.complete and pruned.deleted == 1
    assert not store.exists(ObjectKey.parse(old.uri))


def test_a_cursor_the_store_refuses_costs_a_full_walk_and_never_a_failure(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class NoCursor(InMemoryObjectStore):
        def stat(self, key: ObjectKey):
            if key.value.startswith("state/"):
                raise RepositoryError(f"stat {key} failed")
            return super().stat(key)

    store = NoCursor()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.complete and pruned.deleted == 1
    assert not store.exists(ObjectKey.parse(old.uri))


# orphaned objects

DAY = timedelta(days=1)
NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)
OLD = ORPHAN_GRACE + DAY
PATCH = b"+bounded\n"


def _hex(n: int) -> str:
    return f"{n:064x}"


def _age(root: Path, key: ObjectKey, age: timedelta) -> None:
    when = (NOW - age).timestamp()
    os.utime(root / str(key), (when, when))


def _aged(store: LocalObjectStore, root: Path, key: str, age: timedelta) -> ObjectKey:
    stored = ObjectKey.parse(key)
    store.put(stored, key.encode())
    _age(root, stored, age)
    return stored


def _orphans(uow: SqlTraustUnitOfWork, store: ObjectStore) -> OrphanedObjects:
    return OrphanedObjects(store, uow, FixedClock(NOW))


def _bound(uow: SqlTraustUnitOfWork, seed: Seed, store: ObjectStore) -> OrphanedObjects:
    """An orphan pass over a store bound to this catalog (which needs a first row)."""
    seed.artifact(kind="verification", digest=_hex(999), uri="artifacts/verification/anchor.json")
    orphans = _orphans(uow, store)
    orphans.bind()
    return orphans


@pytest.mark.parametrize("apply", [False, True])
def test_staged_bytes_no_row_names_go_once_past_the_grace_period(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, apply: bool
) -> None:
    store = LocalObjectStore(tmp_path)
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    patch = _aged(store, tmp_path, f"artifacts/remediation/{_hex(2)}-remediation-patch.diff", OLD)
    young = _aged(store, tmp_path, f"artifacts/verification/{_hex(3)}.json", ORPHAN_GRACE - DAY)
    named = _aged(store, tmp_path, f"artifacts/verification/{_hex(4)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(4), uri=str(named))
    kept = [
        _aged(store, tmp_path, f"artifacts/triage/{_hex(5)}-triage.md", OLD),
        _aged(store, tmp_path, f"artifacts/triage/nested/{_hex(6)}.json", OLD),
        _aged(store, tmp_path, "artifacts/triage/hand-placed.json", OLD),
        _aged(store, tmp_path, f"feeds/osv/{_hex(7)}.json", OLD),
        _aged(store, tmp_path, "state/retention/repo-liveness.json", OLD),
    ]

    found = _bound(uow, seed, store).sweep(apply=apply)

    assert (found.listed, found.orphaned, found.young, found.complete) == (7, 2, 1, True)
    assert found.deleted == (2 if apply else 0)
    assert store.exists(orphan) is not apply and store.exists(patch) is not apply
    assert all(store.exists(key) for key in (young, named, *kept))


def test_bytes_a_row_names_by_digest_from_an_absolute_uri_are_kept(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """Contracts let a row locate its bytes absolutely (`file://`, `s3://`); its digest still
    names the content-addressed key, so the bytes are not an orphan."""
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(1), uri=f"file://{tmp_path}/{key}")

    found = _bound(uow, seed, store).sweep(apply=True)

    assert (found.orphaned, found.deleted) == (0, 0)
    assert store.exists(key)


def test_an_unbound_store_is_counted_but_never_swept(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(2), uri="artifacts/verification/x.json")
    orphans = _orphans(uow, store)

    counted = orphans.sweep(apply=False)
    with pytest.raises(ConfigError, match="not bound to this catalog"):
        orphans.sweep(apply=True)

    assert (counted.orphaned, counted.bound) == (1, False)
    assert store.exists(orphan)


def test_a_store_bound_to_another_catalog_is_never_swept_or_rebound(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """A new catalog opened over an existing store (a SQLite-to-Postgres move keeping the
    artifact directory) names none of the old bytes: they must not read as orphans."""
    store = LocalObjectStore(tmp_path)
    store.put(
        ObjectKey.parse("state/orphans/catalog.json"),
        b'{"artifact_id": "%s"}' % (str(uuid4()).encode()),
    )
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(2), uri="artifacts/verification/x.json")
    orphans = _orphans(uow, store)

    with pytest.raises(ConfigError, match="bound to catalog"):
        orphans.bind()
    with pytest.raises(ConfigError, match="not bound to this catalog"):
        orphans.sweep(apply=True)
    assert store.exists(orphan)


@pytest.mark.parametrize("marker", [b'{"artifact_id": 1}', b"not json", b'{"other": "x"}'])
def test_an_unreadable_binding_stops_the_pass_and_refuses_a_bind(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, marker: bytes
) -> None:
    store = LocalObjectStore(tmp_path)
    store.put(ObjectKey.parse("state/orphans/catalog.json"), marker)
    seed.artifact(kind="verification", digest=_hex(2), uri="artifacts/verification/x.json")
    orphans = _orphans(uow, store)

    found = orphans.sweep(apply=False)
    with pytest.raises(RepositoryError, match="binding is unreadable"):
        orphans.bind()

    assert (found.stopped, found.bound) == ("RepositoryError", False)


def test_counting_orphans_never_takes_the_bytes_lock(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = LocalObjectStore(tmp_path)
    _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    orphans = _bound(uow, seed, store)
    monkeypatch.setattr(
        orphans._rows, "bytes_exclusive", Mock(side_effect=AssertionError("lock taken"))
    )

    assert orphans.sweep(apply=False).orphaned == 1


def test_an_empty_catalog_cannot_claim_a_store(uow: SqlTraustUnitOfWork, tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no artifact rows"):
        _orphans(uow, LocalObjectStore(tmp_path)).bind()


def test_a_row_committed_after_the_pass_read_every_uri_keeps_its_bytes(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A staged value published long after staging lands between the pass's read of every uri
    and its batch: the batch rereads under the bytes lock and spares it."""
    store = LocalObjectStore(tmp_path)
    late = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    orphans = _bound(uow, seed, store)
    named = orphans._rows.named

    def then_published() -> set[str]:
        seen = named()
        seed.artifact(kind="verification", digest=_hex(1), uri=str(late))
        return seen

    monkeypatch.setattr(orphans._rows, "named", then_published)

    found = orphans.sweep(apply=True)

    assert (found.orphaned, found.deleted) == (0, 0)
    assert store.exists(late)


def test_bytes_rewritten_since_they_were_listed_are_spared(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)

    class Restaged(LocalObjectStore):
        def written_at(self, key: ObjectKey) -> datetime | None:
            return NOW  # the identical document was staged again after the listing

    found = _bound(uow, seed, Restaged(tmp_path)).sweep(apply=True)

    assert (found.orphaned, found.young, found.deleted) == (0, 1, 0)
    assert store.exists(key)


def _triage_publisher(uow: SqlTraustUnitOfWork, store: ObjectStore) -> ArtifactPublisher:
    return ArtifactPublisher(PublishSpecs(PublishSpec(TriageArtifact)), store, uow)


def test_a_rolled_back_publication_is_what_the_orphan_pass_reclaims(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    staged = _triage_publisher(uow, store).stage(
        TriageArtifact.parse(publishing.triage_with(publishing.FINDING))
    )
    (written,) = staged.objects
    _age(tmp_path, written.key, OLD)
    assert store.exists(written.key)  # the transaction that would name it never committed

    found = _bound(uow, seed, store).sweep(apply=True)

    assert found.deleted == 1 and not store.exists(written.key)


def test_a_staged_value_published_after_its_bytes_were_reclaimed_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    """A writer that comes after the pass finds its bytes gone and admits no row for them."""
    store = LocalObjectStore(tmp_path)
    with SqlTraustUnitOfWork(engine) as setup:
        _bound(setup, Seed(setup), store)
        setup.commit()
    publisher = _triage_publisher(SqlTraustUnitOfWork(engine), store)
    staged = publisher.stage(TriageArtifact.parse(publishing.triage_with(publishing.FINDING)))
    (written,) = staged.objects
    _age(tmp_path, written.key, OLD)
    with SqlTraustUnitOfWork(engine) as unit:
        assert _orphans(unit, store).sweep(apply=True).deleted == 1

    with pytest.raises(IntegrityError, match="its bytes are gone"):
        publisher.publish_staged(staged)

    with SqlTraustUnitOfWork(engine) as unit:
        assert unit.artifacts.names_among([str(written.key)]) == set()
    assert publisher.publish_staged(publisher.stage(staged.artifact)).artifact_id is not None


def test_a_recorded_companion_whose_bytes_were_reclaimed_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    publisher = ArtifactPublisher(
        PublishSpecs(PublishSpec(RemediationArtifact)), store, SqlTraustUnitOfWork(engine)
    )
    raw = json.loads(json.dumps(REMEDIATION))
    raw["patch"]["diff_sha256"] = sha256_hex(PATCH)
    doc = RemediationArtifact.parse(json.dumps(raw).encode())
    staged = publisher.stage_companion(doc, ResultKind.REMEDIATION_PATCH, PATCH)
    store.delete(staged.primary.key)

    with pytest.raises(IntegrityError, match="its bytes are gone"):
        publisher.record_companion(staged)

    with SqlTraustUnitOfWork(engine) as unit:
        assert unit.artifacts.names_among([str(staged.primary.key)]) == set()


def test_a_renderer_never_writes_a_recorded_companions_kind() -> None:
    with pytest.raises(ConfigError, match="recorded companion"):
        PublishSpecs(
            PublishSpec(
                TriageArtifact, companions=(Companion(ResultKind.REMEDIATION_PATCH, bytes),)
            )
        )


def test_a_store_that_cannot_tell_write_times_is_refused(uow: SqlTraustUnitOfWork) -> None:
    with pytest.raises(ConfigError, match="when bytes were written"):
        _orphans(uow, InMemoryObjectStore()).sweep(apply=True)


def test_a_store_failure_stops_the_orphan_pass(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)

    class Refusing(LocalObjectStore):
        def delete(self, key: ObjectKey) -> None:
            raise RepositoryError("store unavailable")

    found = _bound(uow, seed, Refusing(tmp_path)).sweep(apply=True)

    assert (found.stopped, found.orphaned, found.deleted) == ("RepositoryError", 1, 0)
    assert store.exists(key)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every directory")
def test_a_directory_the_pass_cannot_read_stops_it(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    hidden = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    locked = tmp_path / "artifacts" / "verification"
    orphans = _bound(uow, seed, store)
    locked.chmod(0)
    try:
        found = orphans.sweep(apply=False)
    finally:
        locked.chmod(0o755)

    assert found.stopped == "RepositoryError"
    assert store.exists(hidden)


def test_an_artifacts_prefix_outside_the_store_stops_the_pass(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    root, outside = tmp_path / "store", tmp_path / "outside"
    root.mkdir()
    (outside / "verification").mkdir(parents=True)
    (outside / "verification" / f"{_hex(1)}.json").write_bytes(b"{}")
    store = LocalObjectStore(root)
    orphans = _bound(uow, seed, store)
    (root / "artifacts").symlink_to(outside, target_is_directory=True)

    found = orphans.sweep(apply=False)

    assert found.stopped == "ValidationError"
    assert (outside / "verification" / f"{_hex(1)}.json").exists()


def test_local_write_times_follow_the_last_write_and_a_missing_key_has_none(
    tmp_path: Path,
) -> None:
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, "artifacts/verification/a.json", DAY)
    assert store.written_at(key) == NOW - DAY
    store.put(key, b"again")
    assert store.written_at(key) > NOW - DAY
    assert store.written_at(ObjectKey.parse("artifacts/verification/gone.json")) is None


def test_s3_orphan_pass_reads_write_times_and_deletes_only_unnamed_staged_bytes(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    bucket = "orphaned-artifacts"
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=bucket)
        store = S3ObjectStore(bucket, client=client)
        orphan = ObjectKey.parse(f"artifacts/verification/{_hex(1)}.json")
        named = ObjectKey.parse(f"artifacts/verification/{_hex(2)}.json")
        for key in (orphan, named):
            store.put(key, b"{}")
        seed.artifact(kind="verification", digest=_hex(2), uri=str(named))
        written = store.written_at(orphan)
        assert written is not None and written.tzinfo is not None
        assert store.written_at(ObjectKey.parse("artifacts/verification/gone.json")) is None
        later = OrphanedObjects(store, uow, FixedClock(written + ORPHAN_GRACE + DAY))
        later.bind()

        found = later.sweep(apply=True)

        assert (found.orphaned, found.deleted, found.complete) == (1, 1, True)
        assert not store.exists(orphan) and store.exists(named)
