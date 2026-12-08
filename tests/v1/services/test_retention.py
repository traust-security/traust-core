"""Artifact retention: a configured kind's expired bytes go, its rows stay, other kinds don't."""

from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from tests.v1.repositories.tables import conftest as table_fixtures
from tests.v1.repositories.tables.conftest import Seed, apart
from traust_core.v1.errors import NotFoundError, RepositoryError, ValidationError
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.repositories import InMemoryObjectStore
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects.s3 import S3ObjectStore
from traust_core.v1.repositories.objects.store import ObjectKey, ObjectStore
from traust_core.v1.services.retention import _CURSOR, ArtifactRetention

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
