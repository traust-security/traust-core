import os
from collections.abc import Iterator
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from traust_core.v1.errors import IntegrityError, NotFoundError, RepositoryError, ValidationError
from traust_core.v1.repositories import (
    InMemoryObjectStore,
    LocalObjectStore,
    ObjectKey,
    ObjectRef,
    ObjectStore,
)
from traust_core.v1.repositories.objects.s3 import S3ObjectStore
from traust_core.v1.repositories.objects.store import _DIR_ACCESS

KEY = ObjectKey.parse("reports/org/repo/scan.json")


@pytest.fixture(params=["memory", "local", "s3"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[ObjectStore]:
    if request.param == "s3":
        with mock_aws():
            client = boto3.client("s3", region_name="us-east-1")
            client.create_bucket(Bucket="traust")
            yield S3ObjectStore("traust", client=client)
        return
    yield InMemoryObjectStore() if request.param == "memory" else LocalObjectStore(tmp_path)


def test_put_then_get_round_trips(store: ObjectStore) -> None:
    ref = store.put(KEY, b'{"ok": true}')
    assert store.get(ref) == b'{"ok": true}'
    assert store.stat(KEY) == ref
    assert store.exists(KEY)


def test_get_with_wrong_digest_raises_integrity_error(store: ObjectStore) -> None:
    ref = store.put(KEY, b"original")
    with pytest.raises(IntegrityError):
        store.get(ObjectRef(ref.key, "0" * 64, ref.size))


def test_read_by_key_and_digest_checks_the_bytes(store: ObjectStore) -> None:
    ref = store.put(KEY, b"original")
    assert store.read(KEY, ref.sha256) == b"original"
    with pytest.raises(IntegrityError):
        store.read(KEY, "0" * 64)
    with pytest.raises(NotFoundError):
        store.read(ObjectKey.parse("absent/x.json"), ref.sha256)


def test_missing_key_raises_not_found(store: ObjectStore) -> None:
    assert not store.exists(KEY)
    with pytest.raises(NotFoundError):
        store.stat(KEY)


def test_overwrite_returns_new_ref(store: ObjectStore) -> None:
    first = store.put(KEY, b"v1")
    second = store.put(KEY, b"v2")
    assert first.sha256 != second.sha256
    with pytest.raises(IntegrityError):
        store.get(first)


@pytest.mark.parametrize(
    "raw", ["", "/abs", "../secret.json", "a/../b", "a//b", "a/./b", "a b", "a/\x00"]
)
def test_bad_keys_are_rejected(raw: str) -> None:
    with pytest.raises(ValidationError):
        ObjectKey.parse(raw)
    with pytest.raises(ValidationError):
        ObjectKey(raw)


def test_local_store_leaves_no_temp_files(tmp_path: Path) -> None:
    LocalObjectStore(tmp_path).put(KEY, b"x")
    assert [p.name for p in (tmp_path / "reports/org/repo").iterdir()] == ["scan.json"]


def test_local_store_put_honors_the_process_umask(tmp_path: Path) -> None:
    """The store's volume is shared by core's server, the engine and the claim workers under
    different uids and one supplemental group, and the deployments wrap each writer in
    `umask 0002` so the bytes land group-readable. mkstemp forced 0600 whatever the umask
    said, so every artifact was readable only by the pod that wrote it — a phantom row to
    every other reader (the census folds answered source_unavailable). The temp must be
    created where the umask applies, and a stricter umask must stay strict."""
    store = LocalObjectStore(tmp_path)
    shared = ObjectKey.parse("artifacts/run-manifest/shared.json")
    was = os.umask(0o002)
    try:
        store.put(shared, b"{}")
    finally:
        os.umask(was)
    assert (tmp_path / "artifacts/run-manifest/shared.json").stat().st_mode & 0o777 == 0o664

    private = ObjectKey.parse("artifacts/run-manifest/private.json")
    was = os.umask(0o077)
    try:
        store.put(private, b"{}")
    finally:
        os.umask(was)
    assert (tmp_path / "artifacts/run-manifest/private.json").stat().st_mode & 0o777 == 0o600


def test_local_store_failed_put_with_failing_cleanup_raises_repository_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(*args: object, **kwargs: object) -> None:
        raise OSError("refused")

    monkeypatch.setattr(os, "rename", refused)
    monkeypatch.setattr(os, "unlink", refused)
    with pytest.raises(RepositoryError) as raised:
        LocalObjectStore(tmp_path).put(KEY, b"x")
    assert isinstance(raised.value.__cause__, OSError)


def test_dot_named_repos_are_valid_keys() -> None:
    assert str(ObjectKey.parse("findings/.github/.github-triage.json")).startswith("findings/")


def test_list_by_prefix(store: ObjectStore) -> None:
    store.put(ObjectKey.parse("a/x.json"), b"1")
    store.put(ObjectKey.parse("b/y.json"), b"2")
    assert [str(k) for k in store.list("a")] == ["a/x.json"]
    assert len(list(store.list())) == 2


def test_delete_removes_the_object(store: ObjectStore) -> None:
    ref = store.put(KEY, b'{"ok": true}')
    store.delete(KEY)
    assert not store.exists(KEY)
    with pytest.raises(NotFoundError):
        store.stat(KEY)
    with pytest.raises(NotFoundError):
        store.get(ref)
    assert KEY not in set(store.list())


def test_delete_of_missing_key_is_silent(store: ObjectStore) -> None:
    store.delete(KEY)
    assert not store.exists(KEY)


def test_delete_then_put_writes_new_bytes(store: ObjectStore) -> None:
    store.put(KEY, b"v1")
    store.delete(KEY)
    ref = store.put(KEY, b"v2")
    assert store.get(ref) == b"v2"


def test_local_store_delete_keeps_the_directory_tree(tmp_path: Path) -> None:
    store = LocalObjectStore(tmp_path)
    key = ObjectKey.parse("artifacts/report/x.json")
    store.put(key, b"{}")
    store.delete(key)
    assert (tmp_path / "artifacts/report").is_dir()


@pytest.mark.skipif(_DIR_ACCESS == os.O_RDONLY, reason="directory handles require read access")
def test_local_store_delete_needs_only_write_and_search_on_directories(tmp_path: Path) -> None:
    root = tmp_path / "root"
    parent = root / "reports"
    parent.mkdir(parents=True)
    store = LocalObjectStore(root)
    key = ObjectKey.parse("reports/x.json")
    try:
        root.chmod(0o300)
        parent.chmod(0o300)
        store.put(key, b"{}")
        store.delete(key)
        assert not store.exists(key)
    finally:
        parent.chmod(0o700)
        root.chmod(0o700)


def test_local_store_operations_refuse_a_symlinked_parent(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outside_dir = tmp_path / "outside"
    root.mkdir()
    outside_dir.mkdir()
    outside = outside_dir / "secret.json"
    outside.write_bytes(b"protected")
    (root / "reports").symlink_to(outside_dir, target_is_directory=True)
    store = LocalObjectStore(root)
    key = ObjectKey.parse("reports/secret.json")

    with pytest.raises(RepositoryError):
        store.put(key, b"replacement")
    with pytest.raises(RepositoryError):
        store.get(ObjectRef(key, "0" * 64, 0))
    with pytest.raises(RepositoryError):
        store.stat(key)
    with pytest.raises(RepositoryError):
        store.exists(key)
    with pytest.raises(RepositoryError):
        store.delete(key)

    assert list(store.list()) == []
    with pytest.raises(RepositoryError):
        list(store.list("reports"))
    assert outside.read_bytes() == b"protected"


def test_local_store_accepts_a_configured_symlink_root(tmp_path: Path) -> None:
    target = tmp_path / "volume"
    target.mkdir()
    root = tmp_path / "artifacts"
    root.symlink_to(target, target_is_directory=True)
    store = LocalObjectStore(root)

    ref = store.put(KEY, b"inside")

    assert store.get(ref) == b"inside"
    assert (target / KEY.value).read_bytes() == b"inside"


def test_local_store_rejects_a_root_replaced_by_a_symlink(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    protected = outside / KEY.value
    protected.parent.mkdir(parents=True)
    protected.write_bytes(b"protected")
    store = LocalObjectStore(root)
    ref = store.put(KEY, b"original")
    moved_root = tmp_path / "moved-root"
    root.rename(moved_root)
    root.symlink_to(outside, target_is_directory=True)

    with pytest.raises(RepositoryError):
        store.put(KEY, b"replacement")
    with pytest.raises(RepositoryError):
        store.get(ref)
    with pytest.raises(RepositoryError):
        store.stat(KEY)
    with pytest.raises(RepositoryError):
        store.exists(KEY)
    with pytest.raises(RepositoryError):
        store.delete(KEY)
    with pytest.raises(RepositoryError):
        list(store.list())

    assert protected.read_bytes() == b"protected"


def test_local_store_operations_raise_when_root_is_a_file(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.write_bytes(b"not a directory")
    store = LocalObjectStore(root)

    with pytest.raises(RepositoryError):
        store.put(KEY, b"data")
    with pytest.raises(RepositoryError):
        store.get(ObjectRef(KEY, "0" * 64, 0))
    with pytest.raises(RepositoryError):
        store.stat(KEY)
    with pytest.raises(RepositoryError):
        store.exists(KEY)
    with pytest.raises(RepositoryError):
        store.delete(KEY)
    with pytest.raises(RepositoryError):
        list(store.list())


def test_local_store_missing_root_is_not_an_object_miss_for_delete(tmp_path: Path) -> None:
    store = LocalObjectStore(tmp_path / "missing")

    with pytest.raises(RepositoryError):
        store.delete(KEY)
    with pytest.raises(NotFoundError):
        store.stat(KEY)
    assert not store.exists(KEY)
    assert list(store.list()) == []
    ref = store.put(KEY, b"created")
    assert store.get(ref) == b"created"


def test_local_store_rejects_a_symlink_loop_root(tmp_path: Path) -> None:
    root = tmp_path / "loop"
    root.symlink_to(root)

    with pytest.raises(RepositoryError):
        LocalObjectStore(root).delete(KEY)


def test_local_store_delete_of_a_key_naming_a_directory_is_silent(tmp_path: Path) -> None:
    root = tmp_path / "root"
    directory = root / "reports" / "org"
    directory.mkdir(parents=True)

    LocalObjectStore(root).delete(ObjectKey.parse("reports/org"))

    assert directory.is_dir()


def test_local_store_delete_of_a_key_with_a_file_ancestor_is_silent(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    ancestor = root / "reports"
    ancestor.write_bytes(b"protected")

    LocalObjectStore(root).delete(ObjectKey.parse("reports/org/scan.json"))

    assert ancestor.read_bytes() == b"protected"
