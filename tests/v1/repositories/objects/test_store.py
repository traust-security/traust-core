import gc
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


@pytest.mark.parametrize("raw", ["", "/abs", "a/../b", "a//b", "a/./b", "a b", "a/\x00"])
def test_bad_keys_are_rejected(raw: str) -> None:
    with pytest.raises(ValidationError):
        ObjectKey.parse(raw)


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
    # a write failure after temp-file creation, where cleanup fails too:
    # the original OSError must still surface as the RepositoryError's cause
    def refused(self: Path, *args: object, **kw: object) -> None:
        raise OSError("refused")

    monkeypatch.setattr(Path, "replace", refused)
    monkeypatch.setattr(Path, "unlink", refused)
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


def test_invalid_prefixes_never_list_the_store(store: ObjectStore) -> None:
    store.put(ObjectKey.parse("a/x.json"), b"1")
    store.put(ObjectKey.parse("b/y.json"), b"2")
    for prefix in ("/", "//", "/a", "../a", "b/../a"):
        assert list(store.list(prefix)) == [], prefix
    assert list(store.list("a/")) == [ObjectKey.parse("a/x.json")]


def test_delete_removes_the_bytes_and_a_missing_key_is_not_an_error(store: ObjectStore) -> None:
    store.put(KEY, b"bytes")
    store.delete(KEY)
    assert not store.exists(KEY)
    with pytest.raises(NotFoundError):
        store.stat(KEY)
    assert KEY not in list(store.list())
    store.delete(KEY)  # already gone: a pass that lost a race reports nothing


def test_delete_leaves_its_siblings_and_a_re_put_round_trips(store: ObjectStore) -> None:
    store.put(KEY, b"kept")
    store.put(ObjectKey.parse("reports/org/repo/other.json"), b"removed")
    store.delete(ObjectKey.parse("reports/org/repo/other.json"))
    assert store.get(store.stat(KEY)) == b"kept"
    ref = store.put(KEY, b"again")
    assert store.get(ref) == b"again"


def test_local_delete_keeps_the_directory_tree(tmp_path: Path) -> None:
    store = LocalObjectStore(tmp_path)
    key = ObjectKey.parse("artifacts/repo-liveness/snapshot.json")
    store.put(key, b"{}")
    store.delete(key)
    assert (tmp_path / "artifacts/repo-liveness").is_dir()
    assert list(store.list("artifacts")) == []


def test_ready_proves_the_store_can_serve(store: ObjectStore) -> None:
    store.ready()  # an empty store is ready; only an absent one is not


def test_a_symlinked_directory_inside_the_store_never_redirects_a_delete(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.json").write_bytes(b"not ours")
    store = LocalObjectStore(tmp_path / "root")
    (tmp_path / "root" / "artifacts").mkdir(parents=True)
    (tmp_path / "root" / "artifacts").rmdir()
    (tmp_path / "root" / "artifacts").symlink_to(outside, target_is_directory=True)
    key = ObjectKey.parse("artifacts/keep.json")

    with pytest.raises(ValidationError):
        store.delete(key)
    with pytest.raises(ValidationError):
        store.exists(key)
    with pytest.raises(ValidationError):
        store.put(key, b"ours")
    with pytest.raises(ValidationError):
        list(store.list("artifacts"))
    assert (outside / "keep.json").read_bytes() == b"not ours"


def test_an_absent_root_is_a_lost_volume_never_an_empty_store(tmp_path: Path) -> None:
    store = LocalObjectStore(tmp_path / "gone")
    key = ObjectKey.parse("artifacts/repo-liveness/snapshot.json")

    with pytest.raises(RepositoryError):
        store.ready()
    with pytest.raises(RepositoryError):
        store.delete(key)  # never a silent success on a volume that is not there
    with pytest.raises(RepositoryError):
        store.stat(key)  # never NotFound: a lost volume is not a pruned document
    assert store.exists(key) is False  # a cache miss stays a miss


@pytest.mark.parametrize("symlink", [False, True])
def test_a_replaced_root_is_not_used(tmp_path: Path, symlink: bool) -> None:
    root = tmp_path / "root"
    replacement = tmp_path / "replacement"
    original = tmp_path / "original"
    store = LocalObjectStore(root)
    ref = store.put(KEY, b"original")
    LocalObjectStore(replacement).put(KEY, b"unrelated")
    root.rename(original)
    with pytest.raises(RepositoryError):
        store.put(KEY, b"must not recreate a missing root")
    assert not root.exists()
    if symlink:
        root.symlink_to(replacement, target_is_directory=True)
    else:
        replacement.rename(root)

    with pytest.raises(RepositoryError):
        store.get(ref)
    with pytest.raises(RepositoryError):
        store.put(KEY, b"must not overwrite")
    with pytest.raises(RepositoryError):
        store.delete(KEY)
    with pytest.raises(RepositoryError):
        store.exists(KEY)
    with pytest.raises(RepositoryError):
        list(store.list())
    with pytest.raises(RepositoryError):
        store.ready()
    assert (root / KEY.value).read_bytes() == b"unrelated"
    assert (original / KEY.value).read_bytes() == b"original"


def test_local_store_pins_a_removed_directory_until_released(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path.resolve() / "root"
    root.mkdir()
    original = root.stat()
    opened: list[int] = []
    open_fd = os.open

    def track_open(path: Path, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        fd = open_fd(path, flags, mode, dir_fd=dir_fd)
        if path == root:
            opened.append(fd)
        return fd

    store = LocalObjectStore(root)
    with monkeypatch.context() as patch:
        patch.setattr(os, "open", track_open)
        store.ready()
    (pinned,) = opened
    root.rmdir()
    assert os.path.samestat(os.fstat(pinned), original)
    root.mkdir()
    with pytest.raises(RepositoryError, match="was replaced"):
        store.ready()

    del store
    gc.collect()
    with pytest.raises(OSError):
        os.fstat(pinned)
