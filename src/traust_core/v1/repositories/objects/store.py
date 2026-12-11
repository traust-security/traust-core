from __future__ import annotations

import contextlib
import os
import re
import stat
import tempfile
import uuid
import weakref
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Protocol, runtime_checkable

from traust_core.v1.errors import IntegrityError, NotFoundError, RepositoryError, ValidationError
from traust_core.v1.models.integrity import sha256_hex

_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
_DIR_ACCESS = getattr(os, "O_PATH", None) or getattr(os, "O_SEARCH", None) or os.O_RDONLY


@dataclass(frozen=True, slots=True)
class ObjectKey:
    value: str

    @classmethod
    def parse(cls, raw: str) -> ObjectKey:
        segments = raw.split("/")
        if not raw or any(not _SEGMENT.fullmatch(s) or s in {".", ".."} for s in segments):
            raise ValidationError(f"invalid object key: {raw!r}")
        return cls(raw)

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class ObjectRef:
    key: ObjectKey
    sha256: str
    size: int


# NEED(vendor-agnostic): local disk and S3-compatible object storage behind this one port.
# Vendor SDKs live in optional adapters selected by config; core never imports one.
class ObjectStore(Protocol):
    def put(self, key: ObjectKey, data: bytes) -> ObjectRef: ...
    def get(self, ref: ObjectRef) -> bytes: ...
    def read(self, key: ObjectKey, sha256: str) -> bytes: ...
    def stat(self, key: ObjectKey) -> ObjectRef: ...
    def exists(self, key: ObjectKey) -> bool: ...
    def delete(self, key: ObjectKey) -> None:
        """Remove the bytes at `key`; a key that is already gone is not an error."""
        ...

    def ready(self) -> None:
        """Raise RepositoryError when the store is unavailable."""
        ...

    def list(self, prefix: str = "") -> Iterator[ObjectKey]: ...


@runtime_checkable
class WriteTimes(Protocol):
    """Optional: when the bytes at a key were last written, so a pass can spare fresh ones."""

    def written_at(self, key: ObjectKey) -> datetime | None:
        """The last write's time; None when the key holds no bytes."""
        ...


@runtime_checkable
class ReclamationCheck(Protocol):
    """Optional preflight for stores whose delete may hide bytes without reclaiming them."""

    def check_reclamation(self) -> None: ...


def _verified(ref: ObjectRef, data: bytes) -> bytes:
    if (actual := sha256_hex(data)) != ref.sha256:
        raise IntegrityError(f"artifact {ref.key}: sha256 {actual} != expected {ref.sha256}")
    return data


class LocalObjectStore:
    def __init__(self, root: Path) -> None:
        self._root = root
        self._root_identity: tuple[int, int] | None = None
        self._root_lock = Lock()

    def _rooted(self, *, create: bool = False, missing_ok: bool = False) -> Path:
        """Do not rebind an established store when its configured directory changes."""
        with self._root_lock:
            try:
                root = self._root.resolve()
                try:
                    info = root.stat(follow_symlinks=False)
                except FileNotFoundError:
                    if self._root_identity is not None:
                        raise
                    if missing_ok:
                        return root
                    if not create:
                        raise
                    root.mkdir(parents=True, exist_ok=True)
                    info = root.stat(follow_symlinks=False)
            except (OSError, RuntimeError) as e:
                raise RepositoryError(f"LocalObjectStore: {self._root} is not available") from e
            if not stat.S_ISDIR(info.st_mode):
                raise RepositoryError(f"LocalObjectStore: {self._root} is not a directory")
            identity = (info.st_dev, info.st_ino)
            if self._root_identity is None:
                self._pin_root(root, identity)
                self._root_identity = identity
            elif self._root_identity != identity:
                raise RepositoryError(f"LocalObjectStore: {self._root} was replaced")
            return root

    def _pin_root(self, root: Path, identity: tuple[int, int]) -> None:
        # Keeping the original directory open prevents its inode from being recycled.
        try:
            fd = os.open(root, _DIR_ACCESS | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(fd)
                if (info.st_dev, info.st_ino) != identity:
                    raise RepositoryError(f"LocalObjectStore: {self._root} was replaced")
                weakref.finalize(self, os.close, fd)
            except BaseException:
                os.close(fd)
                raise
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: {self._root} is not available") from e

    @staticmethod
    def _path(root: Path, key: ObjectKey) -> Path:
        """Refuse paths that resolve outside the store."""
        path = root / key.value
        try:
            resolved = path.resolve()
        except (OSError, RuntimeError) as e:
            raise RepositoryError(f"LocalObjectStore: resolve {key} failed") from e
        if resolved != root and root not in resolved.parents:
            raise ValidationError(f"object key {key} resolves outside the store")
        return path

    def put(self, key: ObjectKey, data: bytes) -> ObjectRef:
        path = self._path(self._rooted(create=True), key)
        tmp: Path | None = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # The artifact store is one volume shared by every writer and reader — core's
            # server, the engine and the claim workers — under different uids and one
            # supplemental group, and the deployments wrap each of them in `umask 0002`
            # exactly so the bytes land group-readable. mkstemp would force 0600 whatever
            # the umask says, leaving every artifact readable only by the pod that wrote
            # it: a phantom to every other reader (a row whose bytes nothing else can
            # read — the census folds answered source_unavailable). Create the temp with
            # O_EXCL at mode 0666 instead, where the process umask applies at creation
            # like open()'s, so the mode the wrapper chose is the mode the bytes keep.
            for _ in range(10):
                candidate = path.with_name(f".{path.name}.{uuid.uuid4().hex}")
                try:
                    fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
                except FileExistsError:
                    continue
                tmp = candidate
                break
            else:
                raise OSError(f"no free temp name beside {path}")
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            Path(tmp).replace(path)
        except OSError as e:
            # a failed write must not leave the dot-prefixed temp file behind —
            # list() would surface it as a phantom object. Cleanup cannot be
            # allowed to mask the original failure: the RepositoryError below
            # carries it as cause, so a failing unlink is only swallowed.
            if tmp:
                with contextlib.suppress(OSError):
                    Path(tmp).unlink(missing_ok=True)
            raise RepositoryError(f"LocalObjectStore: put {key} failed") from e
        return ObjectRef(key, sha256_hex(data), len(data))

    def _read(self, key: ObjectKey) -> bytes:
        try:
            return self._path(self._rooted(), key).read_bytes()
        except FileNotFoundError:
            raise NotFoundError(f"artifact {key}") from None
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: read {key} failed") from e

    def get(self, ref: ObjectRef) -> bytes:
        return _verified(ref, self._read(ref.key))

    def read(self, key: ObjectKey, sha256: str) -> bytes:
        """The bytes at `key`, checked against a digest recorded elsewhere: one read."""
        data = self._read(key)
        return _verified(ObjectRef(key, sha256, len(data)), data)

    def stat(self, key: ObjectKey) -> ObjectRef:
        data = self._read(key)
        return ObjectRef(key, sha256_hex(data), len(data))

    def exists(self, key: ObjectKey) -> bool:
        return self._path(self._rooted(missing_ok=True), key).is_file()

    def written_at(self, key: ObjectKey) -> datetime | None:
        try:
            modified = self._path(self._rooted(), key).stat().st_mtime
        except FileNotFoundError:
            return None
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: stat {key} failed") from e
        return datetime.fromtimestamp(modified, UTC)

    def delete(self, key: ObjectKey) -> None:
        # Silent on a missing key, like every object store's delete: a pass that lost a race
        # reports nothing, and a re-run converges instead of failing. A missing root is not a
        # missing key: a delete that cannot run must not report success.
        try:
            self._path(self._rooted(), key).unlink(missing_ok=True)
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: delete {key} failed") from e

    def ready(self) -> None:
        self._rooted()

    def probe_writable(self) -> None:
        """Check the bound volume is writable, creating it only on first use."""
        root = self._rooted(create=True)
        fd, tmp = tempfile.mkstemp(dir=root, prefix=".healthz-probe-")
        try:
            os.close(fd)
        finally:
            Path(tmp).unlink()

    def list(self, prefix: str = "") -> Iterator[ObjectKey]:
        if prefix:
            try:
                scope = ObjectKey.parse(prefix.rstrip("/"))
            except ValidationError:
                return  # no valid key can match an absolute, slash-only or invalid prefix
        else:
            scope = None
        root = self._rooted(missing_ok=True)
        start = root if scope is None else self._path(root, scope)
        if not start.is_dir():
            return

        def refused(error: OSError) -> None:
            # a directory the walk cannot read is not an empty one: say so, never skip it
            raise RepositoryError(f"LocalObjectStore: list {prefix!r} failed") from error

        found = []
        for directory, _, names in os.walk(start, onerror=refused):
            for name in names:
                path = Path(directory) / name
                if path.is_file() and not path.is_symlink():
                    found.append(path)
        for path in sorted(found):
            try:
                yield ObjectKey.parse(path.relative_to(root).as_posix())
            except ValidationError:
                continue


class InMemoryObjectStore:
    def __init__(self) -> None:
        self._blobs: dict[ObjectKey, bytes] = {}

    def put(self, key: ObjectKey, data: bytes) -> ObjectRef:
        self._blobs[key] = data
        return ObjectRef(key, sha256_hex(data), len(data))

    def _read(self, key: ObjectKey) -> bytes:
        try:
            return self._blobs[key]
        except KeyError:
            raise NotFoundError(f"artifact {key}") from None

    def get(self, ref: ObjectRef) -> bytes:
        return _verified(ref, self._read(ref.key))

    def read(self, key: ObjectKey, sha256: str) -> bytes:
        """The bytes at `key`, checked against a digest recorded elsewhere: one read."""
        data = self._read(key)
        return _verified(ObjectRef(key, sha256, len(data)), data)

    def stat(self, key: ObjectKey) -> ObjectRef:
        data = self._read(key)
        return ObjectRef(key, sha256_hex(data), len(data))

    def exists(self, key: ObjectKey) -> bool:
        return key in self._blobs

    def delete(self, key: ObjectKey) -> None:
        self._blobs.pop(key, None)

    def ready(self) -> None:
        return None

    def list(self, prefix: str = "") -> Iterator[ObjectKey]:
        scope = f"{prefix.rstrip('/')}/" if prefix else ""
        yield from sorted((k for k in self._blobs if k.value.startswith(scope)), key=str)
