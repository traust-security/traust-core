from __future__ import annotations

import contextlib
import errno
import os
import re
import stat
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from traust_core.v1.errors import IntegrityError, NotFoundError, RepositoryError, ValidationError
from traust_core.v1.models.integrity import sha256_hex

_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
_DIR_ACCESS = getattr(os, "O_PATH", None) or getattr(os, "O_SEARCH", None) or os.O_RDONLY


def _key_segments(raw: str) -> tuple[str, ...]:
    segments = tuple(raw.split("/"))
    if not raw or any(not _SEGMENT.fullmatch(s) or s in {".", ".."} for s in segments):
        raise ValidationError(f"invalid object key: {raw!r}")
    return segments


@dataclass(frozen=True, slots=True)
class ObjectKey:
    value: str

    def __post_init__(self) -> None:
        _key_segments(self.value)

    @classmethod
    def parse(cls, raw: str) -> ObjectKey:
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
    def delete(self, key: ObjectKey) -> None: ...
    def list(self, prefix: str = "") -> Iterator[ObjectKey]: ...


def _verified(ref: ObjectRef, data: bytes) -> bytes:
    if (actual := sha256_hex(data)) != ref.sha256:
        raise IntegrityError(f"artifact {ref.key}: sha256 {actual} != expected {ref.sha256}")
    return data


class LocalObjectStore:
    # NEED(artifacts: shard by digest prefix): a schema's every object lands in one
    # flat directory, and an estate's cadence observations put tens of thousands of
    # entries in it, degrading list()'s sorted walk. Sharding keys is a store change
    # with a migration; until then, retention (which deletes) keeps the count bounded.
    def __init__(self, root: Path) -> None:
        self._configured_root = root
        self._resolved: Path | None = None
        self._resolve_lock = threading.Lock()

    def _root_path(self) -> Path:
        if self._resolved is None:
            with self._resolve_lock:
                if self._resolved is None:
                    try:
                        self._resolved = self._configured_root.resolve()
                    except RuntimeError as e:
                        raise OSError(
                            errno.ELOOP,
                            os.strerror(errno.ELOOP),
                            str(self._configured_root),
                        ) from e
        return self._resolved

    def _open_root(self, *, create: bool = False) -> int:
        root = self._root_path()
        flags = _DIR_ACCESS | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(root.anchor, flags)
        try:
            for segment in root.parts[1:]:
                next_fd = self._open_directory(fd, segment, create=create)
                previous_fd = fd
                fd = next_fd
                os.close(previous_fd)
            return fd
        except OSError:
            os.close(fd)
            raise

    @staticmethod
    def _open_directory(fd: int, name: str, *, create: bool = False) -> int:
        if create:
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, dir_fd=fd)
        try:
            child_fd = os.open(
                name,
                _DIR_ACCESS | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=fd,
            )
            try:
                is_directory = stat.S_ISDIR(os.fstat(child_fd).st_mode)
            except OSError:
                os.close(child_fd)
                raise
            if not is_directory:
                os.close(child_fd)
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), name)
            return child_fd
        except NotADirectoryError as e:
            mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
            if stat.S_ISLNK(mode):
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), name) from e
            raise

    @staticmethod
    @contextmanager
    def _parent(
        root_fd: int, segments: tuple[str, ...], *, create: bool = False
    ) -> Iterator[tuple[int, str]]:
        fd = root_fd
        try:
            for segment in segments[:-1]:
                next_fd = LocalObjectStore._open_directory(fd, segment, create=create)
                previous_fd = fd
                fd = next_fd
                os.close(previous_fd)
            yield fd, segments[-1]
        finally:
            os.close(fd)

    def _list_files(self, fd: int, prefix: str) -> list[str]:
        read_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        try:
            with os.scandir(read_fd) as entries:
                names = [entry.name for entry in entries]
        finally:
            os.close(read_fd)
        keys: list[str] = []
        for name in names:
            try:
                mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
            except FileNotFoundError:
                continue
            key = f"{prefix}/{name}" if prefix else name
            if stat.S_ISREG(mode):
                try:
                    _key_segments(key)
                except ValidationError:
                    continue
                keys.append(key)
            elif stat.S_ISDIR(mode):
                child_fd = self._open_directory(fd, name)
                try:
                    keys.extend(self._list_files(child_fd, key))
                finally:
                    os.close(child_fd)
        return keys

    def put(self, key: ObjectKey, data: bytes) -> ObjectRef:
        segments = tuple(key.value.split("/"))
        tmp: str | None = None
        try:
            root_fd = self._open_root(create=True)
            with self._parent(root_fd, segments, create=True) as (parent_fd, name):
                try:
                    # O_EXCL and 0666 preserve umask-controlled sharing on the mounted volume.
                    for _ in range(10):
                        candidate = f".{name}.{uuid.uuid4().hex}"
                        try:
                            fd = os.open(
                                candidate,
                                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                                0o666,
                                dir_fd=parent_fd,
                            )
                        except FileExistsError:
                            continue
                        tmp = candidate
                        break
                    else:
                        raise OSError(f"no free temp name beside {name}")
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(data)
                    os.rename(
                        tmp,
                        name,
                        src_dir_fd=parent_fd,
                        dst_dir_fd=parent_fd,
                    )
                    tmp = None
                except OSError:
                    if tmp:
                        with contextlib.suppress(OSError):
                            os.unlink(tmp, dir_fd=parent_fd)
                    raise
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: put {key} failed") from e
        return ObjectRef(key, sha256_hex(data), len(data))

    def _read(self, key: ObjectKey) -> bytes:
        segments = tuple(key.value.split("/"))
        try:
            root_fd = self._open_root()
            with self._parent(root_fd, segments) as (parent_fd, name):
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
                with os.fdopen(fd, "rb") as stream:
                    return stream.read()
        except FileNotFoundError as e:
            raise NotFoundError(f"artifact {key}") from e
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
        segments = tuple(key.value.split("/"))
        try:
            root_fd = self._open_root()
        except FileNotFoundError:
            return False
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: stat {key} failed") from e
        try:
            with self._parent(root_fd, segments) as (parent_fd, name):
                try:
                    mode = os.stat(name, dir_fd=parent_fd, follow_symlinks=False).st_mode
                except FileNotFoundError:
                    return False
                return stat.S_ISREG(mode)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: stat {key} failed") from e

    def delete(self, key: ObjectKey) -> None:
        segments = tuple(key.value.split("/"))
        try:
            root_fd = self._open_root()
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: delete {key} failed") from e
        try:
            with self._parent(root_fd, segments) as (parent_fd, name):
                try:
                    mode = os.stat(name, dir_fd=parent_fd, follow_symlinks=False).st_mode
                except FileNotFoundError:
                    return
                if stat.S_ISDIR(mode):
                    return
                os.unlink(name, dir_fd=parent_fd)
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            return
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: delete {key} failed") from e

    def list(self, prefix: str = "") -> Iterator[ObjectKey]:
        normalized = prefix.rstrip("/")
        segments = _key_segments(normalized) if normalized else ()
        try:
            root_fd = self._open_root()
        except FileNotFoundError:
            return
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: list {prefix!r} failed") from e
        try:
            if segments:
                with self._parent(root_fd, segments) as (parent_fd, name):
                    try:
                        start_fd = self._open_directory(parent_fd, name)
                    except (FileNotFoundError, NotADirectoryError):
                        return
                    try:
                        keys = self._list_files(start_fd, normalized)
                    finally:
                        os.close(start_fd)
            else:
                try:
                    keys = self._list_files(root_fd, "")
                finally:
                    os.close(root_fd)
        except OSError as e:
            raise RepositoryError(f"LocalObjectStore: list {prefix!r} failed") from e
        yield from (ObjectKey.parse(key) for key in sorted(keys))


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

    def list(self, prefix: str = "") -> Iterator[ObjectKey]:
        scope = f"{prefix.rstrip('/')}/" if prefix else ""
        yield from sorted((k for k in self._blobs if k.value.startswith(scope)), key=str)
