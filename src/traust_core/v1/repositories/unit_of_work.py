from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from types import TracebackType
from typing import Protocol, Self


class RecordingLock(StrEnum):
    """The one transaction lock of report intake: recordings share it; a feed's link write and a
    settlement hold it alone. Taken as its transaction's first statement."""

    SHARED = "shared"
    EXCLUSIVE = "exclusive"


class UnitOfWork(Protocol):
    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...

    def commit(self) -> None: ...

    def after_commit(self, event: Callable[[], None]) -> None: ...

    def rollback(self) -> None: ...

    def independent(self) -> Self: ...
