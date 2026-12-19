from __future__ import annotations

from collections.abc import Collection
from datetime import datetime, timedelta
from typing import Protocol
from uuid import UUID

from traust_core.v1.models.dependencies import Advisory
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlTableRepository,
    TableSpec,
    text_column,
    timestamp_column,
    uuid_column,
)

ADVISORY = TableSpec(
    TRAUST,
    "advisory",
    lambda: (
        uuid_column("alias_of_id", nullable=True),
        text_column("identifier"),
        timestamp_column("published_at", nullable=True),
    ),
)


class AdvisoryRepository(RecordRepository[Advisory], Protocol):
    """Append-only (contracts 0012): a row is added once and never changed or removed."""

    def find_by_identifier(self, identifier: str) -> Advisory | None: ...
    def list_aliases(self, advisory_id: UUID) -> list[Advisory]: ...
    def list_by_ids(self, advisory_ids: Collection[UUID]) -> list[Advisory]: ...
    def list_aliases_of(self, advisory_ids: Collection[UUID]) -> list[Advisory]:
        """Every alias of these canonical advisories, in batched reads."""
        ...

    def get_or_add(self, record: Advisory) -> Advisory: ...
    def newest_at(self) -> tuple[datetime, timedelta] | None:
        """When the newest advisory is dated, and how far ahead of the database clock; None when
        there is none. One probe of `idx_advisory_created` (contracts 0016)."""
        ...


class SqlAdvisoryRepository(SqlTableRepository[Advisory]):
    spec = ADVISORY
    record = Advisory

    def find_by_identifier(self, identifier: str) -> Advisory | None:
        return self._one(f"find {identifier}", self.table.c.identifier == identifier)

    def list_aliases(self, advisory_id: UUID) -> list[Advisory]:
        return self._many(f"aliases of {advisory_id}", self.table.c.alias_of_id == advisory_id)

    def list_by_ids(self, advisory_ids: Collection[UUID]) -> list[Advisory]:
        return self._many_in("list by id", self.table.c.id, advisory_ids)

    def list_aliases_of(self, advisory_ids: Collection[UUID]) -> list[Advisory]:
        return self._many_in("aliases of many", self.table.c.alias_of_id, advisory_ids)

    def get_or_add(self, record: Advisory) -> Advisory:
        return self._get_or_add(
            record, ("identifier",), lambda: self.find_by_identifier(record.identifier)
        )

    def newest_at(self) -> tuple[datetime, timedelta] | None:
        return self._newest_at("newest advisory")
