from __future__ import annotations

from collections.abc import Collection
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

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
    def lock_links(self) -> None:
        """Until the transaction ends, the one writer of advisory links or recorder reading
        them (PostgreSQL; SQLite has one writer): a link is visible to a recording exactly when
        its `created_at` precedes the recording's audit."""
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

    def lock_links(self) -> None:
        if self._connection.dialect.name == "postgresql":
            lock = sa.func.pg_advisory_xact_lock(
                sa.func.hashtext("traust.advisory"), sa.func.hashtext("links")
            )
            self._execute("lock advisory links", sa.select(lock))
