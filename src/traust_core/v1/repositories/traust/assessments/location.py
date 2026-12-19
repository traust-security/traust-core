from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.findings import Location
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    batches,
    text_column,
    uuid_column,
)

LOCATION = TableSpec(
    TRAUST,
    "location",
    lambda: (
        uuid_column("occurrence_id"),
        text_column("path"),
        sa.Column("line_start", sa.Integer, nullable=True),
        sa.Column("line_end", sa.Integer, nullable=True),
        text_column("language", nullable=True),
        text_column("symbol", nullable=True),
    ),
    append_only=True,
)


class LocationRepository(RecordRepository[Location], Protocol):
    def list_for_occurrence(self, occurrence_id: UUID) -> list[Location]: ...
    def list_for_occurrences(
        self, occurrence_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Location]: ...
    def located(
        self, occurrence_ids: Collection[UUID], *, before: datetime | None = None
    ) -> set[UUID]: ...
    def list_with_symbols(self, symbols: Collection[str]) -> list[Location]: ...
    def list_with_symbols_page(
        self, symbols: Collection[str], limit: int, after: tuple[str, UUID] | None = None
    ) -> list[Location]: ...


class SqlLocationRepository(SqlAppendOnlyRepository[Location]):
    spec = LOCATION
    record = Location

    def list_for_occurrence(self, occurrence_id: UUID) -> list[Location]:
        c = self.table.c
        return self._many(
            f"list for {occurrence_id}",
            _of(c, c.occurrence_id == occurrence_id),
            order_by=(c.path, c.line_start),
        )

    def list_for_occurrences(
        self, occurrence_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Location]:
        c = self.table.c
        return self._many(
            f"list for {len(occurrence_ids)} occurrences",
            _of(c, c.occurrence_id.in_(list(occurrence_ids))),
            order_by=(c.occurrence_id, c.path, c.line_start),
            read_budget=read_budget,
        )

    def located(
        self, occurrence_ids: Collection[UUID], *, before: datetime | None = None
    ) -> set[UUID]:
        """Which of the occurrences have at least one location (written `before` that instant):
        their ids only, never the rows, one read per batch of ids."""
        c = self.table.c
        found: set[UUID] = set()
        for batch in batches(occurrence_ids):
            where = _of(c, c.occurrence_id.in_(batch))
            if before is not None:
                where = sa.and_(where, c.created_at < before)
            stmt = sa.select(c.occurrence_id).where(where).distinct()
            found.update(row[0] for row in self._execute(f"located of {len(batch)}", stmt))
        return found

    def list_with_symbols(self, symbols: Collection[str]) -> list[Location]:
        return self._many(
            f"list with {len(symbols)} symbols", self.table.c.symbol.in_(list(symbols))
        )

    def list_with_symbols_page(
        self, symbols: Collection[str], limit: int, after: tuple[str, UUID] | None = None
    ) -> list[Location]:
        c = self.table.c
        query = self._select().where(c.symbol.in_(list(symbols)))
        if after is not None:
            query = query.where(sa.tuple_(c.symbol, c.id) > after)
        query = query.order_by(c.symbol, c.id).limit(limit)
        return [
            self._to_record(row) for row in self._execute("page with symbols", query).mappings()
        ]


def _of(c: Any, occurrences: sa.ColumnElement[bool]) -> sa.ColumnElement[bool]:
    """Postgres indexes location only by two partial unique indexes (line range, whole file);
    each arm implies one of their predicates, so the planner ORs them instead of a seq scan."""
    return sa.or_(
        sa.and_(occurrences, c.line_start.is_not(None)),
        sa.and_(occurrences, c.line_start.is_(None)),
    )
