from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Any, Protocol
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
        """Until the transaction ends, the one writer of advisory links, recorder reading them
        or settlement (PostgreSQL's transaction lock; SQLite has one writer)."""
        ...

    def clock_past_links(self) -> bool:
        """Whether the database clock has passed the newest advisory and link: SQLite's is
        millisecond-grained, and either may be set back."""
        ...

    def any_link_since(self, at: datetime) -> bool:
        """Whether any advisory or link is dated at or after `at`."""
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

    def clock_past_links(self) -> bool:
        if self._connection.dialect.name == "postgresql":
            past = (
                "SELECT coalesce(max(at) < clock_timestamp(), true) FROM ("
                "SELECT max(created_at) AS at FROM traust.advisory "
                "UNION ALL SELECT max(created_at) FROM traust.advisory_package) AS newest"
            )
            return bool(self._execute("clock past links", past).scalar())
        newest = (
            "SELECT max(at) FROM (SELECT max(created_at) AS at FROM advisory "
            "UNION ALL SELECT max(created_at) FROM advisory_package)"
        )
        return _clock_past(self, newest)

    def any_link_since(self, at: datetime) -> bool:
        from traust_core.v1.repositories.tables import TableFactory
        from traust_core.v1.repositories.traust.dependencies.advisory_package import (
            ADVISORY_PACKAGE,
        )

        links = TableFactory.for_bind(self._connection).table(ADVISORY_PACKAGE)
        for table in (self.table, links):
            stmt = sa.select(sa.literal(1)).where(table.c.created_at >= at).limit(1)
            if self._execute("link since", stmt).first() is not None:
                return True
        return False


def _clock_past(repository: SqlTableRepository[Any], newest: str) -> bool:
    """Whether SQLite's millisecond clock has passed the newest row `newest` reads."""
    latest = repository._execute("newest row", newest).scalar()
    now = repository._execute("now", "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')").scalar()
    return latest is None or str(latest) < str(now)
