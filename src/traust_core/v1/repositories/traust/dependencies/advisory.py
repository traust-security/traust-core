from __future__ import annotations

import time
from collections.abc import Collection
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.errors import ConflictError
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

# how long a SQLite recording waits for the millisecond clock to pass the newest link
_CLOCK_WAIT_S = 0.25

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
        them (PostgreSQL's lock; SQLite has one writer, and this waits for its clock to pass the
        newest link): a link is visible to a recording exactly when its `created_at` precedes
        the recording's audit."""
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
            return
        # SQLite has one writer, and its clock is millisecond-grained: wait for the clock to
        # pass the newest advisory, link or recorded move, so what this transaction writes next
        # is dated strictly after every link it can read and every move settled before it
        newest = (
            "SELECT max(at) FROM (SELECT max(created_at) AS at FROM advisory "
            "UNION ALL SELECT max(created_at) FROM advisory_package "
            "UNION ALL SELECT max(created_at) FROM decision WHERE from_fingerprint IS NOT NULL)"
        )
        now = "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')"
        # a clock set back past the newest link never holds SQLite's one writer slot for long
        deadline = time.monotonic() + _CLOCK_WAIT_S
        while True:
            latest = self._execute("newest advisory link", newest).scalar()
            if latest is None or str(latest) < str(self._execute("now", now).scalar()):
                return
            if time.monotonic() > deadline:
                raise ConflictError(
                    "the database clock is behind the newest advisory link; retry once it "
                    "has passed it"
                )
            time.sleep(0.001)
