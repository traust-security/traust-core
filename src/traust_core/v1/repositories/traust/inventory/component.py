from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.inventory import Component
from traust_core.v1.repositories.tables import (
    TRAUST,
    MutableRecordRepository,
    SqlMutableRepository,
    TableSpec,
    uuid_column,
)

COMPONENT = TableSpec(
    TRAUST, "component", lambda: (uuid_column("release_id"), uuid_column("repository_ref_id"))
)


class ComponentRepository(MutableRecordRepository[Component], Protocol):
    def search(self, *, limit: int, after: tuple[datetime, UUID] | None) -> list[Component]: ...
    def get_or_add(self, record: Component) -> Component: ...
    def find(self, release_id: UUID, repository_ref_id: UUID) -> Component | None: ...
    def remove(self, release_id: UUID, repository_ref_id: UUID) -> None: ...
    def list_for_release(self, release_id: UUID) -> list[Component]: ...
    def list_for_releases(
        self, release_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Component]: ...
    def list_for_ref(self, repository_ref_id: UUID) -> list[Component]: ...
    def list_all(self, *, read_budget: RecordBudget | None = None) -> list[Component]: ...
    def list_for_refs(
        self, repository_ref_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Component]: ...


class SqlComponentRepository(SqlMutableRepository[Component]):
    spec = COMPONENT
    record = Component

    def search(self, *, limit: int, after: tuple[datetime, UUID] | None) -> list[Component]:
        return self._page("search", limit=limit, after=after)

    def get_or_add(self, record: Component) -> Component:
        return self._get_or_add(
            record,
            ("release_id", "repository_ref_id"),
            lambda: self.find(record.release_id, record.repository_ref_id),
        )

    def find(self, release_id: UUID, repository_ref_id: UUID) -> Component | None:
        c = self.table.c
        return self._one(
            f"find {release_id}/{repository_ref_id}",
            c.release_id == release_id,
            c.repository_ref_id == repository_ref_id,
        )

    def remove(self, release_id: UUID, repository_ref_id: UUID) -> None:
        """One component of one release, deleted by its natural key."""
        c = self.table.c
        self._execute(
            f"remove {release_id}/{repository_ref_id}",
            sa.delete(self.table).where(
                c.release_id == release_id, c.repository_ref_id == repository_ref_id
            ),
        )

    def list_for_release(self, release_id: UUID) -> list[Component]:
        return self._many(f"list for {release_id}", self.table.c.release_id == release_id)

    def list_for_releases(
        self, release_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Component]:
        return self._many_in(
            f"list {len(release_ids)} releases' components",
            self.table.c.release_id,
            release_ids,
            read_budget=read_budget,
        )

    def list_all(self, *, read_budget: RecordBudget | None = None) -> list[Component]:
        return self._many("list all", read_budget=read_budget)

    def list_for_ref(self, repository_ref_id: UUID) -> list[Component]:
        return self._many(
            f"list for ref {repository_ref_id}", self.table.c.repository_ref_id == repository_ref_id
        )

    def list_for_refs(
        self, repository_ref_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Component]:
        """The components of any of these commits, read in bounded batches."""
        return self._many_in(
            f"list for {len(repository_ref_ids)} refs",
            self.table.c.repository_ref_id,
            repository_ref_ids,
            read_budget=read_budget,
        )
