from __future__ import annotations

from collections.abc import Collection
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.errors import ConflictError
from traust_core.v1.models.findings import ReportRowBinding
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    uuid_column,
)

REPORT_ROW_BINDING = TableSpec(
    TRAUST,
    "report_row_binding",
    lambda: (
        uuid_column("artifact_id"),
        sa.Column("ordinal", sa.Integer, nullable=False),
        uuid_column("finding_id", nullable=True),
        uuid_column("review_item_id", nullable=True),
    ),
    append_only=True,
)


class ReportRowBindingRepository(RecordRepository[ReportRowBinding], Protocol):
    def list_for_artifacts(self, artifact_ids: Collection[UUID]) -> list[ReportRowBinding]:
        """The recorded rows of these report artifacts, each artifact's in row order."""
        ...

    def list_held(self, review_item_id: UUID) -> list[ReportRowBinding]:
        """The rows this rebaseline review still holds (no finding yet)."""
        ...

    def bind(self, binding: ReportRowBinding, finding_id: UUID) -> ReportRowBinding:
        """Settle a held row: its finding, set once."""
        ...


class SqlReportRowBindingRepository(SqlAppendOnlyRepository[ReportRowBinding]):
    spec = REPORT_ROW_BINDING
    record = ReportRowBinding

    def list_for_artifacts(self, artifact_ids: Collection[UUID]) -> list[ReportRowBinding]:
        rows = self._many_in(
            "rows of report artifacts", self.table.c.artifact_id, list(artifact_ids)
        )
        return sorted(rows, key=lambda r: (str(r.artifact_id), r.ordinal))

    def list_held(self, review_item_id: UUID) -> list[ReportRowBinding]:
        c = self.table.c
        return self._many(
            "rows a review holds",
            c.review_item_id == review_item_id,
            c.finding_id.is_(None),
        )

    def bind(self, binding: ReportRowBinding, finding_id: UUID) -> ReportRowBinding:
        c = self.table.c
        stmt = (
            sa.update(self.table)
            .where(c.id == binding.id, c.finding_id.is_(None))
            .values(finding_id=finding_id)
        )
        if self._execute(f"bind {binding.id}", stmt).rowcount != 1:
            raise ConflictError(f"report row {binding.id} is not held")
        return binding.model_copy(update={"finding_id": finding_id})
