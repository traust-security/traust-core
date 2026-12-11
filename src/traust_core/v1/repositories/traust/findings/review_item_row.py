from __future__ import annotations

from collections.abc import Collection
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.errors import ConflictError
from traust_core.v1.models.findings import ReviewItemRow
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    uuid_column,
)

REVIEW_ITEM_ROW = TableSpec(
    TRAUST,
    "review_item_row",
    lambda: (
        uuid_column("review_item_id"),
        uuid_column("artifact_id"),
        sa.Column("ordinal", sa.Integer, nullable=False),
    ),
    append_only=True,
)


class ReviewItemRowRepository(RecordRepository[ReviewItemRow], Protocol):
    """Append-only (contracts `review_item_row`): a held report row, recorded once."""

    def hold(self, record: ReviewItemRow) -> ReviewItemRow:
        """Record the hold; recording it again is a no-op, and a row already held under
        another review is a conflict."""
        ...

    def list_for_review(self, review_item_id: UUID) -> list[ReviewItemRow]: ...
    def list_for_artifacts(self, artifact_ids: Collection[UUID]) -> list[ReviewItemRow]: ...


class SqlReviewItemRowRepository(SqlAppendOnlyRepository[ReviewItemRow]):
    spec = REVIEW_ITEM_ROW
    record = ReviewItemRow

    def hold(self, record: ReviewItemRow) -> ReviewItemRow:
        c = self.table.c
        found = self._one(
            f"held {record.artifact_id}/{record.ordinal}",
            c.artifact_id == record.artifact_id,
            c.ordinal == record.ordinal,
        )
        if found is None:
            return self.add(record)
        if found.review_item_id != record.review_item_id:
            raise ConflictError(
                f"report row {record.ordinal} of artifact {record.artifact_id} is held under "
                f"review {found.review_item_id}"
            )
        return found

    def list_for_review(self, review_item_id: UUID) -> list[ReviewItemRow]:
        return self._many(
            f"rows held for {review_item_id}", self.table.c.review_item_id == review_item_id
        )

    def list_for_artifacts(self, artifact_ids: Collection[UUID]) -> list[ReviewItemRow]:
        return self._many_in("rows held in artifacts", self.table.c.artifact_id, artifact_ids)
