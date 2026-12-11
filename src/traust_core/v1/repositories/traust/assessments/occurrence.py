from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.findings import Occurrence
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    text_column,
    uuid_column,
)

OCCURRENCE = TableSpec(
    TRAUST,
    "occurrence",
    lambda: (
        uuid_column("finding_id"),
        uuid_column("assessment_id"),
        text_column("severity"),
        text_column("cvss_vector", nullable=True),
        sa.Column("cvss_score", sa.Numeric, nullable=True),
        text_column("rule", nullable=True),
    ),
    append_only=True,
)


class OccurrenceRepository(RecordRepository[Occurrence], Protocol):
    def find(self, finding_id: UUID, assessment_id: UUID) -> Occurrence | None: ...
    def list_for_assessment(
        self, assessment_id: UUID, *, read_budget: RecordBudget | None = None
    ) -> list[Occurrence]: ...
    def list_for_finding(self, finding_id: UUID) -> list[Occurrence]: ...
    def admitted_after(self, finding_id: UUID, at: datetime, excluding: UUID) -> bool:
        """Whether a report other than `excluding` admitted the finding strictly after `at`."""
        ...

    def list_for_findings(
        self, finding_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Occurrence]: ...
    def list_by_ids(self, occurrence_ids: Collection[UUID]) -> list[Occurrence]: ...
    def list_with_rule(self) -> list[Occurrence]:
        """Every occurrence a detector rule matched (per-rule precision)."""
        ...


class SqlOccurrenceRepository(SqlAppendOnlyRepository[Occurrence]):
    spec = OCCURRENCE
    record = Occurrence

    def find(self, finding_id: UUID, assessment_id: UUID) -> Occurrence | None:
        c = self.table.c
        return self._one(
            f"find {finding_id}/{assessment_id}",
            c.finding_id == finding_id,
            c.assessment_id == assessment_id,
        )

    def list_for_assessment(
        self, assessment_id: UUID, *, read_budget: RecordBudget | None = None
    ) -> list[Occurrence]:
        return self._many(
            f"list for {assessment_id}",
            self.table.c.assessment_id == assessment_id,
            read_budget=read_budget,
        )

    def list_for_finding(self, finding_id: UUID) -> list[Occurrence]:
        return self._many(f"list for finding {finding_id}", self.table.c.finding_id == finding_id)

    def admitted_after(self, finding_id: UUID, at: datetime, excluding: UUID) -> bool:
        c = self.table.c
        stmt = (
            sa.select(sa.literal(1))
            .where(c.finding_id == finding_id, c.assessment_id != excluding, c.created_at > at)
            .limit(1)
        )
        return self._execute(f"admitted after {finding_id}", stmt).first() is not None

    def list_for_findings(
        self, finding_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Occurrence]:
        return self._many_in(
            "list for findings", self.table.c.finding_id, finding_ids, read_budget=read_budget
        )

    def list_by_ids(self, occurrence_ids: Collection[UUID]) -> list[Occurrence]:
        return self._many_in("list by id", self.table.c.id, occurrence_ids)

    def list_with_rule(self) -> list[Occurrence]:
        return self._many("list with a rule", self.table.c.rule.is_not(None))
