from __future__ import annotations

from typing import Protocol

import sqlalchemy as sa

from traust_core.v1.models.operations import RunBatch
from traust_core.v1.repositories.tables import (
    TRAUST_OPS,
    MutableRecordRepository,
    SqlMutableRepository,
    TableFactory,
    TableSpec,
    text_column,
)
from traust_core.v1.repositories.traust_ops.run_order import RUN_ORDER

RUN_BATCH = TableSpec(TRAUST_OPS, "run_batch", lambda: (text_column("kind"), text_column("period")))


class RunBatchRepository(MutableRecordRepository[RunBatch], Protocol):
    def list_series(self, kind: str, series: str) -> list[RunBatch]:
        """The batches of `kind` whose period is `<series>/<n>`, highest n first; (kind, period)
        is unique, so each n is one batch."""
        ...

    def first_requesters(self, kind: str, series: str) -> list[str]:
        """Who requested each of the series' batches' first order, in one query (a batch with
        no order names no one)."""
        ...


class SqlRunBatchRepository(SqlMutableRepository[RunBatch]):
    spec = RUN_BATCH
    record = RunBatch

    def list_series(self, kind: str, series: str) -> list[RunBatch]:
        c = self.table.c
        found = self._many(
            f"list {kind}/{series}",
            c.kind == kind,
            c.period.startswith(f"{series}/", autoescape=True),
        )
        return sorted(found, key=series_number, reverse=True)

    def first_requesters(self, kind: str, series: str) -> list[str]:
        c, orders = self.table.c, TableFactory.for_bind(self._connection).table(RUN_ORDER)
        rank = sa.func.row_number().over(
            partition_by=orders.c.run_batch_id, order_by=(orders.c.created_at, orders.c.id)
        )
        ranked = (
            sa.select(orders.c.requested_by, rank.label("rank"))
            .join(self.table, orders.c.run_batch_id == c.id)
            .where(c.kind == kind, c.period.startswith(f"{series}/", autoescape=True))
            .subquery()
        )
        stmt = sa.select(ranked.c.requested_by).where(ranked.c.rank == 1)
        return list(self._execute(f"first requesters {kind}/{series}", stmt).scalars())


def series_number(batch: RunBatch) -> int:
    return int(batch.period.rpartition("/")[2])
