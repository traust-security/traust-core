from __future__ import annotations

from typing import Protocol

import sqlalchemy as sa

from traust_core.v1.models.identity import ActorKind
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

    def batches_by_people(self, kind: str, series: str) -> int:
        """How many of the series' batches a person requested (any of the batch's orders was
        asked by one: door orders and their follow-ups all carry the clicker)."""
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

    def batches_by_people(self, kind: str, series: str) -> int:
        """How many of the series' batches a person requested: one probing read per batch,
        through the batch index, stopping at the first order a person asked for."""
        c, orders = self.table.c, TableFactory.for_bind(self._connection).table(RUN_ORDER)
        person = orders.c.requested_by.startswith(f"{ActorKind.HUMAN}:")
        asked = (c.kind == kind, c.period.startswith(f"{series}/", autoescape=True))
        any_person_order = (
            sa.select(sa.literal(1)).where(orders.c.run_batch_id == c.id, person).limit(1)
        )
        if self._connection.dialect.name == "postgresql":
            # Postgres folds an EXISTS into a semi-join that streams the whole batch index;
            # a LATERAL join never folds, keeping the one bounded probe per batch.
            stmt = (
                sa.select(sa.func.count())
                .where(*asked)
                .join_from(self.table, any_person_order.lateral("first"), sa.true())
            )
        else:
            stmt = sa.select(sa.func.count()).where(*asked, any_person_order.exists())
        return int(self._execute(f"batches by people {kind}/{series}", stmt).scalar_one())


def series_number(batch: RunBatch) -> int:
    return int(batch.period.rpartition("/")[2])
