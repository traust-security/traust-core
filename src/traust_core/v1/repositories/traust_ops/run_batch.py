from __future__ import annotations

from typing import Protocol

from traust_core.v1.models.operations import RunBatch
from traust_core.v1.repositories.tables import (
    TRAUST_OPS,
    MutableRecordRepository,
    SqlMutableRepository,
    TableSpec,
    text_column,
)

RUN_BATCH = TableSpec(TRAUST_OPS, "run_batch", lambda: (text_column("kind"), text_column("period")))


class RunBatchRepository(MutableRecordRepository[RunBatch], Protocol):
    def list_series(self, kind: str, series: str) -> list[RunBatch]:
        """The batches of `kind` whose period is `<series>/<n>`, highest n first; (kind, period)
        is unique, so each n is one batch."""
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


def series_number(batch: RunBatch) -> int:
    return int(batch.period.rpartition("/")[2])
