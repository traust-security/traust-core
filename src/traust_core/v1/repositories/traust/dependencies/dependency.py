from __future__ import annotations

from collections.abc import Collection, Sequence
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.models.dependencies import Dependency
from traust_core.v1.repositories.tables import (
    _BATCH,
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    text_column,
    uuid_column,
)

DEPENDENCY = TableSpec(
    TRAUST,
    "dependency",
    lambda: (
        uuid_column("sbom_id"),
        uuid_column("package_id"),
        text_column("version"),
        sa.Column("direct", sa.Boolean, nullable=False),
    ),
    append_only=True,
)


class DependencyRepository(RecordRepository[Dependency], Protocol):
    def list_for_sbom(self, sbom_id: UUID) -> list[Dependency]: ...
    def list_for_sboms(self, sbom_ids: Collection[UUID]) -> list[Dependency]: ...
    def package_ids_for_sboms(self, sbom_ids: Collection[UUID]) -> list[tuple[UUID, UUID]]: ...
    def list_for_package(self, package_id: UUID) -> list[Dependency]: ...
    def list_for_packages(self, package_ids: Collection[UUID]) -> list[Dependency]: ...
    def list_for_packages_in_sboms(
        self, package_ids: Collection[UUID], sbom_ids: Collection[UUID]
    ) -> list[Dependency]: ...
    def list_versions(self) -> list[tuple[UUID, str]]: ...
    def add_many(self, records: Sequence[Dependency]) -> None: ...


class SqlDependencyRepository(SqlAppendOnlyRepository[Dependency]):
    spec = DEPENDENCY
    record = Dependency

    def list_for_sbom(self, sbom_id: UUID) -> list[Dependency]:
        return self._many(f"list for sbom {sbom_id}", self.table.c.sbom_id == sbom_id)

    def list_for_sboms(self, sbom_ids: Collection[UUID]) -> list[Dependency]:
        return self._many_in("list for sboms", self.table.c.sbom_id, sbom_ids)

    def package_ids_for_sboms(self, sbom_ids: Collection[UUID]) -> list[tuple[UUID, UUID]]:
        """Each (sbom, package) the SBOMs hold, once whatever the versions, in bounded batches."""
        c = self.table.c
        return [
            (row.sbom_id, row.package_id)
            for batch in self._batches(sbom_ids)
            for row in self._execute(
                f"packages of {len(batch)} sboms",
                sa.select(c.sbom_id, c.package_id).where(c.sbom_id.in_(batch)).distinct(),
            )
        ]

    def list_for_package(self, package_id: UUID) -> list[Dependency]:
        """SBOMs that include the package (advisory sweep, usage query)."""
        return self.list_for_packages([package_id])

    def list_for_packages_in_sboms(
        self, package_ids: Collection[UUID], sbom_ids: Collection[UUID]
    ) -> list[Dependency]:
        """The packages' dependencies held by the SBOMs. Both clauses bind parameters, so the
        two batches share one statement's budget: package chunks of half, sbom chunks of the
        rest — a large advisory on a large fleet stays under the bind limit."""
        rows: list[Dependency] = []
        packages = list(dict.fromkeys(package_ids))
        sboms = list(dict.fromkeys(sbom_ids))
        for pstart in range(0, len(packages), _BATCH // 2):
            pbatch = packages[pstart : pstart + _BATCH // 2]
            room = _BATCH - len(pbatch)
            for sstart in range(0, len(sboms), room):
                sbatch = sboms[sstart : sstart + room]
                rows += self._many(
                    f"deps of {len(pbatch)} packages in {len(sbatch)} sboms",
                    self.table.c.package_id.in_(pbatch),
                    self.table.c.sbom_id.in_(sbatch),
                )
        return sorted(rows, key=lambda d: (d.created_at, d.id))

    def list_for_packages(self, package_ids: Collection[UUID]) -> list[Dependency]:
        return self._many_in("list for packages", self.table.c.package_id, package_ids)

    def list_versions(self) -> list[tuple[UUID, str]]:
        """Every package version any SBOM holds, once (the fleet advisory sweep)."""
        c = self.table.c
        stmt = sa.select(c.package_id, c.version).distinct()
        return [(row.package_id, row.version) for row in self._execute("list versions", stmt)]

    def add_many(self, records: Sequence[Dependency]) -> None:
        """Add the rows; one already stored is kept as it is."""
        self._add_missing("add dependencies", records, ("sbom_id", "package_id", "version"))
