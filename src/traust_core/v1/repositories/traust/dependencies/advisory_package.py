from __future__ import annotations

from collections.abc import Collection
from datetime import datetime, timedelta
from typing import Protocol
from uuid import UUID

from traust_core.v1.models.dependencies import AdvisoryPackage
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlTableRepository,
    TableSpec,
    uuid_column,
)

ADVISORY_PACKAGE = TableSpec(
    TRAUST, "advisory_package", lambda: (uuid_column("advisory_id"), uuid_column("package_id"))
)


class AdvisoryPackageRepository(RecordRepository[AdvisoryPackage], Protocol):
    """Append-only (contracts 0012): a row is added once and never changed or removed."""

    def find(self, advisory_id: UUID, package_id: UUID) -> AdvisoryPackage | None: ...
    def list_for_advisory(self, advisory_id: UUID) -> list[AdvisoryPackage]: ...
    def list_for_advisories(self, advisory_ids: Collection[UUID]) -> list[AdvisoryPackage]: ...
    def list_for_package(self, package_id: UUID) -> list[AdvisoryPackage]: ...
    def list_for_packages(self, package_ids: Collection[UUID]) -> list[AdvisoryPackage]: ...
    def get_or_add(self, record: AdvisoryPackage) -> AdvisoryPackage: ...
    def newest_at(self) -> tuple[datetime, timedelta] | None:
        """When the newest package link is dated, and how far ahead of the database clock; None when
        there is none. One probe of `idx_advisory_package_created` (contracts 0016)."""
        ...


class SqlAdvisoryPackageRepository(SqlTableRepository[AdvisoryPackage]):
    spec = ADVISORY_PACKAGE
    record = AdvisoryPackage

    def find(self, advisory_id: UUID, package_id: UUID) -> AdvisoryPackage | None:
        c = self.table.c
        return self._one(
            f"find {advisory_id}/{package_id}",
            c.advisory_id == advisory_id,
            c.package_id == package_id,
        )

    def list_for_advisory(self, advisory_id: UUID) -> list[AdvisoryPackage]:
        return self._many(f"list for {advisory_id}", self.table.c.advisory_id == advisory_id)

    def list_for_advisories(self, advisory_ids: Collection[UUID]) -> list[AdvisoryPackage]:
        return self._many_in(
            f"list for {len(advisory_ids)} advisories", self.table.c.advisory_id, advisory_ids
        )

    def list_for_package(self, package_id: UUID) -> list[AdvisoryPackage]:
        return self._many(f"list for package {package_id}", self.table.c.package_id == package_id)

    def list_for_packages(self, package_ids: Collection[UUID]) -> list[AdvisoryPackage]:
        return self._many_in(
            f"list for {len(package_ids)} packages", self.table.c.package_id, package_ids
        )

    def get_or_add(self, record: AdvisoryPackage) -> AdvisoryPackage:
        return self._get_or_add(
            record,
            ("advisory_id", "package_id"),
            lambda: self.find(record.advisory_id, record.package_id),
        )

    def newest_at(self) -> tuple[datetime, timedelta] | None:
        return self._newest_at("newest package link")
