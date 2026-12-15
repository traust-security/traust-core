from __future__ import annotations

from collections.abc import Collection, Sequence
from datetime import datetime
from decimal import Decimal
from typing import Any, Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.errors import ConflictError, NotFoundError, ValidationError
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.findings import Finding, FindingSort, SortDirection
from traust_core.v1.models.integrity import Fingerprint
from traust_core.v1.models.vocabulary import Severity, Validity
from traust_core.v1.repositories.sql import db_now
from traust_core.v1.repositories.tables import (
    TRAUST,
    MutableRecordRepository,
    SqlMutableRepository,
    TableSpec,
    text_column,
    uuid_column,
)

FINDING = TableSpec(
    TRAUST,
    "finding",
    lambda: (
        uuid_column("repository_id"),
        uuid_column("advisory_id", nullable=True),
        text_column("advisory_match", nullable=True),
        text_column("fingerprint_algo"),
        text_column("fingerprint"),
        text_column("kind", nullable=True),
        text_column("title"),
        uuid_column("package_id", nullable=True),
        text_column("distribution", nullable=True),
        sa.Column("fork", sa.Boolean, nullable=False),
    ),
)
# stored columns the finding's serialized form leaves out (`Finding`), written all the same
_PACKAGE_FACTS = ("package_id", "distribution", "fork")


class FindingRepository(MutableRecordRepository[Finding], Protocol):
    def get_for_update(self, finding_id: UUID) -> Finding: ...

    def find_by_fingerprint(
        self, repository_id: UUID, fingerprint_algo: str | None, fingerprint: str
    ) -> Finding | None: ...

    def list_for_repository(self, repository_id: UUID) -> list[Finding]: ...
    def list_for_repositories(self, repository_ids: Collection[UUID]) -> list[Finding]: ...
    def census_for_repositories(
        self, repository_ids: Collection[UUID]
    ) -> list[tuple[UUID, UUID, str | None, str, datetime, UUID | None]]:
        """(id, repository_id, kind, title, created_at, advisory_id) per finding, newest first
        in bounded batches: the census counts states, severities and labels without a model
        per row, in the order the views' own fold counts."""
        ...

    def census_counts_for_repositories(
        self, repository_ids: Collection[UUID]
    ) -> list[tuple[UUID, int]]:
        """How many findings each repository holds, one narrow count row per repository:
        what bounds a census batch by findings, never by repository count alone."""
        ...

    def page_for_repositories(
        self,
        repository_ids: Collection[UUID],
        limit: int,
        after: tuple[datetime, UUID] | None = None,
    ) -> list[Finding]: ...
    def window_ids_for_repositories(
        self,
        repository_ids: Collection[UUID] | None,
        column: FindingSort,
        direction: SortDirection,
        limit: int,
        *,
        states: Sequence[str] | None = None,
        severities: Sequence[str] | None = None,
    ) -> list[UUID]:
        """The first `limit` finding ids under the stamped columns' window order — severity
        rank or CVSS with its unscored placement, the finding id breaking ties. `None` is
        the whole estate: no repository cut."""
        ...

    def list_for_advisory(self, advisory_id: UUID) -> list[Finding]: ...
    def list_by_ids(
        self, finding_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Finding]: ...
    def linked_advisory_ids(self) -> list[UUID]:
        """Every advisory some finding names, once each."""
        ...

    def stamp_current(
        self,
        finding_id: UUID,
        state: str,
        severity: str | None,
        decided: bool,
        validity: Validity | None,
        cvss_score: Decimal | None,
    ) -> None:
        """Write the fold's state, effective severity, decided, validity and score onto the row."""
        ...

    def rekey(self, finding_id: UUID, current: Fingerprint, to: Fingerprint) -> bool:
        """Move a legacy finding (no package recorded) from `current` to `to` only if it still
        holds `current` and no package, stamping `updated_at`; whether it moved (False: another
        writer moved it or filed its package first)."""
        ...

    def record_package(self, finding_id: UUID, package_id: UUID, distribution: str | None) -> bool:
        """Fill in what a later filing states (contracts 0011): the package of a row filed
        against none, or the distribution of a row filed against this package and none;
        `updated_at` stamped, as no trigger does. Whether it filled anything in."""
        ...


class SqlFindingRepository(SqlMutableRepository[Finding]):
    spec = FINDING
    record = Finding

    def rekey(self, finding_id: UUID, current: Fingerprint, to: Fingerprint) -> bool:
        c = self.table.c
        stmt = (
            sa.update(self.table)
            .where(
                c.id == finding_id,
                c.fingerprint_algo == current.algo,
                c.fingerprint == current.value,
                c.package_id.is_(None),
                c.distribution.is_(None),
            )
            .values(fingerprint_algo=to.algo, fingerprint=to.value, updated_at=db_now())
        )
        return bool(self._execute(f"re-key finding {finding_id}", stmt).rowcount)

    def record_package(self, finding_id: UUID, package_id: UUID, distribution: str | None) -> bool:
        c = self.table.c
        unfiled = c.package_id.is_(None)
        if distribution is not None:
            unfiled = sa.or_(unfiled, sa.and_(c.package_id == package_id, c.distribution.is_(None)))
        stmt = (
            sa.update(self.table)
            .where(c.id == finding_id, unfiled)
            .values(package_id=package_id, distribution=distribution, updated_at=db_now())
        )
        return bool(self._execute(f"record package of finding {finding_id}", stmt).rowcount)

    def _values(self, record: Finding) -> dict[str, Any]:
        return super()._values(record) | {name: getattr(record, name) for name in _PACKAGE_FACTS}

    def stamp_current(
        self,
        finding_id: UUID,
        state: str,
        severity: str | None,
        decided: bool,
        validity: Validity | None,
        cvss_score: Decimal | None,
    ) -> None:
        # the projection columns stay off the Finding model: a table clause of just them
        current = sa.table(
            self.table.name,
            sa.column("id", self.table.c.id.type),
            sa.column("current_state", sa.Text),
            sa.column("current_severity", sa.Text),
            sa.column("current_decided", sa.Boolean),
            sa.column("current_validity", sa.Text),
            sa.column("current_cvss_score", sa.Numeric),
            schema=self.table.schema,
        )
        stmt = (
            sa.update(current)
            .where(current.c.id == finding_id)
            .values(
                current_state=state,
                current_severity=severity,
                current_decided=decided,
                current_validity=validity.value if validity is not None else None,
                current_cvss_score=cvss_score,
            )
        )
        self._execute(f"stamp finding {finding_id}", stmt)

    def update(self, record: Finding) -> Finding:
        record = self._to_record(record)
        if record.id is not None and self.get(record.id).repository_id != record.repository_id:
            raise ValidationError("a finding's repository identity cannot change")
        return super().update(record)

    def get_for_update(self, finding_id: UUID) -> Finding:
        stmt = self._select().where(self.table.c.id == finding_id).with_for_update()
        row = self._execute(f"lock finding {finding_id}", stmt).mappings().one_or_none()
        if row is None:
            raise NotFoundError(f"finding {finding_id}")
        return self._to_record(row)

    def find_by_fingerprint(
        self, repository_id: UUID, fingerprint_algo: str | None, fingerprint: str
    ) -> Finding | None:
        c = self.table.c
        conditions = [c.repository_id == repository_id, c.fingerprint == fingerprint]
        if fingerprint_algo is not None:
            conditions.append(c.fingerprint_algo == fingerprint_algo)
        stmt = self._select().where(*conditions).limit(2)
        rows = self._execute(f"find {fingerprint_algo}:{fingerprint}", stmt).mappings().all()
        if len(rows) > 1:
            raise ConflictError(
                f"ambiguous fingerprint {fingerprint!r} for repository {repository_id}; "
                "specify fingerprint_algo"
            )
        return None if not rows else self._to_record(rows[0])

    def list_for_repository(self, repository_id: UUID) -> list[Finding]:
        return self._many(f"list for {repository_id}", self.table.c.repository_id == repository_id)

    def list_for_repositories(self, repository_ids: Collection[UUID]) -> list[Finding]:
        return self._many_in("list for repositories", self.table.c.repository_id, repository_ids)

    def census_for_repositories(
        self, repository_ids: Collection[UUID]
    ) -> list[tuple[UUID, UUID, str | None, str, datetime, UUID | None]]:
        """(id, repository_id, kind, title, created_at, advisory_id) per finding, newest first
        in bounded batches: the census counts states, severities and labels without a model
        per row, in the order the views' own fold counts."""
        c = self.table.c
        found: list[tuple[UUID, UUID, str | None, str, datetime, UUID | None]] = []
        for batch in self._batches(repository_ids):
            stmt = (
                sa.select(c.id, c.repository_id, c.kind, c.title, c.created_at, c.advisory_id)
                .where(c.repository_id.in_(batch))
                .order_by(c.created_at.desc(), c.id.desc())
            )
            rows = self._execute(f"census for {len(batch)} repositories", stmt)
            found.extend((row[0], row[1], row[2], row[3], row[4], row[5]) for row in rows)
        return found

    def census_counts_for_repositories(
        self, repository_ids: Collection[UUID]
    ) -> list[tuple[UUID, int]]:
        """How many findings each repository holds, one narrow count row per repository:
        what bounds a census batch by findings, never by repository count alone."""
        c = self.table.c
        found: list[tuple[UUID, int]] = []
        for batch in self._batches(repository_ids):
            stmt = (
                sa.select(c.repository_id, sa.func.count())
                .where(c.repository_id.in_(batch))
                .group_by(c.repository_id)
            )
            rows = self._execute(f"census counts for {len(batch)} repositories", stmt)
            found.extend((row[0], row[1]) for row in rows)
        return found

    def page_for_repositories(
        self,
        repository_ids: Collection[UUID],
        limit: int,
        after: tuple[datetime, UUID] | None = None,
    ) -> list[Finding]:
        """The repositories' findings newest first, keyset-paged across the whole set: one
        indexed query over a page's worth of repositories (the `repository_ids` batch shape
        `OrderFilter` set), not one walk per repository. An empty set pages over nothing."""
        wanted = list(dict.fromkeys(repository_ids))
        return self._page(
            f"page for {len(wanted)} repositories",
            self.table.c.repository_id.in_(wanted),
            limit=limit,
            after=after,
        )

    def window_ids_for_repositories(
        self,
        repository_ids: Collection[UUID] | None,
        column: FindingSort,
        direction: SortDirection,
        limit: int,
        *,
        states: Sequence[str] | None = None,
        severities: Sequence[str] | None = None,
    ) -> list[UUID]:
        current = sa.table(
            self.table.name,
            sa.column("id", self.table.c.id.type),
            sa.column("repository_id", self.table.c.repository_id.type),
            sa.column("current_state", sa.Text),
            sa.column("current_severity", sa.Text),
            sa.column("current_cvss_score", sa.Numeric),
            schema=self.table.schema,
        )
        c = current.c
        where: list[sa.ColumnElement[bool]] = []
        if repository_ids is not None:
            where.append(c.repository_id.in_(list(dict.fromkeys(repository_ids))))
        if states is not None:
            where.append(c.current_state.in_(list(states)))
        if severities is not None:
            where.append(c.current_severity.in_(list(severities)))
        rank = sa.case(
            *(
                (c.current_severity == severity.value, index)
                for index, severity in enumerate(Severity)
            ),
            else_=len(Severity),
        )
        score = sa.func.coalesce(c.current_cvss_score, 0)
        descending = direction == SortDirection.DESC
        order: tuple[sa.ColumnElement[Any], ...]
        if column == FindingSort.SEVERITY:
            order = (
                rank.desc() if descending else rank.asc(),
                score.asc() if descending else score.desc(),
            )
        else:
            order = (
                c.current_cvss_score.desc().nulls_last()
                if descending
                else c.current_cvss_score.asc().nulls_last(),
            )
        stmt = sa.select(c.id).where(*where).order_by(*order, c.id.asc()).limit(limit)
        scope = "the estate" if repository_ids is None else f"{len(repository_ids)} repositories"
        rows = self._execute(f"window ids for {scope}", stmt).scalars()
        return [UUID(str(row)) for row in rows]

    def list_for_advisory(self, advisory_id: UUID) -> list[Finding]:
        return self._many(
            f"list for advisory {advisory_id}", self.table.c.advisory_id == advisory_id
        )

    def list_by_ids(
        self, finding_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Finding]:
        return self._many_in("list by id", self.table.c.id, finding_ids, read_budget=read_budget)

    def linked_advisory_ids(self) -> list[UUID]:
        c = self.table.c
        stmt = sa.select(c.advisory_id).where(c.advisory_id.is_not(None)).distinct()
        return sorted(UUID(str(r)) for r in self._execute("linked advisories", stmt).scalars())
