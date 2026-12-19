from __future__ import annotations

from collections.abc import Collection, Mapping
from datetime import datetime, timedelta
from heapq import merge
from itertools import islice
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.errors import NotFoundError
from traust_core.v1.models.assessment import Assessment, AssessmentKind, CensusAssessment
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    text_column,
    timestamp_column,
    uuid_column,
)

ASSESSMENT = TableSpec(
    TRAUST,
    "assessment",
    lambda: (
        uuid_column("repository_ref_id"),
        uuid_column("image_id", nullable=True),
        uuid_column("baseline_assessment_id", nullable=True),
        uuid_column("run_order_id", nullable=True),
        text_column("kind"),
        text_column("status"),
        text_column("assessor"),
        text_column("assessor_version"),
        timestamp_column("occurred_at"),
        text_column("target_purl", nullable=True),
    ),
    append_only=True,
)


def _oldest(a: Assessment) -> tuple[datetime, datetime, UUID | None]:
    """`_many`'s (occurred_at, created_at, id) order, the key a batched merge keeps."""
    return (a.occurred_at, a.created_at, a.id)


def _newest(a: Assessment) -> tuple[datetime, UUID | None]:
    """`_page`'s (occurred_at, id) order, the key a batched merge keeps."""
    return (a.occurred_at, a.id)


class AssessmentRepository(RecordRepository[Assessment], Protocol):
    def get_for_update(self, assessment_id: UUID) -> Assessment: ...
    def lock_for_admission(self, assessment_id: UUID) -> None:
        """Admit findings into this assessment, one admission at a time, until the transaction
        ends; a reader holding it off (`hold_admissions`) is waited for (PostgreSQL; SQLite's
        write intent keeps every other writer out already)."""
        ...

    def hold_admissions(self, assessment_id: UUID) -> None:
        """Hold off any admission into this assessment until the transaction ends."""
        ...

    def find_at(self, assessment_id: UUID, occurred_at: datetime) -> Assessment | None: ...
    def list_at(self, timestamps: Mapping[UUID, datetime]) -> list[Assessment]: ...
    def find_scan(
        self, repository_ref_id: UUID, assessor: str, occurred_at: datetime
    ) -> Assessment | None: ...
    def latest(
        self,
        repository_ref_id: UUID,
        kind: str,
        status: str | None = None,
        *,
        as_of: datetime | None = None,
        target_purl: str | None = None,
    ) -> Assessment | None: ...
    def latest_for_refs(
        self,
        repository_ref_ids: Collection[UUID],
        kind: str | Collection[str],
        status: str | Collection[str],
        *,
        target_purl: str | None = None,
    ) -> Assessment | None: ...
    def latest_per_ref(
        self,
        repository_ref_ids: Collection[UUID],
        kinds: Collection[str],
        status: str,
        as_of: datetime | None = None,
    ) -> list[Assessment]: ...
    def latest_per_ref_and_kind(
        self,
        repository_ref_ids: Collection[UUID],
        kinds: Collection[str] | None = None,
        status: str | None = None,
        until: datetime | None = None,
    ) -> list[Assessment]: ...
    def counts_for_refs(
        self,
        repository_ref_ids: Collection[UUID],
        kinds: Collection[str] | None = None,
        status: str | None = None,
        until: datetime | None = None,
    ) -> list[tuple[UUID, str, int]]: ...
    def list_for_ref(self, repository_ref_id: UUID) -> list[Assessment]: ...
    def list_for_refs(
        self,
        repository_ref_ids: Collection[UUID],
        kind: str | None = None,
        *,
        assessor_version: str | None = None,
        until: datetime | None = None,
        read_budget: RecordBudget | None = None,
    ) -> list[Assessment]: ...
    def list_for_run_order(self, run_order_id: UUID) -> list[Assessment]: ...
    def newest_lead(self, kinds: Collection[AssessmentKind]) -> timedelta | None:
        """How far the newest assessment of `kinds` dated within the last minute is ahead of the
        database clock; None when there is none (any older one the clock has passed)."""
        ...

    def any_since(self, at: datetime, kinds: Collection[AssessmentKind]) -> bool:
        """Whether an assessment of `kinds` is dated at or after `at`."""
        ...

    def list_by_ids(
        self, assessment_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Assessment]: ...
    def census_by_ids(self, assessment_ids: Collection[UUID]) -> list[CensusAssessment]:
        """(id, repository_ref_id, baseline_assessment_id) per assessment, in bounded
        batches: the census folds decision lines without a model per assessment."""
        ...

    def search(
        self,
        *,
        repository_ref_id: UUID | None = None,
        repository_ref_ids: Collection[UUID] | None = None,
        kind: str | None = None,
        status: str | None = None,
        target_purl: str | None = None,
        assessor_version: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int,
        after: tuple[datetime, UUID] | None = None,
    ) -> list[Assessment]: ...
    def feed_after(self, after: tuple[datetime, UUID] | None, limit: int) -> list[Assessment]:
        """Assessments recorded after `(created_at, id)`, oldest first."""
        ...


class SqlAssessmentRepository(SqlAppendOnlyRepository[Assessment]):
    spec = ASSESSMENT
    record = Assessment

    def get_for_update(self, assessment_id: UUID) -> Assessment:
        stmt = self._select().where(self.table.c.id == assessment_id).with_for_update()
        row = self._execute(f"lock assessment {assessment_id}", stmt).mappings().one_or_none()
        if row is None:
            raise NotFoundError(f"assessment {assessment_id}")
        return self._to_record(row)

    def lock_for_admission(self, assessment_id: UUID) -> None:
        # NO KEY UPDATE: a row referencing the assessment never waits on it
        self._lock(assessment_id, self._ids(assessment_id).with_for_update(key_share=True))

    def hold_admissions(self, assessment_id: UUID) -> None:
        self._lock(assessment_id, self._ids(assessment_id).with_for_update(read=True))

    def _ids(self, assessment_id: UUID) -> sa.Select[tuple[UUID]]:
        return sa.select(self.table.c.id).where(self.table.c.id == assessment_id)

    def _lock(self, assessment_id: UUID, stmt: sa.Select[tuple[UUID]]) -> None:
        if self._execute(f"lock assessment {assessment_id}", stmt).one_or_none() is None:
            raise NotFoundError(f"assessment {assessment_id}")

    def find_at(self, assessment_id: UUID, occurred_at: datetime) -> Assessment | None:
        c = self.table.c
        stmt = self._select().where(c.id == assessment_id, c.occurred_at == occurred_at)
        row = self._execute(f"find {assessment_id} at {occurred_at}", stmt).mappings().first()
        return None if row is None else self._to_record(row)

    def list_at(self, timestamps: Mapping[UUID, datetime]) -> list[Assessment]:
        if not timestamps:
            return []
        c = self.table.c
        return self._many(
            f"{len(timestamps)} by id and timestamp",
            sa.tuple_(c.id, c.occurred_at).in_(list(timestamps.items())),
        )

    def find_scan(
        self, repository_ref_id: UUID, assessor: str, occurred_at: datetime
    ) -> Assessment | None:
        c = self.table.c
        stmt = (
            self._select()
            .where(
                c.repository_ref_id == repository_ref_id,
                c.kind == "scanner",
                c.assessor == assessor,
                c.occurred_at == occurred_at,
            )
            .order_by(c.created_at, c.id)
            .limit(1)
        )
        row = self._execute(f"find scan for {repository_ref_id}", stmt).mappings().first()
        return None if row is None else self._to_record(row)

    def latest(
        self,
        repository_ref_id: UUID,
        kind: str,
        status: str | None = None,
        *,
        as_of: datetime | None = None,
        target_purl: str | None = None,
    ) -> Assessment | None:
        c = self.table.c
        scope = c.target_purl.is_(None) if target_purl is None else c.target_purl == target_purl
        conditions = [c.repository_ref_id == repository_ref_id, c.kind == kind, scope]
        if status is not None:
            conditions.append(c.status == status)
        if as_of is not None:
            conditions.append(c.occurred_at <= as_of)
        stmt = (
            self._select()
            .where(*conditions)
            .order_by(c.occurred_at.desc(), c.created_at.desc(), c.id.desc())
            .limit(1)
        )
        row = self._execute(f"latest {kind} for {repository_ref_id}", stmt).mappings().first()
        return None if row is None else self._to_record(row)

    def latest_for_refs(
        self,
        repository_ref_ids: Collection[UUID],
        kind: str | Collection[str],
        status: str | Collection[str],
        *,
        target_purl: str | None = None,
    ) -> Assessment | None:
        if not repository_ref_ids:
            return None
        c = self.table.c
        scope = c.target_purl.is_(None) if target_purl is None else c.target_purl == target_purl
        stmt = (
            self._select()
            .where(
                c.repository_ref_id.in_(list(repository_ref_ids)),
                c.kind.in_([kind] if isinstance(kind, str) else kind),
                c.status.in_([status] if isinstance(status, str) else status),
                scope,
            )
            .order_by(c.occurred_at.desc(), c.created_at.desc(), c.id.desc())
            .limit(1)
        )
        op = f"latest {kind} of {len(repository_ref_ids)} refs"
        row = self._execute(op, stmt).mappings().first()
        return None if row is None else self._to_record(row)

    def latest_per_ref(
        self,
        repository_ref_ids: Collection[UUID],
        kinds: Collection[str],
        status: str,
        as_of: datetime | None = None,
    ) -> list[Assessment]:
        """Each ref's latest assessment of any of `kinds` with `status`, in bounded batches;
        those after `as_of` are left out."""
        c = self.table.c
        newest = (c.occurred_at.desc(), c.created_at.desc(), c.id.desc())
        rank = sa.func.row_number().over(partition_by=c.repository_ref_id, order_by=newest)
        found: list[Assessment] = []
        for batch in self._batches(repository_ref_ids):
            ranked = (
                self._select()
                .add_columns(rank.label("rank"))
                .where(
                    c.repository_ref_id.in_(batch),
                    c.kind.in_(list(kinds)),
                    c.status == status,
                    c.target_purl.is_(None),
                    *([] if as_of is None else [c.occurred_at <= as_of]),
                )
                .subquery()
            )
            stmt = sa.select(*(ranked.c[col.name] for col in c)).where(ranked.c.rank == 1)
            rows = self._execute(f"latest per ref of {len(batch)} refs", stmt).mappings()
            found.extend(self._to_record(row) for row in rows)
        return found

    def latest_per_ref_and_kind(
        self,
        repository_ref_ids: Collection[UUID],
        kinds: Collection[str] | None = None,
        status: str | None = None,
        until: datetime | None = None,
    ) -> list[Assessment]:
        """Each (ref, kind)'s latest assessment under the filters, in bounded batches: the
        newest one a census counts, never the assessments below it."""
        c = self.table.c
        newest = (c.occurred_at.desc(), c.created_at.desc(), c.id.desc())
        rank = sa.func.row_number().over(
            partition_by=(c.repository_ref_id, c.kind), order_by=newest
        )
        found: list[Assessment] = []
        for batch in self._batches(repository_ref_ids):
            ranked = (
                self._select()
                .add_columns(rank.label("rank"))
                .where(*self._census_conditions(batch, kinds, status, until))
                .subquery()
            )
            stmt = sa.select(*(ranked.c[col.name] for col in c)).where(ranked.c.rank == 1)
            rows = self._execute(f"latest per ref and kind of {len(batch)} refs", stmt).mappings()
            found.extend(self._to_record(row) for row in rows)
        return found

    def counts_for_refs(
        self,
        repository_ref_ids: Collection[UUID],
        kinds: Collection[str] | None = None,
        status: str | None = None,
        until: datetime | None = None,
    ) -> list[tuple[UUID, str, int]]:
        """How many assessments each (ref, kind) holds under the filters, in bounded batches:
        census counts as narrow rows, never the assessments themselves."""
        c = self.table.c
        found: list[tuple[UUID, str, int]] = []
        for batch in self._batches(repository_ref_ids):
            stmt = (
                sa.select(c.repository_ref_id, c.kind, sa.func.count().label("runs"))
                .where(*self._census_conditions(batch, kinds, status, until))
                .group_by(c.repository_ref_id, c.kind)
            )
            rows = self._execute(f"counts for {len(batch)} refs", stmt)
            found.extend((row[0], row[1], row[2]) for row in rows)
        return found

    def _census_conditions(
        self,
        batch: Collection[UUID],
        kinds: Collection[str] | None,
        status: str | None,
        until: datetime | None,
    ) -> list[sa.ColumnElement[bool]]:
        c = self.table.c
        conditions: list[sa.ColumnElement[bool]] = [
            c.repository_ref_id.in_(list(batch)),
            c.target_purl.is_(None),
        ]
        if kinds is not None:
            conditions.append(c.kind.in_(list(kinds)))
        if status is not None:
            conditions.append(c.status == status)
        if until is not None:
            conditions.append(c.occurred_at <= until)
        return conditions

    def list_for_ref(self, repository_ref_id: UUID) -> list[Assessment]:
        c = self.table.c
        return self._many(
            f"list for {repository_ref_id}",
            c.repository_ref_id == repository_ref_id,
            order_by=(c.occurred_at,),
        )

    def newest_lead(self, kinds: Collection[AssessmentKind]) -> timedelta | None:
        return self._newest_lead(
            "newest assessment lead", self.table.c.kind.in_(list(kinds)), recent=True
        )

    def any_since(self, at: datetime, kinds: Collection[AssessmentKind]) -> bool:
        return self._any_since("assessment since", at, self.table.c.kind.in_(list(kinds)))

    def list_for_run_order(self, run_order_id: UUID) -> list[Assessment]:
        return self._many(
            f"list for order {run_order_id}", self.table.c.run_order_id == run_order_id
        )

    def list_by_ids(
        self, assessment_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Assessment]:
        # batched: a whole scope's occurrences and decisions can reference more assessments
        # than one statement can bind
        return self._many_in("list by id", self.table.c.id, assessment_ids, read_budget=read_budget)

    def census_by_ids(self, assessment_ids: Collection[UUID]) -> list[CensusAssessment]:
        """(id, repository_ref_id, baseline_assessment_id) per assessment, in bounded
        batches: the census folds decision lines without a model per assessment."""
        c = self.table.c
        columns = (c.id, c.repository_ref_id, c.baseline_assessment_id)
        found: list[CensusAssessment] = []
        for batch in self._batches(assessment_ids):
            stmt = sa.select(*columns).where(c.id.in_(batch))
            rows = self._execute(f"census {len(assessment_ids)} by id", stmt)
            found.extend(CensusAssessment(*row) for row in rows)
        return found

    def search(
        self,
        *,
        repository_ref_id: UUID | None = None,
        repository_ref_ids: Collection[UUID] | None = None,
        kind: str | None = None,
        status: str | None = None,
        target_purl: str | None = None,
        assessor_version: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int,
        after: tuple[datetime, UUID] | None = None,
    ) -> list[Assessment]:
        """Newest first by occurred_at; `since` inclusive, `until` exclusive. One
        ref (`repository_ref_id`) or a set of them (`repository_ref_ids` — the batched
        shape, one query per bind-limit batch merged back into one page, so a whole
        scope's refs cannot exceed the bind limit); an empty set matches nothing."""
        c = self.table.c
        conditions = []
        if since is not None:
            conditions.append(c.occurred_at >= since)
        if until is not None:
            conditions.append(c.occurred_at < until)
        if repository_ref_id is not None:
            conditions.append(c.repository_ref_id == repository_ref_id)
        if kind is not None:
            conditions.append(c.kind == kind)
        if status is not None:
            conditions.append(c.status == status)
        if target_purl is not None:
            conditions.append(c.target_purl == target_purl)
        if assessor_version is not None:
            conditions.append(c.assessor_version == assessor_version)
        if repository_ref_ids is None:
            return self._page("search", *conditions, limit=limit, after=after, at="occurred_at")
        refs = list(repository_ref_ids)
        if not refs:
            return []
        # Each batch's own top `limit` after the cursor contains the merged page's rows.
        pages = (
            self._page(
                f"search {len(batch)} refs",
                *conditions,
                c.repository_ref_id.in_(batch),
                limit=limit,
                after=after,
                at="occurred_at",
            )
            for batch in self._batches(refs)
        )
        return list(islice(merge(*pages, key=_newest, reverse=True), limit))

    def feed_after(self, after: tuple[datetime, UUID] | None, limit: int) -> list[Assessment]:
        return self._page("feed", limit=limit, after=after, oldest_first=True)

    def list_for_refs(
        self,
        repository_ref_ids: Collection[UUID],
        kind: str | None = None,
        *,
        assessor_version: str | None = None,
        until: datetime | None = None,
        read_budget: RecordBudget | None = None,
    ) -> list[Assessment]:
        """The refs' assessments (of `kind`, those after `until` left out), oldest first,
        read in bind-limit batches so a whole scope's refs cannot exceed the bind limit."""
        c = self.table.c
        conditions = []
        if kind is not None:
            conditions.append(c.kind == kind)
        if assessor_version is not None:
            conditions.append(c.assessor_version == assessor_version)
        if until is not None:
            conditions.append(c.occurred_at <= until)
        batches = (
            self._many(
                f"list {kind or 'all'} for {len(batch)} refs",
                c.repository_ref_id.in_(batch),
                *conditions,
                order_by=(c.occurred_at,),
                read_budget=read_budget,
            )
            for batch in self._batches(repository_ref_ids)
        )
        return list(merge(*batches, key=_oldest))
