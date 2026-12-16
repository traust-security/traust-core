from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from datetime import datetime
from heapq import merge
from itertools import islice
from typing import NamedTuple, Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.errors import NotFoundError
from traust_core.v1.models.assessment import (
    ASSESSMENT_DEGRADED,
    Assessment,
    AssessmentKind,
    CensusAssessment,
)
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.findings import AdvisoryMatch
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableFactory,
    TableSpec,
    text_column,
    timestamp_column,
    uuid_column,
)
from traust_core.v1.repositories.traust.assessments.occurrence import OCCURRENCE
from traust_core.v1.repositories.traust.dependencies.advisory import ADVISORY
from traust_core.v1.repositories.traust.findings.finding import FINDING
from traust_core.v1.repositories.traust.inventory.repository_ref import REPOSITORY_REF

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
        uuid_column("advisory_id", nullable=True),
    ),
    append_only=True,
)


def _oldest(a: Assessment) -> tuple[datetime, datetime, UUID | None]:
    """`_many`'s (occurred_at, created_at, id) order, the key a batched merge keeps."""
    return (a.occurred_at, a.created_at, a.id)


def _newest(a: Assessment) -> tuple[datetime, UUID | None]:
    """`_page`'s (occurred_at, id) order, the key a batched merge keeps."""
    return (a.occurred_at, a.id)


class ImpactSummaryRow(NamedTuple):
    """One advisory's standing counts straight from the rows (a `record_scope` shape): the
    worst verdict of the newest run per (advisory, commit), bucketed four ways — positives
    from `finding.advisory_match`, undetermined from `assessment.status`, clean derived."""

    identifier: str
    commits: int
    affected: int
    likely_affected: int
    undetermined: int
    not_affected: int


class AssessmentRepository(RecordRepository[Assessment], Protocol):
    def get_for_update(self, assessment_id: UUID) -> Assessment: ...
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
    def list_by_ids(
        self, assessment_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Assessment]: ...
    def census_by_ids(self, assessment_ids: Collection[UUID]) -> list[CensusAssessment]:
        """(id, repository_ref_id, baseline_assessment_id) per assessment, in bounded
        batches: the census folds decision lines without a model per assessment."""
        ...

    def impact_summary(
        self,
        *,
        advisory_id: UUID | None = None,
        repository_ids: Sequence[UUID] | None = None,
        as_of: datetime | None = None,
    ) -> list[ImpactSummaryRow]:
        """The advisory rollup without opening a document: the newest `record_scope` run per
        (advisory, commit), its members' worst verdict counted per advisory. Reads rows the
        write path guarantees complete; `repository_ids` `()` counts nothing, None the fleet."""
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

    def impact_summary(
        self,
        *,
        advisory_id: UUID | None = None,
        repository_ids: Sequence[UUID] | None = None,
        as_of: datetime | None = None,
    ) -> list[ImpactSummaryRow]:
        """The advisory rollup as one indexed query: `run` takes the newest preparation
        per (advisory, commit) — `record_scope` stamps a run's rows with one time — `member`
        ranks each member of that run (findings first, then status, clean derived), and the
        commit counts at its worst member. Nothing here parses a document."""
        tables = TableFactory.for_bind(self._connection)
        a = self.table.c
        occurrence_t = tables.table(OCCURRENCE)
        finding_t = tables.table(FINDING)
        ref_t = tables.table(REPOSITORY_REF)
        advisory_t = tables.table(ADVISORY)
        occurrence = occurrence_t.c
        finding = finding_t.c
        ref = ref_t.c
        advisory = advisory_t.c
        where = [a.kind == AssessmentKind.IMPACT.value, a.advisory_id.is_not(None)]
        if advisory_id is not None:
            where.append(a.advisory_id == advisory_id)
        if as_of is not None:
            where.append(a.occurred_at <= as_of)
        if repository_ids is not None:
            where.append(ref.repository_id.in_(tuple(repository_ids)))
        run = (
            sa.select(
                a.advisory_id,
                a.repository_ref_id,
                sa.func.max(a.occurred_at).label("prepared_at"),
            )
            .select_from(self.table)
            .join(ref_t, ref.id == a.repository_ref_id)
            .where(*where)
            .group_by(a.advisory_id, a.repository_ref_id)
            .cte("run")
        )
        rank = sa.case(
            (finding.advisory_match == AdvisoryMatch.CONFIRMED.value, 4),
            (finding.advisory_match == AdvisoryMatch.PROBABLE.value, 3),
            (a.status == ASSESSMENT_DEGRADED, 2),
            else_=1,
        ).label("rank")
        member = (
            sa.select(a.advisory_id, a.repository_ref_id, rank)
            .select_from(self.table)
            .join(
                run,
                sa.and_(
                    a.kind == AssessmentKind.IMPACT.value,
                    a.advisory_id == run.c.advisory_id,
                    a.repository_ref_id == run.c.repository_ref_id,
                    a.occurred_at == run.c.prepared_at,
                ),
            )
            .outerjoin(occurrence_t, occurrence.assessment_id == a.id)
            .outerjoin(
                finding_t,
                sa.and_(
                    finding.id == occurrence.finding_id,
                    finding.advisory_id == a.advisory_id,
                ),
            )
            .cte("member")
        )
        verdict = (
            sa.select(
                member.c.advisory_id,
                member.c.repository_ref_id,
                sa.func.max(member.c.rank).label("rank"),
            )
            .group_by(member.c.advisory_id, member.c.repository_ref_id)
            .cte("commit_verdict")
        )
        cve_alias = tables.table(ADVISORY).alias("cve_alias")
        # the row's name is the advisory's CVE alias when it has one, else the canonical
        # identifier — the same rule as AdvisoryRecord.display_id, so the list matches the
        # drill-down answer that already shows the CVE. An advisory with several CVEs
        # (a GHSA folding two) shows the first one, deterministically.
        key = sa.func.coalesce(sa.func.min(cve_alias.c.identifier), advisory.identifier).label(
            "identifier"
        )
        stmt = (
            sa.select(
                key,
                sa.func.count().label("commits"),
                sa.func.sum(sa.case((verdict.c.rank == 4, 1), else_=0)).label("affected"),
                sa.func.sum(sa.case((verdict.c.rank == 3, 1), else_=0)).label("likely_affected"),
                sa.func.sum(sa.case((verdict.c.rank == 2, 1), else_=0)).label("undetermined"),
                sa.func.sum(sa.case((verdict.c.rank == 1, 1), else_=0)).label("not_affected"),
            )
            .select_from(verdict)
            .join(advisory_t, advisory.id == verdict.c.advisory_id)
            .outerjoin(
                cve_alias,
                sa.and_(
                    cve_alias.c.alias_of_id == advisory.id,
                    cve_alias.c.identifier.like("CVE-%"),
                ),
            )
            .group_by(advisory.id, advisory.identifier)
        )
        rows = self._execute("impact summary", stmt).all()
        return [ImpactSummaryRow(*row) for row in rows]
