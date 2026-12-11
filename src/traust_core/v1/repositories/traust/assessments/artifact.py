from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from time import sleep
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.errors import RepositoryError
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    text_column,
    uuid_column,
)

ARTIFACT = TableSpec(
    TRAUST,
    "artifact",
    lambda: (
        uuid_column("assessment_id", nullable=True),
        uuid_column("run_order_id", nullable=True),
        text_column("digest"),
        text_column("kind"),
        text_column("uri"),
        text_column("role", nullable=True),
    ),
    append_only=True,
)


class ArtifactRepository(RecordRepository[Artifact], Protocol):
    def get_or_add(self, record: Artifact) -> Artifact: ...
    def get_or_add_with_status(self, record: Artifact) -> tuple[Artifact, bool]: ...
    def list_by_ids(self, artifact_ids: Collection[UUID]) -> list[Artifact]: ...
    def lock_imported(self, kind: str) -> None:
        """Serialize this schema stream, including its first publication; needs uow.write()."""
        ...

    def find(self, assessment_id: UUID | None, digest: str) -> Artifact | None:
        """By (assessment, digest); assessment None = an imported artifact."""
        ...

    def latest_imported(self, kind: str, as_of: datetime | None = None) -> Artifact | None:
        """The newest imported document of a kind, or the newest published by `as_of`."""
        ...

    def list_imported(self, kind: str, *, limit: int) -> list[Artifact]:
        """Imported documents of a kind, newest first."""
        ...

    def list_imported_before(
        self, kind: str, before: datetime, *, limit: int, after: tuple[datetime, UUID] | None = None
    ) -> list[Artifact]:
        """Imported documents of a kind published before `before`, oldest first (retention's
        candidates, keyset-paged by `(created_at, id)`)."""
        ...

    def uris_kept(self, kind: str, since: datetime) -> set[str]:
        """The `uri`s of a kind's rows that retention would not remove: every assessment-held
        row (never pruned) and every row published at or after `since`."""
        ...

    def names(self) -> set[str]:
        """Every row's `uri` and `digest`: the bytes some row names, by key or by content (a
        row may locate them absolutely); one read of the whole table."""
        ...

    def names_among(self, names: Collection[str]) -> set[str]:
        """Those of `names` some row's `uri` or `digest` is."""
        ...

    def oldest_id(self) -> UUID | None:
        """The first row ever written: the catalog's fingerprint (the table is append-only)."""
        ...

    def lock_bytes(self, *, exclusive: bool) -> None:
        """Writers of new rows hold it shared, the orphan pass exclusive, until the transaction
        ends; on SQLite the caller's write intent is the lock (needs uow.write())."""
        ...

    def list_for_assessment(
        self,
        assessment_id: UUID,
        *,
        kind: str | None = None,
        read_budget: RecordBudget | None = None,
    ) -> list[Artifact]: ...
    def list_for_assessments(
        self, assessment_ids: Collection[UUID], kinds: Collection[str] | None
    ) -> list[Artifact]: ...
    def latest_for_assessment(self, assessment_id: UUID, kind: str) -> Artifact | None:
        """The assessment's newest document of a kind; None when it holds none."""
        ...


class SqlArtifactRepository(SqlAppendOnlyRepository[Artifact]):
    spec = ARTIFACT
    record = Artifact

    def list_by_ids(self, artifact_ids: Collection[UUID]) -> list[Artifact]:
        return self._many(f"list {len(artifact_ids)} artifacts", self.table.c.id.in_(artifact_ids))

    def get_or_add(self, record: Artifact) -> Artifact:
        return self.get_or_add_with_status(record)[0]

    def get_or_add_with_status(self, record: Artifact) -> tuple[Artifact, bool]:
        if record.assessment_id is not None:
            return self._get_or_add_with_status(
                record,
                ["assessment_id", "digest"],
                lambda: self.find(record.assessment_id, record.digest),
            )
        c = self.table.c
        values = self._values(record)
        now = c.created_at.server_default.arg
        tied = sa.exists().where(
            c.assessment_id.is_(None), c.kind == record.kind, c.created_at >= now
        )
        stmt = (
            self._insert()(self.table)
            .from_select(
                list(values),
                sa.select(
                    *(sa.literal(value, type_=c[name].type) for name, value in values.items())
                ).where(~tied),
                include_defaults=False,
            )
            .on_conflict_do_nothing(
                index_elements=["digest"], index_where=c.assessment_id.is_(None)
            )
            .returning(*c)
        )
        # Check the default's time in the INSERT itself, not in an earlier statement.
        for attempt in range(10):
            row = self._execute("get or add imported artifact", stmt).mappings().first()
            if row is not None:
                return self._to_record(row), True
            if (existing := self.find(None, record.digest)) is not None:
                return existing, False
            if attempt < 9:
                sleep(0.001)
        raise RepositoryError(
            f"cannot publish imported artifact {record.kind} ({record.digest}): "
            "database time did not advance past its latest publication"
        )

    def find(self, assessment_id: UUID | None, digest: str) -> Artifact | None:
        c = self.table.c
        produced = (
            c.assessment_id.is_(None)
            if assessment_id is None
            else (c.assessment_id == assessment_id)
        )
        return self._one(f"find {digest}", produced, c.digest == digest)

    def lock_imported(self, kind: str) -> None:
        if self._connection.dialect.name == "postgresql":
            lock = sa.func.pg_advisory_xact_lock(
                sa.func.hashtext("traust.artifact"), sa.func.hashtext(kind)
            )
            self._execute(f"lock imported {kind}", sa.select(lock))

    def latest_imported(self, kind: str, as_of: datetime | None = None) -> Artifact | None:
        c = self.table.c
        bound = () if as_of is None else (c.created_at <= as_of,)
        stmt = (
            self._select()
            .where(c.assessment_id.is_(None), c.kind == kind, *bound)
            .order_by(c.created_at.desc(), c.id.desc())
            .limit(1)
        )
        row = self._execute(f"latest imported {kind}", stmt).mappings().first()
        return None if row is None else self._to_record(row)

    def list_imported(self, kind: str, *, limit: int) -> list[Artifact]:
        c = self.table.c
        stmt = (
            self._select()
            .where(c.assessment_id.is_(None), c.kind == kind)
            .order_by(c.created_at.desc(), c.id.desc())
            .limit(limit)
        )
        rows = self._execute(f"list imported {kind}", stmt).mappings()
        return [self._to_record(r) for r in rows]

    def list_imported_before(
        self, kind: str, before: datetime, *, limit: int, after: tuple[datetime, UUID] | None = None
    ) -> list[Artifact]:
        c = self.table.c
        return self._page(
            f"list imported {kind} before {before}",
            c.assessment_id.is_(None),
            c.kind == kind,
            c.created_at < before,
            limit=limit,
            after=after,
            oldest_first=True,
        )

    def uris_kept(self, kind: str, since: datetime) -> set[str]:
        c = self.table.c
        kept = sa.or_(c.assessment_id.is_not(None), c.created_at >= since)
        # No DISTINCT: the caller builds a set, and the sort it forces costs seconds at volume.
        stmt = sa.select(c.uri).where(c.kind == kind, kept)
        return set(self._execute(f"uris kept for {kind}", stmt).scalars())

    def names(self) -> set[str]:
        # No DISTINCT, as for uris_kept: the caller builds a set.
        rows = self._execute("every name", sa.select(self.table.c.uri, self.table.c.digest))
        return {name for row in rows for name in row}

    def names_among(self, names: Collection[str]) -> set[str]:
        if not names:
            return set()
        c = self.table.c
        stmt = sa.select(c.uri, c.digest).where(sa.or_(c.uri.in_(names), c.digest.in_(names)))
        rows = self._execute(f"names among {len(names)}", stmt)
        return {name for row in rows for name in row} & set(names)

    def oldest_id(self) -> UUID | None:
        c = self.table.c
        stmt = sa.select(c.id).order_by(c.created_at, c.id).limit(1)
        return self._execute("oldest artifact", stmt).scalar_one_or_none()

    def lock_bytes(self, *, exclusive: bool) -> None:
        if self._connection.dialect.name == "postgresql":
            take = (
                sa.func.pg_advisory_xact_lock if exclusive else sa.func.pg_advisory_xact_lock_shared
            )
            lock = take(sa.func.hashtext("traust.artifact.bytes"), 0)
            self._execute("lock artifact bytes", sa.select(lock))

    def latest_for_assessment(self, assessment_id: UUID, kind: str) -> Artifact | None:
        """The assessment's newest document of `kind`; None when it holds none."""
        c = self.table.c
        stmt = (
            self._select()
            .where(c.assessment_id == assessment_id, c.kind == kind)
            .order_by(c.created_at.desc(), c.id.desc())
            .limit(1)
        )
        row = self._execute(f"latest {kind} for {assessment_id}", stmt).mappings().first()
        return None if row is None else self._to_record(row)

    def list_for_assessment(
        self,
        assessment_id: UUID,
        *,
        kind: str | None = None,
        read_budget: RecordBudget | None = None,
    ) -> list[Artifact]:
        conditions = [self.table.c.assessment_id == assessment_id]
        if kind is not None:
            conditions.append(self.table.c.kind == kind)
        return self._many(f"list for {assessment_id}", *conditions, read_budget=read_budget)

    def list_for_assessments(
        self, assessment_ids: Collection[UUID], kinds: Collection[str] | None
    ) -> list[Artifact]:
        c = self.table.c
        conditions = [c.assessment_id.in_(assessment_ids)]
        if kinds is not None:
            conditions.append(c.kind.in_(kinds))
        return self._many(
            f"list {sorted(kinds) if kinds is not None else 'all kinds'} "
            f"for {len(assessment_ids)} assessments",
            *conditions,
        )
