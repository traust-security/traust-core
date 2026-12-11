from __future__ import annotations

from collections.abc import Collection, Mapping
from datetime import datetime
from heapq import merge
from typing import Any, Protocol
from uuid import UUID

import sqlalchemy as sa
from pydantic import TypeAdapter
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from traust_core.v1.errors import RepositoryError
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.findings import Decision, validity_spellings
from traust_core.v1.models.vocabulary import ActorKind, DecisionReason, Severity, Validity
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    text_column,
    timestamp_column,
    uuid_column,
)

DECISION = TableSpec(
    TRAUST,
    "decision",
    lambda: (
        uuid_column("finding_id"),
        uuid_column("assessment_id", nullable=True),
        uuid_column("fixed_repository_ref_id", nullable=True),
        uuid_column("repository_ref_id", nullable=True),
        uuid_column("restates_id", nullable=True),
        uuid_column("artifact_id", nullable=True),
        text_column("statement_key"),
        text_column("validity", nullable=True),
        text_column("resolution", nullable=True),
        text_column("evidence_grade", nullable=True),
        text_column("reason", nullable=True),
        text_column("severity", nullable=True),
        text_column("source_channel", nullable=True),
        text_column("actor", nullable=True),
        text_column("rationale", nullable=True),
        text_column("ticket", nullable=True),
        sa.Column("auto_accept_tier", sa.Boolean, nullable=False),
        timestamp_column("occurred_at"),
        text_column("folded_state", nullable=True),
        text_column("folded_severity", nullable=True),
        sa.Column("folded_decided", sa.Boolean, nullable=True),
        sa.Column("folded_proven", sa.Boolean, nullable=True),
        sa.Column("folded_unverified", sa.Boolean, nullable=True),
        text_column("folded_policy_version", nullable=True),
        text_column("challenged_cvss_vector", nullable=True),
        text_column("from_fingerprint_algo", nullable=True),
        text_column("from_fingerprint", nullable=True),
        text_column("to_fingerprint_algo", nullable=True),
        text_column("to_fingerprint", nullable=True),
        uuid_column("move_assessment_id", nullable=True),
    ),
    append_only=True,
)

_WRITE_SEVERITY = TypeAdapter(Severity | None)


class DecisionRepository(RecordRepository[Decision], Protocol):
    def add_statement(self, decision: Decision) -> Decision: ...

    def find_by_statement(self, finding_id: UUID, statement_key: str) -> Decision | None:
        """The idempotency key: a retried or re-spelled statement is the same decision."""
        ...

    def list_for_finding(self, finding_id: UUID) -> list[Decision]: ...
    def list_for_assessments(self, assessment_ids: Collection[UUID]) -> list[Decision]: ...
    def list_for_findings(
        self,
        finding_ids: Collection[UUID],
        until: datetime | None = None,
        *,
        read_budget: RecordBudget | None = None,
    ) -> list[Decision]:
        """Decisions on these findings, those made after `until` left out."""
        ...

    def list_since(self, since: datetime, limit: int) -> list[Decision]: ...

    def newest_person_statement(self) -> datetime | None:
        """Latest recording time of a non-machine actor statement, including legacy spellings."""
        ...

    def list_finding_ids_with_claims(self) -> list[UUID]: ...

    def list_moves(self, finding_ids: Collection[UUID]) -> list[Decision]:
        """These findings' recorded moves (a `baseline_rewrite` recording from and to), oldest
        first, in bounded batches."""
        ...

    def clock_past_moves(self) -> bool:
        """Whether the database clock has passed the newest recorded move: SQLite's is
        millisecond-grained, and either may be set back."""
        ...

    def moves_since(self) -> datetime | None:
        """When this store took contracts 0013 (its stamp): the Core that records moves and
        keys a distro package by its distribution. None for a store with no stamp."""
        ...

    def list_finding_ids_with_validity(self, validity: Validity) -> list[UUID]:
        """Findings any decision ever judged `validity`: the candidates for that folded answer."""
        ...

    def list_finding_ids_for_review(self) -> list[UUID]:
        """Findings refuted by a machine without auto-accept, or both refuted and confirmed: the
        candidates for a fold that needs a person (the fold decides)."""
        ...


class SqlDecisionRepository(SqlAppendOnlyRepository[Decision]):
    spec = DECISION
    record = Decision

    def _values(self, record: Decision) -> dict[str, Any]:
        severity = _WRITE_SEVERITY.validate_python(record.severity)
        values = super()._values(record)
        values["severity"] = severity
        # serialization-excluded on the model; insert carries them
        for column in (
            "folded_state",
            "folded_severity",
            "folded_decided",
            "folded_proven",
            "folded_unverified",
            "folded_policy_version",
        ):
            values[column] = getattr(record, column)
        return values

    def add_statement(self, decision: Decision) -> Decision:
        decision = self._to_record(decision)
        insert = postgres_insert if self._connection.dialect.name == "postgresql" else sqlite_insert
        stmt = (
            insert(self.table)
            .values(**self._values(decision))
            .on_conflict_do_nothing(
                index_elements=[self.table.c.finding_id, self.table.c.statement_key]
            )
            .returning(*self.table.c)
        )
        row = self._execute("add statement", stmt).mappings().one_or_none()
        if row is not None:
            return self._to_record(row)
        existing = self.find_by_statement(decision.finding_id, decision.statement_key)
        if existing is None:
            raise RepositoryError("decision statement conflicted without a visible original row")
        return existing

    def find_by_statement(self, finding_id: UUID, statement_key: str) -> Decision | None:
        c = self.table.c
        return self._one(
            f"find {statement_key}", c.finding_id == finding_id, c.statement_key == statement_key
        )

    def stamp_latest(self, decision_id: UUID, folded: Mapping[str, Any]) -> None:
        """The backfill's one sanctioned mutation: fill a row's NULL projection
        columns. One-time upgrade path - remove with the backfill."""
        c = self.table.c
        stmt = (
            sa.update(self.table)
            .where(c.id == decision_id, c.folded_state.is_(None))
            .values(**folded)
        )
        self._execute(f"stamp {decision_id}", stmt)

    def current_states(
        self, finding_ids: Collection[UUID]
    ) -> list[tuple[UUID, str | None, str | None, bool | None, bool | None, bool | None]]:
        c = self.table.c
        latest = (
            sa.select(
                c.finding_id,
                c.folded_state,
                c.folded_severity,
                c.folded_decided,
                c.folded_proven,
                c.folded_unverified,
                sa.func.row_number()
                .over(
                    partition_by=c.finding_id,
                    order_by=(c.created_at.desc(), c.id.desc()),
                )
                .label("rn"),
            )
            .where(c.finding_id.in_([*finding_ids]))
            .subquery()
        )
        stmt = (
            sa.select(
                latest.c.finding_id,
                latest.c.folded_state,
                latest.c.folded_severity,
                latest.c.folded_decided,
                latest.c.folded_proven,
                latest.c.folded_unverified,
            )
            .where(latest.c.rn == 1)
            .order_by(latest.c.finding_id)
        )
        rows = self._execute(f"current states of {len(finding_ids)} findings", stmt).all()
        return [tuple(row) for row in rows]

    def list_for_finding(self, finding_id: UUID) -> list[Decision]:
        c = self.table.c
        return self._many(
            f"list for {finding_id}", c.finding_id == finding_id, order_by=(c.occurred_at,)
        )

    def list_for_assessments(self, assessment_ids: Collection[UUID]) -> list[Decision]:
        """In judgement order, read in batches so a long id list stays under the bind limit."""
        rows = self._many_in(
            f"list for {len(assessment_ids)} assessments",
            self.table.c.assessment_id,
            assessment_ids,
        )
        return sorted(rows, key=lambda d: (d.occurred_at, d.created_at, d.id))  # type: ignore[arg-type]

    def list_for_findings(
        self,
        finding_ids: Collection[UUID],
        until: datetime | None = None,
        *,
        read_budget: RecordBudget | None = None,
    ) -> list[Decision]:
        """Decisions on these findings, those made after `until` left out; read in bounded
        batches so a whole scope's ids cannot exceed the bind limit."""
        c = self.table.c
        pages = (
            self._many(
                f"list for {len(finding_ids)} findings",
                c.finding_id.in_(batch),
                *([] if until is None else [c.occurred_at <= until]),
                order_by=(c.occurred_at,),
                read_budget=read_budget,
            )
            for batch in self._batches(finding_ids)
        )
        return list(merge(*pages, key=lambda d: (d.occurred_at, d.created_at, d.id)))

    def list_since(self, since: datetime, limit: int) -> list[Decision]:
        c = self.table.c
        stmt = (
            self._select()
            .where(c.occurred_at > since)
            .order_by(c.occurred_at, c.created_at)
            .limit(limit)
        )
        return [self._to_record(r) for r in self._execute(f"since {since}", stmt).mappings()]

    def newest_person_statement(self) -> datetime | None:
        # Keep the predicate literal so prepared statements can use the partial index.
        c = self.table.c
        stmt = (
            sa.select(c.created_at)
            .where(
                c.actor.is_not(None),
                sa.text("substr(actor, 1, 8) <> 'machine:'"),
            )
            .order_by(c.created_at.desc())
            .limit(1)
        )
        return self._execute("newest person statement", stmt).scalars().first()

    def list_finding_ids_with_validity(self, validity: Validity) -> list[UUID]:
        c = self.table.c
        spellings = validity_spellings(validity)
        stmt = sa.select(c.finding_id).where(c.validity.in_(spellings)).distinct()
        return list(self._execute(f"findings judged {validity}", stmt).scalars())

    def list_finding_ids_with_claims(self) -> list[UUID]:
        c = self.table.c
        stmt = (
            sa.select(c.finding_id)
            .where(c.reason == DecisionReason.BASELINE_REWRITE, c.artifact_id.is_not(None))
            .distinct()
        )
        return list(self._execute("findings with retained claims", stmt).scalars())

    def clock_past_moves(self) -> bool:
        if self._connection.dialect.name == "postgresql":
            past = (
                "SELECT coalesce(max(created_at) < clock_timestamp(), true) FROM traust.decision "
                "WHERE from_fingerprint IS NOT NULL"
            )
            return bool(self._execute("clock past moves", past).scalar())
        newest = "SELECT max(created_at) FROM decision WHERE from_fingerprint IS NOT NULL"
        latest = self._execute("newest move", newest).scalar()
        now = self._execute("now", "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')").scalar()
        return latest is None or str(latest) < str(now)

    def moves_since(self) -> datetime | None:
        postgres = self._connection.dialect.name == "postgresql"
        schema = "traust" if postgres else None
        if not sa.inspect(self._connection).has_table("db_upgrade", schema=schema):
            return None  # a store with no stamp table
        table = "traust.db_upgrade" if postgres else "db_upgrade"
        stmt = sa.text(f"SELECT applied_at FROM {table} WHERE name = :name").bindparams(
            name="0013_decision_rebaseline_move"
        )
        found = self._execute("0013 stamp", stmt).scalar()
        if found is None or isinstance(found, datetime):
            return found
        return datetime.fromisoformat(str(found).replace("Z", "+00:00"))

    def list_moves(self, finding_ids: Collection[UUID]) -> list[Decision]:
        c = self.table.c
        found: list[Decision] = []
        for batch in self._batches(finding_ids):
            stmt = (
                sa.select(self.table)
                .where(
                    c.finding_id.in_(batch),
                    c.reason == DecisionReason.BASELINE_REWRITE,
                    c.from_fingerprint.is_not(None),
                )
                .order_by(c.created_at, c.id)
            )
            found += [
                self._to_record(r) for r in self._execute("rebaseline moves", stmt).mappings()
            ]
        return sorted(found, key=lambda d: (d.created_at, str(d.id)))

    def list_finding_ids_for_review(self) -> list[UUID]:
        c = self.table.c
        # any spelling validity_spellings reads as confirmed — a historical
        # true_positive/hardening confirmation contradicts a machine refutation exactly
        # as a canonical one does ("never silently resolved")
        confirmed = sa.select(c.finding_id).where(
            c.validity.in_(validity_spellings(Validity.CONFIRMED))
        )
        machine = sa.and_(
            sa.not_(c.auto_accept_tier),
            sa.or_(c.actor.is_(None), sa.not_(c.actor.startswith(f"{ActorKind.HUMAN}:"))),
        )
        stmt = (
            sa.select(c.finding_id)
            .where(
                # either refutation: a machine not_affected never auto-accepts, so a person
                # always reviews it
                c.validity.in_((str(Validity.FALSE_POSITIVE), str(Validity.NOT_AFFECTED))),
                sa.or_(machine, c.finding_id.in_(confirmed)),
            )
            .distinct()
        )
        return list(self._execute("findings for review", stmt).scalars())
