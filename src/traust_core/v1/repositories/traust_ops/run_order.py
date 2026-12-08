from __future__ import annotations

from collections.abc import Collection
from datetime import datetime, timedelta
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.errors import NotFoundError, ValidationError
from traust_core.v1.models.operations import OPEN_ORDER_STATES, OrderState, RunOrder
from traust_core.v1.repositories.tables import (
    TRAUST_OPS,
    MutableRecordRepository,
    SqlMutableRepository,
    TableSpec,
    text_column,
    timestamp_column,
    uuid_column,
)

RUN_ORDER = TableSpec(
    TRAUST_OPS,
    "run_order",
    lambda: (
        uuid_column("run_batch_id", nullable=True),
        uuid_column("repository_id", nullable=True),
        uuid_column("artifact_id", nullable=True),
        text_column("rule", nullable=True),
        text_column("event_source", nullable=True),
        text_column("asset"),
        text_column("lane", nullable=True),
        text_column("state"),
        sa.Column("priority", sa.Integer, nullable=False),
        text_column("reason", nullable=True),
        text_column("requested_by"),
        text_column("lease_holder", nullable=True),
        sa.Column("lease_generation", sa.BigInteger, nullable=False),
        timestamp_column("lease_expires_at", nullable=True),
        timestamp_column("started_at", nullable=True),
        timestamp_column("finished_at", nullable=True),
        text_column("completed_by", nullable=True),
        uuid_column("work_item_id", nullable=True),
        text_column("fork_url", nullable=True),
        text_column("fork_branch", nullable=True),
        timestamp_column("fork_scheduled_at", nullable=True),
        uuid_column("input_artifact_id", nullable=True),
        text_column("target_purl", nullable=True),
        text_column("target_sha", nullable=True),
        text_column("target_module_path", nullable=True),
    ),
)


def order_conditions(
    table: sa.Table,
    *,
    states: Collection[OrderState] = (),
    asset: str | None = None,
    repository_id: UUID | None = None,
    repository_ids: Collection[UUID] = (),
    run_batch_id: UUID | None = None,
    work_item: bool = False,
) -> list[sa.ColumnElement[bool]]:
    c = table.c
    return [
        condition
        for value, condition in (
            (states, c.state.in_(list(states))),
            (asset, c.asset == asset),
            (repository_id, c.repository_id == repository_id),
            (repository_ids, c.repository_id.in_(list(repository_ids))),
            (run_batch_id, c.run_batch_id == run_batch_id),
            (work_item, c.work_item_id.is_not(None)),
        )
        if value
    ]


class RunOrderRepository(MutableRecordRepository[RunOrder], Protocol):
    def claim(
        self,
        worker: str,
        now: datetime,
        lease_for: timedelta,
        assets: Collection[str] | None = None,
        *,
        order_id: UUID | None = None,
        mirror_affinity: bool = False,
    ) -> RunOrder | None:
        """Lease the next queued order, or only the selected queued order when named.

        `mirror_affinity` (the next-order selection only; a named order is claimed as
        asked) skips a queued order whose repository another worker's live lease holds —
        its node already fetched the repository's mirror — and one whose (asset,
        repository) pair an open order still gates (planned or awaiting approval), so
        the claim answers the question the runners once read every open order to ask:
        what can this worker take right now?"""
        ...

    def get_for_update(self, order_id: UUID) -> RunOrder:
        """Read and row-lock an order until the transaction ends."""
        ...

    def requeue_expired(self, now: datetime) -> int: ...
    def list_for_batch(self, run_batch_id: UUID) -> list[RunOrder]:
        """A drain batch's orders. No production reader yet — the repository's contract test
        and the perf gate exercise it; a batch-drain operator read goes here when one lands."""
        ...

    def list_for_repository(self, repository_id: UUID, state: OrderState) -> list[RunOrder]: ...
    def find_open(
        self,
        asset: str,
        repository_id: UUID | None,
        work_item_id: UUID | None = None,
        *,
        for_update: bool = False,
        target_purl: str | None = None,
        target_sha: str | None = None,
    ) -> RunOrder | None:
        """An open order (planned through leased) for an asset and repository, if any; given a
        work item, only an open order naming that work item (another effort's order on the
        same repository is not this one's attempt); given a component target, only that
        (PURL, SHA) target's order, else only an order with no component target."""
        ...

    def find_by_work_item(self, work_item_id: UUID) -> RunOrder | None:
        """The order running a work item, if any (remediate_finding orders name theirs)."""
        ...

    def latest_with_input(
        self, asset: str, input_artifact_id: UUID, states: Collection[OrderState] = ()
    ) -> RunOrder | None:
        """The asset's newest order for exactly this input document (in `states`, when
        given): identical inputs are one artifact, so this is the last run of the same request."""
        ...

    def list_with_input(
        self, asset: str, input_artifact_id: UUID, states: Collection[OrderState], limit: int
    ) -> list[RunOrder]:
        """The asset's newest `limit` orders in `states` for exactly this input, newest first."""
        ...

    def scheduling_orders(self, work_item_ids: Collection[UUID]) -> dict[UUID, RunOrder]:
        """Each work item's scheduling order: the oldest carrying both fork facts."""
        ...

    def subjects(
        self,
        asset: str,
        states: Collection[OrderState],
        finished_after: datetime | None = None,
        reason: str | None = None,
    ) -> set[UUID | None]:
        """Repositories (None = fleet-wide) with an order of `asset` in `states`."""
        ...

    def subject_has_order(
        self,
        assets: Collection[str],
        repository_id: UUID,
        states: Collection[OrderState],
    ) -> bool:
        """Whether one subject has any order of these assets in these states (bounded read)."""
        ...

    def search(
        self,
        *,
        states: Collection[OrderState] = (),
        asset: str | None = None,
        repository_id: UUID | None = None,
        repository_ids: Collection[UUID] = (),
        run_batch_id: UUID | None = None,
        work_item: bool = False,
        limit: int,
        after: tuple[datetime, UUID] | None = None,
        oldest_first: bool = False,
    ) -> list[RunOrder]: ...

    def finished_between(
        self,
        asset: str,
        states: Collection[OrderState],
        start: datetime,
        end: datetime,
        *,
        repository_id: UUID | None = None,
        run_batch_id: UUID | None = None,
    ) -> list[tuple[OrderState, datetime]]:
        """(state, finished_at) of the asset's orders in `states` finished in [start, end)."""
        ...

    def feed_after(
        self, after: tuple[datetime, UUID] | None, states: Collection[OrderState], limit: int
    ) -> list[RunOrder]:
        """Orders in `states` changed after `(updated_at, id)`, oldest change first."""
        ...

    def last_routed(self) -> datetime | None:
        """created_at of the newest routed order (lane set); None when nothing was routed."""
        ...


class SqlRunOrderRepository(SqlMutableRepository[RunOrder]):
    spec = RUN_ORDER
    record = RunOrder

    def latest_with_input(
        self, asset: str, input_artifact_id: UUID, states: Collection[OrderState] = ()
    ) -> RunOrder | None:
        return next(iter(self.list_with_input(asset, input_artifact_id, states, 1)), None)

    def list_with_input(
        self, asset: str, input_artifact_id: UUID, states: Collection[OrderState], limit: int
    ) -> list[RunOrder]:
        c = self.table.c
        where = [c.input_artifact_id == input_artifact_id, c.asset == asset]
        if states:
            where.append(c.state.in_(list(states)))
        stmt = self._select().where(*where).order_by(c.created_at.desc(), c.id.desc()).limit(limit)
        rows = self._execute(f"latest {asset} for input", stmt).mappings()
        return [self._to_record(row) for row in rows]

    def claim(
        self,
        worker: str,
        now: datetime,
        lease_for: timedelta,
        assets: Collection[str] | None = None,
        *,
        order_id: UUID | None = None,
        mirror_affinity: bool = False,
    ) -> RunOrder | None:
        c = self.table.c
        queued = c.state == OrderState.QUEUED
        if assets is not None:
            queued = sa.and_(queued, c.asset.in_(sorted(assets)))
        if mirror_affinity and order_id is None:
            # The mirror-affinity exclusion (the engine runner's own rule, moved into
            # the claim): a repository another worker's live lease holds is skipped —
            # its node already fetched the mirror, and the queued orders on that
            # repository wait for the holder — and so is a queued order whose (asset,
            # repository) pair an open order still gates (planned or awaiting
            # approval: a pair at its budget gate keeps its queued sibling waiting).
            # A leased sibling is no gate — the holder's own lease never blocks it
            # (the mirror is already on the holder's node) and another worker's
            # lease on the repository is the held rule's own case — so a runner that
            # re-queues work for an asset it already holds can take the next order.
            # The claim's sweep has just requeued expired leases in this
            # transaction, so every LEASED row's hold is live. The other rows are
            # read through an alias so the subquery correlates against the
            # candidate row, not itself, and each exclusion is a shape its own
            # index serves: the repository hold by (repository_id, state), the
            # gated pair only for fleet-wide candidates (the outer half of the AND
            # is a per-candidate constant, so a repository-scoped candidate never
            # pays the fleet arm's scan).
            #
            # Inherited, not introduced: under READ COMMITTED two concurrent claims
            # can each lease a different queued order of one repository (each sees
            # only committed leases, and SKIP LOCKED steers them to different rows),
            # so the repository's mirror is fetched twice. The engine's pre-walk had
            # the same window, wider — its listing preceded its claim by a whole
            # walk. Closing it needs a repository-scoped lock (an advisory xact lock
            # per candidate repository, or locking all the repository's open rows),
            # a contention tradeoff of its own; the affinity is a fetch-dedup
            # optimization, never a correctness rule, so the rare race costs the
            # duplicate fetch the rule usually avoids.
            other = self.table.alias()
            held = (
                sa.select(1)
                .where(
                    other.c.state == OrderState.LEASED,
                    other.c.lease_holder != worker,
                    other.c.repository_id == c.repository_id,
                )
                .exists()
            )
            gated_states = (OrderState.PLANNED, OrderState.AWAITING_APPROVAL)
            gated_pair = (
                sa.select(1)
                .where(
                    other.c.state.in_(gated_states),
                    other.c.asset == c.asset,
                    other.c.repository_id == c.repository_id,
                )
                .exists()
            )
            gated_fleet = (
                sa.select(1)
                .where(
                    other.c.state.in_(gated_states),
                    other.c.asset == c.asset,
                    other.c.repository_id.is_(None),
                )
                .exists()
            )
            queued = sa.and_(
                queued, ~held, ~gated_pair, ~sa.and_(c.repository_id.is_(None), gated_fleet)
            )
        # SKIP LOCKED on Postgres; SQLite serialises writers and drops FOR UPDATE.
        selected = sa.select(c.id).where(queued)
        if order_id is not None:
            selected = selected.where(c.id == order_id)
        else:
            selected = selected.order_by(c.priority, c.created_at, c.id).limit(1)
        next_id = selected.with_for_update(skip_locked=True).scalar_subquery()
        stmt = (
            sa.update(self.table)
            .where(c.id == next_id, queued)
            .values(
                state=OrderState.LEASED,
                lease_holder=worker,
                lease_generation=c.lease_generation + 1,
                lease_expires_at=now + lease_for,
                started_at=now,
            )
            .returning(c.id)
        )
        claimed = self._execute(f"claim for {worker}", stmt).scalar_one_or_none()
        return None if claimed is None else self.get(claimed)

    def get_for_update(self, order_id: UUID) -> RunOrder:
        stmt = self._select().where(self.table.c.id == order_id).with_for_update()
        row = self._execute(f"lock {order_id}", stmt).mappings().one_or_none()
        if row is None:
            raise NotFoundError(f"run_order {order_id}")
        return self._to_record(row)

    def requeue_expired(self, now: datetime) -> int:
        """Return expired leases to the queue; the count requeued."""
        c = self.table.c
        stmt = (
            sa.update(self.table)
            .where(c.state == OrderState.LEASED, c.lease_expires_at <= now)
            .values(state=OrderState.QUEUED, lease_holder=None, lease_expires_at=None)
        )
        return self._execute(f"requeue expired at {now}", stmt).rowcount

    def list_for_batch(self, run_batch_id: UUID) -> list[RunOrder]:
        return self._many(
            f"list for batch {run_batch_id}", self.table.c.run_batch_id == run_batch_id
        )

    def list_for_repository(self, repository_id: UUID, state: OrderState) -> list[RunOrder]:
        c = self.table.c
        return self._many(
            f"list {state} for {repository_id}",
            c.repository_id == repository_id,
            c.state == state,
            order_by=(c.priority,),
        )

    def find_open(
        self,
        asset: str,
        repository_id: UUID | None,
        work_item_id: UUID | None = None,
        *,
        for_update: bool = False,
        target_purl: str | None = None,
        target_sha: str | None = None,
    ) -> RunOrder | None:
        c = self.table.c
        subject = (
            c.repository_id.is_(None) if repository_id is None else c.repository_id == repository_id
        )
        if target_purl is None:
            if target_sha is not None:
                raise ValidationError("target_sha requires target_purl")
            target_conds = (c.target_purl.is_(None), c.target_sha.is_(None))
        else:
            if target_sha is None or not target_sha.strip():
                raise ValidationError("target_sha is required when target_purl is set")
            target_conds = (
                c.target_purl == target_purl,
                c.target_sha == target_sha.strip().lower(),
            )
        where = [c.asset == asset, c.state.in_(OPEN_ORDER_STATES), subject, *target_conds]
        if work_item_id is not None:
            where.append(c.work_item_id == work_item_id)
        stmt = self._select().where(*where).limit(1)
        if for_update:
            stmt = stmt.with_for_update()
        row = self._execute(f"find open {asset} for {repository_id}", stmt).mappings().first()
        return None if row is None else self._to_record(row)

    def find_by_work_item(self, work_item_id: UUID) -> RunOrder | None:
        """The order that scheduled the work item's effort: one carrying both fork facts before
        any other order naming it, then the oldest."""
        c = self.table.c
        stmt = (
            self._select()
            .where(c.work_item_id == work_item_id)
            .order_by(c.fork_url.is_(None) | c.fork_branch.is_(None), c.created_at, c.id)
            .limit(1)
        )
        row = self._execute(f"find order for work item {work_item_id}", stmt).mappings().first()
        return None if row is None else self._to_record(row)

    def scheduling_orders(self, work_item_ids: Collection[UUID]) -> dict[UUID, RunOrder]:
        c = self.table.c
        first: dict[UUID, RunOrder] = {}
        for batch in self._batches(work_item_ids):
            rank = (
                sa.func.row_number()
                .over(partition_by=c.work_item_id, order_by=(c.created_at, c.id))
                .label("rank")
            )
            ranked = (
                sa.select(self.table, rank)
                .where(
                    c.work_item_id.in_(batch), c.fork_url.is_not(None), c.fork_branch.is_not(None)
                )
                .subquery()
            )
            stmt = sa.select(*(ranked.c[col.name] for col in c)).where(ranked.c.rank == 1)
            rows = self._execute(f"scheduling orders of {len(batch)} work items", stmt)
            first.update(
                (o.work_item_id, o)  # type: ignore[misc]
                for o in map(self._to_record, rows.mappings())
            )
        return first

    def search(
        self,
        *,
        states: Collection[OrderState] = (),
        asset: str | None = None,
        repository_id: UUID | None = None,
        repository_ids: Collection[UUID] = (),
        run_batch_id: UUID | None = None,
        work_item: bool = False,
        limit: int,
        after: tuple[datetime, UUID] | None = None,
        oldest_first: bool = False,
    ) -> list[RunOrder]:
        conditions = order_conditions(
            self.table,
            states=states,
            asset=asset,
            repository_id=repository_id,
            repository_ids=repository_ids,
            run_batch_id=run_batch_id,
            work_item=work_item,
        )
        return self._page(
            "search", *conditions, limit=limit, after=after, oldest_first=oldest_first
        )

    def finished_between(
        self,
        asset: str,
        states: Collection[OrderState],
        start: datetime,
        end: datetime,
        *,
        repository_id: UUID | None = None,
        run_batch_id: UUID | None = None,
    ) -> list[tuple[OrderState, datetime]]:
        c = self.table.c
        where = [
            c.asset == asset,
            c.state.in_(list(states)),
            c.finished_at >= start,
            c.finished_at < end,
        ]
        if repository_id is not None:
            where.append(c.repository_id == repository_id)
        if run_batch_id is not None:
            where.append(c.run_batch_id == run_batch_id)
        stmt = sa.select(c.state, c.finished_at).where(*where).order_by(c.finished_at)
        rows = self._execute(f"finished {asset} {start}..{end}", stmt)
        return [(OrderState(state), at) for state, at in rows]

    def subjects(
        self,
        asset: str,
        states: Collection[OrderState],
        finished_after: datetime | None = None,
        reason: str | None = None,
    ) -> set[UUID | None]:
        c = self.table.c
        where = [c.asset == asset, c.state.in_(list(states))]
        if finished_after is not None:
            where.append(c.finished_at > finished_after)
        if reason is not None:
            where.append(c.reason == reason)
        stmt = sa.select(c.repository_id).where(*where).distinct()
        return set(self._execute(f"subjects of {asset}", stmt).scalars())

    def subject_has_order(
        self,
        assets: Collection[str],
        repository_id: UUID,
        states: Collection[OrderState],
    ) -> bool:
        c = self.table.c
        stmt = (
            self._select()
            .where(
                c.asset.in_(list(assets)),
                c.state.in_(list(states)),
                c.repository_id == repository_id,
            )
            .limit(1)
        )
        row = self._execute(f"order of {sorted(assets)} for {repository_id}", stmt).first()
        return row is not None

    def feed_after(
        self, after: tuple[datetime, UUID] | None, states: Collection[OrderState], limit: int
    ) -> list[RunOrder]:
        c = self.table.c
        return self._page(
            "feed",
            c.state.in_(list(states)),
            limit=limit,
            after=after,
            at="updated_at",
            oldest_first=True,
        )

    def last_routed(self) -> datetime | None:
        c = self.table.c
        stmt = sa.select(sa.func.max(c.created_at)).where(c.lane.is_not(None))
        latest: datetime | None = self._execute("last routed", stmt).scalar_one()
        return latest
