"""4 · Operations queries at volume: the engine and runners issue these every tick and claim."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
import sqlalchemy as sa

from perf.harness import Explained, Profile
from perf.seed import INVESTIGATE_SERIES, RUN_ORDERS, TYPICAL_REPOSITORY
from traust_core.v1.models.common import TimeWindow
from traust_core.v1.models.operations import (
    FEED_ORDER_STATES,
    FINISHED_ORDER_STATES,
    OPEN_ORDER_STATES,
    LaneName,
    OrderQueryPosition,
    OrderQueryRequest,
    OrderSortBy,
    OrderSortOrder,
    OrderState,
    SpendDimension,
    SpendFilter,
)
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

NOW = datetime.now(UTC)
LEASE = timedelta(minutes=5)


def fast(e: Explained, index: str, budget_ms: float) -> None:
    assert e.uses_index(index), e.plan
    assert not e.seq_scans(), e.plan
    assert e.execution_ms < budget_ms, e.plan


def test_claim_takes_the_queue_head_by_index(explained: Profile) -> None:
    lease, reread = explained(lambda uow: uow.run_orders.claim("perf", NOW, LEASE))
    fast(lease, "idx_ops_run_order_claim", 5)
    fast(reread, "run_order_pkey", 1)


def test_claim_of_some_assets_walks_the_queue_head_by_index(explained: Profile) -> None:
    assets = ("feeds_cache", "repo_state", "ledger_audit")
    lease, *_ = explained(lambda uow: uow.run_orders.claim("perf", NOW, LEASE, assets))
    fast(lease, "idx_ops_run_order_claim", 5)


def test_claim_with_mirror_affinity_walks_the_queue_head_by_index(explained: Profile) -> None:
    assets = ("feeds_cache", "repo_state", "ledger_audit")
    lease, *_ = explained(
        lambda uow: uow.run_orders.claim("perf", NOW, LEASE, assets, mirror_affinity=True)
    )
    fast(lease, "idx_ops_run_order_claim", 5)


def test_claim_selected_order_is_a_primary_key_lookup(explained: Profile) -> None:
    def claim_selected(uow: SqlTraustUnitOfWork) -> None:
        (selected,) = uow.run_orders.search(states=(OrderState.QUEUED,), limit=1)
        assert selected.id is not None
        uow.run_orders.claim("perf", NOW, LEASE, order_id=selected.id)

    *_, lease, reread = explained(claim_selected)
    fast(lease, "run_order_pkey", 1)
    fast(reread, "run_order_pkey", 1)


def test_order_lock_is_a_primary_key_lookup(explained: Profile) -> None:
    def lock(uow: SqlTraustUnitOfWork) -> None:
        (order,) = uow.run_orders.list_for_batch(_any_batch(uow))[:1]
        assert order.id is not None
        uow.run_orders.get_for_update(order.id)

    *_, locked = explained(lock)
    fast(locked, "run_order_pkey", 1)


def test_reaper_finds_expired_leases_by_index(explained: Profile) -> None:
    (requeue,) = explained(lambda uow: uow.run_orders.requeue_expired(NOW))
    fast(requeue, "idx_ops_run_order_lease", 5)


def test_a_tranches_orders_by_index(explained: Profile) -> None:
    *_, listed = explained(lambda uow: uow.run_orders.list_for_batch(_any_batch(uow)))
    fast(listed, "idx_ops_run_order_batch", 100)


def test_a_repositorys_open_orders_by_index(explained: Profile) -> None:
    def open_orders(uow: SqlTraustUnitOfWork) -> None:
        repo = uow.repositories.find_by_url("https://forge.example/org/r1")
        assert repo is not None and repo.id is not None
        uow.run_orders.list_for_repository(repo.id, OrderState.QUEUED)

    *_, listed = explained(open_orders)
    fast(listed, "idx_ops_run_order_repository_state", 1)


def test_a_batch_series_is_a_bounded_read_of_the_small_batch_table(explained: Profile) -> None:
    # one row per tranche or investigation: at the seeded size the planner scans run_batch
    (listed,) = explained(
        lambda uow: uow.run_batches.list_series("impact_investigate", INVESTIGATE_SERIES)
    )
    assert listed.execution_ms < 5, listed.plan


def test_an_answers_open_work_reads_its_repositories_open_orders_by_index(
    explained: Profile,
) -> None:
    def open_work(uow: SqlTraustUnitOfWork) -> None:
        repositories = uow.repositories.table
        ids = list(uow.connection.scalars(sa.select(repositories.c.id).limit(500)))
        uow.run_orders.search(
            states=OPEN_ORDER_STATES,
            asset="repo_state",
            repository_ids=ids,
            limit=500,
            oldest_first=True,
        )

    *_, read = explained(open_work)
    # the planner composes its own bitmap of the state and repository indexes; what every
    # answer read needs is that the queue is never walked, and its cost held flat
    assert not read.seq_scans(), read.plan
    assert read.execution_ms < 20, read.plan


def test_a_series_people_requested_batches_probe_one_bounded_read_per_batch(
    explained: Profile,
) -> None:
    """A person's batch is found by one bounded probe per batch, stopping at their first
    order through the batch index, never walking the whole queue for the count."""
    (read,) = explained(
        lambda uow: uow.run_batches.batches_by_people("impact_investigate", INVESTIGATE_SERIES)
    )
    assert read.uses_index("idx_ops_run_order_batch"), read.plan
    assert not [scan for scan in read.seq_scans() if "run_order" in scan], read.plan
    assert read.execution_ms < 5, read.plan


def _any_batch(uow: SqlTraustUnitOfWork) -> UUID:
    batches = uow.run_batches.table
    found = uow.connection.scalar(
        sa.select(batches.c.id).where(batches.c.kind == "drain_tranche").limit(1)
    )
    assert found is not None
    return found  # type: ignore[no-any-return]


MONTH = TimeWindow.month_of(NOW)


def test_month_to_date_spend_reads_the_window_by_index(explained: Profile) -> None:
    (total,) = explained(lambda uow: uow.spend_events.sum_by(SpendFilter(window=MONTH)))
    fast(total, "idx_ops_spend_event_occurred", 200)


def test_a_lanes_month_to_date_spend_reads_its_lane_by_index(explained: Profile) -> None:
    lane = SpendFilter(window=MONTH, lane=LaneName("full-audit"))
    (total,) = explained(lambda uow: uow.spend_events.sum_by(lane))
    fast(total, "idx_ops_spend_event_lane_occurred", 100)


def test_spend_by_lane_and_by_month(explained: Profile) -> None:
    (by_lane,) = explained(
        lambda uow: uow.spend_events.sum_by(SpendFilter(window=MONTH), SpendDimension.LANE)
    )
    fast(by_lane, "idx_ops_spend_event_occurred", 500)
    year = TimeWindow(start=NOW - timedelta(days=365), end=NOW)
    (by_month,) = explained(
        lambda uow: uow.spend_events.sum_by(SpendFilter(window=year), SpendDimension.MONTH)
    )
    assert by_month.execution_ms < 2000, by_month.plan


@pytest.mark.parametrize("for_update", [False, True])
def test_the_open_order_for_a_repositorys_asset_by_index(
    explained: Profile, for_update: bool
) -> None:
    def find(uow: SqlTraustUnitOfWork) -> None:
        repo = uow.repositories.find_by_url(TYPICAL_REPOSITORY)
        assert repo is not None and repo.id is not None
        uow.run_orders.find_open("audit", repo.id, for_update=for_update)

    *_, found = explained(find)
    indexes = ("idx_ops_run_order_repository_state", "idx_ops_run_order_asset_state")
    assert any(found.uses_index(i) for i in indexes), found.plan
    assert not found.seq_scans() and found.execution_ms < 1, found.plan


@pytest.mark.parametrize("subject", ["fleet", "page"])
def test_an_assets_open_orders_by_index(explained: Profile, subject: str) -> None:
    def read(uow: SqlTraustUnitOfWork) -> object:
        if subject == "fleet":
            return uow.run_orders.find_open("feeds_cache", None)
        return uow.run_orders.search(states=OPEN_ORDER_STATES, asset="diff_scan", limit=101)

    (found,) = explained(read)
    # The fleet read walks the asset-state index. The page is newest-first, and the seed —
    # like production, where open orders are the newest ones — holds them at the newest
    # end of created_at, so the planner may instead walk the created index and filter:
    # either indexed path is the contract, never a scan.
    assert found.uses_index("idx_ops_run_order_asset_state") or found.uses_index(
        "idx_ops_run_order_created"
    ), found.plan
    assert not found.seq_scans() and found.execution_ms < 5, found.plan


# The estate grows slowly (~10k repositories): a top-N sort over the table stays ~1 ms.
def test_a_page_of_repositories(explained: Profile) -> None:
    (page,) = explained(lambda uow: uow.repositories.search(limit=101, after=None))
    assert page.execution_ms < 20, page.plan


@pytest.mark.parametrize("states", ["open", "finished this month"])
def test_an_assets_subjects_are_index_only(explained: Profile, states: str) -> None:
    def read(uow: SqlTraustUnitOfWork) -> object:
        if states == "open":
            return uow.run_orders.subjects("diff_scan", OPEN_ORDER_STATES)
        done = (OrderState.SUCCEEDED, OrderState.DEGRADED, OrderState.REFUSED, OrderState.FAILED)
        return uow.run_orders.subjects("repo_state", done, NOW - timedelta(days=30))

    (found,) = explained(read)
    fast(found, "idx_ops_run_order_asset_state", 20)


def test_an_assets_stale_stops_in_a_window_read_its_index(explained: Profile) -> None:
    (found,) = explained(
        lambda uow: uow.run_orders.subjects(
            "diff_scan", (OrderState.WITHHELD,), NOW - timedelta(days=1), "upstream-stale"
        )
    )
    fast(found, "idx_ops_run_order_asset_state", 20)


def test_an_assets_throughput_over_a_month_is_index_only(explained: Profile) -> None:
    (found,) = explained(
        lambda uow: uow.run_orders.finished_between(
            "repo_state", FINISHED_ORDER_STATES, NOW - timedelta(days=30), NOW
        )
    )
    fast(found, "idx_ops_run_order_asset_state", 50)


@pytest.mark.parametrize("attributed", [None, True, False])
def test_spend_by_repository_joins_the_month_to_its_orders_by_key(
    explained: Profile, attributed: bool | None
) -> None:
    (by_repository,) = explained(
        lambda uow: uow.spend_events.sum_by(
            SpendFilter(window=MONTH, attributed=attributed), SpendDimension.REPOSITORY
        )
    )
    assert by_repository.uses_index("idx_ops_spend_event_occurred"), by_repository.plan
    # the planner hashes the whole run_order dimension (2M seeded orders) instead of nesting
    # loops over its key — cheaper by an order of magnitude at this volume. What must never
    # regress is the spend window's index read and the statement's budget.
    assert not [s for s in by_repository.seq_scans() if "spend_event" in s], by_repository.plan
    assert by_repository.execution_ms < 500, by_repository.plan


@pytest.mark.parametrize("since", ["a minute ago", "a day ago", "the start"])
def test_the_feeds_orders_after_a_cursor_by_index(explained: Profile, since: str) -> None:
    """A consumer polls from its last event; the engine catches up a day after a restart."""
    after = {
        "a minute ago": (NOW - timedelta(minutes=1), UUID(int=0)),
        "a day ago": (NOW - timedelta(days=1), UUID(int=0)),
        "the start": None,
    }[since]
    (found,) = explained(lambda uow: uow.run_orders.feed_after(after, FEED_ORDER_STATES, 1001))
    fast(found, "idx_ops_run_order_updated", 20)


# Once per engine start (the routing cursor after a restart), so a scan is the honest plan.
def test_the_last_routed_order_is_read_once_per_start(explained: Profile) -> None:
    (found,) = explained(lambda uow: uow.run_orders.last_routed())
    assert found.execution_ms < 1000, found.plan


def test_lane_costs_read_settled_orders_in_the_window_by_index(explained: Profile) -> None:
    (costs,) = explained(lambda uow: uow.spend_events.order_costs(MONTH.start, MONTH.end))
    assert not costs.seq_scans() and costs.execution_ms < 500, costs.plan


@pytest.mark.parametrize("sort_by", [OrderSortBy.CREATED_AT, OrderSortBy.STARTED_AT])
def test_order_query_substring_search_has_a_bounded_result_and_scan_budget(
    explained: Profile, sort_by: OrderSortBy
) -> None:
    query = OrderQueryRequest(q=TYPICAL_REPOSITORY, sort_by=sort_by, limit=100)

    def read(uow: SqlTraustUnitOfWork) -> object:
        rows = uow.order_reads.query(query, query.position())
        assert 0 < len(rows) <= query.limit + 1
        return rows

    (page,) = explained(read)
    assert "LIMIT" in page.sql.upper(), page.sql
    assert any("Limit" in line for line in page.plan), page.plan
    assert page.execution_ms < 2000, page.plan


@pytest.mark.parametrize("sort_order", list(OrderSortOrder))
@pytest.mark.parametrize("deep", [False, True], ids=["first-page", "deep-page"])
@pytest.mark.parametrize(
    ("sort_by", "index"),
    [
        (OrderSortBy.CREATED_AT, "idx_ops_run_order_created"),
        (OrderSortBy.STARTED_AT, "idx_ops_run_order_started"),
        (OrderSortBy.ID, "run_order_pkey"),
    ],
)
def test_common_empty_search_order_pages_seek_indexes(
    explained: Profile, sort_by: OrderSortBy, index: str, deep: bool, sort_order: OrderSortOrder
) -> None:
    query = OrderQueryRequest(sort_by=sort_by, sort_order=sort_order, limit=100)
    middle_id = UUID(int=1 << 127)
    value = (
        str(middle_id)
        if sort_by is OrderSortBy.ID
        else (NOW - timedelta(seconds=RUN_ORDERS * 15 // 2)).isoformat()
    )
    position = (
        OrderQueryPosition(fingerprint=query.fingerprint(), value=value, order_id=middle_id)
        if deep
        else None
    )

    def read(uow: SqlTraustUnitOfWork) -> object:
        rows = uow.order_reads.query(query, position)
        assert len(rows) == query.limit + 1
        return rows

    (page,) = explained(read)
    fast(page, index, 50)
    assert "OFFSET" not in page.sql.upper(), page.sql
    assert not any("Sort" in line for line in page.plan), page.plan


@pytest.mark.parametrize("sort_order", list(OrderSortOrder))
def test_deep_null_started_segment_seeks_its_partial_index(
    explained: Profile, sort_order: OrderSortOrder
) -> None:
    query = OrderQueryRequest(sort_by=OrderSortBy.STARTED_AT, sort_order=sort_order, limit=100)
    position = OrderQueryPosition(
        fingerprint=query.fingerprint(), value=None, order_id=UUID(int=1 << 127)
    )

    def read(uow: SqlTraustUnitOfWork) -> object:
        rows = uow.order_reads.query(query, position)
        assert len(rows) == query.limit + 1
        assert all(value is None for _, _, value in rows)
        return rows

    (page,) = explained(read)
    fast(page, "idx_ops_run_order_unstarted", 50)
    assert not any("Sort" in line for line in page.plan), page.plan


def _snapshot_order(engine: sa.Engine, feed: str) -> UUID:
    with SqlTraustUnitOfWork(engine) as uow:
        snapshots = uow.feed_snapshots.table
        return uow.connection.scalar(  # type: ignore[no-any-return]
            sa.select(snapshots.c.run_order_id).where(snapshots.c.feed == feed).limit(1)
        )


def test_a_run_orders_snapshot_of_a_feed_is_found_by_the_feed_index(
    engine: sa.Engine, explained: Profile
) -> None:
    """The document refresh's late-retry check (`ExposureService._snapshot_documents`)."""
    order = _snapshot_order(engine, "nvd-documents")
    assert order is not None  # the seed keeps documents snapshots for run orders
    (found,) = explained(lambda uow: uow.feed_snapshots.for_run_order("nvd-documents", order))
    fast(found, "idx_ops_feed_snapshot_feed_retrieved", 5)
    with SqlTraustUnitOfWork(engine) as uow:
        snapshot = uow.feed_snapshots.for_run_order("nvd-documents", order)
    assert snapshot is not None and snapshot.run_order_id == order


def test_a_documents_feeds_latest_snapshot_is_found_by_the_feed_index(
    engine: sa.Engine, explained: Profile
) -> None:
    (latest,) = explained(lambda uow: uow.feed_snapshots.latest("nvd-documents"))
    fast(latest, "idx_ops_feed_snapshot_feed_retrieved", 5)
    with SqlTraustUnitOfWork(engine) as uow:
        assert uow.feed_snapshots.latest("nvd-documents") is not None


def _seed_component_orders(engine: sa.Engine) -> tuple[UUID, str]:
    """Populate representative non-null target_purl orders so partial-index plans measure hits."""
    target_purl = "pkg:maven/org.springframework/spring-beans@7.1.0"
    sibling_purl = "pkg:maven/org.springframework/spring-context@7.1.0"
    with engine.begin() as conn:
        existing = conn.exec_driver_sql(
            "SELECT repository_id FROM traust_ops.run_order "
            "WHERE asset = 'sci_scan' AND target_purl = %s LIMIT 1",
            (target_purl,),
        ).first()
        if existing is not None:
            repo_id = existing[0]
            whole = conn.exec_driver_sql(
                "SELECT 1 FROM traust_ops.run_order "
                "WHERE repository_id = %s AND asset = 'sci_scan' AND target_purl IS NULL LIMIT 1",
                (repo_id,),
            ).first()
            if whole is None:
                conn.exec_driver_sql(
                    "INSERT INTO traust_ops.run_order "
                    "(repository_id, asset, state, priority, requested_by) "
                    "VALUES (%s, 'sci_scan', 'queued', 1, 'human:perf')",
                    (repo_id,),
                )
                conn.exec_driver_sql("ANALYZE traust_ops.run_order")
            return repo_id, target_purl
        repos = conn.exec_driver_sql("SELECT id FROM traust.repository LIMIT 100").scalars().all()
        rows = []
        sha_a = "f" * 40
        sha_b = "e" * 40
        for rid in repos:
            rows.append((rid, "sci_scan", "queued", 1, "human:perf", None, None, None))
            rows.append(
                (rid, "sci_scan", "queued", 1, "human:perf", target_purl, sha_a, "spring-beans")
            )
            rows.append(
                (rid, "sci_scan", "queued", 1, "human:perf", target_purl, sha_b, "spring-beans")
            )
            rows.append(
                (rid, "sci_scan", "queued", 1, "human:perf", sibling_purl, sha_a, "spring-context")
            )
        conn.exec_driver_sql(
            "INSERT INTO traust_ops.run_order "
            "(repository_id, asset, state, priority, requested_by, "
            "target_purl, target_sha, target_module_path) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            rows,
        )
        conn.exec_driver_sql("ANALYZE traust_ops.run_order")
        return repos[0], target_purl


def test_find_open_component_target_purl_uses_partial_index(
    engine: sa.Engine, explained: Profile
) -> None:
    """Component-scoped open-order lookup finds the intended PURL via partial index (real hit)."""
    repo_id, target_purl = _seed_component_orders(engine)

    def lookup(uow: SqlTraustUnitOfWork) -> None:
        found = uow.run_orders.find_open(
            "sci_scan", repo_id, target_purl=target_purl, target_sha="f" * 40
        )
        assert (
            found is not None and found.target_purl == target_purl and found.target_sha == "f" * 40
        )

    (stmt,) = explained(lookup)
    fast(stmt, "idx_ops_run_order_target_purl", 5)


def test_find_open_whole_repo_is_null_stays_indexed(engine: sa.Engine, explained: Profile) -> None:
    """Whole-repo open-order lookup (target_purl IS NULL) finds the null row via asset+state idx."""
    repo_id, _ = _seed_component_orders(engine)

    def lookup(uow: SqlTraustUnitOfWork) -> None:
        found = uow.run_orders.find_open("sci_scan", repo_id)
        assert found is not None and found.target_purl is None

    (stmt,) = explained(lookup)
    fast(stmt, "idx_ops_run_order_asset_state", 5)


def _seed_report_builds(engine: sa.Engine, builds: int = 200) -> UUID:
    """One report input with its builds, so the lookup fetches and orders real hits."""
    digest = "c" * 64
    with engine.begin() as conn:
        found = conn.exec_driver_sql(
            "SELECT id FROM traust.artifact WHERE assessment_id IS NULL AND digest = %s",
            (digest,),
        ).first()
        if found is not None:
            return UUID(str(found[0]))
        input_id = conn.exec_driver_sql(
            "INSERT INTO traust.artifact (digest, kind, uri) "
            "VALUES (%s, 'report-input', %s) RETURNING id",
            (digest, f"reports/inputs/{digest}.json"),
        ).scalar_one()
        conn.exec_driver_sql(
            "INSERT INTO traust_ops.run_order "
            "(asset, state, priority, requested_by, input_artifact_id) "
            "SELECT 'report', CASE WHEN n % 5 = 0 THEN 'failed' ELSE 'succeeded' END, 100, "
            "'human:perf', %s FROM generate_series(1, %s) AS n",
            (input_id, builds),
        )
        conn.exec_driver_sql("ANALYZE traust_ops.run_order")
    return UUID(str(input_id))


def test_a_reports_builds_for_its_input_by_index(engine: sa.Engine, explained: Profile) -> None:
    built = (OrderState.SUCCEEDED, OrderState.DEGRADED)
    input_id = _seed_report_builds(engine)

    def lookup(uow: SqlTraustUnitOfWork) -> None:
        found = uow.run_orders.list_with_input("report", input_id, built, 10)
        assert len(found) == 10  # a full page of real builds, newest first

    (listed,) = explained(lookup)
    fast(listed, "idx_ops_run_order_input", 5)
