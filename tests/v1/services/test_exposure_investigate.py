"""Investigate: the one request door for an advisory's impact answer; core plans each repository."""

from __future__ import annotations

from collections.abc import Collection
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services.test_exposure_impact import engine
from tests.v1.services.test_exposure_impact_answer import (
    AFFECTED,
    CVE,
    FIXED,
    LIB,
    NOTHING,
    OPERATOR,
    OTHER_NPM,
    Tool,
    default_ref,
    exposure,
    filled,
    ingest,
    recorded_inconclusive,
)
from traust_core.v1.errors import ConfigError
from traust_core.v1.models.artifacts import ManifestCoverageArtifact
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.dependencies import ImpactGap, ImpactState
from traust_core.v1.models.identity import Principal
from traust_core.v1.models.inventory import Repository
from traust_core.v1.models.operations import (
    IMPACT_INVESTIGATE,
    DenyCode,
    DenyIssue,
    InvestigateAction,
    InvestigateReason,
    InvestigationPlan,
    JobResult,
    OrderState,
    PreflightRequest,
    PreflightResult,
    WorkerId,
)
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import InMemoryObjectStore
from traust_core.v1.services.exposure import ExposureService
from traust_core.v1.services.operations import OpsService, PolicyDenied

__all__ = ["engine"]

SCAN = (InvestigateAction.SCAN, InvestigateReason.SCAN_DUE)


def batch_orders(engine: Engine, batch_id: UUID) -> list[tuple[str, UUID | None, str]]:
    with SqlTraustUnitOfWork(engine) as uow:
        orders = uow.run_orders.list_for_batch(batch_id)
        return [(o.asset, o.repository_id, str(o.state)) for o in orders]


def planned(plan: InvestigationPlan) -> dict[UUID, tuple[InvestigateAction, InvestigateReason]]:
    return {p.repository_id: (p.action, p.reason) for p in plan.repositories}


def no_batch(engine: Engine, advisory_id: UUID | None) -> bool:
    with SqlTraustUnitOfWork(engine) as uow:
        return uow.run_batches.list_series(IMPACT_INVESTIGATE, str(advisory_id)) == []


def two_gap_repos(
    engine: Engine, tool: Tool, objects: InMemoryObjectStore, tmp_path: Path
) -> tuple[Repository, Repository]:
    """Two never-scanned repositories beside one whose scan holds nothing of the advisory."""
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        scanned = default_ref(uow, seed)
        gap_repo, other_gap = seed.repository(), seed.repository()
        uow.commit()
        default_ref(uow, seed, repository=gap_repo)
        default_ref(uow, seed, repository=other_gap)
    ingest(engine, tool, objects, scanned, OTHER_NPM, tmp_path / "a", locked=True)
    return gap_repo, other_gap


def unscanned_repo(engine: Engine) -> Repository:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        uow.commit()
        default_ref(uow, seed, repository=repo)
    return repo


def test_investigate_queues_the_scan_due_repositories_in_one_batch(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    gap_repo, other_gap = two_gap_repos(engine, tool, objects, tmp_path)

    service = filled(engine, tool, objects)
    assert service.impact(CVE).fixable == 2
    plan = service.investigate(CVE, OPERATOR)
    assert plan.batch is not None and plan.batch.id is not None
    assert planned(plan) == {gap_repo.id: SCAN, other_gap.id: SCAN}
    # a submitted order is planned until the engine's admission queues it (c129551d)
    expected = sorted(
        (asset, repo.id, "planned")
        for repo in (gap_repo, other_gap)
        for asset in ("repo_state", "manifest_sbom")
    )
    assert sorted(batch_orders(engine, plan.batch.id)) == expected


def test_a_repository_scoped_investigate_queues_only_that_repository(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    gap_repo, _ = two_gap_repos(engine, tool, objects, tmp_path)

    service = filled(engine, tool, objects)
    plan = service.investigate(CVE, OPERATOR, [gap_repo.id, uuid4()])  # outside the answer: ignored
    assert plan.batch is not None and plan.batch.id is not None
    assert planned(plan) == {gap_repo.id: SCAN}
    expected = sorted((asset, gap_repo.id, "planned") for asset in ("repo_state", "manifest_sbom"))
    assert sorted(batch_orders(engine, plan.batch.id)) == expected


def test_a_running_investigation_returns_its_batch_without_more_orders(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    unscanned_repo(engine)

    service = filled(engine, tool, objects)
    first = service.investigate(CVE, OPERATOR).batch
    assert first is not None and first.id is not None
    again = service.investigate(CVE, OPERATOR).batch
    assert again is not None and again.id == first.id
    assert len(batch_orders(engine, first.id)) == 2  # one repo_state and one manifest_sbom


def test_a_finished_investigation_with_gaps_left_starts_a_new_batch(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    unscanned_repo(engine)

    service = filled(engine, tool, objects)
    first = service.investigate(CVE, OPERATOR).batch
    assert first is not None and first.id is not None
    with SqlTraustUnitOfWork(engine) as uow:
        for order in uow.run_orders.list_for_batch(first.id):
            uow.run_orders.update(order.model_copy(update={"state": OrderState.FAILED}))
        uow.commit()
    again = service.investigate(CVE, OPERATOR).batch
    assert again is not None and again.id is not None and again.id != first.id
    assert (first.period.rpartition("/")[2], again.period.rpartition("/")[2]) == ("1", "2")
    # the finished batch's totals stay its own; the retry is the new batch's
    assert len(batch_orders(engine, first.id)) == 2
    assert len(batch_orders(engine, again.id)) == 2


def test_investigate_queues_nothing_when_the_answer_is_complete(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        scanned = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, scanned, FIXED, tmp_path / "a", locked=True)

    service = filled(engine, tool, objects)
    assert service.impact(CVE).complete is True
    assert service.investigate(CVE, OPERATOR) == InvestigationPlan(batch=None)


def test_investigate_needs_the_ops_door(engine: Engine) -> None:
    with pytest.raises(ConfigError):
        exposure(engine, Tool(), InMemoryObjectStore()).investigate(CVE, OPERATOR)


def test_investigate_refuses_an_advisory_naming_nothing_modelled(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        default_ref(uow, Seed(uow))  # a gap exists, but nothing the advisory names can close it
    service = filled(engine, tool, objects, NOTHING)
    assert service.investigate(NOTHING.identifier, OPERATOR) == InvestigationPlan(batch=None)
    assert no_batch(engine, service.impact(NOTHING.identifier).advisory_id)


def test_a_repository_the_policy_wont_take_is_skipped_not_fatal(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        good = seed.repository()
        uow.commit()
        default_ref(uow, seed, repository=good)
        never_onboarded = seed.repository()  # a branch line, but no imported default line
        uow.commit()
        seed.repository_ref(repository=never_onboarded, name="release-4.16")

    service = filled(engine, tool, objects)
    batch = service.investigate(CVE, OPERATOR).batch
    assert batch is not None and batch.id is not None
    assert sorted(batch_orders(engine, batch.id)) == [
        ("manifest_sbom", good.id, "planned"),
        ("repo_state", good.id, "planned"),
    ]  # the never-onboarded repository's gap stays, never blocking the rest


def test_an_investigate_denied_everywhere_returns_no_batch(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        never_onboarded = seed.repository()  # a branch line, but no imported default line
        uow.commit()
        seed.repository_ref(repository=never_onboarded, name="release-4.16")

    service = filled(engine, tool, objects)
    assert service.investigate(CVE, OPERATOR).batch is None
    assert no_batch(engine, service.impact(CVE).advisory_id)


def test_investigate_analyzes_where_evidence_is_due_and_scans_where_a_scan_is(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        analysis_repo, scan_repo = seed.repository(), seed.repository()
        uow.commit()
        head = default_ref(uow, seed, repository=analysis_repo)
        default_ref(uow, seed, repository=scan_repo)  # never scanned: a scan's gap
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)
    recorded_inconclusive(exposure(engine, tool, objects, findings=True), head)

    service = filled(engine, tool, objects)
    rows = {b.repository_ref_id: b for g in service.impact(CVE).repositories for b in g.branches}
    assert (rows[head].state, rows[head].gap) == (ImpactState.UNDETERMINED, ImpactGap.ANALYSIS)
    plan = service.investigate(CVE, OPERATOR, [analysis_repo.id])
    assert plan.batch is not None and plan.batch.id is not None
    assert planned(plan) == {
        analysis_repo.id: (InvestigateAction.ANALYSIS, InvestigateReason.EVIDENCE_DUE)
    }
    assert batch_orders(engine, plan.batch.id) == [("impact_evidence", analysis_repo.id, "planned")]
    # a second request while it runs joins the same batch, queueing only what it lacks
    again = service.investigate(CVE, OPERATOR)
    assert again.batch is not None and again.batch.id == plan.batch.id
    assert planned(again)[scan_repo.id] == SCAN
    assert len(batch_orders(engine, plan.batch.id)) == 3


def test_without_ids_the_answers_gap_and_evidence_due_repositories_are_planned(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        held, fixed, unscanned = seed.repository(), seed.repository(), seed.repository()
        uow.commit()
        held_ref = default_ref(uow, seed, repository=held)
        fixed_ref = default_ref(uow, seed, repository=fixed)
        default_ref(uow, seed, repository=unscanned)
    ingest(engine, tool, objects, held_ref, AFFECTED, tmp_path / "a", locked=True)
    ingest(engine, tool, objects, fixed_ref, FIXED, tmp_path / "b", locked=True)

    service = filled(engine, tool, objects)
    # in range on the manifest alone, an analysis can change the row: planned though no gap
    analysis = (InvestigateAction.ANALYSIS, InvestigateReason.EVIDENCE_DUE)
    assert planned(service.investigate(CVE, OPERATOR)) == {unscanned.id: SCAN, held.id: analysis}
    # named, a judged repository with nothing due is planned too, saying so
    assert planned(service.investigate(CVE, OPERATOR, [fixed.id])) == {
        fixed.id: (InvestigateAction.NONE, InvestigateReason.UP_TO_DATE)
    }


def test_a_gap_no_order_closes_is_planned_with_its_reason(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        unlocked, maven = seed.repository(), seed.repository()
        uow.commit()
        unlocked_ref = default_ref(uow, seed, repository=unlocked)
        maven_ref = default_ref(uow, seed, repository=maven)
    ingest(engine, tool, objects, unlocked_ref, OTHER_NPM, tmp_path / "a", locked=False)
    ingest(engine, tool, objects, maven_ref, OTHER_NPM, tmp_path / "b", locked=True)

    plan = filled(engine, tool, objects).investigate(CVE, OPERATOR)
    assert plan.batch is None
    assert planned(plan) == {
        unlocked.id: (InvestigateAction.NONE, InvestigateReason.REPOSITORY_GAP)
    }
    plan = filled(engine, tool, objects, LIB).investigate(LIB.identifier, OPERATOR)
    assert plan.batch is None
    assert planned(plan)[maven.id] == (InvestigateAction.NONE, InvestigateReason.TOOL_GAP)


def test_a_scan_due_repository_this_answer_doesnt_need_is_never_scanned(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    service = filled(engine, tool, objects)
    sbom = service.ingest_sbom(FIXED, head)
    with SqlTraustUnitOfWork(engine) as uow:
        ref = uow.repository_refs.get(head)
        old = Seed(uow).assessment(
            ref,
            kind=AssessmentKind.MANIFEST_SBOM,
            assessor="traust-manifest-coverage",
            assessor_version="3",
        )
        document = ManifestCoverageArtifact.from_document(
            {
                "artifact": "manifest-coverage",
                "tool": {"name": "syft", "version": "1.51.1"},
                "assessment_id": str(old.id),
                "sbom_id": str(sbom.id),
                "unresolved": {},
            }
        )
        service._attach_document(uow, old, document)
        uow.repository_refs.update(ref.model_copy(update={"manifest_sbom_assessment_id": old.id}))
        uow.commit()
        ref = uow.repository_refs.get(head)
    # an older probe's scan is due fleet-wide, but it judges this advisory: no plan (V4)
    assert service.manifest_scan_due([ref]) == {head}
    assert service.impact(CVE).complete is True
    assert service.investigate(CVE, OPERATOR) == InvestigationPlan(batch=None)


def test_work_already_open_anywhere_is_not_queued_again_and_starts_no_batch(
    engine: Engine,
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    repo = unscanned_repo(engine)
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        for asset in ("repo_state", "manifest_sbom"):  # the scheduler's, in no batch
            seed.run_order(repository_id=repo.id, asset=asset, state="queued")
        uow.commit()
    service = filled(engine, tool, objects)
    plan = service.investigate(CVE, OPERATOR)
    assert planned(plan) == {repo.id: SCAN}
    assert plan.batch is None


class DenyingOps(OpsService):
    """The real ops door, denying every request on the named repositories."""

    def __init__(self, *args: Any, denied: Collection[UUID | None], **kw: Any) -> None:
        super().__init__(*args, **kw)
        self.denied = set(denied)

    def preflight(self, request: PreflightRequest, principal: Principal) -> PreflightResult:
        if request.repository_id in self.denied:
            raise PolicyDenied((DenyIssue(code=DenyCode.ROLE_DENIED, detail="not granted"),))
        return super().preflight(request, principal)


def denying(engine: Engine, objects: InMemoryObjectStore, *denied: UUID | None) -> ExposureService:
    return filled(engine, Tool(), objects, ops_type=DenyingOps, denied=denied)


def test_a_preflight_denied_repository_is_skipped_not_fatal(engine: Engine) -> None:
    objects = InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        mine, theirs = seed.repository(), seed.repository()
        uow.commit()
        default_ref(uow, seed, repository=mine)
        default_ref(uow, seed, repository=theirs)

    plan = denying(engine, objects, theirs.id).investigate(CVE, OPERATOR)
    assert plan.batch is not None and plan.batch.id is not None
    assert sorted(batch_orders(engine, plan.batch.id)) == [
        ("manifest_sbom", mine.id, "planned"),
        ("repo_state", mine.id, "planned"),
    ]


def test_a_caller_denied_everywhere_gets_no_batch_and_leaves_none(engine: Engine) -> None:
    objects = InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        uow.commit()
        default_ref(uow, seed, repository=repo)

    service = denying(engine, objects, repo.id)
    assert service.investigate(CVE, OPERATOR).batch is None
    assert no_batch(engine, service.impact(CVE).advisory_id)


def test_a_denied_repository_never_appears_in_the_plan(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        mine, theirs, unlocked = seed.repository(), seed.repository(), seed.repository()
        uow.commit()
        default_ref(uow, seed, repository=mine)
        default_ref(uow, seed, repository=theirs)
        unlocked_ref = default_ref(uow, seed, repository=unlocked)
    ingest(engine, tool, objects, unlocked_ref, OTHER_NPM, tmp_path / "a", locked=False)

    service = denying(engine, objects, theirs.id, unlocked.id)
    # a repository the caller may not ask about is absent, whatever its action
    assert planned(service.investigate(CVE, OPERATOR)) == {mine.id: SCAN}
    assert service.investigate(CVE, OPERATOR, [theirs.id, unlocked.id]) == InvestigationPlan(
        batch=None
    )


def finish(service: ExposureService, engine: Engine, batch_id: UUID, asset: str) -> None:
    """Lease and succeed the batch's open `asset` order through the real ops door."""
    ops = service._require_ops()
    with SqlTraustUnitOfWork(engine) as uow:
        for order in uow.run_orders.list_for_batch(batch_id):
            state = OrderState.QUEUED if order.asset == asset else OrderState.SUCCEEDED
            uow.run_orders.update(order.model_copy(update={"state": state}))
        uow.commit()
    order = ops.claim(WorkerId("w1"), timedelta(minutes=5))
    assert order is not None and order.asset == asset
    ops.complete(order.id, WorkerId("w1"), JobResult.succeeded(), lease_generation=1)  # type: ignore[arg-type]


def chained(engine: Engine, objects: InMemoryObjectStore, tool: Tool) -> ExposureService:
    service = filled(engine, tool, objects)
    service._require_ops().on_complete(IMPACT_INVESTIGATE, service.chain)
    return service


def scanned_by_investigate(
    engine: Engine, tmp_path: Path, sbom: bytes, *, hooked: bool = True
) -> tuple[ExposureService, UUID, UUID, UUID]:
    """An investigation's scan of one repository, finished with `sbom`: (service, batch,
    repo, head)."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        uow.commit()
        head = default_ref(uow, seed, repository=repo)
    service = chained(engine, objects, tool) if hooked else filled(engine, tool, objects)
    batch = service.investigate(CVE, OPERATOR).batch
    assert batch is not None and batch.id is not None and repo.id is not None
    ingest(engine, tool, objects, head, sbom, tmp_path / "a", locked=True)  # the scan's work
    finish(service, engine, batch.id, "manifest_sbom")
    return service, batch.id, repo.id, head


def test_a_finished_scan_holding_a_named_package_queues_the_analysis_into_its_batch(
    engine: Engine, tmp_path: Path
) -> None:
    _, batch_id, repo_id, _ = scanned_by_investigate(engine, tmp_path, AFFECTED)
    assert ("impact_evidence", repo_id, "planned") in batch_orders(engine, batch_id)
    with SqlTraustUnitOfWork(engine) as uow:
        orders = uow.run_orders.list_for_batch(batch_id)
    [evidence] = [o for o in orders if o.asset == "impact_evidence"]
    assert evidence.requested_by == OPERATOR.ref  # the person who asked, not a machine


def test_a_fixed_version_still_chains_but_its_analysis_finds_nothing_due(
    engine: Engine, tmp_path: Path
) -> None:
    # the hook reads only what core keeps (no ranges): the evidence asset's gate decides
    service, batch_id, repo_id, head = scanned_by_investigate(engine, tmp_path, FIXED)
    assert ("impact_evidence", repo_id, "planned") in batch_orders(engine, batch_id)
    assert service.evidence_due([head]) == {head: ()}


@pytest.mark.parametrize(("hooked", "sbom"), [(True, OTHER_NPM), (False, AFFECTED)])
def test_a_finished_scan_queues_nothing_without_the_hook_or_a_named_package(
    engine: Engine, tmp_path: Path, hooked: bool, sbom: bytes
) -> None:
    _, batch_id, _, _ = scanned_by_investigate(engine, tmp_path, sbom, hooked=hooked)
    assert [a for a, _, _ in batch_orders(engine, batch_id)] == ["repo_state", "manifest_sbom"]


def test_the_answer_shows_each_repositorys_open_work_whoever_queued_it(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        asked, scheduled, idle = seed.repository(), seed.repository(), seed.repository()
        uow.commit()
        for repo in (asked, scheduled, idle):
            default_ref(uow, seed, repository=repo)
        # the scheduler's order (no batch, another requester) counts as much as a person's
        seed.run_order(repository_id=scheduled.id, asset="manifest_sbom", state="queued")
        seed.run_order(repository_id=idle.id, asset="manifest_sbom", state="succeeded")
        seed.run_order(repository_id=idle.id, asset="triage", state="queued")  # not this answer's
        uow.commit()
    service = filled(engine, tool, objects)
    service.investigate(CVE, OPERATOR, [asked.id])

    groups = {g.repository_id: g for g in service.impact(CVE).repositories}
    assert sorted((p.asset, p.state) for p in groups[asked.id].pending) == [
        ("manifest_sbom", OrderState.PLANNED),
        ("repo_state", OrderState.PLANNED),
    ]
    [work] = groups[scheduled.id].pending
    assert (work.asset, work.state) == ("manifest_sbom", OrderState.QUEUED)
    assert work.queued_at is not None
    assert groups[idle.id].pending == ()
    # without the ops door the answer still reads, naming no work
    assert all(g.pending == () for g in exposure(engine, tool, objects).impact(CVE).repositories)


def test_the_answer_counts_the_investigations_people_asked_for(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        uow.commit()
        default_ref(uow, seed, repository=repo)
    service = filled(engine, tool, objects)
    assert service.impact(CVE).manual_investigations == 0

    first = service.investigate(CVE, OPERATOR).batch
    assert first is not None and first.id is not None
    service.investigate(CVE, OPERATOR)  # joins the running batch: no new record, not counted
    assert service.impact(CVE).manual_investigations == 1
    with SqlTraustUnitOfWork(engine) as uow:
        for order in uow.run_orders.list_for_batch(first.id):
            uow.run_orders.update(order.model_copy(update={"state": OrderState.SUCCEEDED}))
        # a machine's investigate batch is automation, not a person's ask
        seed = Seed(uow)
        machine = seed.run_batch(
            kind=IMPACT_INVESTIGATE, period=f"{first.period.rpartition('/')[0]}/9"
        )
        seed.run_order(run_batch_id=machine.id, requested_by="machine:bot", state="succeeded")
        uow.commit()
    service.investigate(CVE, OPERATOR)
    assert service.impact(CVE).manual_investigations == 2
    assert exposure(engine, tool, objects).impact(CVE).manual_investigations is None  # no ops door
    # fleet-wide, so never told to a scoped caller
    assert service.impact(CVE, repository_ids=[repo.id]).manual_investigations is None


def test_an_investigate_forces_a_head_the_pass_would_skip(engine: Engine, tmp_path: Path) -> None:
    """The hourly pass doesn't retry a head the tools left inconclusive; an Investigate
    is the click that names the work, so its repository plans the analysis again."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        uow.commit()
        head = default_ref(uow, seed, repository=repo)
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)

    service = filled(engine, tool, objects)
    recorded_inconclusive(service, head)
    assert service.evidence_due([head])[head] == ()  # the pass's gate skips it

    plan = service.investigate(CVE, OPERATOR, [repo.id])
    assert plan.batch is not None and plan.batch.id is not None
    assert planned(plan) == {repo.id: (InvestigateAction.ANALYSIS, InvestigateReason.EVIDENCE_DUE)}
    assert ("impact_evidence", repo.id, "planned") in batch_orders(engine, plan.batch.id)


def test_only_an_investigates_order_reopens_a_degraded_head(engine: Engine, tmp_path: Path) -> None:
    """A degraded head is not due again whoever runs the analysis: a scheduled order never
    reopens it, and the Investigate re-queueing it names the work, so its order does."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        uow.commit()
        head = default_ref(uow, seed, repository=repo)
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)

    service = filled(engine, tool, objects)
    recorded_inconclusive(service, head)
    assert service.evidence_due([head])[head] == ()  # the pass's gate skips it

    plan = service.investigate(CVE, OPERATOR, [repo.id])
    assert plan.batch is not None and plan.batch.id is not None
    with SqlTraustUnitOfWork(engine) as uow:
        [evidence] = [
            o for o in uow.run_orders.list_for_batch(plan.batch.id) if o.asset == "impact_evidence"
        ]
    # the analysis an Investigate queued is named work: its order reopens the degraded head
    assert service.evidence_due([head], run_order_id=evidence.id)[head] == (CVE,)

    with SqlTraustUnitOfWork(engine) as uow:
        scheduled = Seed(uow).run_order(
            repository_id=repo.id, asset="impact_evidence", state="queued"
        )
        uow.commit()
    # a scheduled order carries no batch: it never forces a degraded head
    assert service.evidence_due([head], run_order_id=scheduled.id)[head] == ()
