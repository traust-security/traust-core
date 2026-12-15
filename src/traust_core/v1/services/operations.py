from __future__ import annotations

import json
import logging
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import Decimal
from itertools import product
from statistics import median
from typing import Any, Final, NamedTuple, Protocol, TypeVar
from uuid import UUID

from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UnresolvedTargetError,
    ValidationError,
)
from traust_core.v1.models.artifacts import RunManifestArtifact
from traust_core.v1.models.common import Page, PageRequest, Provenance, TimeBucket, TimeWindow
from traust_core.v1.models.component_target import (
    ComponentTarget,
    ComponentTargetRequest,
    UnresolvedTargetReason,
    canonical_component_purl,
    normalize_component_commit,
    normalize_module_path,
)
from traust_core.v1.models.identity import Principal, ref_is_human
from traust_core.v1.models.inventory import DEFAULT_FORGE_HOSTS
from traust_core.v1.models.operations import (
    DOOR_ONLY_ASSETS,
    FEED_ORDER_STATES,
    FINISHED_ORDER_STATES,
    IMPACT_INVESTIGATE,
    MAX_ORDER_QUERY_IDS,
    REMEDIATE_FINDING,
    SPEND_UNPRICED,
    WITHHOLDING_ENFORCEMENT,
    AssetName,
    AssetRequest,
    Budget,
    BudgetStatus,
    BudgetVerdict,
    ConfigDigest,
    DegradedKey,
    DenyCode,
    DenyIssue,
    FeedEvent,
    Freshness,
    JobResult,
    LaneCost,
    LaneName,
    ModelName,
    ModelUsage,
    OrderFilter,
    OrderManifest,
    OrderProgress,
    OrderQueryItem,
    OrderQueryPage,
    OrderQueryPosition,
    OrderQueryRequest,
    OrderReason,
    OrderRequest,
    OrderState,
    PreflightRequest,
    PreflightResult,
    RecordingStartScope,
    RecordKind,
    Refusal,
    RescanEventSource,
    Route,
    RunBatch,
    RunOrder,
    SchedulePlan,
    SessionRecord,
    SpendAttribution,
    SpendBreakdown,
    SpendDimension,
    SpendEvent,
    SpendFilter,
    SpendRollup,
    SpendSource,
    StaleItem,
    ThroughputPoint,
    TokenUsage,
    UsageDimension,
    UsageRollup,
    WorkerId,
    WorkLane,
)
from traust_core.v1.models.values import GitSha, HttpsRepoUrl, LocalRepoUrl
from traust_core.v1.models.vocabulary import (
    ActorKind,
    AssessmentKind,
    SourceType,
)
from traust_core.v1.providers.clock import Clock
from traust_core.v1.providers.feeds import FeedStatus
from traust_core.v1.providers.model_catalog import ModelCatalog, ModelSpec
from traust_core.v1.providers.sources import CheckoutRequest, Checkouts
from traust_core.v1.providers.tools import DatabaseStatus
from traust_core.v1.repositories.traust_ops import OpsUnitOfWork
from traust_core.v1.repositories.traust_ops.run_batch import series_number
from traust_core.v1.services.artifact_publishing import (
    ArtifactPublisher,
    AssessmentLog,
    StagedArtifact,
)
from traust_core.v1.services.assessment import AssessmentService
from traust_core.v1.services.component_target import ComponentTargetResolver
from traust_core.v1.services.portfolio import Inventory, PortfolioService
from traust_core.v1.services.provider_catalog import ProviderBinding, ProviderCatalog

log = logging.getLogger(__name__)

_RECORDING_SOURCES: Final[Mapping[RecordKind, SourceType]] = {
    RecordKind.ASSESSMENT: SourceType.VULN_SCAN_REPORT,
    RecordKind.TRIAGE: SourceType.TRIAGE_REPORT,
    RecordKind.VALIDATION: SourceType.VALIDATION_REPORT,
    RecordKind.VERIFICATION: SourceType.VERIFICATION_REPORT,
    # NEED(contracts: remediation source type): contracts' source-type has no remediation
    # value; the remediation report records under its triage source until one lands.
    RecordKind.REMEDIATION: SourceType.TRIAGE_REPORT,
}

# A stage may run only after its predecessor left a completed order for the subject. Stages
# are record kinds and the deployment's recording config names each kind's assets, so the gate
# follows the configured names (one deployment's assessments run as "audit", another's as
# "assessment"). Remediation orders ride the triage allowlist until contracts grows a
# recording.remediation section; its predecessor is the triage stage minus the remediation asset
# itself, and verification needs remediation completed — only REMEDIATE_FINDING satisfies it,
# not the allowlist's ordinary triage names. A predecessor the deployment does not wire is not
# required: the gate enforces what the config declares. Remediation's plan-level gate is a
# disposition, which lives on the findings service behind OpsService (a wiring cycle), so a
# finished triage order is its record until that door is reachable.
_PRIOR_RECORD_KIND: Final[Mapping[RecordKind, RecordKind]] = {
    RecordKind.TRIAGE: RecordKind.ASSESSMENT,
    RecordKind.REMEDIATION: RecordKind.TRIAGE,
    RecordKind.VALIDATION: RecordKind.TRIAGE,
    RecordKind.VERIFICATION: RecordKind.REMEDIATION,
}

# Ordering counts a predecessor that actually ran. FINISHED_ORDER_STATES also covers refused,
# withheld and failed orders (they finished as orders, not as work); a failed assessment must
# not unlock triage.
_COMPLETED_ORDER_STATES: Final[tuple[OrderState, ...]] = (
    OrderState.SUCCEEDED,
    OrderState.DEGRADED,
)
_TRANSIENT_ORDER_REQUEST_FIELDS: Final[frozenset[str]] = frozenset(
    {"target_release_ref", "target_provenance"}
)

S = TypeVar("S", contravariant=True)
E = TypeVar("E", contravariant=True)
Change = Callable[[dict[str, Any]], dict[str, Any]]


def _classifiers(
    *, lane: object = None, event_source: object = None, reason: object = None
) -> None:
    for enum, value in ((WorkLane, lane), (RescanEventSource, event_source), (OrderReason, reason)):
        if value is not None:
            try:
                enum(value)
            except (TypeError, ValueError) as error:
                raise ValidationError(f"{enum.__name__}: unregistered value {value!r}") from error


# An order that has not finished: planned, awaiting approval, queued or leased.
_OPEN = frozenset(
    {OrderState.PLANNED, OrderState.AWAITING_APPROVAL, OrderState.QUEUED, OrderState.LEASED}
)


def _recording_principal(principal: Principal) -> Principal:
    principal = Principal.model_validate(dict(principal))
    if principal.kind != ActorKind.MACHINE or principal.verified_by is None:
        raise ForbiddenError("recording requires a verified machine identity")
    return principal


@dataclass(frozen=True, slots=True)
class _Lease:
    worker: WorkerId
    generation: int

    def __post_init__(self) -> None:
        if not self.worker:
            raise ValidationError("lease operation requires the lease holder")
        if type(self.generation) is not int or self.generation <= 0:
            raise ValidationError("lease_generation must be a positive integer")

    def require(self, order: RunOrder, now: datetime) -> None:
        _require(order, OrderState.LEASED)
        if order.lease_holder != self.worker:
            raise ConflictError(f"order {order.id}: lease belongs to another worker")
        if order.lease_generation != self.generation:
            raise ConflictError(f"order {order.id}: stale lease generation")
        if order.lease_expires_at is None or order.lease_expires_at <= now:
            raise ConflictError(f"order {order.id}: lease expired")

    def replay(self, order: RunOrder, outcome: OrderState) -> RunOrder:
        _require(order, outcome)
        if order.lease_generation != self.generation or order.completed_by != self.worker:
            raise ConflictError(f"order {order.id}: completion belongs to another lease")
        return order


class Materializer(Protocol):
    asset: AssetName

    def materialize(self, request: AssetRequest) -> JobResult: ...


class Router(Protocol[S, E]):
    """A pack's routing policy: the subject's routes, first the decision table's (its lane may be
    None), then any additive lanes; the engine plans one order per route with a lane."""

    def route(
        self, state: S, events: Sequence[E], refusals: Sequence[Refusal]
    ) -> tuple[Route, ...]: ...


_OPEN_WORK_PAGE = 500
CompletionHook = Callable[[RunOrder, RunBatch], None]


class PolicyDenied(ForbiddenError):
    """A policy gate refused the action; every issue carries a deny code the envelope shows."""

    def __init__(self, issues: Sequence[DenyIssue]) -> None:
        super().__init__("; ".join(f"{issue.code}: {issue.detail}" for issue in issues))
        self.deny_issues = tuple(issues)

    @property
    def deny_code(self) -> DenyCode:
        return self.deny_issues[0].code


def _binding_form(target: ComponentTarget) -> ComponentTarget:
    """A verified target as recording binds it: every verified field, the PURL canonical."""
    return target.model_copy(update={"purl": canonical_component_purl(target.purl)})


def _refuse_door_only(asset: AssetName) -> None:
    if asset in DOOR_ONLY_ASSETS:
        raise ForbiddenError(
            f"{asset} is queued only by its scheduling door: POST /v1/remediations"
        )


class _ForkFacts(NamedTuple):
    """A scheduled fix's fork facts, as RunOrder types them (`plan_fix` only)."""

    url: str
    branch: str
    scheduled_at: datetime


class OpsService:
    def __init__(
        self,
        uow: OpsUnitOfWork,
        clock: Clock,
        manifests: ArtifactPublisher,
        *,
        degraded_keys: Callable[[], Collection[str]] = tuple,
        spend: SpendService | None = None,
        recording_assets: Mapping[RecordKind | str, Collection[str]] | None = None,
        recording_starts: Sequence[RecordingStartScope] = (),
        inventory: Inventory | None = None,
        assessments: AssessmentLog | None = None,
        checkouts: Checkouts | None = None,
        component_targets: ComponentTargetResolver | None = None,
        hosts: Mapping[str, str] | None = None,
    ) -> None:
        if getattr(manifests, "_uow", uow) is not uow:
            # completion and moves publish the run manifest inside the order transaction, so a
            # refused one rolls it back; a publisher on another unit of work can't share that
            raise ConfigError("the run-manifest publisher must share the ops unit of work")
        self._uow = uow
        self._clock = clock
        self._manifests = manifests
        self._config_manifests: dict[tuple[ConfigDigest, ...], UUID] = {}
        self._degraded_keys = degraded_keys
        self._spend = spend or SpendService(uow, clock, ())
        # The context hands config sections as plain strings; an unknown kind is a typo in
        # the wiring, refused here rather than silently ungating a stage.
        self._recording_assets = {
            RecordKind(kind): frozenset(assets) for kind, assets in (recording_assets or {}).items()
        }
        self._recording_starts = tuple(recording_starts)
        self._inventory = inventory
        self._assessments = assessments
        self._checkouts = checkouts
        self._component_targets = component_targets
        self._hosts = dict(hosts or DEFAULT_FORGE_HOSTS)
        self._completion_hooks: dict[str, list[CompletionHook]] = defaultdict(list)

    def submit(
        self,
        request: OrderRequest,
        principal: Principal,
        config: Sequence[ConfigDigest] = (),
        *,
        batch: RunBatch | None = None,
    ) -> RunOrder:
        """Store the order a person asked for as planned, with the config it must run under in
        its run manifest; the engine's admission (pack menu, approval holds, budget) queues it.
        A batch the caller names may not be an investigation's — only the Investigate door
        joins those, passing its own `batch` — and must exist."""
        self._check_request(request, principal)
        _refuse_door_only(request.asset)
        if batch is not None:
            request = request.model_copy(update={"run_batch_id": batch.id})
        else:
            self._check_named_batch(request)
        return self._store(request, principal, config, OrderState.PLANNED)

    def _check_named_batch(self, request: OrderRequest) -> None:
        """A caller-named batch must exist and not be an investigation's: run_batch_id is an
        order's provenance, and an impact_investigate batch is joined through the Investigate
        door alone (core-verified-actor-and-domain-authority)."""
        if request.run_batch_id is None:
            return
        try:
            with self._uow as uow:
                named = uow.run_batches.get(request.run_batch_id)
        except NotFoundError as e:
            raise ValidationError(f"batch {request.run_batch_id}: no such batch") from e
        if named.kind == IMPACT_INVESTIGATE:
            raise ForbiddenError(
                f"batch {named.id}: an impact_investigate batch joins through the Investigate "
                "door alone"
            )

    def schedule_fix(
        self, request: OrderRequest, principal: Principal, fork_url: str, fork_branch: str
    ) -> RunOrder:
        """Queue a scheduled fix's order with its fork facts (RemediationSchedulingService only:
        it checked them against ForkPolicy and git's branch rules), stamped as checked."""
        if request.asset != "remediate_finding" or request.work_item_id is None:
            raise ValidationError("fork facts ride only a remediate_finding order naming its item")
        self._check_request(request, principal)
        return self._store(
            request,
            principal,
            (),
            OrderState.QUEUED,
            fork_url=fork_url,
            fork_branch=fork_branch,
            fork_scheduled_at=self._clock.now(),
        )

    def _check_request(self, request: OrderRequest, principal: Principal) -> None:
        issues = self._policy_issues(
            asset=request.asset,
            repository_id=request.repository_id,
            lane=request.lane,
            principal=principal,
        )
        if issues:
            raise PolicyDenied(issues)
        _classifiers(lane=request.lane, event_source=request.event_source)
        self._check_work_item(request)

    def _store(
        self,
        request: OrderRequest,
        principal: Principal,
        config: Sequence[ConfigDigest],
        state: OrderState,
        **fork: object,
    ) -> RunOrder:
        request, resolved_target = self._resolve_component_target(request)
        order = RunOrder(
            **request.model_dump(exclude=_TRANSIENT_ORDER_REQUEST_FIELDS),
            **self._initial_manifest(tuple(config), resolved_target),
            **fork,
            state=state,
            requested_by=principal.ref,
        )
        with self._uow as uow:
            saved = uow.run_orders.add(order)
            uow.commit()
        self._uow.after_commit(
            lambda: log.info(
                "order %s %s actor_kind=%s",
                saved.id,
                saved.state,
                principal.kind,
                extra={"order_id": str(saved.id), "actor_kind": str(principal.kind)},
            )
        )
        return saved

    def _check_work_item(self, request: OrderRequest) -> None:
        """An order names a remediation work item on its own repository, or none: the runner
        prepares the item the order names."""
        if request.work_item_id is None:
            return
        if self._inventory is None or self._assessments is None:
            raise ConfigError(
                "an order naming a work item requires inventory reads (Context wires them)"
            )
        found = self._assessments.list_by_ids({request.work_item_id})
        if (
            not found
            or found[0].kind != AssessmentKind.REMEDIATION
            or (
                self._inventory.get_ref(found[0].repository_ref_id).repository_id
                != request.repository_id
            )
        ):
            raise ValidationError(
                f"work item {request.work_item_id} is not a remediation work item of "
                f"repository {request.repository_id}"
            )

    def _resolve_component_target(
        self, request: OrderRequest
    ) -> tuple[OrderRequest, ComponentTarget | None]:
        """Resolve and verify a component PURL target against the registered repository at its
        pinned SHA before queueing or leasing, replacing caller fields with the server-verified
        tuple. Fails closed when checkout/resolver wiring is absent or verification fails."""
        if request.target_purl is None:
            return request, None
        if self._inventory is None or self._checkouts is None or self._component_targets is None:
            raise ConfigError(
                "component target orders require inventory, checkouts, and component_targets "
                "(Context wires them)"
            )
        assert request.repository_id is not None and request.target_sha is not None
        repo = self._inventory.get_repository(request.repository_id)
        try:
            sha = GitSha.parse(normalize_component_commit(request.target_sha))
        except ValidationError as e:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.MISSING_PIN,
                f"invalid target_sha {request.target_sha!r}: {e}",
            ) from e
        origin = (
            LocalRepoUrl.parse(repo.url)
            if repo.url.startswith(("file:", "/"))
            else HttpsRepoUrl.parse(repo.url, self._hosts)
        )
        target_request = ComponentTargetRequest(
            purl=request.target_purl,
            repository=repo.url,
            commit=str(sha),
            release_ref=request.target_release_ref,
            module_path=request.target_module_path,
            provenance_record=request.target_provenance,
        )
        refreshed = False
        while True:
            try:
                workspace = self._checkouts.checkout(
                    CheckoutRequest(repo=origin, ref=sha, shared=True, refresh_tags=refreshed)
                ).data
            except NotFoundError as e:
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.TAG_COMMIT_MISMATCH,
                    f"pinned commit {sha} could not be checked out from {repo.url}: {e}",
                ) from e
            try:
                resolved = self._component_targets.resolve(target_request, workspace.path)
                break
            except UnresolvedTargetError as e:
                if (
                    not refreshed
                    and isinstance(origin, HttpsRepoUrl)
                    and e.reason
                    in (
                        UnresolvedTargetReason.TAG_COMMIT_MISMATCH,
                        UnresolvedTargetReason.NO_MANIFEST_MATCH,
                    )
                ):
                    refreshed = True
                    continue
                raise
            finally:
                self._checkouts.release(workspace)
        updated = request.model_copy(
            update={
                "target_purl": resolved.purl,
                "target_sha": resolved.commit,
                "target_module_path": resolved.module_path,
            }
        )
        return updated, resolved

    def preflight(self, request: PreflightRequest, principal: Principal) -> PreflightResult:
        """May this stage run on this subject now: fail-fast courtesy; submit re-verifies."""
        issues = self._policy_issues(
            asset=request.asset,
            repository_id=request.repository_id,
            lane=request.lane,
            principal=principal,
        )
        if issues:
            raise PolicyDenied(issues)
        _refuse_door_only(request.asset)
        return PreflightResult(
            allowed=True,
            asset=request.asset,
            repository_id=request.repository_id,
            config_generation=request.config_generation,
            lane=request.lane,
        )

    def _policy_issues(
        self,
        *,
        asset: AssetName,
        repository_id: UUID | None,
        lane: LaneName | None,
        principal: Principal,
    ) -> tuple[DenyIssue, ...]:
        """The gates preflight reports and submit enforces: one code path, called from both."""
        if not self._may_request(asset, repository_id, principal):
            # A caller who may not ask learns nothing else about the subject, its stages or
            # the lane's spend: the role denial is the whole answer.
            return (
                DenyIssue(
                    code=DenyCode.ROLE_DENIED,
                    detail="asking for a run is a person's, or a machine granted it in "
                    "recording.start",
                ),
            )
        issues: list[DenyIssue] = []
        if repository_id is not None:
            issues.extend(self._subject_issues(repository_id))
        issues.extend(self._ordering_issues(asset, repository_id))
        if lane is not None:
            verdict = self._spend.check_budget(lane, None)
            if (
                verdict.status is BudgetStatus.OVER
                and verdict.enforcement in WITHHOLDING_ENFORCEMENT
            ):
                # No estimate exists before the run, so the gate is measured spend alone
                # (BudgetVerdict.binding also needs the estimate; a preflight cannot have one).
                # The figures stay server-side: a denial names the lane, never the amounts.
                issues.append(
                    DenyIssue(
                        code=DenyCode.BUDGET_EXHAUSTED,
                        detail=f"lane {lane} is over its monthly budget",
                    )
                )
        return tuple(issues)

    def _subject_issues(self, repository_id: UUID) -> tuple[DenyIssue, ...]:
        """The subject gate, shared by every door that starts a run: the repository must be
        registered and onboarded (an imported default line — registered alone is not a
        subject, for preflight, submit and recording start alike), and it must be in the
        planner's universe — a repository carrying the unreachable disposition (foundry
        plan repo-unreachable) is planned nothing until a person's verify clears it."""
        if self._inventory is None:
            raise ConfigError("subject checks need the inventory door")
        try:
            repository = self._inventory.get_repository(repository_id)
        except NotFoundError:
            return (
                DenyIssue(code=DenyCode.SUBJECT_UNKNOWN, detail=f"no repository {repository_id}"),
            )
        if repository.disposition is not None:
            return (
                DenyIssue(
                    code=DenyCode.SUBJECT_UNREACHABLE,
                    detail=(
                        f"repository {repository_id} is {repository.disposition.value}"
                        f" ({repository.disposition_reason or 'unknown reason'}):"
                        " verify it to return it to the planner's universe"
                    ),
                ),
            )
        if self._inventory.default_line(repository_id) is None:
            return (
                DenyIssue(
                    code=DenyCode.SUBJECT_UNKNOWN,
                    detail=f"repository {repository_id} has no imported default line",
                ),
            )
        return ()

    def _may_request(
        self, asset: AssetName, repository_id: UUID | None, principal: Principal
    ) -> bool:
        """Who may ask for a run: a verified person, or a verified machine within a
        `recording.start` grant for this asset and repository. `authorize_request` enforces this
        rule; the policy gates report it as a typed issue — one rule, two doors."""
        return principal.is_verified_human() or (
            principal.is_verified_machine()
            and repository_id is not None
            and self._in_start_scope(principal.ref, asset, repository_id)
        )

    def _ordering_issues(self, asset: AssetName, repository_id: UUID | None) -> Iterator[DenyIssue]:
        """The stage-ordering gate, from the deployment's recording config: a gated asset needs
        its predecessor's completed order on the very subject. A subjectless order cannot show
        one, so it is refused rather than queued unverified."""
        kind = self._stage_of(asset)
        if kind is None:
            return
        prior = _PRIOR_RECORD_KIND.get(kind)
        if prior is None:
            return
        prior_assets = self._recording_assets.get(prior, frozenset())
        if prior is RecordKind.REMEDIATION:
            # Verification follows remediation specifically: only the native scheduling
            # asset unlocks it, never the triage allowlist's ordinary names. A deployment
            # that wires no remediation asset leaves that alias empty, so verification's
            # prerequisite falls back to ordinary triage: a completed stage before it,
            # never nothing (Qodo 392).
            remediation = prior_assets & {REMEDIATE_FINDING}
            prior_assets = (
                remediation
                if remediation
                else self._recording_assets.get(RecordKind.TRIAGE, frozenset())
                - {REMEDIATE_FINDING}
            )
        elif kind is RecordKind.REMEDIATION:
            # Remediation rides the triage allowlist; its predecessor is triage's work,
            # not another remediation order.
            prior_assets = prior_assets - {REMEDIATE_FINDING}
        if not prior_assets:
            return  # the deployment wires no such stage: nothing to require
        if repository_id is None:
            yield DenyIssue(
                code=DenyCode.ORDERING_VIOLATED,
                detail=f"{asset} needs a repository: its {prior} prerequisite is per-subject",
            )
            return
        with self._uow as uow:
            completed = uow.run_orders.subject_has_order(
                tuple(prior_assets), repository_id, _COMPLETED_ORDER_STATES
            )
        if not completed:
            yield DenyIssue(
                code=DenyCode.ORDERING_VIOLATED,
                detail=f"{asset} needs a completed {prior} order for the subject first",
            )

    def _stage_of(self, asset: AssetName) -> RecordKind | None:
        """The one record kind an asset runs as, or None when ungated. The context copies the
        triage allowlist into a remediation key (contracts has no recording.remediation
        section yet), so that alias cannot disambiguate a name: REMEDIATE_FINDING is the only
        remediation asset, every other name resolves among the primary kinds, and an asset on
        several of those is ambiguous. RecordingConfig refuses such bindings, so more than one
        answer here means the service was wired outside the config: refuse the run rather
        than guess its stage."""
        if asset == REMEDIATE_FINDING:
            return RecordKind.REMEDIATION
        kinds = [
            RecordKind(k)
            for k, assets in self._recording_assets.items()
            if k != RecordKind.REMEDIATION and asset in assets
        ]
        if len(kinds) > 1:
            raise ConfigError(f"asset {asset} is bound to several record kinds")
        return kinds[0] if kinds else None

    def plan(
        self, request: OrderRequest, principal: Principal, config: Sequence[ConfigDigest] = ()
    ) -> RunOrder:
        """Store a routed request as planned, with the config in force (the pack version) in its
        run manifest; an open order for the same subject is re-ranked while still planned (a
        person's submitted order keeps the route they chose), otherwise returned unchanged."""
        _refuse_door_only(request.asset)
        return self._plan(request, principal, config)

    def plan_fix(
        self,
        request: OrderRequest,
        principal: Principal,
        config: Sequence[ConfigDigest],
        fork_url: str,
        fork_branch: str,
    ) -> RunOrder:
        """Plan another attempt of a scheduled fix with its fork facts (RemediationSchedulingService
        only: it re-checked them against ForkPolicy), for the engine's admission to queue."""
        if request.asset != REMEDIATE_FINDING or request.work_item_id is None:
            raise ValidationError("fork facts ride only a remediate_finding order naming its item")
        return self._plan(
            request, principal, config, _ForkFacts(fork_url, fork_branch, self._clock.now())
        )

    def _plan(
        self,
        request: OrderRequest,
        principal: Principal,
        config: Sequence[ConfigDigest],
        fork: _ForkFacts | None = None,
    ) -> RunOrder:
        _classifiers(lane=request.lane, event_source=request.event_source)
        self._check_work_item(request)
        request, resolved_target = self._resolve_component_target(request)
        manifest = self._initial_manifest(tuple(config), resolved_target)
        with self._uow.write() as uow:
            # A fix attempt is its own work item's: another effort's open order on the same
            # repository is not this attempt, so the lookup names the work item.
            current = uow.run_orders.find_open(
                request.asset,
                request.repository_id,
                None if fork is None else request.work_item_id,
                for_update=True,
                target_purl=request.target_purl,
                target_sha=request.target_sha,
            )
            if current is None:
                saved = uow.run_orders.add(
                    RunOrder(
                        **request.model_dump(exclude=_TRANSIENT_ORDER_REQUEST_FIELDS),
                        **manifest,
                        fork_url=None if fork is None else fork.url,
                        fork_branch=None if fork is None else fork.branch,
                        fork_scheduled_at=None if fork is None else fork.scheduled_at,
                        state=OrderState.PLANNED,
                        requested_by=principal.ref,
                    )
                )
            elif current.state == OrderState.PLANNED:
                current_target = (
                    current.target_purl,
                    current.target_sha,
                    current.target_module_path,
                )
                requested_target = (
                    request.target_purl,
                    request.target_sha,
                    request.target_module_path,
                )
                if current_target != requested_target:
                    raise ConflictError(
                        f"order {current.id} targets {current_target!r}, not {requested_target!r}"
                    )
                if ref_is_human(current.requested_by):
                    # A person asked for this order through the submit door, with the route they
                    # chose; the engine re-ranks only what it planned itself (a machine's ref).
                    return current
                route = request.model_dump(include={"priority", "lane", "rule", "event_source"})
                update = {**route, **manifest}
                if all(getattr(current, field) == value for field, value in update.items()):
                    return current
                saved = uow.run_orders.update(current.model_copy(update=update))
            else:
                return current
            uow.commit()
        self._uow.after_commit(
            lambda: log.info(
                "order %s planned priority=%d actor_kind=%s",
                saved.id,
                saved.priority,
                principal.kind,
                extra={"order_id": str(saved.id), "actor_kind": str(principal.kind)},
            )
        )
        return saved

    def admit(self, order_id: UUID, verdict: BudgetVerdict | None = None) -> RunOrder:
        return self._move(
            order_id, OrderState.PLANNED, {"state": OrderState.QUEUED}, _budget(verdict)
        )

    def withhold(
        self, order_id: UUID, reason: str, verdict: BudgetVerdict | None = None
    ) -> RunOrder:
        """Drop a planned order (the budget guard, a stale upstream); the next tick may plan it
        again."""
        update = {"state": OrderState.WITHHELD, "reason": reason, "finished_at": self._clock.now()}
        return self._move(order_id, OrderState.PLANNED, update, _budget(verdict))

    def request_approval(self, order_id: UUID) -> RunOrder:
        """Hold a planned order for a person (human-gated assets); `approve` queues it."""
        return self._move(order_id, OrderState.PLANNED, {"state": OrderState.AWAITING_APPROVAL})

    def subjects(
        self,
        asset: AssetName,
        states: Collection[OrderState],
        finished_after: datetime | None = None,
        reason: OrderReason | None = None,
    ) -> set[UUID | None]:
        """Repositories (None = fleet-wide) with an order of `asset` in `states`, optionally
        finished after a time or stopped for a reason: the tick's open-order, freshness, re-route
        and stale-stop checks."""
        if not states:
            raise ValidationError(f"subjects of {asset} needs at least one state")
        with self._uow as uow:
            return uow.run_orders.subjects(asset, states, finished_after, reason)

    def claim(
        self,
        worker: WorkerId,
        lease_for: timedelta,
        assets: Collection[AssetName] | None = None,
        *,
        order_id: UUID | None = None,
        mirror_affinity: bool = False,
    ) -> RunOrder | None:
        """Lease the next queued order, or only the selected queued ID; an empty `assets`
        claims nothing.

        `mirror_affinity` bounds the next-order selection to what the claiming worker
        can take right now: a queued order whose repository another worker's live
        lease holds (its node already fetched the repository's mirror) is skipped for
        a later free one, and so is one whose (asset, repository) pair an open order
        still gates (planned or awaiting approval: a pair at its budget gate keeps
        its queued sibling waiting). A leased sibling is no gate — the holder's own
        lease never blocks it. That rule is what the engine's runner once read every
        open order to apply — the pre-walk that materialized ~10⁸ rows a day on
        production — now answered inside the claim. A named `order_id` is claimed as
        asked, affinity or not: the caller picked it."""
        if assets is not None and not assets:
            return None
        with self._uow as uow:
            # Claiming sweeps: an order whose lease expired returns to the
            # queue here, in the same transaction, so a deployed server
            # needs no separate reaper loop for a dead runner's orders.
            expired = uow.run_orders.requeue_expired(self._clock.now())
            order = uow.run_orders.claim(
                worker,
                self._clock.now(),
                lease_for,
                assets,
                order_id=order_id,
                mirror_affinity=mirror_affinity,
            )
            uow.commit()
        if expired:
            log.warning("%d expired leases requeued by claim", expired)
        if order is not None:
            self._uow.after_commit(
                lambda: log.info("order %s leased", order.id, extra={"order_id": str(order.id)})
            )
        return order

    def _verified_manifest_target(self, order: RunOrder) -> ComponentTarget | None:
        """Return the Core-verified ComponentTarget stored in an existing order's run manifest."""
        if order.artifact_id is None:
            return None
        doc = json.loads(self._manifests.get(order.artifact_id).payload)
        raw_target = doc.get("component_target")
        if raw_target is None:
            return None
        return ComponentTarget.model_validate(raw_target)

    def _try_takeover_verified_component_order(
        self,
        request: OrderRequest,
        principal: Principal,
        worker: WorkerId,
        lease_for: timedelta,
    ) -> RunOrder | None:
        """Take over an existing planned/queued component order reusing its Core-verified
        manifest when the caller supplies no fresh provenance envelope or release_ref."""
        if (
            request.target_purl is None
            or request.target_provenance is not None
            or request.target_release_ref is not None
        ):
            return None
        assert request.target_sha is not None
        canon_purl = canonical_component_purl(request.target_purl)
        try:
            canon_sha = str(GitSha.parse(normalize_component_commit(request.target_sha)))
        except ValidationError as e:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.MISSING_PIN,
                f"invalid target_sha {request.target_sha!r}: {e}",
            ) from e
        req_module = (
            normalize_module_path(request.target_module_path)
            if request.target_module_path is not None
            else None
        )
        now = self._clock.now()
        with self._uow.write() as uow:
            current = uow.run_orders.find_open(
                request.asset,
                request.repository_id,
                for_update=True,
                target_purl=canon_purl,
                target_sha=canon_sha,
            )
            if current is None:
                return None
            assert current.id is not None
            current = uow.run_orders.get_for_update(current.id)
            # The start door's own rules (traust-core#551 and c129551d) hold for a component
            # takeover too: only an admitted (queued) order is taken over, never one awaiting
            # admission or approval.
            if current.state is OrderState.AWAITING_APPROVAL:
                raise ConflictError(
                    f"order {current.id}: {current.asset} is awaiting approval — approve it "
                    f"(POST /v1/orders/{current.id}/approve) rather than take it over"
                )
            if current.state is OrderState.PLANNED:
                raise ConflictError(
                    f"order {current.id}: {current.asset} is awaiting admission — take it "
                    "over once the engine has queued it"
                )
            if current.state is not OrderState.QUEUED:
                raise ConflictError(
                    f"order {current.id}: {current.asset} is already {current.state}"
                )
            if request.work_item_id not in (None, current.work_item_id):
                raise ConflictError(
                    f"order {current.id} runs work item {current.work_item_id}, not "
                    f"{request.work_item_id}"
                )
            if req_module is not None and req_module != current.target_module_path:
                raise ConflictError(
                    f"order {current.id} targets "
                    f"{(current.target_purl, current.target_sha, current.target_module_path)!r}, "
                    f"not {(canon_purl, canon_sha, req_module)!r}"
                )
            verified = self._verified_manifest_target(current)
            if (
                verified is None
                or canonical_component_purl(verified.purl) != canon_purl
                or verified.commit.lower() != canon_sha.lower()
                or verified.module_path != current.target_module_path
            ):
                return None
            # A takeover is a new claim: its generation moves past the order's last one, so a
            # stale holder's heartbeat, completion and recordings are refused (#551).
            lease = {
                "state": OrderState.LEASED,
                "lease_holder": worker,
                "lease_generation": current.lease_generation + 1,
                "lease_expires_at": now + lease_for,
                "started_at": now,
            }
            saved = uow.run_orders.update(current.model_copy(update=lease))
            saved = uow.run_orders.get(saved.id)
            uow.commit()
        self._uow.after_commit(
            lambda: log.info(
                "order %s started actor_kind=%s",
                saved.id,
                principal.kind,
                extra={"order_id": str(saved.id), "actor_kind": str(principal.kind)},
            )
        )
        return saved

    def start(
        self, request: OrderRequest, principal: Principal, worker: WorkerId, lease_for: timedelta
    ) -> RunOrder:
        """A run its runner has already begun (by hand, or a cron job beside the engine), leased to
        `worker`: the subject's queued (admitted) order is taken over, a planned or awaiting-
        approval one never is, else a new one is stored."""
        _classifiers(lane=request.lane, event_source=request.event_source)
        self._check_work_item(request)
        taken = self._try_takeover_verified_component_order(request, principal, worker, lease_for)
        if taken is not None:
            return taken
        request, resolved_target = self._resolve_component_target(request)
        with self._uow.write() as uow:
            current = uow.run_orders.find_open(
                request.asset,
                request.repository_id,
                for_update=True,
                target_purl=request.target_purl,
                target_sha=request.target_sha,
            )
            now = self._clock.now()
            lease = {
                "state": OrderState.LEASED,
                "lease_holder": worker,
                "lease_generation": current.lease_generation + 1 if current else 1,
                "lease_expires_at": now + lease_for,
                "started_at": now,
            }
            if current is None:
                # Taking over the scheduling door's queued order below is a runner's move; only
                # a door that stores a new order refuses a door-only asset.
                _refuse_door_only(request.asset)
                order = RunOrder(
                    **request.model_dump(exclude=_TRANSIENT_ORDER_REQUEST_FIELDS),
                    **self._initial_manifest((), resolved_target),
                    **lease,
                    requested_by=principal.ref,
                )
                saved = uow.run_orders.add(order)
            else:
                assert current.id is not None
                current = uow.run_orders.get_for_update(current.id)
                if current.state is OrderState.AWAITING_APPROVAL:
                    # admission held this order for a person; the start door must not release it
                    raise ConflictError(
                        f"order {current.id}: {current.asset} is awaiting approval — approve it "
                        f"(POST /v1/orders/{current.id}/approve) rather than take it over"
                    )
                if current.state is OrderState.PLANNED:
                    # not yet admitted: the pack's menu, approval and budget haven't run on it
                    raise ConflictError(
                        f"order {current.id}: {current.asset} is awaiting admission — take it "
                        "over once the engine has queued it"
                    )
                if current.state is not OrderState.QUEUED:
                    raise ConflictError(
                        f"order {current.id}: {current.asset} is already {current.state}"
                    )
                if request.work_item_id not in (None, current.work_item_id):
                    raise ConflictError(
                        f"order {current.id} runs work item {current.work_item_id}, not "
                        f"{request.work_item_id}"
                    )
                current_target = (
                    current.target_purl,
                    current.target_sha,
                    current.target_module_path,
                )
                requested_target = (
                    request.target_purl,
                    request.target_sha,
                    request.target_module_path,
                )
                if current_target != requested_target:
                    raise ConflictError(
                        f"order {current.id} targets {current_target!r}, not {requested_target!r}"
                    )
                stored_target = self._verified_manifest_target(current)
                if (
                    resolved_target is not None
                    and stored_target is not None
                    and _binding_form(stored_target) != _binding_form(resolved_target)
                ):
                    # recording binds the whole verified target (release_ref, verification): a
                    # lease on a different one could never record, only hold the order
                    raise ConflictError(
                        f"order {current.id} was verified for release "
                        f"{stored_target.release_ref!r} ({stored_target.verification.strategy}), "
                        f"not {resolved_target.release_ref!r} "
                        f"({resolved_target.verification.strategy})"
                    )
                extra = (
                    self._initial_manifest((), resolved_target)
                    if current.artifact_id is None and resolved_target is not None
                    else {}
                )
                saved = uow.run_orders.update(current.model_copy(update={**lease, **extra}))
            saved = uow.run_orders.get(saved.id)
            uow.commit()
        self._uow.after_commit(
            lambda: log.info(
                "order %s started actor_kind=%s",
                saved.id,
                principal.kind,
                extra={"order_id": str(saved.id), "actor_kind": str(principal.kind)},
            )
        )
        return saved

    def start_recording(
        self, request: OrderRequest, principal: Principal, lease_for: timedelta
    ) -> RunOrder:
        """Start an explicitly dispatched recording run within the machine's server-owned scope."""
        principal = Principal.model_validate(dict(principal))
        if principal.kind != ActorKind.MACHINE or principal.verified_by is None:
            raise ForbiddenError("recording start requires a verified machine identity")
        if not timedelta(0) < lease_for <= timedelta(days=1):
            raise ValidationError("recording start lease must be positive and at most one day")
        if not any(
            request.asset in assets
            for kind, assets in self._recording_assets.items()
            if kind in _RECORDING_SOURCES
        ):
            raise ForbiddenError("recording start asset is not authorized for report recording")
        if request.repository_id is None or not self._in_start_scope(
            principal.ref, request.asset, request.repository_id
        ):
            raise ForbiddenError("recording start is outside the machine's asset/repository scope")
        if self._inventory is None:
            raise ConfigError("recording start requires inventory reads (Context wires them)")
        if issues := (*self._subject_issues(request.repository_id),):
            # The subject gate submit and preflight enforce; a recording start is a run, so
            # a registered-but-never-imported repository cannot lease one either.
            raise PolicyDenied(issues)
        if issues := tuple(self._ordering_issues(request.asset, request.repository_id)):
            # The same stage ordering submit and preflight enforce; a recording start is a run.
            raise PolicyDenied(issues)
        return self.start(request, principal, WorkerId(principal.ref), lease_for)

    def authorize_request(
        self, asset: AssetName, repository_id: UUID, principal: Principal
    ) -> None:
        """Who may ask for a run outside routing: a verified person (as for a direct order), or a
        verified machine within a `recording.start` grant for this asset and repository (the
        deployment's explicit machine scope; default deny)."""
        if not self._may_request(asset, repository_id, principal):
            raise ForbiddenError(
                f"not allowed to ask for {asset} on repository {repository_id}: a verified "
                "person, or a machine granted it in recording.start, may"
            )

    def authorize_write(self, asset: AssetName, repository_id: UUID, principal: Principal) -> None:
        """Who may record an operational write outside a run (a remediation outcome reported
        from filing): the same principals that may ask for the run. The record doors bind a
        lease; filing happens outside order leases, so the `recording.start` grant alone is
        the machine's scope."""
        if not self._may_request(asset, repository_id, principal):
            raise ForbiddenError(
                f"recording {asset} progress on repository {repository_id} requires a "
                "verified person, or a machine granted it in recording.start"
            )

    def authorize_recorder(self, asset: AssetName, principal: Principal) -> None:
        """The write doors' gate before their subject is read: a verified person, or a
        verified machine holding a `recording.start` grant for the asset somewhere. The
        repository scope needs the subject, so it follows the read (`authorize_write`); a
        caller refused here learns nothing about whether the subject exists."""
        if not (
            principal.is_verified_human()
            or (
                principal.is_verified_machine()
                and any(
                    scope.principal == principal.ref and asset in scope.assets
                    for scope in self._recording_starts
                )
            )
        ):
            raise ForbiddenError(
                f"recording {asset} progress requires a verified person, or a machine "
                "granted it in recording.start"
            )

    def _in_start_scope(self, ref: str, asset: AssetName, repository_id: UUID) -> bool:
        return any(
            scope.principal == ref
            and asset in scope.assets
            and (scope.all_repositories or repository_id in scope.repository_ids)
            for scope in self._recording_starts
        )

    def heartbeat(
        self, order_id: UUID, worker: WorkerId, lease_for: timedelta, *, lease_generation: int
    ) -> RunOrder:
        lease = _Lease(worker, lease_generation)
        with self._uow.write() as uow:
            order = uow.run_orders.get_for_update(order_id)
            now = self._clock.now()
            lease.require(order, now)
            saved = uow.run_orders.update(
                order.model_copy(update={"lease_expires_at": now + lease_for})
            )
            uow.commit()
        return saved

    def check_recording(
        self,
        order_id: UUID,
        principal: Principal,
        kind: RecordKind,
        repository_id: UUID,
        provenance: Provenance,
        *,
        lease_generation: int,
        target: ComponentTarget | None = None,
    ) -> RunOrder:
        """Authorize before staging bytes; recording repeats the checks under its lease lock."""
        principal = _recording_principal(principal)
        with self._uow.write() as uow:
            order = uow.run_orders.get_for_update(order_id)
            self._check_recording(
                order, principal, kind, repository_id, provenance, lease_generation, target=target
            )
        return order

    @contextmanager
    def recording(
        self,
        order_id: UUID,
        principal: Principal,
        kind: RecordKind,
        repository_id: UUID,
        provenance: Provenance,
        *,
        lease_generation: int,
        target: ComponentTarget | None = None,
    ) -> Iterator[RunOrder]:
        """Authorize and serialize one leased runner's report with its domain writes."""
        principal = _recording_principal(principal)
        with self._uow.write() as uow:
            order = uow.run_orders.get_for_update(order_id)
            self._check_recording(
                order, principal, kind, repository_id, provenance, lease_generation, target=target
            )
            yield order
            assert order.lease_expires_at is not None
            if order.lease_expires_at <= self._clock.now():
                raise ConflictError(f"order {order_id}: recording lease expired before commit")
            uow.commit()

    def check_bound(
        self,
        order_id: UUID,
        repository_id: UUID,
        *,
        worker: WorkerId,
        lease_generation: int,
        target: ComponentTarget | None = None,
    ) -> RunOrder:
        """Check before staging; bound repeats the check around the writes."""
        with self._uow.write() as uow:
            order = uow.run_orders.get_for_update(order_id)
            _Lease(worker, lease_generation).require(order, self._clock.now())
            self._require_repository(order, repository_id)
            if order.target_purl is not None or target is not None:
                self._check_target_binding(order, target)
            return order

    @contextmanager
    def bound(
        self,
        order_id: UUID,
        repository_id: UUID,
        *,
        worker: WorkerId,
        lease_generation: int,
        target: ComponentTarget | None = None,
    ) -> Iterator[RunOrder]:
        """Commit repository-scoped writes under the worker's original lease (and its
        server-resolved component target, when present)."""
        lease = _Lease(worker, lease_generation)
        with self._uow.write() as uow:
            order = uow.run_orders.get_for_update(order_id)
            lease.require(order, self._clock.now())
            self._require_repository(order, repository_id)
            if order.target_purl is not None or target is not None:
                self._check_target_binding(order, target)
            yield order
            assert order.lease_expires_at is not None
            if order.lease_expires_at <= self._clock.now():
                raise ConflictError(f"order {order_id}: recording lease expired before commit")
            uow.commit()

    def _check_recording(
        self,
        order: RunOrder,
        principal: Principal,
        kind: RecordKind,
        repository_id: UUID,
        provenance: Provenance,
        lease_generation: int,
        *,
        target: ComponentTarget | None = None,
    ) -> None:
        _require(order, OrderState.LEASED)
        if order.lease_holder != principal.ref:
            raise ForbiddenError(f"order {order.id}: recording lease belongs to another runner")
        _Lease(WorkerId(principal.ref), lease_generation).require(order, self._clock.now())
        self._require_repository(order, repository_id)
        if order.asset not in self._recording_assets.get(kind, ()):
            raise ForbiddenError(f"order {order.id}: asset is not authorized for {kind} recording")
        if provenance.run_id != order.id:
            raise ValidationError("recording provenance.run_id must equal run_order_id")
        if provenance.source != _RECORDING_SOURCES.get(kind):
            raise ValidationError("recording provenance source does not match the report kind")
        if kind == RecordKind.ASSESSMENT:
            self._check_target_binding(order, target)

    def _check_target_binding(self, order: RunOrder, target: ComponentTarget | None) -> None:
        """Bind an assessment recording to the order's server-resolved target (including manifest
        verification metadata when recorded), never only repository identity."""
        if order.target_purl is None:
            if target is not None:
                raise ForbiddenError(
                    f"order {order.id}: whole-repository order refuses component report "
                    f"for {target.purl}"
                )
            return
        if target is None:
            raise ForbiddenError(
                f"order {order.id}: component target {order.target_purl} required; "
                "report has no metadata.target"
            )
        expected_purl = canonical_component_purl(order.target_purl)
        actual_purl = canonical_component_purl(target.purl)
        expected_sha = (order.target_sha or "").lower()
        expected_path = normalize_module_path(order.target_module_path or "")
        actual_path = normalize_module_path(target.module_path)
        if (
            actual_purl != expected_purl
            or target.commit.lower() != expected_sha
            or actual_path != expected_path
        ):
            raise ForbiddenError(
                f"order {order.id}: report target ({actual_purl}, {target.commit}, {actual_path}) "
                f"does not match leased order target ({expected_purl}, {expected_sha}, "
                f"{expected_path})"
            )
        if order.artifact_id is not None:
            doc = json.loads(self._manifests.get(order.artifact_id).payload)
            raw_expected = doc.get("component_target")
            if raw_expected is not None:
                expected = ComponentTarget.model_validate(raw_expected)
                if _binding_form(target) != _binding_form(expected):
                    raise ForbiddenError(
                        f"order {order.id}: report metadata.target does not match server-resolved "
                        "manifest target verification"
                    )

    @staticmethod
    def _require_repository(order: RunOrder, repository_id: UUID) -> None:
        if order.repository_id is None or order.repository_id != repository_id:
            raise ForbiddenError(f"order {order.id}: report repository is outside its scope")

    def save_progress(
        self, order_id: UUID, progress: OrderProgress, *, worker: WorkerId, lease_generation: int
    ) -> UUID:
        """Record a leased order's progress in its run manifest; returns the manifest's id."""
        updated_at = self._clock.now().isoformat()
        entry = {**progress.model_dump(mode="json"), "updated_at": updated_at}
        saved = self._move(
            order_id,
            OrderState.LEASED,
            {},
            lambda m: {**m, "progress": entry},
            lease=_Lease(worker, lease_generation),
        )
        assert saved.artifact_id is not None
        return saved.artifact_id

    def record_session(
        self, order_id: UUID, worker: WorkerId, session: SessionRecord, *, lease_generation: int
    ) -> UUID:
        """Append runner-computed session evidence under its current lease."""
        lease = _Lease(worker, lease_generation)
        if session.lease_generation != lease_generation:
            raise ConflictError(f"order {order_id}: session evidence belongs to another lease")
        entry = session.model_dump(mode="json")

        def append(manifest: dict[str, Any]) -> dict[str, Any]:
            sessions = manifest.get("sessions", [])
            if entry in sessions:
                return manifest
            if session.executor_session is not None and any(
                prior["executor_session"] == session.executor_session for prior in sessions
            ):
                raise ConflictError(f"order {order_id}: executor session evidence changed")
            return {**manifest, "sessions": [*sessions, entry]}

        saved = self._move(order_id, OrderState.LEASED, {}, append, lease=lease)
        assert saved.artifact_id is not None
        return saved.artifact_id

    def complete(
        self, order_id: UUID, worker: WorkerId, result: JobResult, *, lease_generation: int
    ) -> RunOrder:
        """Finish the order and settle its measured usage as its spend, in one transaction; degraded
        keys, unpriced usage (`spend-unpriced`) and the run's assessment-less outputs go to its
        run manifest."""
        outcome = OrderState(result.outcome)
        lease = _Lease(worker, lease_generation)
        with self._uow.write() as uow:
            prior = uow.run_orders.get_for_update(order_id)
            if prior.state == outcome:
                return lease.replay(prior, outcome)
            now = self._clock.now()
            try:
                lease.require(prior, now)
            except ConflictError:
                self._settle_fenced_spend(uow, prior, lease, now, result.usage)
                raise
        spend, unpriced = self._spend.settlement(order_id, result.usage)
        _classifiers(reason=result.reason)
        update: dict[str, object] = {
            "state": outcome,
            "reason": result.reason,
            "lease_holder": None,
            "lease_expires_at": None,
            "completed_by": worker,
        }
        degraded = dict(result.degraded)
        gaps = {SPEND_UNPRICED: len(unpriced)} if unpriced else {}
        outputs = list(dict.fromkeys(str(o) for o in result.outputs))
        staged = (
            self._stage_manifest(
                prior.artifact_id, lambda m: self._completion(m, degraded, gaps, outputs)
            )
            if degraded or gaps or outputs
            else None
        )
        post_write_conflict = False
        try:
            with self._uow.write() as uow:
                order = uow.run_orders.get_for_update(order_id)
                if order.state == outcome:
                    return lease.replay(order, outcome)
                now = self._clock.now()
                try:
                    lease.require(order, now)
                except ConflictError:
                    self._settle_fenced_spend(uow, order, lease, now, result.usage)
                    raise
                update["finished_at"] = now
                if staged is not None:
                    if order.artifact_id != prior.artifact_id:
                        raise ConflictError(f"order {order_id}: run manifest changed while writing")
                    # Published only once the lease and manifest checks pass, inside the order
                    # transaction, so a rejected completion leaves no unattached manifest row.
                    # NEED(artifacts: orphaned object GC): its staged bytes stay unreferenced
                    # when this transaction rolls back (as for stage_companion's bytes).
                    update["artifact_id"] = self._manifests.publish_staged(staged).artifact_id
                uow.run_orders.update(order.model_copy(update=update))
                for event in spend:
                    uow.spend_events.add(event.model_copy(update={"lane": order.lane}))
                try:
                    lease.require(order, self._clock.now())
                except ConflictError:
                    post_write_conflict = True
                    raise
                # Return stored timestamps (SQLite rounds them), matching a completion retry.
                saved = uow.run_orders.get(order_id)
                uow.commit()
        except ConflictError:
            if post_write_conflict and result.usage:
                with self._uow.write() as uow:
                    latest = uow.run_orders.get_for_update(order_id)
                    self._settle_fenced_spend(uow, latest, lease, self._clock.now(), result.usage)
            raise
        self._uow.after_commit(
            lambda: log.info(
                "order %s %s", saved.id, saved.state, extra={"order_id": str(saved.id)}
            )
        )
        if degraded:
            self._uow.after_commit(
                lambda: log.warning(
                    "order %s degraded in %d categories",
                    saved.id,
                    len(degraded),
                    extra={"order_id": str(saved.id)},
                )
            )
        if unpriced:
            self._uow.after_commit(
                lambda: log.warning(
                    "order %s: %s count=%d",
                    saved.id,
                    SPEND_UNPRICED,
                    len(unpriced),
                    extra={"order_id": str(saved.id)},
                )
            )
        self._run_completion_hooks(saved)
        return saved

    def on_complete(self, batch_kind: str, hook: CompletionHook) -> None:
        """Call `hook` after an order in a batch of `batch_kind` completes: the batch's owner
        chains its next step without ops knowing that domain."""
        self._completion_hooks[batch_kind].append(hook)

    def _run_completion_hooks(self, order: RunOrder) -> None:
        if order.run_batch_id is None or not self._completion_hooks:
            return
        # the completion is committed: a failed step never fails it; a later resolve re-plans it
        try:
            with self._uow as uow:
                batch = uow.run_batches.get(order.run_batch_id)
            for hook in self._completion_hooks.get(batch.kind, ()):
                hook(order, batch)
        except PolicyDenied as e:
            log.warning("order %s: completion hook refused: %s", order.id, e)
        except Exception:
            log.exception("order %s: completion hook failed", order.id)

    def follow_up(self, order: RunOrder, asset: AssetName, priority: int) -> RunOrder | None:
        """Plan `asset` after a finished order, in its batch, on its repository, for its
        requester (who was allowed to ask); None when one is already open. The subject and
        ordering gates still apply."""
        if order.repository_id is None:
            raise ValidationError(f"order {order.id}: a follow-up needs a repository")
        _refuse_door_only(asset)
        ref = order.requested_by
        # the stored actor was verified when it asked: only its kind and grant are checked
        if not (ref_is_human(ref) or self._in_start_scope(ref, asset, order.repository_id)):
            raise PolicyDenied(
                (
                    DenyIssue(
                        code=DenyCode.ROLE_DENIED,
                        detail=f"{order.requested_by} may not ask for {asset}",
                    ),
                )
            )
        issues = (
            *self._subject_issues(order.repository_id),
            *self._ordering_issues(asset, order.repository_id),
        )
        if issues:
            raise PolicyDenied(issues)
        with self._uow.write() as uow:
            if uow.run_orders.find_open(asset, order.repository_id, for_update=True) is not None:
                return None
            saved = uow.run_orders.add(
                RunOrder(
                    asset=asset,
                    priority=priority,
                    repository_id=order.repository_id,
                    run_batch_id=order.run_batch_id,
                    state=OrderState.PLANNED,
                    requested_by=order.requested_by,
                )
            )
            uow.commit()
        self._uow.after_commit(lambda: log.info("order %s planned after %s", saved.id, order.id))
        return saved

    def _settle_fenced_spend(
        self,
        uow: OpsUnitOfWork,
        order: RunOrder,
        lease: _Lease,
        now: datetime,
        usage: Sequence[ModelUsage],
    ) -> None:
        if not usage or order.id is None:
            return
        # Only persist when run_order still proves this exact worker held this exact claim.
        # After requeue or reclaim, historical (generation, holder) pairs are not stored, so
        # unverified callers log their usage counts without writing budget-affecting SpendEvents.
        expired_holder = (
            order.state == OrderState.LEASED
            and order.lease_holder == lease.worker
            and order.lease_generation == lease.generation
            and (order.lease_expires_at is None or order.lease_expires_at <= now)
        )
        spend, unpriced = self._spend.settlement(order.id, usage)
        if not expired_holder:
            log.warning(
                "order %s fenced completion could not verify holder; dropped spend "
                "(settled=%d unpriced=%d)",
                order.id,
                len(spend),
                len(unpriced),
                extra={"order_id": str(order.id)},
            )
            return
        # The duplicate key compares occurred_at at the store's own precision
        # (`stored_instant`): a retried completion never bills twice on SQLite, whose TEXT keeps
        # milliseconds, and two distinct events stay two on PostgreSQL, which keeps microseconds.
        existing = {
            (
                e.provider,
                e.model,
                e.skill,
                e.tokens_in,
                e.tokens_out,
                e.cost_usd,
                e.occurred_at,
            )
            for e in uow.spend_events.list_for_order(order.id)
        }
        added = 0
        for event in spend:
            key = (
                event.provider,
                event.model,
                event.skill,
                event.tokens_in,
                event.tokens_out,
                event.cost_usd,
                uow.spend_events.stored_instant(event.occurred_at),
            )
            if key in existing:
                continue
            uow.spend_events.add(event.model_copy(update={"lane": order.lane}))
            existing.add(key)
            added += 1
        if added:
            # Queued before the commit, so it fires exactly when these rows commit: at once when
            # this is the outermost transaction, at the owner's commit when nested, and never
            # when the owner rolls back (the re-raised ConflictError) and discards the rows.
            uow.after_commit(
                lambda: log.warning(
                    "order %s fenced completion settled %d spend events",
                    order.id,
                    added,
                    extra={"order_id": str(order.id)},
                )
            )
            uow.commit()
        if unpriced:
            log.warning(
                "order %s fenced completion: %s count=%d",
                order.id,
                SPEND_UNPRICED,
                len(unpriced),
                extra={"order_id": str(order.id)},
            )

    def _completion(
        self,
        manifest: dict[str, Any],
        degraded: dict[str, int],
        gaps: dict[str, int],
        outputs: list[str],
    ) -> dict[str, Any]:
        registered = set(self._degraded_keys())
        for key in degraded:
            if key not in registered:
                try:
                    DegradedKey(key)
                except (TypeError, ValueError) as error:
                    raise ValidationError(f"unregistered degraded key {key!r}") from error
        recorded = {**manifest}
        if degraded or gaps:
            recorded["degraded"] = {**degraded, **gaps}
        if outputs:
            recorded["outputs"] = outputs
        return recorded

    def approve(self, order_id: UUID, principal: Principal) -> RunOrder:
        """Queue an order awaiting approval. A verified person approves anything; a verified
        ServiceAccount approves what a `recording.start` grant of its covers — the same
        scope its recording authority names, so the service identity trusted to run an
        asset's work on a repository may also release that asset's held order on it. The
        approval record carries the principal's ref — a person's or the ServiceAccount's —
        so the release is always attributable."""
        # before the read: a caller refused here learns nothing about whether the order exists
        if not principal.is_verified_human() and not (
            principal.is_verified_machine()
            and any(scope.principal == principal.ref for scope in self._recording_starts)
        ):
            raise ForbiddenError(
                f"order {order_id}: approval needs a verified person, or a ServiceAccount"
                " granted it in recording.start"
            )
        if principal.is_verified_machine():
            order = self.get(order_id)
            # a repository grant covers registered repositories only: a fleet-wide order
            # (repository_id None) is a person's release, all_repositories or not
            if not any(
                scope.principal == principal.ref
                and order.asset in scope.assets
                and order.repository_id is not None
                and (scope.all_repositories or order.repository_id in scope.repository_ids)
                for scope in self._recording_starts
            ):
                raise ForbiddenError(
                    f"order {order_id}: approval needs a verified person, or a ServiceAccount"
                    f" granted {order.asset} on this repository in recording.start"
                )
        approval = {"approver": principal.ref, "approved_at": self._clock.now().isoformat()}
        saved = self._move(
            order_id,
            OrderState.AWAITING_APPROVAL,
            {"state": OrderState.QUEUED},
            lambda m: {**m, "approval": approval},
            actor_kind=principal.kind,
        )
        return saved

    def _move(
        self,
        order_id: UUID,
        from_state: OrderState,
        update: dict[str, object],
        change: Change | None = None,
        *,
        lease: _Lease | None = None,
        actor_kind: ActorKind | None = None,
    ) -> RunOrder:
        """Stage a change's manifest before the transaction; publish and attach it only once the
        order's state and lease checks pass, so a refused move leaves no unattached manifest."""
        staged = None
        if change is not None:
            prior = self.get(order_id)
            if lease is not None:
                lease.require(prior, self._clock.now())
            else:
                _require(prior, from_state)
            _classifiers(reason=update.get("reason"))
            staged = self._stage_manifest(prior.artifact_id, change)
        with self._uow.write() as uow:
            order = uow.run_orders.get_for_update(order_id)
            if lease is not None:
                lease.require(order, self._clock.now())
            else:
                _require(order, from_state)
            if change is None:
                _classifiers(reason=update.get("reason"))
            if change is not None and order.artifact_id != prior.artifact_id:
                raise ConflictError(f"order {order_id}: run manifest changed while writing")
            if staged is not None:
                # NEED(artifacts: orphaned object GC): a refused move leaves its staged bytes
                # unreferenced when this transaction rolls back (as for stage_companion's bytes).
                update = {
                    **update,
                    "artifact_id": self._manifests.publish_staged(staged).artifact_id,
                }
            saved = uow.run_orders.update(order.model_copy(update=update))
            if lease is not None:
                lease.require(order, self._clock.now())
            uow.commit()
        if actor_kind is None:
            self._uow.after_commit(
                lambda: log.info(
                    "order %s %s", saved.id, saved.state, extra={"order_id": str(saved.id)}
                )
            )
        else:
            self._uow.after_commit(
                lambda: log.info(
                    "order %s %s actor_kind=%s",
                    saved.id,
                    saved.state,
                    actor_kind,
                    extra={"order_id": str(saved.id), "actor_kind": str(actor_kind)},
                )
            )
        return saved

    def _stage_manifest(
        self, prior: UUID | None, change: Change
    ) -> StagedArtifact[RunManifestArtifact]:
        current = (
            {"artifact": RunManifestArtifact.name}
            if prior is None
            else json.loads(self._manifests.get(prior).payload)
        )
        manifest = RunManifestArtifact.from_document(change(current))
        return self._manifests.stage(manifest)

    def _publish(self, prior: UUID | None, change: Change) -> UUID:
        return self._manifests.publish_staged(self._stage_manifest(prior, change)).artifact_id

    def _config_manifest(self, config: tuple[ConfigDigest, ...]) -> dict[str, UUID]:
        # A new order's manifest is its config alone; one artifact serves every such order.
        if not config:
            return {}
        if config not in self._config_manifests:
            entries = [c.model_dump(mode="json", exclude_none=True) for c in config]
            self._config_manifests[config] = self._publish(None, lambda m: {**m, "config": entries})
        return {"artifact_id": self._config_manifests[config]}

    def _initial_manifest(
        self, config: tuple[ConfigDigest, ...], component_target: ComponentTarget | None
    ) -> dict[str, UUID]:
        if component_target is None:
            return self._config_manifest(config)
        target_doc = component_target.model_dump(mode="json", exclude_none=True)
        entries = [c.model_dump(mode="json", exclude_none=True) for c in config]

        def build(m: dict[str, Any]) -> dict[str, Any]:
            out = {**m, "component_target": target_doc}
            if entries:
                out["config"] = entries
            return out

        return {"artifact_id": self._publish(None, build)}

    def requeue_expired(self) -> int:
        with self._uow as uow:
            count = uow.run_orders.requeue_expired(self._clock.now())
            uow.commit()
        if count:
            self._uow.after_commit(lambda: log.warning("%d expired leases requeued", count))
        return count

    def schedule(self, plan: SchedulePlan, principal: Principal) -> list[RunOrder]:
        """Queue one order per asset, in one transaction; an asset with an open order for the
        same subject keeps it, so a re-run queues nothing twice."""
        if len(set(plan.assets)) != len(plan.assets):
            raise ValidationError(f"schedule names an asset twice: {list(plan.assets)}")
        _classifiers(lane=plan.lane)
        route = plan.model_dump(exclude={"assets"})
        with self._uow as uow:
            orders = []
            added = 0
            for asset in plan.assets:
                existing = uow.run_orders.find_open(asset, plan.repository_id)
                if existing is not None:
                    orders.append(existing)
                    continue
                orders.append(
                    uow.run_orders.add(
                        RunOrder(
                            **route,
                            asset=asset,
                            state=OrderState.QUEUED,
                            requested_by=principal.ref,
                        )
                    )
                )
                added += 1
            uow.commit()
        if added:
            self._uow.after_commit(
                lambda: log.info("scheduled %d orders actor_kind=%s", added, principal.kind)
            )
        return orders

    def running_batch(self, kind: str, series: str) -> RunBatch | None:
        """The series' highest-numbered batch while it holds open orders; a finished batch's
        totals never absorb a later request."""
        with self._uow as uow:
            batches = uow.run_batches.list_series(kind, series)
            latest = batches[0] if batches else None
            if (
                latest
                and latest.id
                and uow.run_orders.search(run_batch_id=latest.id, states=_OPEN, limit=1)
            ):
                return latest
        return None

    def start_batch(self, kind: str, series: str) -> RunBatch:
        """A new batch numbered after the series' highest (`<series>/<n>`); a concurrent start
        holding that number wins, and its batch is returned."""
        try:
            with self._uow.write() as uow:
                batches = uow.run_batches.list_series(kind, series)
                n = series_number(batches[0]) + 1 if batches else 1
                batch = uow.run_batches.add(RunBatch(kind=kind, period=f"{series}/{n}"))
                uow.commit()
            return batch
        except ConflictError:
            with self._uow as uow:
                return uow.run_batches.list_series(kind, series)[0]

    def find_open(self, asset: AssetName, repository_id: UUID) -> RunOrder | None:
        """The open order of `asset` on the repository, whoever queued it, if any."""
        with self._uow as uow:
            return uow.run_orders.find_open(asset, repository_id)

    def batches_by_people(self, kind: str, series: str) -> int:
        """How many of the series' batches a person requested (any of the batch's orders was
        asked by one: every order an investigation batch holds came from its door or a
        follow-up, and both carry the clicker)."""
        with self._uow as uow:
            return uow.run_batches.batches_by_people(kind, series)

    def open_work(
        self, repository_ids: Collection[UUID], assets: Collection[AssetName]
    ) -> list[RunOrder]:
        """Open orders of `assets` on these repositories, whoever queued them; oldest first
        per asset and per MAX_ORDER_QUERY_IDS repositories."""
        ids = list(repository_ids)
        found: list[RunOrder] = []
        with self._uow as uow:
            for asset, start in product(sorted(assets), range(0, len(ids), MAX_ORDER_QUERY_IDS)):
                after = None
                while True:
                    page = uow.run_orders.search(
                        states=_OPEN,
                        asset=asset,
                        repository_ids=ids[start : start + MAX_ORDER_QUERY_IDS],
                        limit=_OPEN_WORK_PAGE,
                        after=after,
                        oldest_first=True,
                    )
                    found += page
                    if len(page) < _OPEN_WORK_PAGE:
                        break
                    after = (page[-1].created_at, page[-1].id)
        return found

    def latest_with_input(
        self, asset: AssetName, input_artifact_id: UUID, states: Collection[OrderState] = ()
    ) -> RunOrder | None:
        """The asset's newest order for exactly this input document (in `states`, when given):
        identical inputs are one artifact, so this is the last run of the same request."""
        with self._uow as uow:
            return uow.run_orders.latest_with_input(asset, input_artifact_id, states)

    def list_with_input(
        self,
        asset: AssetName,
        input_artifact_id: UUID,
        states: Collection[OrderState],
        limit: int,
    ) -> list[RunOrder]:
        """The asset's newest `limit` orders in `states` for exactly this input document."""
        with self._uow as uow:
            return uow.run_orders.list_with_input(asset, input_artifact_id, states, limit)

    def queue_for_core(
        self, asset: AssetName, input_artifact_id: UUID, requested_by: str, priority: int
    ) -> RunOrder:
        """An order core queues for one of its own roles (a report build): no subject and no
        run-asset policy - the door that took the request checked the caller's authority."""
        order = RunOrder(
            asset=asset,
            state=OrderState.QUEUED,
            priority=priority,
            requested_by=requested_by,
            input_artifact_id=input_artifact_id,
        )
        with self._uow as uow:
            saved = uow.run_orders.add(order)
            uow.commit()
        return saved

    def get(self, order_id: UUID) -> RunOrder:
        with self._uow as uow:
            return uow.run_orders.get(order_id)

    def batch_of(self, order_id: UUID) -> RunBatch | None:
        """The order's batch; scheduler-planned orders carry none."""
        with self._uow as uow:
            order = uow.run_orders.get(order_id)
            return None if order.run_batch_id is None else uow.run_batches.get(order.run_batch_id)

    def order_for_work_item(self, work_item_id: UUID) -> RunOrder | None:
        """The order running a work item, if any (remediate_finding orders name theirs)."""
        with self._uow as uow:
            return uow.run_orders.find_by_work_item(work_item_id)

    def scheduling_orders(self, work_item_ids: Collection[UUID]) -> dict[UUID, RunOrder]:
        """Each work item's scheduling order (`order_for_work_item`'s choice), in one read."""
        with self._uow as uow:
            return uow.run_orders.scheduling_orders(work_item_ids)

    def orders_after(
        self,
        asset: AssetName,
        repository_id: UUID | None,
        after: tuple[datetime, UUID] | None,
        limit: int,
        repository_ids: Collection[UUID] = (),
    ) -> list[RunOrder]:
        """One bounded batch of `asset`'s orders, one repository's or several repositories'
        (`repository_ids`, one indexed query over the set), oldest first after a
        (created_at, id) position."""
        with self._uow as uow:
            return uow.run_orders.search(
                asset=str(asset),
                repository_id=repository_id,
                repository_ids=repository_ids,
                work_item=True,
                limit=limit,
                after=after,
                oldest_first=True,
            )

    def manifest(self, order_id: UUID) -> OrderManifest:
        """The config an order was planned with and its approval, from its run manifest."""
        return self.manifests_of([self.get(order_id)])[order_id]

    def manifests_of(self, orders: Sequence[RunOrder]) -> dict[UUID, OrderManifest]:
        """The run manifests of these orders, keyed by order id — the orders already in
        hand, their artifacts one batched read: a fleet's liveness fold reads every
        completed repo_state order, never one order and one artifact per manifest."""
        rows = {
            row.id: row
            for row in AssessmentLog(self._uow).list_artifacts_by_ids(
                [o.artifact_id for o in orders if o.artifact_id is not None]
            )
        }
        manifests: dict[UUID, OrderManifest] = {}
        for order in orders:
            if order.id is None:
                continue
            row = rows.get(order.artifact_id) if order.artifact_id is not None else None
            if order.artifact_id is not None and row is None:
                raise NotFoundError(f"artifact {order.artifact_id} of order {order.id} not found")
            doc = json.loads(self._manifests.payload_of(row)) if row is not None else {}
            manifests[order.id] = OrderManifest.model_validate(
                {
                    k: doc[k]
                    for k in (
                        "config",
                        "approval",
                        "sessions",
                        "degraded",
                        "outputs",
                        "component_target",
                    )
                    if k in doc
                }
            )
        return manifests

    def list(self, filter: OrderFilter, page: PageRequest) -> Page[RunOrder]:
        after = page.position()
        if not (
            filter.states or filter.repository_id or filter.repository_ids or filter.run_batch_id
        ):
            raise ValidationError("list needs states, a repository_id or a run_batch_id (indexed)")
        if filter.window is not None:
            raise ValidationError("list pages by created_at; a window bounds a timeline")
        query = filter.model_dump(exclude={"window"})
        with self._uow as uow:
            rows = uow.run_orders.search(**query, limit=page.limit + 1, after=after)
        return Page.of(rows, page.limit, lambda o: (o.created_at, o.id))

    def query(self, query: OrderQueryRequest) -> OrderQueryPage:
        after = query.position()
        with self._uow as uow:
            rows = uow.order_reads.query(query, after)
        fingerprint = query.fingerprint()
        items = [
            OrderQueryItem(
                order=order,
                repository_url=url,
                cursor=OrderQueryPosition(
                    fingerprint=fingerprint, value=value, order_id=order.id
                ).encode(),
            )
            for order, url, value in rows[: query.limit]
        ]
        return OrderQueryPage(
            items=items, next=items[-1].cursor if len(rows) > query.limit else None
        )

    def feed_after(self, after: tuple[datetime, UUID] | None, limit: int) -> list[RunOrder]:
        """Orders that reached a `FEED_ORDER_STATES` state after a feed position, oldest change
        first (the ops feed's half)."""
        with self._uow as uow:
            return uow.run_orders.feed_after(after, FEED_ORDER_STATES, limit)

    def last_routed(self) -> datetime | None:
        """When the router last planned a new order; None when it never has."""
        with self._uow as uow:
            return uow.run_orders.last_routed()

    def timeline(self, filter: OrderFilter, bucket: TimeBucket) -> list[ThroughputPoint]:
        """An asset's finished orders per bucket over the window, by outcome: derived from the
        orders themselves, never a stored snapshot. Every bucket in the window has a point."""
        if filter.asset is None or filter.window is None:
            raise ValidationError("timeline needs an asset and a window (indexed, bounded)")
        if unfinished := set(filter.states) - set(FINISHED_ORDER_STATES):
            raise ValidationError(f"timeline counts finished orders, not {sorted(unfinished)}")
        states = filter.states or FINISHED_ORDER_STATES
        window = filter.window
        with self._uow as uow:
            finished = uow.run_orders.finished_between(
                filter.asset,
                states,
                window.start,
                window.end,
                repository_id=filter.repository_id,
                run_batch_id=filter.run_batch_id,
            )
        counts: defaultdict[datetime, Counter[OrderState]] = defaultdict(Counter)
        for state, at in finished:
            counts[bucket.window_of(at).start][state] += 1
        points = []
        current = bucket.window_of(window.start)
        while current.start < window.end:
            tally = counts[current.start]
            points.append(
                ThroughputPoint(bucket=current.start, finished={s: tally[s] for s in states})
            )
            current = bucket.window_of(current.end)
        return points


def _spec(models: ModelCatalog, name: ModelName) -> ModelSpec | None:
    try:
        return models.resolve(name)
    except NotFoundError:
        return None


def _priced(spec: ModelSpec | None) -> bool:
    return spec is not None and None not in (spec.price_per_mtok_in, spec.price_per_mtok_out)


def _over_long_prompt(spec: ModelSpec | None, u: ModelUsage) -> bool:
    lp = spec.long_prompt if spec else None
    return lp is not None and u.tokens_in + u.cache_read + u.cache_creation > lp.above_tokens


def _tokens(usages: Sequence[ModelUsage]) -> TokenUsage:
    return TokenUsage(
        tokens_in=sum(u.tokens_in for u in usages),
        tokens_out=sum(u.tokens_out for u in usages),
        cache_read=sum(u.cache_read for u in usages),
        cache_creation=sum(u.cache_creation for u in usages),
    )


def _budget(verdict: BudgetVerdict | None) -> Change | None:
    if verdict is None:
        return None
    entry = verdict.model_dump(mode="json")
    return lambda m: {**m, "budget": entry}


def _require(order: RunOrder, state: OrderState) -> None:
    if order.state != state:
        raise ConflictError(f"order {order.id} is {order.state}, not {state}")


class SpendViews:
    """Usage in a spend source a caller holds, priced at list rates; nothing is recorded, so no
    store is opened."""

    def __init__(self, models: ModelCatalog | None) -> None:
        self._models = models

    def usage_summary(
        self, source: SpendSource, window: TimeWindow, group_by: Collection[UsageDimension]
    ) -> list[UsageRollup]:
        """A source's usage inside the window (today's partial day included) summed per group, in
        key order, priced per request at list rates; nothing is recorded."""
        models = self.require_models(f"summarise {source.name}")
        groups: defaultdict[tuple[date | None, str | None, str | None], list[ModelUsage]] = (
            defaultdict(list)
        )
        for u in source.usages:
            if window.start <= u.occurred_at < window.end:
                day = TimeBucket.DAY.window_of(u.occurred_at).start.date()
                groups[
                    day if UsageDimension.DAY in group_by else None,
                    u.skill if UsageDimension.SKILL in group_by else None,
                    u.model if UsageDimension.MODEL in group_by else None,
                ].append(u)
        specs = {m: _spec(models, m) for m in {u.model for u in source.usages}}
        return [
            self._usage_rollup(key, usages, specs)
            for key, usages in sorted(
                groups.items(),
                key=lambda kv: (kv[0][0] or date.min, kv[0][1] or "", kv[0][2] or ""),
            )
        ]

    def _usage_rollup(
        self,
        key: tuple[date | None, str | None, str | None],
        usages: list[ModelUsage],
        specs: dict[ModelName, ModelSpec | None],
    ) -> UsageRollup:
        priced = [u for u in usages if _priced(specs[u.model])]
        long = [u for u in usages if _over_long_prompt(specs[u.model], u)]
        day, skill, model = key
        return UsageRollup(
            day=day,
            skill=skill,
            model=model,
            tokens=_tokens(usages),
            long_prompt=_tokens(long) if long else None,
            messages=len(usages),
            sessions=len({u.session for u in usages if u.session is not None}),
            cost_usd=sum((self.price(u) for u in priced), Decimal(0)) if priced else None,
            unpriced=tuple(sorted({u.model for u in usages} - {u.model for u in priced})),
        )

    @property
    def models(self) -> ModelCatalog | None:
        return self._models

    def require_models(self, what: str) -> ModelCatalog:
        if self._models is None:
            raise ConfigError(
                f"{what}: pricing needs the model registry (Context.register_model_catalog)"
            )
        return self._models

    def price(self, usage: ModelUsage) -> Decimal:
        return self.require_models("price").cost(usage.model, _tokens([usage]))


class SpendService:
    def __init__(
        self,
        uow: OpsUnitOfWork,
        clock: Clock,
        budgets: Sequence[Budget],
        models: ModelCatalog | None = None,
        *,
        inventory: Inventory | None = None,
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._views = SpendViews(models)
        self._inventory = inventory
        self._budgets = {b.lane: b for b in budgets}
        if len(self._budgets) != len(budgets):
            raise ConfigError(f"more than one budget per lane: {[b.lane for b in budgets]}")

    def record(self, event: SpendEvent) -> SpendEvent:
        # NEED(model-registry): check provider and model against ModelCatalog once it lands.
        with self._uow as uow:
            order = None if event.run_order_id is None else uow.run_orders.get(event.run_order_id)
            repository_id = None
            if order is None:
                repository_id = self._repository_id(event)
            else:
                # An ordered row stores no repository of its own (the schema's
                # `run_order_id IS NULL OR repository_id IS NULL`), so any
                # repository the event attests must agree with the order's —
                # including a fleet-wide order, which names none: an attested
                # identity there disagrees with the order's scope, and the
                # schema leaves no room to preserve it, so refuse rather than
                # silently drop the attestation. An unresolvable label is
                # supplied metadata, not identity: it rides along unchanged.
                supplied_repository_id = self._repository_id(event)
                if (
                    supplied_repository_id is not None
                    and supplied_repository_id != order.repository_id
                ):
                    raise ValidationError("spend repository disagrees with its run order")
            saved = uow.spend_events.add(
                event.model_copy(
                    update={"lane": order and order.lane, "repository_id": repository_id}
                )
            )
            uow.commit()
        self._uow.after_commit(
            lambda: log.info("spend %s recorded cost_usd=%s", saved.id, saved.cost_usd)
        )
        return saved

    def _repository_id(self, event: SpendEvent) -> UUID | None:
        if (
            event.repository_id is not None
            or event.repository_label is None
            or self._inventory is None
        ):
            return event.repository_id
        label = event.repository_label.strip()
        try:
            repository_id = UUID(label)
        except ValueError:
            if not label.startswith("https://"):
                return None
            try:
                repository = self._inventory.find_repository(label)
            except ValidationError:
                return None
            return None if repository is None else repository.id
        try:
            return self._inventory.get_repository(repository_id).id
        except NotFoundError:
            return None

    def collect(self, source: SpendSource, window: TimeWindow) -> int:
        """Record a source's usage as one event per UTC day, provider, model and skill, priced per
        request; only whole days inside the window that have ended. Re-collecting adds nothing:
        a recorded (day, provider, model, skill) is skipped, and so is a whole (day, provider,
        model) once recorded without a skill, so attributing it later can't count it twice.
        Returns the events written."""
        self._views.require_models(f"collect {source.name}")
        now = self._clock.now()
        days: defaultdict[tuple[datetime, str, str, str | None], list[ModelUsage]] = defaultdict(
            list
        )
        for usage in source.usages:
            day = TimeBucket.DAY.window_of(usage.occurred_at)
            if window.start <= day.start and day.end <= min(window.end, now):
                days[day.start, usage.provider, usage.model, usage.skill].append(usage)
        if not days:
            return 0
        with self._uow as uow:
            held = {
                (e.occurred_at, e.provider, e.model, e.skill)
                for e in uow.spend_events.list_between(window.start, window.end)
                if e.run_order_id is None
            }
            fresh = [
                SpendEvent(
                    provider=provider,
                    model=model,
                    skill=skill,
                    tokens_in=sum(u.tokens_in for u in usages),
                    tokens_out=sum(u.tokens_out for u in usages),
                    cost_usd=sum((self._views.price(u) for u in usages), Decimal(0)),
                    occurred_at=day,
                )
                for (day, provider, model, skill), usages in sorted(
                    days.items(), key=lambda kv: (*kv[0][:3], kv[0][3] or "")
                )
                if (day, provider, model, skill) not in held
                and (day, provider, model, None) not in held
            ]
            for event in fresh:
                uow.spend_events.add(event)
            uow.commit()
        if fresh:
            self._uow.after_commit(lambda: log.info("collected %d spend events", len(fresh)))
        return len(fresh)

    def usage_summary(
        self, source: SpendSource, window: TimeWindow, group_by: Collection[UsageDimension]
    ) -> list[UsageRollup]:
        return self._views.usage_summary(source, window, group_by)

    def settlement(
        self, run_order_id: UUID, usage: Sequence[ModelUsage]
    ) -> tuple[list[SpendEvent], dict[str, str]]:
        """An order's measured usage as one priced event per provider, model and skill, and why
        each model that could not be priced wasn't (never priced at $0, never dropped quietly)."""
        groups: defaultdict[tuple[str, str, str | None], list[ModelUsage]] = defaultdict(list)
        for u in usage:
            groups[u.provider, u.model, u.skill].append(u)
        events, unpriced = [], {}
        for (provider, model, skill), usages in groups.items():
            try:
                if self._views.models is None:
                    raise ConfigError("no model registry (Context.register_model_catalog)")
                cost = sum((self._views.price(u) for u in usages), Decimal(0))
            except (ConfigError, NotFoundError) as e:
                unpriced[model] = str(e)
                continue
            events.append(
                SpendEvent(
                    run_order_id=run_order_id,
                    provider=provider,
                    model=model,
                    skill=skill,
                    tokens_in=sum(u.tokens_in for u in usages),
                    tokens_out=sum(u.tokens_out for u in usages),
                    cost_usd=cost,
                    occurred_at=max(u.occurred_at for u in usages),
                )
            )
        return events, unpriced

    def lane_costs(self, window: TimeWindow) -> list[LaneCost]:
        """Each lane's median settled cost per order over the window, from the spend recorded
        against its orders (orders with no recorded spend don't count)."""
        with self._uow as uow:
            rows = uow.spend_events.order_costs(window.start, window.end)
        lanes: defaultdict[str, list[tuple[int, Decimal]]] = defaultdict(list)
        for lane, events, cost in rows:
            lanes[lane].append((events, cost))
        return [
            LaneCost(
                lane=LaneName(lane),
                orders=len(orders),
                events=sum(e for e, _ in orders),
                median_usd=median(c for _, c in orders),
            )
            for lane, orders in sorted(lanes.items())
        ]

    def attribute(self, window: TimeWindow) -> SpendAttribution:
        """Spend tied to an order vs spend no order claims; the two always sum to the total."""
        return SpendAttribution(
            window=window,
            attributed_usd=self._total(SpendFilter(window=window, attributed=True)),
            unattributed_usd=self._total(SpendFilter(window=window, attributed=False)),
        )

    def attribute_by(self, filter: SpendFilter, by: SpendDimension) -> SpendBreakdown:
        """Spend per skill (or per lane, from the run order it was recorded against), with what
        no skill or lane claims kept apart as `unattributed`."""
        if by not in (SpendDimension.SKILL, SpendDimension.LANE):
            raise ValidationError(f"spend is attributed by skill or lane, not {by}")
        with self._uow as uow:
            grouped = uow.spend_events.sum_by(filter, by)
            total = uow.spend_events.sum_by(filter)
        none = SpendRollup(events=0, tokens_in=0, tokens_out=0, cost_usd=Decimal(0))
        return SpendBreakdown(
            filter=filter,
            by=by,
            rows=tuple(r for r in grouped if r.key is not None),
            unattributed=next((r for r in grouped if r.key is None), none),
            total=total[0] if total else none,
        )

    def check_budget(self, lane: LaneName, estimate: Decimal | None) -> BudgetVerdict:
        """Judge month-to-date lane spend plus `estimate` (None = unknown cost); never withholds."""
        spent = self._total(SpendFilter(window=TimeWindow.month_of(self._clock.now()), lane=lane))
        budget = self._budgets.get(lane)
        verdict = (
            budget.verdict(spent, estimate)
            if budget is not None
            else BudgetVerdict(
                lane=lane, status=BudgetStatus.NO_BUDGET, spent_usd=spent, estimate_usd=estimate
            )
        )
        log.log(
            logging.WARNING if verdict.status is BudgetStatus.OVER else logging.INFO,
            "budget %s for lane %s (%s): spent $%s + estimate %s of %s",
            verdict.status,
            lane,
            verdict.enforcement,
            spent,
            estimate,
            verdict.budget_usd,
        )
        return verdict

    def summary(self, filter: SpendFilter, group_by: SpendDimension) -> list[SpendRollup]:
        with self._uow as uow:
            return uow.spend_events.sum_by(filter, group_by)

    def _total(self, filter: SpendFilter) -> Decimal:
        with self._uow as uow:
            rollups = uow.spend_events.sum_by(filter)
        return rollups[0].cost_usd if rollups else Decimal(0)


class FeedQuery:
    """Composite read for consumers: orders that stopped or finished, new assessments and recorded
    releases, in one cursor order over `run_order (updated_at, id)`, `assessment (created_at, id)`
    and `release (created_at, id)`."""

    def __init__(
        self, ops: OpsService, assessments: AssessmentService, portfolio: PortfolioService
    ) -> None:
        self._ops = ops
        self._assessments = assessments
        self._portfolio = portfolio

    def list(self, page: PageRequest) -> Page[FeedEvent]:
        """The changes after `page.cursor`, oldest first; a consumer resumes from the last event's
        `cursor`. A later change to an order is a new event."""
        # NEED(feed: overdue): a subject past freshness.fail usually still has an open, failing or
        # withheld order, so a stop row for it would collide with `find_open`; it stays in the
        # engine's TickReport and logs.
        after, fetch = page.position(), page.limit + 1
        events = sorted(
            [
                *(FeedEvent(order=o) for o in self._ops.feed_after(after, fetch)),
                *(FeedEvent(assessment=a) for a in self._assessments.feed_after(after, fetch)),
                *(FeedEvent(release=r) for r in self._portfolio.release_feed_after(after, fetch)),
            ],
            key=lambda e: e.position,
        )
        return Page.of(events, page.limit, lambda e: e.position)


class FeedStatuses(Protocol):
    def feed_statuses(self) -> list[FeedStatus]: ...


class FreshnessQuery:
    """Composite read for drift-watch: feed snapshot age, provider readiness, tool databases."""

    def __init__(self, providers: ProviderCatalog, feeds: FeedStatuses, clock: Clock) -> None:
        self._providers = providers
        self._feeds = feeds
        self._clock = clock

    def stale(self) -> list[StaleItem]:
        """Every checked item with its status, worst first; all fresh means nothing is stale."""
        now = self._clock.now()
        items = [
            *(_feed_item(s, now) for s in self._feeds.feed_statuses()),
            *(_provider_item(b) for b in self._providers.readiness(None)),
            *self._database_items(now),
        ]
        order = list(Freshness)
        return sorted(items, key=lambda i: (order.index(i.status), i.item))

    def _database_items(self, now: datetime) -> list[StaleItem]:
        try:
            databases = self._providers.databases()
        except ConfigError as e:
            return [StaleItem(item="tool-databases", status=Freshness.UNAVAILABLE, detail=str(e))]
        return [_database_item(db, now) for db in databases]


def _feed_item(status: FeedStatus, now: datetime) -> StaleItem:
    item, refresh = f"feeds:{status.name}", status.refresh or f"fetch feed {status.name}"
    if status.fetched_at is None and status.last_error:  # kept, but nothing in it is usable
        return StaleItem(
            item=item, status=Freshness.STALE, detail=status.last_error, refresh=refresh
        )
    if status.fetched_at is None:
        return StaleItem(
            item=item, status=Freshness.PENDING, detail="never fetched", refresh=refresh
        )
    stale = status.stale(now)
    detail = (
        f"retrieved {status.fetched_at.date().isoformat()} ({_hours(now - status.fetched_at)}h "
        f"ago; threshold {_hours(status.max_age)}h)"
    )
    if status.last_error:
        detail += f"; last error: {status.last_error}"
    return StaleItem(
        item=item,
        status=Freshness.STALE if stale else Freshness.FRESH,
        detail=detail,
        refresh=refresh if stale else None,
    )


def _provider_item(binding: ProviderBinding) -> StaleItem:
    c = binding.capability
    detail = " ".join(d for d in (binding.version, binding.readiness.detail) if d)
    status = Freshness.FRESH if binding.readiness.ready else Freshness.UNAVAILABLE
    return StaleItem(item=f"{c.kind}:{c.name}", status=status, detail=detail)


def _database_item(db: DatabaseStatus, now: datetime) -> StaleItem:
    item, refresh = f"database:{db.tool}", f"fetch the {db.tool} database"
    if not db.exists:
        return StaleItem(item=item, status=Freshness.PENDING, detail="not fetched", refresh=refresh)
    built = "build time unknown" if db.built_at is None else f"built {db.built_at.date()}"
    limit = "" if db.max_age is None else f" (max age {_hours(db.max_age)}h)"
    stale = db.stale(now)
    return StaleItem(
        item=item,
        status=Freshness.STALE if stale else Freshness.FRESH,
        detail=built + limit,
        refresh=refresh if stale else None,
    )


def _hours(delta: timedelta) -> int:
    return round(delta.total_seconds() / 3600)
