from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from functools import cache
from typing import TYPE_CHECKING, Final, NewType
from uuid import UUID

import pydantic
from pydantic import Field, SerializerFunctionWrapHandler, model_serializer

from traust_core.v1 import contracts
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.artifacts import RECORDED_FACTS
from traust_core.v1.models.artifacts import SessionResult as SessionResult
from traust_core.v1.models.artifacts import SessionTask as SessionTask
from traust_core.v1.models.assessment import Assessment
from traust_core.v1.models.base import AppendOnly, Dto, Entity, Model
from traust_core.v1.models.common import Cursor, Sha256, TimeWindow, encode_cursor
from traust_core.v1.models.component_target import ComponentTarget, DsseEnvelope
from traust_core.v1.models.inventory import Release
from traust_core.v1.models.vocabulary import BudgetEnforcement

AssetName = NewType("AssetName", str)
WorkerId = NewType("WorkerId", str)
LaneName = NewType("LaneName", str)
ProviderName = NewType("ProviderName", str)
ModelName = NewType("ModelName", str)
SkillName = NewType("SkillName", str)


class RecordKind(StrEnum):
    """The report kinds a recording order can run as. The stage gates resolve an asset's kind
    from the recording config alone, so a kind outside this closed set cannot be wired and
    a misspelling is a type error, not a silently skipped gate."""

    ASSESSMENT = "assessment"
    TRIAGE = "triage"
    VALIDATION = "validation"
    VERIFICATION = "verification"
    # NEED(contracts: remediation recording section): contracts' recording config has no
    # remediation key yet; the door shares the triage allowlist until one lands.
    REMEDIATION = "remediation"


# The native remediation-scheduling asset: contracts' recording config has no remediation
# section yet, so its orders ride the triage allowlist and only this name tells them apart.
REMEDIATE_FINDING = AssetName("remediate_finding")

# Assets one door owns: every door that stores an order refuses them (a direct submit,
# preflight, plan, a start with no order to take over), because only their door checks the
# facts they need (remediate_finding's fork facts) before queueing them.
DOOR_ONLY_ASSETS: Final[frozenset[AssetName]] = frozenset({REMEDIATE_FINDING})

# The rules the remediation trigger's orders carry, keyed by the work item that is the
# effort: "remediation:<id>" (an attempt) and "verify-remediation:<id>" (its verification).
REMEDIATE_RULE_PREFIX = "remediation:"
VERIFY_RULE_PREFIX = "verify-remediation:"


def is_remediation_rule(rule: str | None) -> bool:
    """Whether an order's rule is one the remediation trigger mints."""
    return rule is not None and (
        rule.startswith(REMEDIATE_RULE_PREFIX) or rule.startswith(VERIFY_RULE_PREFIX)
    )


class Outcome(StrEnum):
    SUCCEEDED = "succeeded"
    DEGRADED = "degraded"
    REFUSED = "refused"
    FAILED = "failed"


if TYPE_CHECKING:
    OrderState = StrEnum
    OrderReason = StrEnum
    WorkLane = StrEnum
    RescanEventSource = StrEnum
    DegradedKey = StrEnum
    DenyCode = StrEnum
else:
    OrderState = contracts.enum("run-order-state")
    OrderReason = contracts.enum("run-order-reason")
    WorkLane = contracts.enum("work-lane")
    RescanEventSource = contracts.enum("rescan-event-source")
    DegradedKey = contracts.enum("degraded-key")
    DenyCode = contracts.enum("deny-code")


class JobResult(Model):
    outcome: Outcome
    degraded: Mapping[str, int] = Field(default_factory=dict)
    reason: OrderReason | None = None
    written: tuple[str, ...] = ()
    usage: tuple[ModelUsage, ...] = ()  # the run's measured model usage, settled on completion
    outputs: tuple[UUID, ...] = ()  # artifacts the run produced outside any assessment

    @classmethod
    def succeeded(cls, written: tuple[str, ...] = ()) -> JobResult:
        return cls(outcome=Outcome.SUCCEEDED, written=written)

    @classmethod
    def partly(cls, degraded: Mapping[str, int], written: tuple[str, ...] = ()) -> JobResult:
        if not degraded:
            return cls.succeeded(written)
        return cls(outcome=Outcome.DEGRADED, degraded=dict(degraded), written=written)

    @classmethod
    def refused(cls, reason: OrderReason) -> JobResult:
        return cls(outcome=Outcome.REFUSED, reason=reason)

    @classmethod
    def failed(cls, reason: OrderReason) -> JobResult:
        return cls(outcome=Outcome.FAILED, reason=reason)


class AssetRequest(Dto):
    asset: AssetName
    run_id: str
    partition: str | None = None
    params: Mapping[str, str] = Field(default_factory=dict)


MODEL_REGISTRY = "model-registry"


@cache
def required_config_keys() -> frozenset[str]:
    """The config keys a pack asset can require: traust.yaml's top-level keys, plus
    `model-registry` for model-registry.yaml (pack schema `requires.config`)."""
    return frozenset(contracts.config_schema("traust")["properties"]) | {MODEL_REGISTRY}


class Requirement(Dto):
    """What an asset's `requires:` block needs before any of its orders run (pack schema);
    `Context.preflight` checks it and names every gap with its fix."""

    tools: tuple[str, ...] = ()
    config: tuple[str, ...] = ()
    facts: tuple[str, ...] = ()
    feeds: tuple[str, ...] = ()
    secrets: tuple[str, ...] = ()

    @pydantic.model_validator(mode="before")
    @classmethod
    def _known_kinds(cls, data: object) -> object:
        # `Dto` ignores extras; a typo'd kind (`tool:`, `secret:`) must refuse, not drop.
        if isinstance(data, Mapping) and (unknown := sorted(set(data) - set(cls.model_fields))):
            raise ValueError(
                f"unknown requirement kind(s) {unknown}; valid kinds: {sorted(cls.model_fields)}"
            )
        return data

    @pydantic.field_validator("tools", "config", "facts", "feeds", "secrets")
    @classmethod
    def _known_and_unique(
        cls, value: tuple[str, ...], info: pydantic.ValidationInfo
    ) -> tuple[str, ...]:
        if any(not entry for entry in value):
            raise ValueError(f"{info.field_name}: empty requirement")
        if len(set(value)) != len(value):
            raise ValueError(f"{info.field_name}: duplicate requirement")
        if info.field_name == "config":
            unknown = sorted(set(value) - required_config_keys())
            if unknown:
                raise ValueError(f"config: not traust.yaml keys: {unknown}")
        if info.field_name == "facts":
            unknown = sorted(set(value) - {f.name for f in RECORDED_FACTS})
            if unknown:
                raise ValueError(f"facts: not recorded-fact names: {unknown}")
        return value


class Refusal(Dto):
    subject: str
    lane: LaneName
    reason: str | None = None


class Route(Dto):
    lane: LaneName | None
    priority: int
    reason: str


# PENDING(contracts degraded-key): a completed order's measured usage, by model, that could not be
# priced (no model registry, or a model it doesn't know); core-owned like the gap reasons.
SPEND_UNPRICED = "spend-unpriced"


OPEN_ORDER_STATES = (
    OrderState.PLANNED,
    OrderState.AWAITING_APPROVAL,
    OrderState.QUEUED,
    OrderState.LEASED,
)

MAX_TARGET_PROVENANCE_BYTES = 65_536


class OrderRequest(Model):
    """What admission puts on the queue: one asset for one partition, routed or not."""

    asset: AssetName
    priority: int
    repository_id: UUID | None = None
    run_batch_id: UUID | None = None
    lane: LaneName | None = None
    rule: str | None = None
    event_source: str | None = None
    # Fork facts are no part of a request: only scheduling (OpsService.schedule_fix) sets them,
    # after its ForkPolicy and branch checks, so the generic orders door can't steer a fix.
    work_item_id: UUID | None = None  # the remediation work item the order runs, if any
    target_purl: str | None = None
    target_sha: str | None = None
    target_module_path: str | None = None
    target_release_ref: str | None = None
    target_provenance: DsseEnvelope | None = None  # DSSE-signed in-toto provenance

    @pydantic.model_validator(mode="after")
    def _component_target_fields(self) -> OrderRequest:
        if self.target_module_path is not None and not self.target_module_path.strip():
            raise ValueError("target_module_path must be non-empty when supplied")
        if self.target_release_ref is not None and not self.target_release_ref.strip():
            raise ValueError("target_release_ref must be non-empty when supplied")
        if (
            self.target_provenance is not None
            and len(self.target_provenance.model_dump_json()) > MAX_TARGET_PROVENANCE_BYTES
        ):
            raise ValueError(f"target_provenance exceeds {MAX_TARGET_PROVENANCE_BYTES} bytes")
        fields = (
            self.target_purl,
            self.target_sha,
            self.target_module_path,
            self.target_release_ref,
            self.target_provenance,
        )
        if any(f is not None for f in fields):
            if not (
                self.target_purl is not None
                and self.target_purl.strip()
                and self.target_sha is not None
                and self.target_sha.strip()
            ):
                raise ValueError("component target orders require both target_purl and target_sha")
            if self.repository_id is None:
                raise ValueError("component target orders require repository_id")
        return self


class DenyIssue(Model):
    """One typed reason a policy gate refused an action (problem+json `issues[]`)."""

    code: DenyCode
    detail: str


class PreflightRequest(Model):
    """May this stage run on this subject now, under the config generation the caller holds."""

    asset: AssetName
    repository_id: UUID
    config_generation: str | None = None
    lane: LaneName | None = None


class PreflightResult(Model):
    allowed: bool
    asset: AssetName
    repository_id: UUID
    config_generation: str | None = None
    lane: LaneName | None = None


class StartRecordingRequest(Model):
    order: OrderRequest
    lease_seconds: int = Field(gt=0, le=24 * 60 * 60)


class RecordingStartScope(Model):
    """Server-owned explicit-start capability for one verified ServiceAccount principal."""

    principal: str = Field(min_length=1)
    assets: tuple[AssetName, ...] = ()
    repository_ids: tuple[UUID, ...] = ()
    # The scope covers every registered repository, not only repository_ids: the platform's
    # own identity, whose recording (and approval) authority is the estate it runs. A
    # deployment grants this to no one but the ServiceAccount it trusts with the whole
    # portfolio.
    all_repositories: bool = False


# Shapes land with their implementation slice.
class OrderProgress(Model):
    """Where a running order has got to (steps done, shards done), so a re-lease resumes."""

    step: int | None = Field(default=None, ge=0)
    shards_done: tuple[str, ...] = ()


class SessionFile(Model):
    path: str
    bytes: int = Field(ge=0)
    sha256: Sha256


class SessionOutput(Model):
    path: str
    sha256: Sha256 | None
    artifact_id: UUID | None


class SessionRecord(Model):
    skill: SkillName
    mode: str
    executor_session: str | None
    models: Mapping[str, ModelName]
    task_sha256: Sha256
    inputs: tuple[SessionFile, ...]
    output: SessionOutput
    lease_generation: int | None = Field(default=None, gt=0, strict=True)

    def __init__(self, **data: object) -> None:
        super().__init__(**data)
        contracts.validate("run-manifest#/$defs/session", self.model_dump(mode="json"))
        if any(a.path >= b.path for a, b in zip(self.inputs, self.inputs[1:], strict=False)):
            raise ValidationError("session inputs must have unique, sorted paths")

    @model_serializer(mode="wrap")
    def serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, object]:
        document = handler(self)
        if self.lease_generation is None:
            document.pop("lease_generation", None)
        return document


class ConfigDigest(Model):
    """A config document in force when an order was planned; `pack:<name>` is the pack version."""

    name: str
    digest: Sha256
    artifact_id: UUID | None = None


class OrderApproval(Model):
    """Who let a human-gated order run, and when (the run manifest's `approval`)."""

    approver: str
    approved_at: datetime


class OrderManifest(Model):
    """What an order's run manifest says about the config it was planned with, its approval, and
    any server-resolved component PURL target."""

    config: tuple[ConfigDigest, ...] = ()
    approval: OrderApproval | None = None
    sessions: tuple[SessionRecord, ...] = ()
    degraded: Mapping[str, int] = Field(default_factory=dict)
    outputs: tuple[UUID, ...] = ()
    component_target: ComponentTarget | None = None

    @model_serializer(mode="wrap")
    def serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, object]:
        document = handler(self)
        if not self.sessions:
            document.pop("sessions", None)
        if not self.degraded:
            document.pop("degraded", None)
        if not self.outputs:
            document.pop("outputs", None)
        if self.component_target is None:
            document.pop("component_target", None)
        return document


class SchedulePlan(Model):
    """Assets to run now, one queued order each (a dashboard refresh: one order per view)."""

    assets: tuple[AssetName, ...] = Field(min_length=1)
    priority: int
    repository_id: UUID | None = None
    run_batch_id: UUID | None = None
    lane: LaneName | None = None


class OrderFilter(Model):
    """`window` bounds a timeline by finished_at; `list` pages by created_at and refuses it.
    `repository_ids` selects several repositories in one indexed query (a page's worth)."""

    states: tuple[OrderState, ...] = ()
    asset: AssetName | None = None
    repository_id: UUID | None = None
    repository_ids: tuple[UUID, ...] = ()
    run_batch_id: UUID | None = None
    window: TimeWindow | None = None


class OrderSortBy(StrEnum):
    CREATED_AT = "created_at"
    STARTED_AT = "started_at"
    FINISHED_AT = "finished_at"
    ASSET = "asset"
    STATE = "state"
    REPOSITORY = "repository"
    REASON = "reason"
    ID = "id"
    IDS = "ids"


class OrderSortOrder(StrEnum):
    ASC = "asc"
    DESC = "desc"


class OrderQueryPosition(Model):
    fingerprint: str
    value: str | pydantic.StrictInt | None
    order_id: UUID

    def encode(self) -> str:
        return base64.urlsafe_b64encode(self.model_dump_json().encode()).decode()


# Match the REST set-filter convention; each selector expands SQL binds (and ids sorting
# also expands CASE branches). This bounds a request's scope, never the order history.
MAX_ORDER_QUERY_IDS = 500


class OrderQueryRequest(Model):
    """Page all matching history; explicit ID selectors carry at most 500 entries each."""

    states: tuple[OrderState, ...] = Field(default=(), max_length=len(OrderState))
    repository_id: UUID | None = None
    repository_ids: tuple[UUID, ...] = Field(default=(), max_length=MAX_ORDER_QUERY_IDS)
    run_batch_id: UUID | None = None
    asset: AssetName | None = None
    q: str = ""
    sort_by: OrderSortBy = OrderSortBy.CREATED_AT
    sort_order: OrderSortOrder = OrderSortOrder.DESC
    ids: tuple[UUID, ...] | None = Field(default=None, max_length=MAX_ORDER_QUERY_IDS)
    exclude_ids: tuple[UUID, ...] = Field(default=(), max_length=MAX_ORDER_QUERY_IDS)
    limit: int = Field(default=100, ge=1, le=1000)
    cursor: str | None = None

    def fingerprint(self) -> str:
        document = self.model_dump(mode="json", exclude={"limit", "cursor"})
        return hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()

    def position(self) -> OrderQueryPosition | None:
        # model_copy/model_construct deliberately bypass Pydantic validation. Refuse those
        # oversized in-process requests here too, before the query owner opens its UoW.
        for name, maximum in (
            ("states", len(OrderState)),
            ("repository_ids", MAX_ORDER_QUERY_IDS),
            ("ids", MAX_ORDER_QUERY_IDS),
            ("exclude_ids", MAX_ORDER_QUERY_IDS),
        ):
            values = getattr(self, name)
            if values is not None and len(values) > maximum:
                raise ValidationError(f"{name} must contain at most {maximum} entries")
        if self.sort_by is OrderSortBy.IDS:
            if self.ids is None:
                raise ValidationError("sort_by=ids requires ids")
            if len(set(self.ids)) != len(self.ids):
                raise ValidationError("sort_by=ids requires distinct ids")
        if self.cursor is None:
            return None
        try:
            raw = base64.b64decode(self.cursor, altchars=b"-_", validate=True)
            position = OrderQueryPosition.model_validate_json(raw)
            if position.fingerprint != self.fingerprint():
                raise ValueError("query mismatch")
            value = position.value
            if self.sort_by is OrderSortBy.IDS:
                if type(value) is not int or not 0 <= value < len(self.ids):
                    raise ValueError("invalid sequence position")
                if self.ids[value] != position.order_id:
                    raise ValueError("invalid sequence id")
            elif value is not None and not isinstance(value, str):
                raise ValueError("invalid sort value")
            elif (
                self.sort_by
                in {
                    OrderSortBy.CREATED_AT,
                    OrderSortBy.STARTED_AT,
                    OrderSortBy.FINISHED_AT,
                }
                and value is not None
            ):
                datetime.fromisoformat(value)
            elif self.sort_by is OrderSortBy.ID:
                if value is None or UUID(value) != position.order_id:
                    raise ValueError("invalid id position")
            return position
        except (ValueError, TypeError) as error:
            raise ValidationError("invalid or mismatched order query cursor") from error


class OrderQueryItem(Model):
    order: RunOrder
    repository_url: str | None
    cursor: str


class OrderQueryPage(Model):
    items: list[OrderQueryItem]
    next: str | None


FINISHED_ORDER_STATES = (
    OrderState.SUCCEEDED,
    OrderState.DEGRADED,
    OrderState.REFUSED,
    OrderState.WITHHELD,
    OrderState.FAILED,
)


class ThroughputPoint(Model):
    """Orders finished within one bucket, by outcome (every outcome in scope, zero-filled)."""

    bucket: datetime
    finished: Mapping[OrderState, int]

    @property
    def total(self) -> int:
        return sum(self.finished.values())


class ModelUsage(Model):
    """One model request's token usage, and the skill running then, as a transcript reader
    parsed them."""

    provider: ProviderName
    model: ModelName
    occurred_at: datetime
    tokens_in: int = Field(ge=0)
    tokens_out: int = Field(ge=0)
    cache_read: int = Field(default=0, ge=0)
    cache_creation: int = Field(default=0, ge=0)
    skill: SkillName | None = None
    session: str | None = None  # the transcript's session id, for per-session counts


class LaneCost(Model):
    """A lane's settled cost per order over a window: the median of its orders' recorded spend."""

    lane: LaneName
    orders: int
    events: int
    median_usd: Decimal


class SpendSource(Model):
    """Parsed model usage from one source (e.g. a workstation's session transcripts)."""

    name: str
    usages: tuple[ModelUsage, ...] = ()


class TokenUsage(Dto):
    """One request's tokens, or a group's summed; the catalog prices cache reads/writes and long
    prompts per request."""

    tokens_in: int
    tokens_out: int
    cache_read: int = 0
    cache_creation: int = 0


class UsageDimension(StrEnum):
    """What `SpendService.usage_summary` sums a source's usage by."""

    DAY = "day"
    SKILL = "skill"
    MODEL = "model"


class UsageRollup(Model):
    """A source's usage summed over one group. A key is None when the summary doesn't group by it;
    grouped by skill, None is usage no skill claims. `long_prompt` is the part from requests over
    their model's long-prompt threshold; `cost_usd` prices the models with a list price (None when
    none has one) and `unpriced` names the rest."""

    day: date | None = None
    skill: SkillName | None = None
    model: ModelName | None = None
    tokens: TokenUsage
    long_prompt: TokenUsage | None = None
    messages: int
    sessions: int
    cost_usd: Decimal | None
    unpriced: tuple[ModelName, ...] = ()


class SpendDimension(StrEnum):
    MONTH = "month"
    LANE = "lane"
    PROVIDER = "provider"
    MODEL = "model"
    SKILL = "skill"
    REPOSITORY = "repository"  # of the run order the spend was recorded against


class SpendFilter(Model):
    window: TimeWindow
    lane: LaneName | None = None
    attributed: bool | None = None


class SpendRollup(Model):
    """Spend summed over one group; key is None for spend without that dimension (no lane)."""

    key: str | None = None
    events: int
    tokens_in: int
    tokens_out: int
    cost_usd: Decimal


class SpendBreakdown(Model):
    """Spend split by skill or lane: a row per key, `unattributed` (no key, always present) and
    the ungrouped `total` they must sum to."""

    filter: SpendFilter
    by: SpendDimension
    rows: tuple[SpendRollup, ...]
    unattributed: SpendRollup
    total: SpendRollup

    @property
    def lossless(self) -> bool:
        """The split drops and invents nothing: rows plus unattributed equal the total."""
        parts = (*self.rows, self.unattributed)
        return all(
            sum(getattr(r, f) for r in parts) == getattr(self.total, f)
            for f in ("events", "tokens_in", "tokens_out", "cost_usd")
        )


class SpendAttribution(Model):
    window: TimeWindow
    attributed_usd: Decimal
    unattributed_usd: Decimal

    @property
    def total_usd(self) -> Decimal:
        return self.attributed_usd + self.unattributed_usd


class Invoice(Model):
    """A month's billed amount, the spend view's estimates are reconciled against."""

    period: str = Field(pattern=r"^\d{4}-(0[1-9]|1[0-2])$")
    amount_usd: Decimal
    note: str = ""


class BudgetStatus(StrEnum):
    WITHIN = "within"
    OVER = "over"
    NO_BUDGET = "no_budget"


# The enforcement levels under which admission may withhold a lane's orders: shared by
# BudgetVerdict.binding and the ops policy gates so the two cannot drift.
WITHHOLDING_ENFORCEMENT: tuple[BudgetEnforcement, ...] = (
    BudgetEnforcement.ADVISORY,
    BudgetEnforcement.ENFORCED,
)


class BudgetVerdict(Model):
    """One lane's month-to-date spend plus an estimate, judged against its budget."""

    lane: LaneName
    status: BudgetStatus
    enforcement: BudgetEnforcement | None = None
    spent_usd: Decimal
    estimate_usd: Decimal | None
    budget_usd: Decimal | None = None

    @property
    def binding(self) -> bool:
        """Admission may withhold: over, enforcing, and the cost is known."""
        return (
            self.status is BudgetStatus.OVER
            and self.enforcement in WITHHOLDING_ENFORCEMENT
            and self.estimate_usd is not None
        )


class Freshness(StrEnum):
    """Worst first: the order a drift report leads with."""

    STALE = "stale"
    UNAVAILABLE = "unavailable"
    PENDING = "pending"
    FRESH = "fresh"


class StaleItem(Model):
    """One checked input: fresh, stale, never produced yet (pending) or not checkable."""

    item: str
    status: Freshness
    detail: str = ""
    refresh: str | None = None


class RunBatch(Entity):
    """4a · a tranche: one per (kind, period), e.g. drain_tranche / 2026-W31."""

    kind: str
    period: str


IMPACT_INVESTIGATE = "impact_investigate"


class InvestigateAction(StrEnum):
    """What an Investigate queues for one repository: a scan (`repo_state` + `manifest_sbom`),
    an analysis (`impact_evidence`), or nothing."""

    SCAN = "scan"
    ANALYSIS = "analysis"
    NONE = "none"


class InvestigateReason(StrEnum):
    """Why an Investigate chose its action: a scan or analysis is due, or nothing an order
    closes remains (up to date, or a gap only the tooling or the repository closes)."""

    SCAN_DUE = "scan_due"
    EVIDENCE_DUE = "evidence_due"
    UP_TO_DATE = "up_to_date"
    TOOL_GAP = "tool_gap"
    REPOSITORY_GAP = "repository_gap"


class InvestigateRequest(Model):
    # None: every repository in the answer with a gap or evidence due
    repository_ids: tuple[UUID, ...] | None = Field(default=None, max_length=MAX_ORDER_QUERY_IDS)


class RepositoryPlan(Model):
    repository_id: UUID
    action: InvestigateAction
    reason: InvestigateReason


class InvestigationPlan(Model):
    """What an Investigate queued, per repository, and the batch a poll watches (None:
    nothing queued)."""

    batch: RunBatch | None
    repositories: tuple[RepositoryPlan, ...] = ()


class RunOrder(Entity):
    """4a · one unit of work; queued, leased by a worker, finished with an outcome."""

    model_config = pydantic.ConfigDict(json_schema_serialization_defaults_required=True)

    run_batch_id: UUID | None = None
    repository_id: UUID | None = None
    artifact_id: UUID | None = None
    rule: str | None = None
    event_source: str | None = None
    asset: str
    lane: str | None = None
    state: OrderState
    priority: int
    reason: str | None = None
    requested_by: str
    lease_holder: str | None = None
    lease_generation: int = Field(default=0, ge=0, strict=True)
    lease_expires_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    completed_by: str | None = None
    work_item_id: UUID | None = None  # the remediation work item the order runs, if any
    fork_url: str | None = None  # the mirror the effort runs on (remediate_finding only)
    fork_branch: str | None = None  # its fix branch
    fork_scheduled_at: datetime | None = None  # when scheduling set them, checked
    input_artifact_id: UUID | None = None  # the asset's input document, if it takes one
    target_purl: str | None = None
    target_sha: str | None = None
    target_module_path: str | None = None


FEED_ORDER_STATES = (*FINISHED_ORDER_STATES, OrderState.AWAITING_APPROVAL)


class FeedEvent(Model):
    """One change on the ops feed: an order reaching a `FEED_ORDER_STATES` state (with its
    reason), a new assessment, or a recorded release. Exactly one is set."""

    order: RunOrder | None = None
    assessment: Assessment | None = None
    release: Release | None = None

    @property
    def position(self) -> tuple[datetime, UUID]:
        """The feed's order: when it changed, then id."""
        if self.order is not None:
            at, record_id = self.order.updated_at, self.order.id
        else:
            record = self.assessment or self.release
            assert record is not None
            at, record_id = record.created_at, record.id
        assert at is not None and record_id is not None
        return at, record_id

    @property
    def cursor(self) -> Cursor:
        """Where the feed resumes after this event."""
        return encode_cursor(*self.position)


class SpendEvent(AppendOnly):
    run_order_id: UUID | None = None
    repository_id: UUID | None = None
    repository_label: str | None = None
    loc: int | None = Field(default=None, ge=0, strict=True)
    batch: str | None = None
    note: str | None = None
    provider: str
    model: str
    skill: str | None = None
    lane: str | None = None
    tokens_in: int
    tokens_out: int
    cost_usd: Decimal
    occurred_at: datetime


class FeedSnapshot(AppendOnly):
    run_order_id: UUID | None = None
    artifact_id: UUID
    feed: str
    retrieved_at: datetime


class AssessmentInput(AppendOnly):
    """Which feed snapshot an assessment used."""

    assessment_id: UUID
    feed_snapshot_id: UUID


class Budget(Model):
    lane: LaneName
    monthly_usd: Decimal
    enforcement: BudgetEnforcement

    def verdict(self, spent: Decimal, estimate: Decimal | None) -> BudgetVerdict:
        # Unknown cost is judged on measured spend alone, and `binding` stays false.
        projected = spent if estimate is None else spent + estimate
        return BudgetVerdict(
            lane=self.lane,
            status=BudgetStatus.OVER if projected > self.monthly_usd else BudgetStatus.WITHIN,
            enforcement=self.enforcement,
            spent_usd=spent,
            estimate_usd=estimate,
            budget_usd=self.monthly_usd,
        )
