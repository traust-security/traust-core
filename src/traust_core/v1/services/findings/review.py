from __future__ import annotations

import hashlib
import hmac
import logging
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from time import perf_counter
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

import pydantic

from traust_core.v1 import contracts
from traust_core.v1.errors import ConflictError, ForbiddenError, ValidationError
from traust_core.v1.models.base import Model
from traust_core.v1.models.common import Page, PageRequest
from traust_core.v1.models.findings import (
    REFUTED_VALIDITY,
    Decision,
    Disposition,
    RecordDecision,
    ReviewCase,
    ReviewCaseKind,
    ReviewFilter,
    ReviewItem,
    ReviewItemCase,
    normalize_decision,
)
from traust_core.v1.models.identity import Principal
from traust_core.v1.models.vocabulary import (
    ReviewItemStatus,
    ReviewReason,
    Severity,
    Validity,
)
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.services.findings.claims import retained_claim_artifact
from traust_core.v1.services.findings.facts import FindingFacts
from traust_core.v1.services.findings.views import FindingViewQuery

if TYPE_CHECKING:
    from traust_core.v1.services.findings.decisions import FindingDecisions

log = logging.getLogger(__name__)


class AutoAcceptBar(Model):
    min_votes: int | None = pydantic.Field(default=None, ge=1)
    min_confidence: float | None = pydantic.Field(default=None, ge=0, le=10, allow_inf_nan=False)
    claimed_severities: frozenset[Severity] | None = pydantic.Field(default=None, min_length=1)
    require_clean_citations: bool | None = None
    allow_dissent: bool | None = None


class FalsePositiveCountersign(Model):
    auto_accept: Literal[False] | AutoAcceptBar | None = None


class NotAffectedCountersign(Model):
    auto_accept: Literal[False] | AutoAcceptBar | None = None


class ValidationRefutationCountersign(Model):
    auto_accept: bool | None = None


class CvssLoweringCountersign(Model):
    countersign: bool | None = None


class CountersignPolicy(Model):
    """One level's countersign conditions; an unset field inherits from the level below."""

    false_positive: FalsePositiveCountersign = FalsePositiveCountersign()
    not_affected: NotAffectedCountersign = NotAffectedCountersign()
    validation_refutation: ValidationRefutationCountersign = ValidationRefutationCountersign()
    cvss_lowering: CvssLoweringCountersign = CvssLoweringCountersign()
    audit_one_in: int | None = pydantic.Field(default=None, ge=1)


class CountersignConfig(Model):
    default: CountersignPolicy = CountersignPolicy()
    products: dict[UUID, CountersignPolicy] = pydantic.Field(default_factory=dict)
    repositories: dict[UUID, CountersignPolicy] = pydantic.Field(default_factory=dict)


class ReviewConfig(Model):
    valve_salt_env: str | None = None  # env var holding the audit-valve salt (a secret)
    countersign: CountersignConfig = CountersignConfig()


@dataclass(frozen=True, slots=True)
class CountersignTerms:
    """A repository's resolved countersign conditions; the defaults are core's shipped rules."""

    auto_accept: bool = True
    min_votes: int = 2
    min_confidence: float = 8
    claimed_severities: frozenset[Severity] = frozenset({Severity.LOW, Severity.INFORMATIONAL})
    require_clean_citations: bool = True
    allow_dissent: bool = False
    audit_one_in: int = 10
    validation_auto_accept: bool = False
    not_affected_auto_accept: bool = False
    not_affected_min_votes: int = 2
    not_affected_min_confidence: float = 8
    not_affected_claimed_severities: frozenset[Severity] = frozenset(
        {Severity.LOW, Severity.INFORMATIONAL}
    )
    not_affected_require_clean_citations: bool = True
    not_affected_allow_dissent: bool = False
    cvss_lowering_countersign: bool = True


SHIPPED_TERMS = CountersignTerms()
_BAR = (
    "auto_accept",
    "min_votes",
    "min_confidence",
    "claimed_severities",
    "require_clean_citations",
    "allow_dissent",
)

# where each condition is set in traust.yaml's review.countersign policies
_CONDITIONS = {
    "auto_accept": "false_positive.auto_accept",
    "min_votes": "false_positive.auto_accept.min_votes",
    "min_confidence": "false_positive.auto_accept.min_confidence",
    "claimed_severities": "false_positive.auto_accept.claimed_severities",
    "require_clean_citations": "false_positive.auto_accept.require_clean_citations",
    "allow_dissent": "false_positive.auto_accept.allow_dissent",
    "audit_one_in": "audit_one_in",
    "validation_auto_accept": "validation_refutation.auto_accept",
    "not_affected_auto_accept": "not_affected.auto_accept",
    "not_affected_min_votes": "not_affected.auto_accept.min_votes",
    "not_affected_min_confidence": "not_affected.auto_accept.min_confidence",
    "not_affected_claimed_severities": "not_affected.auto_accept.claimed_severities",
    "not_affected_require_clean_citations": "not_affected.auto_accept.require_clean_citations",
    "not_affected_allow_dissent": "not_affected.auto_accept.allow_dissent",
    "cvss_lowering_countersign": "cvss_lowering.countersign",
}

_STRICTEST: dict[str, Callable[[list[Any]], Any]] = {
    "auto_accept": all,
    "min_votes": max,
    "min_confidence": max,
    "claimed_severities": lambda values: frozenset.intersection(*values),
    "require_clean_citations": any,
    "allow_dissent": all,
    "audit_one_in": min,
    "validation_auto_accept": all,
    "not_affected_auto_accept": all,
    "not_affected_min_votes": max,
    "not_affected_min_confidence": max,
    "not_affected_claimed_severities": lambda values: frozenset.intersection(*values),
    "not_affected_require_clean_citations": any,
    "not_affected_allow_dissent": all,
    "cvss_lowering_countersign": any,
}


def _conditions(policy: CountersignPolicy) -> dict[str, Any]:
    """The `CountersignTerms` fields a policy sets explicitly."""
    fields: dict[str, Any] = {
        "audit_one_in": policy.audit_one_in,
        "validation_auto_accept": policy.validation_refutation.auto_accept,
        "cvss_lowering_countersign": policy.cvss_lowering.countersign,
    }
    for prefix, bar in (
        ("", policy.false_positive.auto_accept),
        ("not_affected_", policy.not_affected.auto_accept),
    ):
        if bar is False:
            fields[f"{prefix}auto_accept"] = False
        elif bar is not None:
            fields |= {f"{prefix}auto_accept": True}
            fields |= {f"{prefix}{name}": value for name, value in dict(bar).items()}
    return {name: value for name, value in fields.items() if value is not None}


def _strictest(terms: Collection[CountersignTerms]) -> CountersignTerms:
    """Per condition, the strictest value among `terms`; bar fields merge even under a false
    auto_accept, which beats any bar."""
    return CountersignTerms(
        **{
            name: strictest([getattr(t, name) for t in terms])
            for name, strictest in _STRICTEST.items()
        }
    )


class ReviewPolicy:
    """Who must look before a machine verdict stands."""

    def __init__(
        self, valve_salt: str | None = None, countersign: CountersignConfig | None = None
    ) -> None:
        self._salt = valve_salt
        self._countersign = countersign or CountersignConfig()

    @property
    def reads_products(self) -> bool:
        """Whether resolving a repository's terms needs the products that include it."""
        return bool(self._countersign.products)

    def terms(self, repository_id: UUID, product_ids: Collection[UUID]) -> CountersignTerms:
        """The repository's floor (`_floor`), tightened by its own policy; a looser own value
        never takes effect."""
        floor = self._floor(product_ids)
        return _strictest([floor, self._own(repository_id, floor)])

    def _floor(self, product_ids: Collection[UUID]) -> CountersignTerms:
        """Per condition, the strictest of each product's value (its own, else `default`, else
        shipped); `default`, else shipped, for a repository in no product."""
        countersign = self._countersign
        default = replace(SHIPPED_TERMS, **_conditions(countersign.default))
        products = [
            replace(default, **_conditions(countersign.products[p]))
            if p in countersign.products
            else default
            for p in product_ids
        ]
        return _strictest(products) if products else default

    def loosened(self, repository_id: UUID, product_ids: Collection[UUID]) -> list[str]:
        """The conditions (config paths) a repository's own policy sets looser than its floor."""
        floor = self._floor(product_ids)
        own = self._own(repository_id, floor)
        tightened = _strictest([floor, own])
        return [
            path
            for name, path in _CONDITIONS.items()
            if getattr(own, name) != getattr(tightened, name)
        ]

    def _own(self, repository_id: UUID, floor: CountersignTerms) -> CountersignTerms:
        own = self._countersign.repositories.get(repository_id)
        return floor if own is None else replace(floor, **_conditions(own))

    def auto_accepts(
        self,
        terms: CountersignTerms,
        votes: Mapping[str, int],
        confidence: float | None,
        claimed: str | None,
        lint_clean: bool,
        validity: Validity = Validity.FALSE_POSITIVE,
    ) -> bool:
        """A machine refutation may stand without countersign when it meets its bar in the
        terms (false_positive's, or not_affected's); dissent is any other verdict's vote."""
        prefix = {Validity.FALSE_POSITIVE: "", Validity.NOT_AFFECTED: "not_affected_"}.get(validity)
        if prefix is None:
            return False
        bar = {name: getattr(terms, f"{prefix}{name}") for name in _BAR}
        dissent = {"true_positive", "hardening", "false_positive", "not_affected"} - {validity}
        return (
            bar["auto_accept"]
            and (lint_clean or not bar["require_clean_citations"])
            and (bar["allow_dissent"] or not any(votes.get(k) for k in dissent))
            and votes.get(validity, 0) >= bar["min_votes"]
            and (confidence or 0) >= bar["min_confidence"]
            and (claimed or "").strip().lower() in bar["claimed_severities"]
        )

    def validation_auto_accepts(self, terms: CountersignTerms, validity: str | None) -> bool:
        """A validation run's refutation stands without a person under the terms; only a false
        positive can carry the tier (the decision DDL)."""
        return terms.validation_auto_accept and validity == Validity.FALSE_POSITIVE

    def needs_signoff(
        self, decision: Decision, terms: CountersignTerms = SHIPPED_TERMS, *, waived: bool = False
    ) -> ReviewReason | None:
        """A salted one-in-`audit_one_in` sample of auto-accepted refutations (the FP tier, or a
        not_affected the policy countersigned: `waived`) goes to a person; with no salt, all of
        them (an auto-accept tier without an audit valve isn't one)."""
        decision = normalize_decision(decision)
        if decision.validity not in REFUTED_VALIDITY or (decision.actor or "").startswith("human:"):
            return None
        if not (decision.auto_accept_tier or waived):
            return ReviewReason.ANALYST_REVIEW
        if self._salt is None:
            return ReviewReason.FP_AUDIT_VALVE
        digest = hmac.new(self._salt.encode(), decision.statement_key.encode(), hashlib.sha256)
        return (
            ReviewReason.FP_AUDIT_VALVE
            if int(digest.hexdigest(), 16) % terms.audit_one_in == 0
            else None
        )


class FindingReview:
    def __init__(
        self,
        uow: TraustUnitOfWork,
        policy: ReviewPolicy,
        decisions: FindingDecisions,
        views: FindingViewQuery,
    ) -> None:
        self._uow = uow
        self._policy = policy
        self._decisions = decisions
        self._views = views

    def queue(self, filter: ReviewFilter, page: PageRequest) -> Page[ReviewCase]:
        """Fold states and pending items needing attention, oldest first."""
        after = page.position()
        with self._uow as uow:
            if filter.repository_id is not None and filter.repository_ids:
                raise ValidationError("filter by one repository or by several, not both")
            if filter.repository_id is not None:
                findings = uow.findings.list_for_repository(filter.repository_id)
            elif filter.repository_ids:
                # The batch shape: one indexed read over the set (a page's worth of
                # repositories, the `repository_ids` filter `OrderFilter` set) instead of
                # one listing per repository.
                findings = uow.findings.list_for_repositories(filter.repository_ids)
            else:
                pending = self.pending()
                candidates = uow.decisions.list_finding_ids_for_review()
                ids = {*candidates, *(item.finding_id for item in pending)}
                findings = uow.findings.list_by_ids(ids) if ids else []
            if filter.repository_id is not None or filter.repository_ids:
                # The scoped pending read: the scoped findings' own items, never the
                # whole queue's.
                pending = [
                    self._read(item)
                    for item in uow.review_items.pending_for_findings(
                        {finding.id for finding in findings if finding.id}
                    )
                ]
            facts = FindingFacts.load(uow, findings, until=None, cvss=self._views.cvss)
            repository = {finding.id: finding.repository_id for finding in findings}
            cases = [
                ReviewCase(
                    kind=ReviewCaseKind.NEEDS_REVIEW,
                    finding_id=item.finding_id,
                    repository_id=repository[item.finding_id],
                    since=item.created_at,
                    review_item=item,
                )
                for item in pending
                if item.finding_id in repository
            ]
            for finding in findings:
                assert finding.id is not None
                disposition = facts.disposition(finding.id, None)
                if disposition is not None and (kind := _attention(disposition)) is not None:
                    cases.append(
                        ReviewCase(
                            kind=kind,
                            finding_id=finding.id,
                            repository_id=finding.repository_id,
                            since=disposition.last_decision_at,
                            disposition=disposition,
                        )
                    )
            # The display fields a queue row renders ride the fold itself: the views
            # assemble from the facts the fold already loaded (plus one bounded
            # locations read over the case findings alone), so a consumer serves its
            # queue without one finding-detail call per case. A finding the fold could
            # not assemble a view for keeps its case — the case is the actionable
            # datum — with the view absent.
            wanted = {case.finding_id for case in cases}
            display = {
                view.finding.id: view
                for view in self._views.views(
                    uow, [f for f in findings if f.id in wanted], None, facts=facts
                )
                if view.finding.id is not None
            }
            cases = [
                case.model_copy(update={"view": display.get(case.finding_id)}) for case in cases
            ]
        kept = sorted(
            (case for case in cases if filter.kind in (None, case.kind)), key=_oldest_first
        )
        if after is not None:
            kept = [case for case in kept if _oldest_first(case) > (after[0], str(after[1]))]
        return Page.of(kept, page.limit, key=lambda case: (case.since, _case_id(case)))

    def pending(self, limit: int | None = None) -> list[ReviewItem]:
        with self._uow as uow:
            return [self._read(item) for item in uow.review_items.pending(limit)]

    def require_pending(self, review_item_id: UUID) -> ReviewItem:
        item = self.get(review_item_id)
        if item.status != ReviewItemStatus.PENDING:
            raise ConflictError(f"review item {review_item_id} is already {item.status}")
        return item

    def cases(self, filter: ReviewFilter, page: PageRequest) -> Page[ReviewItemCase]:
        filter = ReviewFilter.model_validate(dict(filter))
        page = PageRequest.model_validate(dict(page))
        after = page.position()
        if filter.reason is not None:
            contracts.validate_enum("review_reason", filter.reason)
        normalized = contracts.normalize_enum("review_item_status", filter.status)
        statuses = tuple(
            value
            for value in contracts.enum_values("review-item-status")
            if contracts.normalize_enum("review_item_status", value) == normalized
        )
        if not statuses:
            raise ValidationError(f"unknown review status: {filter.status!r}")
        with self._uow as uow:
            rows = [
                self._read(row)
                for row in uow.review_items.page(filter, after, page.limit + 1, statuses)
            ]
            selected = Page.of(rows, page.limit, lambda row: (row.created_at, row.id))
            cases = self._views.review_cases(uow, selected.items)
        for case in cases:
            finding_id = case.review_item.finding_id
            linked = {lead.ref for lead in case.external_refs}
            for artifact_id in case.evidence_artifact_ids:
                reference = f"traust:artifact:{artifact_id}#finding={finding_id}"
                if reference in linked:
                    self._decisions.validation_evidence(artifact_id, finding_id=finding_id)
        return Page(items=tuple(cases), next=selected.next)

    def get(self, review_item_id: UUID) -> ReviewItem:
        with self._uow as uow:
            return self._read(uow.review_items.get(review_item_id))

    def for_finding(self, finding_id: UUID) -> list[ReviewItem]:
        with self._uow as uow:
            uow.findings.get(finding_id)
            return [self._read(row) for row in uow.review_items.list_for_finding(finding_id)]

    def needs_review(self, finding_id: UUID) -> bool:
        with self._uow as uow:
            uow.findings.get(finding_id)
            if uow.review_items.has_pending(finding_id):
                return True
            history = uow.decisions.list_for_finding(finding_id)
            disposition = Disposition.fold(finding_id, history)
            return disposition.awaiting_signoff or disposition.fp_reassertion_blocked

    def record(self, item: ReviewItem) -> ReviewItem:
        """Create a review item using canonical classifiers, never historical spellings."""
        item = ReviewItem.model_validate(dict(item))
        if any(value is not None for value in (item.id, item.created_at, item.updated_at)):
            raise ValidationError("new review items cannot supply database identity or timestamps")
        self._validate(item)
        with self._uow as uow:
            uow.findings.get(item.finding_id)
            for decision_id in (item.decision_id, item.resolved_by_decision_id):
                if decision_id is not None:
                    decision = uow.decisions.get(decision_id)
                    if decision.finding_id != item.finding_id:
                        raise ValidationError("review decisions must judge the item's finding")
            saved = uow.review_items.add(item)
            uow.commit()
            return saved

    def import_item(self, item: ReviewItem, *, resolution_note: str | None = None) -> ReviewItem:
        """Project a historical source item without modifying its retained source artifact."""
        item = ReviewItem.model_validate(dict(item))
        item = self._read(item)
        if item.status == ReviewItemStatus.REJECTED and (resolution_note or "").startswith(
            "bulk-closed"
        ):
            item = item.model_copy(update={"status": ReviewItemStatus.CLOSED_UNREVIEWED})
        return self.record(item)

    def request_signoff(
        self, finding_id: UUID, reason: ReviewReason, *, decision_id: UUID | None = None
    ) -> ReviewItem:
        with self._uow.write() as uow:
            item = request(uow, finding_id, reason, decision_id)
            uow.commit()
            return self._read(item)

    def resolve(
        self,
        review_item_id: UUID,
        statement: RecordDecision,
        principal: Principal,
        *,
        status: ReviewItemStatus = ReviewItemStatus.ACCEPTED,
    ) -> ReviewItem:
        started = perf_counter()
        if statement is None:
            raise ValidationError("a review answer requires a decision on its finding")
        statement = RecordDecision.model_validate(dict(statement))
        principal = Principal.model_validate(dict(principal))
        if not principal.is_verified_human():
            raise ForbiddenError("a review answer needs a verified human")
        contracts.validate_enum("review_item_status", status)
        if status not in (ReviewItemStatus.ACCEPTED, ReviewItemStatus.REJECTED):
            raise ValidationError("a reviewed item must be accepted or rejected")
        with self._uow.write() as uow:
            known = uow.review_items.get(review_item_id)
            uow.findings.get_for_update(known.finding_id)
            item = self._read(uow.review_items.get_for_update(review_item_id))
            if statement.finding_id != item.finding_id:
                raise ValidationError("the resolving decision must judge the item's finding")
            if item.decision_id is not None:
                proposal = uow.decisions.get(item.decision_id)
                if retained_claim_artifact(uow, proposal) is not None:
                    raise ValidationError("claim correction reviews are answered by correct_claim")
            if item.status not in (ReviewItemStatus.PENDING, status):
                raise ConflictError("review item is already closed")
            if item.status != ReviewItemStatus.PENDING:
                if item.resolved_by_decision_id is None:
                    raise ConflictError("review item is already closed")
                original = uow.decisions.get(item.resolved_by_decision_id)
                replay = Decision(
                    **statement.model_dump(exclude={"occurred_at"}),
                    actor=principal.ref,
                    occurred_at=statement.occurred_at or original.occurred_at,
                    statement_key="pending",
                )
                if (
                    self._decisions.statement_key(original) != self._decisions.statement_key(replay)
                    or (original.rationale or "").strip() != statement.rationale.strip()
                ):
                    raise ConflictError("review item is already closed")
            decision = self._decisions.decide(statement, principal)
            if (decision.rationale or "").strip() != statement.rationale.strip():
                raise ConflictError("this judgement already has a different recorded rationale")
            if item.status != ReviewItemStatus.PENDING:
                if item.resolved_by_decision_id == decision.id:
                    return item
                raise ConflictError("review item is already closed")
            saved = uow.review_items.update(
                item.model_copy(update={"status": status, "resolved_by_decision_id": decision.id})
            )
            uow.commit()
        committed = (
            saved.id,
            saved.finding_id,
            decision.id,
            saved.status,
            (perf_counter() - started) * 1000,
        )
        self._uow.after_commit(
            lambda: log.info(
                "review resolved item=%s finding=%s decision=%s status=%s duration_ms=%.1f",
                *committed,
            )
        )
        return saved

    def close_unreviewed(self, review_item_id: UUID) -> ReviewItem:
        with self._uow.write() as uow:
            item = self._read(uow.review_items.get_for_update(review_item_id))
            if item.status == ReviewItemStatus.CLOSED_UNREVIEWED:
                return item
            if item.status != ReviewItemStatus.PENDING:
                raise ConflictError("review item is already closed")
            item = item.model_copy(update={"status": ReviewItemStatus.CLOSED_UNREVIEWED})
            self._validate(item)
            saved = uow.review_items.update(item)
            uow.commit()
            return saved

    @staticmethod
    def _validate(item: ReviewItem) -> None:
        contracts.validate_enum("review_item_status", item.status)
        if item.reason is not None:
            contracts.validate_enum("review_reason", item.reason)
        if (
            item.status in (ReviewItemStatus.PENDING, ReviewItemStatus.CLOSED_UNREVIEWED)
            and item.resolved_by_decision_id is not None
        ):
            raise ValidationError("an unreviewed item cannot identify a resolving decision")

    @staticmethod
    def _read(item: ReviewItem) -> ReviewItem:
        values = dict(item)
        for field, name in (("status", "review_item_status"), ("reason", "review_reason")):
            if (value := values[field]) is not None:
                normalized = contracts.normalize_enum(name, value)
                values[field] = next((p.value for p in normalized.pairs if p.enum == name), value)
        return ReviewItem.model_validate(values)


def _attention(d: Disposition) -> ReviewCaseKind | None:
    """The worst fold state that needs a person, as countersign's queue ranked them."""
    if d.awaiting_signoff:
        return ReviewCaseKind.AWAITING_SIGNOFF
    if d.fp_overridden:
        return ReviewCaseKind.FP_OVERRIDDEN
    if d.fp_reassertion_blocked:
        return ReviewCaseKind.FP_REASSERTION_BLOCKED
    return ReviewCaseKind.CONFLICT if d.conflict else None


def _case_id(case: ReviewCase) -> UUID:
    item = case.review_item
    return item.id if item is not None and item.id is not None else case.finding_id


def _oldest_first(case: ReviewCase) -> tuple[datetime, str]:
    return (case.since, str(_case_id(case)))


def request(
    uow: TraustUnitOfWork,
    finding_id: UUID,
    reason: ReviewReason,
    decision_id: UUID | None = None,
) -> ReviewItem:
    """The pending item for (finding, reason, proposal), inside the caller's write transaction."""
    contracts.validate_enum("review_reason", reason)
    uow.findings.get_for_update(finding_id)
    if decision_id is not None and uow.decisions.get(decision_id).finding_id != finding_id:
        raise ValidationError("review decisions must judge the item's finding")
    waiting = uow.review_items.find_pending(finding_id, reason, decision_id)
    if waiting is not None:
        return waiting
    return uow.review_items.add(
        ReviewItem(
            finding_id=finding_id,
            decision_id=decision_id,
            reason=reason,
            status=ReviewItemStatus.PENDING,
        )
    )
