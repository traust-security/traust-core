from __future__ import annotations

import json
import logging
from collections import defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol
from uuid import UUID, uuid4

import pydantic

from traust_core.v1 import contracts
from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    DocumentError,
    ForbiddenError,
    IntegrityError,
    NotFoundError,
    ValidationError,
)
from traust_core.v1.models.artifacts import (
    FindingClaimArtifact,
    ImpactAnalysisArtifact,
    ReportArtifact,
    SchemaView,
    ThreatModelArtifact,
    TriageArtifact,
    ValidationArtifact,
    VulnFindingsArtifact,
)
from traust_core.v1.models.assessment import (
    ASSESSMENT_COMPLETED,
    Artifact,
    Assessment,
    AssessmentIntakeBindings,
    AssessmentKind,
)
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.cvss import CvssSource
from traust_core.v1.models.findings import (
    RATIONALE_MIN_LENGTH,
    AssessedJudgment,
    Decision,
    DecisionApprover,
    Disposition,
    Finding,
    FindingContext,
    FindingExternalRef,
    Label,
    Location,
    RecordDecision,
    Restatement,
    ReviewItem,
    StatedAdvisory,
    StatedRow,
    StatementKey,
    TriageInput,
    TriageItem,
    TriageRecordResult,
    _approver_identity,
    introducer,
    normalize_decision,
    statement_key,
)
from traust_core.v1.models.identity import Principal
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.inventory import DEFAULT_FORGE_HOSTS, Product
from traust_core.v1.models.operations import REMEDIATE_FINDING, RecordKind, RunOrder
from traust_core.v1.models.validation import (
    ValidationAttempt,
    ValidationFilter,
    ValidationFindingOutcome,
    ValidationFindingResult,
    ValidationRecordingEvidence,
    ValidationRecordInput,
    ValidationRecordResult,
    ValidationSourceBinding,
)
from traust_core.v1.models.values import GitSha, HttpsRepoUrl
from traust_core.v1.models.vocabulary import (
    ActorKind,
    DecisionReason,
    DispositionResolution,
    EvidenceGrade,
    FindingKind,
    ReviewItemStatus,
    ReviewReason,
    SourceChannel,
    SourceType,
    ValidationVerdict,
    Validity,
)
from traust_core.v1.providers.clock import Clock
from traust_core.v1.providers.sources import ForgeFiles, SourceProvider, WorkspaceFiles
from traust_core.v1.rendering import MarkdownRenderer
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectKey, ObjectStore
from traust_core.v1.services.artifact_publishing import AssessmentLog, record_artifact, stored_bytes
from traust_core.v1.services.findings import challenge as challenged
from traust_core.v1.services.findings import state_history
from traust_core.v1.services.findings.exposures import wait_past, wait_past_moves
from traust_core.v1.services.findings.intake import UnboundRowError, identities_at
from traust_core.v1.services.findings.precedents import FindingPrecedents
from traust_core.v1.services.findings.rating import RatingPolicy
from traust_core.v1.services.findings.records import FindingRecords
from traust_core.v1.services.findings.restatement import RestatementPolicy
from traust_core.v1.services.findings.review import (
    SHIPPED_TERMS,
    CountersignTerms,
    ReviewPolicy,
    request,
)
from traust_core.v1.services.ledger import LedgerService
from traust_core.v1.services.lint import Lint, LintContext, LintReport
from traust_core.v1.services.portfolio import Inventory
from traust_core.v1.services.validation import (
    VALIDATION_RECORDING,
    VALIDATION_SYSTEM,
    ValidationRecords,
    validation_link,
)

if TYPE_CHECKING:
    from traust_core.v1.services.exposure import AdvisoryCvssReader, StoredAdvisories
    from traust_core.v1.services.findings.intake import FindingIntake
    from traust_core.v1.services.operations import OpsService


log = logging.getLogger(__name__)

# the documents whose rows state an advisory's `finding.dependency` (traust-contracts#190)
_STATED_DOCUMENTS = {
    ReportArtifact.schema: ReportArtifact,
    VulnFindingsArtifact.schema: VulnFindingsArtifact,
}


def _gapped(row: StatedAdvisory) -> bool:
    return row.dependency is not None and row.dependency.gap is not None


_CLASSIFIERS = {
    "validity": "validity",
    "resolution": "disposition_resolution",
    "evidence_grade": "evidence_grade",
    "reason": "decision_reason",
    "severity": "severity",
    "source_channel": "source_channel",
}
TRIAGE = AssessmentKind.TRIAGE
_VALIDITY = {
    "true_positive": Validity.CONFIRMED,
    "hardening": Validity.CONFIRMED,
    "false_positive": Validity.FALSE_POSITIVE,
    "not_affected": Validity.NOT_AFFECTED,
}
# NEED(hardening-weight): legacy recorded the category-aware risk weight (lambda) on each hardening
# verdict; decision has no column for it, so it is not stored (rating reads it from config).

PRECEDENTS_PER_FINDING = 3


_SIGNOFF_REASONS = frozenset({ReviewReason.ANALYST_REVIEW, ReviewReason.FP_AUDIT_VALVE})


def _signoff_items(
    uow: TraustUnitOfWork, finding_id: UUID, decision: Decision, known: tuple[UUID, ...]
) -> tuple[UUID, ...]:
    """The signoff items recorded for a decision when it was first written."""
    return tuple(
        item.id
        for item in uow.review_items.list_for_finding(finding_id)
        if item.id is not None
        and item.id not in known
        and item.decision_id == decision.id
        and item.reason in _SIGNOFF_REASONS
    )


class RepositoryProducts(Protocol):
    def list_products_of(self, repository_id: UUID) -> list[Product]: ...


class FindingDecisions:
    """Decisions are the only writes to a finding's state; every read is a view over them."""

    def __init__(
        self,
        uow: TraustUnitOfWork,
        ledger: LedgerService | None,
        lint: Lint,
        precedents: FindingPrecedents,
        *,
        clock: Clock,
        objects: ObjectStore,
        review: ReviewPolicy,
        rating: RatingPolicy,
        restatement: RestatementPolicy | None = None,
        validation_records: ValidationRecords | None = None,
        source: SourceProvider | None = None,
        hosts: Collection[str] = DEFAULT_FORGE_HOSTS,
        recording: OpsService | None = None,
        cvss: AdvisoryCvssReader | None = None,
        intake: FindingIntake | None = None,
        advisories: StoredAdvisories | None = None,
        products: RepositoryProducts | None = None,
    ) -> None:
        if review.reads_products and products is None:
            raise ConfigError("product countersign policies need the products of a repository")
        self._uow = uow
        self._cvss = cvss
        self._products = products
        self._intake = intake  # binds a prepared item to its row (`_stated`)
        self._advisories = advisories
        self._inventory = Inventory(uow)
        self._log = AssessmentLog(uow)
        self._records = FindingRecords(uow)
        self._ledger = ledger
        self._lint = lint
        self._precedents = precedents
        self._clock = clock
        self._objects = objects
        self._review = review
        self._rating = rating
        self._restatement = restatement or RestatementPolicy()
        self._source = source
        self._hosts = hosts
        self._recording = recording
        self._validation_records = validation_records or ValidationRecords(
            uow, objects, findings=self._records
        )

    def decide(self, command: RecordDecision, principal: Principal) -> Decision:
        """A person's statement, if they may make it; a retried statement is the same decision."""
        command = RecordDecision.model_validate(dict(command))
        principal = Principal.model_validate(dict(principal))
        self._validate_classifiers(command)
        with self._uow.write() as uow:
            finding = uow.findings.get_for_update(command.finding_id)
            if (
                command.artifact_id is not None
                and self._log.get_artifact(command.artifact_id).kind == FindingClaimArtifact.schema
            ):
                raise ValidationError(
                    "claim corrections use request_claim_correction/correct_claim"
                )
            self._check_refs(
                finding.repository_id, command.repository_ref_id, command.fixed_repository_ref_id
            )
            now = self._clock.now()
            draft = Decision(
                **command.model_dump(exclude={"occurred_at"}),
                actor=principal.ref,
                occurred_at=command.occurred_at or now,
                statement_key="pending",
            )
            draft = draft.model_copy(update={"statement_key": self.statement_key(draft)})
            Disposition.admit([], draft, principal, now)
            history = uow.decisions.list_for_finding(finding.id)
            if draft.challenged_cvss_vector is not None:
                pending = Disposition.fold(finding.id, history).challenge
                if pending is None or pending.vector != draft.challenged_cvss_vector:
                    raise ForbiddenError(
                        f"{principal.ref}: a person countersigns the finding's pending "
                        "challenged vector as proposed, never a vector of their own"
                    )
                self._require_override_approver(uow, pending.decision_id, history, principal)
            if self._ledger is not None:
                self._ledger.require_intact(finding.repository_id)
            same = self._same(draft, history)
            if same is not None:
                return normalize_decision(same)
            Disposition.admit(self._admission_history(draft, history), draft, principal, now)
            saved = state_history.record(draft, uow, self._rating, history=history, cvss=self._cvss)
            if self._ledger is not None:
                self._ledger.append_decision(saved, finding.repository_id)
            uow.commit()
        self._uow.after_commit(
            lambda: log.info(
                "decision %s on finding %s actor_kind=%s", saved.id, finding.id, principal.kind
            )
        )
        return normalize_decision(saved)

    @staticmethod
    def _require_override_approver(
        uow: TraustUnitOfWork,
        proposal_id: UUID | None,
        history: Sequence[Decision],
        principal: Principal,
    ) -> None:
        """An administrator's override is countersigned by one of its restatement's approvers,
        never its author (D17); a machine's proposal by any person."""
        # a re-application (D18) carries the admitted proposal's vector: the gate is its admitter's
        proposal = challenged.admitting([d for d in history if d.challenged_cvss_vector])
        if proposal is None or proposal_id is None:
            return
        first = introducer(proposal, history)
        if first.restates_id is None or not (first.actor or "").startswith("human:"):
            return
        named = {
            _approver_identity(a.approver.removeprefix("human:"))
            for a in uow.decision_approvers.list_for_decision(first.id)
        }
        signer = _approver_identity(principal.identity)
        if first.actor == principal.ref or signer not in named:
            raise ForbiddenError(
                f"{principal.ref}: an administrator's override is countersigned by one of its "
                "restatement's approvers"
            )

    @staticmethod
    def _validate_classifiers(command: RecordDecision | Restatement | Decision) -> None:
        for field, name in _CLASSIFIERS.items():
            if (value := getattr(command, field, None)) is not None:
                contracts.validate_enum(name, value)

    def _check_refs(self, repository_id: UUID, *refs: UUID | None) -> None:
        for ref_id in refs:
            if ref_id is not None:
                ref = self._inventory.get_ref(ref_id)
                if ref.repository_id != repository_id:
                    raise ValidationError(f"commit {ref.id} is not in finding's repository")

    def _same(self, draft: Decision, history: Sequence[Decision] | None = None) -> Decision | None:
        known = self._uow.decisions.find_by_statement(draft.finding_id, draft.statement_key)
        if known is not None:
            return known
        if history is None:
            history = self._uow.decisions.list_for_finding(draft.finding_id)
        return next(
            (row for row in history if self.statement_key(row) == draft.statement_key), None
        )

    def _admission_history(self, draft: Decision, history: list[Decision]) -> list[Decision]:
        if draft.resolution is None:
            return history
        line = self._line(draft)
        lines = {row.id: self._line(row) for row in history if row.resolution is not None}
        scoped = any(row.resolution is not None and lines[row.id] == line for row in history)
        target = line if scoped else None
        return [
            row
            if row.resolution is None or lines[row.id] == target
            else row.model_copy(update={"resolution": None})
            for row in history
        ]

    def _line(self, decision: Decision) -> str | UUID | None:
        ref_id = decision.repository_ref_id
        if decision.assessment_id is not None:
            judged = self._log.get(decision.assessment_id)
            if judged.baseline_assessment_id is not None:
                judged = self._log.get(judged.baseline_assessment_id)
            ref_id = judged.repository_ref_id
        return None if ref_id is None else self._inventory.get_ref(ref_id).name or ref_id

    def get(self, decision_id: UUID) -> Decision:
        with self._uow as uow:
            return normalize_decision(uow.decisions.get(decision_id))

    def list_for_finding(self, finding_id: UUID) -> list[Decision]:
        with self._uow as uow:
            uow.findings.get(finding_id)
            return [normalize_decision(row) for row in uow.decisions.list_for_finding(finding_id)]

    def newest_person_statement(self) -> datetime | None:
        """When a person last judged: the moment the stored census builds stop serving until
        the next one is folded (the counts must move with a countersign decide)."""
        with self._uow as uow:
            return uow.decisions.newest_person_statement()

    def for_repository(self, repository_id: UUID) -> list[Decision]:
        """Every decision on the repository's findings, restated ones included, judgement order."""
        with self._uow as uow:
            findings = self._records.ids_for_repository(repository_id)
            return (
                [normalize_decision(row) for row in uow.decisions.list_for_findings(findings)]
                if findings
                else []
            )

    def for_findings(
        self, finding_ids: Collection[UUID], until: datetime | None = None
    ) -> list[Decision]:
        """Every decision on these findings, restated ones included, judgement order; those made
        after `until` are left out."""
        with self._uow as uow:
            return [
                normalize_decision(row)
                for row in uow.decisions.list_for_findings(finding_ids, until=until)
            ]

    def for_assessments(self, assessment_ids: Collection[UUID]) -> list[Decision]:
        """The decisions these assessments made, judgement order (a work item's fold)."""
        if not assessment_ids:
            return []
        with self._uow as uow:
            return [
                normalize_decision(row)
                for row in uow.decisions.list_for_assessments(assessment_ids)
            ]

    def require_signable(self) -> None:
        """Refuse up front, writing nothing, when the ledger must sign and can't."""
        if self._ledger is not None:
            self._ledger.require_signable()

    def require_order_ledger(self, *, signed: bool = False) -> None:
        """Admit a decision-producing order against this writer's ledger, not its planner's."""
        ledger = self._ledger
        LedgerService.require_order_config(ledger.config if ledger else None, signed=signed)
        if (ledger is not None and ledger._uow is not self._uow) or (
            self._recording is not None and self._recording._uow is not self._uow
        ):
            raise ConfigError("order-bound decisions, proof and lease must share a unit of work")

    def _require_assessment_ledger(self, assessment_id: UUID) -> None:
        if self._log.get(assessment_id).run_order_id is not None:
            self.require_order_ledger()
        else:
            self.require_signable()

    def statement_key(self, decision: Decision) -> StatementKey:
        return statement_key(decision)

    def authorize_claim(self, principal: Principal, approvers: tuple[str, ...]) -> frozenset[str]:
        return self._restatement.authorize_claim(principal, approvers)

    def append_claim(
        self,
        finding_id: UUID,
        artifact_id: UUID,
        principal: Principal,
        *,
        document: FindingClaimArtifact,
        ticket: str,
        rationale: str,
        restates_id: UUID | None = None,
        approvers: frozenset[str] = frozenset(),
    ) -> Decision:
        """Append the claim audit record inside its owner's locked transaction."""
        if not principal.is_verified_human():
            raise ForbiddenError("a claim correction needs a verified human")
        if not ticket.strip() or len(rationale.strip()) < RATIONALE_MIN_LENGTH:
            raise ValidationError("a claim decision requires a ticket and meaningful rationale")
        if restates_id is not None:
            approvers = self._restatement.authorize_claim(principal, tuple(approvers))
        with self._uow as uow:
            finding = uow.findings.get_for_update(finding_id)
            artifact = self._log.get_artifact(artifact_id)
            if artifact.kind != FindingClaimArtifact.schema:
                raise ValidationError("a claim decision requires a finding-claim artifact")
            document = FindingClaimArtifact.parse(document.payload)
            if sha256_hex(document.payload) != artifact.digest:
                raise IntegrityError("the claim document does not match its retained artifact")
            if UUID(document.finding_id) != finding_id:
                raise ValidationError("a claim artifact belongs to another finding")
            if restates_id is not None:
                original = uow.decisions.get(restates_id)
                if (
                    original.finding_id != finding_id
                    or original.artifact_id != artifact_id
                    or original.reason != DecisionReason.BASELINE_REWRITE
                    or original.restates_id is not None
                ):
                    raise ValidationError("a claim acceptance must retain its proposal")
            if self._ledger is not None:
                self._ledger.require_intact(finding.repository_id)
            draft = Decision(
                finding_id=finding_id,
                artifact_id=artifact_id,
                restates_id=restates_id,
                statement_key="pending",
                reason=DecisionReason.BASELINE_REWRITE,
                actor=principal.ref,
                ticket=ticket.strip(),
                rationale=rationale.strip(),
                source_channel=SourceChannel.INTERACTIVE,
                occurred_at=self._clock.now(),
            )
            draft = draft.model_copy(update={"statement_key": self.statement_key(draft)})
            same = self._same(draft)
            if same is not None:
                if same.rationale != draft.rationale:
                    raise ConflictError("this claim decision already has a different rationale")
                return same
            saved = state_history.record(draft, uow, self._rating, cvss=self._cvss)
            for approver in sorted(approvers):
                uow.decision_approvers.add(
                    DecisionApprover(decision_id=saved.id, approver=f"human:{approver}")
                )
            if self._ledger is not None:
                self._ledger.append_decision(saved, finding.repository_id)
            return saved

    def append_occurrence_claim(
        self,
        finding_id: UUID,
        principal: Principal,
        *,
        ticket: str,
        rationale: str,
    ) -> tuple[Decision, bool]:
        """Append a recorded occurrence claim's audit record: a data_error statement
        under the person's authority, judging no validity, resolution or severity (the
        disposition fold reads none of it). Returns the decision and whether this call
        appended it (False: the same statement already stood — idempotent)."""
        if not principal.is_verified_human():
            raise ForbiddenError("an occurrence claim needs a verified human")
        if not ticket.strip() or len(rationale.strip()) < RATIONALE_MIN_LENGTH:
            raise ValidationError("an occurrence claim requires a ticket and meaningful rationale")
        with self._uow as uow:
            finding = uow.findings.get_for_update(finding_id)
            if self._ledger is not None:
                self._ledger.require_intact(finding.repository_id)
            draft = Decision(
                finding_id=finding_id,
                statement_key="pending",
                reason=DecisionReason.DATA_ERROR,
                actor=principal.ref,
                ticket=ticket.strip(),
                rationale=rationale.strip(),
                source_channel=SourceChannel.INTERACTIVE,
                occurred_at=self._clock.now(),
            )
            draft = draft.model_copy(update={"statement_key": self.statement_key(draft)})
            same = self._same(draft)
            if same is not None:
                return same, False
            saved = uow.decisions.add_statement(draft)
            if self._ledger is not None:
                self._ledger.append_decision(saved, finding.repository_id)
            uow.commit()
            return saved, True

    def restate(self, restatement: Restatement, principal: Principal) -> Decision:
        """An administrator's correction: a new decision that replaces the one it restates."""
        restatement = Restatement.model_validate(dict(restatement))
        principal = Principal.model_validate(dict(principal))
        self._validate_classifiers(restatement)
        contracts.validate_enum("restatement_reason", restatement.reason)
        restatement.validate_authority()
        approvers = self._restatement.authorize(restatement, principal)
        with self._uow.write() as uow:
            original = uow.decisions.get(restatement.decision_id)
            finding = uow.findings.get_for_update(original.finding_id)
            restated = normalize_decision(original)
            history = uow.decisions.list_for_finding(restated.finding_id)
            commit = restated.repository_ref_id
            if restated.assessment_id is not None:
                commit = self._log.get(restated.assessment_id).repository_ref_id
            if restatement.challenged_cvss_vector is not None:
                restatement = restatement.model_copy(
                    update={"challenged_cvss_vector": self._override(uow, finding, restatement)}
                )
            draft = restated.model_copy(
                update={
                    **restatement.updates(restated),
                    "id": None,
                    "created_at": None,
                    "assessment_id": None,
                    "repository_ref_id": commit,
                    "restates_id": restated.id,
                    "auto_accept_tier": False,
                    "actor": principal.ref,
                    "reason": restatement.reason,
                    "ticket": restatement.ticket.strip(),
                    "rationale": restatement.rationale,
                    "occurred_at": self._clock.now(),
                }
            )
            draft = Decision.model_validate(dict(draft))
            self._validate_classifiers(draft)
            self._check_refs(finding.repository_id, commit, draft.fixed_repository_ref_id)
            draft = draft.model_copy(update={"statement_key": self.statement_key(draft)})
            same = self._same(draft, history)
            if same is not None:
                return normalize_decision(same)
            draft = restatement.correct(
                restated,
                [normalize_decision(row) for row in history],
                principal,
                draft.occurred_at,
                commit,
            )
            self._admit_override(uow, finding, draft, history, approvers)
            if self._ledger is not None:
                self._ledger.require_intact(finding.repository_id)
            saved = state_history.record(draft, uow, self._rating, cvss=self._cvss)
            for approver in sorted(approvers):
                ref = f"{ActorKind.HUMAN}:{approver}"
                uow.decision_approvers.add(DecisionApprover(decision_id=saved.id, approver=ref))
            if self._ledger is not None:
                self._ledger.append_decision(saved, finding.repository_id)
            uow.commit()
        self._uow.after_commit(
            lambda: log.info(
                "decision %s restated as %s actor_kind=%s", restated.id, saved.id, principal.kind
            )
        )
        return normalize_decision(saved)

    def _override(self, uow: TraustUnitOfWork, finding: Finding, restatement: Restatement) -> str:
        """An administrator's override vector, shaped as a challenge of the finding's published
        Base vector and scored by the calculator (D13, D16)."""
        assert restatement.challenged_cvss_vector is not None
        occurrence, chosen = state_history.published(
            uow, finding.id, finding.advisory_id, self._cvss
        )
        base = challenged.published_base(
            chosen, occurrence.cvss_vector if occurrence is not None else None
        )
        return challenged.override(
            restatement.challenged_cvss_vector,
            current=base,
            advisory=finding.advisory_id is not None,
        )

    def _admit_override(
        self,
        uow: TraustUnitOfWork,
        finding: Finding,
        draft: Decision,
        history: Sequence[Decision],
        approvers: frozenset[str],
    ) -> None:
        """An override becomes the finding's challenged vector, and a lowering one names an approver
        to countersign it (D17); a clear that would lower the severity is refused (D16)."""
        replaced = next((d for d in history if d.id == draft.restates_id), None)
        vector = draft.challenged_cvss_vector  # none, or carried by a restatement of another field
        if replaced is not None and vector == replaced.challenged_cvss_vector:
            vector = None
        clearing = (
            replaced is not None
            and replaced.severity is not None
            and draft.severity is None
            and replaced.assessment_id is None
        )
        if vector is None and not clearing:
            return
        folded = state_history.fold(
            uow, self._rating, finding.id, finding.kind, [*history, draft], self._cvss,
            finding.advisory_id,
        )  # fmt: skip
        if vector is not None and folded.challenge_vector != vector:
            raise ValidationError(
                "weaker or ungraded evidence cannot override a challenged vector: the "
                "restatement's evidence grade must be at least the proposal's"
            )
        if vector is None and folded.cleared_in_force:
            raise ValidationError(
                "clearing this level would lower the severity, so it is refused: restate with a "
                "vector the calculator scores, which one of the restatement's approvers "
                "countersigns"
            )
        if folded.challenge_status == challenged.AWAITING_SIGNOFF and not approvers:
            raise ValidationError(
                "this override lowers the severity: it waits for one of its approvers to "
                "countersign, so it names at least one"
            )

    def prepare(self, assessment_id: UUID) -> TriageInput:
        """What a triage of one assessment judges: its findings as reported, where, precedents."""
        with self._uow as uow:
            assessment = self._log.get(assessment_id)
            subject = self._inventory.subject(assessment.repository_ref_id, assessment_id)
            occurrences = uow.occurrences.list_for_assessment(assessment_id)
            findings = {
                f.id: f for f in uow.findings.list_by_ids({o.finding_id for o in occurrences})
            }
            where: dict[UUID, list[Location]] = defaultdict(list)
            for loc in uow.locations.list_for_occurrences([o.id for o in occurrences]):
                where[loc.occurrence_id].append(loc)
        precedents = self._precedents.for_findings(
            {o.finding_id: where[o.id] for o in occurrences}, PRECEDENTS_PER_FINDING
        )
        stated = self._stated(assessment)
        return TriageInput(
            subject=subject,
            findings=FindingContext(),
            prepared_at=self._clock.now(),
            assessor=assessment.assessor,
            items=tuple(
                TriageItem(
                    finding=findings[o.finding_id],
                    fork=findings[o.finding_id].fork,
                    occurrence=o,
                    locations=tuple(where[o.id]),
                    precedents=tuple(precedents.get(o.finding_id, ())),
                    stated=stated.get(o.finding_id),
                )
                for o in occurrences
            ),
        )

    def _stated(self, assessment: Assessment) -> dict[UUID, tuple[StatedAdvisory, ...]]:
        """Each admitted finding's advisory evidence, every row of the assessment's report or
        scan bound to it in row order, each bound as recording identified it. A finding with
        no readable bound row is left out: unknown, never "no gap". A finding whose evidence is
        incomplete keeps its readable rows only when one states a gap: nothing missing can take
        that gap away. Its evidence is incomplete when a bound row is unreadable, or a gapped
        row binds it and another finding at once (which one's gap it is can't be told). Every
        finding's is incomplete when a document can't be read or bound, or a gapped or
        unreadable row binds none (a rebaseline may have moved its finding): either may state a
        gap for any of them. An ungapped row no one finding owns can hide no gap, so it changes
        nothing. None of these fails the request; a store failure or a
        corrupt claim history still raises. The warnings name the failure's class, never its
        text: that quotes the document."""
        if self._intake is None:
            return {}
        stated: dict[UUID, list[StatedAdvisory]] = defaultdict(list)
        incomplete: set[UUID] = set()
        # a document it can't read, or a gapped row it can't attribute, may be any finding's
        anyones = False
        for _, artifact in self._log.documents([assessment], list(_STATED_DOCUMENTS)):
            try:
                doc = _STATED_DOCUMENTS[artifact.kind].parse(stored_bytes(self._objects, artifact))
            except (NotFoundError, ValidationError) as error:
                self._degraded(assessment, artifact, error, "can't be read")
                anyones = True
                continue
            try:
                rows = self._intake.row_candidates(assessment, doc, advisories=self._advisories)
            except UnboundRowError as error:
                self._degraded(assessment, artifact, error, "can't be bound to its findings")
                anyones = True
                continue
            raws = json.loads(doc.payload)["findings"]
            unattributed = ambiguous = 0  # readable gapped rows no one finding owns
            for i, (raw, bound) in enumerate(zip(raws, rows, strict=True)):
                row: StatedAdvisory | None
                try:
                    row = StatedAdvisory.of_row(StatedRow.model_validate(raw))
                except pydantic.ValidationError as error:
                    self._degraded(assessment, artifact, error, f"states row {i} unreadably")
                    row = None
                if row is not None and len(bound) == 1:
                    stated[next(iter(bound))].append(row)
                elif row is not None and not _gapped(row):
                    continue  # unattributed, but it states no gap a finding could lack
                elif bound:
                    incomplete |= bound  # unreadable, or gapped and binding two findings
                    ambiguous += row is not None
                else:
                    anyones = True  # gapped or unreadable, and binding none
                    unattributed += row is not None
            for reason, count in (("unattributed", unattributed), ("ambiguous", ambiguous)):
                if count:
                    # in fields the deployed formatter keeps (reason, count), never the rows'
                    # text; an unreadable row has its own warning
                    log.warning(
                        "assessment %s: artifact %s has %d gapped row(s) binding %s: their "
                        "findings' evidence is incomplete",
                        assessment.id,
                        artifact.id,
                        count,
                        "no finding" if reason == "unattributed" else "several findings",
                        extra={"reason": reason, "count": count},
                    )
        return {
            f: tuple(rows)
            for f, rows in stated.items()
            if not (anyones or f in incomplete) or any(map(_gapped, rows))
        }

    @staticmethod
    def _degraded(assessment: Assessment, artifact: Artifact, error: Exception, what: str) -> None:
        log.warning(
            "assessment %s: artifact %s %s",
            assessment.id,
            artifact.id,
            what,
            extra={"error_type": type(error).__name__},
        )

    def check(self, doc: TriageArtifact, checkout: Path) -> LintReport:
        """Lint the triage against the target checkout: after the votes, before `record`."""
        return self._lint.run(doc, LintContext(files=WorkspaceFiles(checkout)))

    def render(self, doc: TriageArtifact) -> bytes:
        """The triage as Markdown: a projection of the document, never a second source."""
        # Insight imports finding policies while the package is initializing.
        from traust_core.v1.services.insight import TriageView

        return MarkdownRenderer().render(TriageView().report(doc))

    def record(
        self,
        assessment_id: UUID,
        doc: TriageArtifact,
        provenance: Provenance,
        checkout: Path | None = None,
    ) -> list[Decision]:
        """The decisions from recording a triage of one assessment."""
        doc = TriageArtifact.parse(doc.payload)
        triaged = self._log.get(assessment_id)
        lint_clean = self._triage_lint_clean(triaged, doc, checkout)
        self.require_signable()
        # Unbound, unsigned imports can resume by verdict. A required seal commits the batch.
        atomic = self._ledger is not None and self._ledger.config.required
        with self._uow.write() if atomic else nullcontext() as batch:
            result = self._store_triage(triaged, doc, provenance, None, lint_clean)
            if batch is not None:
                batch.commit()
            return result.decisions

    def record_triage(
        self,
        assessment_id: UUID,
        doc: TriageArtifact,
        provenance: Provenance,
        *,
        run_order_id: UUID,
        principal: Principal,
        lease_generation: int,
        checkout: Path | None = None,
    ) -> TriageRecordResult:
        """Record triage under a live triage lease, never a remediation run's lease."""
        if self._recording is None:
            raise ConfigError("triage recording requires operations authorization")

        triaged = self._log.get(assessment_id)
        repository_id = self._inventory.get_ref(triaged.repository_ref_id).repository_id
        order = self._recording.check_recording(
            run_order_id,
            principal,
            RecordKind.TRIAGE,
            repository_id,
            provenance,
            lease_generation=lease_generation,
        )
        self._require_triage_order(order)
        lint_clean = None
        if (
            self._log.recorded_order(
                run_order_id, TRIAGE, triaged.repository_ref_id, doc, baseline_id=assessment_id
            )
            is None
        ):
            doc = TriageArtifact.parse(doc.payload)
            lint_clean = self._triage_lint_clean(triaged, doc, checkout)
        with self._recording.recording(
            run_order_id,
            principal,
            RecordKind.TRIAGE,
            repository_id,
            provenance,
            lease_generation=lease_generation,
        ) as order:
            self._require_triage_order(order)
            replay = self._log.recorded_order(
                run_order_id, TRIAGE, triaged.repository_ref_id, doc, baseline_id=assessment_id
            )
            if replay is None:
                if lint_clean is None:
                    raise IntegrityError(f"order {run_order_id}: recorded triage disappeared")
                result = self._store_triage(triaged, doc, provenance, run_order_id, lint_clean)
                triage_id, artifact_id = result.assessment_id, result.artifact_id
            else:
                triage, artifact = replay
                assert triage.id is not None and artifact.id is not None
                triage_id, artifact_id = triage.id, artifact.id
                stored_bytes(self._objects, artifact)
            return TriageRecordResult(
                assessment_id=triage_id,
                artifact_id=artifact_id,
                decisions=[
                    d
                    for d in self.for_assessments([triage_id])
                    if d.artifact_id == artifact_id and d.actor is None
                ],
            )

    def _require_triage_order(self, order: RunOrder) -> None:
        if order.asset == REMEDIATE_FINDING:
            raise ForbiddenError(
                f"order {order.id}: triage recording requires a triage order, not {order.asset}"
            )
        self.require_order_ledger(signed=True)

    def intake_bindings(self, assessment_id: UUID) -> AssessmentIntakeBindings:
        """Stored triage row labels joined only to findings reported by its baseline assessment."""
        with self._uow as uow:
            assessment = self._log.get(assessment_id)
            if assessment.kind != TRIAGE:
                raise ValidationError(f"assessment {assessment_id} is not a triage assessment")
            for _, artifact in self._log.documents([assessment], [TriageArtifact.schema]):
                doc = TriageArtifact.parse(stored_bytes(self._objects, artifact))
                bindings: dict[Label, UUID] = {}
                for label, finding in self._triage_bindings(uow, assessment, doc).items():
                    assert finding.id is not None
                    bindings[label] = finding.id
                return AssessmentIntakeBindings(findings=bindings)
            raise NotFoundError(f"triage assessment {assessment_id} has no triage artifact")

    def _triage_bindings(
        self, uow: TraustUnitOfWork, triage: Assessment, doc: TriageArtifact
    ) -> dict[Label, Finding]:
        """A stored triage's verdicts, each on its baseline finding as of its recording."""
        if triage.baseline_assessment_id is None:
            raise IntegrityError(f"triage assessment {triage.id} has no baseline assessment")
        baseline = self._log.get(triage.baseline_assessment_id)
        if baseline.repository_ref_id != triage.repository_ref_id:
            raise IntegrityError(
                f"triage assessment {triage.id} has a baseline outside its repository ref"
            )
        assert triage.created_at is not None
        verdicts = self._triage_findings(
            uow, triage.baseline_assessment_id, doc, triage.created_at, recording=False
        )
        return {Label(verdict.id): finding for verdict, finding in verdicts}

    def _triage_findings(
        self,
        uow: TraustUnitOfWork,
        assessment_id: UUID,
        doc: TriageArtifact,
        as_of: datetime,
        *,
        recording: bool,
    ) -> list[tuple[Any, Finding]]:
        """Each verdict's finding among those `assessment_id` reported as of its triage's
        recording (`as_of`): the one holding the verdict's identity then (`identities_at`), else
        the one a move recorded before then gave it (contracts 0013). Recording refuses an
        identity two of them have held; reading gives it to the finding holding it then, as
        triages recorded before this rule were bound."""
        occurrences = uow.occurrences.list_for_assessment(assessment_id)
        before = [o for o in occurrences if o.created_at is not None and o.created_at < as_of]
        finding_ids = sorted({o.finding_id for o in before}, key=str)
        if recording:  # a move changes its finding's row before recording it, so it waits here
            uow.findings.lock_for_update(finding_ids)
        findings = uow.findings.list_by_ids(finding_ids)
        reported = {f.id: f for f in findings}
        moves = uow.decisions.list_moves(finding_ids)
        if recording and any(
            r.created_at is None or r.created_at >= as_of for r in (*occurrences, *moves)
        ):
            raise ConflictError(
                f"triage of assessment {assessment_id}: the database clock is behind its newest "
                "admission or recorded move; retry once it has passed it"
            )
        held = identities_at(
            self._log, findings, dict.fromkeys(finding_ids, as_of), moves, own_assessment_id=None
        )
        owners: dict[tuple[str | None, str | None], set[UUID]] = {
            identity: set(ids) for identity, ids in held.items()
        }
        for move in moves:
            if move.created_at is not None and move.created_at < as_of:
                for identity in (
                    (move.from_fingerprint_algo, move.from_fingerprint),
                    (move.to_fingerprint_algo, move.to_fingerprint),
                ):
                    owners.setdefault(identity, set()).add(move.finding_id)

        def named(identity: tuple[str, str]) -> Finding | None:
            found = owners.get(identity, set())
            if len(found) != 1 and not recording:
                found = held.get(identity, set())
            return reported[next(iter(found))] if len(found) == 1 else None

        verdicts = [
            (v, named((v.fingerprint_algo, v.fingerprint)))
            for v in doc.findings
            if v.verdict != "duplicate"
        ]
        unknown = sorted(v.id for v, finding in verdicts if finding is None)
        if unknown:
            listed = ", ".join(unknown)
            raise ValidationError(
                f"triage findings assessment {assessment_id} didn't report: {listed}"
            )
        return [(verdict, finding) for verdict, finding in verdicts if finding is not None]

    def _triage_lint_clean(
        self, triaged: Assessment, doc: TriageArtifact, checkout: Path | None
    ) -> set[str]:
        if checkout is None:
            if self._source is None:
                raise ConfigError("triage recording without a checkout needs a source provider")
            subject = self._inventory.subject(triaged.repository_ref_id, triaged.id)
            files = ForgeFiles(
                self._source,
                HttpsRepoUrl.parse(subject.repository_url, self._hosts),
                GitSha.parse(subject.sha),
            )
            checked = self._lint.run(doc, LintContext(files=files))
        else:
            checked = self.check(doc, checkout)
        return {f.id for f in doc.findings} - {v.item for v in checked.violations}

    def _store_triage(
        self,
        triaged: Assessment,
        doc: TriageArtifact,
        provenance: Provenance,
        run_order_id: UUID | None,
        lint_clean: set[str],
    ) -> TriageRecordResult:
        assert triaged.id is not None
        assessment_id = triaged.id
        with self._uow.write() as uow:
            digest = sha256_hex(doc.payload)
            if recorded := self._log.find_recorded(
                [triaged.repository_ref_id], TRIAGE, TRIAGE, digest, baseline_id=triaged.id
            ):
                (triage, artifact), new_triage = recorded[0], False
                if triage.run_order_id != run_order_id:
                    raise ConflictError("triage replay has a different run order binding")
            else:
                # nothing is admitted into the baseline until this triage commits, and every
                # occurrence and move it reads is dated before the triage, never in its instant
                # (which reads as after it); waited out before the triage's finding locks
                self._log.hold_admissions(assessment_id)
                reported = uow.occurrences.list_for_assessment(assessment_id)
                wait_past_moves(uow, {o.finding_id for o in reported})
                wait_past(
                    lambda: uow.occurrences.newest_lead(assessment_id),
                    f"assessment {assessment_id}'s newest admission",
                )
                triage = self._triage_assessment(triaged, doc, provenance, run_order_id)
                artifact, new_triage = None, True
            assert triage.created_at is not None
            verdicts = self._triage_findings(
                uow, assessment_id, doc, triage.created_at, recording=new_triage
            )
            # resolved before anything commits: a failed product read leaves no partial triage
            terms = {
                repository_id: self._countersign_terms(repository_id)
                for repository_id in {finding.repository_id for _, finding in verdicts}
            }
            if artifact is None:
                ref = self._objects.put(ObjectKey.parse(f"{TRIAGE}/{digest}.json"), doc.payload)
                artifact = record_artifact(
                    uow,
                    Artifact(
                        assessment_id=triage.id, digest=ref.sha256, kind=TRIAGE, uri=str(ref.key)
                    ),
                )
                for verdict, finding in verdicts:
                    if verdict.kind is not None:
                        uow.findings.update(
                            finding.model_copy(update={"kind": FindingKind(verdict.kind)})
                        )
            uow.commit()
        recorded, repositories = [], set()
        for verdict, finding in verdicts:
            with self._uow.write() as uow:
                decision = self._record_verdict(
                    uow,
                    triage.id,
                    artifact.id,
                    finding,
                    verdict,
                    verdict.id in lint_clean,
                    terms[finding.repository_id],
                    triage.repository_ref_id,
                )
                uow.commit()
            if decision is not None:
                recorded.append(decision)
                repositories.add(finding.repository_id)
        if self._ledger is not None:
            for repository_id in sorted(repositories):
                self._ledger.seal(repository_id)  # one signature for the whole triage
        if new_triage:
            count = len(recorded)
            self._uow.after_commit(
                lambda: log.info(
                    "triage %s of assessment %s: %d decisions", triage.id, assessment_id, count
                )
            )
        return TriageRecordResult(
            assessment_id=triage.id, artifact_id=artifact.id, decisions=recorded
        )

    def _countersign_terms(self, repository_id: UUID) -> CountersignTerms:
        products = (
            self._products.list_products_of(repository_id)
            if self._products is not None and self._review.reads_products
            else []
        )
        return self._review.terms(repository_id, [p.id for p in products if p.id])

    def _triage_assessment(
        self,
        triaged: Assessment,
        doc: TriageArtifact,
        provenance: Provenance,
        run_order_id: UUID | None,
    ) -> Assessment:
        """A new triage's assessment; its document is stored once its verdicts bind."""
        contracts.validate_json("triage#/$defs/canonical_write", doc.payload)
        return self._log.open(
            Assessment(
                repository_ref_id=triaged.repository_ref_id,
                image_id=triaged.image_id,
                baseline_assessment_id=triaged.id,
                run_order_id=run_order_id,
                kind=TRIAGE,
                status=ASSESSMENT_COMPLETED,
                assessor=TRIAGE,
                assessor_version=str(doc.triage_context.harness_version),
                occurred_at=provenance.occurred_at,
            )
        )

    def _challenged_base(self, uow: TraustUnitOfWork, finding: Finding) -> str | None:
        """The vector a challenge to `finding` is judged against: an advisory-backed finding's
        published Base, as rating reads it (`published_base`), else the finding's own reported
        vector (D13)."""
        assert finding.id is not None
        occurrence, chosen = state_history.published(
            uow, finding.id, finding.advisory_id, self._cvss
        )
        if finding.advisory_id is not None:
            reported = occurrence.cvss_vector if occurrence is not None else None
            return challenged.published_base(chosen, reported)
        authority = (
            chosen if chosen is not None and chosen.source is not CvssSource.SCANNER else None
        )
        current = authority.vector if authority is not None else None
        if current is None and occurrence is not None:
            current = occurrence.cvss_vector
        return current

    def require_challengeable(
        self,
        repository_id: UUID,
        finding_ids: Collection[UUID],
        replay: tuple[UUID | None, UUID | None] | None = None,
    ) -> None:
        """`ValidationError` unless each of the repository's findings has a CVSS vector a
        challenge can be admitted against: a fuzz run whose crashes on a finding state no
        severity stands only beside an admissible challenge (contracts fuzz-report), so its
        unrated report never meets a finding rated by a severity word alone. Another
        repository's or an unknown finding is the recording's own refusal, never this one (it
        says nothing about a finding outside the scope); a finding already holding a statement
        of this run (`replay`: assessment, artifact) was judged when it was recorded."""
        with self._uow as uow:
            for finding in uow.findings.list_by_ids(sorted(finding_ids, key=str)):
                assert finding.id is not None
                if finding.repository_id != repository_id:
                    continue
                if replay is not None and any(
                    (d.assessment_id, d.artifact_id) == replay
                    for d in uow.decisions.list_for_finding(finding.id)
                ):
                    continue
                if challenged.Vector.parse(self._challenged_base(uow, finding)) is None:
                    raise ValidationError(
                        f"finding {finding.id} has no CVSS vector to challenge: a crash that "
                        "proposes no severity must challenge a scored finding"
                    )

    def _challenge(
        self,
        uow: TraustUnitOfWork,
        finding: Finding,
        proposal: challenged.ChallengedVector | None,
        kinds: frozenset[str],
        verified: Callable[[challenged.Evidence], bool],
        grade: EvidenceGrade | str | None = None,
        replay: tuple[UUID | None, UUID | None] | None = None,
    ) -> str | None:
        """The challenged vector Core admits for `finding`, else None (the verdict still
        records). It challenges the published statement: the selected authority's vector for
        an advisory-backed finding, else the finding's own reported vector (D13). A proposal
        on weaker evidence (`grade`) never overrides a stronger admitted one."""
        if proposal is None:
            return None
        assert finding.id is not None
        parsed = challenged.Vector.parse(proposal.vector)
        if replay is not None and parsed is not None:
            # the same proposal from the same document recorded again: what its first recording
            # admitted, never a fresh judgement against state that recording itself changed.
            # Another row of the document (another proposal) is judged on its own.
            for held in uow.decisions.list_for_finding(finding.id):
                if (
                    held.assessment_id,
                    held.artifact_id,
                ) == replay and held.challenged_cvss_vector == str(parsed):
                    try:  # this row's own evidence still has to hold
                        challenged.verify_evidence(proposal, kinds=kinds, verified=verified)
                    except challenged.ChallengeRefused as refused:
                        log.info(
                            "finding %s: challenged vector not admitted: %s", finding.id, refused
                        )
                        return None
                    return held.challenged_cvss_vector
        current = self._challenged_base(uow, finding)
        try:
            vector = challenged.admit(
                proposal,
                current=current,
                advisory=finding.advisory_id is not None,
                kinds=kinds,
                verified=verified,
            )
        except challenged.ChallengeRefused as refused:
            log.info("finding %s: challenged vector not admitted: %s", finding.id, refused)
            return None
        now = self._clock.now()
        draft = Decision(
            finding_id=finding.id,
            assessment_id=uuid4(),  # a machine statement: Disposition.admit's evidence rule only
            statement_key="pending",
            evidence_grade=grade,
            challenged_cvss_vector=vector,
            occurred_at=now,
        )
        try:
            Disposition.admit(uow.decisions.list_for_finding(finding.id), draft, None, now)
        except ValidationError as weaker:
            log.info("finding %s: challenged vector not admitted: %s", finding.id, weaker)
            return None
        return vector

    def _impact_bound(
        self,
        uow: TraustUnitOfWork,
        ref_id: UUID | None,
        finding: Finding,
        evidence: challenged.Evidence,
    ) -> bool:
        """An impact row bound to the same finding, commit and dependency version (D10): the
        impact-analysis artifact the evidence names, whose assessment reported this finding
        (so its advisory) on this commit, analysing this module at this installed version.
        Anything unreadable, missing or tampered is unbound, never an aborted recording."""
        try:
            artifact = self._log.get_artifact(UUID(str(evidence.impact_artifact)))
            analysed = self._log.get(artifact.assessment_id)
        except (ValueError, NotFoundError):
            return False
        if analysed.kind != AssessmentKind.IMPACT or finding.advisory_id is None:
            return False
        try:  # an IMPACT assessment also holds below-range packets and verdicts
            doc = ImpactAnalysisArtifact.parse(stored_bytes(self._objects, artifact))
        except (DocumentError, ValidationError, NotFoundError, IntegrityError):
            return False
        assert finding.id is not None and analysed.id is not None
        return challenged.impact_row_binds(
            evidence,
            ref_id=ref_id,
            analysed_ref=analysed.repository_ref_id,
            # the analysis filed this very finding: the same advisory and package identity
            same_advisory=uow.occurrences.find(finding.id, analysed.id) is not None,
            module=doc.metadata.module,
            versions={row.version for row in doc.repos if row.version},
        )

    def _record_verdict(
        self,
        uow: TraustUnitOfWork,
        triage_id: UUID,
        artifact_id: UUID,
        finding: Finding,
        verdict: Any,
        lint_clean: bool,
        terms: CountersignTerms,
        ref_id: UUID | None = None,
    ) -> Decision | None:
        """A verdict as a decision, or a review item when nothing was proven (undetermined, or a
        confirmation static reasoning couldn't settle). Precondition counts never change a
        severity (D10): a true positive's changed severity is its challenged vector, admitted on
        lint-verified citations and bound impact rows (D13)."""
        if verdict.verdict == "undetermined" or verdict.verify_verdict == "needs_manual_test":
            reason = (
                ReviewReason.UNDETERMINED_FINDING
                if verdict.verdict == "undetermined"
                else ReviewReason.NEEDS_MANUAL_TEST
            )
            request(uow, finding.id, reason)
            return None
        validity = _VALIDITY[verdict.verdict]
        votes = verdict.vote_breakdown
        draft = Decision(
            finding_id=finding.id,
            assessment_id=triage_id,
            artifact_id=artifact_id,
            statement_key="pending",
            validity=validity,
            challenged_cvss_vector=(
                self._challenge(
                    uow,
                    finding,
                    verdict.challenged_vector,
                    challenged.TRIAGE_EVIDENCE,
                    lambda e: (
                        lint_clean
                        if e.kind == "citation"
                        else self._impact_bound(uow, ref_id, finding, e)
                    ),
                    replay=(triage_id, artifact_id),
                )
                if verdict.verdict == "true_positive"
                else None
            ),
            rationale=_rationale(verdict),
            # not_affected has no auto-accept tier: the decision DDL keeps the tier to
            # false_positive, so every machine not_affected waits for a person
            auto_accept_tier=validity == Validity.FALSE_POSITIVE
            and self._review.auto_accepts(
                terms,
                {
                    k: getattr(votes, k, 0) or 0
                    for k in ("true_positive", "hardening", "false_positive", "not_affected")
                }
                if votes
                else {},
                verdict.confidence,
                verdict.claimed_severity,
                lint_clean,
            ),
            occurred_at=self._clock.now(),
        )
        return self._state(uow, draft, finding.repository_id, terms)[0]

    def record_assessed(
        self,
        assessment_id: UUID,
        artifact_id: UUID,
        judgments: Sequence[tuple[UUID, AssessedJudgment]],
    ) -> list[Decision]:
        """An assessor's own judgments on what it reported (finding id, judgment), one decision
        each, with a review item where it asks a person; its document is the evidence.
        Re-recording changes nothing and reopens no review."""
        if not judgments:
            return []
        recorded, repositories = [], set()
        created = 0
        with self._uow.write() as uow:
            self._require_assessment_ledger(assessment_id)
            for finding_id, judgment in judgments:
                if uow.occurrences.find(finding_id, assessment_id) is None:
                    raise ValidationError(
                        f"assessment {assessment_id} didn't report finding {finding_id}"
                    )
                finding = uow.findings.get(finding_id)
                draft = Decision(
                    finding_id=finding_id,
                    assessment_id=assessment_id,
                    artifact_id=artifact_id,
                    statement_key="pending",
                    validity=judgment.validity,
                    rationale=judgment.rationale,
                    occurred_at=self._clock.now(),
                )
                saved, new = self._state(uow, draft, finding.repository_id)
                created += new
                if new and judgment.review is not None:
                    request(uow, finding_id, judgment.review, saved.id)
                recorded.append(saved)
                if new:
                    repositories.add(finding.repository_id)
            if self._ledger is not None:
                for repository_id in sorted(repositories, key=str):
                    self._ledger.seal(repository_id)
            uow.commit()
        if created:
            self._uow.after_commit(
                lambda: log.info("assessment %s: %d assessed decisions", assessment_id, created)
            )
        return recorded

    def record_resolution(
        self,
        assessment_id: UUID,
        finding_ids: Sequence[UUID],
        resolution: DispositionResolution | None,
        reason: str,
        artifact_id: UUID | None = None,
        *,
        validity: Validity | None = None,
        fixed_repository_ref_id: UUID | None = None,
        rationales: Mapping[UUID, str] | None = None,
        resolutions: Mapping[UUID, DispositionResolution | None] | None = None,
        evidence_grade: EvidenceGrade | None = None,
    ) -> list[Decision]:
        """An assessment's statement on where fixing its findings stands (a remediation step, a
        verification verdict), one decision each. Restating the same step changes nothing."""
        if validity is not None and (
            resolution is not None or any(r is not None for r in (resolutions or {}).values())
        ):
            raise ValidationError("a statement is a validity or a resolution, never both")
        if not finding_ids:
            return []
        recorded, repositories = [], set()
        created = 0
        with self._uow.write() as uow:
            self._require_assessment_ledger(assessment_id)
            for finding_id in finding_ids:
                finding = uow.findings.get(finding_id)
                draft = Decision(
                    finding_id=finding_id,
                    assessment_id=assessment_id,
                    artifact_id=artifact_id,
                    statement_key="pending",
                    validity=validity,
                    resolution=(resolutions or {}).get(finding_id, resolution),
                    reason=reason,
                    fixed_repository_ref_id=fixed_repository_ref_id,
                    rationale=(rationales or {}).get(finding_id),
                    evidence_grade=evidence_grade,
                    occurred_at=self._clock.now(),
                )
                saved, new = self._state(uow, draft, finding.repository_id)
                recorded.append(saved)
                created += new
                if new:
                    repositories.add(finding.repository_id)
            if self._ledger is not None:
                for repository_id in sorted(repositories, key=str):
                    self._ledger.seal(repository_id)
            uow.commit()
        if created:
            self._uow.after_commit(
                lambda: log.info(
                    "assessment %s: %d finding decisions recorded", assessment_id, created
                )
            )
        return recorded

    def _state(
        self,
        uow: TraustUnitOfWork,
        draft: Decision,
        repository_id: UUID,
        terms: CountersignTerms = SHIPPED_TERMS,
    ) -> tuple[Decision, bool]:
        self._validate_classifiers(draft)
        draft = draft.model_copy(update={"statement_key": self.statement_key(draft)})
        if (same := self._same(draft)) is not None:
            return normalize_decision(same), False
        saved = state_history.record(draft, uow, self._rating, cvss=self._cvss)
        if (reason := self._review.needs_signoff(saved, terms)) is not None:
            request(uow, saved.finding_id, reason, saved.id)
        if self._ledger is not None:
            self._ledger.append_decision(saved, repository_id, sign=False)
        return saved, True

    def record_validation_order(
        self,
        doc: ValidationArtifact,
        provenance: Provenance,
        bindings: ValidationRecordInput,
        run_order_id: UUID,
        principal: Principal,
        *,
        lease_generation: int,
    ) -> ValidationRecordResult:
        if self._recording is None:
            raise ConfigError("validation recording requires operations authorization")
        bindings = ValidationRecordInput.model_validate_json(bindings.model_dump_json())
        repositories = {
            self._inventory.get_ref(
                self._log.get(source.assessment_id).repository_ref_id
            ).repository_id
            for source in bindings.sources
        }
        if not repositories:
            raise ValidationError("validation recording requires a source assessment")
        if len(repositories) != 1:
            raise ForbiddenError("validation recording exceeds a single order's repository scope")
        (repository_id,) = repositories
        with self._recording.recording(
            run_order_id,
            principal,
            RecordKind.VALIDATION,
            repository_id,
            provenance,
            lease_generation=lease_generation,
        ):
            return self._record_validation(doc, provenance, bindings, run_order_id)

    def record_validation(
        self,
        doc: ValidationArtifact,
        provenance: Provenance,
        bindings: ValidationRecordInput,
    ) -> ValidationRecordResult:
        return self._record_validation(doc, provenance, bindings, None)

    def _record_validation(
        self,
        doc: ValidationArtifact,
        provenance: Provenance,
        bindings: ValidationRecordInput,
        run_order_id: UUID | None,
    ) -> ValidationRecordResult:
        doc = ValidationArtifact.parse(doc.payload)
        provenance = Provenance.model_validate_json(provenance.model_dump_json())
        bindings = ValidationRecordInput.model_validate_json(bindings.model_dump_json())
        if provenance.source != SourceType.VALIDATION_REPORT:
            raise ValidationError("validation recording requires validation-report provenance")
        if provenance.occurred_at.tzinfo is None or provenance.occurred_at.utcoffset() is None:
            raise ValidationError("validation recording requires timezone-aware provenance")
        outcomes = bindings.outcomes(doc)
        if run_order_id is not None:
            self.require_order_ledger()
        else:
            self.require_signable()
        with self._uow.write() as uow:
            sources, findings = self._validation_bindings(uow, doc, bindings)
            for finding_id in sorted(findings, key=str):
                findings[finding_id] = uow.findings.get_for_update(finding_id)
            # resolved before anything is written: a failed product read records nothing
            terms = {
                repository_id: self._countersign_terms(repository_id)
                for repository_id in {finding.repository_id for finding in findings.values()}
            }
            repositories = {
                self._inventory.get_ref(source.repository_ref_id).repository_id
                for _, source in sources
            }
            if self._ledger is not None:
                for repository_id in sorted(repositories, key=str):
                    self._ledger.require_intact(repository_id)
            if provenance.artifact is not None:
                published = self._log.get_artifact(provenance.artifact.id)
                if published.kind != ValidationArtifact.schema or published.digest != sha256_hex(
                    doc.payload
                ):
                    raise IntegrityError("validation provenance artifact does not match report")
            assessments, artifacts, evidence_ids, recorded, appended = [], [], [], [], set()
            new_assessments, new_outcomes = 0, 0
            for binding, source in sources:
                scoped = tuple(o for o in outcomes if o.source_report == binding.source_report)
                evidence = ValidationRecordingEvidence(
                    source_report=binding.source_report,
                    report_digest=sha256_hex(doc.payload),
                    provenance=provenance,
                    bindings=bindings,
                    findings=scoped,
                )
                assessment, artifact, companion, new = self._validation_assessment(
                    uow, source, doc, evidence, run_order_id
                )
                new_assessments += new
                assessments.append(assessment.id)
                artifacts.append(artifact.id)
                evidence_ids.append(companion.id)
                for outcome in scoped:
                    finding = findings[outcome.finding_id]
                    row = next(
                        r
                        for r in doc.validated_findings
                        if (r.source_report, r.source_id)
                        == (outcome.source_report, outcome.source_id)
                    )
                    held = terms[finding.repository_id]
                    decision, created = self._record_validation_outcome(
                        uow, finding, assessment, artifact, outcome, row, held
                    )
                    new_outcomes += created
                    reasons = list(outcome.review_reasons)
                    if decision is not None and created:
                        if (signoff := self._review.needs_signoff(decision, held)) is not None:
                            reasons.append(signoff)
                        appended.add(finding.repository_id)
                    reviews = tuple(
                        self._validation_review(uow, finding.id, reason, decision).id
                        for reason in reasons
                    )
                    if decision is not None and not created:
                        # a replay keeps the signoff its decision got, under any later policy
                        reviews += _signoff_items(uow, finding.id, decision, reviews)
                    link = validation_link(companion.id, finding.id)  # type: ignore[arg-type]
                    if not uow.finding_external_refs.list_for_ref(VALIDATION_SYSTEM, link):
                        uow.finding_external_refs.add(
                            FindingExternalRef(
                                finding_id=finding.id, system=VALIDATION_SYSTEM, ref=link
                            )
                        )
                    recorded.append(
                        ValidationFindingResult(
                            **outcome.model_dump(),
                            assessment_id=assessment.id,
                            artifact_id=artifact.id,
                            decision_id=decision.id if decision else None,
                            review_item_ids=reviews,
                        )
                    )
            if self._ledger is not None:
                for repository_id in sorted(appended, key=str):
                    self._ledger.seal(repository_id)
            uow.commit()
        if new_assessments or new_outcomes:
            self._uow.after_commit(
                lambda: log.info(
                    "validation run %s: %d assessments, %d outcomes",
                    provenance.run_id,
                    new_assessments,
                    new_outcomes,
                )
            )
        return ValidationRecordResult(
            assessment_ids=tuple(assessments),
            artifact_ids=tuple(artifacts),
            evidence_artifact_ids=tuple(evidence_ids),
            findings=tuple(recorded),
        )

    def _validation_bindings(
        self,
        uow: TraustUnitOfWork,
        doc: ValidationArtifact,
        bindings: ValidationRecordInput,
    ) -> tuple[list[tuple[ValidationSourceBinding, Assessment]], dict[UUID, Finding]]:
        reports = {source.path: source for source in doc.source_reports}
        if len(reports) != len(doc.source_reports):
            raise ValidationError("validation source report references must be unique")
        supplied = {source.source_report: source for source in bindings.sources}
        if len(supplied) != len(bindings.sources) or supplied.keys() != reports.keys():
            raise ValidationError("validation bindings must cover every source report exactly once")
        rows = [(row.source_report, row.source_id) for row in doc.validated_findings]
        bound = [
            (source.source_report, finding.source_id)
            for source in bindings.sources
            for finding in source.findings
        ]
        if len(set(rows)) != len(rows) or len(set(bound)) != len(bound) or set(rows) != set(bound):
            raise ValidationError("validation bindings must cover every finding exactly once")
        sources, findings = [], {}
        for binding in bindings.sources:
            source = self._log.get(binding.assessment_id)
            artifact = self._log.get_artifact(binding.artifact_id)
            if artifact.assessment_id != source.id:
                raise ValidationError("validation source artifact is not owned by its assessment")
            report = reports[binding.source_report]
            if report.sha256 is not None and artifact.digest != report.sha256:
                raise IntegrityError(
                    "validation source report digest does not match stored artifact"
                )
            parser = {
                "security-audit": ReportArtifact,
                "triage": TriageArtifact,
                "threat-model": ThreatModelArtifact,
            }[report.kind]
            if artifact.kind not in {parser.schema, report.kind}:
                raise ValidationError(
                    "validation source report kind does not match stored artifact"
                )
            document = parser.parse(stored_bytes(self._objects, artifact))
            labels = document.threats if report.kind == "threat-model" else document.findings
            by_label = {row.id: row for row in labels}
            if len(by_label) != len(labels):
                raise ValidationError("validation source artifact has ambiguous finding labels")
            membership = {
                occurrence.finding_id
                for occurrence in uow.occurrences.list_for_assessment(source.id)
            }
            if source.baseline_assessment_id is not None:
                baseline = self._log.get(source.baseline_assessment_id)
                if baseline.repository_ref_id != source.repository_ref_id:
                    raise ValidationError(
                        "validation source baseline uses a different repository ref"
                    )
                membership.update(
                    occurrence.finding_id
                    for occurrence in uow.occurrences.list_for_assessment(baseline.id)
                )
            # a stored triage's verdict names its finding as of the triage's recording, so a move
            # since keeps it there: no comparison with the finding's identity today
            triaged = report.kind == "triage" and source.kind == TRIAGE
            if report.kind == "security-audit":
                row_bound = self._audit_row_findings(source, document)
            elif triaged:
                row_bound = {
                    label: finding.id
                    for label, finding in self._triage_bindings(uow, source, document).items()
                }
            else:
                row_bound = None
            repository_id = self._inventory.get_ref(source.repository_ref_id).repository_id
            for binding_finding in binding.findings:
                finding = uow.findings.get(binding_finding.finding_id)
                if finding.id not in membership or finding.repository_id != repository_id:
                    raise ValidationError("validation finding is outside its source assessment")
                if binding_finding.source_id not in by_label:
                    raise ValidationError("validation finding label is absent from source artifact")
                reported = by_label[binding_finding.source_id]
                # a row Core binds needs no stamp check: a move since leaves its stamp the `from`
                if (
                    row_bound is None
                    and report.kind != "threat-model"
                    and (
                        (
                            reported.fingerprint is not None
                            and reported.fingerprint != finding.fingerprint
                        )
                        or (
                            reported.fingerprint_algo is not None
                            and reported.fingerprint_algo != finding.fingerprint_algo
                        )
                    )
                ):
                    raise ValidationError("validation finding fingerprint disagrees with source")
                if row_bound is not None and row_bound.get(binding_finding.source_id) != finding.id:
                    raise ValidationError(
                        "validation finding is not the finding core bound to its source row"
                    )
                findings[finding.id] = finding
            sources.append((binding, source))
        return sources, findings

    def _audit_row_findings(
        self, source: Assessment, document: ReportArtifact
    ) -> dict[str, UUID | None]:
        """Each audit row's finding as core's intake binds it: a report need state no stamp."""
        if self._intake is None:
            raise ConfigError("validating an audit source needs finding intake (Context wires it)")
        rows = self._intake.row_findings(source, document, advisories=self._advisories)
        return {row.id: finding_id for row, finding_id in zip(document.findings, rows, strict=True)}

    def _validation_assessment(
        self,
        uow: TraustUnitOfWork,
        source: Assessment,
        doc: ValidationArtifact,
        evidence: ValidationRecordingEvidence,
        run_order_id: UUID | None = None,
    ) -> tuple[Assessment, Artifact, Artifact, bool]:
        raw = evidence.model_dump_json().encode()
        digest = sha256_hex(raw)
        if run_order_id is not None:
            # An ordered record replays by its order and source (`recorded_order_subject`), as
            # triage's does by its order: a reclaimed lease resubmits the same report with a
            # fresh provenance time, which changes the evidence digest but never makes a second
            # assessment for that order and source.
            assert source.id is not None
            replay = self._log.recorded_order_subject(
                run_order_id,
                AssessmentKind.VALIDATION,
                source.repository_ref_id,
                doc,
                baseline_id=source.id,
            )
            if replay is not None:
                assessment, artifact = replay
                companions = [
                    row for _, row in self._log.documents([assessment], [VALIDATION_RECORDING])
                ]
                if len(companions) != 1:
                    raise IntegrityError(
                        "validation replay is missing its retained recording evidence"
                    )
                stored_bytes(self._objects, artifact)
                retained = ValidationRecordingEvidence.model_validate_json(
                    stored_bytes(self._objects, companions[0])
                )
                # A replay may differ only in its provenance time: different bindings,
                # outcomes, run, source or artifact are a different validation, refused rather
                # than recorded under evidence that describes the first submission.
                only_time = {"provenance": {"occurred_at"}}
                if retained.model_dump(exclude=only_time) != evidence.model_dump(exclude=only_time):
                    raise ConflictError(
                        f"order {run_order_id}: already recorded different validation evidence"
                    )
                return assessment, artifact, companions[0], False
        known = self._log.find_recorded(
            [source.repository_ref_id],
            AssessmentKind.VALIDATION,
            VALIDATION_RECORDING,
            digest,
            baseline_id=source.id,
        )
        if known:
            assessment, companion = known[0]
            if assessment.run_order_id != run_order_id:
                raise ConflictError("validation replay has a different run order binding")
            artifact = next(
                (
                    row
                    for _, row in self._log.documents([assessment], [ValidationArtifact.schema])
                    if row.digest == sha256_hex(doc.payload)
                ),
                None,
            )
            if artifact is None or artifact.kind != ValidationArtifact.schema:
                raise IntegrityError("validation replay is missing its retained report artifact")
            for retained in (artifact, companion):
                stored_bytes(self._objects, retained)
            return assessment, artifact, companion, False
        assessment = self._log.open(
            Assessment(
                repository_ref_id=source.repository_ref_id,
                image_id=source.image_id,
                baseline_assessment_id=source.id,
                run_order_id=run_order_id,
                kind=AssessmentKind.VALIDATION,
                status=ASSESSMENT_COMPLETED,
                assessor="validate-findings",
                assessor_version=doc.metadata.harness_version,
                occurred_at=evidence.provenance.occurred_at,
            )
        )
        report_ref = self._objects.put(
            ObjectKey.parse(f"artifacts/validation/{sha256_hex(doc.payload)}.json"), doc.payload
        )
        artifact = record_artifact(
            uow,
            Artifact(
                assessment_id=assessment.id,
                digest=report_ref.sha256,
                kind=ValidationArtifact.schema,
                uri=str(report_ref.key),
            ),
        )
        evidence_ref = self._objects.put(
            ObjectKey.parse(f"artifacts/validation-recording/{digest}.json"), raw
        )
        companion = record_artifact(
            uow,
            Artifact(
                assessment_id=assessment.id,
                digest=evidence_ref.sha256,
                kind=VALIDATION_RECORDING,
                uri=str(evidence_ref.key),
            ),
        )
        return assessment, artifact, companion, True

    def _record_validation_outcome(
        self,
        uow: TraustUnitOfWork,
        finding: Finding,
        assessment: Assessment,
        artifact: Artifact,
        outcome: ValidationFindingOutcome,
        row: SchemaView,
        terms: CountersignTerms,
    ) -> tuple[Decision | None, bool]:
        if (
            outcome.soundness_flag
            or outcome.verdict not in (ValidationVerdict.CONFIRMED, ValidationVerdict.REFUTED)
            or outcome.review_reasons
        ):
            return None, False
        validity = (
            Validity.CONFIRMED
            if outcome.verdict == ValidationVerdict.CONFIRMED
            else Validity.FALSE_POSITIVE
        )
        draft = Decision(
            finding_id=finding.id,
            assessment_id=assessment.id,
            artifact_id=artifact.id,
            statement_key="pending",
            validity=validity,
            auto_accept_tier=self._review.validation_auto_accepts(terms, validity),
            evidence_grade=outcome.evidence_grade,
            rationale=outcome.rationale,
            # a live run's challenged vector, each changed metric citing one of its own steps
            challenged_cvss_vector=(
                self._challenge(
                    uow,
                    finding,
                    row.challenged_vector,
                    challenged.VALIDATION_EVIDENCE,
                    lambda e: e.step_id in {step.step_id for step in row.steps},
                    outcome.evidence_grade,
                    replay=(assessment.id, artifact.id),
                )
                if outcome.verdict == ValidationVerdict.CONFIRMED
                else None
            ),
            occurred_at=assessment.occurred_at,
        )
        return self._run_statement(uow, draft, finding.repository_id)

    def _run_statement(
        self,
        uow: TraustUnitOfWork,
        draft: Decision,
        repository_id: UUID,
        history: Sequence[Decision] | None = None,
    ) -> tuple[Decision, bool]:
        """An assessment-bound statement, appended unsigned; the same statement again is kept.
        `history`: the finding's decisions, when the caller has read them in this transaction;
        the dedupe and the stamp share one read."""
        self._validate_classifiers(draft)
        draft = draft.model_copy(update={"statement_key": self.statement_key(draft)})
        if history is None:
            history = uow.decisions.list_for_finding(draft.finding_id)
        if (same := self._same(draft, history)) is not None:
            return normalize_decision(same), False
        saved = state_history.record(draft, uow, self._rating, history=history, cvss=self._cvss)
        if self._ledger is not None:
            self._ledger.append_decision(saved, repository_id, sign=False)
        return saved, True

    def record_reproduced(
        self,
        assessment: Assessment,
        artifact_id: UUID,
        reproducers: Mapping[UUID, str | None],
        challenges: Mapping[UUID, tuple[str, Any]] | None = None,
    ) -> list[Decision]:
        """An execution run's confirmations (finding id -> the kept reproducing input's digest):
        validity confirmed at E0 on each finding with a reproducer, none without one. Recorded
        again, a finding the run already stated on returns those statements, unchanged.
        `challenges` (finding id -> the crasher's id and its challenged vector): admitted when
        each changed metric cites that crasher's own reproducer (D13)."""
        assert assessment.id is not None
        kept = {f: digest for f, digest in reproducers.items() if digest}
        if not kept:
            return []
        recorded, appended = [], set()
        created_count = 0
        with self._uow.write() as uow:
            self._require_assessment_ledger(assessment.id)
            findings = {f: uow.findings.get_for_update(f) for f in sorted(kept, key=str)}
            for finding_id in findings:
                if uow.occurrences.find(finding_id, assessment.id) is None:
                    raise ValidationError(
                        f"assessment {assessment.id} didn't report finding {finding_id}"
                    )
            if self._ledger is not None:
                for repository_id in sorted({f.repository_id for f in findings.values()}, key=str):
                    self._ledger.require_intact(repository_id)
            for finding_id, finding in findings.items():
                # recorded again, the run keeps what it already stated on the finding, a
                # declined vector included, even if a Core since picks another digest or vector
                # for it: never `_challenge`'s fresh judgement, nothing appended. A run's
                # statements share its time and nothing stored orders them, so none is chosen.
                history = uow.decisions.list_for_finding(finding_id)  # read once, shared
                held = [
                    d
                    for d in history
                    if (d.assessment_id, d.artifact_id) == (assessment.id, artifact_id)
                ]
                if held:
                    recorded.extend(normalize_decision(d) for d in held)
                    continue
                digest = kept[finding_id]
                crasher, proposal = (challenges or {}).get(finding_id, (None, None))
                vector = self._challenge(
                    uow,
                    finding,
                    proposal,
                    challenged.FUZZ_EVIDENCE,
                    lambda e, crasher=crasher, digest=digest: (
                        e.crasher == crasher and e.sha256 == digest
                    ),
                    EvidenceGrade("E0"),
                    replay=(assessment.id, artifact_id),
                )
                decision, created = self._run_statement(
                    uow,
                    Decision(
                        finding_id=finding_id,
                        assessment_id=assessment.id,
                        artifact_id=artifact_id,
                        statement_key="pending",
                        validity=Validity.CONFIRMED,
                        evidence_grade=EvidenceGrade("E0"),
                        rationale=f"reproduced by a kept input (sha256 {digest})",
                        challenged_cvss_vector=vector,
                        occurred_at=assessment.occurred_at,
                    ),
                    finding.repository_id,
                    history,
                )
                recorded.append(decision)
                if created:
                    created_count += 1
                    appended.add(finding.repository_id)
            if self._ledger is not None:
                for repository_id in sorted(appended, key=str):
                    self._ledger.seal(repository_id)
            uow.commit()
        if created_count:
            self._uow.after_commit(
                lambda: log.info(
                    "assessment %s: %d reproduced findings", assessment.id, created_count
                )
            )
        return recorded

    @staticmethod
    def _validation_review(
        uow: TraustUnitOfWork,
        finding_id: UUID,
        reason: ReviewReason,
        decision: Decision | None,
    ) -> ReviewItem:
        decision_id = decision.id if decision else None
        # a recorded decision makes (reason, decision_id) the outcome's identity, so a
        # replay reuses its item across statuses (stable ids, no reopen, corpus #252).
        # Without a decision the key is (reason, None), which older outcomes share:
        # only a PENDING item may cover then — a resolved one answered an old
        # question and must not mask the new outcome.
        known = next(
            (
                item
                for item in uow.review_items.list_for_finding(finding_id)
                if item.reason == reason
                and item.decision_id == decision_id
                and (decision_id is not None or item.status == ReviewItemStatus.PENDING)
            ),
            None,
        )
        return known or request(uow, finding_id, reason, decision_id)

    def validation_evidence(
        self, artifact_id: UUID, *, finding_id: UUID | None = None
    ) -> ValidationRecordingEvidence:
        return self._validation_records.evidence(artifact_id, finding_id=finding_id)

    def validation_attempts(self, filter: ValidationFilter) -> list[ValidationAttempt]:
        return self._validation_records.attempts(filter)


def _rationale(verdict: Any) -> str:
    """The verifiers' rationale, then why the verdict maps to this validity."""
    why = {
        "true_positive": (
            "(triage: weakness, exclusion rule 13: an accurate gap with no concrete exploit path)"
            if verdict.kind == FindingKind.WEAKNESS
            else ""
        ),
        "hardening": "(triage: hardening, exclusion rule 13: an accurate gap with no "
        "concrete exploit path)",
        "false_positive": "(triage: refuted: "
        f"{', '.join(verdict.refute_reasons) or 'see rationale'}; "
        f"exclusion rule {verdict.exclusion_rule or 'none'})",
        "not_affected": "(triage: not affected: a real issue that does not apply here, "
        "on the bound evidence above)",
    }[verdict.verdict]
    return " ".join(p for p in ((verdict.rationale or "").strip(), why) if p)
