from __future__ import annotations

import heapq
import json
import logging
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import cmp_to_key
from typing import TYPE_CHECKING, Any
from uuid import UUID

from traust_core.v1.errors import (
    ConflictError,
    IntegrityError,
    NotFoundError,
    TraustError,
    ValidationError,
)
from traust_core.v1.models.artifacts import (
    ANALYSIS_ARTIFACTS,
    CodeFactsArtifact,
    FindingClaimArtifact,
    FindingIntakeArtifact,
    ImpactAnalysisArtifact,
    IsolationReviewArtifact,
    ReportArtifact,
    SchemaView,
    VulnFindingsArtifact,
)
from traust_core.v1.models.assessment import (
    REBASELINED_KINDS,
    RECORDED_SCHEMAS,
    REPORTED_FINDINGS,
    AssessmentKind,
)
from traust_core.v1.models.common import (
    Page,
    PageRequest,
    RecordBudget,
    TimeBucket,
    TimeWindow,
)
from traust_core.v1.models.cvss import CvssScore, FindingPackage
from traust_core.v1.models.finding_claims import FindingClaim
from traust_core.v1.models.findings import (
    Decision,
    Finding,
    FindingCandidate,
    FindingClock,
    FindingDimension,
    FindingEvidence,
    FindingExposure,
    FindingFilter,
    FindingFix,
    FindingRollup,
    FindingSeriesPoint,
    FindingSetFilter,
    FindingSort,
    FindingState,
    FindingView,
    IdentityMove,
    IntakeResult,
    Label,
    Location,
    Occurrence,
    OccurrenceClaim,
    OccurrenceClaimReport,
    ReviewItem,
    SortDirection,
    SurfaceCoverage,
    VerifiedFixMtta,
    folded_resolutions,
    newest_first_key,
    normalize_decision,
)
from traust_core.v1.models.identity import Principal
from traust_core.v1.models.integrity import FingerprintInput
from traust_core.v1.models.inventory import default_line, ref_line
from traust_core.v1.models.vocabulary import (
    DecisionReason,
    DispositionResolution,
    ReviewItemStatus,
    ScannerSeverity,
    Severity,
    Validity,
)
from traust_core.v1.providers.comments import JIRA
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectStore
from traust_core.v1.repositories.unit_of_work import RecordingLock
from traust_core.v1.services.artifact_publishing import (
    ArtifactPublisher,
    AssessmentLog,
    AssessmentReports,
    PublishSpec,
    PublishSpecs,
    stored_bytes,
)
from traust_core.v1.services.findings.census import (
    FindingCensus,
    FindingCensusRow,
)
from traust_core.v1.services.findings.claims import (
    ApprovedClaim,
    FindingClaims,
    approved_claims_for,
    retained_claim_artifact,
)
from traust_core.v1.services.findings.decisions import FindingDecisions
from traust_core.v1.services.findings.exposures import wait_past, with_exposures
from traust_core.v1.services.findings.facts import FindingFacts, finding_packages
from traust_core.v1.services.findings.identity import canon_path, moved, primary_cwe
from traust_core.v1.services.findings.intake import (
    CATEGORY,
    CWE_IDENTIFIER,
    REBASELINE_MAPPING,
    FindingIntake,
    identities_at,
)
from traust_core.v1.services.findings.occurrence_claims import OccurrenceClaims
from traust_core.v1.services.findings.precedents import FindingPrecedents
from traust_core.v1.services.findings.rating import RatingPolicy
from traust_core.v1.services.findings.records import FindingRecords
from traust_core.v1.services.findings.review import FindingReview, request
from traust_core.v1.services.findings.views import FindingViewQuery
from traust_core.v1.services.findings.windows import WindowMemo, memo_keys
from traust_core.v1.services.portfolio import Inventory

if TYPE_CHECKING:
    from traust_core.v1.services.exposure import AdvisoryCvssReader, StoredAdvisories

log = logging.getLogger(__name__)

_HELD_TIERS = frozenset({"path_cwe", "path_set"})
_HELD_DOCUMENTS = {
    ReportArtifact.schema: ReportArtifact,
    VulnFindingsArtifact.schema: VulnFindingsArtifact,
}


# The worklist's severity rank, critical first — the order SCI's worklist sorts by (its
# findingSeverityRank); an unrated or unknown severity sorts last (rank 5).
_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
    "info": 4,
}


def _ranked(severity: str) -> int:
    return _SEVERITY_RANK.get(severity.strip().lower(), 5)


def _rated(view: FindingView) -> str:
    """The effective severity as a worklist row spells it: the view's effective severity
    lowercased, or nothing when the fold rated none — the row a consumer mapped kept no
    effective severity, and no severity cut matches it."""
    return view.effective_severity.value.lower() if view.effective_severity else ""


def _scored(view: FindingView) -> float | None:
    """The score the finding counts at (`FindingView.effective_cvss_score`) as a number, or None
    when unscored: the column sorts unscored rows last, the severity tiebreak reads them as zero."""
    if (score := view.effective_cvss_score) is None:
        return None
    try:
        return float(score)
    except (TypeError, ValueError, ArithmeticError):
        return None


@dataclass(frozen=True, slots=True)
class FindingWindow:
    """A sorted listing's order: one column, one direction, and the pair comparison that
    implements both — the worklist's own column orders (SCI's sortFindingItems, mirrored
    exactly so a consumer's re-sort of the window selects the same rows core kept):

    - severity: rank (critical first) with the higher CVSS breaking ties within a rank;
      descending flips both, so the least severe (and within it the lower CVSS) lead.
    - cvss: unscored rows last whichever way the column is ordered; ascending scores
      read low first, descending high first.
    - title: lowercased text order.
    - finding id: text order.

    Every column tiebreaks on the finding id ascending, both directions, so the order is
    total and a window is reproducible."""

    column: FindingSort = FindingSort.NEWEST
    direction: SortDirection = SortDirection.ASC

    def less(self, left: FindingView, right: FindingView) -> bool:
        if self.column == FindingSort.CVSS and (_scored(left) is None) != (_scored(right) is None):
            return _scored(right) is None
        cmp = self._compare(left, right)
        if cmp != 0:
            return cmp > 0 if self.direction == SortDirection.DESC else cmp < 0
        return str(left.finding.id) < str(right.finding.id)

    def compare(self, left: FindingView, right: FindingView) -> int:
        """The window's full order as a cmp function — negative when `left` sorts first —
        for the sort and heap disciplines that want one (`cmp_to_key`)."""
        if self.less(left, right):
            return -1
        if self.less(right, left):
            return 1
        return 0

    def _compare(self, left: FindingView, right: FindingView) -> int:
        if self.column == FindingSort.SEVERITY:
            left_rank, right_rank = _ranked(_rated(left)), _ranked(_rated(right))
            if left_rank != right_rank:
                return left_rank - right_rank
            return -_compare_score(_scored(left) or 0.0, _scored(right) or 0.0)
        if self.column == FindingSort.CVSS:
            left_score, right_score = _scored(left), _scored(right)
            if left_score is None or right_score is None:
                return 0
            return _compare_score(left_score, right_score)
        if self.column == FindingSort.TITLE:
            return _compare_text(left.finding.title, right.finding.title)
        return _compare_text(str(left.finding.id), str(right.finding.id))


def _compare_score(left: float, right: float) -> int:
    if left < right:
        return -1
    if left > right:
        return 1
    return 0


def _compare_text(left: str, right: str) -> int:
    left, right = left.lower(), right.lower()
    if left < right:
        return -1
    if left > right:
        return 1
    return 0


# The listing's own order, newest first: the default `order` of every `list_in` call.
# A frozen value, safe to share as an argument default (ruff B008's own escape).
_NEWEST_WINDOW = FindingWindow()

_EXPOSURE_STATES: Mapping[str, tuple[FindingState, ...]] = {
    FindingExposure.OPEN: (FindingState.OPEN, FindingState.HARDENING),
    FindingExposure.CLOSED: (FindingState.RESOLVED, FindingState.ACCEPTED),
    FindingExposure.FALSE_POSITIVE: (FindingState.FALSE_POSITIVE,),
}


@dataclass
class _ScopeLoad:
    """One bounded batch of whole repositories and its facts load, filled at most once:
    inside `shared()` the cell is the memo — the build's one fleet load, which every
    sub-view's fold rides instead of re-reading the scope."""

    batch: list[tuple[UUID, list[Finding]]]
    facts: FindingFacts | None = None


class FindingService:
    def lock_findings(self, finding_ids: Collection[UUID]) -> None:
        """Lock the findings' rows in one order until the transaction ends, so two requests
        scheduling any of them run one after the other."""
        with self._uow as uow:
            for finding_id in sorted(set(finding_ids), key=str):
                uow.findings.get_for_update(finding_id)

    def __init__(
        self,
        uow: TraustUnitOfWork,
        intake: FindingIntake,
        decisions: FindingDecisions,
        review: FindingReview,
        precedents: FindingPrecedents,
        rating: RatingPolicy,
        objects: ObjectStore,
        *,
        windows: WindowMemo | None = None,
        advisory_cvss: AdvisoryCvssReader | None = None,
        advisories: StoredAdvisories | None = None,  # settling held moves: dependency identity
    ) -> None:
        self._uow = uow
        self._advisories = advisories
        self._inventory = Inventory(uow)
        self._log = AssessmentLog(uow)
        self.records = FindingRecords(uow)
        self._rating = rating
        self._views = FindingViewQuery(rating, objects, advisory_cvss)
        self._census = FindingCensus(rating, objects, advisory_cvss)
        self._objects = objects
        self._windows = windows
        self._shared_depth = 0
        self._shared_loads: dict[tuple[frozenset[UUID], datetime | None], list[_ScopeLoad]] = {}
        types = dict.fromkeys(
            artifact.schema_type()
            for artifact in (
                *ANALYSIS_ARTIFACTS,
                CodeFactsArtifact,
                ImpactAnalysisArtifact,
                IsolationReviewArtifact,
                FindingClaimArtifact,
                FindingIntakeArtifact,
            )
        )
        self.artifacts = ArtifactPublisher(
            PublishSpecs(*(PublishSpec(artifact) for artifact in types)), objects, uow
        )
        self.intake = intake
        self.decisions = decisions
        self.review = review
        self.precedents = precedents
        self._claims = FindingClaims(uow, objects, self.artifacts, intake, decisions)
        self._reports = AssessmentReports(self._log, self.artifacts)
        self._occurrence_claims = OccurrenceClaims(uow, decisions)

    def record_occurrence_claims(
        self,
        claims: Sequence[OccurrenceClaim],
        *,
        ticket: str,
        rationale: str,
        principal: Principal,
    ) -> OccurrenceClaimReport:
        """A batch of declared CVSS claims, validated and recorded as governed
        statements."""
        return self._occurrence_claims.record(
            claims, ticket=ticket, rationale=rationale, principal=principal
        )

    def request_claim_correction(
        self,
        finding_id: UUID,
        assessment_id: UUID,
        report: ReportArtifact,
        label: Label,
        *,
        ticket: str,
        rationale: str,
        principal: Principal,
    ) -> ReviewItem:
        return self._claims.request(
            finding_id,
            assessment_id,
            report,
            label,
            ticket=ticket,
            rationale=rationale,
            principal=principal,
        )

    def correct_claim(
        self,
        review_item_id: UUID,
        *,
        ticket: str,
        rationale: str,
        principal: Principal,
        approvers: tuple[str, ...] = (),
    ) -> FindingView:
        # a claim correction moves the finding: the recording lock, alone, before any read
        with self._uow.write(RecordingLock.EXCLUSIVE) as uow:
            finding_id = self._claims.correct(
                review_item_id,
                ticket=ticket,
                rationale=rationale,
                principal=principal,
                approvers=approvers,
            )
            view = self.get(finding_id)
            uow.commit()
            return view

    def claim(self, finding_id: UUID, as_of: datetime | None = None) -> FindingClaim | None:
        return self._claims.claim(finding_id, as_of)

    def get(self, finding_id: UUID) -> FindingView:
        with self._uow as uow:
            (view,) = self._views.views(uow, [uow.findings.get(finding_id)])
        return self._prose(view)

    def _prose(self, view: FindingView) -> FindingView:
        """The report row the finding was recorded from, as the view's prose
        (description, evidence, remediation): only this single-get read pays the report
        read. Prose is optional enrichment, so a report that can't be read or bound never
        fails the finding's page: `report_row` logs it with its context and traceback (the
        view carries no marker for it: its contract has no such field)."""
        assert view.finding.id is not None
        row = self.report_row(view.finding.id)
        if row is None:
            return view
        return view.model_copy(
            update={
                "description": view.description
                if view.description is not None
                else row.description,
                "evidence": tuple(
                    FindingEvidence(code=block.code, language=block.language, caption=block.caption)
                    for block in row.evidence
                ),
                "remediation": row.remediation,
            }
        )

    def report_row(self, finding_id: UUID) -> SchemaView | None:
        """The row of the newest report that states the finding, chosen through the intake's
        per-row binding (two rows may share a label): the one selector the finding's page
        and the remediation hint share. Every report artifact of every assessment reporting
        the finding is a candidate, newest first; one batched query lists them, so
        report-less assessments (a later impact analysis's, say) cost no read and never
        hide an earlier report. A candidate that can't be read or bound is logged with its
        context and traceback and skipped, so an older report still supplies the row. None
        when no readable report states the finding."""
        occurrences = self.occurrences(finding_ids=[finding_id])
        assessments = self._log.list_by_ids({o.assessment_id for o in occurrences})
        for assessment, artifact in self._reports.held(assessments):
            try:
                report = self._reports.read(artifact)
                rows = self.intake.row_findings(assessment, report, advisories=self._advisories)
            except (ConflictError, IntegrityError):
                # the stored report contradicts what intake admitted: someone must act
                log.error(
                    "finding %s: report artifact %s of assessment %s cannot be bound",
                    finding_id,
                    artifact.id,
                    assessment.id,
                    exc_info=True,
                )
                continue
            except TraustError:
                log.warning(
                    "finding %s: report artifact %s of assessment %s cannot be read or bound",
                    finding_id,
                    artifact.id,
                    assessment.id,
                    exc_info=True,
                )
                continue
            row = next(
                (
                    row
                    for row, bound in zip(report.findings, rows, strict=True)
                    if bound == finding_id
                ),
                None,
            )
            if row is not None:
                return row
        return None

    def get_by_fingerprint(
        self, repository_id: UUID, fingerprint: str, fingerprint_algo: str | None = None
    ) -> FindingView:
        """Resolve an exact fingerprint, refusing ambiguity when its algorithm is omitted."""
        self._inventory.get_repository(repository_id)
        with self._uow as uow:
            found = uow.findings.find_by_fingerprint(repository_id, fingerprint_algo, fingerprint)
            if found is None:
                raise NotFoundError(
                    f"finding with fingerprint {fingerprint!r} for repository {repository_id}"
                )
            (view,) = self._views.views(uow, [found])
        return view

    def list_by_ids(
        self,
        finding_ids: Collection[UUID],
        *,
        repository_ref_id: UUID | None = None,
        read_budget: RecordBudget | None = None,
    ) -> list[FindingView]:
        """These findings on the requested ref (default line otherwise); missing IDs raise."""
        with self._uow as uow:
            found = uow.findings.list_by_ids(finding_ids, read_budget=read_budget)
            if missing := set(finding_ids) - {f.id for f in found}:
                raise NotFoundError(f"findings {', '.join(sorted(map(str, missing)))}")
            facts = None
            if repository_ref_id is not None:
                ref = self._inventory.get_ref(repository_ref_id)
                for finding in found:
                    if finding.repository_id != ref.repository_id:
                        raise ValidationError(
                            f"finding {finding.id} is not in commit {ref.id}'s repository"
                        )
                if not found:
                    return []
                facts = FindingFacts.load(
                    uow,
                    found,
                    None,
                    repository_ref_id,
                    read_budget=read_budget,
                    cvss=self._views.cvss,
                )
            return self._views.views(uow, found, as_of=None, facts=facts, read_budget=read_budget)

    def list_by_cwe(self, cwe: str) -> list[FindingView]:
        """Every finding tagged with this CWE, in any repository (a fleet fix's targets)."""
        if not CWE_IDENTIFIER.fullmatch(cwe):
            raise ValidationError(f"{cwe!r} is not a CWE identifier (CWE-<n>)")
        with self._uow as uow:
            tagged = uow.cwes.find_by_identifier(cwe)
            ids = (
                {fc.finding_id for fc in uow.finding_cwes.list_for_cwe(tagged.id)}
                if tagged is not None
                else set()
            ) | set(uow.decisions.list_finding_ids_with_claims())
            return (
                [
                    view
                    for view in self._views.views(uow, uow.findings.list_by_ids(ids), as_of=None)
                    if cwe in view.cwes
                ]
                if ids
                else []
            )

    def hold_moves(
        self, repository_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> list[IdentityMove]:
        """A re-audit's candidates that report a recorded finding under another identity by
        location (a title alone is too loose to hold one back), each with a pending
        `rebaseline_mapping` review on that finding; the recorder admits only the others, so
        a re-audit never opens a duplicate. Inside the caller's transaction."""
        held = [
            m
            for m in self.intake.moves(self._previous(repository_id, None), candidates)
            if m.matched_by in _HELD_TIERS
        ]
        with self._uow as uow:
            for move in held:
                request(uow, move.finding_id, REBASELINE_MAPPING)
        return held

    def settle_move(self, review_item_id: UUID) -> IntakeResult:
        """After a person answers a held move's `rebaseline_mapping` review, in one transaction
        (the caller's, when it answered the review in it): accepted, the recorded finding takes
        each held re-audit's identity in turn, ending on the newest, and every held occurrence
        (same id, so its decisions follow); rejected, each held candidate is admitted as the
        finding it is. Settling again admits nothing more. Under the recording lock, alone: no
        recording admits the finding, and no feed writes a link, while it settles."""
        with self._uow.write(RecordingLock.EXCLUSIVE) as uow:
            item = uow.review_items.get(review_item_id)
            if item.reason != REBASELINE_MAPPING:
                raise ValidationError(f"review item {review_item_id} is not a rebaseline review")
            if (
                item.decision_id is not None
                and retained_claim_artifact(uow, uow.decisions.get(item.decision_id)) is not None
            ):
                raise ValidationError("retained claim corrections use correct_claim")
            if item.status == ReviewItemStatus.PENDING:
                raise ConflictError(f"review item {review_item_id} is still pending")
            # a report dated ahead of the clock would fall outside the as-of-audit holds read
            wait_past(
                lambda: uow.occurrences.newest_lead_for_finding(item.finding_id),
                "a report that admitted it",
            )
            held = self._held(item)
            accepted = item.status == ReviewItemStatus.ACCEPTED
            # each audit's held rows settle in one intake, as recording admits rows
            by_audit: dict[UUID, list[tuple[list[FindingCandidate], IdentityMove]]] = {}
            for assessment_id, rows, move in held:
                by_audit.setdefault(assessment_id, []).append((rows, move))
            findings: dict[Label, UUID] = {}
            created: list[UUID] = []
            # audit by audit, oldest first: accepted, the finding takes the audit's identity (a
            # step onto the one it holds moves none), then that audit's rows are admitted after
            # its move (`accept` waits out the move's millisecond) and before the next: a move
            # applies to a report that admitted the finding after it, so each audit reads its
            # own step and the finding ends on the newest. A step leaving an exposure for a
            # path identity takes back the link the finding had on its path before any step.
            before = self.intake.get(item.finding_id)
            path_link = (before.advisory_id, before.advisory_match)
            for assessment_id, moves in by_audit.items():
                rows = [c for held_rows, _ in moves for c in held_rows]
                # a row naming another package, or (once a step gave the finding one) another
                # distribution's, never takes the finding (D28, D33): its own finding
                current = self.intake.get(item.finding_id)
                step = accepted and all(self.intake.fits(current, c) for c in rows)
                if step:  # an audit gives the finding one identity: its last held move
                    self.intake.rebaseline(
                        [moves[-1][1]],
                        review_item_id,
                        assessment_id=assessment_id,
                        path_link=path_link,
                    )
                candidates = [
                    c.model_copy(update={"finding_id": item.finding_id}) if step else c
                    for c in rows
                ]
                taken = self.intake.accept(assessment_id, candidates)
                findings |= taken.findings
                created += taken.created
            uow.commit()
        return IntakeResult(findings=findings, created=tuple(dict.fromkeys(created)))

    def _held(self, item: ReviewItem) -> list[tuple[UUID, list[FindingCandidate], IdentityMove]]:
        """Every row still held under this review, oldest audit first, with its move: derived as
        of each audit's intake from what is stored (D49), never from today's findings or feed."""
        repository_id = self.intake.get(item.finding_id).repository_id
        opened = item.created_at
        assert opened is not None
        with self._uow as uow:
            # a hold reuses the finding's pending review, else opens the next one: an audit holds
            # under the newest review opened by its intake
            succeeded = [
                i.created_at
                for i in uow.review_items.list_for_finding(item.finding_id)
                if i.reason == REBASELINE_MAPPING
                and i.decision_id is None
                and i.created_at is not None
                and i.created_at > opened
            ]
        until = min(succeeded, default=None)
        refs = [r.id for r in self._inventory.list_refs(repository_id) if r.id]
        audits = [
            a
            for a in self._log.list_of(None, refs)
            if a.kind in REBASELINED_KINDS
            and a.created_at is not None
            and opened <= a.created_at
            and (until is None or a.created_at < until)
        ]
        if not audits:
            return []
        schemas = {RECORDED_SCHEMAS[AssessmentKind(a.kind)] for a in audits}
        reach = self._reach(item.finding_id)
        held = []
        for assessment, artifact in sorted(
            self._log.documents(audits, schemas),
            key=lambda pair: (pair[0].created_at, pair[0].id),  # as moves are read back
        ):
            assert assessment.id is not None and assessment.created_at is not None
            doc = _HELD_DOCUMENTS[artifact.kind].parse(stored_bytes(self._objects, artifact))
            stated = REPORTED_FINDINGS[AssessmentKind(assessment.kind)](doc, repository_id)
            candidates = with_exposures(doc, stated, self._advisories, as_of=assessment.created_at)
            # a row its audit admitted, or one settled since, binds its finding (D31): never held
            bound = self.intake.row_candidates(assessment, doc, advisories=self._advisories)
            unbound = [c for c, found in zip(candidates, bound, strict=True) if not found]
            if reach is not None and not any(reach & _paths(c) for c in unbound):
                continue  # a held tier needs a shared path: no row here can be the finding's
            keys = self.intake.identities(candidates)
            previous = self._previous(repository_id, assessment.created_at)
            for move in self.intake.moves(previous, candidates):
                if move.finding_id != item.finding_id or move.matched_by not in _HELD_TIERS:
                    continue
                rows = [
                    c
                    for c, key, found in zip(candidates, keys, bound, strict=True)
                    if key == moved(move) and not found
                ]
                if rows:
                    held.append((assessment.id, rows, move))
        return held

    def _reach(self, finding_id: UUID) -> frozenset[str] | None:
        """Every path the finding was ever reported at, which its view at any instant draws from;
        None when a retained claim may state other places."""
        with self._uow as uow:
            if finding_id in set(uow.decisions.list_finding_ids_with_claims()):
                return None
            occurrences = [o.id for o in uow.occurrences.list_for_finding(finding_id) if o.id]
            located = uow.locations.list_for_occurrences(occurrences) if occurrences else []
        return frozenset(p for loc in located if (p := canon_path(loc.path)))

    def _previous(self, repository_id: UUID, before: datetime | None) -> list[FindingView]:
        """The repository's findings as a re-audit's rebaseline ladder reads them: now, or as the
        store held them just before an audit's intake (`before`), each on its identity then."""
        if before is None:
            return self.all(FindingFilter(repository_id=repository_id))
        with self._uow as uow:
            findings = [
                f
                for f in uow.findings.list_for_repository(repository_id)
                if f.id is not None and f.created_at is not None and f.created_at < before
            ]
            # a claim accepted since rewrote the row: read its base, onto which moves unwind
            claimed = set(uow.decisions.list_finding_ids_with_claims())
            chains = approved_claims_for(
                uow, self._objects, [f for f in findings if f.id in claimed]
            )
            findings = [_before_claims(f, chains.get(f.id, ()), before) for f in findings]
            ids = [f.id for f in findings if f.id is not None]
            moves = uow.decisions.list_moves(ids) if ids else []
            held = identities_at(
                self._log, findings, dict.fromkeys(ids, before), moves, own_assessment_id=None
            )
            identity = {f: key for key, owners in held.items() for f in owners}
            findings = [
                f.model_copy(
                    update={"fingerprint_algo": identity[f.id][0], "fingerprint": identity[f.id][1]}
                )
                for f in findings
                if f.id is not None
            ]
            views = self._views.views(uow, findings, None, recorded_before=before)
        return sorted(views, key=_newest_first)

    def moves(
        self, repository_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> list[IdentityMove]:
        """The rebaseline proposals for a re-audit of the repository, each with a pending
        `rebaseline_mapping` review a person accepts before `intake.rebaseline` moves it."""
        moves = self.intake.moves(self.all(FindingFilter(repository_id=repository_id)), candidates)
        for move in moves:
            self.review.request_signoff(move.finding_id, REBASELINE_MAPPING)
        return moves

    def occurrences(
        self,
        *,
        assessment_id: UUID | None = None,
        finding_ids: Collection[UUID] | None = None,
        read_budget: RecordBudget | None = None,
    ) -> list[Occurrence]:
        """What one assessment reported, or every report of these findings (exactly one)."""
        if (assessment_id is None) == (finding_ids is None):
            raise ValidationError("occurrences of an assessment or of findings, exactly one")
        with self._uow as uow:
            if assessment_id is not None:
                return uow.occurrences.list_for_assessment(assessment_id, read_budget=read_budget)
            assert finding_ids is not None
            return uow.occurrences.list_for_findings(finding_ids, read_budget=read_budget)

    def locations(
        self, occurrence_ids: Collection[UUID], *, read_budget: RecordBudget | None = None
    ) -> list[Location]:
        """Where these occurrences were reported, by occurrence, path and line."""
        with self._uow as uow:
            return uow.locations.list_for_occurrences(occurrence_ids, read_budget=read_budget)

    def packages(self, findings: Sequence[Finding]) -> dict[UUID, FindingPackage]:
        """The package each finding is filed against, which a vendor's CVSS scope matches."""
        with self._uow as uow:
            return finding_packages(uow, self._views.cvss, findings)

    def authority(self, advisory_ids: Collection[UUID]) -> Mapping[UUID, Sequence[CvssScore]]:
        """Every authority's statements for these advisories, as the views' stored build has
        them: a vendor score's whole product scope, which a view shows only as matched."""
        if self._views.cvss is None or not advisory_ids:
            return {}
        with self._uow as uow:
            return self._views.cvss.read(uow, set(advisory_ids)).scores

    def rule_hits(self) -> list[Occurrence]:
        """Every occurrence a scanner rule reported."""
        with self._uow as uow:
            return uow.occurrences.list_with_rule()

    def list(self, filter: FindingFilter, page: PageRequest) -> Page[FindingView]:
        """A repository's findings newest first, narrowed by their folded disposition."""
        after = page.position()
        kept = self.all(filter)
        if after is not None:
            kept = [v for v in kept if _newest_first(v) > _newest_first_key(*after)]
        return Page.of(kept, page.limit, key=_cursor)

    def list_in(
        self,
        filter: FindingSetFilter,
        page: PageRequest,
        order: FindingWindow = _NEWEST_WINDOW,
    ) -> Page[FindingView]:
        """Several repositories' findings — `all_in` paged: the batched `list` for a scope.

        Newest first (the default order), findings are read keyset-first across the whole
        set and folded one bounded batch at a time until the page is full, so a consumer
        walking every page pays one bounded fold per page, never a fold of the whole scope
        per page, and never one listing per repository. The disposition narrows are
        `all_in`'s own rule — absent — but the worklist's row rules (`filter.keeps`: the
        census exposure cut and the severity set) apply inside the scan, so a filtered
        page keeps scanning bounded batches until enough views survive, exactly as an
        `as_of` that leaves findings unreported does.

        A sorted window (any `order.column` but newest) serves the set's first
        `page.limit` rows under the worklist's own column order — severity rank with the
        CVSS tiebreak, CVSS with unscored last, title, or the finding id — as one bounded
        top-K fold: every batch is folded and released, only the K best rows are held,
        and no cursor follows (a deeper window is a wider `limit`, the consumer's paging
        decision, not a second walk core repeats).

        A sort whose keys the finding row stamps (severity, cvss) — asked of the current
        answer, with only cuts the stamp answers — picks the page's ids in one ordered
        SQL read and builds views for those ids alone. A scope of `None`, the whole estate,
        is served only by that read; every other shape refuses it."""
        after = page.position()
        scope = filter.repository_ids
        if scope is not None and not scope:
            return Page(items=(), next=None)
        if (
            filter.as_of is None
            and order.column in (FindingSort.CVSS, FindingSort.SEVERITY)
            and filter.exposure in (None, *_EXPOSURE_STATES)
        ):
            states = None if filter.exposure is None else _EXPOSURE_STATES[filter.exposure]
            with self._uow as uow:
                ids = uow.findings.window_ids_for_repositories(
                    scope,
                    order.column,
                    order.direction,
                    page.limit,
                    states=states,
                    severities=filter.severity or None,
                )
                views = (
                    self._views.views(uow, uow.findings.list_by_ids(ids), as_of=None) if ids else []
                )
            held = {view.finding.id: view for view in views}
            return Page(items=tuple(held[finding_id] for finding_id in ids), next=None)
        if scope is None:
            raise ValidationError("list findings for named repositories; the set is required")
        if order.column == FindingSort.NEWEST:
            # The scan reads one row past the page (the `next` signal), so an unfiltered
            # listing costs exactly one fold batch per page; a filter (or an `as_of`)
            # that leaves findings unreported keeps scanning bounded batches until
            # enough views survive.
            scan = page.limit + 1
            kept: list[FindingView] = []
            with self._uow as uow:
                while len(kept) < scan:
                    batch = uow.findings.page_for_repositories(scope, scan, after)
                    if not batch:
                        break
                    # `views` preserves the batch's newest-first order, so the last raw
                    # finding of the batch is the next scan position however many rows the
                    # fold dropped.
                    kept += [
                        view
                        for view in self._views.views(uow, batch, filter.as_of)
                        if filter.keeps(view)
                    ]
                    if len(batch) < scan:
                        break
                    last = batch[-1]
                    assert last.created_at is not None and last.id is not None
                    after = (last.created_at, last.id)
            return Page.of(kept[:scan], page.limit, key=_cursor)

        def survivors() -> Iterator[FindingView]:
            """Every view the filter keeps, one bounded fold batch at a time, released —
            over the scope's own batched structure (whole repositories), so a window
            asked inside a `shared()` build rides the build's one fleet load. Outside a
            build the window rides the process memo first: a scope another reader already
            folded (or mostly folded) folds here only for the repositories it adds."""
            if self._windows is not None and not self._shared_depth:
                for view in self._window_views(scope, filter.as_of):
                    if filter.keeps(view):
                        yield view
                return
            for batch, facts in self._scope_batches(scope, filter.as_of):
                with self._uow as uow:
                    for view in self._views.views(
                        uow,
                        [f for _, findings in batch for f in findings],
                        filter.as_of,
                        facts=facts,
                    ):
                        if filter.keeps(view):
                            yield view

        window = heapq.nsmallest(page.limit, survivors(), key=cmp_to_key(order.compare))
        return Page(items=tuple(window), next=None)

    def _window_views(
        self, repository_ids: Collection[UUID], as_of: datetime | None, *, census: bool = False
    ) -> Iterator[FindingView]:
        """The scope's folded views, served from the process memo where it holds them and
        folded (then deposited) where it does not.

        One fill at a time: a reader takes the memo again once it holds the fill lock, so
        a burst of simultaneous readers of one scope costs one fold and the rest read the
        deposit; a reader whose scope overlaps a fill in progress waits for it, and a
        reader whose scope cannot share a fill folds its own without queueing. The deposit
        is one repository at a time, so a reader whose scope overlaps an already-filled
        one pays only for the repositories it adds. The views are yielded outside the
        fill, so a reader's own top-K selection never holds the process's fill."""
        memo = self._windows
        assert memo is not None
        ids = memo_keys(repository_ids)
        with memo.fill(ids):
            held, missing = memo.take(ids, as_of, census=census)
            if missing:
                self._fold_into_memo(memo, missing, as_of, held, census=census)
            views = [view for repository_id in ids for view in held[repository_id]]
        log.info(
            "window memo served %d of %d repositories, folded %d",
            len(ids) - len(missing),
            len(ids),
            len(missing),
            extra={"count": len(missing)},
        )
        yield from views

    def _fold_into_memo(
        self,
        memo: WindowMemo,
        repository_ids: Sequence[UUID],
        as_of: datetime | None,
        held: dict[UUID, tuple[FindingView, ...]],
        *,
        census: bool,
    ) -> None:
        """Fold the repositories the memo does not hold, batch by batch, and deposit each
        whole repository as it folds — the scope's own batching discipline (whole
        repositories, one facts load per bounded batch, released with it), deposited one
        repository at a time so an overlapping reader shares every repository it can.
        `census` folds the counting views a tally reads, the same flavour the destination
        holds."""
        memo.record_fold(len(repository_ids))
        with self._uow as uow:
            found = uow.findings.list_for_repositories(repository_ids)
        by_repo: defaultdict[UUID, list[Finding]] = defaultdict(list)
        for finding in found:
            by_repo[finding.repository_id].append(finding)
        # A repository nobody reported has an empty fold: deposited, so the next reader
        # does not ask the database about it again.
        for repository_id in repository_ids:
            if repository_id not in by_repo:
                held[repository_id] = ()
                memo.deposit(repository_id, as_of, (), census=census)
        for batch in _repository_batches(by_repo):
            facts = self._facts_of(batch, as_of, census=census)
            grouped: defaultdict[UUID, list[FindingView]] = defaultdict(list)
            with self._uow as uow:
                for view in self._views.views(
                    uow,
                    [f for _, findings in batch for f in findings],
                    as_of,
                    facts=facts,
                    census=census,
                ):
                    grouped[view.finding.repository_id].append(view)
            for repository_id, _findings in batch:
                views = tuple(grouped.get(repository_id, ()))
                held[repository_id] = views
                memo.deposit(repository_id, as_of, views, census=census)

    def all(self, filter: FindingFilter) -> list[FindingView]:
        """Every finding `list` pages through, newest first."""
        with self._uow as uow:
            views = self._views.views(
                uow, uow.findings.list_for_repository(filter.repository_id), filter.as_of
            )
        return sorted((v for v in views if filter.keeps(v)), key=_newest_first)

    @contextmanager
    def shared(self) -> Iterator[None]:
        """Whole-scope reads inside the block share one (repositories, as_of)-keyed findings
        and facts load: a composed build (the scoreboard, the trend's series and accepted
        register) reads the fleet once, not once per sub-view — folds included, so a census
        inside the block counts over the build's load instead of re-reading it. The memo
        lives only inside the outermost block — nothing outlives the build."""
        self._shared_depth += 1
        pinned = self._views.cvss.pinned() if self._views.cvss is not None else nullcontext()
        try:
            with pinned:  # and every load counts at one advisory-cvss build
                yield
        finally:
            self._shared_depth -= 1
            if not self._shared_depth:
                self._shared_loads = {}

    def _scope_batches(
        self, repository_ids: Collection[UUID], as_of: datetime | None, *, census: bool = False
    ) -> Iterator[tuple[list[tuple[UUID, list[Finding]]], FindingFacts]]:
        """The scope's bounded batches of whole repositories, each handed over with its
        facts load: the one batching structure every whole-scope read rides. Inside
        `shared()` the batches and their loads are memoized per (repositories, as_of) —
        a composed build reads the fleet once, full facts, and every fold inside the
        block rides them. Outside, each batch's facts are loaded only when a fold
        reaches it and released with it (`census=True` leaves the cwes a tally never
        reads unread), so a standalone count never holds the scope's facts."""
        ids = list(repository_ids)
        key = (frozenset(ids), as_of)
        loads = self._shared_loads.get(key)
        if loads is None:
            by_repo: defaultdict[UUID, list[Finding]] = defaultdict(list)
            with self._uow as uow:
                for finding in uow.findings.list_for_repositories(ids):
                    by_repo[finding.repository_id].append(finding)
            loads = [_ScopeLoad(batch) for batch in _repository_batches(by_repo)]
            if self._shared_depth:
                self._shared_loads[key] = loads
        shared = self._shared_depth > 0
        for load in loads:
            facts = load.facts
            if facts is None:
                # a shared load is the build's one fleet read — full facts, because a
                # sub-view may read the cwes — memoized for every fold inside the block;
                # standalone, a fold reads only what it reads (a census never reads the
                # cwes) and each batch's facts are released with it, never held in the cell
                facts = self._facts_of(load.batch, as_of, census=census and not shared)
                if shared:
                    load.facts = facts
            yield load.batch, facts

    def _facts_of(
        self, batch: Sequence[tuple[UUID, list[Finding]]], as_of: datetime | None, *, census: bool
    ) -> FindingFacts:
        with self._uow as uow:
            return FindingFacts.load(
                uow,
                [f for _, findings in batch for f in findings],
                until=as_of,
                objects=self._objects,
                census=census,
                cvss=self._views.cvss,
            )

    def all_in(
        self, repository_ids: Collection[UUID], as_of: datetime | None = None
    ) -> dict[UUID, list[FindingView]]:
        """Every repository's findings newest first, keyed by repository id: the batched `all`
        for a scope. The folded-disposition narrows are `list`'s; callers filter with the view's
        own rules."""
        grouped: defaultdict[UUID, list[FindingView]] = defaultdict(list)
        with self._uow as uow:
            for batch, facts in self._scope_batches(repository_ids, as_of):
                for view in self._views.views(
                    uow, [f for _, findings in batch for f in findings], as_of, facts=facts
                ):
                    grouped[view.finding.repository_id].append(view)
        for views in grouped.values():
            views.sort(key=_newest_first)
        return grouped

    def census_fold(
        self,
        repository_ids: Collection[UUID],
        count: Callable[[Mapping[UUID, Sequence[FindingView]]], None],
        as_of: datetime | None = None,
        *,
        cwes: bool = False,
    ) -> None:
        """Fold the scope's findings as counting views — `all_in` without the locations a
        tally never reads, and without the cwes unless a panel counts them (`cwes=True`
        keeps the cwe tags the leak and theme panels read) — one bounded batch of whole
        repositories at a time, handing each batch to `count`: the counter tallies and
        releases each batch, so a whole estate's views are never held at once. Inside
        `shared()` the fold rides the build's one fleet load — full facts, cwes included —
        instead of re-reading the scope."""
        with self._uow as uow:
            for batch, facts in self._scope_batches(repository_ids, as_of, census=not cwes):
                grouped: defaultdict[UUID, list[FindingView]] = defaultdict(list)
                for view in self._views.views(
                    uow,
                    [f for _, findings in batch for f in findings],
                    as_of,
                    facts=facts,
                    census=True,
                ):
                    grouped[view.finding.repository_id].append(view)
                # each repository's views newest first, the order `all_in` returns them in:
                # a counting consumer's stable sorts then tie-break exactly as the
                # whole-scope fold's did
                for views in grouped.values():
                    views.sort(key=_newest_first)
                count(grouped)

    def census(
        self,
        repository_ids: Collection[UUID],
        count: Callable[[Sequence[FindingCensusRow]], None],
        as_of: datetime | None = None,
    ) -> None:
        """Fold the scope's findings as census rows — the counted facts without the views'
        weight: one narrow column set per table, the disposition folded over tuples, one
        bounded batch of whole repositories at a time. What `census_fold` counts, at a
        fraction of its cost; a consumer that reads view fields census_fold still serves."""
        with self._uow as uow:
            for rows in self._census.rows(uow, repository_ids, as_of):
                count(rows)

    def on_ref(self, repository_ref_id: UUID) -> list[FindingView]:
        """Findings reported on this named line, with resolution folded on that line."""
        with self._uow as uow:
            ref = self._inventory.get_ref(repository_ref_id)
            refs = self._inventory.list_refs(ref.repository_id)
            line = ref_line(ref, refs)
            findings = uow.findings.list_for_repository(ref.repository_id)
            if not findings:
                return []
            facts = FindingFacts.load(
                uow, findings, None, repository_ref_id, objects=self._objects, cvss=self._views.cvss
            )
            kept = [f for f in findings if not facts.off_line(f.id, line)]
            return self._views.views(uow, kept, facts=facts)

    def review_surfaces(
        self, repository_id: UUID, as_of: datetime | None = None
    ) -> dict[str, SurfaceCoverage]:
        """The latest audit's review-surface coverage, with the scans that followed it merged in.

        A scan's `finding` adds its findings (or replaces any other status); a `negative`
        replaces `negative` / `not_applicable` / `not_assessed`, and replaces `finding` only once
        every finding on the surface is closed; a scan's other statuses change nothing. Only
        scans dated on or after the audit count. A label a report entry can't be matched to a
        finding stays as a label and counts as open.
        """
        with self._uow as uow:
            repo = self._inventory.get_repository(repository_id)
            refs = [r.id for r in self._inventory.list_refs(repository_id) if r.id]
            runs = [
                a for a in self._log.list_of(None, refs) if as_of is None or a.occurred_at <= as_of
            ]
            at = {a.id: a.occurred_at for a in runs if a.id}
            docs = [
                d
                for _, d in sorted(
                    self._log.documents(runs, (_AUDIT, *_SCANS)),
                    key=lambda held: (held[0].occurred_at, held[1].created_at),
                )
            ]
            views = {
                v.finding.id: v
                for v in self._views.views(
                    uow, uow.findings.list_for_repository(repository_id), as_of
                )
            }
        audits = [d for d in docs if d.kind == _AUDIT]
        if not audits:
            return {}
        audit = audits[-1]
        since = at[audit.assessment_id]  # type: ignore[index]
        labels: dict[str, UUID] = {}
        merged: dict[str, SurfaceCoverage] = {}
        for doc in [audit, *(d for d in docs if d.kind in _SCANS and at[d.assessment_id] >= since)]:  # type: ignore[index]
            body = json.loads(stored_bytes(self._objects, doc))
            labels.update(self._labels(repo.id, repo.url, body))  # type: ignore[arg-type]
            for surface, entry in (body.get("review_surface_coverage") or {}).items():
                said = _coverage(entry, labels)
                merged[surface] = (
                    said if doc is audit else _merge(merged.get(surface), said, labels, views)
                )
        return merged

    def list_by_validity(self, validity: Validity) -> list[FindingView]:
        """Every finding whose folded disposition is `validity`, across repositories."""
        with self._uow as uow:
            ids = uow.decisions.list_finding_ids_with_validity(validity)
            views = self._views.views(uow, uow.findings.list_by_ids(ids), as_of=None) if ids else []
        return [v for v in views if v.disposition and v.disposition.validity == validity]

    def fixes(self, validity: Validity) -> list[FindingFix]:
        """Resolved findings of this folded validity whose standing resolving decision names the
        commit it was fixed on, and that a report saw on an earlier commit."""
        with self._uow as uow:
            return self._fixes(uow, self._with_validity(uow, validity), validity)

    def fixes_by_fingerprint(self, validity: Validity, batch: int) -> Iterator[FindingFix]:
        """`fixes` in (fingerprint, finding id) order, folded `batch` findings at a time so a
        bounded reader stops early."""
        if batch < 1:
            raise ValidationError("fix batch size must be positive")
        with self._uow as uow:
            found = sorted(
                self._with_validity(uow, validity), key=lambda f: (f.fingerprint, str(f.id))
            )
        for start in range(0, len(found), batch):
            with self._uow as uow:
                fixes = self._fixes(uow, found[start : start + batch], validity)
            yield from fixes

    @staticmethod
    def _with_validity(uow: TraustUnitOfWork, validity: Validity) -> list[Finding]:
        ids = uow.decisions.list_finding_ids_with_validity(validity)
        return uow.findings.list_by_ids(ids) if ids else []

    def _fixes(
        self, uow: TraustUnitOfWork, found: Sequence[Finding], validity: Validity
    ) -> list[FindingFix]:
        facts = FindingFacts.load(
            uow, found, until=None, objects=self._objects, cvss=self._views.cvss
        )
        fixed: list[tuple[FindingView, Occurrence, Decision]] = []
        for view in self._views.views(uow, found, None, facts=facts):
            finding_id = view.finding.id
            assert finding_id is not None
            if view.state() != FindingState.RESOLVED or view.disposition.validity != validity:  # type: ignore[union-attr]
                continue
            fixing = [
                d
                for d in _standing(facts.decided_by(finding_id, None))
                if d.resolution == _RESOLVED and d.fixed_repository_ref_id
            ]
            if not fixing:
                continue
            fix = max(fixing, key=lambda d: d.occurred_at)
            earlier = [
                o
                for o in facts.reported_by(finding_id, None)
                if facts.at[o.assessment_id] <= fix.occurred_at
                and facts.assessments[o.assessment_id].repository_ref_id
                not in (None, fix.fixed_repository_ref_id)
            ]
            if earlier:
                fixed.append((view, earlier[-1], fix))
        places: defaultdict[UUID, list[Location]] = defaultdict(list)
        reported_ids = [o.id for _, o, _ in fixed if o.id is not None]
        for location in uow.locations.list_for_occurrences(reported_ids) if reported_ids else ():
            places[location.occurrence_id].append(location)
        return [
            FindingFix(
                view=view,
                reported_ref_id=facts.assessments[reported.assessment_id].repository_ref_id,  # type: ignore[arg-type]
                reported_locations=tuple(places[reported.id]) if reported.id else (),
                fixed_ref_id=fix.fixed_repository_ref_id,  # type: ignore[arg-type]
                rationale=fix.rationale,
            )
            for view, reported, fix in fixed
        ]

    def history(self, finding_id: UUID) -> list[Decision]:
        return self.decisions.list_for_finding(finding_id)

    def baseline(self, repository_id: UUID, as_of: datetime) -> list[FindingView]:
        """The repository's findings as they stood at `as_of`: reported by then, judged by then."""
        with self._uow as uow:
            return self._views.views(uow, uow.findings.list_for_repository(repository_id), as_of)

    def open_count(self, repository_id: UUID, severities: Sequence[Severity]) -> int:
        counts = self.open_by_severity(repository_id)
        return sum(counts[s] for s in set(severities))

    def open_by_severity(self, repository_id: UUID) -> Counter[Severity]:
        """The repository's open exposure (hardening debt left out) per effective severity on
        its default line; unrated findings count nowhere. Until a default branch is observed,
        every line is the default."""
        with self._uow as uow:
            findings = uow.findings.list_for_repository(repository_id)
            facts = FindingFacts.load(
                uow, findings, until=None, objects=self._objects, cvss=self._views.cvss
            )
            line = default_line(self._inventory.list_refs(repository_id))
        views = (
            self._views.view(facts, f, None, {})
            for f in findings
            if not (line and facts.off_line(f.id, line))  # type: ignore[arg-type]
        )
        return Counter(
            v.effective_severity
            for v in views
            if v and v.state() == FindingState.OPEN and v.effective_severity
        )

    def summary(self, filter: FindingFilter, group_by: FindingDimension) -> list[FindingRollup]:
        """The filter's reported findings as they stood at `as_of`, counted by state per group,
        largest first. A finding counts in its primary CWE's group, and in each of its labels'."""
        with self._uow as uow:
            findings = uow.findings.list_for_repository(filter.repository_id)
            facts = FindingFacts.load(
                uow, findings, until=filter.as_of, objects=self._objects, cvss=self._views.cvss
            )
        groups: defaultdict[str | None, list[FindingView]] = defaultdict(list)
        for finding in findings:
            if not facts.reported_by(finding.id, filter.as_of):  # type: ignore[arg-type]
                continue  # never reported: no severity, and no baseline holds it either
            view = self._views.view(facts, finding, filter.as_of, {})
            if view is not None and filter.keeps(view):
                for key in _keys(view, group_by, facts, filter.as_of):
                    groups[key].append(view)
        return sorted(
            (finding_rollup(key, views) for key, views in groups.items()),
            key=lambda r: (-r.findings, r.key is None, r.key or ""),
        )

    def summaries_in(
        self,
        repository_ids: Collection[UUID],
        group_by: FindingDimension,
        as_of: datetime | None = None,
    ) -> dict[UUID, list[FindingRollup]]:
        """Each repository's summary rollups as of `as_of`, keyed by repository id: the batched
        `summary` for a scope. The folded-disposition narrows are `summary`'s; callers filter
        with the view's own rules."""
        groups: dict[UUID, defaultdict[str | None, list[FindingView]]] = {}
        with self._uow:
            for batch, facts in self._scope_batches(repository_ids, as_of):
                for repository_id, findings in batch:
                    grouped = groups.setdefault(repository_id, defaultdict(list))
                    for finding in findings:
                        if not facts.reported_by(finding.id, as_of):  # type: ignore[arg-type]
                            continue  # never reported: no severity, and no baseline holds it either
                        view = self._views.view(facts, finding, as_of, {})
                        if view is not None:
                            for key in _keys(view, group_by, facts, as_of):
                                grouped[key].append(view)
        return {
            repository_id: sorted(
                (finding_rollup(key, views) for key, views in found.items()),
                key=lambda r: (-r.findings, r.key is None, r.key or ""),
            )
            for repository_id, found in groups.items()
        }

    def verified_fix_mtta(self, filter: FindingFilter) -> list[VerifiedFixMtta]:
        """First report to the first standing, evidence-backed resolved decision on the line the
        disposition folds; human-only closures never qualify, even if a later report repeats it."""
        with self._uow as uow:
            findings = uow.findings.list_for_repository(filter.repository_id)
            facts = FindingFacts.load(
                uow, findings, until=filter.as_of, objects=self._objects, cvss=self._views.cvss
            )
        groups: defaultdict[ScannerSeverity, list[float]] = defaultdict(list)
        for finding in findings:
            assert finding.id is not None
            reported = facts.reported_by(finding.id, filter.as_of)
            view = self._views.view(facts, finding, filter.as_of, {})
            if not reported or view is None or not filter.keeps(view):
                continue
            fixed = [
                decision.occurred_at
                for decision in folded_resolutions(
                    facts.decided_by(finding.id, filter.as_of), facts.lines
                )
                if decision.resolution == _RESOLVED
                and decision.assessment_id is not None
                and facts.assessments[decision.assessment_id].kind in {"validation", "verification"}
            ]
            if not fixed:
                continue
            first = facts.at[reported[0].assessment_id]
            days = max((min(fixed) - first).total_seconds() / 86400, 0.0)
            severity = ScannerSeverity(view.effective_severity or ScannerSeverity.UNRATED)
            groups[severity].append(days)
        return sorted(
            (
                VerifiedFixMtta(
                    severity=severity,
                    findings=len(days),
                    mtta_days=round(sum(days) / len(days), 1),
                )
                for severity, days in groups.items()
            ),
            key=lambda row: (-row.mtta_days, row.severity),
        )

    def timeline(self, filter: FindingFilter, bucket: TimeBucket) -> list[FindingSeriesPoint]:
        """The filter's findings replayed bucket by bucket, from the first report to `as_of` (else
        to the last report or decision). Open, accepted, hardening and the risk index stand at each
        bucket's end; new, resolved, false positives and regressions happened within it."""
        with self._uow as uow:
            findings = uow.findings.list_for_repository(filter.repository_id)
            facts = FindingFacts.load(
                uow, findings, until=filter.as_of, objects=self._objects, cvss=self._views.cvss
            )
        return _series(self, facts, findings, filter.keeps, bucket, filter.as_of)

    def timelines(
        self, repository_ids: Collection[UUID], bucket: TimeBucket, as_of: datetime | None = None
    ) -> dict[UUID, list[FindingSeriesPoint]]:
        """Each repository's series, keyed by repository id: the batched `timeline` for a scope.
        Every finding counts; the folded-disposition narrows are `timeline`'s."""
        series: dict[UUID, list[FindingSeriesPoint]] = {}
        with self._uow:
            for batch, facts in self._scope_batches(repository_ids, as_of):
                for repository_id, findings in batch:
                    series[repository_id] = _series(
                        self, facts, findings, _keeps_all, bucket, as_of
                    )
        return series

    def _labels(self, repository_id: UUID, url: str, body: dict[str, Any]) -> dict[str, UUID]:
        """A report's own labels (`findings[].id`, `regressions[].id`) to the findings they are."""
        out: dict[str, UUID] = {}
        for entry in [*(body.get("findings") or ()), *(body.get("regressions") or ())]:
            label = entry.get("id")
            if not isinstance(label, str):
                continue
            try:
                found = self.intake.match(repository_id, FingerprintInput.from_report(entry, url))
            except ValidationError:
                continue  # no usable location: the label stays unresolved (counted as open)
            if found is not None:
                out[label] = found
        return out

    def clocks(self, filter: FindingFilter) -> list[FindingClock]:
        """Each finding `all` lists, with the times its SLA clock reads, as of `as_of`; filed
        means first linked to a Jira issue."""
        with self._uow as uow:
            findings = uow.findings.list_for_repository(filter.repository_id)
            facts = FindingFacts.load(
                uow, findings, until=filter.as_of, objects=self._objects, cvss=self._views.cvss
            )
            views = [
                view
                for view in self._views.views(uow, findings, filter.as_of, facts=facts)
                if filter.keeps(view)
            ]
            ids = [v.finding.id for v in views if v.finding.id]
            filed: dict[UUID, datetime] = {}
            for ref in uow.finding_external_refs.list_for_findings(ids, JIRA) if ids else ():
                at = ref.created_at
                if at and (filter.as_of is None or at <= filter.as_of):
                    filed[ref.finding_id] = min(at, filed.get(ref.finding_id, at))
        views.sort(key=_newest_first)
        return [self._clock(facts, v, filter.as_of, filed) for v in views]

    def clocks_in(
        self, repository_ids: Collection[UUID], as_of: datetime | None = None
    ) -> dict[UUID, list[FindingClock]]:
        """Each repository's finding clocks, keyed by repository id: the batched `clocks` for
        a scope. The folded-disposition narrows are `clocks`'s; callers filter with the view's
        own rules. The clocks read no locations, so each view's `locations` are empty — `all`
        and `clocks` fill them; a consumer that needs them reads those."""
        clocked: defaultdict[UUID, list[FindingClock]] = defaultdict(list)
        with self._uow as uow:
            for batch, facts in self._scope_batches(repository_ids, as_of):
                views_of = {
                    repository_id: [
                        view
                        for f in findings
                        if (view := self._views.view(facts, f, as_of, {})) is not None
                    ]
                    for repository_id, findings in batch
                }
                ids = [v.finding.id for views in views_of.values() for v in views if v.finding.id]
                filed: dict[UUID, datetime] = {}
                for ref in uow.finding_external_refs.list_for_findings(ids, JIRA) if ids else ():
                    at = ref.created_at
                    if at and (as_of is None or at <= as_of):
                        filed[ref.finding_id] = min(at, filed.get(ref.finding_id, at))
                for repository_id, views in views_of.items():
                    clocked[repository_id].extend(
                        self._clock(facts, v, as_of, filed) for v in views
                    )
        for found in clocked.values():
            found.sort(key=lambda clock: _newest_first(clock.view))
        return clocked

    def _clock(
        self,
        facts: FindingFacts,
        view: FindingView,
        as_of: datetime | None,
        filed: Mapping[UUID, datetime],
    ) -> FindingClock:
        finding_id = view.finding.id
        assert finding_id is not None
        reported = facts.reported_by(finding_id, as_of)
        decided = facts.decided_by(finding_id, as_of)
        resolving = [d.occurred_at for d in _standing(decided) if d.resolution == _RESOLVED]
        return FindingClock(
            view=view,
            reported_at=facts.at[reported[0].assessment_id] if reported else None,
            decided_at=min((d.occurred_at for d in decided), default=None),
            filed_at=filed.get(finding_id),
            resolved_at=max(resolving, default=None)
            if view.state() == FindingState.RESOLVED
            else None,
        )


_AUDIT = "report"
_SCANS = ("vuln-findings", "verification")
_REPLACED_BY_NEGATIVE = frozenset({"negative", "not_applicable", "not_assessed"})


def _paths(candidate: FindingCandidate) -> frozenset[str]:
    return frozenset(p for span in candidate.locations if (p := canon_path(span.path)))


def _before_claims(finding: Finding, chain: Sequence[ApprovedClaim], cut: datetime) -> Finding:
    """The finding as it read before its first claim, when every claim was accepted at or after
    `cut`; else as it is."""
    first = chain[0] if chain else None
    if first is None or (first.decision.created_at or cut) < cut:
        return finding
    base = first.base
    return finding.model_copy(
        update={
            "title": base.title,
            "fingerprint_algo": base.fingerprint_algo,
            "fingerprint": base.fingerprint,
        }
    )


def _newest_first(view: FindingView) -> tuple[float, str]:
    f = view.finding
    return _newest_first_key(f.created_at, f.id)  # type: ignore[arg-type]


def _cursor(view: FindingView) -> tuple[datetime, UUID]:
    f = view.finding
    assert f.created_at is not None and f.id is not None
    return f.created_at, f.id


_newest_first_key = newest_first_key


def _coverage(entry: dict[str, Any], labels: dict[str, UUID]) -> SurfaceCoverage:
    named = tuple(entry.get("finding_ids") or ())
    return SurfaceCoverage(
        status=entry["status"],
        labels=named,
        finding_ids=tuple(labels[n] for n in named if n in labels),
        notes=(entry["note"],) if entry.get("note") else (),
    )


def _merge(
    current: SurfaceCoverage | None,
    scan: SurfaceCoverage,
    labels: dict[str, UUID],
    views: dict[UUID | None, FindingView],
) -> SurfaceCoverage:
    if scan.status == "finding":
        if current is not None and current.status == "finding":
            return current.model_copy(
                update={
                    "labels": tuple(dict.fromkeys((*current.labels, *scan.labels))),
                    "finding_ids": tuple(dict.fromkeys((*current.finding_ids, *scan.finding_ids))),
                }
            )
        return scan
    if scan.status == "negative":
        if current is None or current.status in _REPLACED_BY_NEGATIVE:
            return scan
        still_open = any(n not in labels for n in current.labels) or any(
            views[i].is_open() for i in current.finding_ids if i in views
        )
        return current if still_open else scan
    return current or scan


_TICK = timedelta(microseconds=1)
_FACTS_BATCH = 1_000


def _repository_batches(
    by_repo: Mapping[UUID, Sequence[Finding]],
) -> list[list[tuple[UUID, list[Finding]]]]:
    """The scope's bounded batches of whole repositories: one facts load per batch (a
    whole scope's ids at once would exceed the bind limit), and a repository's findings
    whole in one batch, so its refs are read once and its rollup is complete when the
    batch folds. Every whole-scope read — the build's fleet load, a census fold, a
    window's memo deposit — rides this one batching."""
    batches: list[list[tuple[UUID, list[Finding]]]] = []
    batch: list[tuple[UUID, list[Finding]]] = []
    size = 0
    for repository_id, findings in by_repo.items():
        if batch and size + len(findings) > _FACTS_BATCH:
            batches.append(batch)
            batch, size = [], 0
        batch.append((repository_id, list(findings)))
        size += len(findings)
    if batch:
        batches.append(batch)
    return batches


def _keeps_all(view: FindingView) -> bool:
    return True


def _series(
    service: FindingService,
    facts: FindingFacts,
    findings: Sequence[Finding],
    keeps: Callable[[FindingView], bool],
    bucket: TimeBucket,
    as_of: datetime | None,
) -> list[FindingSeriesPoint]:
    first = {
        f.id: facts.at[seen[0].assessment_id]
        for f in findings
        if f.id and (seen := facts.reported_by(f.id, as_of))
    }
    if not first:
        return []
    replay = _Replay(service, facts, findings, keeps, first)
    end = as_of or max(_end_times(facts, findings))
    points = []
    window = bucket.window_of(min(first.values()))
    while window.start <= end:
        points.append(replay.point(window, min(window.end - _TICK, end)))
        window = bucket.window_of(window.end)
    return points


def _end_times(facts: FindingFacts, findings: Sequence[Finding]) -> list[datetime]:
    """When the findings' history ends: their reports' and decisions' assessments, and the
    decisions themselves."""
    out = [d.occurred_at for f in findings if f.id for d in facts.decisions.get(f.id, ())]
    for f in findings:
        if f.id is None:
            continue
        for occurrence in facts.reported.get(f.id, ()):
            out.append(facts.at[occurrence.assessment_id])
        for decision in facts.decisions.get(f.id, ()):
            if decision.assessment_id and (at := facts.at.get(decision.assessment_id)):
                out.append(at)
    return out


def _keys(
    view: FindingView, by: FindingDimension, facts: FindingFacts, as_of: datetime | None
) -> list[str | None]:
    """The groups a view counts in; origin is the assessor of the finding's first report."""
    d = view.disposition
    match by:
        case FindingDimension.SEVERITY:
            return [view.effective_severity]
        case FindingDimension.CWE:
            return [primary_cwe(FingerprintInput(cwes=view.cwes)) if view.cwes else None]
        case FindingDimension.CATEGORY:
            return [view.label(CATEGORY)]
        case FindingDimension.LABEL:
            return [f"{fl.taxonomy}:{fl.label}" for fl in view.labels] or [None]
        case FindingDimension.ORIGIN:
            seen = facts.reported_by(view.finding.id, as_of)  # type: ignore[arg-type]
            return [facts.assessors[seen[0].assessment_id] if seen else None]
        case FindingDimension.VALIDITY:
            return [d.validity if d else None]
        case FindingDimension.RESOLUTION:
            return [d.resolution if d else None]
        case FindingDimension.REPOSITORY:
            return [str(view.finding.repository_id)]
    raise ValidationError(f"no such finding dimension: {by}")


def _by_severity(counts: Counter[Severity | None]) -> dict[ScannerSeverity, int]:
    by_severity = {ScannerSeverity(s): counts[s] for s in Severity}
    if counts[None]:
        by_severity[ScannerSeverity.UNRATED] = counts[None]
    return by_severity


def finding_rollup(key: str | None, views: Sequence[FindingView]) -> FindingRollup:
    states = Counter(v.state() for v in views)
    not_affected = sum(v.is_not_affected() for v in views)
    opened = Counter(v.effective_severity for v in views if v.state() is FindingState.OPEN)
    return FindingRollup(
        key=key,
        findings=len(views),
        open=states[FindingState.OPEN],
        hardening=states[FindingState.HARDENING],
        accepted=states[FindingState.ACCEPTED],
        resolved=states[FindingState.RESOLVED],
        false_positives=states[FindingState.FALSE_POSITIVE] - not_affected,
        not_affected=not_affected,
        open_by_severity=_by_severity(opened),
    )


@dataclass
class _Replay:
    """The views at successive bucket ends: only a finding with a report or decision since the
    last bucket is re-folded, and the standing counts move with it."""

    service: FindingService
    facts: FindingFacts
    findings: Sequence[Finding]
    keeps: Callable[[FindingView], bool]
    first: Mapping[UUID, datetime]
    views: dict[UUID, FindingView] = field(default_factory=dict)
    standing: dict[UUID, tuple[FindingState, Severity | None, float | None]] = field(
        default_factory=dict
    )
    states: Counter[FindingState] = field(default_factory=Counter)
    opened: Counter[Severity | None] = field(default_factory=Counter)
    last: datetime | None = None

    def __post_init__(self) -> None:
        self._by_id = {f.id: f for f in self.findings if f.id is not None}
        facts = self.facts
        # only these findings' events: the facts may be shared with other repositories
        self._events = sorted(
            [
                (facts.at[o.assessment_id], o.finding_id)
                for f in self.findings
                if f.id
                for o in facts.reported.get(f.id, ())
            ]
            + [
                (d.occurred_at, d.finding_id)
                for f in self.findings
                if f.id
                for d in facts.decisions.get(f.id, ())
            ],
            key=lambda e: e[0],
        )
        self._next = 0

    def point(self, window: TimeWindow, cut: datetime) -> FindingSeriesPoint:
        since = self.last or window.start - _TICK
        new = resolved = false_positives = regressions = decisions = 0
        fixes: list[int] = []
        for finding_id in self._moved(cut):
            view = self.service._views.view(self.facts, self._by_id[finding_id], cut, {})
            if view is None:
                continue
            was = self.views.get(finding_id)
            self.views[finding_id] = view
            self._unstand(finding_id)
            if not self.keeps(view):
                continue
            state = view.state()
            self._stand(finding_id, view, state)
            moved = was is None or was.state() is not state
            new += self.first[finding_id] >= window.start
            decided = self.facts.decided_by(finding_id, cut)
            decisions += sum(d.occurred_at > since for d in decided)
            standing = _standing(decided)
            if state is FindingState.RESOLVED and moved:
                resolved += 1
                fixed = [d.occurred_at for d in standing if d.resolution == _RESOLVED]
                if fixed:
                    days = (_day(max(fixed)) - _day(self.first[finding_id])).days
                    fixes.append(max(days, 0))
            elif state is FindingState.FALSE_POSITIVE and moved and not view.is_not_affected():
                # a real issue judged not affected closes, but isn't a false positive
                false_positives += 1
            regressions += sum(d.occurred_at > since and d.reason == _REGRESSION for d in standing)
        self.last = cut
        return FindingSeriesPoint(
            bucket=window.start,
            open_by_severity=_by_severity(self.opened),
            new=new,
            resolved=resolved,
            accepted=self.states[FindingState.ACCEPTED],
            hardening=self.states[FindingState.HARDENING],
            false_positives=false_positives,
            regressions=regressions,
            decisions=decisions,
            mttr_days=round(sum(fixes) / len(fixes), 1) if fixes else None,
            risk_index=self._weight(FindingState.OPEN),
            accepted_risk_index=self._weight(FindingState.ACCEPTED),
        )

    def _weight(self, state: FindingState) -> float | None:
        weights = [w for s, _, w in self.standing.values() if s is state]
        return None if any(w is None for w in weights) else round(sum(weights), 1)  # type: ignore[arg-type]

    def _moved(self, cut: datetime) -> list[UUID]:
        """The findings with a report or decision up to `cut` not yet replayed, in event order."""
        start = self._next
        while self._next < len(self._events) and self._events[self._next][0] <= cut:
            self._next += 1
        return list(dict.fromkeys(fid for _, fid in self._events[start : self._next]))

    def _stand(self, finding_id: UUID, view: FindingView, state: FindingState) -> None:
        severity = view.effective_severity
        weight: float | None = 0.0
        if state is FindingState.OPEN:
            self.opened[severity] += 1
        if state in (FindingState.OPEN, FindingState.ACCEPTED):
            weight = self.service._rating.risk_weight(view.effective_cvss_score, severity)
        self.states[state] += 1
        self.standing[finding_id] = (state, severity, weight)

    def _unstand(self, finding_id: UUID) -> None:
        if (was := self.standing.pop(finding_id, None)) is not None:
            state, severity, _ = was
            self.states[state] -= 1
            if state is FindingState.OPEN:
                self.opened[severity] -= 1


_RESOLVED = DispositionResolution.RESOLVED
_REGRESSION = DecisionReason.REGRESSION


def _standing(decisions: Sequence[Decision]) -> list[Decision]:
    """The decisions no later restatement replaced."""
    replaced = {d.restates_id for d in decisions if d.restates_id}
    return [normalize_decision(d) for d in decisions if d.id not in replaced]


def _day(at: datetime) -> date:
    return at.astimezone(UTC).date()
