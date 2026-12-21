"""The finding state projection: the folded state stamped on each decision row.

`Disposition.fold` over the finding's decision history - the census's own
derivation - stamped at insert (`stamp`), read as the latest decision's
columns (`DecisionRepository.current_states`), backfilled (`backfill`) and
drift-checked (`check`) through the same fold. Never updated except the
backfill's fill of NULLs; reconcilable by replay (the parity test).
"""

from __future__ import annotations

import logging
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from typing import TYPE_CHECKING
from uuid import UUID

from traust_core.v1.models.cvss import CvssScore, FindingPackage
from traust_core.v1.models.findings import (
    Decision,
    DecisionDivergence,
    Disposition,
    DroppedMetric,
    Occurrence,
    finding_state,
    kind_of,
    refuse_new_level,
    refuse_scored_twice,
    statement_key,
)
from traust_core.v1.models.vocabulary import (
    DispositionAssurance,
    ReviewItemStatus,
    ReviewReason,
    Severity,
    Validity,
)
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.services.artifact_publishing import AssessmentLog
from traust_core.v1.services.findings import challenge as challenged
from traust_core.v1.services.findings.cvss import selection
from traust_core.v1.services.findings.facts import (
    census_packages,
    decision_lines,
    finding_packages,
)
from traust_core.v1.services.findings.rating import RatingPolicy, finding_cvss, rated_occurrence
from traust_core.v1.services.portfolio import Inventory

if TYPE_CHECKING:
    from traust_core.v1.services.exposure import AdvisoryCvssReader

# Bumped when the fold policy changes; the rebuild re-stamps.
POLICY_VERSION = "2026-12-21.1"

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Folded:
    state: str
    severity: Severity | None
    decided: bool
    proven: bool
    unverified: bool
    validity: Validity | None
    cvss_score: Decimal | None
    # D16: the admitted challenged vector (as re-applied) and whether it applies, awaits a
    # countersign or a Base; whether a pre-D16 level an administrator cleared still holds
    challenge_vector: str | None = None
    challenge_status: str | None = None
    cleared_in_force: bool = False

    @property
    def challenge_applied(self) -> bool:
        return self.challenge_status == challenged.APPLIED

    def onto_finding(self, uow: TraustUnitOfWork, finding_id: UUID) -> None:
        """The finding's current answer: what dashboards read, stamped from this fold."""
        severity = self.severity.value if self.severity is not None else None
        uow.findings.stamp_current(
            finding_id, self.state, severity, self.decided, self.validity, self.cvss_score
        )

    def onto(self, draft: Decision) -> Decision:
        return draft.model_copy(
            update={
                "folded_state": self.state,
                "folded_severity": self.severity.value if self.severity is not None else None,
                "folded_decided": self.decided,
                "folded_proven": self.proven,
                "folded_unverified": self.unverified,
                "folded_policy_version": POLICY_VERSION,
            }
        )


def fold(
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    finding_id: UUID,
    kind: str | None,
    decisions: Sequence[Decision],
    cvss: AdvisoryCvssReader | None = None,
    advisory_id: UUID | None = None,
    packages: Mapping[UUID, FindingPackage] | None = None,
) -> Folded:
    """The census's derivation, unchanged; severity as the views compute it - the latest
    report under the advisory's selected authority score (CVSS plan D2, D3)."""
    judged = [
        d
        for d in decisions
        if d.validity is not None
        or d.severity is not None
        or d.resolution is not None
        or d.challenged_cvss_vector is not None
    ]
    disposition: Disposition | None = None
    if judged:
        lines: dict[UUID, bool] = {}
        if any(d.assessment_id is not None or d.repository_ref_id is not None for d in judged):
            repository_id = uow.findings.get(finding_id).repository_id
            refs = Inventory(uow).census_refs_of([repository_id])
            log = AssessmentLog(uow)
            assessments = {d.assessment_id for d in judged if d.assessment_id is not None}
            rows = {row.id: row for row in log.census_by_ids(assessments)} if assessments else {}
            baselines = {
                row.id: row
                for row in log.census_by_ids(
                    {
                        a.baseline_assessment_id
                        for a in rows.values()
                        if a.baseline_assessment_id is not None
                    }
                )
            }
            lines = decision_lines(judged, rows, baselines, refs)
        disposition = Disposition.fold(finding_id, judged, lines)
    occurrence = _latest_report(uow, uow.occurrences.list_for_finding(finding_id))
    authority = (
        cvss.read(uow, {advisory_id}).scores.get(advisory_id, ())
        if cvss is not None and advisory_id is not None
        else ()
    )
    picked = selection(
        authority,
        occurrence.cvss_vector if occurrence is not None else None,
        occurrence.cvss_score if occurrence is not None else None,
        reported=occurrence is not None,
        document=f"occurrence:{occurrence.id}" if occurrence is not None else "",
        package=_package(uow, cvss, finding_id, packages) if _scoped(authority) else None,
    )
    advisory = advisory_id is not None
    label = rating.severity_label(occurrence, disposition, picked.chosen, advisory=advisory)
    challenge = rating.challenge_state(occurrence, disposition, picked.chosen, advisory=advisory)
    stated = finding_cvss(occurrence, label, picked, challenge)
    return Folded(
        state=finding_state(kind_of(kind, tuple(d.validity for d in decisions)), disposition),
        severity=label.severity,
        decided=disposition is not None,
        proven=disposition is not None
        and disposition.assurance == DispositionAssurance.EXECUTION_PROVEN,
        unverified=disposition is None or disposition.assurance == DispositionAssurance.CLAIMED,
        validity=disposition.validity if disposition is not None else None,
        cvss_score=stated.effective_score if stated is not None else None,
        challenge_vector=disposition.challenge.vector
        if disposition is not None and disposition.challenge is not None
        else None,
        challenge_status=challenge.status if challenge is not None else None,
        cleared_in_force=rating.cleared_in_force(occurrence, disposition, picked.chosen),
    )


def published(
    uow: TraustUnitOfWork,
    finding_id: UUID,
    advisory_id: UUID | None,
    cvss: AdvisoryCvssReader | None = None,
) -> tuple[Occurrence | None, CvssScore | None]:
    """The finding's latest report and its selected statement: what a challenged vector
    challenges (the authority's published vector, else the finding's own)."""
    occurrence = _latest_report(uow, uow.occurrences.list_for_finding(finding_id))
    authority = (
        cvss.read(uow, {advisory_id}).scores.get(advisory_id, ())
        if cvss is not None and advisory_id is not None
        else ()
    )
    picked = selection(
        authority,
        occurrence.cvss_vector if occurrence is not None else None,
        occurrence.cvss_score if occurrence is not None else None,
        reported=occurrence is not None,
        document=f"occurrence:{occurrence.id}" if occurrence is not None else "",
        package=_package(uow, cvss, finding_id) if _scoped(authority) else None,
    )
    return occurrence, picked.chosen


def _scoped(authority: Sequence[CvssScore]) -> bool:
    """Whether any statement is a vendor's product-scoped one, the only kind a package selects."""
    return any(s.product_scope is not None for s in authority)


def _package(
    uow: TraustUnitOfWork,
    cvss: AdvisoryCvssReader | None,
    finding_id: UUID,
    packages: Mapping[UUID, FindingPackage] | None = None,
) -> FindingPackage | None:
    """The finding's package: from the batch's one read when the caller has it, else its own."""
    if packages is not None:
        return packages.get(finding_id)
    return finding_packages(uow, cvss, [uow.findings.get(finding_id)]).get(finding_id)


def _same_commit(uow: TraustUnitOfWork, proposal: Decision, occurrence: Occurrence | None) -> bool:
    """The proposal was made on the commit the finding is reported at now."""
    if occurrence is None:
        return True
    log = AssessmentLog(uow)
    made = proposal.repository_ref_id
    if made is None and proposal.assessment_id is not None:
        made = log.get(proposal.assessment_id).repository_ref_id
    return made is None or made == log.get(occurrence.assessment_id).repository_ref_id


def _latest_report(uow: TraustUnitOfWork, occurrences: Sequence[Occurrence]) -> Occurrence | None:
    # the views' report order (the reporting assessment's time, then the occurrence's own),
    # rated as the views rate (`rated_occurrence`)
    if not occurrences:
        return None
    when = {
        a.id: a.occurred_at
        for a in AssessmentLog(uow).list_by_ids({o.assessment_id for o in occurrences})
    }
    ordered = sorted(occurrences, key=lambda o: (when[o.assessment_id], o.created_at, str(o.id)))
    return rated_occurrence(ordered)


def stamp(
    draft: Decision,
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    *,
    history: Sequence[Decision] | None = None,
    cvss: AdvisoryCvssReader | None = None,
) -> Decision:
    """The single owner of the stored state: the draft and its finding stamped from one fold,
    in one transaction."""
    refuse_scored_twice(draft)
    history = uow.decisions.list_for_finding(draft.finding_id) if history is None else history
    finding = uow.findings.get(draft.finding_id)
    folded = fold(
        uow, rating, draft.finding_id, finding.kind, [*history, draft], cvss, finding.advisory_id
    )
    folded.onto_finding(uow, draft.finding_id)
    return folded.onto(draft)


def record(
    draft: Decision,
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    *,
    history: Sequence[Decision] | None = None,
    cvss: AdvisoryCvssReader | None = None,
) -> Decision:
    """Stamp and append one decision, then settle the finding's pre-D16 level reviews it
    settles: every decision write's one path, so none records a severity level (D16)."""
    history = uow.decisions.list_for_finding(draft.finding_id) if history is None else history
    refuse_new_level(draft, history)
    saved = uow.decisions.add_statement(stamp(draft, uow, rating, history=history, cvss=cvss))
    settle_reviews(uow, rating, saved.finding_id, saved.id, cvss)
    return saved


def settle_reviews(
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    finding_id: UUID,
    by: UUID | None,
    cvss: AdvisoryCvssReader | None = None,
) -> None:
    """Each pending `severity_without_evidence` review follows its decision's restatements (a
    restatement for another field carries the level, and the review, to the new row) and is
    settled once the level's replacement applies (D16, third round): an applied challenged
    vector (a machine lane's or an administrator's override), or a clear that lowers nothing or
    was countersigned. `by`: the decision whose write settled it (accepted, linked); none for a
    refold after a report (closed, unreviewed)."""
    reason = ReviewReason.SEVERITY_WITHOUT_EVIDENCE
    items = [
        item
        for item in uow.review_items.list_for_finding(finding_id)
        if item.reason == reason and item.status == ReviewItemStatus.PENDING
    ]
    if not items:
        return
    decisions = uow.decisions.list_for_finding(finding_id)
    restating = {d.restates_id: d for d in decisions if d.restates_id is not None}
    by_id = {d.id: d for d in decisions}
    finding = uow.findings.get(finding_id)
    folded = fold(uow, rating, finding_id, finding.kind, decisions, cvss, finding.advisory_id)
    for item in items:
        held = by_id[item.decision_id]
        while held.id in restating:
            held = restating[held.id]
        cleared = held.severity is None and held.challenged_cvss_vector is None
        settled = folded.challenge_applied or (cleared and not folded.cleared_in_force)
        update: dict[str, object] = {"decision_id": held.id}
        if settled:
            update |= (
                {"status": ReviewItemStatus.ACCEPTED, "resolved_by_decision_id": by}
                if by is not None
                else {"status": ReviewItemStatus.CLOSED_UNREVIEWED}
            )
        if held.id != item.decision_id or settled:
            uow.review_items.update(item.model_copy(update=update))


def restamp(
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    finding_id: UUID,
    cvss: AdvisoryCvssReader | None = None,
) -> Decision | None:
    """Refold one finding and stamp its current answer: after an occurrence, so the
    effective severity follows the most recent report (Q8) under the standing judgment.
    Returns the D18 re-application it recorded, if any, for the caller to append to the
    ledger once its transaction commits."""
    finding = uow.findings.get(finding_id)
    if (reapplied := reapply(uow, rating, finding_id, cvss)) is not None:
        return reapplied  # the re-application's own stamp is the finding's current answer
    decisions = uow.decisions.list_for_finding(finding_id)
    folded = fold(uow, rating, finding_id, finding.kind, decisions, cvss, finding.advisory_id)
    folded.onto_finding(uow, finding_id)
    settle_reviews(uow, rating, finding_id, None, cvss)
    return None


_AFTER = timedelta(milliseconds=1)


def reapply(
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    finding_id: UUID,
    cvss: AdvisoryCvssReader | None = None,
) -> Decision | None:
    """Record the re-application of the finding's admitted Environmental vector on a changed
    published Base vector (D18), always rebuilt from the original admitted proposal: its cited
    environmental metrics on the current Base, each dropped when its evidence no longer binds
    (the finding is reported on another commit than the proposal's) or the new version lacks
    it. With the published Base unchanged the proposal stays in force as admitted, on any
    commit (owner, 2026-12-03, option A). Recorded only when that differs from the vector in
    force, as a decision on the commit the finding is now reported at, at the proposal's grade;
    D17 is re-checked when it's read. Nothing is notified: the record is the trail."""
    finding = uow.findings.get(finding_id)
    decisions = uow.decisions.list_for_finding(finding_id)
    vectors = [d for d in decisions if d.challenged_cvss_vector is not None]
    if not vectors or finding.advisory_id is None:
        return None
    challenge = Disposition.fold(finding_id, vectors).challenge
    proposal = challenged.admitting(vectors)
    occurrence, chosen = published(uow, finding_id, finding.advisory_id, cvss)
    # the published Base: the authority's, else the report's own copy (as reads resolve it)
    base = challenged.published_base(
        chosen, occurrence.cvss_vector if occurrence is not None else None
    )
    if challenge is None or proposal is None or base is None:
        return None
    original = proposal.challenged_cvss_vector
    assert original is not None
    structural: list[DroppedMetric] = []
    unbound: list[DroppedMetric] = []
    if challenged.same_base(original, base):
        vector = original  # the Base it was admitted over: in force as admitted
    else:
        bound = _same_commit(uow, proposal, occurrence)
        vector, structural, unbound = challenged.reapplied(original, base, bound=bound)
    if vector == challenge.vector:
        return None
    reported = AssessmentLog(uow).get(occurrence.assessment_id) if occurrence is not None else None
    seen = reported.repository_ref_id if reported is not None else None
    # as of the report that triggered it, never the wall clock: a proposal recorded later for
    # an earlier run still orders by its own time against this one
    at = max(proposal.occurred_at, reported.occurred_at) if reported else proposal.occurred_at
    in_force = next((d for d in decisions if d.id == challenge.decision_id), None)
    # it replaces the vector in force, so it falls after it at the store's resolution (ms)
    if in_force is not None and at < in_force.occurred_at + _AFTER:
        at = in_force.occurred_at + _AFTER
    draft = Decision(
        finding_id=finding_id,
        repository_ref_id=seen,
        artifact_id=proposal.artifact_id,
        evidence_grade=proposal.evidence_grade,
        actor=challenged.REAPPLIER,
        challenged_cvss_vector=vector,
        rationale=(
            f"re-applied {original} on the published Base vector {base}"
            + (
                f"; dropped {', '.join(d.metric for d in [*structural, *unbound])}"
                if structural or unbound
                else ""
            )
        ),
        occurred_at=at,
        statement_key="pending",
    )
    draft = draft.model_copy(update={"statement_key": statement_key(draft)})
    if any(d.statement_key == draft.statement_key for d in decisions):
        return None
    # a concurrent restamp's twin returns its row
    saved = record(draft, uow, rating, history=decisions, cvss=cvss)
    assert saved.id is not None
    held = {d.metric for d in uow.decision_divergences.list_for_decisions({saved.id})}
    for dropped in [*structural, *unbound]:
        if dropped.metric not in held:
            uow.decision_divergences.add(
                DecisionDivergence(
                    decision_id=saved.id, metric=dropped.metric, reason=dropped.reason
                )
            )
    log.info("finding %s: challenged vector re-applied on a new Base vector", finding_id)
    return saved


def restamp_all(
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    repository_ids: Collection[UUID],
    cvss: AdvisoryCvssReader | None = None,
) -> int:
    """Stamp every finding's current answer from the fold: data channels 0002-0004's
    one-time upgrade path - remove with those entries once every store has applied them."""
    stamped = 0
    rows = uow.findings.census_for_repositories(repository_ids)
    packages = census_packages(uow, cvss, rows)
    for finding_id, _repository_id, kind, _title, _created, advisory_id, *_ in rows:
        decisions = uow.decisions.list_for_finding(finding_id)
        folded = fold(uow, rating, finding_id, kind, decisions, cvss, advisory_id, packages)
        folded.onto_finding(uow, finding_id)
        stamped += 1
    return stamped


@dataclass(frozen=True, slots=True)
class Backfill:
    stamped: int = 0
    absent: int = 0


def _latest(decisions: Sequence[Decision]) -> Decision:
    """The row `current_states` reads: latest by insertion, not occurred_at."""
    return max(decisions, key=lambda d: (d.created_at, d.id or UUID(int=0)))


def backfill(
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    repository_ids: Collection[UUID],
    cvss: AdvisoryCvssReader | None = None,
) -> Backfill:
    """Fold once per finding, stamp its latest decision row (filling NULLs).

    One-time upgrade path: exists only for decisions written before the
    projection. Once every environment is stamped, remove this (and
    DecisionRepository.stamp_latest, and the trigger carve-out it rides -
    a later migration restores the absolute append-only guard). check()
    stays: it is the drift detector, not the upgrade.
    """
    stamped = absent = 0
    rows = uow.findings.census_for_repositories(repository_ids)
    packages = census_packages(uow, cvss, rows)
    for finding_id, _repository_id, kind, _title, _created, advisory_id, *_ in rows:
        decisions = uow.decisions.list_for_finding(finding_id)
        if not decisions:
            absent += 1
            continue
        folded = fold(uow, rating, finding_id, kind, decisions, cvss, advisory_id, packages)
        uow.decisions.stamp_latest(
            _latest(decisions).id,
            {
                "folded_state": folded.state,
                "folded_severity": (folded.severity.value if folded.severity is not None else None),
                "folded_decided": folded.decided,
                "folded_proven": folded.proven,
                "folded_unverified": folded.unverified,
                "folded_policy_version": POLICY_VERSION,
            },
        )
        stamped += 1
    log.info(
        "state projection backfill stamped=%d absent=%d",
        stamped,
        absent,
        extra={"operation": "state.backfill", "outcome": "stamped", "count": stamped},
    )
    return Backfill(stamped, absent)


@dataclass(frozen=True, slots=True)
class Drift:
    matched: int = 0
    drifted: int = 0
    unstamped: int = 0
    drifted_findings: tuple[UUID, ...] = ()

    def healthy(self) -> bool:
        return self.drifted == 0


def check(
    uow: TraustUnitOfWork,
    rating: RatingPolicy,
    repository_ids: Collection[UUID],
    *,
    report_limit: int = 20,
    cvss: AdvisoryCvssReader | None = None,
) -> Drift:
    """Re-derive without writing: the drift detector."""
    matched = drifted = unstamped = 0
    drifted_ids: list[UUID] = []
    rows = uow.findings.census_for_repositories(repository_ids)
    packages = census_packages(uow, cvss, rows)
    for finding_id, _r, kind, _t, _c, advisory_id, *_ in rows:
        decisions = uow.decisions.list_for_finding(finding_id)
        if not decisions:
            continue
        folded = fold(uow, rating, finding_id, kind, decisions, cvss, advisory_id, packages)
        latest = _latest(decisions)
        if latest.folded_state is None:
            unstamped += 1
        elif (
            latest.folded_state == folded.state
            and latest.folded_severity
            == (folded.severity.value if folded.severity is not None else None)
            and latest.folded_decided == folded.decided
            and latest.folded_proven == folded.proven
            and latest.folded_unverified == folded.unverified
        ):
            matched += 1
        else:
            drifted += 1
            if len(drifted_ids) < report_limit:
                drifted_ids.append(finding_id)
    result = Drift(matched, drifted, unstamped, tuple(drifted_ids))
    log.info(
        "state projection check matched=%d drifted=%d unstamped=%d",
        matched,
        drifted,
        unstamped,
        extra={
            "operation": "state.check",
            "outcome": "healthy" if result.healthy() else "drifted",
            "count": drifted,
        },
    )
    return result
