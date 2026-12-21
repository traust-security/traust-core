from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from traust_core.v1.models.assessment import Assessment
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.cvss import CvssScore, FindingPackage
from traust_core.v1.models.findings import (
    CensusFinding,
    Decision,
    DecisionDivergence,
    Disposition,
    DroppedMetric,
    Finding,
    FindingLabel,
    Occurrence,
)
from traust_core.v1.models.inventory import RepositoryRef, default_line, ref_line
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectStore
from traust_core.v1.services.artifact_publishing import AssessmentLog
from traust_core.v1.services.findings import challenge as challenged
from traust_core.v1.services.findings.claims import ApprovedClaim, approved_claims_for
from traust_core.v1.services.portfolio import Inventory

if TYPE_CHECKING:
    from traust_core.v1.services.exposure import AdvisoryCvssReader


def finding_packages(
    uow: TraustUnitOfWork, cvss: AdvisoryCvssReader | None, findings: Sequence[Finding]
) -> dict[UUID, FindingPackage]:
    """The package each finding is filed against, by finding id, which a vendor's scope in
    `cvss`'s build matches; a finding filed against none, or read with no build, is absent."""
    if cvss is None:
        return {}
    return cvss.packages.filed(
        uow, {f.id: (f.package_id, f.distribution) for f in findings if f.id and f.package_id}
    )


def census_packages(
    uow: TraustUnitOfWork, cvss: AdvisoryCvssReader | None, findings: Sequence[CensusFinding]
) -> dict[UUID, FindingPackage]:
    """Each advisory finding's package, from its census columns, with one read for the batch."""
    if cvss is None:
        return {}
    return cvss.packages.filed(
        uow, {row[0]: (row[6], row[7]) for row in findings if row[5] is not None and row[6]}
    )


@dataclass(frozen=True, slots=True)
class FindingFacts:
    """What a set of findings' views fold from, loaded with one query per table."""

    decisions: Mapping[UUID, Sequence[Decision]]
    reported: Mapping[UUID, Sequence[Occurrence]]
    at: Mapping[UUID, datetime]
    assessors: Mapping[UUID, str]
    cwes: Mapping[UUID, Sequence[str]]
    labels: Mapping[UUID, Sequence[FindingLabel]]
    assessments: Mapping[UUID, Assessment]
    lines: Mapping[UUID | None, bool]
    claims: Mapping[UUID, Sequence[ApprovedClaim]] = field(default_factory=dict)
    # every authority's scores by the advisory a finding names: today's, whatever `until` is
    authority: Mapping[UUID, Sequence[CvssScore]] = field(default_factory=dict)
    # what re-applications (D18) dropped, each prior value read from the admitting vector
    dropped: Mapping[UUID, Sequence[DroppedMetric]] = field(default_factory=dict)
    # the package each advisory finding is filed against, which a vendor's scope matches (D2)
    packages: Mapping[UUID, FindingPackage] = field(default_factory=dict)
    # rows written at or after it are left out, the locations a view reads included
    recorded_before: datetime | None = None

    @classmethod
    def load(
        cls,
        uow: TraustUnitOfWork,
        findings: Sequence[Finding],
        until: datetime | None,
        repository_ref_id: UUID | None = None,
        *,
        read_budget: RecordBudget | None = None,
        objects: ObjectStore | None = None,
        census: bool = False,
        cvss: AdvisoryCvssReader | None = None,
        recorded_before: datetime | None = None,
    ) -> FindingFacts:
        """Decisions made after `until` are left out; every occurrence is kept. A census
        load leaves the cwes unread — counting views never read them. `recorded_before` keeps
        only the rows written before that instant, as the store held them then."""

        def kept(created_at: datetime | None) -> bool:
            return recorded_before is None or (created_at or recorded_before) < recorded_before

        ids = [f.id for f in findings if f.id is not None]
        decisions: defaultdict[UUID, list[Decision]] = defaultdict(list)
        for d in uow.decisions.list_for_findings(ids, until=until, read_budget=read_budget):
            if kept(d.created_at):
                decisions[d.finding_id].append(d)
        # A claim correction rewrote the finding row, so the claim chain is needed even when
        # its acceptance falls after `until` (the view then restores the pre-claim base).
        # The id set is one narrow distinct query, not the unbounded decision history.
        corrected = set(uow.decisions.list_finding_ids_with_claims()) & set(ids)
        occurrences = [
            o
            for o in uow.occurrences.list_for_findings(ids, read_budget=read_budget)
            if kept(o.created_at)
        ]
        assessments = AssessmentLog(uow).list_by_ids(
            {o.assessment_id for o in occurrences}
            | {d.assessment_id for ds in decisions.values() for d in ds if d.assessment_id},
            read_budget=read_budget,
        )
        at = {a.id: a.occurred_at for a in assessments if a.id}
        reported: defaultdict[UUID, list[Occurrence]] = defaultdict(list)
        for o in sorted(occurrences, key=lambda o: at[o.assessment_id]):
            reported[o.finding_id].append(o)
        cwes: defaultdict[UUID, list[str]] = defaultdict(list)
        if not census:
            links = [
                fc
                for fc in (
                    uow.finding_cwes.list_for_findings(ids, read_budget=read_budget) if ids else []
                )
                if kept(fc.created_at)
            ]
            names = {
                c.id: c.identifier
                for c in uow.cwes.list_by_ids({fc.cwe_id for fc in links}, read_budget=read_budget)
            }
            for fc in links:
                cwes[fc.finding_id].append(names[fc.cwe_id])
        labels: defaultdict[UUID, list[FindingLabel]] = defaultdict(list)
        for fl in uow.finding_labels.list_for_findings(ids, read_budget=read_budget) if ids else ():
            labels[fl.finding_id].append(fl)
        reapplications = {
            d.id: d
            for ds in decisions.values()
            for d in ds
            if d.id and d.challenged_cvss_vector and d.actor == challenged.REAPPLIER
        }
        rows: defaultdict[UUID, list[DecisionDivergence]] = defaultdict(list)
        for row in uow.decision_divergences.list_for_decisions(
            reapplications, read_budget=read_budget
        ):
            assert row.decision_id is not None
            rows[row.decision_id].append(row)
        dropped = {
            decision_id: challenged.diverged(
                reapplications[decision_id],
                decisions[reapplications[decision_id].finding_id],
                found,
            )
            for decision_id, found in rows.items()
        }
        return cls(
            lines=decision_lines(
                [d for ds in decisions.values() for d in ds],
                {a.id: a for a in assessments if a.id},
                {
                    b.id: b
                    for b in AssessmentLog(uow).list_by_ids(
                        {a.baseline_assessment_id for a in assessments if a.baseline_assessment_id},
                        read_budget=read_budget,
                    )
                },
                Inventory(uow).list_refs_of(
                    {f.repository_id for f in findings}, read_budget=read_budget
                ),
                repository_ref_id,
            ),
            decisions=decisions,
            reported=reported,
            at=at,
            assessors={a.id: a.assessor for a in assessments if a.id},
            cwes=cwes,
            labels=labels,
            assessments={a.id: a for a in assessments if a.id is not None},
            claims=(
                approved_claims_for(uow, objects, claimed)
                if objects is not None and (claimed := [f for f in findings if f.id in corrected])
                else {}
            ),
            authority=(
                cvss.read(uow, {f.advisory_id for f in findings if f.advisory_id}).scores
                if cvss is not None
                else {}
            ),
            dropped=dropped,
            packages=finding_packages(
                uow, cvss, [f for f in findings if f.advisory_id is not None]
            ),
            recorded_before=recorded_before,
        )

    def dropped_metrics(self, disposition: Disposition | None) -> Sequence[DroppedMetric]:
        """What the re-application holding the finding's challenged vector dropped (D18)."""
        challenge = disposition.challenge if disposition is not None else None
        if challenge is None or challenge.decision_id is None:
            return ()
        return self.dropped.get(challenge.decision_id, ())

    def reported_by(self, finding_id: UUID, as_of: datetime | None) -> list[Occurrence]:
        """The finding's occurrences in assessment order, those assessed after `as_of` left out."""
        return [
            o
            for o in self.reported.get(finding_id, ())
            if as_of is None or self.at[o.assessment_id] <= as_of
        ]

    def off_line(self, finding_id: UUID, line: Collection[UUID]) -> bool:
        """Reported, but never on `line`'s refs: a branch re-audit's finding only."""
        seen = self.reported.get(finding_id, ())
        return bool(seen) and all(
            self.assessments[o.assessment_id].repository_ref_id not in line for o in seen
        )

    def decided_by(self, finding_id: UUID, as_of: datetime | None) -> list[Decision]:
        return [
            d for d in self.decisions.get(finding_id, ()) if as_of is None or d.occurred_at <= as_of
        ]

    def disposition(self, finding_id: UUID, as_of: datetime | None) -> Disposition | None:
        said = [
            decision
            for decision in self.decided_by(finding_id, as_of)
            if any(
                getattr(decision, field) is not None
                for field in ("validity", "severity", "resolution", "challenged_cvss_vector")
            )
        ]
        return Disposition.fold(finding_id, said, self.lines) if said else None


def decision_lines(
    decisions: Sequence[Decision],
    assessments: Mapping[UUID, Assessment],
    baselines: Mapping[UUID, Assessment],
    refs: Sequence[RepositoryRef],
    repository_ref_id: UUID | None = None,
) -> dict[UUID | None, bool]:
    """Assessments are ref-bound; unscoped human statements remain line-free.
    Without an observed default branch, default-line reads cannot split a repository's refs.
    The one unsaved decision a stamp folds keys its line by None."""
    if repository_ref_id is None:
        observed = {r.repository_id for r in refs if r.is_default}
        refs = [r for r in refs if r.repository_id in observed]
        on = default_line(refs)
    else:
        target = next(r for r in refs if r.id == repository_ref_id)
        on = ref_line(target, refs)
    named = {r.id for r in refs if r.name is not None}
    recorded = {r.id for r in refs}
    lines: dict[UUID, bool] = {}
    for d in decisions:
        judged = assessments[d.assessment_id] if d.assessment_id else None
        if judged is not None and judged.baseline_assessment_id is not None:
            judged = baselines[judged.baseline_assessment_id]
        ref = judged.repository_ref_id if judged is not None else d.repository_ref_id
        qualifies = ref is not None and (
            ref in on or ref in named or (judged is not None and ref in recorded)
        )
        if qualifies:
            lines[d.id] = ref in on
    return lines
