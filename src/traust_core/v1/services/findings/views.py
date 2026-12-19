from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from traust_core.v1.errors import IntegrityError, NotFoundError
from traust_core.v1.models.analysis_results import RENDERED_VIEWS
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.findings import (
    Finding,
    FindingExternalRef,
    FindingLabel,
    FindingView,
    Location,
    ReviewItem,
    ReviewItemCase,
    normalize_decision,
    normalize_finding,
)
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectStore
from traust_core.v1.services.artifact_publishing import AssessmentLog
from traust_core.v1.services.findings.claims import claim_fold
from traust_core.v1.services.findings.cvss import selection
from traust_core.v1.services.findings.facts import FindingFacts
from traust_core.v1.services.findings.rating import RatingPolicy, finding_cvss, rated_occurrence

if TYPE_CHECKING:
    from traust_core.v1.services.exposure import AdvisoryCvssReader


class FindingViewQuery:
    """Batched finding context and normalized history, within the caller's transaction."""

    def __init__(
        self,
        rating: RatingPolicy,
        objects: ObjectStore | None = None,
        cvss: AdvisoryCvssReader | None = None,
    ) -> None:
        self._rating = rating
        self._objects = objects
        self.cvss = cvss  # every facts load a view folds from reads the authority scores

    def views(
        self,
        uow: TraustUnitOfWork,
        findings: Sequence[Finding],
        as_of: datetime | None = None,
        *,
        facts: FindingFacts | None = None,
        read_budget: RecordBudget | None = None,
        census: bool = False,
        recorded_before: datetime | None = None,
    ) -> list[FindingView]:
        facts = (
            facts
            if facts is not None
            else FindingFacts.load(
                uow,
                findings,
                until=as_of,
                read_budget=read_budget,
                objects=self._objects,
                census=census,
                cvss=self.cvss,
                recorded_before=recorded_before,
            )
        )
        return self._views(uow, findings, as_of, facts, read_budget=read_budget, census=census)

    def _views(
        self,
        uow: TraustUnitOfWork,
        findings: Sequence[Finding],
        as_of: datetime | None,
        facts: FindingFacts,
        *,
        read_budget: RecordBudget | None = None,
        census: bool = False,
    ) -> list[FindingView]:
        places: Mapping[UUID, Sequence[Location]] = {}
        if not census:
            # a census counts: the locations a tally never reads stay unread
            reported = {
                finding.id: seen
                for finding in findings
                if finding.id and (seen := facts.reported_by(finding.id, as_of)) and seen[-1].id
            }
            held: defaultdict[UUID, list[Location]] = defaultdict(list)
            cut = facts.recorded_before

            def read(ids: list[UUID]) -> None:
                for location in (
                    uow.locations.list_for_occurrences(ids, read_budget=read_budget) if ids else ()
                ):
                    if cut is None or (location.created_at or cut) < cut:
                        held[location.occurrence_id].append(location)

            read([seen[-1].id for seen in reported.values() if seen[-1].id])
            # a latest occurrence with no places (an impact analysis's): one ids-only read finds
            # which earlier occurrences have places, then only the newest of them per finding
            # is read, so neither the queries nor the rows grow with the history
            unplaced = [seen for seen in reported.values() if seen[-1].id not in held]
            earlier = [o.id for seen in unplaced for o in seen[:-1] if o.id]
            if cut is not None:  # any of them may hold places only since the cut
                read(earlier)
            else:
                placed = uow.locations.located(earlier) if earlier else set()
                read(
                    [
                        newest
                        for seen in unplaced
                        if (
                            newest := next(
                                (o.id for o in reversed(seen[:-1]) if o.id in placed), None
                            )
                        )
                    ]
                )
            places = held
        return [
            view
            for finding in findings
            if (view := self.view(facts, finding, as_of, places)) is not None
        ]

    def review_cases(
        self, uow: TraustUnitOfWork, items: Sequence[ReviewItem]
    ) -> list[ReviewItemCase]:
        if not items:
            return []
        findings = uow.findings.list_by_ids({item.finding_id for item in items})
        facts = FindingFacts.load(uow, findings, until=None, objects=self._objects, cvss=self.cvss)
        by_id = {view.finding.id: view for view in self._views(uow, findings, None, facts)}
        histories = {
            finding_id: tuple(normalize_decision(row) for row in rows)
            for finding_id, rows in facts.decisions.items()
        }
        leads: defaultdict[UUID, list[FindingExternalRef]] = defaultdict(list)
        for lead in uow.finding_external_refs.list_for_findings(
            {item.finding_id for item in items}
        ):
            leads[lead.finding_id].append(lead)
        log = AssessmentLog(uow)
        assessment_ids = {
            finding_id: {
                occurrence.assessment_id for occurrence in facts.reported.get(finding_id, ())
            }
            | {decision.assessment_id for decision in rows if decision.assessment_id}
            for finding_id, rows in (
                (finding.id, facts.decisions.get(finding.id, ())) for finding in findings
            )
        }
        evidence: defaultdict[UUID, set[UUID]] = defaultdict(set)
        for finding in findings:
            assert finding.id is not None
            evidence[finding.id].update(
                decision.artifact_id
                for decision in facts.decisions.get(finding.id, ())
                if decision.artifact_id is not None
            )
            for lead in leads[finding.id]:
                if lead.system != "traust.validation":
                    continue
                prefix, separator, target = lead.ref.partition("#finding=")
                try:
                    if (
                        separator != "#finding="
                        or target != str(finding.id)
                        or not prefix.startswith("traust:artifact:")
                    ):
                        raise ValueError("not a validation artifact reference")
                    artifact_id = UUID(prefix.removeprefix("traust:artifact:"))
                except ValueError as error:
                    raise IntegrityError(f"validation reference {lead.id} is invalid") from error
                evidence[finding.id].add(artifact_id)
        artifact_ids = set().union(*evidence.values())
        held = {artifact.id: artifact for artifact in log.list_artifacts_by_ids(artifact_ids)}
        if missing := artifact_ids - held.keys():
            raise NotFoundError(f"review evidence artifacts not found: {sorted(missing, key=str)}")
        for finding_id, ids in evidence.items():
            for artifact_id in ids:
                if (assessment_id := held[artifact_id].assessment_id) is not None:
                    assessment_ids[finding_id].add(assessment_id)
        requested = set().union(*assessment_ids.values())
        assessments = [
            facts.assessments[assessment_id]
            for assessment_id in requested
            if assessment_id in facts.assessments
        ]
        if missing := requested - facts.assessments.keys():
            assessments.extend(log.list_by_ids(missing))
        documents: defaultdict[UUID, set[UUID]] = defaultdict(set)
        for assessment, artifact in log.documents(assessments, None):
            assert assessment.id is not None and artifact.id is not None
            if artifact.kind not in RENDERED_VIEWS:
                documents[assessment.id].add(artifact.id)
        for finding_id, ids in assessment_ids.items():
            for assessment_id in ids:
                evidence[finding_id].update(documents[assessment_id])
        return [
            ReviewItemCase(
                review_item=item,
                finding=by_id[item.finding_id],
                history=histories.get(item.finding_id, ()),
                external_refs=tuple(leads[item.finding_id]),
                evidence_artifact_ids=tuple(sorted(evidence[item.finding_id], key=str)),
            )
            for item in items
        ]

    def view(
        self,
        facts: FindingFacts,
        finding: Finding,
        as_of: datetime | None,
        places: Mapping[UUID, Sequence[Location]],
    ) -> FindingView | None:
        assert finding.id is not None
        reported = facts.reported_by(finding.id, as_of)
        if as_of is not None and not reported:
            return None
        finding = normalize_finding(finding, facts.decided_by(finding.id, as_of))
        folded = claim_fold(
            facts.claims.get(finding.id, ()), as_of, recorded_before=facts.recorded_before
        )
        if folded is not None:
            finding = finding.model_copy(
                update={
                    "title": folded.title,
                    "fingerprint_algo": folded.fingerprint_algo,
                    "fingerprint": folded.fingerprint,
                }
            )
        latest = reported[-1] if reported else None
        # A later occurrence carrying no CVSS or no places (an impact analysis's, filed under
        # a report's exposure identity) doesn't hide an earlier one's (`rated_occurrence`).
        scored = rated_occurrence(reported)
        located = next((o for o in reversed(reported) if o.id and places.get(o.id)), latest)
        disposition = facts.disposition(finding.id, as_of)
        authority = facts.authority.get(finding.advisory_id, ()) if finding.advisory_id else ()
        picked = selection(
            authority,
            scored.cvss_vector if scored is not None else None,
            scored.cvss_score if scored is not None else None,
            reported=scored is not None,
            document=f"occurrence:{scored.id}" if scored is not None else "",
            package=facts.packages.get(finding.id),
        )
        advisory = finding.advisory_id is not None
        label = self._rating.severity_label(scored, disposition, picked.chosen, advisory=advisory)
        severity = label.severity
        challenge = self._rating.challenge_state(
            scored,
            disposition,
            picked.chosen,
            facts.dropped_metrics(disposition),
            advisory=advisory,
        )
        cvss = finding_cvss(scored, label, picked, challenge)
        # the reporting assessments' own times — the occurrence→assessment
        # join the census reads for its SLA `first` — computed once here for
        # the view's date fields (facts.at already holds them for the fold)
        first_reported = facts.at[reported[0].assessment_id] if reported else None
        last_reported = facts.at[latest.assessment_id] if latest is not None else None
        due = None
        if latest is not None and (disposition is None or disposition.is_open()):
            opened = first_reported
            score = (
                cvss.effective_score
                if cvss is not None
                else scored.cvss_score
                if scored is not None
                else None
            )
            due = self._rating.sla_due(severity, opened, score)
        claim = folded.claim if folded is not None else None
        return FindingView(
            finding=finding,
            occurrence=latest,
            disposition=disposition,
            effective_severity=severity,
            cvss=cvss,
            sla_due=due,
            first_reported_at=first_reported,
            last_reported_at=last_reported,
            description=claim.description if claim is not None else None,
            locations=(
                claim.locations
                if claim is not None
                else tuple(places.get(located.id, ()))
                if located and located.id
                else ()
            ),
            cwes=(
                tuple(claim.cwes)
                if claim is not None
                else tuple(sorted(facts.cwes.get(finding.id, ())))
            ),
            labels=(
                tuple(
                    label
                    for label in facts.labels.get(finding.id, ())
                    if label.taxonomy != "category"
                )
                + (
                    (
                        FindingLabel(
                            finding_id=finding.id, taxonomy="category", label=claim.category
                        ),
                    )
                    if claim.category is not None
                    else ()
                )
                if claim is not None
                else tuple(facts.labels.get(finding.id, ()))
            ),
        )
