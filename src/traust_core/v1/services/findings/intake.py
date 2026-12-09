from __future__ import annotations

import logging
import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from uuid import UUID

from pydantic import ValidationError as ModelValidationError

from traust_core.v1 import contracts
from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    ForbiddenError,
    IntegrityError,
    ValidationError,
)
from traust_core.v1.models.artifacts import ReportArtifact
from traust_core.v1.models.assessment import Assessment, AssessmentIntakeBindings
from traust_core.v1.models.common import CodeHash, CodeSpan
from traust_core.v1.models.cvss import FindingPackage, cvss_computed_score
from traust_core.v1.models.dependencies import AdvisoryMatch, Package
from traust_core.v1.models.findings import (
    Cwe,
    Decision,
    ExposureKey,
    Finding,
    FindingCandidate,
    FindingCwe,
    FindingLabel,
    FindingView,
    IdentityMove,
    IntakeResult,
    Label,
    Location,
    LocationHash,
    Occurrence,
    ReportRowBinding,
    StatedPackage,
    normalize_finding,
)
from traust_core.v1.models.integrity import Fingerprint, FingerprintInput, FingerprintLocation
from traust_core.v1.models.inventory import Repository
from traust_core.v1.models.purl import Purl
from traust_core.v1.models.vocabulary import (
    ActorKind,
    FindingKind,
    ReviewItemStatus,
    ReviewReason,
)
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectStore
from traust_core.v1.services.artifact_publishing import AssessmentLog
from traust_core.v1.services.findings import exposures, state_history
from traust_core.v1.services.findings.claims import approved_claims_for, retained_claim_artifact
from traust_core.v1.services.findings.identity import (
    EXPOSURE_ALGO,
    IdentityPolicy,
    MoveKey,
    move_key,
)
from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy
from traust_core.v1.services.findings.review import request
from traust_core.v1.services.findings.taxonomy import TaxonomyPolicy
from traust_core.v1.services.portfolio import Inventory

if TYPE_CHECKING:
    from traust_core.v1.services.exposure import (
        AdvisoryCvssReader,
        StoredAdvisories,
        StoredPackages,
    )
    from traust_core.v1.services.ledger import LedgerService

log = logging.getLogger(__name__)

CATEGORY = "category"
# A finding's OWASP Top 10 for LLM Applications categories, one label each.
OWASP_LLM = "owasp-llm"
REBASELINE_MAPPING = ReviewReason("rebaseline_mapping")
# NEED(contracts): advisory-match vocabulary (confirmed | probable) once a schema carries it.
CWE_IDENTIFIER = re.compile(r"CWE-\d{1,5}")


# findings stamped per short transaction after an assessment commits (~5 ms each)
_RESTAMP_BATCH = 100


@dataclass(frozen=True, slots=True)
class ReportRows:
    """Where an intake's candidates sit in their report: the report artifact and each
    candidate's position in its findings array (`ordinals`, aligned with the candidates),
    plus the rows a re-audit holds for a rebaseline review (`held`: position to review).
    Intake records each row's finding as it admits it (contracts `report_row_binding`)."""

    artifact_id: UUID
    ordinals: tuple[int, ...]
    held: Mapping[int, UUID] = field(default_factory=dict)


class FindingIntake:
    def __init__(
        self,
        uow: TraustUnitOfWork,
        identity: IdentityPolicy,
        taxonomy: TaxonomyPolicy,
        *,
        objects: ObjectStore | None = None,
        rating: RatingPolicy | None = None,
        cvss: AdvisoryCvssReader | None = None,
        ledger: Callable[[TraustUnitOfWork], LedgerService] | None = None,
        packages: StoredPackages | None = None,  # filing a finding's package (D2)
    ) -> None:
        self._uow = uow
        self._packages = packages
        # D18 re-applications a restamp records are proved in the same transaction: the
        # ledger service is bound to each batch's own unit of work
        self._ledger = ledger
        self._rating = rating or RatingPolicy(RatingConfig())
        self._cvss = cvss
        self._inventory = Inventory(uow)
        self._log = AssessmentLog(uow)
        self._identity = identity
        self._taxonomy = taxonomy
        self._objects = objects

    def record(self, finding: Finding) -> Finding:
        """Register an identified finding; classifier validation precedes deduplication."""
        finding = Finding.model_validate(dict(finding))
        if any(value is not None for value in (finding.id, finding.created_at, finding.updated_at)):
            raise ValidationError("new findings cannot supply database identity or timestamps")
        if finding.kind is not None:
            contracts.validate_enum("finding_kind", finding.kind)
        with self._uow as uow:
            identities, _ = self._claimed_identities(uow, finding.repository_id)
            previous = self._match(
                uow,
                finding.repository_id,
                (finding.fingerprint_algo, finding.fingerprint),
                identities,
            )
            if previous is not None:
                fields = {"id", "created_at", "updated_at"}
                if previous.model_dump(exclude=fields) != finding.model_dump(exclude=fields):
                    raise ConflictError("finding fingerprint already identifies a different record")
                return previous
            saved = uow.findings.add(finding)
            uow.commit()
            return saved

    def get(self, finding_id: UUID) -> Finding:
        with self._uow as uow:
            finding = uow.findings.get(finding_id)
            return normalize_finding(finding, uow.decisions.list_for_finding(finding_id))

    def accept(
        self,
        assessment_id: UUID,
        candidates: Sequence[FindingCandidate],
        *,
        rows: ReportRows | None = None,
        settles: UUID | None = None,
    ) -> IntakeResult:
        """Record what one assessment reported, in one transaction; accepting it again adds nothing.

        A finding is the one the candidate confirms, else matched by fingerprint, else created;
        the assessment's occurrence of it carries the reported severity, rule and locations.

        With `rows`, each candidate's report row records the finding it is admitted as, and
        each held row its review, in the same transaction. A row already recorded keeps its
        finding (a replay takes nothing again, whatever a feed has changed since), and a held
        row stays held, unless this intake `settles` the review holding it: then it is admitted
        and bound, once.
        """
        if rows is not None and len(rows.ordinals) != len(candidates):
            raise ValidationError("every candidate needs its report row")
        with self._uow as uow:
            _, repo = self._inventory.resolve(self._log.get(assessment_id).repository_ref_id)
            recorded: dict[int, ReportRowBinding] = {}
            bound: list[tuple[FindingCandidate, UUID]] = []
            ordinals: list[int] = []
            if rows is not None:
                recorded = {
                    b.ordinal: b
                    for b in uow.report_row_bindings.list_for_artifacts([rows.artifact_id])
                }
                admit: list[tuple[FindingCandidate, int]] = []
                for c, ordinal in zip(candidates, rows.ordinals, strict=True):
                    row = recorded.get(ordinal)
                    if row is not None and row.finding_id is not None:
                        bound.append((c, row.finding_id))
                    elif row is None or (settles is not None and row.review_item_id == settles):
                        admit.append((c, ordinal))
                candidates = [c for c, _ in admit]
                ordinals = [o for _, o in admit]
            candidates = tuple(_with_package(self._validate(c)) for c in candidates)
            catalog: dict[str, UUID] = {}
            pending: dict[UUID, dict[tuple[str, int | None], CodeSpan]] = {}
            baselines: dict[UUID, set[tuple[str, int | None]]] = {}
            keys, kinds = self._fingerprints(repo, candidates, f"assessment {assessment_id}")
            candidates = _scored_per_fingerprint(candidates, keys)
            identities, immutable_occurrences = self._claimed_identities(uow, repo.id)
            took = [
                (
                    c,
                    self._take(
                        uow,
                        assessment_id,
                        c,
                        fp,
                        catalog,
                        pending,
                        baselines,
                        identities,
                        immutable_occurrences,
                        kind=kinds.get(fp),
                    ),
                )
                for c, fp in zip(candidates, keys, strict=True)
            ]
            taken = {c.label: result for c, result in took}
            # each candidate's own finding: two candidates may share a label
            for c, (finding_id, _) in took:
                if (
                    c.suppression is not None
                    and c.suppression.stands
                    and not any(
                        item.reason == ReviewReason.MANUAL_QUEUE
                        for item in uow.review_items.list_for_finding(finding_id)
                    )
                ):
                    request(uow, finding_id, ReviewReason.MANUAL_QUEUE)
            for occurrence_id, locations in pending.items():
                for (path, line), span in locations.items():
                    saved = uow.locations.add(
                        Location(
                            occurrence_id=occurrence_id,
                            path=path,
                            line_start=line,
                            line_end=line,
                            symbol=span.symbol,
                        )
                    )
                    assert saved.id is not None
                    for claim in span.hashes:
                        uow.location_hashes.add(
                            LocationHash(
                                location_id=saved.id, algorithm=claim.algorithm, digest=claim.digest
                            )
                        )
            if rows is not None:
                self._record_rows(uow, rows, recorded, ordinals, [f for _, (f, _) in took])
            uow.commit()
        # every candidate's finding: two rows sharing a label may be two findings
        self._restamp(finding_id for _, (finding_id, _) in took)
        findings = {c.label: finding_id for c, finding_id in bound}
        findings |= {label: finding_id for label, (finding_id, _) in taken.items()}
        return IntakeResult(
            findings=findings,
            created=tuple(dict.fromkeys(f for _, (f, new) in took if new)),
        )

    @staticmethod
    def _record_rows(
        uow: TraustUnitOfWork,
        rows: ReportRows,
        recorded: Mapping[int, ReportRowBinding],
        ordinals: Sequence[int],
        admitted: Sequence[UUID],
    ) -> None:
        """Each admitted row's finding, and each newly held row's review: a held row this
        intake settles is bound, any other row is recorded once."""
        for ordinal, finding_id in zip(ordinals, admitted, strict=True):
            row = recorded.get(ordinal)
            if row is None:
                uow.report_row_bindings.add(
                    ReportRowBinding(
                        artifact_id=rows.artifact_id, ordinal=ordinal, finding_id=finding_id
                    )
                )
            else:
                uow.report_row_bindings.bind(row, finding_id)
        for ordinal, review_item_id in rows.held.items():
            if ordinal not in recorded:
                uow.report_row_bindings.add(
                    ReportRowBinding(
                        artifact_id=rows.artifact_id,
                        ordinal=ordinal,
                        review_item_id=review_item_id,
                    )
                )

    def recorded_rows(self, artifact_id: UUID) -> list[ReportRowBinding]:
        """The rows intake recorded for this report artifact; none for a report recorded
        before contracts 0011."""
        with self._uow as uow:
            return uow.report_row_bindings.list_for_artifacts([artifact_id])

    def held_rows(self, review_item_id: UUID) -> list[ReportRowBinding]:
        """The report rows this rebaseline review still holds."""
        with self._uow as uow:
            return uow.report_row_bindings.list_held(review_item_id)

    def restamp_advisories(self, advisory_ids: Collection[UUID]) -> None:
        """Restamp the findings naming these advisories: a new authority build moves their
        selected score, so their effective severity, with no write to the finding."""
        with self._uow as uow:
            named = [f.id for a in advisory_ids for f in uow.findings.list_for_advisory(a)]
        self._restamp(f for f in named if f is not None)

    def _restamp(self, finding_ids: Iterable[UUID]) -> None:
        # after the commit, in short batches on their own connections: a rescan never holds
        # a finding's row while a person decides on it, and the stamp never joins a caller's
        # open transaction (the stamp is refolded from what is recorded: it trails, never
        # diverges)
        ids = list(dict.fromkeys(finding_ids))

        def batches() -> None:
            for start in range(0, len(ids), _RESTAMP_BATCH):
                reapplied: list[tuple[Decision, UUID]] = []
                with self._uow.independent() as uow:
                    for finding_id in ids[start : start + _RESTAMP_BATCH]:
                        saved = state_history.restamp(uow, self._rating, finding_id, self._cvss)
                        if saved is not None:
                            reapplied.append((saved, uow.findings.get(finding_id).repository_id))
                    self._prove(uow, reapplied)  # a failed append or seal rolls the batch back
                    uow.commit()

        # a caller's open transaction owns the wait; with none open, the batches run now
        self._uow.after_commit(batches)

    def _prove(self, uow: TraustUnitOfWork, reapplied: Sequence[tuple[Decision, UUID]]) -> None:
        """Append each D18 re-application to its repository's ledger layer and seal each layer
        once, in the batch's own transaction: the decision and its proof commit together or
        not at all, and an uncommitted re-application is retried by the next restamp."""
        if self._ledger is None or not reapplied:
            return
        ledger = self._ledger(uow)
        for decision, repository_id in reapplied:
            ledger.append_decision(decision, repository_id, sign=False)
        for repository_id in sorted({r for _, r in reapplied}, key=str):
            ledger.seal(repository_id)

    def check(self, repository_id: UUID, candidates: Sequence[FindingCandidate]) -> None:
        """Refuse, writing nothing, what `accept` would refuse: lets a caller check before it
        records the assessment the candidates belong to."""
        candidates = tuple(_with_package(self._validate(c)) for c in candidates)
        self._fingerprints(
            self._inventory.get_repository(repository_id), candidates, "the assessment"
        )

    def match(
        self, repository_id: UUID, reported: Fingerprint | FingerprintInput | FindingCandidate
    ) -> UUID | None:
        """Resolve current and accepted historical claim identities to their one finding."""
        with self._uow as uow:
            if isinstance(reported, FindingCandidate):
                fp = self._fingerprint(
                    self._inventory.get_repository(repository_id),
                    self._validate(reported),
                    "intake binding",
                )
            elif isinstance(reported, Fingerprint):
                fp = reported
            else:
                fp = self._identity.match_key(reported, strict=True)
            identities, _ = self._claimed_identities(uow, repository_id)
            found = self._match(uow, repository_id, (fp.algo, fp.value), identities)
        return None if found is None else found.id

    def matches(
        self, repository_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> list[UUID | None]:
        """`match` for each candidate, in order, reading the repository, its prior URLs and its
        retained claim identities once for all of them."""
        with self._uow as uow:
            repo = self._inventory.get_repository(repository_id)
            prior = self._inventory.prior_urls(repository_id)
            identities, _ = self._claimed_identities(uow, repository_id)
            found = []
            for candidate in candidates:
                fp = self._fingerprint(
                    repo, self._validate(candidate), "intake binding", prior=prior
                )
                finding = self._match(uow, repository_id, (fp.algo, fp.value), identities)
                found.append(None if finding is None else finding.id)
        return found

    def bindings(
        self,
        assessment: Assessment,
        doc: ReportArtifact,
        *,
        artifact_id: UUID | None = None,
        strict: bool = False,
        advisories: StoredAdvisories | None = None,
    ) -> AssessmentIntakeBindings:
        """The report's row labels bound to the findings its assessment admitted — the rule
        the `intake_bindings` doors serve. A row that identifies no admitted finding is left
        out; a view read just carries no prose for it. `strict` (the doors) refuses an
        admitted finding no row covers. Coverage counts every row, not the label map: a
        report may repeat a label across rows naming different findings."""
        rows = self.row_findings(
            assessment, doc, artifact_id=artifact_id, strict=strict, advisories=advisories
        )
        bound = {
            Label(row.id): finding_id
            for row, finding_id in zip(doc.findings, rows, strict=True)
            if finding_id is not None
        }
        return AssessmentIntakeBindings(findings=bound)

    def row_findings(
        self,
        assessment: Assessment,
        doc: ReportArtifact,
        *,
        artifact_id: UUID | None = None,
        strict: bool = False,
        advisories: StoredAdvisories | None = None,
    ) -> list[UUID | None]:
        """Each report row's admitted finding, in row order (None for a row that identifies
        none): the per-row binding a reader uses to pick a finding's own row even when two
        rows share a label.

        A report artifact (`artifact_id`) whose rows intake recorded binds each row to the
        finding it was admitted as, read and never rebuilt, so no later feed moves a row onto
        another row's finding; a row still held for its rebaseline review binds none.

        A report recorded before contracts 0011 has no recorded rows, and is read as before.
        Rows resolve together: a row binds the exposure recording filed
        it under (`with_exposures`, through `advisories`), else its reported fingerprint's
        finding, else (a feed has since changed what it resolves to) the one admitted exposure
        finding whose stored advisory, package and fork are the row's. A path finding no row
        binds goes to the one row reporting it whose exposure another row also binds; more
        than one such row is ambiguous and binds none. `strict` refuses an admitted finding
        no row covers. The repository and its retained claim identities are read once for the
        whole report, not once per row."""
        assert assessment.id is not None
        if artifact_id is not None:
            recorded = self._recorded_row_findings(assessment.id, artifact_id, doc, strict=strict)
            if recorded is not None:
                return recorded
        with self._uow as uow:
            _, repository = self._inventory.resolve(assessment.repository_ref_id)
            assert repository.id is not None
            repository_id = repository.id
            admitted = {o.finding_id for o in uow.occurrences.list_for_assessment(assessment.id)}
            identities, _ = self._claimed_identities(uow, repository_id)

            def admitted_by(candidate: FindingCandidate) -> UUID | None:
                key = self._fingerprint(repository, self._validate(candidate), "intake binding")
                match = self._match(uow, repository_id, (key.algo, key.value), identities)
                return match.id if match is not None and match.id in admitted else None

            reported = FindingCandidate.of_report(doc.findings, repository_id)
            filed = exposures.with_exposures(doc, reported, advisories)
            exposed = self._exposed(uow, admitted) if advisories is not None else {}
            paths = [admitted_by(plain) for plain in reported]
            rows: list[UUID | None] = []
            for entry, plain, candidate, path in zip(
                doc.findings, reported, filed, paths, strict=True
            ):
                found = admitted_by(candidate) if candidate is not plain else None
                if found is None:
                    found = path
                if found is None and entry.dependency is not None and advisories is not None:
                    found = _stated_exposure(entry.dependency.advisory, plain, exposed, advisories)
                rows.append(found)
            for path in {p for p in paths if p is not None} - set(rows):
                # a path finding only an exposure row's fingerprint also names: its own row is
                # the one whose exposure is covered by another row too; several are a guess
                claim = [
                    n
                    for n, (found, own) in enumerate(zip(rows, paths, strict=True))
                    if own == path and found != path and rows.count(found) > 1
                ]
                if len(claim) == 1:
                    rows[claim[0]] = path
        if strict and {f for f in rows if f is not None} != admitted:
            raise IntegrityError(
                f"assessment {assessment.id}: report labels do not cover its admitted findings"
            )
        return rows

    def _recorded_row_findings(
        self, assessment_id: UUID, artifact_id: UUID, doc: ReportArtifact, *, strict: bool
    ) -> list[UUID | None] | None:
        """The findings intake recorded for the report's rows, or None when it recorded none
        (a report recorded before contracts 0011)."""
        with self._uow as uow:
            recorded = uow.report_row_bindings.list_for_artifacts([artifact_id])
            if not recorded:
                return None
            rows: list[UUID | None] = [None] * len(doc.findings)
            for row in recorded:
                if row.ordinal >= len(rows):
                    raise IntegrityError(
                        f"report artifact {artifact_id}: row {row.ordinal} is recorded, but "
                        f"the report has {len(rows)}"
                    )
                rows[row.ordinal] = row.finding_id
            if strict:
                admitted = {
                    o.finding_id for o in uow.occurrences.list_for_assessment(assessment_id)
                }
                if {f for f in rows if f is not None} != admitted:
                    raise IntegrityError(
                        f"assessment {assessment_id}: report labels do not cover its admitted "
                        "findings"
                    )
        return rows

    def _exposed(
        self, uow: TraustUnitOfWork, admitted: Collection[UUID]
    ) -> dict[UUID, tuple[Finding, FindingPackage]]:
        """The admitted exposure findings, each with its stored package: what a row's own
        advisory, package and fork are matched with when its filed identity no longer resolves."""
        findings = [
            f
            for f in uow.findings.list_by_ids(admitted)
            if f.fingerprint_algo == EXPOSURE_ALGO and f.id is not None and f.package_id
        ]
        if not findings or self._packages is None:
            return {}
        packages = self._packages.filed(uow, {f.id: (f.package_id, f.purl) for f in findings})
        return {f.id: (f, packages[f.id]) for f in findings if f.id in packages}

    def _claimed_identities(
        self, uow: TraustUnitOfWork, repository_id: UUID
    ) -> tuple[dict[tuple[str, str], Finding], set[UUID]]:
        identities: dict[tuple[str, str], Finding] = {}
        immutable_occurrences: set[UUID] = set()
        ids = uow.decisions.list_finding_ids_with_claims()
        findings = [f for f in uow.findings.list_by_ids(ids) if f.repository_id == repository_id]
        if not findings:
            return identities, immutable_occurrences
        if self._objects is None:
            raise ConfigError("resolving retained claim identities needs the object store")
        by_id = {f.id: f for f in findings}
        for finding_id, accepted_list in approved_claims_for(uow, self._objects, findings).items():
            finding = by_id[finding_id]
            for accepted in accepted_list:
                immutable_occurrences.update(accepted.base.occurrence_ids)
                for claim in (accepted.base, accepted.claim):
                    key = (claim.fingerprint_algo, claim.fingerprint)
                    previous = identities.setdefault(key, finding)
                    if previous.id != finding.id:
                        raise ConflictError(
                            "a retained claim identity belongs to multiple findings"
                        )
        return identities, immutable_occurrences

    @staticmethod
    def _match(
        uow: TraustUnitOfWork,
        repository_id: UUID,
        fingerprint: tuple[str, str],
        identities: dict[tuple[str, str], Finding],
    ) -> Finding | None:
        current = uow.findings.find_by_fingerprint(repository_id, *fingerprint)
        retained = identities.get(fingerprint)
        if current is not None and retained is not None and current.id != retained.id:
            raise ConflictError("a retained claim identity belongs to another finding")
        return current or retained

    def fingerprint(self, candidate: FindingCandidate) -> Fingerprint:
        return self._fingerprint(
            self._inventory.get_repository(candidate.repository_id),
            self._validate(candidate),
            "claim correction",
        )

    def stamps(self, candidate: FindingCandidate) -> tuple[Fingerprint, ...]:
        """The fingerprints a producer's stamp on the candidate may carry: its own, and for a
        fork the recipe without the marker, as the pinned report schema states it. The row is
        filed under its own either way."""
        own = self.fingerprint(candidate)
        if not candidate.fork or candidate.package is None:
            return (own,)
        unmarked = candidate.package.model_copy(update={"fork": None})
        return own, self.fingerprint(candidate.model_copy(update={"package": unmarked}))

    def _validate(self, candidate: FindingCandidate) -> FindingCandidate:
        try:
            candidate = FindingCandidate.model_validate(dict(candidate))
            locations = tuple(
                CodeSpan.model_validate(
                    {
                        **dict(span),
                        "hashes": tuple(CodeHash.model_validate(dict(h)) for h in span.hashes),
                    }
                )
                for span in candidate.locations
            )
            exposure = (
                ExposureKey.model_validate(dict(candidate.exposure))
                if candidate.exposure is not None
                else None
            )
        except ModelValidationError as error:
            raise ValidationError("invalid finding candidate") from error
        if candidate.kind is not None:
            contracts.validate_enum("finding_kind", candidate.kind)
        update: dict[str, object] = {"locations": locations, "exposure": exposure}
        if candidate.cvss_vector is not None and candidate.cvss_score is None:
            # the data model's cvss_score: computed from cvss_vector at intake (plan D14); a
            # producer reports the vector, and a vector with no version prefix leaves it null
            update["cvss_score"] = cvss_computed_score(candidate.cvss_vector)
        return candidate.model_copy(update=update)

    def _fingerprints(
        self, repo: Repository, candidates: Sequence[FindingCandidate], examiner: str
    ) -> tuple[list[Fingerprint], dict[Fingerprint, FindingKind]]:
        """Each identity and its agreed kind, checked before anything is written."""
        # The move's alias URLs resolve once for the whole batch (Qodo #474:
        # per-candidate resolution rescans the upstream edge per finding).
        prior = self._inventory.prior_urls(repo.id) if repo.id is not None else ()
        # a finding filed before its package was is refiled by one distribution per intake
        claimed: dict[tuple[str, str], str] = {}
        keys = [
            self._fingerprint(repo, c, examiner, prior=prior, claimed=claimed) for c in candidates
        ]
        placed: dict[Fingerprint, dict[tuple[str, int | None], str]] = {}
        claims: dict[Fingerprint, dict[tuple[str, int | None, str], str]] = {}
        kinds: dict[Fingerprint, FindingKind] = {}
        for candidate, fp in zip(candidates, keys, strict=True):
            if candidate.kind is not None:
                known_kind = kinds.setdefault(fp, candidate.kind)
                if known_kind != candidate.kind:
                    raise ValidationError(
                        f"{candidate.label}: conflicting finding kinds for the same fingerprint"
                    )
            symbols = placed.setdefault(fp, {})
            reported_hashes = claims.setdefault(fp, {})
            for span in candidate.locations:
                for claim in span.hashes:
                    key = (span.path, span.line, claim.algorithm)
                    known_hash = reported_hashes.setdefault(key, claim.digest)
                    if known_hash != claim.digest:
                        raise ValidationError(
                            f"{candidate.label}: conflicting hashes at {span.path}:{span.line}"
                        )
                if span.symbol is None:
                    continue
                known = symbols.setdefault((span.path, span.line), span.symbol)
                if known != span.symbol:
                    raise ValidationError(
                        f"{candidate.label}: conflicting symbols at {span.path}:{span.line}"
                    )
        return keys, kinds

    def _fingerprint(
        self,
        repo: Repository,
        candidate: FindingCandidate,
        examiner: str,
        *,
        prior: tuple[str, ...] | None = None,
        claimed: dict[tuple[str, str], str] | None = None,
    ) -> Fingerprint:
        if candidate.repository_id != repo.id:
            raise ValidationError(
                f"{candidate.label}: reported for repository {candidate.repository_id}, "
                f"but {examiner} examined {repo.id}"
            )
        if candidate.reported_severity is None:
            raise ValidationError(f"{candidate.label}: no severity reported")
        contracts.validate_enum("scanner_severity", candidate.reported_severity)
        if candidate.cvss_vector is not None and candidate.cvss_score is not None:
            computed = cvss_computed_score(candidate.cvss_vector)
            if computed is None or candidate.cvss_score != computed:
                raise ValidationError(
                    f"{candidate.label}: cvss score {candidate.cvss_score} is not what its "
                    "vector computes"
                )
        if malformed := [c for c in candidate.cwes if not CWE_IDENTIFIER.fullmatch(c)]:
            raise ValidationError(f"{candidate.label}: not CWE identifiers: {malformed}")
        for span in candidate.locations:
            if not span.path or (span.line is not None and span.line < 1):
                raise ValidationError(
                    f"{candidate.label}: invalid location {span.path}:{span.line}"
                )
        if candidate.finding_id is not None:
            with self._uow as uow:
                confirmed = uow.findings.get(candidate.finding_id)
            if confirmed.repository_id != repo.id:
                raise ValidationError(
                    f"{candidate.label}: confirms finding {candidate.finding_id} of repository "
                    f"{confirmed.repository_id}, but {examiner} examined {repo.id}"
                )
            return Fingerprint(confirmed.fingerprint_algo, confirmed.fingerprint)
        current = self._identity_key(repo.url, candidate)
        key = self._moved_identity(repo, candidate, current, prior=prior)
        return self._undistributed(repo, candidate, key, prior=prior, claimed=claimed)

    def _undistributed(
        self,
        repo: Repository,
        candidate: FindingCandidate,
        key: Fingerprint,
        *,
        prior: tuple[str, ...] | None,
        claimed: dict[tuple[str, str], str] | None,
    ) -> Fingerprint:
        """A distro package's exposure, whose key names its distribution, refiling a finding
        filed before Core recorded a finding's package (keyed with no distribution, and no
        package recorded): the first distribution to refile it takes it, and records its
        package (owner 2026-12-08: no backfill), once per intake (`claimed`). It is that
        distribution's from then on; any other distribution's package is its own finding, and
        so is any finding Core filed with its package (contracts#214: one distribution's
        package is never another's)."""
        exposure = candidate.exposure
        if exposure is None or exposure.distribution is None or repo.id is None:
            return key
        with self._uow as uow:
            if uow.findings.find_by_fingerprint(repo.id, key.algo, key.value) is not None:
                return key
            bare = candidate.model_copy(
                update={"exposure": exposure.model_copy(update={"distribution": None})}
            )
            legacy = self._moved_identity(
                repo, bare, self._identity_key(repo.url, bare), prior=prior
            )
            found = uow.findings.find_by_fingerprint(repo.id, legacy.algo, legacy.value)
        if found is None:
            return key
        if found.purl is not None:
            filed = Purl.try_parse(found.purl)
            if filed is None or filed.distribution != exposure.distribution:
                return key  # another distribution's, since it refiled it
        elif found.package_id is not None:
            return key  # filed by Core with its package, and no distribution: never a distro's
        taken = (legacy.algo, legacy.value)
        if claimed is not None and claimed.setdefault(taken, exposure.distribution) != (
            exposure.distribution
        ):
            return key  # another row of this intake, of another distribution, refiles it
        return legacy

    def _identity_key(self, url: str, candidate: FindingCandidate) -> Fingerprint:
        """The candidate's identity under one repository URL."""
        if candidate.exposure is not None:
            if candidate.policy:
                raise ValidationError(
                    f"{candidate.label}: both an exposure and a policy check; "
                    "a finding has one identity"
                )
            return self._identity.exposure_key(url, candidate.exposure)
        spots = tuple(FingerprintLocation(path=s.path) for s in candidate.locations)
        if candidate.policy and candidate.resources:
            spots = tuple(FingerprintLocation(resource=r) for r in candidate.resources)
        return self._identity.match_key(
            FingerprintInput(
                repo=url,
                cwes=candidate.cwes,
                check_id=candidate.rule if candidate.policy else None,
                locations=spots,
                fork=candidate.fork,
            ),
            strict=True,
        )

    def _moved_identity(
        self,
        repo: Repository,
        candidate: FindingCandidate,
        current: Fingerprint,
        *,
        prior: tuple[str, ...] | None = None,
    ) -> Fingerprint:
        """The URL correction's identity continuity (foundry plan repo-unreachable,
        resolved decision 4): a repository whose URL was corrected keeps findings
        stamped under the vacated URL — the upstream edge records the move — so a
        candidate first matches the stamps under the URLs the repository previously
        carried before taking a new identity under the current URL. The old stamp is
        returned unchanged: the finding keeps the identity its ledger dispositions
        were recorded against, and the next audit at the new URL matches it again. A
        URL that was never the repository's simply matches nothing."""
        if repo.id is None:
            return current
        for url in self._inventory.prior_urls(repo.id) if prior is None else prior:
            alias = self._identity_key(url, candidate)
            with self._uow as uow:
                if uow.findings.find_by_fingerprint(repo.id, alias.algo, alias.value) is not None:
                    return alias
        return current

    def _package(self, uow: TraustUnitOfWork, candidate: FindingCandidate) -> Package | None:
        if (filed := _filed_package(candidate)) is None:
            return None
        if self._packages is None:
            raise ConfigError(f"{candidate.label}: finding intake has no package door to file it")
        return self._packages.file(uow, *filed)

    def _take(
        self,
        uow: TraustUnitOfWork,
        assessment_id: UUID,
        candidate: FindingCandidate,
        fp: Fingerprint,
        catalog: dict[str, UUID],
        pending: dict[UUID, dict[tuple[str, int | None], CodeSpan]],
        baselines: dict[UUID, set[tuple[str, int | None]]],
        identities: dict[tuple[str, str], Finding],
        immutable_occurrences: set[UUID],
        *,
        kind: FindingKind | None,
    ) -> tuple[UUID, bool]:
        """The candidate's finding id, and whether this intake created it."""
        exposure = candidate.exposure
        finding = self._match(uow, candidate.repository_id, (fp.algo, fp.value), identities)
        new = finding is None
        package = self._package(uow, candidate)
        purl = candidate.package.purl if candidate.package and package else None
        if finding is None:
            finding = uow.findings.add(
                Finding(
                    repository_id=candidate.repository_id,
                    fingerprint_algo=fp.algo,
                    fingerprint=fp.value,
                    title=candidate.title,
                    kind=kind,
                    advisory_id=exposure.advisory_id if exposure else None,
                    advisory_match=AdvisoryMatch.CONFIRMED if exposure else None,
                    package_id=package.id if package else None,
                    purl=purl,
                    fork=candidate.fork,
                )
            )
        elif _fills(finding, package, purl):
            # a later filing states what the first didn't: its package, or its purl
            assert finding.id is not None and package is not None and package.id is not None
            uow.findings.record_package(finding.id, package.id, purl)
        assert finding.id is not None
        occurrence = uow.occurrences.find(finding.id, assessment_id)
        if occurrence is None:
            occurrence = uow.occurrences.add(
                Occurrence(
                    finding_id=finding.id,
                    assessment_id=assessment_id,
                    severity=candidate.reported_severity,
                    cvss_vector=candidate.cvss_vector,
                    cvss_score=candidate.cvss_score,
                    rule=candidate.rule,
                )
            )
            assert occurrence.id is not None
            pending[occurrence.id] = {}
        else:
            assert occurrence.id is not None
            if occurrence.id in immutable_occurrences:
                return finding.id, new
            if occurrence.id not in pending:
                # first touch this call of an occurrence recorded earlier: the locations
                # it already stated are the baseline — a re-run adds only what is new
                # (a new line on a stated path never feeds the fingerprint), never
                # silently dropping it; candidates later in this same call still merge
                baselines[occurrence.id] = {
                    (loc.path, loc.line_start)
                    for loc in uow.locations.list_for_occurrence(occurrence.id)
                }
                pending[occurrence.id] = {}
        locations = pending[occurrence.id]
        for span in candidate.locations:
            key = (span.path, span.line)
            if key in baselines.get(occurrence.id, ()):
                continue
            previous = locations.get(key)
            merged = (
                {h.algorithm: h for h in (*previous.hashes, *span.hashes)}
                if previous
                else {h.algorithm: h for h in span.hashes}
            )
            locations[key] = span.model_copy(
                update={
                    "symbol": (previous.symbol if previous else None) or span.symbol,
                    "hashes": tuple(merged[a] for a in sorted(merged)),
                }
            )
        self._link_cwes(uow, finding.id, candidate, catalog)
        if candidate.category:
            self._label(uow, finding.id, CATEGORY, candidate.category)
        for llm_category in dict.fromkeys(candidate.owasp_llm_references):
            self._label(uow, finding.id, OWASP_LLM, llm_category)
        return finding.id, new

    def _link_cwes(
        self,
        uow: TraustUnitOfWork,
        finding_id: UUID,
        candidate: FindingCandidate,
        catalog: dict[str, UUID],
    ) -> None:
        linked = {fc.cwe_id for fc in uow.finding_cwes.list_for_finding(finding_id)}
        for identifier in dict.fromkeys(candidate.cwes):
            if identifier not in catalog:
                # As the report schemas did, any well-formed CWE is accepted; loading the MITRE
                # catalog fills in abstraction and mapping usage later (NEED(cwe-catalog)).
                cwe = uow.cwes.get_or_add(Cwe(identifier=identifier))
                assert cwe.id is not None
                catalog[identifier] = cwe.id
            if catalog[identifier] not in linked:
                uow.finding_cwes.add(FindingCwe(finding_id=finding_id, cwe_id=catalog[identifier]))

    def _label(self, uow: TraustUnitOfWork, finding_id: UUID, taxonomy: str, label: str) -> None:
        if not any(
            fl.taxonomy == taxonomy and fl.label == label
            for fl in uow.finding_labels.list_for_finding(finding_id)
        ):
            uow.finding_labels.add(
                FindingLabel(finding_id=finding_id, taxonomy=taxonomy, label=label)
            )

    def moves(
        self, previous: Sequence[FindingView], candidates: Sequence[FindingCandidate]
    ) -> list[IdentityMove]:
        """Which recorded findings a re-audit's candidates report under another identity."""
        if not candidates:
            return []
        return self._identity.moves(previous, candidates, self._reaudit_keys(candidates))

    def identities(self, candidates: Sequence[FindingCandidate]) -> list[MoveKey]:
        """Each re-audit candidate as a move names it (`move_key`): its label and identity."""
        keys = self._reaudit_keys(candidates) if candidates else []
        return [move_key(c.label, k) for c, k in zip(candidates, keys, strict=True)]

    def _reaudit_keys(self, candidates: Sequence[FindingCandidate]) -> list[Fingerprint]:
        repository_ids = {c.repository_id for c in candidates}
        if len(repository_ids) != 1:
            raise ValidationError("a rebaseline compares candidates of one repository")
        repo = self._inventory.get_repository(repository_ids.pop())
        keys, _ = self._fingerprints(repo, candidates, "the re-audit")
        return keys

    def rebaseline(self, moves: Sequence[IdentityMove], review_item_id: UUID) -> list[Finding]:
        """Move a finding onto the identity a re-audit gives it: same id, so its occurrences and
        decisions follow; a person accepting its `rebaseline_mapping` review attests the move."""
        if not moves:
            raise ValidationError("rebaseline needs a move")
        with self._uow as uow:
            item = uow.review_items.get(review_item_id)
            if (
                item.decision_id is not None
                and retained_claim_artifact(uow, uow.decisions.get(item.decision_id)) is not None
            ):
                raise ForbiddenError("retained claim corrections use correct_claim")
            if (
                item.reason != REBASELINE_MAPPING
                or item.status != ReviewItemStatus.ACCEPTED
                or item.resolved_by_decision_id is None
                or not (uow.decisions.get(item.resolved_by_decision_id).actor or "").startswith(
                    f"{ActorKind.HUMAN}:"
                )
            ):
                raise ForbiddenError(
                    f"review item {review_item_id} is not a person's accepted "
                    f"{REBASELINE_MAPPING} review"
                )
            if {m.finding_id for m in moves} != {item.finding_id} or len(moves) != 1:
                raise ForbiddenError(
                    f"review item {review_item_id} attests one move of finding {item.finding_id}"
                )
            (move,) = moves
            finding = uow.findings.get(move.finding_id)
            key = (move.fingerprint_algo, move.fingerprint)
            if (finding.fingerprint_algo, finding.fingerprint) == key:
                return [finding]
            identities, _ = self._claimed_identities(uow, finding.repository_id)
            collision = self._match(uow, finding.repository_id, key, identities)
            if collision is not None and collision.id != finding.id:
                raise ConflictError(
                    f"finding {finding.id}: another finding already holds {move.fingerprint}"
                )
            update: dict[str, object] = {"fingerprint_algo": key[0], "fingerprint": key[1]}
            if move.advisory_id is not None and finding.advisory_id is None:
                # moving onto an exposure identity links the advisory, as creation does
                update |= {
                    "advisory_id": move.advisory_id,
                    "advisory_match": AdvisoryMatch.CONFIRMED,
                }
            moved = uow.findings.update(finding.model_copy(update=update))
            uow.commit()
        self._uow.after_commit(lambda: log.info("finding %s moved", finding.id))
        return [moved]


def _fills(finding: Finding, package: Package | None, purl: str | None) -> bool:
    """Whether a filing adds package facts to the finding it matched: never replacing a purl,
    nor another package."""
    if package is None or package.id is None or finding.purl is not None:
        return False
    return finding.package_id is None or (finding.package_id == package.id and purl is not None)


def _filed_package(candidate: FindingCandidate) -> tuple[str, str] | None:
    """The (ecosystem, stored name) a finding is filed against: its exposure's, else the
    dependency block's when it names its ecosystem; None when neither says."""
    if (exposure := candidate.exposure) is not None:
        return exposure.ecosystem, exposure.package
    stated = candidate.package
    if stated is None or stated.ecosystem is None:
        return None
    return stated.ecosystem, exposures.stored_name(stated.ecosystem, stated.module)


def _with_package(candidate: FindingCandidate) -> FindingCandidate:
    """The candidate with its stated package checked, as recording takes it: a purl that
    doesn't parse, or names another package than the filing's, is refused, and is kept
    version-less (the finding spans versions). With no ecosystem stated or settled, the purl's
    own names it. A fork whose block names no package itself (an ecosystem, or a purl of a
    known one) is refused, whatever the advisory store could settle, so refusal never depends
    on the feeds. Reading a recorded report back (its identity, its bindings) never checks."""
    stated = candidate.package
    if candidate.fork and not _names_its_package(stated):
        # a fork names the upstream it was copied from (contracts 0009): it is never an import
        raise ValidationError(f"{candidate.label}: a fork names the package it was copied from")
    if stated is None or stated.purl is None:
        return candidate
    purl = Purl.try_parse(stated.purl)
    if purl is None:
        raise ValidationError(f"{candidate.label}: dependency purl is not a package URL")
    if candidate.exposure is None and stated.ecosystem is None and purl.ecosystem is not None:
        stated = stated.model_copy(update={"ecosystem": purl.ecosystem.value})
    checked = candidate.model_copy(
        update={"package": stated.model_copy(update={"purl": purl.versionless})}
    )
    filed = _filed_package(checked)
    if filed is not None and not (
        purl.ecosystem is not None and purl.ecosystem.value == filed[0] and purl.names(filed[1])
    ):
        raise ValidationError(
            f"{candidate.label}: dependency purl names another package than {filed[0]}/{filed[1]}"
        )
    return checked


def _stated_exposure(
    advisory: str,
    row: FindingCandidate,
    exposed: Mapping[UUID, tuple[Finding, FindingPackage]],
    advisories: StoredAdvisories,
) -> UUID | None:
    """The one admitted exposure finding that is this row's advisory, package and fork, as
    stored, and its distribution when the row's purl names one; None when none is, or several
    are (a row is never bound to a guess)."""
    stated = row.package
    canonical = advisories.canonical(advisory) if stated is not None and exposed else None
    if stated is None or canonical is None:
        return None
    purl = Purl.try_parse(stated.purl) if stated.purl else None
    ecosystem = stated.ecosystem or (purl.ecosystem.value if purl and purl.ecosystem else None)
    distribution = purl.distribution if purl is not None else None
    found = [
        finding_id
        for finding_id, (finding, package) in exposed.items()
        if finding.advisory_id == canonical.id
        and bool(finding.fork) == row.fork
        and ecosystem in (None, package.ecosystem.value)
        and package.name == exposures.stored_name(package.ecosystem.value, stated.module)
        and distribution in (None, _distribution(package.purl))
    ]
    return found[0] if len(found) == 1 else None


def _distribution(purl: str | None) -> str | None:
    """The distribution a stored or stated purl names (`Purl.distribution`)."""
    parsed = Purl.try_parse(purl) if purl else None
    return parsed.distribution if parsed is not None else None


def _names_its_package(stated: StatedPackage | None) -> bool:
    """Whether a dependency block names its package's ecosystem itself: stated, or its purl's."""
    if stated is None:
        return False
    purl = Purl.try_parse(stated.purl) if stated.purl else None
    return stated.ecosystem is not None or (purl is not None and purl.ecosystem is not None)


def _scored_per_fingerprint(
    candidates: Sequence[FindingCandidate], keys: Sequence[Fingerprint]
) -> tuple[FindingCandidate, ...]:
    """Candidates that share a fingerprint in one assessment are one occurrence, and an
    occurrence is append-only: a candidate that states no CVSS at all takes the first stated
    vector (and its calculator-computed score), so a later entry's score is never lost behind an
    earlier unscored one. A candidate stating a vector or a score keeps its own."""
    scored: dict[tuple[str, str], FindingCandidate] = {}
    for candidate, key in zip(candidates, keys, strict=True):
        if candidate.cvss_vector is not None:
            scored.setdefault((key.algo, key.value), candidate)
    out = []
    for candidate, key in zip(candidates, keys, strict=True):
        source = scored.get((key.algo, key.value))
        if candidate.cvss_vector is None and candidate.cvss_score is None and source is not None:
            candidate = candidate.model_copy(
                update={"cvss_vector": source.cvss_vector, "cvss_score": source.cvss_score}
            )
        out.append(candidate)
    return tuple(out)
