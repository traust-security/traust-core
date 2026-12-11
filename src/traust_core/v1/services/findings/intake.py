from __future__ import annotations

import logging
import re
from collections import deque
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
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
from traust_core.v1.models.artifacts import ReportArtifact, VulnFindingsArtifact
from traust_core.v1.models.assessment import Assessment, AssessmentIntakeBindings
from traust_core.v1.models.common import CodeHash, CodeSpan
from traust_core.v1.models.cvss import cvss_computed_score
from traust_core.v1.models.dependencies import AdvisoryMatch, Package
from traust_core.v1.models.findings import (
    REBASELINER,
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
    StatedPackage,
    normalize_finding,
    statement_key,
)
from traust_core.v1.models.integrity import Fingerprint, FingerprintInput, FingerprintLocation
from traust_core.v1.models.inventory import Repository
from traust_core.v1.models.purl import Purl
from traust_core.v1.models.vocabulary import (
    ActorKind,
    DecisionReason,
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


class UnboundRowError(ValidationError):
    """A stored document's row the current identity rules can't fingerprint: the document's
    content, never the store's, so a reader may leave its findings unknown."""


CATEGORY = "category"
# A finding's OWASP Top 10 for LLM Applications categories, one label each.
OWASP_LLM = "owasp-llm"
REBASELINE_MAPPING = ReviewReason("rebaseline_mapping")
# NEED(contracts): advisory-match vocabulary (confirmed | probable) once a schema carries it.
CWE_IDENTIFIER = re.compile(r"CWE-\d{1,5}")


# findings stamped per short transaction after an assessment commits (~5 ms each)
_RESTAMP_BATCH = 100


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
        # the rows of an assessment a pending rebaseline review holds (FindingService sets it)
        # the positions of an assessment's report rows held for a pending rebaseline review
        # (their recorded holds; FindingService sets it)
        self.held_rows: Callable[[Assessment], set[int]] | None = None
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
                # every column, the package facts no serialized form carries included
                stored = {k: v for k, v in dict(previous).items() if k not in fields}
                if stored != {k: v for k, v in dict(finding).items() if k not in fields}:
                    raise ConflictError("finding fingerprint already identifies a different record")
                return previous
            saved = uow.findings.add(finding)
            uow.commit()
            return saved

    def get(self, finding_id: UUID) -> Finding:
        with self._uow as uow:
            finding = uow.findings.get(finding_id)
            return normalize_finding(finding, uow.decisions.list_for_finding(finding_id))

    def accept(self, assessment_id: UUID, candidates: Sequence[FindingCandidate]) -> IntakeResult:
        """Record what one assessment reported, in one transaction; accepting it again adds nothing.

        A finding is the one the candidate confirms, else matched by fingerprint, else created;
        the assessment's occurrence of it carries the reported severity, rule and locations.
        """
        with self._uow as uow:
            _, repo = self._inventory.resolve(self._log.get(assessment_id).repository_ref_id)
            candidates = tuple(_with_package(self._validate(c)) for c in candidates)
            catalog: dict[str, UUID] = {}
            pending: dict[UUID, dict[tuple[str, int | None], CodeSpan]] = {}
            baselines: dict[UUID, set[tuple[str, int | None]]] = {}
            claimed: dict[Fingerprint, Claim] = {}
            already = {o.finding_id for o in uow.occurrences.list_for_assessment(assessment_id)}
            keys, kinds = self._fingerprints(
                repo, candidates, f"assessment {assessment_id}", claimed=claimed
            )
            candidates = _scored_per_fingerprint(candidates, keys)
            self._rekey(uow, assessment_id, claimed)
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
            admitted = {f for _, (f, _) in took} - already
            self._admitted_after_moves(uow, assessment_id, admitted)
            uow.commit()
        # every candidate's finding: two rows sharing a label may be two findings
        self._restamp(finding_id for _, (finding_id, _) in took)
        return IntakeResult(
            findings={c.label: finding_id for c, (finding_id, _) in took},
            created=tuple(dict.fromkeys(f for _, (f, new) in took if new)),
        )

    @staticmethod
    def _admitted_after_moves(
        uow: TraustUnitOfWork, assessment_id: UUID, finding_ids: Collection[UUID]
    ) -> None:
        """Each finding this intake admitted is dated after every move another audit settled
        for it, as its rows name it (a move applies to a report that admitted the finding
        after it): a clock set back past one since the recording checked it is refused, to
        retry, never stored as a report that reads the finding's old identity."""
        if not finding_ids:
            return
        admitted = {
            o.finding_id: o.created_at
            for o in uow.occurrences.list_for_assessment(assessment_id)
            if o.finding_id in finding_ids
        }
        for move in uow.decisions.list_moves(finding_ids):
            at = admitted.get(move.finding_id)
            if move.move_assessment_id == assessment_id or at is None or move.created_at is None:
                continue
            if at <= move.created_at:
                raise ConflictError(
                    f"assessment {assessment_id}: the database clock is behind finding "
                    f"{move.finding_id}'s recorded move; retry once it has passed it"
                )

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
        strict: bool = False,
        advisories: StoredAdvisories | None = None,
    ) -> AssessmentIntakeBindings:
        """The report's row labels bound to the findings its assessment admitted — the rule
        the `intake_bindings` doors serve. A row that identifies no admitted finding is left
        out; a view read just carries no prose for it. `strict` (the doors) refuses an
        admitted finding no row covers. Coverage counts every row, not the label map: a
        report may repeat a label across rows naming different findings."""
        rows = self.row_findings(assessment, doc, strict=strict, advisories=advisories)
        bound = {
            Label(row.id): finding_id
            for row, finding_id in zip(doc.findings, rows, strict=True)
            if finding_id is not None
        }
        return AssessmentIntakeBindings(findings=bound)

    def row_findings(
        self,
        assessment: Assessment,
        doc: ReportArtifact | VulnFindingsArtifact,
        *,
        strict: bool = False,
        advisories: StoredAdvisories | None = None,
    ) -> list[UUID | None]:
        """Each findings row's admitted finding, in row order (None for a row that identifies
        none, such as one still held for its rebaseline review, or two: `row_candidates`)."""
        rows = [
            next(iter(bound)) if len(bound) == 1 else None
            for bound in self.row_candidates(assessment, doc, advisories=advisories)
        ]
        if strict and {f for f in rows if f is not None} != set(self._admitted(assessment)):
            raise IntegrityError(
                f"assessment {assessment.id}: report labels do not cover its admitted findings"
            )
        return rows

    def row_candidates(
        self,
        assessment: Assessment,
        doc: ReportArtifact | VulnFindingsArtifact,
        *,
        advisories: StoredAdvisories | None = None,
    ) -> list[frozenset[UUID]]:
        """Each findings row's admitted findings, in row order: empty for a row that identifies
        none, one for a bound row. Computed from the stored document, never from today's feed
        (D31): stacked fingerprints, each looked up exactly among the identities the findings
        this assessment admitted held when it was admitted (`_identities_at`), and retained
        claims'. A row's child is the exposure its stated dependency was filed under, read as
        the store held it when its audit was recorded (`with_exposures(as_of=...)`; advisories
        and their links are append-only); its base, its own `v3`. The child, else the base. A
        row with no identity the rules can compute raises `UnboundRowError`. Identities are
        read once for the whole document."""
        assert assessment.id is not None
        admitted_at = self._admitted_at(assessment)
        admitted = set(admitted_at)
        with self._uow as uow:
            _, repository = self._inventory.resolve(assessment.repository_ref_id)
            assert repository.id is not None
            repository_id = repository.id
            identities, _ = self._claimed_identities(uow, repository_id)
            held = self._identities_at(uow, assessment, admitted_at)
            assert assessment.created_at is not None
            prior = self._inventory.prior_urls(repository_id)
            urls = (repository.url, *prior)

            def admitted_by(
                candidate: FindingCandidate,
            ) -> tuple[frozenset[UUID], set[UUID], MoveKey]:
                """The findings the row names by its own identity (under each URL the
                repository had), and those it names as keyed before a distro package's
                distribution was part of its identity, as a report admitted before then
                names it."""
                checked = self._validate(candidate)
                key = self._fingerprint(repository, checked, "intake binding", prior=prior)
                variants = [self._variants(url, checked) for url in urls]
                own = {(key.algo, key.value)} | {(v[0].algo, v[0].value) for v in variants}
                claimed = {identities[k].id for k in own if k in identities} & admitted
                found = frozenset({f for k in own for f in held.get(k, ())} | claimed)
                legacy = {
                    f for v in variants for x in v[1:] for f in held.get((x.algo, x.value), ())
                }
                return found, legacy, move_key(checked.label, key)

            reported = (
                FindingCandidate.of_scan(doc.findings, repository_id)
                if isinstance(doc, VulnFindingsArtifact)
                else FindingCandidate.of_report(doc.findings, repository_id)
            )
            assert assessment.created_at is not None
            filed = exposures.with_exposures(doc, reported, advisories, as_of=assessment.created_at)
            # a link dated the audit's own instant: read as known only when nothing else binds
            # the row (an assessment recorded before a recording waited out a tied clock), and
            # read only then
            tied: list[FindingCandidate] = []

            def at_tie(n: int) -> FindingCandidate:
                if not tied:
                    after = assessment.created_at + timedelta(microseconds=1)
                    tied.extend(exposures.with_exposures(doc, reported, advisories, as_of=after))
                return tied[n]

            # the rows as a Core settling no ecosystem from a purl filed them (its ecosystem stated,
            # or its advisory's one link stored strictly before the audit), read only for a row
            # that falls back
            unpurled: list[FindingCandidate] = []

            def without_purl(n: int) -> FindingCandidate:
                if not unpurled:
                    bare = [
                        c.model_copy(
                            update={"package": c.package.model_copy(update={"purl": None})}
                        )
                        if c.package is not None
                        else c
                        for c in reported
                    ]
                    unpurled.extend(
                        exposures.with_exposures(doc, bare, advisories, as_of=assessment.created_at)
                    )
                return unpurled[n]

            named: list[
                tuple[frozenset[UUID], list[set[UUID]], list[set[UUID]], MoveKey | None]
            ] = []
            for n, (plain, candidate) in enumerate(zip(reported, filed, strict=True)):
                found: frozenset[UUID] | None = None
                # a row its own identity names no finding for falls back to its exposure's
                # legacy key as read strictly (the row's, whoever else names it); else, in
                # order, to the exposure only its purl settles or a link dated its own instant
                # names, then its path's legacy key, as the report's coverage decides
                # (`assigned`); never a row a pending review holds
                strict: list[set[UUID]] = []  # an exposure's legacy key as the store held it
                by_exposure: list[set[UUID]] = []
                by_path: list[set[UUID]] = []
                refused: ValidationError | None = None
                row: MoveKey | None = None  # as a held move names it: its filed identity
                tries = [candidate] if candidate is not plain else []
                tries.append(plain)
                for tried in tries:
                    try:
                        bound, older, key = admitted_by(tried)
                    except ValidationError as error:
                        refused = error
                        continue
                    row = row or key
                    (by_path if tried.exposure is None else strict).append(older)
                    if bound or found is None:
                        found = bound
                    if bound:
                        break
                if not found and plain.package is not None:
                    tie = at_tie(n)
                    if tie != candidate and tie != plain:
                        try:
                            bound, older, _ = admitted_by(tie)
                            (by_path if tie.exposure is None else by_exposure).append(
                                set(bound) or older
                            )
                            found = found if found is not None else frozenset()
                        except ValidationError as error:
                            refused = error
                if found is None:
                    raise UnboundRowError(
                        f"assessment {assessment.id}: row {len(named)} has no identity"
                    ) from refused
                if not found and any(strict) and without_purl(n).exposure is None:
                    # an exposure only a purl settles: a Core before it may never have filed the
                    # row so
                    by_exposure = strict + by_exposure
                    strict = []
                named.append((found, strict, by_exposure + by_path, row))
        if all(found for found, _, _, _ in named):
            return [found for found, _, _, _ in named]
        # a row a pending rebaseline review holds binds nothing until its review settles,
        # never by a fallback; read only when a row needs one
        held_rows = self.held_rows(assessment) if self.held_rows is not None else set()
        # else each row falls back so that every finding the report admitted is some row's: a
        # certain exposure (its links as the store held them) binds outright; the rest are
        # matched to the findings no row accounts for, as many as can be (each row trying its
        # candidates in order, `_covering`), and a row left over takes its first candidate
        # naming any (two rows admitted to one finding)
        owned = {f for found, _, _, _ in named for f in found}
        chosen: dict[int, frozenset[UUID]] = {}
        open_rows: dict[int, list[set[UUID]]] = {}
        for n, (found, strict, fallbacks, _) in enumerate(named):
            if found or n in held_rows:
                continue
            certain = next((f for f in strict if f), None)
            if certain is not None:
                chosen[n] = frozenset(certain)
            elif any(fallbacks):
                open_rows[n] = fallbacks
        needed = set(admitted) - owned - {f for c in chosen.values() for f in c}
        matched = _covering(open_rows, needed)
        for n, fallbacks in open_rows.items():
            chosen[n] = (
                frozenset({matched[n]})
                if n in matched
                else frozenset(next(f for f in fallbacks if f))
            )
        return [found or chosen.get(n, frozenset()) for n, (found, _, _, _) in enumerate(named)]

    def _variants(self, url: str, candidate: FindingCandidate) -> tuple[Fingerprint, ...]:
        """The candidate's identity under one URL, and for a distro package as keyed before its
        distribution was part of it."""
        own = self._identity_key(url, candidate)
        exposure = candidate.exposure
        if exposure is not None and exposure.distribution is not None:
            bare = candidate.model_copy(
                update={"exposure": exposure.model_copy(update={"distribution": None})}
            )
            return own, self._identity_key(url, bare)
        if exposure is None and _path_distribution(candidate) is not None:
            return own, self._identity_key(url, candidate, undistributed=True)
        return (own,)

    def _identities_at(
        self, uow: TraustUnitOfWork, assessment: Assessment, admitted_at: Mapping[UUID, datetime]
    ) -> dict[tuple[str, str], set[UUID]]:
        """The identity each finding held when the assessment was admitted (contracts 0013, as
        traust-contracts#221 settled it): a recorded move applies to its own audit's report
        (`move_assessment_id`) and to a report that admitted the finding after the move's
        decision, its settlement (the occurrence's `created_at`; a tie reads the `from` side);
        any other report reads the move's `from`, so one admitted while the review was pending
        reads the identity the finding held then. A finding never moved holds its own."""
        assert assessment.created_at is not None and assessment.id is not None
        findings = uow.findings.list_by_ids(list(admitted_at))
        moves: dict[UUID, list[Decision]] = {}
        for move in uow.decisions.list_moves(list(admitted_at)):
            moves.setdefault(move.finding_id, []).append(move)
        audits = {
            a.id: a
            for a in self._log.list_by_ids(
                {m.move_assessment_id for ms in moves.values() for m in ms if m.move_assessment_id}
            )
        }

        def order(move: Decision) -> tuple[datetime, UUID]:
            audit = audits[move.move_assessment_id] if move.move_assessment_id else None
            if audit is None or audit.created_at is None or audit.id is None:
                raise IntegrityError(f"decision {move.id}: a recorded move names no audit")
            return audit.created_at, audit.id

        def applies(move: Decision) -> bool:
            assert move.created_at is not None
            own = move.move_assessment_id == assessment.id
            return own or admitted_at[move.finding_id] > move.created_at

        held: dict[tuple[str, str], set[UUID]] = {}
        for finding in findings:
            assert finding.id is not None
            # in the order they were settled; one settlement's steps in their audits' order
            steps = sorted(moves.get(finding.id, ()), key=lambda m: (m.created_at, order(m)))
            applied = [m for m in steps if applies(m)]
            if applied:
                last = applied[-1]
                assert last.to_fingerprint_algo is not None and last.to_fingerprint is not None
                identity = (last.to_fingerprint_algo, last.to_fingerprint)
            elif steps:
                first = steps[0]
                assert first.from_fingerprint_algo is not None
                assert first.from_fingerprint is not None
                identity = (first.from_fingerprint_algo, first.from_fingerprint)
            else:
                identity = (finding.fingerprint_algo, finding.fingerprint)
            held.setdefault(identity, set()).add(finding.id)
        return held

    def _admitted_at(self, assessment: Assessment) -> dict[UUID, datetime]:
        """Each finding the assessment admitted, with when it was admitted (its occurrence)."""
        assert assessment.id is not None
        at: dict[UUID, datetime] = {}
        with self._uow as uow:
            for o in uow.occurrences.list_for_assessment(assessment.id):
                assert o.created_at is not None
                at[o.finding_id] = min(at.get(o.finding_id, o.created_at), o.created_at)
        return at

    def _admitted(self, assessment: Assessment) -> list[UUID]:
        assert assessment.id is not None
        with self._uow as uow:
            return [o.finding_id for o in uow.occurrences.list_for_assessment(assessment.id)]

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
        """The fingerprints a producer's stamp on the candidate may carry: its own, and the
        recipe without a fork's marker or a distro package's distribution, as the pinned report
        schema states it. The row is filed under its own either way."""
        own = self.fingerprint(candidate)
        if candidate.package is None or not (candidate.fork or _path_distribution(candidate)):
            return (own,)
        repo = self._inventory.get_repository(candidate.repository_id)
        checked = self._validate(candidate)
        unmarked = checked.model_copy(
            update={"package": checked.package.model_copy(update={"fork": None})}
        )
        variants = [checked, unmarked] if checked.fork else [checked]
        stamps = [own]
        for variant in variants:
            for undistributed in (False, True):
                key = self._identity_key(repo.url, variant, undistributed=undistributed)
                if key not in stamps:
                    stamps.append(key)
        return tuple(stamps)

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
        self,
        repo: Repository,
        candidates: Sequence[FindingCandidate],
        examiner: str,
        *,
        claimed: dict[Fingerprint, Claim] | None = None,
    ) -> tuple[list[Fingerprint], dict[Fingerprint, FindingKind]]:
        """Each identity and its agreed kind, checked before anything is written; `claimed`
        (intake's) collects the legacy findings a distribution claims (`_undistributed`)."""
        # The move's alias URLs resolve once for the whole batch (Qodo #474:
        # per-candidate resolution rescans the upstream edge per finding).
        prior = self._inventory.prior_urls(repo.id) if repo.id is not None else ()
        # a finding filed before its package was is claimed by one distribution per intake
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
        claimed: dict[Fingerprint, Claim] | None = None,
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
        claimed: dict[Fingerprint, Claim] | None,
    ) -> Fingerprint:
        """A distro package's exposure, whose key names its distribution. A finding filed
        before Core recorded a finding's package (keyed with no distribution, no package
        recorded) is the first distribution's to claim, once per intake (`claimed`):
        recording moves it to this key (owner 2026-12-09), so a later filing stating no package
        URL is its own finding (D33) and the first report's rows still bind it through the
        move's recorded `from`. Read outside intake (no `claimed`), the legacy finding's key is
        the candidate's identity, so the rebaseline ladder never proposes the claim as a move.
        Any other distribution's package is its own finding (contracts#214)."""
        exposure = candidate.exposure
        if exposure is None or exposure.distribution is None or repo.id is None:
            # a path finding with no package recorded may be a code finding at the same path
            # and weakness: never claimed, the ladder proposes it for a person to review
            return key
        distribution = exposure.distribution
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
        if found is None or found.package_id is not None:
            return key
        if claimed is None:  # read before intake: the legacy finding it claims is its identity
            return legacy
        assert found.id is not None
        claimed.setdefault(legacy, Claim(found.id, distribution, key))
        return key

    def _identity_key(
        self, url: str, candidate: FindingCandidate, *, undistributed: bool = False
    ) -> Fingerprint:
        """The candidate's identity under one repository URL; `undistributed`, as it was keyed
        before a distro package's distribution was part of it (a legacy finding's)."""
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
                distribution=None if undistributed else _path_distribution(candidate),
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
        distribution = _filed_distribution(candidate) if package else None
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
                    distribution=distribution,
                    fork=candidate.fork,
                )
            )
        elif package is not None and package.id is not None and finding.package_id is None:
            # a later filing states what the first didn't: its package (no backfill)
            assert finding.id is not None
            if not uow.findings.record_package(finding.id, package.id, distribution):
                finding = uow.findings.get(finding.id)  # another filing recorded it first
        if (
            exposure is not None
            and exposure.distribution is not None
            and finding.distribution not in (None, exposure.distribution)
        ):
            # one distribution's package is never another's (contracts#214), however two
            # concurrent filings of a package-less finding raced to record theirs
            raise ConflictError(
                f"{candidate.label}: finding {finding.id} is another distribution's package; retry"
            )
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

    def rebaseline(
        self,
        moves: Sequence[IdentityMove],
        review_item_id: UUID,
        *,
        assessment_id: UUID,
        path_link: tuple[UUID | None, str | None] = (None, None),
    ) -> list[Finding]:
        """Move a finding onto the identity a re-audit gives it: same id, so its occurrences and
        decisions follow; a person accepting its `rebaseline_mapping` review attests the move.
        `assessment_id`: the held audit the move is settled from, the move's audit (contracts
        0013 `move_assessment_id`), which orders it against every report's admission."""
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
            # locked: a concurrent mover's update lands first, and this one records what it
            # actually replaced
            finding = uow.findings.get_for_update(move.finding_id)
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
            if move.advisory_id is not None:
                # moving onto an exposure identity links its advisory, as creation does: the
                # identity names it, so one an earlier step linked never stays
                update |= {
                    "advisory_id": move.advisory_id,
                    "advisory_match": AdvisoryMatch.CONFIRMED,
                }
            elif finding.fingerprint_algo == EXPOSURE_ALGO:
                # leaving an exposure identity for a path one: the advisory it named goes, and
                # the finding takes back the link it had on its path (`path_link`: a provenance
                # match, say), never one an exposure step left
                update |= {"advisory_id": path_link[0], "advisory_match": path_link[1]}
            moved = uow.findings.update(finding.model_copy(update=update))
            answer = uow.decisions.get(item.resolved_by_decision_id)
            recorded = self._record_move(
                uow,
                finding,
                key,
                at=answer.occurred_at,
                repository_ref_id=answer.repository_ref_id,
                why=f"rebaseline accepted by decision {answer.id}",
                audit=assessment_id,
            )
            self._prove(uow, [(recorded, finding.repository_id)])
            uow.commit()
        self._uow.after_commit(lambda: log.info("finding %s moved", finding.id))
        return [moved]

    def _rekey(
        self, uow: TraustUnitOfWork, assessment_id: UUID, claimed: Mapping[Fingerprint, Claim]
    ) -> None:
        """Move each legacy finding a distribution claims onto that distribution's key, with
        Core's `baseline_rewrite` recording the move; a finding another filing moved first is
        a conflict, so this intake rolls back and retries."""
        if not claimed:
            return
        audit = self._log.get(assessment_id)
        moved = []
        for legacy, claim in claimed.items():
            if not uow.findings.rekey(claim.finding_id, legacy, claim.key):
                raise ConflictError(
                    f"finding {claim.finding_id} was claimed by another filing first; retry"
                )
            finding = uow.findings.get(claim.finding_id)
            recorded = self._record_move(
                uow,
                finding.model_copy(
                    update={"fingerprint_algo": legacy.algo, "fingerprint": legacy.value}
                ),
                (claim.key.algo, claim.key.value),
                at=audit.occurred_at,
                repository_ref_id=audit.repository_ref_id,
                why=f"distribution {claim.distribution} claimed it in assessment {assessment_id}",
                audit=assessment_id,
            )
            moved.append((recorded, finding.repository_id))
        self._prove(uow, moved)

    def _record_move(
        self,
        uow: TraustUnitOfWork,
        finding: Finding,
        to: tuple[str, str],
        *,
        at: datetime,
        repository_ref_id: UUID | None,
        why: str,
        audit: UUID,
    ) -> Decision:
        """Core's own `baseline_rewrite` decision on a move: the identity the finding left and
        the one it took (contracts 0013), so every fingerprint the finding has had still names
        it. A person's decision on the move stays as they made it. Its audit is an assessment
        of the finding's own repository (traust-contracts#221: the store checks only that it
        exists, so its sole writer refuses another repository's)."""
        assert finding.id is not None
        ref_id = self._log.get(audit).repository_ref_id
        if self._inventory.get_ref(ref_id).repository_id != finding.repository_id:
            raise ValidationError(
                f"finding {finding.id}: a move's audit {audit} is another repository's assessment"
            )
        draft = Decision(
            finding_id=finding.id,
            repository_ref_id=repository_ref_id,
            reason=DecisionReason.BASELINE_REWRITE,
            actor=REBASELINER,
            rationale=why,
            occurred_at=at,
            from_fingerprint_algo=finding.fingerprint_algo,
            from_fingerprint=finding.fingerprint,
            to_fingerprint_algo=to[0],
            to_fingerprint=to[1],
            move_assessment_id=audit,
            statement_key="pending",
        )
        draft = draft.model_copy(update={"statement_key": statement_key(draft)})
        draft = state_history.stamp(draft, uow, self._rating, cvss=self._cvss)
        recorded = uow.decisions.add_statement(draft)  # a retried settle's twin returns its row
        # every report that admitted it before is dated at or before the move (a tie reads its
        # `from`), so it reads the move's `from`: a clock set back since is refused, to retry
        assert recorded.created_at is not None
        if uow.occurrences.admitted_after(finding.id, recorded.created_at, audit):
            raise ConflictError(
                f"finding {finding.id}: the database clock is behind a report that admitted "
                "it; retry once it has passed it"
            )
        return recorded


def _filed_package(candidate: FindingCandidate) -> tuple[str, str] | None:
    """The (ecosystem, stored name) a finding is filed against: its exposure's, else the
    dependency block's when it names its ecosystem; None when neither says."""
    if (exposure := candidate.exposure) is not None:
        return exposure.ecosystem, exposure.package
    stated = candidate.package
    if stated is None or stated.ecosystem is None:
        return None
    return stated.ecosystem, exposures.stored_name(stated.ecosystem, stated.module)


def _covering(rows: Mapping[int, list[set[UUID]]], needed: set[UUID]) -> dict[int, UUID]:
    """A matching of rows to the `needed` findings, as large as can be. Each row takes its first
    candidate no row holds yet; only when it has none does it look for a chain of rows that can
    each move to another candidate (an augmenting path, searched breadth-first without
    recursion, so a long chain never exhausts the stack), and no needed finding is left
    uncovered while some row could cover it."""
    order = {
        n: [f for f in dict.fromkeys(f for found in sets for f in sorted(found)) if f in needed]
        for n, sets in rows.items()
    }
    holder: dict[UUID, int] = {}
    held: dict[int, UUID] = {}

    def assign(start: int) -> None:
        free = next((f for f in order[start] if f not in holder), None)
        if free is not None:  # a free candidate first: no earlier row is displaced for it
            holder[free], held[start] = start, free
            return
        wanted_by: dict[UUID, int] = {}  # a finding, and the row that would take it
        queue = deque([start])
        while queue:
            row = queue.popleft()
            for finding in order[row]:
                if finding in wanted_by:
                    continue
                wanted_by[finding] = row
                if finding in holder:
                    queue.append(holder[finding])
                    continue
                # walk the chain back: each row takes the finding the next one gives up
                while True:
                    taker = wanted_by[finding]
                    given_up = held.get(taker)
                    holder[finding], held[taker] = taker, finding
                    if taker == start or given_up is None:
                        return
                    finding = given_up
        # none: the row is left over

    def first_elsewhere(n: int) -> bool:
        first = next((found for found in rows[n] if found), set())
        return not (first & needed)

    # a row with fewer findings it could cover goes first, then one whose first candidate is
    # such a finding: the one row that can cover a finding keeps it, and a row whose first
    # candidate lies elsewhere falls back to that one
    for n in sorted(rows, key=lambda r: (len(order[r]), first_elsewhere(r), r)):
        assign(n)
    return dict(held)


@dataclass(frozen=True, slots=True)
class Claim:
    """A legacy finding (filed with no distribution, no package) a distribution's filing
    claims, and the distribution-keyed identity it moves to."""

    finding_id: UUID
    distribution: str
    key: Fingerprint


def _path_distribution(candidate: FindingCandidate) -> str | None:
    """The distribution a path finding's distro package is keyed by: what its stated purl
    names for the stated package (`stated_distribution`), the distribution intake records."""
    stated = candidate.package
    if candidate.exposure is not None or stated is None:
        return None
    ecosystem = stated.ecosystem or exposures.purl_ecosystem(candidate)
    return exposures.stated_distribution(candidate, ecosystem) if ecosystem else None


def _filed_distribution(candidate: FindingCandidate) -> str | None:
    """The distribution a filing's package is a distro package of: its exposure's, else its
    stated purl's when that names its package (`stated_distribution`)."""
    if candidate.exposure is not None:
        return candidate.exposure.distribution
    filed = _filed_package(candidate)
    return exposures.stated_distribution(candidate, filed[0]) if filed else None


def _with_package(candidate: FindingCandidate) -> FindingCandidate:
    """The candidate with its stated package checked, as recording takes it: a purl that
    doesn't parse, or names another package than the filing's, is refused, and is kept
    version-less (the finding spans versions). With no ecosystem stated or settled, the purl's
    own names it. A fork whose block names no package itself (an ecosystem, or a purl of a
    known one) is refused, whatever the advisory store could settle, so refusal never depends
    on the feeds. Reading a recorded report back (its identity, its bindings) never checks."""
    stated = candidate.package
    if candidate.fork and not _names_its_package(stated):
        # a fork names the upstream it was copied from (contracts 0011): it is never an import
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
