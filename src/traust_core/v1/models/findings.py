from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from enum import StrEnum
from functools import cache
from typing import Any, Literal, NamedTuple, NewType, Protocol, Self
from uuid import UUID

import pydantic
from pydantic import Field, StrictBool

from traust_core.v1 import contracts
from traust_core.v1.errors import ConflictError, ForbiddenError, ValidationError
from traust_core.v1.models import candidate_formats
from traust_core.v1.models.artifacts import SchemaView
from traust_core.v1.models.base import AppendOnly, Dto, Entity, Model
from traust_core.v1.models.candidate_formats import SuppressionStatus
from traust_core.v1.models.common import CodeHash, CodeSpan, RepoPath
from traust_core.v1.models.cvss import CvssPublisher, CvssSource, CvssStatement, SelectedCvss
from traust_core.v1.models.finding_claims import ClaimLocation
from traust_core.v1.models.identity import Principal
from traust_core.v1.models.integrity import canonical_json, sha256_hex
from traust_core.v1.models.values import canonical_decimal
from traust_core.v1.models.vocabulary import (
    ActorKind,
    AliasMatchedBy,
    DecisionReason,
    DependencyEvidenceLevel,
    DependencyGap,
    DispositionAssurance,
    DispositionResolution,
    DivergenceReason,
    Ecosystem,
    EvidenceGrade,
    FindingKind,
    ImpactClassification,
    OwaspImpactBasis,
    OwaspLlmCategory,
    RestatementReason,
    ReviewItemStatus,
    ReviewReason,
    RiskRatingBand,
    ScannerSeverity,
    Severity,
    SourceChannel,
    Validity,
)

Label = NewType("Label", str)
RiskLevel = Literal["low", "medium", "high"]
CweId = NewType("CweId", str)
Category = NewType("Category", str)
Confidence = NewType("Confidence", float)
Rationale = NewType("Rationale", str)
StatementKey = NewType("StatementKey", str)
EvidenceRef = NewType("EvidenceRef", str)


class CandidateFormat(StrEnum):
    SARIF = "sarif"
    DEPENDABOT = "dependabot"
    GOVULNCHECK = "govulncheck"


class FindingDimension(StrEnum):
    SEVERITY = "severity"
    CWE = "cwe"
    CATEGORY = "category"
    LABEL = "label"
    ORIGIN = "origin"
    VALIDITY = "validity"
    RESOLUTION = "resolution"
    REPOSITORY = "repository"


# Shapes land with their implementation slice.
class WeaknessLabels(Model):
    """What a finding's CWEs map to in each public taxonomy (ATT&CK, ASVS, ...), by taxonomy."""

    cwes: tuple[CweId, ...]
    labels: Mapping[str, tuple[str, ...]] = {}


class PrecedentStrength(StrEnum):
    """What a precedent may save: a person's verdict earns fewer votes; a machine's annotates."""

    HUMAN = "human_countersigned"
    MACHINE = "machine_refuted_sound"


class PrecedentBasis(StrEnum):
    SYMBOL_ONLY = "symbol_only"
    HASH_BACKED = "hash_backed"


class HashUnavailable(StrEnum):
    BOTH = "both_claims_unavailable"
    TARGET = "target_claim_unavailable"
    PRIOR = "prior_claim_unavailable"
    BINDING = "verdict_binding_unavailable"


class PrecedentReason(Model):
    """Why a prior verdict applies, with the basis of its content-claim comparison."""

    strength: PrecedentStrength
    path: str
    symbol: str
    basis: PrecedentBasis = PrecedentBasis.SYMBOL_ONLY
    unavailable_reason: HashUnavailable | None = HashUnavailable.BOTH
    hashes: tuple[CodeHash, ...] = ()


class IdentityMove(Model):
    """A recorded finding a re-audit reports under another identity: it keeps its id and takes
    the candidate's fingerprint once a person attests the mapping."""

    finding_id: UUID
    label: Label
    fingerprint_algo: str
    fingerprint: str
    matched_by: AliasMatchedBy
    similarity: float | None = None
    path_overlap: float | None = None
    # the candidate's advisory when its identity is an exposure key: the finding takes the
    # advisory link with the identity, so its views select the advisory's authority score
    advisory_id: UUID | None = None


class IntakeResult(Model):
    """Each candidate's finding by its report label, and the findings this intake created."""

    findings: Mapping[Label, UUID]
    created: tuple[UUID, ...] = ()


class AssessedJudgment(Model):
    """An assessor's own statement on a finding it reported (an audit's disposition)."""

    validity: Validity | None
    rationale: str | None = None
    review: ReviewReason | None = None  # also ask a person, as for an undetermined verdict


class RecordDecision(Model):
    """A person's direct statement on a finding (a verdict, a countersign): what they judged.
    It never carries a severity level (D16): a severity changes only through a vector the
    calculator scores."""

    finding_id: UUID
    rationale: str
    validity: Validity | None = None
    resolution: DispositionResolution | None = None
    evidence_grade: EvidenceGrade | None = None
    reason: DecisionReason | None = None
    source_channel: SourceChannel | None = None
    repository_ref_id: UUID | None = None
    fixed_repository_ref_id: UUID | None = None
    artifact_id: UUID | None = None
    occurred_at: datetime | None = None
    # a countersign of a pending challenged vector (D17): the same vector, never a new one
    challenged_cvss_vector: str | None = Field(default=None, min_length=1, max_length=512)


class OccurrenceClaim(Model):
    """A CVSS claim one occurrence's report stated, declared for recording: the finding
    by its fingerprint, the assessment whose report stated the claim, and the claim
    itself — the vector and the score, both present."""

    repository_id: UUID
    fingerprint_algo: str = Field(min_length=1, max_length=64)
    fingerprint: str = Field(min_length=1, max_length=512)
    assessment_id: UUID
    cvss_vector: str = Field(min_length=1, max_length=512)
    cvss_score: Decimal = Field(ge=0, le=10)


class OccurrenceClaimOutcome(StrEnum):
    """What the claim door did with one declared claim."""

    RECORDED = "recorded"  # the governed statement is appended
    ALREADY_RECORDED = "already_recorded"  # the same claim statement exists (idempotent)
    ALREADY_CARRIED = "already_carried"  # the occurrence's own columns state it
    CONFLICTING = "conflicting"  # the occurrence carries a different claim
    UNKNOWN_FINDING = "unknown_finding"  # no finding under the declared fingerprint
    UNREPORTED = "unreported"  # the assessment did not report the finding
    INVALID = "invalid"  # the claim fails core's CVSS discipline


class OccurrenceClaimResult(Model):
    """One declared claim's answer: the outcome, the finding and occurrence it bound to,
    and the decision that recorded it (the audit trail, none when nothing was written)."""

    claim: OccurrenceClaim
    outcome: OccurrenceClaimOutcome
    finding_id: UUID | None = None
    occurrence_id: UUID | None = None
    decision_id: UUID | None = None


class OccurrenceClaimReport(Model):
    """The batch's answers, one row per declared claim in declaration order, with the
    count per outcome."""

    results: tuple[OccurrenceClaimResult, ...]
    counts: Mapping[OccurrenceClaimOutcome, int]


class ReviewCaseKind(StrEnum):
    """Why a person must look, worst first: the fold's states, then a pending review item."""

    AWAITING_SIGNOFF = "awaiting_signoff"
    FP_OVERRIDDEN = "fp_overridden"
    FP_REASSERTION_BLOCKED = "fp_reassertion_blocked"
    CONFLICT = "conflict"
    NEEDS_REVIEW = "needs_review"


class ReviewFilter(Model):
    finding_id: UUID | None = None
    reason: ReviewReason | str | None = Field(default=None, union_mode="left_to_right")
    status: ReviewItemStatus | str = Field(default="pending", union_mode="left_to_right")
    repository_id: UUID | None = None
    repository_ids: tuple[UUID, ...] = ()
    kind: ReviewCaseKind | None = None


def newest_first_key(created_at: datetime, finding_id: UUID) -> tuple[float, str]:
    """The findings' own listing order, newest first, id as text breaking ties: the order
    every fold counts a repository's findings in (a stable sort's ties then agree)."""
    return (-created_at.timestamp(), str(finding_id))


class FindingState(StrEnum):
    """Where a finding stands: open exposure, hardening debt, or closed one of three ways."""

    OPEN = "open"
    HARDENING = "hardening"
    ACCEPTED = "accepted"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


def finding_state(kind: str | None, disposition: Disposition | None) -> FindingState:
    """The state classification a view serves and a census counts, along the workflow
    (identified -> verify -> remediate | accept risk | false positive): closed by validity,
    then by resolution; hardening is a verified defense-in-depth gap - a judged weakness, or
    the historical hardening validity. Kind alone never decides: an unjudged weakness is
    identified, so open (contracts: "kind alone does not establish confirmation")."""
    d = disposition
    if d is None:
        return FindingState.OPEN
    if d.validity in _CLOSED_VALIDITY:
        return FindingState.FALSE_POSITIVE
    if d.resolution == DispositionResolution.RESOLVED:
        return FindingState.RESOLVED
    if d.resolution == DispositionResolution.RISK_ACCEPTED:
        return FindingState.ACCEPTED
    if d.validity == Validity.HARDENING or (
        kind == FindingKind.WEAKNESS and d.validity in _AFFIRMED_VALIDITY
    ):
        return FindingState.HARDENING
    return FindingState.OPEN


class FindingFilter(Model):
    """A repository's findings; `validity` and `open` narrow by the folded disposition."""

    repository_id: UUID
    validity: Validity | None = None
    open: bool | None = None
    as_of: datetime | None = None

    def keeps(self, view: FindingView) -> bool:
        validity = view.disposition.validity if view.disposition else None
        return (self.validity is None or validity == self.validity) and (
            self.open is None or view.is_open() == self.open
        )


class FindingSetFilter(Model):
    """Several repositories' findings in one listing (a named set is the `repository_ids`
    batch shape `OrderFilter` set: a page's worth of repositories; `None` is the whole
    estate, served only as `list_in`'s stamped SQL window), as of a point in time,
    narrowed by the worklist's own cut: the census exposure classification and the
    effective-severity set. `list_in`'s folded-disposition narrows are still absent — the
    single-repository `FindingFilter`'s own rule — but the row rules a cross-repository
    worklist pages by belong here, so the listing and its count keep them server-side
    instead of handing a consumer every row to filter itself.

    The keep rule mirrors the classification SCI's worklist derived per row before the
    push-down (its coreExposureClass, the same policy the SDK's current_finding_detail
    view states): false_positive (either refutation) and hardening are validity states,
    closed is an affirmative resolution, everything else is open. A
    severity set matches the view's effective severity — a finding without one matches no
    severity cut, exactly as a consumer mapping the view onto a row with no effective
    severity kept it out."""

    repository_ids: tuple[UUID, ...] | None
    as_of: datetime | None = None
    exposure: str | None = None
    severity: tuple[str, ...] = ()

    def keeps(self, view: FindingView) -> bool:
        if self.exposure is not None and view.exposure() != self.exposure:
            return False
        if self.severity:
            rated = view.effective_severity.value.lower() if view.effective_severity else ""
            if rated not in self.severity:
                return False
        return True


class FindingExposure(StrEnum):
    """The census classification a cross-repository worklist cuts by (see
    `FindingSetFilter`): the worklist's exposure vocabulary, which is narrower than
    `FindingState` — the worklist's "closed" merges resolved and risk_accepted, its
    "false_positive" holds both refutations (false_positive and not_affected, whose
    validities stay distinct), and its "open" keeps everything not closed by a
    judgement."""

    OPEN = "open"
    HARDENING = "hardening"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"


class FindingSort(StrEnum):
    """The columns a cross-repository listing orders by. `newest` is the listing's own
    keyset discipline (cursor-paged, bounded per page); the others are served as one
    sorted window per request — a bounded top-K fold over the set, so a consumer pages a
    worklist without walking every row itself. Columns the fold holds (severity, cvss,
    title, finding id) are here; columns a consumer joins outside core's model (its own
    repository or product spellings) are not — those stay the consumer's sort."""

    NEWEST = "newest"
    SEVERITY = "severity"
    CVSS = "cvss"
    TITLE = "title"
    FINDING_ID = "finding_id"


class SortDirection(StrEnum):
    """Which way a sorted listing orders its column; the id tiebreak is asc either way."""

    ASC = "asc"
    DESC = "desc"


class FindingRollup(Model):
    """The findings in one group by state; key is None for findings without that dimension."""

    key: str | None = None
    findings: int
    open: int
    hardening: int
    accepted: int
    resolved: int
    false_positives: int  # the claim was wrong
    open_by_severity: Mapping[ScannerSeverity, int]
    not_affected: int = 0  # a real issue judged inapplicable here (contracts: rollup category)


class VerifiedFixMtta(Model):
    """Elapsed days to the first validation/verification-backed fix, grouped by severity."""

    severity: ScannerSeverity
    findings: int
    mtta_days: float


LIKELIHOOD_FACTORS = (
    "skill_level",
    "motive",
    "opportunity",
    "population_size",
    "ease_of_discovery",
    "ease_of_exploit",
    "awareness",
    "intrusion_detection",
)
TECHNICAL_IMPACT_FACTORS = ("confidentiality", "integrity", "availability", "accountability")
BUSINESS_IMPACT_FACTORS = ("financial", "reputation", "non_compliance", "privacy")
OWASP_METHOD = "owasp-risk-rating"


class OwaspFactors(Model):
    """A person's OWASP Risk Rating factor scores (0-9); everything derived from them is
    arithmetic. The impact basis is business when business factors are given."""

    likelihood: Mapping[str, pydantic.StrictInt]
    technical: Mapping[str, pydantic.StrictInt]
    business: Mapping[str, pydantic.StrictInt] | None = None
    basis: OwaspImpactBasis | None = None

    @classmethod
    def of_stated(cls, rating: Mapping[str, Any]) -> OwaspFactors:
        """The factors a contracts `owasp_risk_rating` states; its derived values are ignored."""
        impact = rating.get("impact") or {}
        return cls(
            likelihood=(rating.get("likelihood") or {}).get("factors") or {},
            technical=impact.get("technical") or {},
            business=impact.get("business"),
            basis=impact.get("basis"),
        )

    @pydantic.model_validator(mode="after")
    def _complete(self) -> Self:
        sets = [("likelihood", self.likelihood, LIKELIHOOD_FACTORS)]
        sets.append(("impact.technical", self.technical, TECHNICAL_IMPACT_FACTORS))
        if self.business is not None:
            sets.append(("impact.business", self.business, BUSINESS_IMPACT_FACTORS))
        found = []
        for where, factors, names in sets:
            missing = [n for n in names if n not in factors]
            extra = sorted(set(factors) - set(names))
            if missing or extra:
                found.append(f"{where}: missing factors {missing}, unknown factors {extra}")
            found += [
                f"{where}.{n}: must be an integer from 0 to 9, got {v!r}"
                for n, v in factors.items()
                if not 0 <= v <= 9
            ]
        if self.basis == "business" and self.business is None:
            found.append("impact.basis 'business' needs its factor set")
        if found:
            raise ValueError("; ".join(found))
        return self

    def impact_basis(self) -> OwaspImpactBasis:
        return self.basis or OwaspImpactBasis("business" if self.business else "technical")


class RatingInputs(Model):
    """What a finding is rated from: factor scores a person gave, else its CVSS v3 vector and
    exploitation evidence (KEV, EPSS), else its severity."""

    severity: Severity | None = None  # needed unless factors are given
    cvss_vector: str | None = None
    kev: bool = False
    epss: float | None = pydantic.Field(default=None, ge=0, le=1)
    factors: OwaspFactors | None = None

    @pydantic.model_validator(mode="after")
    def _rateable(self) -> Self:
        if self.severity is None and self.factors is None:
            raise ValueError("a rating needs factor scores or a severity")
        return self


class RiskRating(Model):
    """An OWASP Risk Rating: likelihood and impact scores (0-9), their levels and the band."""

    likelihood: float
    likelihood_level: RiskLevel
    impact: float
    impact_level: RiskLevel
    impact_basis: OwaspImpactBasis | None = None
    band: RiskRatingBand

    def stated(self, factors: OwaspFactors, rationale: Mapping[str, str] | None) -> dict[str, Any]:
        """The contracts `owasp_risk_rating` a document holds for these factors and this rating."""
        impact: dict[str, Any] = {
            "basis": str(factors.impact_basis()),
            "technical": dict(factors.technical),
            "score": self.impact,
            "level": self.impact_level,
        }
        if factors.business is not None:
            impact["business"] = dict(factors.business)
        likelihood = {
            "factors": dict(factors.likelihood),
            "score": self.likelihood,
            "level": self.likelihood_level,
        }
        rating = {
            "method": OWASP_METHOD,
            "likelihood": likelihood,
            "impact": impact,
            "severity": str(self.band),
        }
        return rating | ({"rationale": dict(rationale)} if rationale else {})


class ExposureKey(Model):
    """A finding a known advisory reaches is identified by (repository, advisory, package), and
    whether the package is forked or vendored code (`fork`): its fix differs from an import's.
    A distro package's key names its distribution too, where its package URL does
    (`distribution`, traust-contracts#214): one distribution's package is never another's."""

    advisory_id: UUID
    advisory: str
    ecosystem: str
    package: str
    fork: bool = False
    distribution: str | None = None


class StatedPackage(Model):
    """The package a filing's `finding.dependency` block names (contracts 0011): what intake
    records the finding against, whether or not its advisory is stored."""

    ecosystem: pydantic.StrictStr | None = None
    module: pydantic.StrictStr
    purl: pydantic.StrictStr | None = None
    # as stated: None when the block doesn't say, which the contract reads as an import
    fork: pydantic.StrictBool | None = None

    @classmethod
    def of(cls, dependency: SchemaView | None) -> StatedPackage | None:
        """The block's package; None when it names no module. A block of another shape is
        refused, never read as no package."""
        if dependency is None:
            return None
        if not isinstance(dependency, SchemaView):
            raise ValidationError("a finding's dependency is not an object")
        if not dependency.module:
            return None
        try:
            return cls(
                ecosystem=dependency.ecosystem or None,
                module=dependency.module,
                purl=dependency.purl,
                fork=dependency.fork,
            )
        except pydantic.ValidationError as e:
            problems = e.error_count()
            raise ValidationError(
                f"a finding's dependency is malformed ({problems} problem(s))"
            ) from e


def _owasp_llm(entry: SchemaView) -> tuple[OwaspLlmCategory, ...]:
    try:
        references = entry.owasp_llm_references
    except AttributeError as exc:
        raise ValidationError("report finding schema must declare owasp_llm_references") from exc
    return tuple(OwaspLlmCategory(category) for category in references)


class Suppression(Model):
    """A scanner's own suppression of a result it reported, and the reason it gave."""

    status: SuppressionStatus
    justification: str | None = None

    @property
    def stands(self) -> bool:
        """The result is suppressed; under review or rejected, it is an ordinary result."""
        return self.status == SuppressionStatus.ACCEPTED


class AdvisoryMatch(StrEnum):
    """How surely a finding is the advisory it names (`finding.advisory_match`)."""

    CONFIRMED = "confirmed"
    PROBABLE = "probable"


class FindingCandidate(Model):
    """A reported finding before intake; a scanner that gives no severity reports `unrated`."""

    label: Label
    repository_id: UUID
    title: str
    kind: FindingKind | None = None
    description: str = ""
    rule: str | None = None
    cwes: tuple[CweId, ...] = ()
    category: Category | None = None
    owasp_llm_references: tuple[OwaspLlmCategory, ...] = ()
    locations: tuple[CodeSpan, ...] = ()
    reported_severity: ScannerSeverity | None = None
    # The report's CVSS claim, carried onto the occurrence it records: an
    # audit that scored the finding states it (contracts report
    # `findings[].cvss`); a report that stated none leaves both None.
    cvss_vector: str | None = None
    cvss_score: Decimal | None = None
    confidence: Confidence | None = None
    exposure: ExposureKey | None = None
    # scanner lanes never qualify theirs; a manifest-tier impact verdict files probable
    advisory_match: AdvisoryMatch = AdvisoryMatch.CONFIRMED
    package: StatedPackage | None = None
    # A policy check: identity is `rule` on `resources` (every resource the check names, located
    # or not), on the locations' paths only when it names none.
    policy: bool = False
    resources: tuple[str, ...] = ()
    finding_id: UUID | None = None  # the recorded finding this report confirms, not a new one
    suppression: Suppression | None = None

    @property
    def fork(self) -> bool:
        """Whether the dependency is a fork: the one marker its identity, its row and the
        rebaseline ladder read (unstated is an import)."""
        return self.package is not None and self.package.fork is True

    @classmethod
    def parse_many(
        cls,
        raw: bytes,
        format: CandidateFormat,
        repository_id: UUID,
        *,
        repository_url: str | None = None,
        sha: str | None = None,
        include_suppressed: bool = False,
    ) -> list[FindingCandidate]:
        """Third-party scanner output as candidates; labels are made unique within the document."""
        if include_suppressed and format != CandidateFormat.SARIF:
            raise ValidationError("include_suppressed applies only to SARIF")
        parse = {
            CandidateFormat.DEPENDABOT: candidate_formats.dependabot,
            CandidateFormat.GOVULNCHECK: candidate_formats.govulncheck,
        }
        fields = (
            candidate_formats.sarif(
                raw,
                repository_url=repository_url,
                sha=sha,
                include_suppressed=include_suppressed,
            )
            if format == CandidateFormat.SARIF
            else parse[format](raw)
        )
        taken: set[str] = set()
        out = []
        for i, f in enumerate(fields):
            base = str(f["label"] or f"{format.value}-{i + 1}")
            label = base
            if base in taken:
                # a repeat — or a raw label that already carries the generated suffix:
                # climb until the suffix itself is unused, so labels stay unique
                n = 2
                while f"{base}#{n}" in taken:
                    n += 1
                label = f"{base}#{n}"
            taken.add(label)
            out.append(
                cls(
                    label=Label(label),
                    repository_id=repository_id,
                    title=f["title"],
                    description=f["description"],
                    rule=f["rule"],
                    category=Category(f["category"]) if f["category"] else None,
                    cwes=tuple(CweId(c) for c in f["cwes"]),
                    locations=(
                        CodeSpan(
                            path=f["path"],
                            line=f["line"],
                            symbol=f["symbol"],
                            hashes=f.get("hashes", ()),
                        ),
                    )
                    if f["path"]
                    else (),
                    reported_severity=ScannerSeverity(f["severity"] or ScannerSeverity.UNRATED),
                    confidence=Confidence(f["confidence"]) if f["confidence"] is not None else None,
                    suppression=Suppression(**f["suppression"]) if f.get("suppression") else None,
                )
            )
        return out

    @classmethod
    def of_report(
        cls, entries: Iterable[SchemaView], repository_id: UUID
    ) -> list[FindingCandidate]:
        """The findings an authored report states, rated as the report rates them."""
        return [cls._report_entry(e, repository_id, _owasp_llm(e)) for e in entries]

    @classmethod
    def of_regressions(
        cls, entries: Iterable[SchemaView], repository_id: UUID
    ) -> list[FindingCandidate]:
        """Verification regressions use a schema without OWASP LLM references."""
        return [cls._report_entry(e, repository_id, ()) for e in entries]

    @classmethod
    def _report_entry(
        cls,
        entry: SchemaView,
        repository_id: UUID,
        owasp_llm_references: tuple[OwaspLlmCategory, ...],
    ) -> FindingCandidate:
        return cls(
            label=Label(entry.id),
            repository_id=repository_id,
            title=entry.title,
            kind=getattr(entry, "kind", None),
            description=entry.description,
            cwes=tuple(CweId(c) for c in entry.cwes),
            category=Category(entry.category) if entry.category else None,
            owasp_llm_references=owasp_llm_references,
            locations=tuple(
                CodeSpan(path=RepoPath(loc.path), line=_first_line(loc.lines))
                for loc in entry.locations
            ),
            reported_severity=ScannerSeverity(entry.severity),
            cvss_vector=entry.cvss.vector if entry.cvss else None,
            cvss_score=(
                Decimal(str(entry.cvss.score))
                if entry.cvss and entry.cvss.score is not None
                else None
            ),
            package=StatedPackage.of(getattr(entry, "dependency", None)),
        )

    @classmethod
    def of_scan(cls, entries: Iterable[Any], repository_id: UUID) -> list[FindingCandidate]:
        """The unverified findings a vuln-scan states (vuln-findings `findings[]`), rated as the
        scan rates them, an advisory's `cvss` kept as the report's is; `known_findings` are the
        baseline's and stay out."""
        return [
            cls(
                label=Label(e.id),
                repository_id=repository_id,
                title=e.title,
                description=e.description,
                cwes=(CweId(e.cwe),) if e.cwe else (),
                category=Category(e.category),
                locations=(CodeSpan(path=RepoPath(e.file), line=e.line),),
                reported_severity=ScannerSeverity(e.severity),
                confidence=Confidence(e.confidence),
                cvss_vector=e.cvss.vector if e.cvss else None,
                cvss_score=(
                    Decimal(str(e.cvss.score)) if e.cvss and e.cvss.score is not None else None
                ),
                package=StatedPackage.of(getattr(e, "dependency", None)),
            )
            for e in entries
        ]

    @classmethod
    def of_fuzz(cls, crashers: Iterable[Any], repository_id: UUID) -> list[FindingCandidate]:
        """The crashers a fuzz report states, rated as the producer proposes; a crasher naming a
        finding confirms it. A crasher carrying a challenged vector may propose no severity
        (contracts fuzz-report): it is reported unrated, and its vector is the challenge. The
        crashers stating a severity come first, so when several of a run land on one finding
        (one occurrence per finding and run, however they matched it), that occurrence carries
        a stated severity whenever one of them states it."""
        return [
            cls(
                label=Label(c.id),
                repository_id=repository_id,
                title=c.title,
                cwes=tuple(CweId(w) for w in c.cwes),
                locations=(
                    (CodeSpan(path=RepoPath(c.location.path), line=_first_line(c.location.lines)),)
                    if c.location
                    else ()
                ),
                reported_severity=ScannerSeverity(c.severity_proposal or ScannerSeverity.UNRATED),
                finding_id=UUID(c.finding_id) if c.finding_id else None,
            )
            for c in sorted(crashers, key=lambda c: not c.severity_proposal)  # stable
        ]


_FIRST_LINE = re.compile(r"\d+")


def _first_line(lines: str | None) -> int | None:
    return int(m.group()) if (m := _FIRST_LINE.search(lines or "")) else None


def _approver_identity(approver: str) -> str:
    """One canonical spelling per approver identity: stripped, lowercased, any actor-ref
    prefix (`human:`) removed, so `alice` and `human:alice` name the same person and an
    author cannot count as their own approver under a different spelling."""
    return approver.strip().lower().removeprefix(f"{ActorKind.HUMAN}:")


class Finding(Entity):
    """3b · one weakness or vulnerability in a repository, identified by fingerprint."""

    repository_id: UUID
    advisory_id: UUID | None = None
    advisory_match: str | None = None
    fingerprint_algo: str
    fingerprint: str
    kind: FindingKind | str | None = Field(default=None, union_mode="left_to_right")
    title: str
    # the un-hashed inputs of its exposure identity (contracts 0011): its package, a distro
    # package's distribution (its package URL namespace) and the fork marker; no view carries them
    package_id: UUID | None = Field(default=None, exclude=True)
    distribution: str | None = Field(default=None, exclude=True)
    fork: bool = Field(default=False, exclude=True)


# A report's claims can't change after the fact: occurrence and location rows are append-only and
# the report's artifact pins its bytes by digest. This replaced the claim hashes track-findings
# pinned on audit JSON (baseline_claims.py). Not covered: finding.title and finding_cwe are mutable.
class Occurrence(AppendOnly):
    """A finding as one assessment reported it."""

    finding_id: UUID
    assessment_id: UUID
    severity: ScannerSeverity
    cvss_vector: str | None = None
    cvss_score: Decimal | None = None
    rule: str | None = None

    @pydantic.field_serializer("cvss_score", when_used="json")
    def _cvss(self, value: Decimal | None) -> str | None:
        # the same exact score from every backend: SQLite reads 0E-10 and 7.5000000000
        return canonical_decimal(value)


class Location(AppendOnly):
    """The location table: where an occurrence was reported, relative to its commit."""

    occurrence_id: UUID
    path: str
    line_start: int | None = None
    line_end: int | None = None
    language: str | None = None
    symbol: str | None = None


class LocationHash(AppendOnly):
    location_id: UUID
    algorithm: str
    digest: str


class Cwe(Entity):
    """MITRE CWE catalog entry - reference data, loaded read-only."""

    identifier: str
    abstraction: str | None = None
    mapping_usage: str | None = None
    catalog_version: str | None = None


class FindingCwe(Entity):
    finding_id: UUID
    cwe_id: UUID


class FindingLabel(Entity):
    finding_id: UUID
    taxonomy: str
    label: str


class FindingExternalRef(Entity):
    finding_id: UUID
    assessment_id: UUID | None = None
    system: str
    ref: str


class Decision(AppendOnly):
    """A judgement on a finding; corrections are new decisions (restates_id)."""

    finding_id: UUID
    assessment_id: UUID | None = None
    fixed_repository_ref_id: UUID | None = None
    repository_ref_id: UUID | None = None
    restates_id: UUID | None = None
    artifact_id: UUID | None = None
    statement_key: str
    validity: Validity | str | None = Field(default=None, union_mode="left_to_right")
    resolution: DispositionResolution | str | None = Field(default=None, union_mode="left_to_right")
    evidence_grade: EvidenceGrade | str | None = Field(default=None, union_mode="left_to_right")
    reason: DecisionReason | str | None = Field(default=None, union_mode="left_to_right")
    severity: Severity | str | None = Field(default=None, union_mode="left_to_right")
    source_channel: SourceChannel | str | None = Field(default=None, union_mode="left_to_right")
    actor: str | None = None
    rationale: str | None = None
    ticket: str | None = None
    auto_accept_tier: bool = False
    occurred_at: datetime
    # an admitted challenged vector (D13): a machine's proposal, a person's countersign of a
    # pending one (D17) or core's re-application on a new published Base vector (D18)
    challenged_cvss_vector: str | None = None
    # a settled rebaseline's move (contracts 0013), on core's own `baseline_rewrite`: the
    # identity the finding left and the one it took
    from_fingerprint_algo: str | None = None
    from_fingerprint: str | None = None
    to_fingerprint_algo: str | None = None
    to_fingerprint: str | None = None
    # the move's audit: the assessment it was settled from, which orders it against reports
    move_assessment_id: UUID | None = None

    # The state projection: stamped at insert, never updated, storage only
    # (serialization-excluded; the repository writes them at insert).
    folded_state: str | None = Field(default=None, exclude=True)
    folded_severity: str | None = Field(default=None, exclude=True)
    folded_decided: bool | None = Field(default=None, exclude=True)
    folded_proven: bool | None = Field(default=None, exclude=True)
    folded_unverified: bool | None = Field(default=None, exclude=True)
    folded_policy_version: str | None = Field(default=None, exclude=True)


# (id, repository_id, kind, title, created_at, advisory_id, package_id, distribution): a
# finding's census columns, read without a model per row
CensusFinding = tuple[UUID, UUID, str | None, str, datetime, UUID | None, UUID | None, str | None]


class CensusDecision(NamedTuple):
    """One decision's census columns — what the disposition fold reads, without a model:
    the narrow row a census counts a scope by."""

    id: UUID | None
    finding_id: UUID
    restates_id: UUID | None
    validity: str | None
    resolution: str | None
    severity: str | None
    evidence_grade: str | None
    reason: str | None
    source_channel: str | None
    actor: str | None
    auto_accept_tier: bool
    occurred_at: datetime
    created_at: datetime | None
    assessment_id: UUID | None
    repository_ref_id: UUID | None
    challenged_cvss_vector: str | None = None


class DecisionApprover(AppendOnly):
    """Someone other than its author who agreed to a restatement."""

    decision_id: UUID
    approver: str


class DecisionDivergence(AppendOnly):
    """A metric a re-application (D18) no longer carries, and why: only the reason is stored,
    the metric's prior value is the admitting decision's vector's."""

    decision_id: UUID | None = None
    metric: str
    reason: DivergenceReason


class DroppedMetric(Model):
    """A metric a re-application dropped, as the fold reads it: its admitted value and why."""

    metric: str
    prior_value: str
    reason: DivergenceReason


class Restatement(Model):
    """An administrator's correction of one decision: the values it fixes and its authority.
    A severity changes only through the calculator (D16): `challenged_cvss_vector` overrides
    it with a vector, `clear_severity` clears a level a person recorded before D16; a lowering
    waits for one of the restatement's approvers to countersign (D17)."""

    decision_id: UUID
    reason: RestatementReason
    ticket: str
    rationale: str
    approvers: tuple[str, ...] = ()
    validity: Validity | None = None
    resolution: DispositionResolution | None = None
    evidence_grade: EvidenceGrade | None = None
    fixed_repository_ref_id: UUID | None = None
    challenged_cvss_vector: str | None = Field(default=None, min_length=1, max_length=512)
    clear_severity: bool = False

    def changes(self) -> dict[str, object]:
        return {f: v for f in RESTATABLE if (v := getattr(self, f)) is not None}

    def updates(self, restated: Decision) -> dict[str, object]:
        """The restated copy's changed values: the fields it fixes, and its severity level. The
        copy carries a person's pre-D16 level over unchanged (D16, third round) unless the
        restatement replaces it with a vector or clears it; an assessor's level is never carried
        (it is read as its occurrence's reported level)."""
        updates: dict[str, object] = dict(self.changes())
        if (
            self.challenged_cvss_vector is not None
            or self.clear_severity
            or restated.assessment_id is not None
        ):
            updates["severity"] = None
        if self.challenged_cvss_vector is not None:
            updates["challenged_cvss_vector"] = self.challenged_cvss_vector
        return updates

    def independent_approvers(self, author: Principal) -> frozenset[str]:
        """The approvers it names, normalised to one spelling, without its author."""
        named = {_approver_identity(a) for a in self.approvers if a.strip()}
        return frozenset(named - {_approver_identity(author.identity)})

    def validate_authority(self) -> None:
        if not self.ticket.strip():
            raise ValidationError("a restatement names its authority: a ticket")
        if len(self.rationale.strip()) < RATIONALE_MIN_LENGTH:
            raise ValidationError(f"a rationale of at least {RATIONALE_MIN_LENGTH} characters")

    def correct(
        self,
        restated: Decision,
        history: Sequence[Decision],
        author: Principal,
        at: datetime,
        commit: UUID | None,
    ) -> Decision:
        """The correcting decision, if this is an attributed, real correction of the latest record.

        It copies the restated statement with the changes applied: the fold drops the original.
        """
        self.validate_authority()
        if any(d.restates_id == restated.id for d in history):
            raise ConflictError(
                f"decision {restated.id} was already restated: restate the correction"
            )
        changes = self.changes()
        if self.challenged_cvss_vector is not None and self.clear_severity:
            raise ValidationError(
                "a restatement replaces a severity level with a vector or clears it, not both"
            )
        recorded = restated.severity is not None and restated.assessment_id is None
        if self.clear_severity and not recorded:
            raise ValidationError("nothing to clear: the decision records no person's severity")
        if self.challenged_cvss_vector is not None and (
            self.challenged_cvss_vector == restated.challenged_cvss_vector
        ):
            raise ValidationError("the restatement changes nothing: the vector is already that")
        if not changes and self.challenged_cvss_vector is None and not self.clear_severity:
            raise ValidationError(
                "a restatement corrects at least one of "
                + ", ".join((*RESTATABLE, "challenged_cvss_vector", "clear_severity"))
            )
        by_id = {d.id: d for d in history}
        earlier, step = [], restated
        while step.restates_id is not None and (step := by_id.get(step.restates_id)) is not None:
            earlier.append(step)
        for field, value in changes.items():
            current = getattr(restated, field)
            if current is None:
                raise ValidationError(
                    f"nothing to restate: {field} has no value yet; record it instead"
                )
            if value == current:
                raise ValidationError(
                    f"the restatement changes nothing: {field} is already {value}"
                )
            if value in {getattr(d, field) for d in earlier} - {current}:
                raise ValidationError(
                    f"{field} {value} was already corrected away from; record why anew"
                )
        draft = restated.model_copy(
            update={
                **self.updates(restated),
                "id": None,
                "created_at": None,
                "assessment_id": None,
                "repository_ref_id": commit,
                "restates_id": restated.id,
                "auto_accept_tier": False,
                "actor": author.ref,
                "reason": self.reason,
                "ticket": self.ticket.strip(),
                "rationale": self.rationale,
                "occurred_at": at,
            }
        )
        return draft.model_copy(update={"statement_key": statement_key(draft)})


RESTATABLE = ("validity", "resolution", "evidence_grade", "fixed_repository_ref_id")
# core's own actor for a D18 re-application of an admitted challenged vector
REAPPLIER = "machine:traust-core-rating"
# core's own actor for a settled rebaseline's move (its `baseline_rewrite` from -> to)
REBASELINER = "machine:traust-core-rebaseline"
MOVE_FIELDS = (
    "from_fingerprint_algo",
    "from_fingerprint",
    "to_fingerprint_algo",
    "to_fingerprint",
    "move_assessment_id",
)
_JUDGED = (
    "finding_id",
    "assessment_id",
    "actor",
    "repository_ref_id",
    "restates_id",
    "fixed_repository_ref_id",
)


def statement_key(decision: Decision) -> StatementKey:
    """Hash normalized judged values without rewriting historical statement keys."""
    decision = Decision.model_validate(dict(decision))
    judged = {k: str(v) if (v := getattr(decision, k)) is not None else None for k in _JUDGED}
    if decision.challenged_cvss_vector is not None:  # only when set: historical keys never move
        judged["challenged_cvss_vector"] = decision.challenged_cvss_vector
    if decision.from_fingerprint is not None:  # a move, only when set: historical keys never move
        judged |= {
            k: str(v) if (v := getattr(decision, k)) is not None else None for k in MOVE_FIELDS
        }
    if decision.actor in (REAPPLIER, REBASELINER):  # each is its own transition, at its time
        judged["occurred_at"] = decision.occurred_at.astimezone(UTC).isoformat("T", "milliseconds")
    if decision.reason == DecisionReason.BASELINE_REWRITE:
        judged["artifact_id"] = str(decision.artifact_id) if decision.artifact_id else None
        judged["ticket"] = decision.ticket
    judged["classifiers"] = sorted(
        {
            (pair.enum, pair.value)
            for field, name in _CLASSIFIERS.items()
            if field != "source_channel" and (value := getattr(decision, field)) is not None
            for normalized in (contracts.normalize_enum(name, value),)
            if not normalized.dropped
            for pair in normalized.pairs
            if pair.enum in _CLASSIFIERS.values() and pair.enum != "source_channel"
        }
    )
    return StatementKey(sha256_hex(canonical_json(judged)))


class ReviewItem(Entity):
    finding_id: UUID
    decision_id: UUID | None = None
    resolved_by_decision_id: UUID | None = None
    reason: ReviewReason | str | None = Field(default=None, union_mode="left_to_right")
    status: ReviewItemStatus | str = Field(union_mode="left_to_right")


RATIONALE_MIN_LENGTH = 10
FUTURE_LIMIT = timedelta(hours=24)
_EVIDENCE_RANK = {value: rank for rank, value in enumerate(("E0", "E1", "E2", "E3"))}
_CLASSIFIERS = {
    "validity": "validity",
    "resolution": "disposition_resolution",
    "evidence_grade": "evidence_grade",
    "reason": "decision_reason",
    "severity": "severity",
    "source_channel": "source_channel",
}
_JUDGEMENTS = {
    "validity": frozenset(Validity),
    "resolution": frozenset(DispositionResolution),
    "severity": frozenset(Severity),
}
# the two refutations: the claim is wrong (false_positive), or a real issue does not apply
# here (not_affected). Both close a finding, take the same evidence and the same review gate;
# the validity stays distinct (contracts: validity, triage verdict)
REFUTED_VALIDITY = frozenset({Validity.FALSE_POSITIVE, Validity.NOT_AFFECTED})
_CLOSED_VALIDITY = REFUTED_VALIDITY
# a verified claim: what makes a weakness a hardening finding rather than an identified one
_AFFIRMED_VALIDITY = frozenset({Validity.CONFIRMED, Validity.TRUE_POSITIVE, Validity.CORRECTED})
_CLOSED_RESOLUTION = frozenset(
    {DispositionResolution.RESOLVED, DispositionResolution.RISK_ACCEPTED}
)


def validity_spellings(validity: Validity) -> tuple[str, ...]:
    """Every stored validity value that reads as `validity`: a historical `true_positive` or
    `hardening` decision is `confirmed`, since saved statements keep their original spelling."""
    target = contracts.EnumValue("validity", str(validity))
    return tuple(
        v
        for v in contracts.enum_values("validity")
        if target in contracts.normalize_enum("validity", v).pairs
    )


def normalize_finding(finding: Finding, history: Sequence[Decision]) -> Finding:
    """Interpret historical kind claims without rewriting the finding or decisions."""
    kind = kind_of(finding.kind, (decision.validity for decision in history))
    return (
        finding if kind == finding.kind else Finding.model_validate({**dict(finding), "kind": kind})
    )


@cache
def validity_kind_pairs(validity: str | None) -> tuple[str, ...]:
    """The finding-kind values a stored validity reads as, in crosswalk order — the last
    one a history carries wins. Memoized on the value: the vocabulary an estate spells
    bounds it, never its histories."""
    if validity is None:
        return ()
    return tuple(
        pair.value
        for pair in contracts.normalize_enum("validity", validity).pairs
        if pair.enum == "finding_kind"
    )


@cache
def normalize_kind(kind: str) -> str:
    """A stored finding kind's canonical spelling (itself when none maps)."""
    normalized = contracts.normalize_enum("finding_kind", kind)
    return next((pair.value for pair in normalized.pairs if pair.enum == "finding_kind"), kind)


def kind_of(kind: str | None, validities: Iterable[str | None]) -> str | None:
    """The kind a finding reads as: its own spelling normalized, else the last kind claim
    its raw validity history carries."""
    if kind is not None:
        return normalize_kind(kind)
    folded = None
    for validity in validities:
        for value in validity_kind_pairs(validity):
            folded = value
    return folded


_PROJECTION_FIELDS = (
    "folded_state",
    "folded_severity",
    "folded_decided",
    "folded_proven",
    "folded_unverified",
    "folded_policy_version",
)


def normalize_decision(decision: Decision) -> Decision:
    """Interpret historical classifiers without changing the saved statement or its key."""
    values = decision.model_dump()
    # serialization-excluded projection columns ride along unchanged
    values.update({field: getattr(decision, field) for field in _PROJECTION_FIELDS})
    values.update(
        {
            field: classifier
            for field, classifier in zip(
                _CLASSIFIERS,
                normalize_classifiers(
                    values["validity"],
                    values["resolution"],
                    values["evidence_grade"],
                    values["reason"],
                    values["severity"],
                    values["source_channel"],
                ),
                strict=True,
            )
        }
    )
    return Decision.model_validate(values)


def normalize_classifiers(
    validity: str | None,
    resolution: str | None,
    evidence_grade: str | None,
    reason: str | None,
    severity: str | None,
    source_channel: str | None,
) -> tuple[str | None, str | None, str | None, str | None, str | None, str | None]:
    """The classifier crosswalk `normalize_decision` applies, as the values alone: the
    owner of how historical spellings read, so a narrow census row normalizes without
    materializing a decision model per row."""
    values: dict[str, str | None] = {
        "validity": validity,
        "resolution": resolution,
        "evidence_grade": evidence_grade,
        "reason": reason,
        "severity": severity,
        "source_channel": source_channel,
    }
    fields = {name: field for field, name in _CLASSIFIERS.items()}
    for field, name in _CLASSIFIERS.items():
        if (value := values[field]) is None:
            continue
        normalized = contracts.normalize_enum(name, value)
        if normalized.dropped:
            values[field] = None
            continue
        for pair in normalized.pairs:
            target = fields.get(pair.enum)
            if target is not None and (target == field or values[target] is None):
                values[target] = pair.value
    return (
        values["validity"],
        values["resolution"],
        values["evidence_grade"],
        values["reason"],
        values["severity"],
        values["source_channel"],
    )


def _human_actor(actor: str | None) -> bool:
    return (actor or "").startswith(f"{ActorKind.HUMAN}:")


class FoldedDecision(Protocol):
    """The decision columns the D16 and challenge folds read: a `Decision`, or a census row."""

    @property
    def id(self) -> UUID | None: ...
    @property
    def restates_id(self) -> UUID | None: ...
    @property
    def assessment_id(self) -> UUID | None: ...
    @property
    def actor(self) -> str | None: ...
    @property
    def severity(self) -> str | None: ...
    @property
    def challenged_cvss_vector(self) -> str | None: ...
    @property
    def occurred_at(self) -> datetime: ...
    @property
    def created_at(self) -> datetime | None: ...


@dataclass(frozen=True, slots=True)
class _Statement:
    decision: Decision

    @property
    def at(self) -> datetime:
        return self.decision.occurred_at

    @property
    def human(self) -> bool:
        return _human_actor(self.decision.actor)

    @property
    def strength(self) -> int:
        return _EVIDENCE_RANK.get(self.decision.evidence_grade, len(_EVIDENCE_RANK))


def judgement_order(decisions: Iterable[Any]) -> list[Any]:
    """Restatements left out, oldest first: the pipeline every disposition fold reads,
    over anything carrying the decision columns a fold needs."""
    said = list(decisions)
    restated = {d.restates_id for d in said if d.restates_id}
    return sorted(
        (d for d in said if d.id is None or d.id not in restated),
        key=lambda d: (d.occurred_at, d.created_at is None, d.created_at or d.occurred_at),
    )


def effective_decisions(
    decisions: Sequence[Any], normalize: Callable[[Any], Any] = normalize_decision
) -> list[Any]:
    """Judgement order with corrections applied, using canonical classifier values; a
    narrow census supplies the crosswalk its rows read (`normalize_classifiers`)."""
    return [normalize(d) for d in judgement_order(decisions)]


def folded_resolutions(
    decisions: Sequence[Decision], on_default_line: Mapping[UUID | None, bool]
) -> list[Decision]:
    """The resolving decisions `Disposition.fold` reads resolution from: the default line's,
    else the line-free ones."""
    return [s.decision for s in _on_line(_statements(decisions), on_default_line)]


def _statements(
    decisions: Sequence[Any], normalize: Callable[[Any], Any] = normalize_decision
) -> list[_Statement]:
    return [
        _Statement(d)
        for d in effective_decisions(decisions, normalize)
        if any(getattr(d, field) is not None for field in _JUDGEMENTS)
        or getattr(d, "challenged_cvss_vector", None) is not None
    ]


def _strongest(statements: Sequence[_Statement], field: str) -> _Statement | None:
    candidates = [s for s in statements if getattr(s.decision, field) in _JUDGEMENTS[field]]
    if not candidates:
        return None
    strength = min(s.strength for s in candidates)
    return next(s for s in reversed(candidates) if s.strength == strength)


def weighed_refutation(decisions: Sequence[Any]) -> Any | None:
    """The refutation `Disposition.fold` weighs: among the ones it accepts (a person's, or an
    auto-accepted machine one) the strongest evidence grade, latest within it; with none
    accepted, the strongest of all refutations, so a machine-only refutation still has one."""
    refutations = [s for s in _statements(decisions) if s.decision.validity in REFUTED_VALIDITY]
    accepted = [s for s in refutations if s.human or s.decision.auto_accept_tier]
    chosen = _strongest(accepted or refutations, "validity")
    return chosen.decision if chosen else None


def _on_line(said: Sequence[_Statement], lines: Mapping[UUID | None, bool]) -> list[_Statement]:
    resolving = [s for s in said if s.decision.resolution in _JUDGEMENTS["resolution"]]
    default = [s for s in resolving if lines.get(s.decision.id)]
    return default or [s for s in resolving if s.decision.id not in lines]


def refuse_new_level(decision: Decision, history: Sequence[Decision]) -> None:
    """D16: nobody sets a severity level. The only new row carrying one is a restatement of a
    person's pre-D16 decision for another field, which carries its level over unchanged."""
    if decision.severity is None:
        return
    restated = next(
        (d for d in history if decision.restates_id is not None and d.id == decision.restates_id),
        None,
    )
    if (
        restated is None
        or restated.assessment_id is not None
        or normalize_decision(restated).severity != normalize_decision(decision).severity
    ):
        raise ValidationError(
            f"decision on finding {decision.finding_id}: a severity level is never recorded; "
            "a severity changes only through a vector the calculator scores"
        )


def refuse_scored_twice(decision: Decision) -> None:
    """The score contract: a challenged vector is scored by the calculator, so the decision
    holding it never also carries a severity."""
    if decision.severity is not None and decision.challenged_cvss_vector is not None:
        raise ValidationError(
            f"decision on finding {decision.finding_id}: a challenged CVSS vector carries no "
            "severity; the calculator scores the vector"
        )


def _admit_statement(
    history: Sequence[Decision], decision: Decision, actor: Principal | None, now: datetime
) -> None:
    if actor is None or decision.actor != actor.ref:
        raise ForbiddenError("a direct statement is made by the calling principal, as its actor")
    if not actor.is_verified_human():
        raise ForbiddenError(f"{actor.ref}: a direct statement needs a verified human")
    if len((decision.rationale or "").strip()) < RATIONALE_MIN_LENGTH:
        raise ValidationError(f"a rationale of at least {RATIONALE_MIN_LENGTH} characters")
    if decision.challenged_cvss_vector is None and all(
        getattr(decision, field) is None for field in _JUDGEMENTS
    ):
        raise ValidationError(
            "a direct statement selects validity or resolution, or countersigns a vector"
        )
    if decision.occurred_at.tzinfo is None or decision.occurred_at.utcoffset() is None:
        raise ValidationError("a decision occurred_at must include a timezone")
    if decision.occurred_at > now + FUTURE_LIMIT:
        raise ValidationError(f"occurred_at {decision.occurred_at} is more than a day ahead")
    said = _statements(history)
    if decision.challenged_cvss_vector is not None and history:
        # D16, D17: a person confirms an evidenced proposal; never types or edits a vector
        # (with no history this is the shape check; the decision service checks it again
        # against the finding's history, where an empty one has nothing to countersign)
        proposal = _proposal(said, _by_id(history))
        if (
            proposal is None
            or proposal.decision.challenged_cvss_vector != decision.challenged_cvss_vector
        ):
            raise ForbiddenError(
                f"{actor.ref}: a person countersigns the finding's pending challenged vector "
                "as proposed, never a vector of their own"
            )
    if decision.validity in REFUTED_VALIDITY:
        proven = any(s.strength == 0 and s.decision.validity == Validity.CONFIRMED for s in said)
        if proven and any(
            s.human and s.decision.validity in REFUTED_VALIDITY and s.decision.actor == actor.ref
            for s in said
        ):
            raise ForbiddenError(
                f"{actor.ref}: execution confirmed this finding; "
                "a second verified human must concur"
            )


Decisions = Mapping[UUID | None, FoldedDecision]


def _by_id(decisions: Sequence[FoldedDecision]) -> dict[UUID | None, FoldedDecision]:
    return {d.id: d for d in decisions if d.id is not None}


def _origin(row: FoldedDecision, by_id: Decisions) -> FoldedDecision:
    """The decision that first recorded `row`'s level: back along restatements carrying it (a
    restatement for another field copied it, before D16 an assessor's too)."""
    first = row
    while (prior := by_id.get(first.restates_id)) is not None and prior.severity == row.severity:
        first = prior
    return first


def _persons_level(row: FoldedDecision, by_id: Decisions) -> bool:
    """A level a person recorded before D16, never an assessor's (a cloud-config rubric level,
    read as its occurrence's reported level), even carried onto a restatement's row."""
    return row.severity is not None and _origin(row, by_id).assessment_id is None


def judging(decisions: Sequence[Any]) -> list[Any]:
    """The decisions a fold reads: those judging validity, severity, resolution or a vector, and
    a restatement that took a level away (a clear of a severity-only decision drops it)."""
    leveled = {d.id for d in decisions if d.id is not None and d.severity is not None}
    return [
        d
        for d in decisions
        if d.validity is not None
        or d.severity is not None
        or d.resolution is not None
        or d.challenged_cvss_vector is not None
        or (d.restates_id is not None and d.restates_id in leveled)
    ]


def persons_level(row: FoldedDecision, decisions: Sequence[FoldedDecision]) -> bool:
    """Whether `row` carries a level a person recorded before D16 (`_persons_level`)."""
    return _persons_level(row, _by_id(decisions))


def _legacy_levels(
    by_id: Decisions, effective: Sequence[FoldedDecision], settled: Collection[UUID]
) -> list[tuple[FoldedDecision, bool]]:
    """The pre-D16 levels a person recorded that an administrator's restatement has since
    replaced with a vector or cleared, each with whether it was cleared: each still holds until
    its replacement applies (D16, third round), so the fold keeps the decision that carried it.
    One whose review settled on the restatement's row no longer counts."""
    found = []
    for row in effective:
        if row.severity is not None or row.restates_id is None or row.id in settled:
            continue
        step = row
        while (prior := by_id.get(step.restates_id)) is not None:
            if prior.severity is not None:
                if _persons_level(prior, by_id):
                    found.append((prior, row.challenged_cvss_vector is None))
                break
            step = prior
    return found


def _assessed_levels(
    decisions: Sequence[FoldedDecision], by_id: Decisions, normalize: Callable[[Any], Any]
) -> dict[UUID, Severity]:
    levels: dict[UUID, Severity] = {}
    held = [d for d in decisions if d.severity is not None]
    for d in sorted(held, key=lambda d: (d.occurred_at, d.created_at or d.occurred_at)):
        assessment = _origin(d, by_id).assessment_id
        severity = normalize(d).severity
        if assessment is not None and severity in _JUDGEMENTS["severity"]:
            levels[assessment] = Severity(severity)
    return levels


def introducer(proposal: FoldedDecision, decisions: Sequence[FoldedDecision]) -> FoldedDecision:
    """The decision that first proposed `proposal`'s vector: back along its restatements while
    the restated one carries the same vector (a restatement for another field carries it)."""
    return _introducer(proposal, _by_id(decisions))


def _introducer(proposal: FoldedDecision, by_id: Decisions) -> FoldedDecision:
    first = proposal
    while (
        restated := by_id.get(first.restates_id)
    ) is not None and restated.challenged_cvss_vector == proposal.challenged_cvss_vector:
        first = restated
    return first


def proposes(row: FoldedDecision, by_id: Decisions) -> bool:
    """A challenged vector proposal: a machine's, or an administrator's override (a restatement
    that introduced its vector), however restated since. A person's other vector statement,
    a restatement carrying a countersign's vector included, only countersigns."""
    if row.challenged_cvss_vector is None:
        return False
    first = _introducer(row, by_id)
    return not _human_actor(first.actor) or first.restates_id is not None


def _proposal(said: Sequence[_Statement], by_id: Decisions) -> _Statement | None:
    """The challenged vector the statements admitted: a machine's (triage, validation, fuzzing,
    or core's re-application) or an administrator's override, strongest evidence first, latest
    within it. A person's other vector statement is only ever a countersign of one."""
    machine = [s for s in said if proposes(s.decision, by_id)]
    if not machine:
        return None
    strength = min(s.strength for s in machine)
    return next(s for s in reversed(machine) if s.strength == strength)


class DispositionChallenge(Model):
    """A finding's admitted challenged vector (D13) as the fold reads it: the vector, the
    decision holding it, and the vectors a person countersigned since it was proposed (D17).
    Its score, band and whether it applies are `RatingPolicy`'s (D9)."""

    vector: str
    decision_id: UUID | None = None
    countersigned: tuple[str, ...] = ()

    @classmethod
    def of(
        cls, said: Sequence[_Statement], by_id: Decisions | None = None
    ) -> DispositionChallenge | None:
        by_id = by_id if by_id is not None else _by_id([s.decision for s in said])
        proposal = _proposal(said, by_id)
        if proposal is None:
            return None
        since = _introducer(proposal.decision, by_id).occurred_at
        signed = {
            s.decision.challenged_cvss_vector
            for s in said
            if s.human
            and not proposes(s.decision, by_id)
            and s.decision.challenged_cvss_vector
            and s.at >= since
        }
        return cls(
            vector=proposal.decision.challenged_cvss_vector,
            decision_id=proposal.decision.id,
            countersigned=tuple(sorted(signed)),
        )


class Disposition(Model):
    """A finding's merged judgement, ordered only by explicit E0-E3 evidence strength."""

    finding_id: UUID
    line: str | None = None
    validity: Validity | None = None
    resolution: DispositionResolution | None = None
    assurance: DispositionAssurance
    conflict: bool = False
    fp_overridden: bool = False
    fp_reassertion_blocked: bool = False
    awaiting_signoff: bool = False
    severity: Severity | None = None
    last_decision_at: datetime | None = None
    # the fold's admitted challenged vector: rating input, served as the view's cvss.challenge
    challenge: DispositionChallenge | None = Field(default=None, exclude=True)
    # `severity` is a pre-D16 level an administrator's restatement cleared: it holds only while
    # the clear would lower the finding without a countersign (D17); `RatingPolicy` decides
    severity_cleared: bool = Field(default=False, exclude=True)
    # each assessment's own level (a cloud-config audit's rubric level, recorded before D16 as
    # a decision): its occurrence's reported level, never a judgement (D16, second round)
    assessed: Mapping[UUID, Severity] = Field(default_factory=dict, exclude=True)

    @classmethod
    def fold(
        cls,
        finding_id: UUID,
        decisions: Sequence[Any],
        on_default_line: Mapping[UUID | None, bool] | None = None,
        *,
        normalize: Callable[[Any], Any] = normalize_decision,
        settled: Collection[UUID] = (),
    ) -> Disposition:
        """`on_default_line`: decision id -> judged on the default line (True) or another named
        line (False); absent decisions are tied to no line. Resolution reads the default line's
        answers first, then the line-free ones; validity and severity hold on every line.
        `normalize`: how a decision's classifiers canonicalize — models by default, a
        census's narrow rows through the same crosswalk (`normalize_classifiers`). `settled`:
        the decisions whose `severity_without_evidence` review settled, whose pre-D16 level no
        longer counts (D16)."""
        said = _statements(decisions, normalize)
        effective = effective_decisions(decisions, normalize)
        confirmed = Validity.CONFIRMED
        valid = [s for s in said if s.decision.validity in _JUDGEMENTS["validity"]]
        refuted = REFUTED_VALIDITY
        eligible = [
            s
            for s in valid
            if s.decision.validity not in refuted or s.human or s.decision.auto_accept_tier
        ]
        chosen = _strongest(eligible, "validity")
        validity = chosen.decision.validity if chosen else None
        overridden = blocked = False
        proof = _strongest([s for s in eligible if s.decision.validity not in refuted], "validity")
        if proof is not None and proof.strength == 0 and proof.decision.validity == confirmed:
            human_fp = [s for s in valid if s.human and s.decision.validity in refuted]
            overridden = any(s.at <= proof.at for s in human_fp)
            later = [s for s in human_fp if s.at > proof.at and s.strength == 0]
            if len({s.decision.actor for s in later}) >= 2:
                # the latest refutation's own validity: false_positive or not_affected
                # ties on occurrence time go to the later statement (history order)
                latest = max(enumerate(later), key=lambda e: (e[1].at, e[0]))[1]
                validity, overridden = latest.decision.validity, False
            else:
                validity = confirmed
                blocked = bool(later)
        seen = {s.decision.validity for s in valid}
        conflict = confirmed in seen and bool(refuted & seen)
        awaiting = (
            any(
                s.decision.validity in refuted and not s.human and not s.decision.auto_accept_tier
                for s in valid
            )
            and validity not in refuted
            and not any(s.human for s in valid)
            and not conflict
        )
        strength = min((s.strength for s in said), default=len(_EVIDENCE_RANK))
        assurance = (
            DispositionAssurance.EXECUTION_PROVEN,
            DispositionAssurance.HUMAN_REVIEWED,
            DispositionAssurance.MACHINE_VERIFIED,
            DispositionAssurance.CLAIMED,
            DispositionAssurance.CLAIMED,
        )[strength]
        on_line = _on_line(said, on_default_line or {})
        resolved = _strongest(on_line, "resolution")
        accepted = [
            s
            for s in on_line
            if s.human and s.decision.resolution == DispositionResolution.RISK_ACCEPTED
        ]
        if accepted and (resolved is None or accepted[-1].at >= resolved.at):
            resolved = accepted[-1]
        by_id = _by_id(decisions)
        replaced = [
            (_Statement(normalize(d)), c) for d, c in _legacy_levels(by_id, effective, settled)
        ]
        cleared = {id(s) for s, c in replaced if c}
        levels = [s for s, _ in replaced] + [
            s
            for s in said
            if s.decision.severity in _JUDGEMENTS["severity"]
            and s.decision.id not in settled
            and _persons_level(by_id.get(s.decision.id, s.decision), by_id)
        ]
        rated = _strongest(sorted(levels, key=lambda s: s.at), "severity")
        return cls(
            finding_id=finding_id,
            validity=validity,
            resolution=resolved.decision.resolution if resolved else None,
            assurance=assurance,
            conflict=conflict,
            fp_overridden=overridden,
            fp_reassertion_blocked=blocked,
            awaiting_signoff=awaiting,
            severity=rated.decision.severity if rated else None,
            last_decision_at=said[-1].at if said else None,
            challenge=DispositionChallenge.of(said, by_id),
            severity_cleared=rated is not None and id(rated) in cleared,
            assessed=_assessed_levels(decisions, by_id, normalize),
        )

    @classmethod
    def admit(
        cls, history: Sequence[Decision], decision: Decision, actor: Principal | None, now: datetime
    ) -> Disposition:
        refuse_scored_twice(decision)
        if decision.assessment_id is None:
            _admit_statement(history, decision, actor, now)
        said = _statements(history)
        draft = _Statement(normalize_decision(decision))
        for field in ("validity", "severity", "resolution"):
            value = getattr(draft.decision, field)
            if field == "resolution" and value == DispositionResolution.RISK_ACCEPTED:
                continue
            current = _strongest(said, field)
            if (
                value is not None
                and current is not None
                and value != getattr(current.decision, field)
                and draft.strength > current.strength
            ):
                raise ValidationError(f"weaker or ungraded evidence cannot override {field}")
        if draft.decision.challenged_cvss_vector is not None and not draft.human:
            current = _proposal(said, _by_id(history))
            if (
                current is not None
                and draft.decision.challenged_cvss_vector != current.decision.challenged_cvss_vector
                and draft.strength > current.strength
            ):
                raise ValidationError(
                    "weaker or ungraded evidence cannot override a challenged vector"
                )
        return cls.fold(decision.finding_id, [*history, decision])

    def is_open(self) -> bool:
        """Not affirmatively closed."""
        return self.validity not in _CLOSED_VALIDITY and self.resolution not in _CLOSED_RESOLUTION


class Precedent(Model):
    decision: Decision
    similarity: float
    reason: PrecedentReason


class SeverityBasis(StrEnum):
    """Which source won a finding's severity label: the CVSS band the vector computes, the
    scanner's word for an unscored finding, a judgement's re-rating, or nothing."""

    COMPUTED = "computed"
    SCANNER = "scanner"
    JUDGEMENT = "judgement"
    UNRATED = "unrated"
    AUTHORITY = "authority"
    # an applied challenged vector's band (D13): over an advisory's published Base vector,
    # or a finding with no advisory's corrected Base vector
    ENVIRONMENTAL = "environmental"
    CORRECTED_BASE = "corrected_base"


class ChallengeStatus(StrEnum):
    """Whether an admitted challenged vector applies, awaits a countersign (D17) or awaits a
    published Base (D2): contracts `cvss_challenge.status`."""

    APPLIED = "applied"
    AWAITING_SIGNOFF = "awaiting_signoff"
    AWAITING_BASE = "awaiting_base"


class CvssChallenge(Model):
    """An admitted challenged vector as consumers render it (contracts `cvss_challenge`): the
    calculator's score and band, whether it applies, awaits a countersign (D17) or awaits a
    published Base (D2), and what a re-application dropped (D18)."""

    vector: str
    score: Decimal | None
    severity: Severity
    basis: SeverityBasis
    status: ChallengeStatus
    decision_id: UUID | None
    dropped: tuple[DroppedMetric, ...] = ()

    @pydantic.field_serializer("score", when_used="json")
    def _score(self, value: Decimal | None) -> str | None:
        return None if value is None else canonical_decimal(value)

    @pydantic.field_serializer("dropped", when_used="json")
    def _dropped(self, value: tuple[DroppedMetric, ...]) -> list[dict[str, str]]:
        return [
            {"metric": d.metric, "prior_value": d.prior_value, "reason": d.reason} for d in value
        ]


class FindingCvss(Model):
    """A finding's CVSS as consumers render it: the occurrence's score and vector, the severity
    the vector computes, which source won the effective severity, and every authority's say."""

    score: Decimal | None
    vector: str | None
    severity: Severity | None
    basis: SeverityBasis
    authority_scores: tuple[CvssStatement, ...] = ()
    selected: SelectedCvss | None = None
    conflict: bool = False
    challenge: CvssChallenge | None = None
    # the score behind the effective severity, as `RatingPolicy.counted_score` decides
    counted: Decimal | None = Field(default=None, exclude=True)

    @property
    def effective_score(self) -> Decimal | None:
        """The score behind the effective severity: an applied challenge's, else the published
        one. The SLA floor and the risk weight read it."""
        return self.counted

    @property
    def published_score(self) -> Decimal | None:
        """The score `effective_source` stated: the selected authority's, else the report's."""
        return self.selected.score if self.selected is not None else self.score

    @property
    def effective_source(self) -> CvssSource | None:
        """Who stated `published_score`; None exactly when it is None."""
        if self.published_score is None:
            return None
        return self.selected.source if self.selected is not None else CvssSource.SCANNER

    @property
    def effective_publisher(self) -> CvssPublisher | None:
        """The vendor `effective_source` names, when it is a vendor's statement."""
        return self.selected.publisher if self.selected is not None else None

    @pydantic.field_serializer("score", when_used="json")
    def _score(self, value: Decimal | None) -> str | None:
        # the same exact score from every backend: SQLite reads 0E-10 and 7.5000000000
        return canonical_decimal(value)


class FindingEvidence(Model):
    """A code block the report quotes for a finding (`findings[].evidence[]`)."""

    code: str
    language: str | None = None
    caption: str | None = None


class FindingView(Model):
    finding: Finding
    occurrence: Occurrence | None = None
    disposition: Disposition | None = None
    effective_severity: Severity | None = None
    cvss: FindingCvss | None = None
    sla_due: datetime | None = None
    # When the reporting assessments ran (the occurrence→assessment join, the
    # same clock the census reads for its SLA `first`): None only on a finding
    # no assessment has reported yet.
    first_reported_at: datetime | None = None
    last_reported_at: datetime | None = None
    # The drawer's substance: the accepted claim's description, else the report's prose for
    # the finding — None when neither states one (the finding row never carried it).
    description: str | None = None
    locations: tuple[Location | ClaimLocation, ...] = ()
    cwes: tuple[str, ...] = ()
    labels: tuple[FindingLabel, ...] = ()
    # The report row the finding's occurrence was recorded from: its quoted evidence and
    # remediation text; empty when no report states the finding (an imported one, say).
    evidence: tuple[FindingEvidence, ...] = ()
    remediation: str | None = None

    @property
    def cvss_score(self) -> Decimal | None:
        """The published score `cvss_source` stated; an applied challenge's own score is
        `cvss.challenge.score`, never this."""
        if self.cvss is not None:
            return self.cvss.published_score
        return self.occurrence.cvss_score if self.occurrence is not None else None

    @property
    def effective_cvss_score(self) -> Decimal | None:
        """The score behind `effective_severity`: what the SLA floor and the risk weight read."""
        if self.cvss is not None:
            return self.cvss.effective_score
        return self.occurrence.cvss_score if self.occurrence is not None else None

    @property
    def cvss_source(self) -> CvssSource | None:
        """Who stated `cvss_score`; None exactly when it is None."""
        if self.cvss is not None:
            return self.cvss.effective_source
        return CvssSource.SCANNER if self.cvss_score is not None else None

    @property
    def cvss_publisher(self) -> CvssPublisher | None:
        """The vendor that stated `cvss_score`; None unless `cvss_source` is a vendor."""
        return self.cvss.effective_publisher if self.cvss is not None else None

    def label(self, taxonomy: str) -> str | None:
        return next((fl.label for fl in self.labels if fl.taxonomy == taxonomy), None)

    def is_open(self) -> bool:
        return self.disposition is None or self.disposition.is_open()

    def exposure(self) -> str:
        """The census classification a cross-repository worklist cuts by: false_positive
        (with not_affected, the other refutation, in the same refuted bucket) and hardening
        are validity states, closed is an affirmative resolution (resolved or risk accepted),
        everything else is open — including a finding no decision has touched. This is the
        worklist's own
        vocabulary (narrower than `state`, which separates accepted from resolved and
        folds weaknesses into hardening); `FindingSetFilter.keeps` narrows by it."""
        if self.disposition is not None:
            if self.disposition.validity in REFUTED_VALIDITY:
                # the worklist's refuted bucket, as SCI's coreExposureClass and the state
                # fold group them; the validity itself stays distinct
                return "false_positive"
            if self.disposition.validity == Validity.HARDENING:
                return "hardening"
            if self.disposition.resolution in (
                DispositionResolution.RESOLVED,
                DispositionResolution.RISK_ACCEPTED,
            ):
                return "closed"
        return "open"

    def state(self) -> FindingState:
        """The workflow state (`finding_state`): kind alone never decides."""
        return finding_state(self.finding.kind, self.disposition)

    def is_not_affected(self) -> bool:
        """Closed (state false_positive) as a real issue that does not apply here, not as a
        wrong claim: counts that report false positives leave it out."""
        return self.disposition is not None and self.disposition.validity == Validity.NOT_AFFECTED


class FindingClock(Model):
    """When a finding was first reported, first judged, first filed in a tracker and (when it
    stands resolved) last resolved: what SLA clocks start and stop on."""

    view: FindingView
    reported_at: datetime | None = None
    decided_at: datetime | None = None
    filed_at: datetime | None = None
    resolved_at: datetime | None = None


class FindingFix(Model):
    """A finding a standing decision says was fixed on a commit, with the commit it was last
    reported on before that, where that report placed it, and the fixing decision's rationale."""

    view: FindingView
    reported_ref_id: UUID
    reported_locations: tuple[Location, ...]
    fixed_ref_id: UUID
    rationale: str | None = None


class ReviewCase(Model):
    """One thing for a person: a fold state on a finding, or a pending review item. The
    optional `view` carries the display fields a queue row renders (title, effective
    severity, kind, cwes, locations) assembled by the queue's own fold — the facts the
    fold already loaded, plus one bounded locations read — so a consumer serves its
    queue without one finding-detail call per case. Absent on cases a fold could not
    assemble a view for; the case itself is still the actionable datum."""

    kind: ReviewCaseKind
    finding_id: UUID
    repository_id: UUID
    since: datetime
    disposition: Disposition | None = None
    review_item: ReviewItem | None = None
    view: FindingView | None = None


class ReviewItemCase(Model):
    review_item: ReviewItem
    finding: FindingView
    history: tuple[Decision, ...] = ()
    external_refs: tuple[FindingExternalRef, ...] = ()
    evidence_artifact_ids: tuple[UUID, ...] = ()


class SurfaceCoverage(Model):
    """One review surface after merging the audit and the scans that followed it."""

    status: str
    finding_ids: tuple[UUID, ...] = ()
    labels: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


class SubjectRef(Model):
    """What a skill works on: a commit of a repository, and the assessment when there is one."""

    repository_id: UUID
    repository_url: str
    repository_ref_id: UUID
    sha: str
    assessment_id: UUID | None = None


class FindingContext(Model):
    baseline: tuple[FindingView, ...] = ()
    precedents: tuple[Precedent, ...] = ()


class SkillInput(Model):
    subject: SubjectRef
    findings: FindingContext
    prepared_at: datetime


class FindingDependency(Model):
    """A report or scan row's `finding.dependency` block as its document states it."""

    advisory: str
    module: str
    ecosystem: Ecosystem | None = None
    purl: str | None = None
    vulnerable_range: str | None = None
    fixed_version: str | None = None
    installed_version: str | None = None
    evidence_level: DependencyEvidenceLevel | None = None
    classification: ImpactClassification | None = None
    impact_artifact: str | None = None
    # a filed match whose impact row would eliminate it: why it stands (contracts gap)
    gap: DependencyGap | None = None
    # forked or vendored code kept in the repository, not an imported package (contracts#215)
    fork: StrictBool | None = None


class StatedRow(Dto):
    """A report or scan row's advisory evidence, parsed from the document at the edge: its
    `advisory_backed` marker and `dependency` block, the row's other fields ignored."""

    advisory_backed: StrictBool | None = None
    dependency: FindingDependency | None = None


class StatedAdvisory(Model):
    """What the assessment's own row states of the finding's advisory: its `advisory_backed`
    marker and `dependency` block (None: the row states it not)."""

    advisory_backed: bool | None = None
    dependency: FindingDependency | None = None

    @classmethod
    def of_row(cls, row: StatedRow) -> StatedAdvisory:
        return cls(advisory_backed=row.advisory_backed, dependency=row.dependency)


class TriageItem(Model):
    """One reported finding to judge: the finding, how this assessment reported it, and where.
    `stated` is the advisory evidence of every row of the assessment's report or scan bound
    to it, in row order (one exposure may span pins); None when no readable row is bound, so
    an absent gap is unknown, never known absent. When the evidence is incomplete (a bound row
    or a whole document can't be read, or a row binds this finding and another at once), the
    readable rows stand
    only if one of them states a gap (nothing missing can take a gap away); otherwise `stated`
    is None."""

    finding: Finding
    # the finding's dependency is forked or vendored code, not an imported package
    fork: bool = False
    occurrence: Occurrence
    locations: tuple[Location, ...] = ()
    precedents: tuple[Precedent, ...] = ()
    stated: tuple[StatedAdvisory, ...] | None = None


class TriageInput(SkillInput):
    assessor: str
    items: tuple[TriageItem, ...]


class TriageRecordResult(Model):
    assessment_id: UUID
    artifact_id: UUID
    decisions: list[Decision]


class FindingSeriesPoint(Model):
    bucket: datetime
    open_by_severity: Mapping[ScannerSeverity, int]
    new: int
    resolved: int
    accepted: int
    hardening: int
    false_positives: int
    regressions: int
    decisions: int = 0  # recorded within the bucket
    mttr_days: float | None = None
    risk_index: float | None
    accepted_risk_index: float | None = 0.0
