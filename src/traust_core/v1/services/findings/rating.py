from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Protocol

import pydantic

from traust_core.v1.models.assessment import Threat
from traust_core.v1.models.base import Model
from traust_core.v1.models.cvss import (
    AuthorityCvss,
    CvssScore,
    CvssSource,
    EffectiveCvss,
    severity_of,
)
from traust_core.v1.models.findings import (
    LIKELIHOOD_FACTORS,
    CvssChallenge,
    Disposition,
    DroppedMetric,
    FindingCvss,
    Occurrence,
    RatingInputs,
    RiskLevel,
    RiskRating,
    SeverityBasis,
)
from traust_core.v1.models.vocabulary import (
    OwaspImpactBasis,
    RiskRatingBand,
    ScannerSeverity,
    Severity,
)
from traust_core.v1.services.findings import challenge as challenged
from traust_core.v1.services.findings.cvss import authority_cvss

_DEFAULT_RESOLVE_DAYS: Mapping[Severity, int | None] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 60,
    Severity.MEDIUM: 90,
    Severity.LOW: None,
}
# CVSS v3 band midpoints for a finding its report gave no score (build_trends' risk index).
_BAND_MIDPOINT: Mapping[Severity, float] = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 2.0,
    Severity.INFORMATIONAL: 0.0,
}


# OWASP Risk Rating Methodology (https://owasp.org/www-community/OWASP_Risk_Rating_Methodology,
# CC BY-SA 4.0), reimplemented; CVSS v3 metric tables: build_trends' methodology 1.1.0.
_SEVERITY_TABLE: Mapping[tuple[RiskLevel, RiskLevel], str] = {
    ("high", "low"): "medium",
    ("high", "medium"): "high",
    ("high", "high"): "critical",
    ("medium", "low"): "low",
    ("medium", "medium"): "medium",
    ("medium", "high"): "high",
    ("low", "low"): "note",
    ("low", "medium"): "low",
    ("low", "high"): "medium",
}
_CVSS_LIKELIHOOD: Mapping[str, Mapping[str, int]] = {
    "AV": {"N": 9, "A": 7, "L": 5, "P": 3},
    "AC": {"L": 9, "H": 3},
    "PR": {"N": 9, "L": 5, "H": 2},
    "UI": {"N": 9, "R": 4},
}
_CVSS_IMPACT: Mapping[str, Mapping[str, int]] = {
    m: {"H": 9, "L": 4, "N": 0} for m in ("C", "I", "A")
}
_DEFAULT_LIKELIHOOD = 4.5
_SEVERITY_IMPACT: Mapping[Severity, float] = {
    Severity.CRITICAL: 9.0,
    Severity.HIGH: 7.0,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.0,
    Severity.INFORMATIONAL: 0.0,
}
_KEV_SCORE = 9
_EPSS_BANDS = ((0.5, 9), (0.1, 7), (0.01, 5), (0.0, 2))
# Legacy threat-model labels onto OWASP levels, for ordering unrated threats only.
THREAT_IMPACT_LEVEL: Mapping[str, RiskLevel] = {
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "high",
    "existential": "high",
}
THREAT_LIKELIHOOD_LEVEL: Mapping[str, RiskLevel] = {
    "very_rare": "low",
    "rare": "low",
    "possible": "medium",
    "likely": "high",
    "almost_certain": "high",
}
_PRECISION = 3


def risk_level(score: float) -> RiskLevel:
    """low below 3, medium below 6, otherwise high."""
    return "low" if score < 3 else "medium" if score < 6 else "high"


def risk_band(impact: RiskLevel, likelihood: RiskLevel) -> RiskRatingBand:
    return RiskRatingBand(_SEVERITY_TABLE[(impact, likelihood)])


def _mean(scores: Sequence[float]) -> float:
    return sum(scores) / len(scores)


class CvssFloor(Model):
    """Any finding at or above `threshold` CVSS gets `resolve_days`, whatever its severity."""

    threshold: Decimal
    resolve_days: int


class SlaConfig(Model):
    """Days to resolve per severity; a severity mapped to None, or not listed, has no deadline."""

    resolve_days: Mapping[Severity, int | None] = pydantic.Field(
        default_factory=lambda: dict(_DEFAULT_RESOLVE_DAYS)
    )
    cvss_floor: CvssFloor | None = None


class RatingConfig(Model):
    sla: SlaConfig = SlaConfig()


class SeverityLabel(Model):
    """The severity a finding shows, and which source won it: the selected authority's band,
    the CVSS band a scored occurrence computes, the scanner's word, or a judgement's re-rating."""

    severity: Severity | None
    basis: SeverityBasis


def rated_occurrence(reported: Sequence[Occurrence]) -> Occurrence | None:
    """The occurrence a finding is rated from, `reported` in report order: the newest that
    carries a CVSS vector or score, else the newest. A later occurrence with no CVSS (an impact
    analysis's, filed under a report's exposure identity) never hides an earlier score, and
    none is invented for it. The views, the census and the decision stamp all rate from this."""
    scored = [o for o in reported if o.cvss_vector or o.cvss_score is not None]
    return scored[-1] if scored else reported[-1] if reported else None


def finding_cvss(
    occurrence: Occurrence | None,
    label: SeverityLabel,
    picked: EffectiveCvss | None = None,
    challenge: challenged.ChallengeState | None = None,
) -> FindingCvss | None:
    """The cvss block for a finding shown with `occurrence`: its score, vector and computed
    severity, the label's basis, (`picked`) every authority's statement and the selected one,
    and (`challenge`) its admitted challenged vector."""
    if occurrence is None:
        return None
    said = authority_cvss(picked) if picked is not None else AuthorityCvss()
    return FindingCvss(
        counted=RatingPolicy.counted_score(
            occurrence, picked.chosen if picked is not None else None, challenge
        ),
        score=occurrence.cvss_score,
        vector=occurrence.cvss_vector,
        severity=severity_of(occurrence.cvss_vector),
        basis=label.basis,
        authority_scores=said.authority_scores,
        selected=said.selected,
        conflict=said.conflict,
        challenge=None
        if challenge is None
        else CvssChallenge(
            vector=challenge.vector,
            score=challenge.score,
            severity=challenge.severity,
            basis=SeverityBasis(challenge.basis),
            status=challenge.status,  # type: ignore[arg-type]
            decision_id=challenge.decision_id,
            dropped=challenge.dropped,
        ),
    )


class Scored(Protocol):
    """What `counted_score` reads of a report: an `Occurrence`, or a census row."""

    @property
    def cvss_score(self) -> Decimal | None: ...


class RatingPolicy:
    def __init__(self, config: RatingConfig) -> None:
        self._config = config

    def rate(self, inputs: RatingInputs) -> RiskRating:
        """The OWASP rating: from a person's factor scores when given, else derived from the
        CVSS v3 vector (plus KEV / EPSS as one more likelihood factor), else from severity."""
        if (f := inputs.factors) is not None:
            basis = f.impact_basis()
            likelihood = _mean([f.likelihood[n] for n in LIKELIHOOD_FACTORS])
            impact_factors = f.business if basis == "business" else f.technical
            impact = _mean(list(impact_factors.values()))  # type: ignore[union-attr]
            return self._rating(likelihood, impact, basis)
        assert inputs.severity is not None  # RatingInputs needs factors or a severity
        metrics = _cvss_metrics(inputs.cvss_vector)
        likely = [t[metrics[m]] for m, t in _CVSS_LIKELIHOOD.items() if metrics.get(m) in t]
        if (exploited := _exploit_score(inputs.kev, inputs.epss)) is not None:
            likely.append(exploited)
        hurts = [t[metrics[m]] for m, t in _CVSS_IMPACT.items() if metrics.get(m) in t]
        return self._rating(
            _mean(likely) if likely else _DEFAULT_LIKELIHOOD,
            _mean(hurts) if hurts else _SEVERITY_IMPACT[inputs.severity],
            OwaspImpactBasis("technical") if hurts else None,
        )

    def _rating(
        self, likelihood: float, impact: float, basis: OwaspImpactBasis | None
    ) -> RiskRating:
        lk, im = risk_level(likelihood), risk_level(impact)
        return RiskRating(
            likelihood=round(likelihood, _PRECISION),
            likelihood_level=lk,
            impact=round(impact, _PRECISION),
            impact_level=im,
            impact_basis=basis,
            band=risk_band(im, lk),
        )

    def severity_label(
        self,
        occurrence: Occurrence | None,
        disposition: Disposition | None,
        chosen: CvssScore | None = None,
        *,
        advisory: bool | None = None,
    ) -> SeverityLabel:
        """The label and its provenance: an applied challenged vector's band (D13, D17), else
        the selected authority's band, else the band the occurrence's vector computes, else a
        judgement's re-rating, else the scanner's word — the score, never a word, is the
        authority for what was scored. KEV and EPSS never enter it."""
        state = self.challenge_state(occurrence, disposition, chosen, advisory=advisory)
        if state is not None and state.applied:
            return SeverityLabel(severity=state.severity, basis=SeverityBasis(state.basis))
        return self._published(occurrence, disposition, chosen)

    @staticmethod
    def counted_score(
        occurrence: Scored | None,
        chosen: CvssScore | None,
        challenge: challenged.ChallengeState | None = None,
    ) -> Decimal | None:
        """The score a finding counts at for its SLA floor and risk weight: an applied
        challenge's (its severity's own score), else the selected statement's, else the
        occurrence's."""
        if challenge is not None and challenge.applied:
            return challenge.score
        if chosen is not None:
            return chosen.score
        return occurrence.cvss_score if occurrence is not None else None

    def challenge_state(
        self,
        occurrence: Occurrence | None,
        disposition: Disposition | None,
        chosen: CvssScore | None = None,
        dropped: Sequence[DroppedMetric] = (),
        *,
        advisory: bool | None = None,
    ) -> challenged.ChallengeState | None:
        """What the finding's admitted challenged vector does today: scored by the calculator,
        re-applied on a changed published Base vector (D18), applied unless it lowers the band
        it would replace without a person's countersign (D17). `dropped`: the metrics a recorded
        re-application dropped, for display."""
        if disposition is None or disposition.challenge is None:
            return None
        authority = (
            chosen if chosen is not None and chosen.source is not CvssSource.SCANNER else None
        )
        base = challenged.published_base(
            chosen, occurrence.cvss_vector if occurrence is not None else None
        )
        # an Environmental challenge is over an advisory's published Base vector: the
        # authority's, else (no authority statement kept) the report's copy of it. `advisory`:
        # whether the finding names one; unknown to a caller, an authority statement says so
        environmental = authority is not None if advisory is None else advisory
        return challenged.resolve(
            disposition.challenge,
            advisory=environmental,
            base_vector=base,
            published=self._published(occurrence, disposition, chosen).severity,
            dropped=dropped,
        )

    def cleared_in_force(
        self,
        occurrence: Occurrence | None,
        disposition: Disposition | None,
        chosen: CvssScore | None = None,
    ) -> bool:
        """Whether a pre-D16 level an administrator cleared still holds: clearing it would lower
        the finding, so it waits for one of the restatement's approvers to countersign (D17)."""
        if disposition is None or disposition.severity is None or not disposition.severity_cleared:
            return False
        held = self._label(occurrence, disposition.model_copy(update={"severity_cleared": False}))
        gone = self._label(
            occurrence, disposition.model_copy(update={"severity": None, "severity_cleared": False})
        )
        return _rank(gone(chosen).severity) < _rank(held(chosen).severity)

    def _label(
        self, occurrence: Occurrence | None, disposition: Disposition
    ) -> Callable[[CvssScore | None], SeverityLabel]:
        return lambda chosen: self._published(occurrence, disposition, chosen)

    def _published(
        self,
        occurrence: Occurrence | None,
        disposition: Disposition | None,
        chosen: CvssScore | None = None,
    ) -> SeverityLabel:
        if disposition is not None and disposition.severity_cleared:
            # a cleared pre-D16 level: gone at once unless that lowers the finding (D17)
            settled = disposition.model_copy(update={"severity_cleared": False})
            if not self.cleared_in_force(occurrence, disposition, chosen):
                settled = settled.model_copy(update={"severity": None})
            return self._published(occurrence, settled, chosen)
        if chosen is not None and chosen.source is not CvssSource.SCANNER:
            # an authority's selected score sets it unless a severity decision stands (D20)
            if disposition is not None and disposition.severity is not None:
                return SeverityLabel(severity=disposition.severity, basis="judgement")
            return SeverityLabel(severity=severity_of(chosen.vector), basis="authority")
        if occurrence is not None and (band := severity_of(occurrence.cvss_vector)) is not None:
            return SeverityLabel(severity=band, basis="computed")
        if disposition is not None and disposition.severity is not None:
            return SeverityLabel(severity=disposition.severity, basis="judgement")
        # an older audit's rubric level, recorded as its own decision, is that occurrence's
        # reported level whatever Checkov said: before D16 one was recorded only on a re-rating
        if (assessed := _assessed(occurrence, disposition)) is not None:
            return SeverityLabel(severity=assessed, basis="scanner")
        if occurrence is not None and occurrence.severity != ScannerSeverity.UNRATED:
            return SeverityLabel(severity=Severity(occurrence.severity), basis="scanner")
        return SeverityLabel(severity=None, basis="unrated")

    def effective_severity(
        self,
        occurrence: Occurrence | None,
        disposition: Disposition | None,
        chosen: CvssScore | None = None,
        *,
        advisory: bool | None = None,
    ) -> Severity | None:
        """`severity_label`'s severity, without the provenance."""
        return self.severity_label(occurrence, disposition, chosen, advisory=advisory).severity

    def sla_due(
        self, severity: Severity | None, opened_at: datetime, cvss_score: Decimal | None = None
    ) -> datetime | None:
        """When the finding must be resolved by, or None when this severity has no deadline."""
        opened_at = opened_at.astimezone(UTC)
        sla = self._config.sla
        floor = sla.cvss_floor
        if floor is not None and cvss_score is not None and cvss_score >= floor.threshold:
            return opened_at + timedelta(days=floor.resolve_days)
        days = sla.resolve_days.get(severity)
        return None if days is None else opened_at + timedelta(days=days)

    def risk_weight(self, cvss_score: Decimal | None, severity: Severity | None) -> float | None:
        """What a finding adds to a risk index: its CVSS score, else its band's midpoint."""
        if cvss_score is not None:
            return float(cvss_score)
        return _BAND_MIDPOINT[severity] if severity is not None else None

    def threat_rating(self, threat: Threat) -> RiskRatingBand:
        """The band a threat's legacy impact and likelihood labels order as: a crosswalk onto
        OWASP levels for ordering, never written back as a rating."""
        return risk_band(
            THREAT_IMPACT_LEVEL[threat.impact], THREAT_LIKELIHOOD_LEVEL[threat.likelihood]
        )


_RANK: Mapping[Severity, int] = {
    s: i
    for i, s in enumerate(
        (Severity.INFORMATIONAL, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    )
}


def _rank(severity: Severity | None) -> int:
    return -1 if severity is None else _RANK[severity]


def _assessed(occurrence: Occurrence | None, disposition: Disposition | None) -> Severity | None:
    """The level an occurrence's own assessment recorded as a decision before D16 (a
    cloud-config audit's rubric level): read as the occurrence's reported level."""
    if occurrence is None or disposition is None:
        return None
    return disposition.assessed.get(occurrence.assessment_id)


def _cvss_metrics(vector: str | None) -> dict[str, str]:
    if not vector or not vector.startswith("CVSS:3"):
        return {}
    return dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)


def _exploit_score(kev: bool, epss: float | None) -> int | None:
    if kev:
        return _KEV_SCORE
    if epss is None:
        return None
    return next(score for floor, score in _EPSS_BANDS if epss >= floor)
