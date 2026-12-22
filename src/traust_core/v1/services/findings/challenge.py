"""The challenged vector (CVSS plan D13, owner decisions D17 and D18).

Triage, live validation and fuzzing may challenge a finding's CVSS vector, up or down, by
proposing changed metrics, each citing its evidence (contracts `challenged_vector`). For an
advisory-backed finding the proposal is an Environmental vector over the selected authority's
Base vector, which stands (D7); for a finding with no advisory it is a corrected Base vector.

- `admit` decides whether a proposal is admitted: every changed metric is one this kind of
  challenge may change, is listed, and every piece of its evidence is of a kind the producer
  may cite and verifies. It never reads a stated score (D9): the calculator scores the vector.
- `reapply` re-applies an Environmental proposal's metrics on a new published Base vector
  (D18).
- `resolve` is what an admitted challenge does to a finding's severity: a raise applies at
  once, a lowering waits for a person's countersign (D17).

KEV, EPSS, vote and precondition counts and threat-model matches are never evidence: no
evidence kind carries them and no exploit-maturity metric can be challenged.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal, Protocol
from uuid import UUID

from traust_core.v1.errors import IntegrityError, ValidationError
from traust_core.v1.models.cvss import (
    CvssScore,
    CvssSource,
    challenge_severity_of,
    cvss_challenge_score,
    severity_of,
)
from traust_core.v1.models.findings import (
    REAPPLIER,
    ChallengeStatus,
    Decision,
    DecisionDivergence,
    DispositionChallenge,
    DroppedMetric,
    judgement_order,
    proposes,
)
from traust_core.v1.models.vocabulary import DivergenceReason, Severity

_BASE = {
    "3": ("AV", "AC", "PR", "UI", "S", "C", "I", "A"),
    "4": ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"),
}
_ENVIRONMENTAL = {
    "3": ("CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"),
    "4": (
        "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI",
        "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
    ),
}  # fmt: skip
# FIRST's metric order per major version, so a rebuilt 4.0 vector is in spec order
_ORDER = {
    "3": (*_BASE["3"], "E", "RL", "RC", *_ENVIRONMENTAL["3"]),
    "4": (*_BASE["4"], "E", *_ENVIRONMENTAL["4"], "S", "AU", "R", "V", "RE", "U"),
}
_RANK = {s: i for i, s in enumerate((Severity.INFORMATIONAL, Severity.LOW, Severity.MEDIUM,
                                     Severity.HIGH, Severity.CRITICAL))}  # fmt: skip

# which evidence kinds each producer may cite (contracts metric_evidence)
TRIAGE_EVIDENCE = frozenset({"citation", "impact_row"})
VALIDATION_EVIDENCE = frozenset({"validation_step"})
FUZZ_EVIDENCE = frozenset({"fuzz_reproducer"})

ENVIRONMENTAL: Basis = "environmental"
CORRECTED_BASE: Basis = "corrected_base"
APPLIED = ChallengeStatus.APPLIED
AWAITING_SIGNOFF = ChallengeStatus.AWAITING_SIGNOFF
AWAITING_BASE = ChallengeStatus.AWAITING_BASE


class Evidence(Protocol):
    """One `metric_evidence` entry as an artifact view or contracts DTO exposes it."""

    kind: str
    citation: str | None
    impact_artifact: str | None
    module: str | None
    installed_version: str | None
    step_id: str | None
    crasher: str | None
    sha256: str | None


class ChallengedMetric(Protocol):
    metric: str
    value: str
    evidence: Sequence[Evidence]


class ChallengedVector(Protocol):
    """The contracts `challenged_vector` shape: a vector and its changed metrics, no score."""

    vector: str
    metrics: Sequence[ChallengedMetric]


Basis = Literal["environmental", "corrected_base"]


class ChallengeRefused(ValidationError):
    """A proposal Core doesn't admit, and why; the verdict it rode on still records."""


@dataclass(frozen=True, slots=True)
class Vector:
    prefix: str  # "CVSS:3.1"
    metrics: dict[str, str]

    @property
    def major(self) -> str:
        return self.prefix.removeprefix("CVSS:")[0]

    @classmethod
    def parse(cls, text: str | None) -> Vector | None:
        if not text or not text.startswith("CVSS:"):
            return None
        prefix, *pairs = text.split("/")
        metrics: dict[str, str] = {}
        for pair in pairs:
            name, sep, value = pair.partition(":")
            if not sep or not name or not value or name in metrics:
                return None
            metrics[name] = value
        vector = cls(prefix, metrics)
        return vector if vector.major in _ORDER else None

    def environmental(self) -> dict[str, str]:
        """Its environmental metrics, the not-defined `X` left out."""
        return {
            m: v for m, v in self.metrics.items() if m in _ENVIRONMENTAL[self.major] and v != "X"
        }

    def __str__(self) -> str:
        order = {m: i for i, m in enumerate(_ORDER[self.major])}
        pairs = sorted(self.metrics.items(), key=lambda kv: order.get(kv[0], len(order)))
        return "/".join([self.prefix, *(f"{m}:{v}" for m, v in pairs)])


def score(vector: str) -> Decimal | None:
    return cvss_challenge_score(vector)


def band(vector: str) -> Severity | None:
    return challenge_severity_of(vector)


def changed(current: Vector, proposed: Vector) -> dict[str, str]:
    """The metrics `proposed` changes from `current` (an unstated environmental metric is X)."""
    names = {*current.metrics, *proposed.metrics}
    unset = "X"
    return {
        m: proposed.metrics.get(m, unset)
        for m in sorted(names)
        if proposed.metrics.get(m, unset) != current.metrics.get(m, unset)
    }


def admit(
    challenged: ChallengedVector,
    *,
    current: str | None,
    advisory: bool,
    kinds: frozenset[str],
    verified: Callable[[Evidence], bool],
) -> str:
    """The proposal's vector when Core admits it, else `ChallengeRefused` with the reason.
    `current` is the vector it challenges: the selected authority's for an advisory-backed
    finding, else the finding's own Base vector. `verified` checks one evidence entry."""
    proposed, delta = _shaped(challenged.vector, current=current, advisory=advisory)
    listed = {m.metric: m for m in challenged.metrics}
    if len(listed) != len(challenged.metrics):
        raise ChallengeRefused("a metric is listed twice")
    if uncited := sorted(set(delta) - set(listed)):
        raise ChallengeRefused(f"uncited metric {', '.join(uncited)}")
    if extra := sorted(set(listed) - set(delta)):
        raise ChallengeRefused(f"{', '.join(extra)} is listed but the vector doesn't change it")
    for name, metric in listed.items():
        if metric.value != delta[name]:
            raise ChallengeRefused(
                f"{name} is listed as {metric.value}, the vector says {delta[name]}"
            )
    verify_evidence(challenged, kinds=kinds, verified=verified)
    return str(proposed)


def override(vector: str, *, current: str | None, advisory: bool) -> str:
    """An administrator's override vector: a machine proposal's shape, scored by the calculator;
    with no Base to correct (no advisory, no vector), a whole Base vector of its own (D16)."""
    if current is None and not advisory:
        stated = Vector.parse(vector)
        if stated is None or score(vector) is None:
            raise ChallengeRefused(f"the calculator can't score {vector!r}")
        if extra := sorted(m for m in stated.metrics if m not in _BASE[stated.major]):
            raise ChallengeRefused(
                f"{', '.join(extra)}: a finding's own Base vector states Base metrics only"
            )
        return str(stated)
    return str(_shaped(vector, current=current, advisory=advisory)[0])


def _shaped(text: str, *, current: str | None, advisory: bool) -> tuple[Vector, dict[str, str]]:
    """The proposed vector and the metrics it changes, when it is a challenge of `current` the
    calculator scores; else `ChallengeRefused`."""
    proposed = Vector.parse(text)
    base = Vector.parse(current)
    if base is None:
        raise ChallengeRefused("the finding has no CVSS vector to challenge")
    if proposed is None or score(text) is None:
        raise ChallengeRefused(f"the calculator can't score {text!r}")
    if proposed.prefix != base.prefix:
        raise ChallengeRefused(f"{proposed.prefix} doesn't challenge a {base.prefix} vector")
    delta = changed(base, proposed)
    if not delta:
        raise ChallengeRefused("the proposed vector changes nothing")
    allowed = _ENVIRONMENTAL[base.major] if advisory else _BASE[base.major]
    if wrong := sorted(m for m in delta if m not in allowed):
        what = (
            "an advisory's published Base vector stands: only environmental metrics change"
            if advisory
            else "a finding with no advisory corrects its Base metrics only"
        )
        raise ChallengeRefused(f"{', '.join(wrong)}: {what}")
    return proposed, delta


def verify_evidence(
    challenged: ChallengedVector,
    *,
    kinds: frozenset[str],
    verified: Callable[[Evidence], bool],
) -> None:
    """Every listed metric cites evidence, each of a kind this producer may cite, each verified;
    else `ChallengeRefused`. The document's own check, whatever the finding's state."""
    for metric in challenged.metrics:
        if not metric.evidence:
            raise ChallengeRefused(f"uncited metric {metric.metric}: it lists no evidence")
        for evidence in metric.evidence:
            if evidence.kind not in kinds:
                raise ChallengeRefused(
                    f"{metric.metric}: this producer can't cite {evidence.kind} evidence"
                )
            if not verified(evidence):
                raise ChallengeRefused(
                    f"{metric.metric}: its {evidence.kind} evidence doesn't verify"
                )


def impact_row_binds(
    evidence: Evidence,
    *,
    ref_id: UUID | None,
    analysed_ref: UUID | None,
    same_advisory: bool,
    module: str | None,
    versions: Collection[str],
) -> bool:
    """An `impact_row` binds when its analysis is of the same commit the challenge judged, for
    the finding's advisory, of the module and installed version it names (D10)."""
    return (
        ref_id is not None
        and analysed_ref == ref_id
        and same_advisory
        and module == evidence.module
        and evidence.installed_version in versions
    )


def reapply(vector: str, base: str) -> tuple[str, list[DroppedMetric]]:
    """`vector`'s environmental metrics on the published Base vector `base` (D18), and the
    ones the new version has no such metric or value for (dropped): the calculator decides."""
    old, new = Vector.parse(vector), Vector.parse(base)
    assert old is not None and new is not None
    carried = {m: v for m, v in new.metrics.items() if m not in _ENVIRONMENTAL[new.major]}
    dropped = []
    for m, v in old.environmental().items():
        trial = Vector(new.prefix, {**carried, m: v})
        if m in _ENVIRONMENTAL[new.major] and score(str(trial)) is not None:
            carried[m] = v
        else:
            dropped.append(
                DroppedMetric(metric=m, prior_value=v, reason=DivergenceReason.METRIC_ABSENT)
            )
    return str(Vector(new.prefix, carried)), dropped


def reapplied(
    vector: str, base: str, *, bound: bool
) -> tuple[str, list[DroppedMetric], list[DroppedMetric]]:
    """`reapply`, then drop what no longer binds: every piece of challenge evidence (a
    citation, an impact row, a validation step, a fuzz reproducer) is bound to the commit it
    was made on, so on another commit every environmental metric drops (D18)."""
    vector, structural = reapply(vector, base)
    if bound:
        return vector, structural, []
    parsed = Vector.parse(vector)
    assert parsed is not None
    unbound = [
        DroppedMetric(metric=m, prior_value=v, reason=DivergenceReason.COMMIT_MISMATCH)
        for m, v in parsed.environmental().items()
    ]
    return without(vector, [d.metric for d in unbound]), structural, unbound


def without(vector: str, metrics: Iterable[str]) -> str:
    """`vector` with these environmental metrics dropped (their evidence no longer binds)."""
    parsed = Vector.parse(vector)
    assert parsed is not None
    gone = set(metrics)
    return str(Vector(parsed.prefix, {m: v for m, v in parsed.metrics.items() if m not in gone}))


def admitting(vectors: Sequence[Decision]) -> Decision | None:
    """The admitted proposal itself (triage, validation or fuzzing, or an administrator's
    override), never a re-application or a person's countersign of it: strongest evidence
    first, latest within it."""
    by_id = {d.id: d for d in vectors if d.id is not None}
    said = [
        d
        for d in judgement_order(vectors)
        if d.challenged_cvss_vector is not None and d.actor != REAPPLIER and proposes(d, by_id)
    ]
    if not said:
        return None
    rank = {grade: i for i, grade in enumerate(("E0", "E1", "E2", "E3"))}
    strongest = min(rank.get(str(d.evidence_grade), 4) for d in said)
    return next(d for d in reversed(said) if rank.get(str(d.evidence_grade), 4) == strongest)


def diverged(
    reapplication: Decision,
    history: Sequence[Decision],
    rows: Sequence[DecisionDivergence],
) -> tuple[DroppedMetric, ...]:
    """A re-application's divergences, each metric's prior value read from the vector of the
    proposal it was rebuilt from: the one `admitting` chose among the decisions held then."""
    if not rows:
        return ()
    held = [
        d
        for d in history
        if d.id != reapplication.id
        and (
            reapplication.created_at is None
            or (d.created_at is not None and d.created_at <= reapplication.created_at)
        )
    ]
    proposal = admitting(held)
    admitted = Vector.parse(proposal.challenged_cvss_vector) if proposal is not None else None
    found = []
    for row in rows:
        if admitted is None or (value := admitted.metrics.get(row.metric)) is None:
            raise IntegrityError(
                f"decision {reapplication.id}: divergence {row.metric} is not a metric of the "
                "vector that admitted it"
            )
        found.append(DroppedMetric(metric=row.metric, prior_value=value, reason=row.reason))
    return tuple(found)


def published_base(chosen: CvssScore | None, reported: str | None) -> str | None:
    """The published Base vector a challenge is over: the selected authority's, else the
    report's own copy when the calculator reads it; None when no eligible Base remains."""
    if chosen is not None and chosen.source is not CvssSource.SCANNER:
        return chosen.vector
    if reported is None or severity_of(reported) is None or Vector.parse(reported) is None:
        return None
    return reported


def same_base(vector: str, base: str) -> bool:
    old, new = Vector.parse(vector), Vector.parse(base)
    if old is None or new is None or old.prefix != new.prefix:
        return False  # another version is another published Base (3.0 → 3.1 re-applies)
    keep = _BASE[old.major]
    return {m: old.metrics.get(m) for m in keep} == {m: new.metrics.get(m) for m in keep}


@dataclass(frozen=True, slots=True)
class ChallengeState:
    """What an admitted challenge does to the finding's severity now."""

    vector: str
    score: Decimal | None
    severity: Severity
    basis: Basis
    status: ChallengeStatus
    decision_id: UUID | None
    dropped: tuple[DroppedMetric, ...]

    @property
    def applied(self) -> bool:
        return self.status == APPLIED


def resolve(
    challenge: DispositionChallenge,
    *,
    advisory: bool,
    base_vector: str | None,
    published: Severity | None,
    dropped: Sequence[DroppedMetric] = (),
) -> ChallengeState | None:
    """The challenge against today's published statement: for an advisory-backed finding,
    re-applied on the published Base vector (`base_vector`) when that has changed since (D18);
    scored by the calculator (D9); applied when it doesn't lower the published band or a
    person countersigned this vector (D17). It stays in force on another commit (owner,
    2026-12-03, option A): commit binding is checked only when a re-application is recorded
    (`state_history.reapply`), so every read of the same records rates the same way. With no
    published Base at all, an Environmental challenge stays recorded but waits for one
    (`awaiting_base`); when one returns it is re-applied and its direction checked again."""
    vector, lost = challenge.vector, list(dropped)
    if advisory and base_vector is not None and not same_base(vector, base_vector):
        vector, structural = reapply(vector, base_vector)
        lost += structural
    rated = band(vector)
    if rated is None:
        return None
    lowers = published is not None and _RANK[rated] < _RANK[published]
    status = AWAITING_SIGNOFF if lowers and vector not in challenge.countersigned else APPLIED
    return ChallengeState(
        vector=vector,
        score=score(vector),
        severity=rated,
        basis=ENVIRONMENTAL if advisory else CORRECTED_BASE,
        status=AWAITING_BASE if advisory and base_vector is None else status,
        decision_id=challenge.decision_id,
        dropped=tuple(lost),
    )
