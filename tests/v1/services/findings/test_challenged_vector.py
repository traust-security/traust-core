"""The challenged vector (CVSS plan D9, D10, D13; owner decisions D17 and D18, 2026-12-02).

Triage, live validation and fuzzing propose changed CVSS metrics, each citing its evidence.
Core scores the vector with its calculator (never a stated score), admits it only on evidence
bound to the same finding, commit and dependency version, and applies it by direction: a raise
at once, a lowering after a person's countersign. A changed published Base vector re-applies
the cited environmental metrics, rescored, D17 re-checked, unbound metrics dropped and recorded.
KEV, EPSS and threat-model matches never change a severity.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace as NS
from typing import Any
from uuid import UUID, uuid4

import pydantic
import pytest
import sqlalchemy as sa
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services.findings.test_triage_record import CHECKOUT, PROVENANCE, decisions, triage
from traust_core.v1.errors import ForbiddenError, ValidationError
from traust_core.v1.models.assessment import Assessment
from traust_core.v1.models.cvss import (
    CvssScore,
    CvssSource,
    challenge_severity_of,
    cvss_challenge_score,
)
from traust_core.v1.models.dependencies import Advisory
from traust_core.v1.models.findings import (
    Decision,
    Disposition,
    DispositionChallenge,
    Finding,
    Occurrence,
    RecordDecision,
)
from traust_core.v1.models.identity import IdentitySource, Principal
from traust_core.v1.models.vocabulary import (
    ActorKind,
    DispositionAssurance,
    DivergenceReason,
    Severity,
)
from traust_core.v1.repositories import InMemoryObjectStore, ObjectKey
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.exposure import StoredPackages
from traust_core.v1.services.findings import challenge as challenged
from traust_core.v1.services.findings import state_history
from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy, finding_cvss
from traust_core.v1.services.findings.views import FindingViewQuery

RATING = RatingPolicy(RatingConfig())
T0 = datetime(2026, 12, 2, 9, tzinfo=UTC)
NVD = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8 critical, the published Base
LOCAL = NVD + "/MAV:L"  # 8.4 high: the listener binds loopback only
HIGHER = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"  # the plan's case 12: 4.2 medium


def cited(metric: str, value: str, *evidence: dict[str, Any]) -> NS:
    return NS(
        metric=metric,
        value=value,
        rationale="tied to the cited evidence under FIRST's definition",
        evidence=[NS(**{"citation": None, **e}) for e in evidence] or [],
    )


def proposal(vector: str, *metrics: NS, **stated: Any) -> NS:
    return NS(vector=vector, metrics=list(metrics), **stated)


CITE = {"kind": "citation", "citation": "entry.c:47"}


def admit(p: NS, *, current: str = NVD, advisory: bool = True, **kw: Any) -> str:
    return challenged.admit(
        p,
        current=current,
        advisory=advisory,
        kinds=kw.get("kinds", challenged.TRIAGE_EVIDENCE),
        verified=kw.get("verified", lambda e: True),
    )


# --- the calculator (D9) ---------------------------------------------------------------


def test_the_calculator_scores_the_plans_case_and_an_environmental_vector() -> None:
    assert (cvss_challenge_score(HIGHER), challenge_severity_of(HIGHER)) == (
        Decimal("4.2"),
        Severity.MEDIUM,
    )
    assert (cvss_challenge_score(LOCAL), challenge_severity_of(LOCAL)) == (
        Decimal("8.4"),
        Severity.HIGH,
    )


def test_a_stated_score_is_ignored_and_the_vector_rescored() -> None:
    p = proposal(LOCAL, cited("MAV", "L", CITE), score=1.0, severity="low")
    vector = admit(p)
    assert vector == LOCAL
    assert challenged.score(vector) == Decimal("8.4")  # never the stated 1.0


# --- admission (D10, D13) --------------------------------------------------------------


@pytest.mark.parametrize(
    ("p", "why"),
    [
        (proposal(LOCAL), "uncited metric MAV"),
        (proposal(LOCAL, cited("MAV", "A", CITE)), "listed as A"),
        (proposal(LOCAL + "/MPR:H", cited("MAV", "L", CITE)), "uncited metric MPR"),
        (proposal(NVD, cited("MAV", "L", CITE)), "changes nothing"),
        (
            proposal(NVD.replace("AV:N", "AV:L"), cited("AV", "L", CITE)),
            "published Base vector stands",
        ),
        # exploit maturity is KEV- and EPSS-shaped: never a metric a challenge changes
        (proposal(NVD + "/E:U", cited("E", "U", CITE)), "E: an advisory's published Base"),
        (proposal("CVSS:3.1/AV:N/MAV:Q", cited("MAV", "Q", CITE)), "can't score"),
    ],
)
def test_a_challenge_is_refused_unless_every_changed_metric_is_cited(p: NS, why: str) -> None:
    with pytest.raises(challenged.ChallengeRefused) as refused:
        admit(p)
    assert why in str(refused.value)
    assert isinstance(refused.value, ValidationError)  # the shared error family


@pytest.mark.parametrize("kind", ["kev", "epss", "threat_model", "vote_count", "preconditions"])
def test_kev_epss_and_threat_model_matches_are_never_evidence(kind: str) -> None:
    p = proposal(LOCAL, cited("MAV", "L", {"kind": kind}))
    for kinds in (
        challenged.TRIAGE_EVIDENCE,
        challenged.VALIDATION_EVIDENCE,
        challenged.FUZZ_EVIDENCE,
    ):
        with pytest.raises(challenged.ChallengeRefused, match="can't cite"):
            admit(p, kinds=kinds)


def test_a_producer_cites_only_its_own_evidence_and_only_verified_evidence() -> None:
    fuzz = proposal(LOCAL, cited("MAV", "L", {"kind": "fuzz_reproducer"}))
    with pytest.raises(challenged.ChallengeRefused, match="can't cite"):
        admit(fuzz)  # triage can't cite a reproducer
    assert admit(fuzz, kinds=challenged.FUZZ_EVIDENCE) == LOCAL
    with pytest.raises(challenged.ChallengeRefused, match="doesn't verify"):
        admit(proposal(LOCAL, cited("MAV", "L", CITE)), verified=lambda e: False)


def test_a_finding_with_no_advisory_corrects_its_base_vector_only() -> None:
    corrected = NVD.replace("PR:N", "PR:H")
    assert admit(proposal(corrected, cited("PR", "H", CITE)), advisory=False) == corrected
    with pytest.raises(challenged.ChallengeRefused, match="Base metrics only"):
        admit(proposal(LOCAL, cited("MAV", "L", CITE)), advisory=False)


IMPACT = NS(kind="impact_row", module="example.test/lib", installed_version="1.2.3")


@pytest.mark.parametrize(
    ("change", "binds"),
    [
        ({}, True),
        ({"analysed_ref": uuid4()}, False),  # evidence on a different commit
        ({"versions": {"1.2.4"}}, False),  # a different dependency version
        ({"module": "example.test/other"}, False),
        ({"same_advisory": False}, False),
    ],
)
def test_an_impact_row_binds_to_the_same_commit_version_and_advisory(
    change: dict[str, Any], binds: bool
) -> None:
    ref = uuid4()
    facts = {
        "ref_id": ref,
        "analysed_ref": ref,
        "same_advisory": True,
        "module": "example.test/lib",
        "versions": {"1.2.3"},
    }
    assert challenged.impact_row_binds(IMPACT, **{**facts, **change}) is binds


# --- the effect (D17) ------------------------------------------------------------------


def authority(vector: str = NVD) -> CvssScore:
    score = cvss_challenge_score(vector)
    return CvssScore(
        source=CvssSource.NIST, version="3.1", vector=vector, score=score, document="nvd:x"
    )


def folded(vector: str, *countersigned: str) -> Disposition:
    return Disposition(
        finding_id=uuid4(),
        assurance=DispositionAssurance.CLAIMED,
        challenge=DispositionChallenge(
            vector=vector, decision_id=uuid4(), countersigned=countersigned
        ),
    )


def occurrence(vector: str | None = NVD) -> Occurrence:
    return Occurrence(
        finding_id=uuid4(), assessment_id=uuid4(), severity="high", cvss_vector=vector
    )


def test_a_lowering_waits_for_a_countersign_and_the_published_band_stands() -> None:
    label = RATING.severity_label(occurrence(), folded(LOCAL), authority())
    assert (label.severity, label.basis) == (Severity.CRITICAL, "authority")
    state = RATING.challenge_state(occurrence(), folded(LOCAL), authority())
    assert state is not None and state.status == challenged.AWAITING_SIGNOFF


def test_a_countersigned_lowering_applies_with_basis_environmental() -> None:
    label = RATING.severity_label(occurrence(), folded(LOCAL, LOCAL), authority())
    assert (label.severity, label.basis) == (Severity.HIGH, "environmental")


def test_a_raise_applies_at_once() -> None:
    base = occurrence(HIGHER)  # 4.2 medium
    stronger = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    applied = RATING.severity_label(base, folded(stronger), None)
    assert (applied.severity, applied.basis) == (Severity.CRITICAL, "corrected_base")


def test_the_authoritys_base_score_stays_visible_beside_an_applied_challenge() -> None:
    picked = NS(scores=(authority(),), chosen=authority(), eligible=(authority(),), package=None)
    label = RATING.severity_label(occurrence(), folded(LOCAL, LOCAL), authority())
    state = RATING.challenge_state(occurrence(), folded(LOCAL, LOCAL), authority())
    cvss = finding_cvss(occurrence(), label, picked, state)  # type: ignore[arg-type]
    assert cvss is not None and cvss.selected is not None
    assert (cvss.selected.score, cvss.challenge.score) == (Decimal("9.8"), Decimal("8.4"))
    assert cvss.effective_score == Decimal("8.4")  # the SLA floor follows the severity's score


def test_kev_and_epss_never_change_the_effective_severity() -> None:
    # no exploitability input reaches the label: the OWASP risk rating reads KEV / EPSS, the
    # severity never does
    plain = RATING.severity_label(occurrence(), None, authority())
    assert plain.severity == Severity.CRITICAL
    assert "kev" not in RatingPolicy.severity_label.__code__.co_varnames
    assert "epss" not in RatingPolicy.severity_label.__code__.co_varnames


# --- re-application on a new published Base (D18) --------------------------------------

NEW_BASE = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 8.1 high


def test_a_new_base_reapplies_the_cited_metrics_and_rechecks_d17() -> None:
    countersigned = folded(LOCAL, LOCAL)
    state = RATING.challenge_state(occurrence(), countersigned, authority(NEW_BASE))
    assert state is not None
    assert state.vector == NEW_BASE + "/MAV:L"
    assert state.score == cvss_challenge_score(NEW_BASE + "/MAV:L")
    # 7.0 high against the new published 8.1 high: not lower, so it applies at once
    assert state.status == challenged.APPLIED
    assert state.dropped == ()


def test_a_reapplied_lowering_below_the_new_published_band_waits_again() -> None:
    lowered = NVD + "/MAV:P/MPR:H"
    countersigned = folded(lowered, lowered)  # countersigned on the old Base
    state = RATING.challenge_state(occurrence(), countersigned, authority(NEW_BASE))
    assert state is not None
    assert challenge_severity_of(state.vector) != Severity.HIGH
    assert state.status == challenged.AWAITING_SIGNOFF  # the countersign was of another vector


def test_a_metric_whose_evidence_no_longer_binds_is_dropped_and_recorded() -> None:
    vector, structural, unbound = challenged.reapplied(LOCAL, NEW_BASE, bound=False)
    assert (vector, structural) == (NEW_BASE, [])  # nothing left: the published Base stands
    assert [(d.metric, d.prior_value, d.reason) for d in unbound] == [
        ("MAV", "L", DivergenceReason.COMMIT_MISMATCH)
    ]


V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


@pytest.mark.parametrize(
    ("challenged_", "base", "expected", "dropped"),
    [
        # a metric both versions define, with a value both allow, carries over
        (LOCAL + "/CR:L", V4, V4 + "/CR:L/MAV:L", []),
        # 4.0 has no MS, and its MUI has no R: dropped, never guessed
        (NVD + "/MS:C/MUI:R/MAV:L", V4, V4 + "/MAV:L", [("MS", "C"), ("MUI", "R")]),
        # 3.x has no MAT and its MUI has no P
        (V4 + "/MAV:L/MAT:P/MUI:P", NVD, NVD + "/MAV:L", [("MAT", "P"), ("MUI", "P")]),
    ],
)
def test_a_new_version_keeps_what_it_defines_and_drops_what_it_lacks(
    challenged_: str, base: str, expected: str, dropped: list[tuple[str, str]]
) -> None:
    vector, lost = challenged.reapply(challenged_, base)
    assert vector == expected
    assert challenged.score(vector) is not None
    assert sorted((d.metric, d.prior_value, d.reason) for d in lost) == [
        (m, v, DivergenceReason.METRIC_ABSENT) for m, v in dropped
    ]


# --- the fold and admission ------------------------------------------------------------


def statement(
    vector: str, *, grade: str | None = None, actor: str | None = None, at: int = 0
) -> Decision:
    return Decision(
        id=uuid4(),
        finding_id=FINDING,
        assessment_id=None if actor else uuid4(),
        actor=actor,
        statement_key=f"k-{uuid4()}",
        evidence_grade=grade,
        challenged_cvss_vector=vector,
        occurred_at=T0 + timedelta(minutes=at),
    )


FINDING = uuid4()
PERSON = Principal(
    identity="analyst@example.com",
    kind=ActorKind.HUMAN,
    display="analyst",
    verified_by=IdentitySource.OIDC,
)


def test_weaker_evidence_cannot_override_a_stronger_challenge() -> None:
    validated = statement(LOCAL, grade="E0")
    triaged = statement(NVD + "/MAV:P", at=1)  # ungraded triage
    with pytest.raises(ValidationError, match="challenged vector"):
        Disposition.admit([validated], triaged, None, T0)
    folded_ = Disposition.fold(FINDING, [validated, statement(NVD + "/MAV:A", grade="E0", at=2)])
    assert folded_.challenge is not None and folded_.challenge.vector == NVD + "/MAV:A"


def test_a_person_countersigns_the_pending_vector_and_never_types_one() -> None:
    machine = statement(LOCAL)
    signed = statement(LOCAL, actor="human:analyst@example.com", at=1)
    fold = Disposition.fold(FINDING, [machine, signed])
    assert fold.challenge is not None
    assert (fold.challenge.decision_id, fold.challenge.countersigned) == (machine.id, (LOCAL,))
    person = PERSON
    typed = statement(NVD + "/MAV:P", actor=person.ref, at=2).model_copy(
        update={"rationale": "my own vector, typed in"}
    )
    with pytest.raises(ForbiddenError, match="countersigns"):
        Disposition.admit([machine], typed, person, T0 + timedelta(minutes=3))


# --- end to end: triage records a challenge -------------------------------------------


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as eng:
        yield eng


def reported(engine: Engine, vector: str) -> tuple[UUID, Finding]:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        assessment = seed.assessment()
        finding = seed.finding(fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest())
        seed.occurrence(finding, assessment, cvss_vector=vector)
        uow.commit()
    assert assessment.id is not None
    return assessment.id, finding


def view(engine: Engine, finding: Any) -> Any:
    with SqlTraustUnitOfWork(engine) as uow:
        return FindingViewQuery(RATING).views(uow, [uow.findings.get(finding.id)])[0]


CORRECTED = NVD.replace("PR:N", "PR:H")  # 7.2 high: exploitation needs an administrator


def triaged(engine: Engine, finding: Any, assessment: Any, challenge: dict[str, Any]) -> Decision:
    doc = triage(
        (finding, {"verdict": "true_positive", "severity": "low", "challenged_vector": challenge})
    )
    made = decisions(engine).record(assessment, doc, PROVENANCE, CHECKOUT)
    return next(d for d in made if d.finding_id == finding.id)


def challenge(vector: str, *metrics: tuple[str, str, str]) -> dict[str, Any]:
    return {
        "vector": vector,
        "metrics": [
            {
                "metric": m,
                "value": v,
                "rationale": "the handler requires an administrator session first",
                "evidence": [{"kind": "citation", "citation": c}],
            }
            for m, v, c in metrics
        ],
    }


def countersign_a_lowering(engine: Engine, assessment_id: UUID, finding: Finding) -> None:
    """Triage's cited corrected Base (`CORRECTED`, PR:H) on a reported finding, applied by a
    person's countersign (D17)."""
    triaged(engine, finding, assessment_id, challenge(CORRECTED, ("PR", "H", "entry.c:47")))
    decisions(engine).decide(
        RecordDecision(
            finding_id=finding.id,
            rationale="the cited guard holds: an admin session is required",
            challenged_cvss_vector=CORRECTED,
        ),
        PERSON,
    )


def test_a_cited_lowering_is_admitted_rescored_and_waits_for_a_countersign(engine: Engine) -> None:
    assessment, finding = reported(engine, NVD)
    made = triaged(engine, finding, assessment, challenge(CORRECTED, ("PR", "H", "entry.c:47")))
    assert (made.challenged_cvss_vector, made.severity) == (
        CORRECTED,
        None,
    )  # the word "low" is ignored
    shown = view(engine, finding)
    assert shown.effective_severity == Severity.CRITICAL  # D17: the lowering waits
    assert shown.cvss.challenge.status == "awaiting_signoff"
    assert shown.cvss.challenge.score == Decimal("7.2")

    person = PERSON
    service = decisions(engine)
    with pytest.raises(ForbiddenError, match="countersigns"):
        service.decide(
            RecordDecision(
                finding_id=finding.id,
                rationale="a vector of my own, typed in",
                challenged_cvss_vector=NVD.replace("PR:N", "PR:L"),
            ),
            person,
        )
    service.decide(
        RecordDecision(
            finding_id=finding.id,
            rationale="the cited guard holds: an admin session is required",
            challenged_cvss_vector=CORRECTED,
        ),
        person,
    )
    shown = view(engine, finding)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.HIGH, "corrected_base")
    assert shown.cvss.challenge.status == "applied"


def test_a_cited_raise_applies_at_once(engine: Engine) -> None:
    assessment, finding = reported(engine, HIGHER)
    raised = HIGHER.replace("AC:H", "AC:L")
    made = triaged(engine, finding, assessment, challenge(raised, ("AC", "L", "entry.c:47")))
    assert made.challenged_cvss_vector == raised
    shown = view(engine, finding)
    assert shown.cvss.challenge.status == "applied"
    assert shown.effective_severity == challenge_severity_of(raised)


def test_the_stamp_counts_an_applied_challenge(engine: Engine) -> None:
    assessment, finding = reported(engine, HIGHER)
    raised = HIGHER.replace("AC:H", "AC:L")
    triaged(engine, finding, assessment, challenge(raised, ("AC", "L", "entry.c:47")))
    shown = view(engine, finding)
    with SqlTraustUnitOfWork(engine) as uow:
        stamped = uow.connection.execute(
            sa.text("SELECT current_cvss_score FROM finding WHERE id = :id"),
            {"id": str(finding.id)},
        ).scalar_one()
    assert shown.cvss.challenge.status == "applied"
    assert Decimal(str(stamped)) == shown.effective_cvss_score
    assert shown.effective_cvss_score != shown.cvss_score


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(challenge(CORRECTED, ("PR", "H", "entry.c:9999")), id="citation out of range"),
        pytest.param(challenge(CORRECTED, ("PR", "H", "missing.c:3")), id="citation not found"),
        pytest.param(
            {**challenge(CORRECTED + "/MAV:L", ("PR", "H", "entry.c:47"))}, id="an uncited metric"
        ),
    ],
)
def test_an_unverified_or_uncited_challenge_is_refused_and_the_verdict_still_records(
    engine: Engine, bad: dict[str, Any]
) -> None:
    assessment, finding = reported(engine, NVD)
    made = triaged(engine, finding, assessment, bad)
    assert (made.validity, made.challenged_cvss_vector) == ("confirmed", None)
    assert view(engine, finding).effective_severity == Severity.CRITICAL


def test_restamp_records_a_reapplication_with_its_dropped_metrics(engine: Engine) -> None:
    """D18 on a store: an admitted Environmental vector, then the published Base changes and
    the finding is reported at a new commit; the restamp records the re-application, every
    metric dropped (another commit), on the decision."""
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        advisory = seed.advisory()
        first = seed.assessment()
        finding = seed.finding(
            advisory_id=advisory.id,
            advisory_match="confirmed",
            fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest(),
        )
        seed.occurrence(finding, first, cvss_vector=NVD)
        proposed = seed.decision(
            finding,
            assessment_id=first.id,
            challenged_cvss_vector=LOCAL,
            evidence_grade="E1",
            actor=None,
        )
        later = seed.assessment(occurred_at=T0 + timedelta(days=1))
        seed.occurrence(finding, later, cvss_vector=NVD)
        uow.commit()

    reader = NS(
        packages=StoredPackages(),
        read=lambda uow, ids: NS(scores={advisory.id: (authority(NEW_BASE),)}),
    )
    with SqlTraustUnitOfWork(engine) as uow:
        state_history.restamp(uow, RATING, finding.id, reader)  # type: ignore[arg-type]
        uow.commit()
    with SqlTraustUnitOfWork(engine) as uow:
        rows = uow.decisions.list_for_finding(finding.id)
        reapplied = next(d for d in rows if d.actor == challenged.REAPPLIER)
        dropped = uow.decision_divergences.list_for_decisions({reapplied.id})
        [shown] = FindingViewQuery(RATING, cvss=reader).views(  # type: ignore[arg-type]
            uow, [uow.findings.get(finding.id)]
        )
    assert reapplied.challenged_cvss_vector == NEW_BASE
    assert reapplied.occurred_at == T0 + timedelta(days=1)  # the triggering report's time
    assert reapplied.evidence_grade == proposed.evidence_grade
    # only the reason is stored; the prior value is read from the admitting decision's vector
    assert [(d.decision_id, d.metric, d.reason) for d in dropped] == [
        (reapplied.id, "MAV", "commit_mismatch")
    ]
    assert shown.cvss.challenge.decision_id == reapplied.id
    assert [(d.metric, d.prior_value, d.reason) for d in shown.cvss.challenge.dropped] == [
        ("MAV", "L", "commit_mismatch")
    ]
    assert shown.cvss.model_dump(mode="json")["challenge"]["dropped"] == [
        {"metric": "MAV", "prior_value": "L", "reason": "commit_mismatch"}
    ]
    with SqlTraustUnitOfWork(engine) as uow:  # idempotent: the same base re-applies nothing
        state_history.restamp(uow, RATING, finding.id, reader)  # type: ignore[arg-type]
        uow.commit()
        assert (
            sum(d.actor == challenged.REAPPLIER for d in uow.decisions.list_for_finding(finding.id))
            == 1
        )


def test_a_challenged_citation_is_parsed_as_a_field_and_an_unparseable_one_never_resolves() -> None:
    from traust_core.v1.services.findings.citations import challenge_citations

    p = proposal(
        LOCAL,
        cited("MAV", "L", {"kind": "citation", "citation": "Makefile:12"}),
        cited("MPR", "H", {"kind": "citation", "citation": "see the handler"}),
    )
    assert challenge_citations(p) == [
        ("Makefile", 12, "challenged_vector.MAV"),
        ("see the handler", None, "challenged_vector.MPR"),  # no line: a lint defect
    ]
    from traust_core.v1.services.findings.citations import _defect

    assert _defect(None, "see the handler", None) == "'see the handler': not a path:line citation"  # type: ignore[arg-type]


def test_an_advisory_finding_with_no_authority_kept_is_still_environmental() -> None:
    state = RATING.challenge_state(occurrence(NVD), folded(LOCAL, LOCAL), None, advisory=True)
    assert state is not None and state.basis == "environmental"


def test_a_corrected_base_carrying_reported_environmental_metrics_stays_corrected() -> None:
    reported = NVD + "/CR:H"  # a finding with no advisory whose report states a CR
    corrected = reported.replace("PR:N", "PR:H")
    state = RATING.challenge_state(
        occurrence(reported), folded(corrected, corrected), None, advisory=False
    )
    assert state is not None
    assert (state.basis, state.vector) == ("corrected_base", corrected)  # never re-applied


def test_a_listed_metric_with_no_evidence_is_uncited() -> None:
    with pytest.raises(challenged.ChallengeRefused, match="lists no evidence"):
        admit(proposal(LOCAL, cited("MAV", "L")))


def test_a_challenge_never_changes_the_base_version() -> None:
    v30 = LOCAL.replace("CVSS:3.1", "CVSS:3.0")
    with pytest.raises(challenged.ChallengeRefused, match="doesn't challenge"):
        admit(proposal(v30, cited("MAV", "L", CITE)))


def test_a_new_minor_version_of_the_published_base_reapplies() -> None:
    v30 = NVD.replace("CVSS:3.1", "CVSS:3.0")
    state = RATING.challenge_state(occurrence(), folded(LOCAL, LOCAL), authority(v30))
    assert state is not None and state.vector == v30 + "/MAV:L"


def test_the_counted_score_is_ratings_and_the_view_reads_it() -> None:
    applied = RATING.challenge_state(occurrence(), folded(LOCAL, LOCAL), authority())
    waiting = RATING.challenge_state(occurrence(), folded(LOCAL), authority())
    assert RatingPolicy.counted_score(occurrence(), authority(), applied) == Decimal("8.4")
    assert RatingPolicy.counted_score(occurrence(), authority(), waiting) == Decimal("9.8")
    label = RATING.severity_label(occurrence(), folded(LOCAL, LOCAL), authority())
    picked = NS(scores=(authority(),), chosen=authority(), eligible=(authority(),), package=None)
    cvss = finding_cvss(occurrence(), label, picked, applied)  # type: ignore[arg-type]
    assert cvss is not None and cvss.effective_score == Decimal("8.4")


def test_the_rest_countersign_body_carries_the_pending_vector() -> None:
    from traust_core.v1.rest.findings.decisions import DecisionBody

    body = DecisionBody(rationale="the cited guard holds", challenged_cvss_vector=LOCAL)
    assert RecordDecision(finding_id=uuid4(), **body.model_dump()).challenged_cvss_vector == LOCAL


def test_a_weaker_challenge_never_overrides_a_stronger_one_on_the_recording_path(
    engine: Engine,
) -> None:
    assessment, finding = reported(engine, NVD)
    corrected = NVD.replace("PR:N", "PR:H")
    with SqlTraustUnitOfWork(engine) as uow:
        Seed(uow).decision(
            finding,
            assessment_id=assessment,
            challenged_cvss_vector=corrected,
            evidence_grade="E0",
            actor=None,
        )
        uow.commit()
    other = NVD.replace("PR:N", "PR:L")
    service = decisions(engine)
    with SqlTraustUnitOfWork(engine) as uow:
        got = service._challenge(
            uow,
            uow.findings.get(finding.id),
            proposal(other, cited("PR", "L", CITE)),
            challenged.TRIAGE_EVIDENCE,
            lambda e: True,
        )
    assert got is None  # ungraded triage can't override an E0 challenge


def test_a_wrong_impact_artifact_is_unbound_never_an_error(engine: Engine) -> None:
    objects = InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        advisory = seed.advisory()
        finding = seed.finding(advisory_id=advisory.id, advisory_match="confirmed")
        impact = seed.assessment(kind="impact")
        ref = objects.put(ObjectKey.parse("impact/packet.json"), b'{"not": "an impact analysis"}')
        artifact = seed.artifact(
            impact, kind="impact-analysis", digest=ref.sha256, uri=str(ref.key)
        )
        uow.commit()
    service = decisions(engine, objects)
    evidence = NS(
        kind="impact_row", impact_artifact=str(artifact.id), module="m", installed_version="1"
    )
    with SqlTraustUnitOfWork(engine) as uow:
        assert service._impact_bound(uow, impact.repository_ref_id, finding, evidence) is False


def test_missing_impact_bytes_are_unbound_never_an_error(engine: Engine) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        advisory = seed.advisory()
        finding = seed.finding(advisory_id=advisory.id, advisory_match="confirmed")
        impact = seed.assessment(kind="impact")
        artifact = seed.artifact(impact, kind="impact-analysis")  # no bytes in the store
        uow.commit()
    evidence = NS(
        kind="impact_row", impact_artifact=str(artifact.id), module="m", installed_version="1"
    )
    with SqlTraustUnitOfWork(engine) as uow:
        bound = decisions(engine)._impact_bound(uow, impact.repository_ref_id, finding, evidence)
    assert bound is False


def test_a_replayed_triage_records_what_it_first_admitted(engine: Engine) -> None:
    assessment, finding = reported(engine, NVD)
    first = triaged(engine, finding, assessment, challenge(CORRECTED, ("PR", "H", "entry.c:47")))
    with SqlTraustUnitOfWork(engine) as uow:  # a stronger challenge lands in between
        Seed(uow).decision(
            finding,
            assessment_id=assessment,
            challenged_cvss_vector=NVD.replace("PR:N", "PR:L"),
            evidence_grade="E0",
            actor=None,
        )
        uow.commit()
        before = len(uow.decisions.list_for_finding(finding.id))
    again = triaged(engine, finding, assessment, challenge(CORRECTED, ("PR", "H", "entry.c:47")))
    with SqlTraustUnitOfWork(engine) as uow:
        assert len(uow.decisions.list_for_finding(finding.id)) == before
    assert (again.id, again.challenged_cvss_vector) == (first.id, CORRECTED)


def test_with_no_authority_kept_a_new_reported_base_reapplies_and_records(engine: Engine) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        advisory = seed.advisory()
        first = seed.assessment()
        finding = seed.finding(
            advisory_id=advisory.id,
            advisory_match="confirmed",
            fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest(),
        )
        seed.occurrence(finding, first, cvss_vector=NVD)
        seed.decision(finding, assessment_id=first.id, challenged_cvss_vector=LOCAL, actor=None)
        later = seed.assessment(
            ref=uow.repository_refs.get(first.repository_ref_id), occurred_at=T0 + timedelta(days=1)
        )
        seed.occurrence(finding, later, cvss_vector=NEW_BASE)
        uow.commit()
    with SqlTraustUnitOfWork(engine) as uow:
        state_history.restamp(uow, RATING, finding.id)
        uow.commit()
        rows = uow.decisions.list_for_finding(finding.id)
    reapplied = [d for d in rows if d.actor == challenged.REAPPLIER]
    assert [d.challenged_cvss_vector for d in reapplied] == [
        NEW_BASE + "/MAV:L"
    ]  # same commit: kept


def test_another_row_of_the_same_document_is_judged_on_its_own(engine: Engine) -> None:
    assessment, finding = reported(engine, NVD)
    first = triaged(engine, finding, assessment, challenge(CORRECTED, ("PR", "H", "entry.c:47")))
    other = NVD.replace("PR:N", "PR:L")
    service = decisions(engine)
    with SqlTraustUnitOfWork(engine) as uow:
        got = service._challenge(
            uow,
            uow.findings.get(finding.id),
            proposal(other, cited("PR", "L", CITE)),
            challenged.TRIAGE_EVIDENCE,
            lambda e: True,
            replay=(first.assessment_id, first.artifact_id),
        )
    assert got == other  # not the first row's vector


def test_a_reapplication_is_appended_to_the_ledger(engine: Engine) -> None:
    """Owner decision 2026-12-03: every D18 re-application decision is proved in the ledger,
    appended and sealed per repository by the restamp batch that recorded it."""
    from traust_core.v1.services.findings.identity import IdentityPolicy
    from traust_core.v1.services.findings.intake import FindingIntake
    from traust_core.v1.services.findings.taxonomy import TaxonomyPolicy
    from traust_core.v1.services.ledger import LedgerConfig, LedgerService

    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        advisory = seed.advisory()
        first = seed.assessment()
        finding = seed.finding(
            advisory_id=advisory.id,
            advisory_match="confirmed",
            fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest(),
        )
        seed.occurrence(finding, first, cvss_vector=NVD)
        seed.decision(finding, assessment_id=first.id, challenged_cvss_vector=LOCAL, actor=None)
        uow.commit()
    reader = NS(
        packages=StoredPackages(),
        read=lambda uow, ids: NS(scores={advisory.id: (authority(NEW_BASE),)}),
    )
    with SqlTraustUnitOfWork(engine) as uow:  # the restamp batches run once this commits
        intake = FindingIntake(
            uow,
            IdentityPolicy(),
            TaxonomyPolicy(),
            rating=RATING,
            cvss=reader,  # type: ignore[arg-type]
            ledger=lambda batch: LedgerService(batch, LedgerConfig()),
            packages=StoredPackages(),
        )
        intake.restamp_advisories({advisory.id})
        uow.commit()
    with SqlTraustUnitOfWork(engine) as uow:
        [reapplied] = [
            d for d in uow.decisions.list_for_finding(finding.id) if d.actor == challenged.REAPPLIER
        ]
        event = uow.events.find_by_decision(reapplied.id)
        layer = uow.layers.find_for_update(finding.repository_id)
    assert event is not None and layer is not None
    assert (
        json.loads(event.event_payload)["challenged_cvss_vector"]
        == reapplied.challenged_cvss_vector
    )


def test_a_second_row_proposing_the_same_vector_still_needs_its_own_evidence(
    engine: Engine,
) -> None:
    assessment, finding = reported(engine, NVD)
    first = triaged(engine, finding, assessment, challenge(CORRECTED, ("PR", "H", "entry.c:47")))
    service = decisions(engine)
    with SqlTraustUnitOfWork(engine) as uow:
        got = service._challenge(
            uow,
            uow.findings.get(finding.id),
            proposal(CORRECTED, cited("PR", "H", CITE)),
            challenged.TRIAGE_EVIDENCE,
            lambda e: False,  # this row's citation doesn't verify
            replay=(first.assessment_id, first.artifact_id),
        )
    assert got is None


def _moved(
    engine: Engine, vector: str, *, signed: bool = False, proposed_at: datetime = T0
) -> tuple[Advisory, Finding, Assessment, Assessment]:
    """A challenge admitted on commit A, then the finding reported on commit B."""
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        advisory = seed.advisory()
        on_a = seed.assessment()
        finding = seed.finding(
            advisory_id=advisory.id,
            advisory_match="confirmed",
            fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest(),
        )
        seed.occurrence(finding, on_a, cvss_vector=NVD)
        seed.decision(
            finding,
            assessment_id=on_a.id,
            challenged_cvss_vector=vector,
            actor=None,
            occurred_at=proposed_at,
        )
        if signed:
            seed.decision(
                finding,
                assessment_id=None,
                actor="human:analyst@example.com",
                challenged_cvss_vector=vector,
                occurred_at=T0 + timedelta(hours=1),
            )
        on_b = seed.assessment(occurred_at=T0 + timedelta(days=1))  # another commit
        seed.occurrence(finding, on_b, cvss_vector=NVD)
        uow.commit()
    return advisory, finding, on_a, on_b


def reader_of(advisory: Any, vector: str) -> Any:
    return NS(
        packages=StoredPackages(),
        read=lambda uow, ids: NS(scores={advisory.id: (authority(vector),)}),
    )


def test_a_commit_move_with_the_base_unchanged_keeps_the_challenge_in_force(
    engine: Engine,
) -> None:
    advisory, finding, _, _ = _moved(engine, LOCAL, signed=True)
    with SqlTraustUnitOfWork(engine) as uow:
        assert state_history.reapply(uow, RATING, finding.id, reader_of(advisory, NVD)) is None
        [shown] = FindingViewQuery(RATING, cvss=reader_of(advisory, NVD)).views(
            uow, [uow.findings.get(finding.id)]
        )
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.HIGH, "environmental")


def test_dropped_metrics_return_when_reported_on_the_proposals_commit_again(
    engine: Engine,
) -> None:
    advisory, finding, on_a, _ = _moved(engine, LOCAL)
    new = reader_of(advisory, NEW_BASE)
    with SqlTraustUnitOfWork(engine) as uow:  # Base changed, reported on B: MAV drops
        assert (
            state_history.reapply(uow, RATING, finding.id, new).challenged_cvss_vector == NEW_BASE
        )
        uow.commit()
    with SqlTraustUnitOfWork(engine) as uow:  # reported on A again
        seed = Seed(uow)
        back = seed.assessment(
            ref=uow.repository_refs.get(on_a.repository_ref_id),
            occurred_at=T0 + timedelta(days=2),
        )
        seed.occurrence(finding, back, cvss_vector=NVD)
        uow.commit()
    with SqlTraustUnitOfWork(engine) as uow:
        returned = state_history.reapply(uow, RATING, finding.id, new)
        uow.commit()
    assert returned is not None and returned.challenged_cvss_vector == NEW_BASE + "/MAV:L"


def test_census_and_views_rate_a_moved_finding_the_same_before_reapplication(
    engine: Engine,
) -> None:
    from traust_core.v1.services.findings.census import FindingCensus

    raised = NVD + "/MAC:L"  # on the new AC:H Base a raise, which applies at once
    advisory, finding, _, _ = _moved(engine, raised)
    new = reader_of(advisory, NEW_BASE)  # the Base changed; no restamp has run yet
    with SqlTraustUnitOfWork(engine) as uow:
        [shown] = FindingViewQuery(RATING, cvss=new).views(uow, [uow.findings.get(finding.id)])
        rows = [
            r
            for batch in FindingCensus(RATING, None, new).rows(uow, [finding.repository_id])
            for r in batch
            if r.finding_id == finding.id
        ]
    assert [r.severity for r in rows] == [shown.effective_severity] == [Severity.CRITICAL]


def test_a_reapplication_whose_proof_fails_is_never_committed(engine: Engine) -> None:
    """The decision and its ledger event commit together: a failed append rolls the
    re-application back, and the next restamp records it again."""
    from traust_core.v1.errors import IntegrityError
    from traust_core.v1.services.findings.identity import IdentityPolicy
    from traust_core.v1.services.findings.intake import FindingIntake
    from traust_core.v1.services.findings.taxonomy import TaxonomyPolicy

    advisory, finding, _, _ = _moved(engine, LOCAL)

    class Refusing:
        def __init__(self, uow: Any) -> None: ...

        def append_decision(self, *a: Any, **kw: Any) -> None:
            raise IntegrityError("ledger refused the append")

        def seal(self, repository_id: Any) -> None: ...

    with SqlTraustUnitOfWork(engine) as uow:  # the refused proof surfaces at commit
        intake = FindingIntake(
            uow,
            IdentityPolicy(),
            TaxonomyPolicy(),
            rating=RATING,
            cvss=reader_of(advisory, NEW_BASE),
            ledger=Refusing,  # type: ignore[arg-type]
            packages=StoredPackages(),
        )
        intake.restamp_advisories({advisory.id})
        with pytest.raises(IntegrityError):
            uow.commit()
    with SqlTraustUnitOfWork(engine) as uow:
        rows = uow.decisions.list_for_finding(finding.id)
    assert not [d for d in rows if d.actor == challenged.REAPPLIER]


# --- the score contract: a challenged vector's decision carries no severity -----------------


def test_admission_refuses_a_machine_decision_carrying_a_severity_and_a_vector() -> None:
    both = statement(LOCAL).model_copy(update={"severity": "high"})
    with pytest.raises(ValidationError, match="carries no severity"):
        Disposition.admit([], both, None, T0)


def test_admission_refuses_a_countersign_carrying_a_severity() -> None:
    machine = statement(LOCAL)
    signed = statement(LOCAL, actor=PERSON.ref, at=1).model_copy(
        update={"severity": "high", "rationale": "the cited guard holds, as proposed"}
    )
    with pytest.raises(ValidationError, match="carries no severity"):
        Disposition.admit([machine], signed, PERSON, T0 + timedelta(minutes=2))


def test_a_countersign_carrying_a_severity_is_refused_and_records_nothing(
    engine: Engine,
) -> None:
    assessment, finding = reported(engine, NVD)
    triaged(engine, finding, assessment, challenge(CORRECTED, ("PR", "H", "entry.c:47")))
    with SqlTraustUnitOfWork(engine) as uow:
        before = len(uow.decisions.list_for_finding(finding.id))
    with pytest.raises(pydantic.ValidationError, match="severity"):  # D16: no level at all
        decisions(engine).decide(
            RecordDecision(
                finding_id=finding.id,
                rationale="the cited guard holds: an admin session is required",
                challenged_cvss_vector=CORRECTED,
                severity=Severity.HIGH,
            ),
            PERSON,
        )
    with SqlTraustUnitOfWork(engine) as uow:
        assert len(uow.decisions.list_for_finding(finding.id)) == before
    shown = view(engine, finding)
    assert (shown.effective_severity, shown.cvss.challenge.status) == (
        Severity.CRITICAL,
        "awaiting_signoff",
    )


def test_every_write_refuses_a_decision_carrying_a_severity_and_a_vector(engine: Engine) -> None:
    """`stamp` is the write every decision path takes (a run's statement, a restatement, a
    re-application): none stores both."""
    assessment, finding = reported(engine, NVD)
    with SqlTraustUnitOfWork(engine) as uow:
        draft = Decision(
            finding_id=finding.id,
            assessment_id=assessment,
            statement_key="k",
            severity=Severity.LOW,
            challenged_cvss_vector=CORRECTED,
            occurred_at=T0,
        )
        with pytest.raises(ValidationError, match="carries no severity"):
            state_history.stamp(draft, uow, RATING)


def test_a_divergence_the_admitting_vector_lacks_is_an_integrity_error() -> None:
    from traust_core.v1.errors import IntegrityError
    from traust_core.v1.models.findings import DecisionDivergence

    proposal = statement(LOCAL).model_copy(update={"created_at": T0})
    again = statement(NEW_BASE, actor=challenged.REAPPLIER, at=1).model_copy(
        update={"assessment_id": None, "created_at": T0 + timedelta(minutes=1)}
    )
    kept = DecisionDivergence(decision_id=again.id, metric="MAV", reason="commit_mismatch")
    assert challenged.diverged(again, [proposal, again], [kept]) == (
        challenged.DroppedMetric(metric="MAV", prior_value="L", reason="commit_mismatch"),
    )
    forged = kept.model_copy(update={"metric": "MPR"})
    with pytest.raises(IntegrityError, match="MPR"):
        challenged.diverged(again, [proposal, again], [forged])


def test_a_divergence_reads_the_proposal_held_when_the_reapplication_was_recorded() -> None:
    from traust_core.v1.models.findings import DecisionDivergence

    proposal = statement(LOCAL, grade="E1").model_copy(update={"created_at": T0})
    again = statement(NEW_BASE, actor=challenged.REAPPLIER, grade="E1", at=1).model_copy(
        update={"assessment_id": None, "created_at": T0 + timedelta(minutes=1)}
    )
    later = statement(NVD + "/MAV:A", grade="E0", at=2).model_copy(
        update={"created_at": T0 + timedelta(minutes=2)}
    )
    kept = DecisionDivergence(decision_id=again.id, metric="MAV", reason="commit_mismatch")
    [dropped] = challenged.diverged(again, [proposal, again, later], [kept])
    assert dropped.prior_value == "L"  # never the stronger proposal recorded after it


@pytest.mark.parametrize("proposed_days", [0, 10], ids=["reports after", "recorded late"])
def test_a_second_move_to_a_commit_reapplies_again(engine: Engine, proposed_days: int) -> None:
    """A → B → A → B on a changed Base: the second move to B is its own re-application, so
    the metric only A's evidence binds is dropped again, in reads and the stamped state. A
    proposal recorded after every report still gets a distinct re-application per move."""
    raised = NVD + "/MAC:L"  # on the AC:H Base a raise to critical; without MAC:L, high
    advisory, finding, on_a, on_b = _moved(
        engine, raised, proposed_at=T0 + timedelta(days=proposed_days)
    )
    new = reader_of(advisory, NEW_BASE)

    def report_on(made: Assessment, days: int) -> None:
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            again = seed.assessment(
                ref=uow.repository_refs.get(made.repository_ref_id),
                occurred_at=T0 + timedelta(days=days),
            )
            seed.occurrence(finding, again, cvss_vector=NVD)
            uow.commit()

    def restamped() -> Decision | None:
        with SqlTraustUnitOfWork(engine) as uow:
            made = state_history.restamp(uow, RATING, finding.id, new)
            uow.commit()
        return made

    def stored() -> str | None:
        table = "finding" if engine.dialect.name == "sqlite" else "traust.finding"
        with engine.connect() as conn:
            return conn.exec_driver_sql(
                f"SELECT current_severity FROM {table} WHERE id = '{finding.id}'"
            ).scalar()

    first = restamped()  # on B
    assert first is not None and first.challenged_cvss_vector == NEW_BASE
    report_on(on_a, 2)
    back = restamped()
    assert back is not None and back.challenged_cvss_vector == raised.replace(NVD, NEW_BASE)
    assert stored() == "critical"
    report_on(on_b, 3)
    second = restamped()
    assert second is not None and second.id != first.id
    assert second.challenged_cvss_vector == NEW_BASE
    assert stored() == "high"
    with SqlTraustUnitOfWork(engine) as uow:
        rows = uow.decision_divergences.list_for_decisions({second.id})
        [shown] = FindingViewQuery(RATING, cvss=new).views(uow, [uow.findings.get(finding.id)])
    assert [(d.metric, d.reason) for d in rows] == [("MAC", "commit_mismatch")]
    assert shown.cvss.challenge.decision_id == second.id
    assert [(d.metric, d.prior_value) for d in shown.cvss.challenge.dropped] == [("MAC", "L")]
    assert shown.effective_severity == Severity.HIGH
    assert restamped() is None  # the same report again re-applies nothing


def test_returning_to_an_earlier_base_and_commit_reapplies_again(engine: Engine) -> None:
    """B2 on commit B, then B3 on A, then B2 on B again: the last is its own re-application,
    never suppressed by the first one's identical vector and commit."""
    advisory, finding, on_a, on_b = _moved(engine, LOCAL)
    b3 = NVD.replace("PR:N", "PR:L")

    def reported_on(made: Assessment, days: int) -> None:
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            again = seed.assessment(
                ref=uow.repository_refs.get(made.repository_ref_id),
                occurred_at=T0 + timedelta(days=days),
            )
            seed.occurrence(finding, again, cvss_vector=NVD)
            uow.commit()

    def restamped(base: str) -> Decision | None:
        with SqlTraustUnitOfWork(engine) as uow:
            made = state_history.restamp(uow, RATING, finding.id, reader_of(advisory, base))
            uow.commit()
        return made

    first = restamped(NEW_BASE)  # B2, reported on B
    assert first is not None and first.challenged_cvss_vector == NEW_BASE
    reported_on(on_a, 2)
    middle = restamped(b3)  # B3, reported on A: binds, MAV kept
    assert middle is not None and middle.challenged_cvss_vector == b3 + "/MAV:L"
    reported_on(on_b, 3)
    last = restamped(NEW_BASE)  # B2 on B again
    assert last is not None and last.id not in {first.id, middle.id}
    assert last.challenged_cvss_vector == NEW_BASE
    with SqlTraustUnitOfWork(engine) as uow:
        folded = Disposition.fold(finding.id, uow.decisions.list_for_finding(finding.id))
    assert folded.challenge is not None
    assert (folded.challenge.decision_id, folded.challenge.vector) == (last.id, NEW_BASE)
    assert restamped(NEW_BASE) is None


def test_views_serve_the_published_score_while_sla_and_risk_follow_the_applied_challenge(
    engine: Engine,
) -> None:
    """Owner decisions (2026-12-03): `cvss_score` is the published score `cvss_source` stated;
    the applied challenge's own score is `cvss.challenge.score`; the SLA due date and the risk
    index follow the score behind the effective severity, the challenge's."""
    from tests.v1.services.findings.test_reads import service as findings
    from traust_core.v1.models.common import TimeBucket
    from traust_core.v1.models.findings import FindingFilter
    from traust_core.v1.services.findings.census import FindingCensus
    from traust_core.v1.services.findings.rating import CvssFloor, SlaConfig

    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        assessment = seed.assessment(occurred_at=T0)
        finding = seed.finding(fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest())
        seed.occurrence(finding, assessment, cvss_vector=NVD, cvss_score=Decimal("9.8"))
        seed.decision(
            finding, assessment_id=assessment.id, challenged_cvss_vector=CORRECTED, actor=None
        )
        seed.decision(
            finding,
            assessment_id=None,
            actor="human:analyst@example.com",
            challenged_cvss_vector=CORRECTED,
            occurred_at=T0 + timedelta(hours=1),
        )
        uow.commit()
    floored = RatingPolicy(
        RatingConfig(sla=SlaConfig(cvss_floor=CvssFloor(threshold=Decimal("9.0"), resolve_days=7)))
    )
    unfloored = floored.sla_due(Severity.HIGH, T0, None)  # the challenge's band, no floor
    with SqlTraustUnitOfWork(engine) as uow:
        [shown] = FindingViewQuery(floored).views(uow, [uow.findings.get(finding.id)])
        [row] = [
            r
            for batch in FindingCensus(floored, None, None).rows(uow, [finding.repository_id])
            for r in batch
            if r.finding_id == finding.id
        ]
    assert (shown.cvss_score, shown.cvss_source) == (Decimal("9.8"), CvssSource.SCANNER)
    assert shown.cvss.challenge.score == Decimal("7.2")
    assert (shown.effective_severity, shown.effective_cvss_score) == (Severity.HIGH, Decimal("7.2"))
    assert shown.sla_due == unfloored != T0 + timedelta(days=7)  # 7.2 is under the 9.0 floor
    assert (row.cvss_score, row.sla_due) == (Decimal("9.8"), unfloored)
    *_, point = findings(engine).timeline(
        FindingFilter(repository_id=finding.repository_id), TimeBucket.MONTH
    )
    assert point.risk_index == 7.2  # the challenge's score, never the served 9.8


def test_an_unscored_report_names_no_source_even_under_an_applied_challenge(
    engine: Engine,
) -> None:
    """`cvss_source` is null exactly when the published `cvss_score` is: a report with a vector
    but no score, under an applied challenge, has neither, in views and census alike."""
    from traust_core.v1.services.findings.census import FindingCensus

    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        assessment = seed.assessment(occurred_at=T0)
        finding = seed.finding(fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest())
        seed.occurrence(finding, assessment, cvss_vector=NVD, cvss_score=None)
        seed.decision(
            finding, assessment_id=assessment.id, challenged_cvss_vector=CORRECTED, actor=None
        )
        seed.decision(
            finding,
            assessment_id=None,
            actor="human:analyst@example.com",
            challenged_cvss_vector=CORRECTED,
            occurred_at=T0 + timedelta(hours=1),
        )
        uow.commit()
    with SqlTraustUnitOfWork(engine) as uow:
        [shown] = FindingViewQuery(RATING).views(uow, [uow.findings.get(finding.id)])
        [row] = [
            r
            for batch in FindingCensus(RATING, None, None).rows(uow, [finding.repository_id])
            for r in batch
            if r.finding_id == finding.id
        ]
    assert shown.cvss.challenge.status == "applied"
    assert shown.effective_cvss_score == Decimal("7.2")  # the SLA and risk still count it
    assert (shown.cvss_score, shown.cvss_source) == (None, None)
    assert (row.cvss_score, row.cvss_source) == (None, None)
