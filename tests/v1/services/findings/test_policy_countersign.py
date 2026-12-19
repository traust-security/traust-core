"""The policy countersign: review.countersign waiving a person's countersign of a machine
not_affected or a lowering challenged vector, recorded as core's own decision."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.services.findings.test_challenged_vector import (
    CORRECTED,
    HIGHER,
    NVD,
    PERSON,
    challenge,
    reported,
    view,
)
from tests.v1.services.findings.test_triage_record import (
    CHECKOUT,
    CLEAN_NA,
    PROVENANCE,
    Scan,
    decisions,
    pending,
    scan,
    triage,
)
from traust_core.v1.errors import ForbiddenError
from traust_core.v1.models.findings import (
    POLICY_COUNTERSIGNER,
    Decision,
    Disposition,
    Finding,
    RecordDecision,
)
from traust_core.v1.models.identity import IdentitySource, Principal
from traust_core.v1.models.vocabulary import ActorKind, ReviewItemStatus, Severity
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy
from traust_core.v1.services.findings.review import (
    CountersignConfig,
    FindingReview,
    ReviewPolicy,
)
from traust_core.v1.services.findings.views import FindingViewQuery

WAIVE_NA = CountersignConfig.model_validate({"default": {"not_affected": {"auto_accept": {}}}})
WAIVE_LOWERING = CountersignConfig.model_validate(
    {"default": {"cvss_lowering": {"countersign": False}}}
)


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as eng:
        yield eng


POLICY = Principal(
    identity=POLICY_COUNTERSIGNER.removeprefix("machine:"),
    kind=ActorKind.MACHINE,
    display="review.countersign",
    verified_by=IdentitySource.DATABASE,
)


def history(engine: Engine, finding: Finding) -> list[Decision]:
    with SqlTraustUnitOfWork(engine) as uow:
        return uow.decisions.list_for_finding(finding.id)


def by_policy(engine: Engine, finding: Finding) -> list[Decision]:
    return [d for d in history(engine, finding) if d.actor == POLICY_COUNTERSIGNER]


def folded(engine: Engine, finding: Finding) -> Disposition:
    return Disposition.fold(finding.id, history(engine, finding))


def record_na(
    engine: Engine, s: Scan, verdict: dict[str, Any] = CLEAN_NA, at: int = 0, **kw: Any
) -> Decision:
    [made] = decisions(engine, **kw).record(
        s.assessment_id, triage((s.findings[at], verdict)), PROVENANCE, CHECKOUT
    )
    return made


def test_a_not_affected_that_meets_its_bar_stands_on_the_policys_countersign(
    engine: Engine,
) -> None:
    s = scan(engine, 1)
    [finding] = s.findings
    made = record_na(engine, s, countersign=WAIVE_NA, ledger=True)
    assert (made.validity, made.auto_accept_tier, made.actor) == ("not_affected", False, None)
    [signed] = by_policy(engine, finding)
    with SqlTraustUnitOfWork(engine) as uow:
        triaged = uow.assessments.get(made.assessment_id)
        assert uow.events.find_by_decision(signed.id) is not None
        assert uow.events.find_by_decision(made.id) is not None
    assert (signed.validity, signed.assessment_id, signed.auto_accept_tier) == (
        "not_affected",
        None,
        False,
    )
    assert (signed.repository_ref_id, signed.artifact_id, signed.occurred_at) == (
        triaged.repository_ref_id,
        made.artifact_id,
        made.occurred_at,
    )
    assert (signed.restates_id, signed.ticket) == (None, None)
    disposition = folded(engine, finding)
    assert (disposition.validity, disposition.awaiting_signoff) == ("not_affected", False)
    assert not disposition.is_open()
    assert view(engine, finding).disposition.awaiting_signoff is False
    # never an analyst: the salted audit valve samples it like an auto-accepted FP (no salt: all)
    assert pending(engine, finding) == [("fp_audit_valve", True)]


def test_with_the_policy_off_a_machine_not_affected_still_waits_for_a_person(
    engine: Engine,
) -> None:
    s = scan(engine, 1)
    record_na(engine, s)
    [finding] = s.findings
    assert by_policy(engine, finding) == []
    assert folded(engine, finding).awaiting_signoff
    assert pending(engine, finding) == [("analyst_review", True)]


def test_a_not_affected_below_its_bar_waits_for_a_person_under_the_policy(
    engine: Engine,
) -> None:
    s = scan(engine, 1)
    dissent = {"vote_breakdown": {**CLEAN_NA["vote_breakdown"], "false_positive": 1}}
    record_na(engine, s, {**CLEAN_NA, **dissent}, countersign=WAIVE_NA)
    [finding] = s.findings
    assert by_policy(engine, finding) == []
    assert folded(engine, finding).awaiting_signoff
    assert pending(engine, finding) == [("analyst_review", True)]


def test_a_replayed_triage_never_writes_a_second_countersign(engine: Engine) -> None:
    s = scan(engine, 1)
    [finding] = s.findings
    first = record_na(engine, s, countersign=WAIVE_NA)
    before = history(engine, finding)
    again = record_na(engine, s, countersign=WAIVE_NA)
    assert again.id == first.id
    assert [d.id for d in history(engine, finding)] == [d.id for d in before]
    assert len(by_policy(engine, finding)) == 1
    assert pending(engine, finding) == [("fp_audit_valve", True)]


def test_a_policy_change_never_alters_recorded_decisions(engine: Engine) -> None:
    s = scan(engine, 2)
    waived, held = s.findings
    record_na(engine, s, at=0, countersign=WAIVE_NA)
    record_na(engine, s, at=1)
    rows = {f.id: history(engine, f) for f in s.findings}
    record_na(engine, s, at=0)  # the policy since switched off
    record_na(engine, s, at=1, countersign=WAIVE_NA)  # the policy since switched on
    assert {f.id: history(engine, f) for f in s.findings} == rows
    assert not folded(engine, waived).awaiting_signoff
    assert folded(engine, held).awaiting_signoff
    assert by_policy(engine, held) == []


def lowered(engine: Engine, **kw: Any) -> tuple[Finding, Decision]:
    assessment, finding = reported(engine, NVD)
    return finding, relowered(engine, assessment, finding, **kw)


def relowered(engine: Engine, assessment: UUID, finding: Finding, **kw: Any) -> Decision:
    doc = triage(
        (
            finding,
            {
                "verdict": "true_positive",
                "challenged_vector": challenge(CORRECTED, ("PR", "H", "entry.c:47")),
            },
        )
    )
    [made] = decisions(engine, **kw).record(assessment, doc, PROVENANCE, CHECKOUT)
    return made


def test_a_waived_lowering_applies_on_the_policys_countersign(engine: Engine) -> None:
    finding, made = lowered(engine, countersign=WAIVE_LOWERING, ledger=True)
    [signed] = by_policy(engine, finding)
    assert (signed.challenged_cvss_vector, signed.validity, signed.severity) == (
        CORRECTED,
        None,
        None,
    )
    assert (signed.assessment_id, signed.occurred_at) == (None, made.occurred_at)
    with SqlTraustUnitOfWork(engine) as uow:
        assert uow.events.find_by_decision(signed.id) is not None
    shown = view(engine, finding)
    assert shown.cvss.challenge.status == "applied"
    assert shown.effective_severity == Severity.HIGH
    # the proposal stays the machine's: the countersign is never itself a proposal
    challenge_held = folded(engine, finding).challenge
    assert challenge_held is not None
    assert (challenge_held.decision_id, challenge_held.countersigned) == (made.id, (CORRECTED,))
    triaged = history(engine, finding)
    with SqlTraustUnitOfWork(engine) as uow:
        assessment = uow.assessments.get(made.assessment_id).baseline_assessment_id
    assert assessment is not None
    assert relowered(engine, assessment, finding, countersign=WAIVE_LOWERING).id == made.id
    assert history(engine, finding) == triaged


def test_an_unwaived_lowering_still_awaits_a_person(engine: Engine) -> None:
    finding, _ = lowered(engine)
    assert by_policy(engine, finding) == []
    shown = view(engine, finding)
    assert shown.cvss.challenge.status == "awaiting_signoff"
    assert shown.effective_severity == Severity.CRITICAL


def test_a_raise_needs_no_countersign_so_the_policy_writes_none(engine: Engine) -> None:
    assessment, finding = reported(engine, HIGHER)
    raised = HIGHER.replace("AC:H", "AC:L")
    doc = triage(
        (
            finding,
            {
                "verdict": "true_positive",
                "challenged_vector": challenge(raised, ("AC", "L", "entry.c:47")),
            },
        )
    )
    decisions(engine, countersign=WAIVE_LOWERING).record(assessment, doc, PROVENANCE, CHECKOUT)
    assert by_policy(engine, finding) == []
    assert view(engine, finding).cvss.challenge.status == "applied"


def test_the_policy_actor_is_never_a_verified_human(engine: Engine) -> None:
    assert POLICY.ref == POLICY_COUNTERSIGNER
    assert not POLICY.is_verified_human()
    s = scan(engine, 1)
    [finding] = s.findings
    service = decisions(engine)
    with pytest.raises(ForbiddenError, match="verified human"):
        service.decide(
            RecordDecision(
                finding_id=finding.id, rationale="the policy waives it", validity="not_affected"
            ),
            POLICY,
        )
    review = FindingReview(
        SqlTraustUnitOfWork(engine),
        ReviewPolicy(),
        service,
        FindingViewQuery(RatingPolicy(RatingConfig())),
    )
    with pytest.raises(ForbiddenError, match="verified human"):
        review.resolve(
            uuid4(),
            RecordDecision(
                finding_id=finding.id, rationale="the policy answers it", validity="not_affected"
            ),
            POLICY,
            status=ReviewItemStatus.ACCEPTED,
        )


T0 = datetime(2026, 12, 18, 9, tzinfo=UTC)
FINDING = uuid4()


def said(at: int, *, actor: str | None = None, **kw: Any) -> Decision:
    return Decision(
        finding_id=FINDING,
        assessment_id=None if actor else uuid4(),
        actor=actor,
        statement_key=f"k-{uuid4()}",
        occurred_at=T0 + timedelta(minutes=at),
        **kw,
    )


PROOF = said(0, validity="confirmed", evidence_grade="E0")


def test_the_policy_never_counts_toward_the_execution_proof_two_person_rule() -> None:
    first = said(1, actor="human:alice", validity="not_affected", evidence_grade="E0")
    policy = said(2, actor=POLICY_COUNTERSIGNER, validity="not_affected", evidence_grade="E0")
    held = Disposition.fold(FINDING, [PROOF, first, policy])
    assert (held.validity, held.fp_reassertion_blocked) == ("confirmed", True)
    second = said(3, actor="human:bob", validity="not_affected", evidence_grade="E0")
    assert Disposition.fold(FINDING, [PROOF, first, policy, second]).validity == "not_affected"


def test_the_policy_countersigns_only_not_affected_never_a_false_positive() -> None:
    machine = said(0, validity="false_positive")
    policy = said(0, actor=POLICY_COUNTERSIGNER, validity="false_positive")
    held = Disposition.fold(FINDING, [machine, policy])
    assert (held.validity, held.awaiting_signoff) == (None, True)


def test_the_policys_countersign_never_raises_assurance() -> None:
    machine = said(0, validity="not_affected")
    policy = said(0, actor=POLICY_COUNTERSIGNER, validity="not_affected")
    alone = Disposition.fold(FINDING, [machine])
    signed = Disposition.fold(FINDING, [machine, policy])
    assert signed.assurance == alone.assurance == "claimed"
    assert (alone.validity, signed.validity) == (None, "not_affected")


def test_a_person_still_countersigns_after_the_policy_did(engine: Engine) -> None:
    finding, _ = lowered(engine, countersign=WAIVE_LOWERING)
    decisions(engine).decide(
        RecordDecision(
            finding_id=finding.id,
            rationale="the cited guard holds: an admin session is required",
            challenged_cvss_vector=CORRECTED,
        ),
        PERSON,
    )
    assert view(engine, finding).cvss.challenge.status == "applied"
    assert len(by_policy(engine, finding)) == 1
