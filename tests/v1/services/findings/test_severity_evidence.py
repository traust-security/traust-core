"""D16 (owner, 2026-12-21): nobody sets a severity without evidence.

No new severity level is recorded on any path. A level a person recorded before D16 keeps
applying, as basis `judgement`, and its `severity_without_evidence` review is settled when its
replacement applies: an administrator's restatement that carries a vector the calculator scores
(a raise at once, a lowering once one of the restatement's approvers countersigns, D17) or
clears the level (only when that lowers nothing), or a machine lane's challenged vector. A
restatement for another field carries the level, and its review, to the new row.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pydantic
import pytest
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services.findings.test_challenged_vector import (
    CORRECTED,
    HIGHER,
    NVD,
    challenge,
    triaged,
)
from traust_core.v1.errors import ForbiddenError, ValidationError
from traust_core.v1.models.findings import (
    REAPPLIER,
    Decision,
    Disposition,
    Finding,
    RecordDecision,
    Restatement,
)
from traust_core.v1.models.identity import IdentitySource, Principal, Role
from traust_core.v1.models.vocabulary import ActorKind, Severity
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.repositories import InMemoryObjectStore
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.findings import state_history
from traust_core.v1.services.findings.decisions import FindingDecisions
from traust_core.v1.services.findings.precedents import FindingPrecedents
from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy
from traust_core.v1.services.findings.review import ReviewPolicy, request
from traust_core.v1.services.findings.views import FindingViewQuery
from traust_core.v1.services.lint import Lint

RATING = RatingPolicy(RatingConfig())
NOW = datetime(2026, 12, 21, 9, tzinfo=UTC)
REASON = "severity_without_evidence"
ANALYST = "human:analyst@example.com"


def person(name: str, *roles: Role) -> Principal:
    return Principal(
        identity=f"{name}@example.com",
        kind=ActorKind.HUMAN,
        display=name,
        verified_by=IdentitySource.OIDC,
        roles=frozenset(roles),
    )


ADMIN = person("admin", Role.ADMIN, Role.RESTATE)
BOB = person("bob")  # the restatement's approver
ALICE = person("alice")  # another person, not an approver
AUTHORITY: dict[str, Any] = {
    "reason": "data_error",
    "ticket": "SEC-160",
    "rationale": "the level was typed without evidence before D16",
}


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as eng:
        yield eng


def decisions(engine: Engine) -> FindingDecisions:
    uow = SqlTraustUnitOfWork(engine)
    return FindingDecisions(
        uow,
        None,
        Lint({}),
        FindingPrecedents(uow),
        clock=FixedClock(NOW),
        objects=InMemoryObjectStore(),
        review=ReviewPolicy(),
        rating=RATING,
    )


def finding(
    engine: Engine, *, reported: str = "low", vector: str | None = None, level: str | None
) -> tuple[Finding, Decision]:
    """A finding reported at `reported` (and `vector`), with a person's decision: a pre-D16
    `level` (with its review, as the upgrade opens it) or none."""
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        found = seed.finding(fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest())
        seed.occurrence(found, seed.assessment(), severity=reported, cvss_vector=vector)
        made = seed.decision(found, actor=ANALYST, validity="confirmed", severity=level)
        if level is not None:
            request(uow, found.id, REASON, made.id)  # type: ignore[arg-type]
        uow.commit()
    return found, made


def view(engine: Engine, found: Finding) -> Any:
    with SqlTraustUnitOfWork(engine) as uow:
        return FindingViewQuery(RATING).views(uow, [uow.findings.get(found.id)])[0]


def reviews(engine: Engine, found: Finding) -> list[tuple[UUID | None, str, UUID | None]]:
    with SqlTraustUnitOfWork(engine) as uow:
        return [
            (i.decision_id, i.status, i.resolved_by_decision_id)
            for i in uow.review_items.list_for_finding(found.id)
            if i.reason == REASON
        ]


def restate(decision: Decision, *approvers: str, **kw: Any) -> Restatement:
    return Restatement(decision_id=decision.id, approvers=approvers, **{**AUTHORITY, **kw})


def countersign(engine: Engine, found: Finding, vector: str, who: Principal) -> Decision:
    return decisions(engine).decide(
        RecordDecision(
            finding_id=found.id,
            rationale="the restatement's vector holds, as reviewed",
            challenged_cvss_vector=vector,
        ),
        who,
    )


# --- no new level, on any path ---------------------------------------------------------


def test_the_decide_door_and_a_restatement_take_no_severity_level() -> None:
    with pytest.raises(pydantic.ValidationError, match="severity"):
        RecordDecision(finding_id=uuid4(), rationale="raised it", severity=Severity.HIGH)
    with pytest.raises(pydantic.ValidationError, match="severity"):
        Restatement(decision_id=uuid4(), severity=Severity.LOW, **AUTHORITY)


def test_no_write_records_a_new_level(engine: Engine) -> None:
    found, legacy = finding(engine, level="high")
    with SqlTraustUnitOfWork(engine) as uow:
        (reported,) = uow.occurrences.list_for_finding(found.id)
    drafts = [
        # a person's, an assessor's, and a restatement that changes the level it restates
        Decision(
            finding_id=found.id, actor=ANALYST, severity="low", statement_key="k", occurred_at=NOW
        ),
        Decision(
            finding_id=found.id,
            assessment_id=reported.assessment_id,
            severity="low",
            statement_key="k",
            occurred_at=NOW,
        ),
        legacy.model_copy(
            update={
                "id": None,
                "created_at": None,
                "restates_id": legacy.id,
                "actor": ADMIN.ref,
                "severity": "low",
                "occurred_at": NOW,
                **AUTHORITY,
            }
        ),
    ]
    for draft in drafts:
        with SqlTraustUnitOfWork(engine) as uow:
            draft = draft.model_copy(update={"statement_key": f"k-{uuid4()}"})
            with pytest.raises(ValidationError, match="never recorded"):
                state_history.record(draft, uow, RATING)
    with SqlTraustUnitOfWork(engine) as uow:
        assert uow.decisions.list_for_finding(found.id) == [legacy]


# --- a legacy level keeps applying, and its restatement carries it -----------------------


def test_a_legacy_level_keeps_applying_as_judgement(engine: Engine) -> None:
    found, _ = finding(engine, reported="low", level="high")
    shown = view(engine, found)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.HIGH, "judgement")


def test_a_restatement_of_another_field_carries_the_level_and_its_review(engine: Engine) -> None:
    found, legacy = finding(engine, reported="low", level="high")
    copy = decisions(engine).restate(restate(legacy, validity="false_positive"), ADMIN)
    assert (copy.restates_id, copy.severity, copy.validity) == (
        legacy.id,
        "high",
        "false_positive",
    )
    assert reviews(engine, found) == [(copy.id, "pending", None)]
    assert view(engine, found).disposition.severity == Severity.HIGH


def test_a_restatement_never_sets_or_changes_a_bare_level(engine: Engine) -> None:
    _, legacy = finding(engine, level="high")
    request = restate(legacy, validity="false_positive").model_dump() | {"severity": "low"}
    with pytest.raises(pydantic.ValidationError, match="severity"):
        decisions(engine).restate(Restatement.model_validate(request), ADMIN)


# --- clearing a legacy level ------------------------------------------------------------


def test_clearing_a_level_that_lowered_the_finding_applies_at_once(engine: Engine) -> None:
    found, legacy = finding(engine, reported="high", level="low")
    assert view(engine, found).effective_severity == Severity.LOW
    cleared = decisions(engine).restate(restate(legacy, clear_severity=True), ADMIN)
    assert (cleared.severity, cleared.validity) == (None, "confirmed")  # only the level goes
    shown = view(engine, found)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.HIGH, "scanner")
    assert reviews(engine, found) == [(cleared.id, "accepted", cleared.id)]


@pytest.mark.parametrize("reported", ["low", "unrated"])  # unrated counts as a lowering
def test_a_clear_that_would_lower_the_severity_is_refused(engine: Engine, reported: str) -> None:
    found, legacy = finding(engine, reported=reported, level="high")
    for approvers in ((), (BOB.identity,)):  # an approver doesn't make it allowed
        with pytest.raises(ValidationError, match="restate with a vector"):
            decisions(engine).restate(restate(legacy, *approvers, clear_severity=True), ADMIN)
    with SqlTraustUnitOfWork(engine) as uow:
        assert uow.decisions.list_for_finding(found.id) == [legacy]
    shown = view(engine, found)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.HIGH, "judgement")
    assert reviews(engine, found) == [(legacy.id, "pending", None)]


def test_a_clear_that_leaves_the_band_unchanged_applies_at_once(engine: Engine) -> None:
    found, legacy = finding(engine, reported="medium", level="medium")
    cleared = decisions(engine).restate(restate(legacy, clear_severity=True), ADMIN)
    shown = view(engine, found)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.MEDIUM, "scanner")
    assert reviews(engine, found) == [(cleared.id, "accepted", cleared.id)]


def test_only_a_persons_recorded_level_can_be_cleared(engine: Engine) -> None:
    _, plain = finding(engine, level=None)
    with pytest.raises(ValidationError, match="nothing to clear"):
        decisions(engine).restate(restate(plain, clear_severity=True), ADMIN)


# --- an administrator's override, through the calculator --------------------------------


def test_an_override_vector_on_a_finding_with_no_prior_level_is_scored(engine: Engine) -> None:
    found, plain = finding(engine, reported="medium", vector=HIGHER, level=None)
    raised = HIGHER.replace("AC:H", "AC:L")
    copy = decisions(engine).restate(restate(plain, challenged_cvss_vector=raised), ADMIN)
    assert (copy.challenged_cvss_vector, copy.severity, copy.validity) == (
        raised,
        None,
        "confirmed",
    )
    shown = view(engine, found)  # a raise applies at once
    assert (shown.cvss.challenge.status, shown.cvss.basis) == ("applied", "corrected_base")
    with pytest.raises(ValidationError, match="can't score"):
        decisions(engine).restate(restate(copy, challenged_cvss_vector="CVSS:3.1/AV:Q"), ADMIN)


def test_a_lowering_override_is_countersigned_by_one_of_its_approvers(engine: Engine) -> None:
    found, legacy = finding(engine, reported="critical", vector=NVD, level="critical")
    with pytest.raises(ValidationError, match="names at least one"):
        decisions(engine).restate(restate(legacy, challenged_cvss_vector=CORRECTED), ADMIN)
    override = decisions(engine).restate(
        restate(legacy, BOB.identity, challenged_cvss_vector=CORRECTED), ADMIN
    )
    assert (override.severity, override.challenged_cvss_vector) == (None, CORRECTED)
    shown = view(engine, found)
    assert (shown.effective_severity, shown.cvss.challenge.status) == (
        Severity.CRITICAL,
        "awaiting_signoff",
    )
    assert reviews(engine, found) == [(override.id, "pending", None)]
    for who in (ALICE, ADMIN):  # neither an approver nor the author signs it
        with pytest.raises(ForbiddenError, match="approvers"):
            countersign(engine, found, CORRECTED, who)
    signed = countersign(engine, found, CORRECTED, BOB)
    shown = view(engine, found)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.HIGH, "corrected_base")
    assert reviews(engine, found) == [(override.id, "accepted", signed.id)]


# --- a machine lane's challenge settles the review when it applies -----------------------


def test_a_machine_raise_settles_the_review_at_once(engine: Engine) -> None:
    found, _ = finding(engine, reported="medium", vector=HIGHER, level="low")
    with SqlTraustUnitOfWork(engine) as uow:
        (occurrence,) = uow.occurrences.list_for_finding(found.id)
    raised = HIGHER.replace("AC:H", "AC:L")
    made = triaged(
        engine, found, occurrence.assessment_id, challenge(raised, ("AC", "L", "entry.c:47"))
    )
    (item,) = reviews(engine, found)
    assert item[1:] == ("accepted", made.id)


def test_a_machine_lowering_settles_the_review_only_once_countersigned(engine: Engine) -> None:
    found, legacy = finding(engine, reported="critical", vector=NVD, level="critical")
    with SqlTraustUnitOfWork(engine) as uow:
        (occurrence,) = uow.occurrences.list_for_finding(found.id)
    triaged(
        engine, found, occurrence.assessment_id, challenge(CORRECTED, ("PR", "H", "entry.c:47"))
    )
    assert reviews(engine, found) == [(legacy.id, "pending", None)]
    signed = countersign(engine, found, CORRECTED, ALICE)  # any person signs a machine's
    assert reviews(engine, found) == [(legacy.id, "accepted", signed.id)]


# --- review regressions -----------------------------------------------------------------


def legacy_only(engine: Engine, *, reported: str, level: str) -> tuple[Finding, Decision]:
    """A finding whose person's pre-D16 decision states only a level (no validity)."""
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repository = seed.repository(url=f"https://forge.example/o/{uuid4().hex}")
        found = seed.finding(repository)
        audit = seed.assessment(seed.repository_ref(repository))
        seed.occurrence(found, audit, severity=reported)
        made = seed.decision(found, actor=ANALYST, validity=None, severity=level)
        request(uow, found.id, REASON, made.id)  # type: ignore[arg-type]
        uow.commit()
    return found, made


def test_clearing_a_severity_only_decision_is_folded_by_direction(engine: Engine) -> None:
    raised, lowering = legacy_only(engine, reported="high", level="low")
    cleared = decisions(engine).restate(restate(lowering, clear_severity=True), ADMIN)
    assert view(engine, raised).effective_severity == Severity.HIGH  # gone at once: a raise
    assert reviews(engine, raised) == [(cleared.id, "accepted", cleared.id)]
    held, legacy = legacy_only(engine, reported="low", level="high")
    with pytest.raises(ValidationError, match="restate with a vector"):
        decisions(engine).restate(restate(legacy, BOB.identity, clear_severity=True), ADMIN)
    assert view(engine, held).effective_severity == Severity.HIGH
    assert reviews(engine, held) == [(legacy.id, "pending", None)]


def test_a_settled_review_takes_its_level_out_of_the_fold() -> None:
    level = Decision(
        id=uuid4(),
        finding_id=uuid4(),
        actor=ANALYST,
        severity="high",
        statement_key="k",
        occurred_at=NOW,
    )
    assert Disposition.fold(level.finding_id, [level]).severity == Severity.HIGH
    assert Disposition.fold(level.finding_id, [level], settled={level.id}).severity is None


def test_restating_a_countersign_for_another_field_keeps_the_sign_off(engine: Engine) -> None:
    found, _ = finding(engine, reported="critical", vector=NVD, level=None)
    with SqlTraustUnitOfWork(engine) as uow:
        (occurrence,) = uow.occurrences.list_for_finding(found.id)
    triaged(
        engine, found, occurrence.assessment_id, challenge(CORRECTED, ("PR", "H", "entry.c:47"))
    )
    signed = decisions(engine).decide(
        RecordDecision(
            finding_id=found.id,
            rationale="the cited guard holds: an admin session is required",
            evidence_grade="E2",
            challenged_cvss_vector=CORRECTED,
        ),
        ALICE,
    )
    assert view(engine, found).cvss.challenge.status == "applied"
    copy = decisions(engine).restate(restate(signed, evidence_grade="E1"), ADMIN)
    assert copy.challenged_cvss_vector == CORRECTED  # carried, never a new proposal
    shown = view(engine, found)
    assert (shown.cvss.challenge.status, shown.effective_severity) == ("applied", Severity.HIGH)


def test_an_overrides_reapplication_keeps_its_approver_gate(engine: Engine) -> None:
    found, legacy = finding(engine, reported="critical", vector=NVD, level="critical")
    override = decisions(engine).restate(
        restate(legacy, BOB.identity, challenged_cvss_vector=CORRECTED), ADMIN
    )
    reapplied = CORRECTED.replace("AC:L", "AC:H")
    with SqlTraustUnitOfWork(engine) as uow:  # core's own re-application of the override (D18)
        Seed(uow).decision(
            found,
            actor=REAPPLIER,
            validity=None,
            challenged_cvss_vector=reapplied,
            occurred_at=override.occurred_at + timedelta(seconds=1),
        )
        uow.commit()
    for who in (ALICE, ADMIN):
        with pytest.raises(ForbiddenError, match="approvers"):
            countersign(engine, found, reapplied, who)
    countersign(engine, found, reapplied, BOB)


def test_an_older_audits_rubric_level_wins_over_checkovs_for_its_occurrence(
    engine: Engine,
) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        found = seed.finding(fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest())
        audit = seed.assessment(kind="cloud-config")
        seed.occurrence(found, audit, severity="high")  # Checkov's own rating
        seed.decision(found, assessment_id=audit.id, actor=None, validity=None, severity="critical")
        uow.commit()
    shown = view(engine, found)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.CRITICAL, "scanner")


def test_a_level_settled_by_a_challenge_stays_out_of_the_fold_when_later_cleared() -> None:
    """Once a machine challenge settled a level's review, an administrator's clear of that
    level finds nothing in force to lower: it never reads the settled level back."""
    level = Decision(
        id=uuid4(),
        finding_id=uuid4(),
        actor=ANALYST,
        severity="critical",
        statement_key="k",
        occurred_at=NOW,
    )
    clear = level.model_copy(
        update={
            "id": uuid4(),
            "restates_id": level.id,
            "actor": ADMIN.ref,
            "severity": None,
            "statement_key": "k2",
            **AUTHORITY,
        }
    )
    pending = Disposition.fold(level.finding_id, [level, clear])
    assert (pending.severity, pending.severity_cleared) == (Severity.CRITICAL, True)
    settled = Disposition.fold(level.finding_id, [level, clear], settled={level.id})
    assert (settled.severity, settled.severity_cleared) == (None, False)


def test_an_unscored_finding_sheds_a_lowering_level_by_a_vector_of_its_own(
    engine: Engine,
) -> None:
    """A scanner-only finding has no Base to correct: the administrator's override states the
    finding's own Base vector, scored by the calculator, and an approver countersigns it."""
    found, legacy = finding(engine, reported="low", level="high")
    with pytest.raises(ValidationError, match="restate with a vector"):
        decisions(engine).restate(restate(legacy, BOB.identity, clear_severity=True), ADMIN)
    with pytest.raises(ValidationError, match="Base metrics only"):
        decisions(engine).restate(
            restate(legacy, BOB.identity, challenged_cvss_vector=HIGHER + "/MAV:L"), ADMIN
        )
    override = decisions(engine).restate(
        restate(legacy, BOB.identity, challenged_cvss_vector=HIGHER), ADMIN
    )
    shown = view(engine, found)  # 4.2 medium lowers the pre-D16 high: it waits
    assert (shown.effective_severity, shown.cvss.challenge.status) == (
        Severity.HIGH,
        "awaiting_signoff",
    )
    signed = countersign(engine, found, HIGHER, BOB)
    shown = view(engine, found)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.MEDIUM, "corrected_base")
    assert reviews(engine, found) == [(override.id, "accepted", signed.id)]
