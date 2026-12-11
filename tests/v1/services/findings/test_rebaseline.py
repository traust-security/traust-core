"""Identity moves and rebaseline, ported from traust-engine tests/test_finding_identity.py
(match_findings tiers): a moved finding keeps its id, and the move needs a person."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed
from traust_core.v1.context import Config, Context
from traust_core.v1.errors import ConflictError, ForbiddenError, NotFoundError, ValidationError
from traust_core.v1.models.common import CodeSpan, RepoPath
from traust_core.v1.models.findings import (
    REBASELINER,
    CweId,
    Finding,
    FindingCandidate,
    FindingView,
    Label,
    Location,
    RecordDecision,
)
from traust_core.v1.models.identity import IdentitySource, Principal, Role
from traust_core.v1.models.integrity import Fingerprint, sha256_hex
from traust_core.v1.models.vocabulary import ActorKind, Severity
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.findings import FindingIntake, IdentityPolicy, TaxonomyPolicy

REPO = uuid4()


def hx(name: str) -> str:
    return sha256_hex(name.encode())


PERSON = Principal(
    identity="analyst@example.com",
    kind=ActorKind.HUMAN,
    display="Analyst",
    verified_by=IdentitySource.OIDC,
    roles=frozenset({Role.ADMIN}),
)


def view(title: str, paths: tuple[str, ...], cwes: tuple[str, ...], fp: str) -> FindingView:
    finding = Finding(
        id=uuid4(), repository_id=REPO, fingerprint_algo="v3", fingerprint=hx(fp), title=title
    )
    return FindingView(
        finding=finding,
        effective_severity=Severity.HIGH,
        locations=tuple(Location(occurrence_id=uuid4(), path=p) for p in paths),
        cwes=cwes,
    )


def cand(label: str, title: str, paths: tuple[str, ...], cwes: tuple[str, ...]) -> FindingCandidate:
    return FindingCandidate(
        label=Label(label),
        repository_id=REPO,
        title=title,
        cwes=tuple(CweId(c) for c in cwes),
        locations=tuple(CodeSpan(path=RepoPath(p)) for p in paths),
        reported_severity=Severity.HIGH,
    )


SQLI = "SQL injection in the reconcile handler"
OLD = [
    view(SQLI, ("a/db.go", "a/h.go"), ("CWE-89",), "fp-sqli"),
    view("Missing auth on admin route", ("api/admin.go",), ("CWE-306",), "fp-auth"),
    view("Reflected XSS in search page", ("web/search.go",), ("CWE-79",), "fp-xss"),
    view("Hardcoded token", ("cfg/token.go",), ("CWE-798",), "fp-kept"),
    view("Something unrelated entirely", ("x/y.go",), ("CWE-20",), "fp-gone"),
]


@pytest.mark.parametrize(
    ("new", "want"),
    [
        (  # same paths, same primary CWE, another fingerprint (e.g. a recipe change)
            [cand("N1", "SQLi in reconcile", ("./a/h.go", "a/db.go"), ("CWE-89", "CWE-564"))],
            {0: ("N1", "path_cwe", None, None)},
        ),
        (  # CWE reclassified, paths overlap 2/3
            [cand("N1", SQLI, ("a/db.go", "a/h.go", "a/q.go"), ("CWE-943",))],
            {0: ("N1", "path_set", 1.0, 0.667)},
        ),
        (  # file moved, title kept
            [cand("N1", "Missing auth on the admin route", ("srv/admin.go",), ("CWE-306",))],
            {1: ("N1", "title", 0.931, None)},
        ),
        (  # the fingerprint still matches: intake keeps it, no move
            [cand("N1", "Hardcoded token", ("cfg/token.go",), ("CWE-798",))],
            {},
        ),
        ([cand("N1", "Brand new finding", ("new/thing.go",), ("CWE-400",))], {}),
        ([], {}),
    ],
    ids=["path-cwe", "path-set", "title", "fingerprint", "unmatched", "empty"],
)
def test_the_move_ladder(new: list[FindingCandidate], want: dict[int, tuple[Any, ...]]) -> None:
    keys = [
        Fingerprint("v3", hx("fp-kept" if c.title == "Hardcoded token" else f"new-{c.label}"))
        for c in new
    ]
    moves = IdentityPolicy().moves(OLD, new, keys)
    got = {
        next(i for i, v in enumerate(OLD) if v.finding.id == m.finding_id): (
            m.label,
            m.matched_by,
            m.similarity,
            m.path_overlap,
        )
        for m in moves
    }
    assert got == want
    assert all(m.fingerprint == hx(f"new-{m.label}") for m in moves)


def test_a_candidate_is_claimed_once() -> None:
    twins = [view(SQLI, ("a/db.go",), ("CWE-89",), f"fp-{i}") for i in range(2)]
    new = [cand("N1", SQLI, ("a/db.go",), ("CWE-89",))]
    moves = IdentityPolicy().moves(twins, new, [Fingerprint("v3", hx("new"))])
    assert [m.finding_id for m in moves] == [twins[0].finding.id]


def test_an_exposure_finding_never_moves() -> None:
    """Its identity is (advisory, package); another package is another exposure."""
    old = view(SQLI, ("a/db.go",), ("CWE-89",), "fp-exposure")
    exposure = old.model_copy(
        update={"finding": old.finding.model_copy(update={"fingerprint_algo": "exposure-v1"})}
    )
    new = [cand("N1", SQLI, ("a/db.go",), ("CWE-89",))]
    assert IdentityPolicy().moves([exposure], new, [Fingerprint("v3", hx("new"))]) == []


# the service


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as eng:
        yield eng


@pytest.fixture
def services(engine: Engine, tmp_path: Path) -> Any:
    ctx = Context(Config(home=tmp_path))
    ctx.__dict__["database"] = engine
    return ctx.services()


def audited(engine: Engine, services: Any, paths: tuple[str, ...]) -> tuple[UUID, UUID]:
    """A repository audited once: the repository and its one finding."""
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository(url=f"https://github.com/example/svc-{uuid4().hex[:6]}")
        ref = seed.repository_ref(repo)
        run = seed.assessment(ref, kind="secure-code")
        uow.commit()
    candidate = reaudit(repo.id, paths)  # type: ignore[arg-type]
    taken = services.findings.intake.accept(run.id, [candidate])
    return repo.id, taken.findings[candidate.label]  # type: ignore[return-value]


def reaudit(repository_id: UUID, paths: tuple[str, ...]) -> FindingCandidate:
    return FindingCandidate(
        label=Label("OPERATOR-abcdef0-001"),
        repository_id=repository_id,
        title=SQLI,
        cwes=(CweId("CWE-89"),),
        locations=tuple(CodeSpan(path=RepoPath(p), line=1) for p in paths),
        reported_severity=Severity.HIGH,
    )


def reaudited(engine: Engine, repo: UUID) -> UUID:
    """The re-audit a move is settled from (its audit, contracts 0013)."""
    with SqlTraustUnitOfWork(engine) as uow:
        run = Seed(uow).assessment(uow.repository_refs.list_for(repo)[0], kind="secure-code")
        uow.commit()
    assert run.id is not None
    return run.id


def attest(services: Any, finding_id: UUID, reason: str = "rebaseline_mapping") -> UUID:
    """A person accepts the finding's `reason` review, restating its severity as a baseline
    restatement; the accepted review item attests the move."""
    review = services.findings.review
    item = review.request_signoff(finding_id, reason)
    statement = RecordDecision(
        finding_id=finding_id,
        rationale="same injection: the handler moved files",
        severity=Severity.HIGH,
        reason="baseline_rewrite",
        occurred_at=datetime(2026, 10, 23, 9, tzinfo=UTC),
    )
    return review.resolve(item.id, statement, PERSON).id  # type: ignore[no-any-return]


def test_a_moved_finding_keeps_its_id_and_history(engine: Engine, services: Any) -> None:
    repo, finding_id = audited(engine, services, ("a/db.go", "a/h.go"))
    again = reaudit(repo, ("a/db.go", "a/h.go", "a/q.go"))
    (move,) = services.findings.moves(repo, [again])
    assert (move.finding_id, move.matched_by) == (finding_id, "path_set")
    attested = attest(services, finding_id)
    (moved,) = services.findings.intake.rebaseline(
        [move], attested, assessment_id=reaudited(engine, repo)
    )
    assert (moved.id, moved.fingerprint) == (finding_id, move.fingerprint)
    assert services.findings.intake.rebaseline(
        [move], attested, assessment_id=reaudited(engine, repo)
    ) == [moved]
    with SqlTraustUnitOfWork(engine) as uow:
        run = Seed(uow).assessment(uow.repository_refs.list_for(repo)[0], kind="secure-code")
        uow.commit()
    taken = services.findings.intake.accept(run.id, [again])
    assert (taken.findings[again.label], taken.created) == (finding_id, ())
    assert services.findings.moves(repo, [again]) == []
    decision = services.findings.review.get(attested).resolved_by_decision_id
    person, recorded = services.findings.history(finding_id)
    assert person.id == decision
    with SqlTraustUnitOfWork(engine) as uow:  # no view shows the move: the store does
        move_record = uow.decisions.get(recorded.id)
    # core's own record of the move: the identity left and the one taken (D31)
    assert (move_record.actor, move_record.reason) == (REBASELINER, "baseline_rewrite")
    assert (move_record.to_fingerprint_algo, move_record.to_fingerprint) == (
        move.fingerprint_algo,
        move.fingerprint,
    )
    assert move_record.from_fingerprint not in (None, move.fingerprint)


def test_rebaseline_event_never_logs_unvalidated_fingerprints(
    engine: Engine, services: Any, caplog: pytest.LogCaptureFixture
) -> None:
    repo, finding_id = audited(engine, services, ("a/db.go", "a/h.go"))
    (move,) = services.findings.moves(repo, [reaudit(repo, ("a/db.go", "a/h.go", "a/q.go"))])
    secret = "synthetic-only-never-a-real-credential"
    move = move.model_copy(update={"fingerprint": secret})
    attested = attest(services, finding_id)
    with caplog.at_level(logging.INFO, logger="traust_core.v1.services.findings.intake"):
        (moved,) = services.findings.intake.rebaseline(
            [move], attested, assessment_id=reaudited(engine, repo)
        )
    assert moved.fingerprint == secret
    assert str(finding_id) in caplog.text
    assert secret not in caplog.text


def test_a_move_needs_a_person_s_mapping_decision_on_that_finding(
    engine: Engine, services: Any
) -> None:
    repo, finding_id = audited(engine, services, ("a/db.go", "a/h.go"))
    _, other = audited(engine, services, ("b/x.go",))
    (move,) = services.findings.moves(repo, [reaudit(repo, ("a/db.go", "a/h.go", "a/q.go"))])
    pending = services.findings.review.request_signoff(finding_id, "rebaseline_mapping")
    cases = [
        (attest(services, finding_id, reason="severity_proposal"), ForbiddenError, "not a person"),
        (pending.id, ForbiddenError, "not a person"),
        (attest(services, other), ForbiddenError, "attests one move"),
    ]
    for decision, error, message in cases:
        with pytest.raises(error, match=message):
            services.findings.intake.rebaseline(
                [move], decision, assessment_id=reaudited(engine, repo)
            )
    with pytest.raises(ValidationError, match="needs a move"):
        services.findings.intake.rebaseline([], cases[0][0], assessment_id=uuid4())
    with pytest.raises(NotFoundError):
        services.findings.intake.rebaseline([move], uuid4(), assessment_id=reaudited(engine, repo))


def test_a_move_onto_a_held_fingerprint_conflicts(engine: Engine, services: Any) -> None:
    repo, finding_id = audited(engine, services, ("a/db.go", "a/h.go"))
    again = reaudit(repo, ("a/db.go", "a/h.go", "a/q.go"))
    (move,) = services.findings.moves(repo, [again])
    with SqlTraustUnitOfWork(engine) as uow:
        run = Seed(uow).assessment(uow.repository_refs.list_for(repo)[0], kind="secure-code")
        uow.commit()
    services.findings.intake.accept(run.id, [again])
    with pytest.raises(ConflictError, match="already holds"):
        services.findings.intake.rebaseline(
            [move], attest(services, finding_id), assessment_id=reaudited(engine, repo)
        )


def test_moves_compare_one_repository(engine: Engine, services: Any) -> None:
    repo, _ = audited(engine, services, ("a/db.go",))
    other, _ = audited(engine, services, ("a/db.go",))
    with pytest.raises(ValidationError, match="one repository"):
        services.findings.intake.moves([], [reaudit(repo, ("x",)), reaudit(other, ("y",))])


def test_baseline_mapping_decisions_are_not_retained_claim_corrections(
    engine: Engine, services: Any
) -> None:
    repo, finding_id = audited(engine, services, ("a/db.go", "a/h.go"))
    (move,) = services.findings.moves(repo, [reaudit(repo, ("a/db.go", "a/h.go", "a/q.go"))])
    proposal = services.findings.decisions.decide(
        RecordDecision(
            finding_id=finding_id,
            severity=Severity.HIGH,
            reason="baseline_rewrite",
            rationale="The verified human proposes the handler identity mapping.",
        ),
        PERSON,
    )
    item = services.findings.review.request_signoff(
        finding_id, "rebaseline_mapping", decision_id=proposal.id
    )
    accepted = services.findings.review.resolve(
        item.id,
        RecordDecision(
            finding_id=finding_id,
            severity=Severity.HIGH,
            reason="baseline_rewrite",
            rationale=proposal.rationale,
        ),
        PERSON,
    )
    (moved,) = services.findings.intake.rebaseline(
        [move], accepted.id, assessment_id=reaudited(engine, repo)
    )
    assert moved.id == finding_id and moved.fingerprint == move.fingerprint


def test_a_settled_moves_record_is_proved_in_the_ledger_with_its_move(
    engine: Engine, services: Any
) -> None:
    """Core's `baseline_rewrite` of the move is appended to the repository's ledger layer in
    the move's transaction, its from and to in its bytes; a decision with no move keeps the
    bytes it always had (no move keys)."""
    import json

    from traust_core.v1.services.exposure import StoredPackages
    from traust_core.v1.services.ledger import LedgerConfig, LedgerService

    repo, finding_id = audited(engine, services, ("a/db.go", "a/h.go"))
    (move,) = services.findings.moves(repo, [reaudit(repo, ("a/db.go", "a/h.go", "a/q.go"))])
    attested = attest(services, finding_id)
    with SqlTraustUnitOfWork(engine) as uow:
        before = uow.findings.get(finding_id).fingerprint
        intake = FindingIntake(
            uow,
            IdentityPolicy(),
            TaxonomyPolicy(),
            ledger=lambda batch: LedgerService(batch, LedgerConfig()),
            packages=StoredPackages(),
        )
        intake.rebaseline([move], attested, assessment_id=reaudited(engine, repo))
        uow.commit()
    with SqlTraustUnitOfWork(engine) as uow:
        decisions = uow.decisions.list_for_finding(finding_id)
        [recorded] = [d for d in decisions if d.actor == REBASELINER]
        [person] = [d for d in decisions if d.actor != REBASELINER]
        event = uow.events.find_by_decision(recorded.id)
        LedgerService(uow, LedgerConfig()).append_decision(person, repo, sign=False)
        uow.commit()
        plain = uow.events.find_by_decision(person.id)
    assert event is not None and plain is not None
    proved = json.loads(event.event_payload)
    assert (proved["from_fingerprint"], proved["to_fingerprint"]) == (before, move.fingerprint)
    assert not {"from_fingerprint", "to_fingerprint"} & set(json.loads(plain.event_payload))
