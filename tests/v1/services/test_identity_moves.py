"""A settled rebaseline move is recorded (contracts 0013, Core's own `baseline_rewrite`: from,
to and the move's audit), so a stored report's rows still bind the finding under every
fingerprint it has had. A move applies to its own audit's report and to a report that admitted
the finding after its settlement; any other report, one admitted in the move's own millisecond
too, reads its `from`. The move's audit is an assessment of the finding's own repository."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest

from tests.v1.conftest import lift_append_only_guards
from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services import test_assessment_record as recording
from tests.v1.services.findings.test_rebaseline import attest
from tests.v1.services.test_assessment_reaudit_moves import PERSON
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import (
    _link_packages,
    _store_advisory,
    finding,
    report,
)
from traust_core.v1.context import Context
from traust_core.v1.errors import ConflictError, ValidationError
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.attestation import AttestationDecision
from traust_core.v1.models.findings import (
    REBASELINER,
    FindingCandidate,
    IdentityMove,
    RecordDecision,
)
from traust_core.v1.models.inventory import GoneReason, Repository, RepositoryDisposition
from traust_core.v1.models.vocabulary import Validity
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.findings import exposures
from traust_core.v1.services.findings import intake as intake_service

engine, context, ref = recording.engine, recording.context, recording.ref

ADVISORY = "CVE-2099-0101"
OTHER = "GHSA-2099-wdgt-0202"


def _widget(label: str, path: str) -> dict[str, Any]:
    """A dependency row with no ecosystem: filed by its path until its advisory is kept."""
    return finding(
        label,
        path,
        title=f"{ADVISORY} in example-widget",
        category="supply-chain",
        cwes=["CWE-1395"],
        dependency={
            "advisory": ADVISORY,
            "module": "example-widget",
            "installed_version": "1.0.0",
        },
    )


def _rows(context: Any, assessment: Any) -> list[UUID | None]:
    """The rows as every production read binds them (`row_findings` over the stored report)."""
    services = context.services()
    doc = services.assessment.report(assessment.id)
    return services.findings.intake.row_findings(
        assessment, doc, advisories=services.findings._advisories
    )


def _occurrences(context: Any, assessment_id: UUID) -> set[UUID]:
    with SqlTraustUnitOfWork(context.database) as uow:
        return {o.finding_id for o in uow.occurrences.list_for_assessment(assessment_id)}


def _review_of(context: Any, finding_id: UUID) -> UUID:
    with SqlTraustUnitOfWork(context.database) as uow:
        [item] = [
            i
            for i in uow.review_items.list_for_finding(finding_id)
            if i.reason == "rebaseline_mapping"
        ]
    assert item.id is not None
    return item.id


def _answer(context: Any, item_id: UUID, finding_id: UUID, decision: AttestationDecision) -> None:
    context.services().attestation.attest(
        item_id,
        PERSON,
        decision,
        RecordDecision(
            finding_id=finding_id,
            rationale="the same dependency finding at another manifest",
            validity=Validity.CONFIRMED,
            reason="baseline_rewrite",
            occurred_at=datetime(2026, 10, 23, 9, tzinfo=UTC),
        ),
    )


def test_the_first_reports_row_keeps_its_finding_after_a_confirmed_rebaseline(
    context: Any, ref: UUID
) -> None:
    """H is filed at package.json, then re-audited at web/package.json too and held. Accepting
    the move gives the finding the re-audit's identity; core's own `baseline_rewrite` records
    the identity it left, so the first report's row still binds it, as the re-audit's does,
    and the person's own decision is unchanged."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    moved = held | {"locations": [*held["locations"], {"path": "web/package.json"}]}
    again = record(context, report(moved), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        before = uow.findings.get(old)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)

    with SqlTraustUnitOfWork(context.database) as uow:
        after = uow.findings.get(old)
        decisions = uow.decisions.list_for_finding(old)
    [move] = [d for d in decisions if d.from_fingerprint is not None]
    [person] = [d for d in decisions if d.actor == PERSON.ref]
    assert after.fingerprint != before.fingerprint
    assert (move.from_fingerprint_algo, move.from_fingerprint) == ("v3", before.fingerprint)
    assert (move.to_fingerprint_algo, move.to_fingerprint) == ("v3", after.fingerprint)
    assert (move.reason, move.actor) == ("baseline_rewrite", REBASELINER)
    assert person.from_fingerprint is None and person.reason == "baseline_rewrite"
    assert _rows(context, again) == [old]
    assert _rows(context, first) == [old]


def test_two_held_audits_moving_one_finding_each_keep_their_rows(context: Any, ref: UUID) -> None:
    """Two re-audits hold one finding under one review, each at another identity. Confirming
    moves the finding through each in turn, so both audits' rows still bind it, and the newest
    identity is the one it ends on."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    paths = [{"path": "package.json"}, {"path": "web/package.json"}]
    one = record(context, report(held | {"locations": paths}), ref, container)
    other = [{"path": "package.json"}, {"path": "api/package.json"}]
    two = record(context, report(held | {"locations": other}), ref, container)
    assert _rows(context, one) == [None] and _rows(context, two) == [None]
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    assert _rows(context, first) == _rows(context, one) == _rows(context, two) == [old]
    with SqlTraustUnitOfWork(context.database) as uow:
        moved = uow.findings.get(old)
        steps = {m.move_assessment_id: m for m in uow.decisions.list_moves([old])}
    assert set(steps) == {one.id, two.id}  # oldest audit first, each step from the last
    assert steps[two.id].from_fingerprint == steps[one.id].to_fingerprint
    assert steps[two.id].to_fingerprint == moved.fingerprint


def test_held_audits_moving_a_finding_away_and_back_leave_it_on_the_newest(
    context: Context, ref: UUID
) -> None:
    """Three re-audits hold one finding under one review, at identities A, B, then A again.
    Confirming moves it through each in turn, so it ends on A, the newest audit's, with three
    recorded moves; every audit's row still binds it."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    at_a = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    at_b = held | {"locations": [{"path": "package.json"}, {"path": "api/package.json"}]}
    audits = [
        record(context, report(row), ref, container)
        for row in (at_a, at_b, at_a | {"title": "re-audited at the web manifest again"})
    ]
    with SqlTraustUnitOfWork(context.database) as uow:
        original = uow.findings.get(old).fingerprint
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        moved = uow.findings.get(old)
        by_audit = {m.move_assessment_id: m for m in uow.decisions.list_moves([old])}
    steps = [(by_audit[a.id].from_fingerprint, by_audit[a.id].to_fingerprint) for a in audits]
    a, b = steps[0][1], steps[1][1]
    assert moved.fingerprint == a
    assert steps == [(original, a), (a, b), (b, a)]  # in audit order
    assert all(_rows(context, audit) == [old] for audit in (first, *audits))


def test_held_audits_crossing_one_pair_of_identities_twice_record_every_step(
    context: Context, ref: UUID
) -> None:
    """Four re-audits hold one finding at A, B, A, then B. Each step's record names its own
    audit (`move_assessment_id`), so the second A-to-B step is a move of its own and the
    history ends where the finding does."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    at_a = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    at_b = held | {"locations": [{"path": "package.json"}, {"path": "api/package.json"}]}
    audits = [
        record(context, report(row | {"title": f"re-audit {n}"}), ref, container)
        for n, row in enumerate((at_a, at_b, at_a, at_b))
    ]
    with SqlTraustUnitOfWork(context.database) as uow:
        original = uow.findings.get(old).fingerprint
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        moved = uow.findings.get(old)
        by_audit = {m.move_assessment_id: m for m in uow.decisions.list_moves([old])}
    steps = [(by_audit[a.id].from_fingerprint, by_audit[a.id].to_fingerprint) for a in audits]
    a, b = steps[0][1], moved.fingerprint
    assert a != b and steps == [(original, a), (a, b), (b, a), (a, b)]  # in audit order


def test_settled_moves_through_two_advisories_link_the_newest(context: Context, ref: UUID) -> None:
    """A path finding (its advisory not kept yet) is held by two re-audits, each its package's
    exposure under another kept advisory. Confirming ends it on the newer exposure, linked to
    that exposure's advisory, never the one the older step linked."""
    container = AssessmentKind.CONTAINER
    row = _widget("H-1", "package.json")
    first = record(context, report(row), ref, container)
    (old,) = _occurrences(context, first.id)
    older = _store_advisory(context, ADVISORY)
    _link_packages(context, older, ("npm", "example-widget"))
    older_audit = record(context, report(row | {"title": "re-audited"}), ref, container)
    newer = _store_advisory(context, OTHER)
    _link_packages(context, newer, ("npm", "example-widget"))
    again = row | {
        "title": "re-audited again",
        "dependency": row["dependency"] | {"advisory": OTHER},
    }
    newer_audit = record(context, report(again), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        original = uow.findings.get(old).fingerprint
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(old)
        by_audit = {m.move_assessment_id: m for m in uow.decisions.list_moves([old])}
    first_step, last = by_audit[older_audit.id], by_audit[newer_audit.id]
    assert first_step.from_fingerprint == original
    assert last.from_fingerprint == first_step.to_fingerprint
    assert (found.fingerprint, found.advisory_id) == (last.to_fingerprint, newer)


def test_a_finding_moved_onto_an_identity_another_left_after_a_report_never_takes_its_row(
    context: Context, ref: UUID
) -> None:
    """A report admits F1 (path P, CWE-79) and F2 (path P, CWE-89). F1 then moves to a wider
    path set, and F2 onto the identity F1 left. The report's rows still bind F1 and F2: F2
    held one identity when the report admitted it, its recorded `from`."""
    container = AssessmentKind.CONTAINER
    one = finding("A-1", "src/app.py", cwes=["CWE-79"])
    two = finding("B-1", "src/app.py", cwes=["CWE-89"])
    first = record(context, report(one, two), ref, container)
    f1, f2 = _rows(context, first)
    assert f1 is not None and f2 is not None and f1 != f2
    wider = one | {"locations": [{"path": "src/app.py"}, {"path": "src/worker.py"}]}
    record(context, report(wider, two), ref, container)
    _answer(context, _review_of(context, f1), f1, AttestationDecision.CONFIRM)
    third = record(context, report(wider, one | {"id": "X-1"}), ref, container)
    assert f2 not in _occurrences(context, third.id)  # X-1 held as F2's move
    # held, X-1 binds nothing: F1 held its wider identity when the third report was admitted,
    # never the one it left (its recorded `from`) beside it
    assert _rows(context, third) == [f1, None]
    _answer(context, _review_of(context, f2), f2, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert (
            uow.findings.get(f2).fingerprint == uow.decisions.list_moves([f1])[0].from_fingerprint
        )
    assert _rows(context, first) == [f1, f2]
    services = context.services()  # the strict read too: the rows cover what it admitted
    doc = services.assessment.report(first.id)
    strict = services.findings.intake.row_findings(
        first, doc, strict=True, advisories=services.findings._advisories
    )
    assert strict == [f1, f2]
    assert _rows(context, third) == [f1, f2]


def test_a_row_moved_from_after_its_repositorys_url_changed_still_binds(
    context: Any, ref: UUID
) -> None:
    """A finding stamped under the repository's vacated URL is moved by a rebaseline at the new
    one: the first report's row names the old URL's identity, the recorded `from`."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        repo = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
        uow.repositories.update(repo.model_copy(update={"url": f"{repo.url}-relocated"}))
        uow.repositories.get_or_add(
            Repository(
                url=repo.url,
                public=True,
                upstream_id=repo.id,
                disposition=RepositoryDisposition.REPO_UNREACHABLE,
                disposition_reason=GoneReason.GONE,
                disposition_evidence="url corrected",
            )
        )
        uow.commit()
    moved = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    again = record(context, report(moved), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    assert _rows(context, again) == [old]
    assert _rows(context, first) == [old]


def test_a_finding_leaving_an_exposure_for_a_path_identity_drops_its_advisory(
    context: Context, ref: UUID
) -> None:
    """A path finding is held by two re-audits: the older names a kept advisory (its package's
    exposure), the newer one an advisory not kept (a path identity at a second manifest).
    Confirming ends it on the newer path identity, with no advisory: never the older step's."""
    container = AssessmentKind.CONTAINER
    row = _widget("H-1", "package.json")
    first = record(context, report(row), ref, container)
    (old,) = _occurrences(context, first.id)
    kept = _store_advisory(context, ADVISORY)
    _link_packages(context, kept, ("npm", "example-widget"))
    record(context, report(row | {"title": "re-audited"}), ref, container)
    wider = row | {
        "title": "re-audited at a second manifest",
        "locations": [{"path": "package.json"}, {"path": "web/package.json"}],
        "dependency": row["dependency"] | {"advisory": OTHER},
    }
    record(context, report(wider), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(old)
        moves = uow.decisions.list_moves([old])
    assert len(moves) == 2
    assert found.fingerprint_algo == "v3"
    assert (found.advisory_id, found.advisory_match) == (None, None)


def test_two_findings_swapping_identities_through_a_third_keep_each_reports_rows(
    context: Context, ref: UUID
) -> None:
    """A report admits F1 at X and F2 at Y. Then F1 moves X to T, F2 moves Y to X and F1 moves
    T to Y, each settled from its own audit. The first report still reads F1 at X and F2 at Y,
    a report after the moves reads F1 at Y and F2 at X: a move applies to reports of its audit
    and after it, an earlier report reads its `from` (contracts 0013)."""
    container = AssessmentKind.CONTAINER
    at_x = finding("X-1", "src/x.py", cwes=["CWE-79"])
    at_y = finding("Y-1", "src/y.py", cwes=["CWE-79"])
    first = record(context, report(at_x, at_y), ref, container)
    f1, f2 = _rows(context, first)
    assert f1 is not None and f2 is not None and f1 != f2
    services = context.services()
    with SqlTraustUnitOfWork(context.database) as uow:
        x, y = (uow.findings.get(f).fingerprint for f in (f1, f2))
        repository_ref = uow.repository_refs.get(ref)
    t = hashlib.sha256(b"a third identity").hexdigest()
    for finding_id, to in ((f1, t), (f2, x), (f1, y)):
        with SqlTraustUnitOfWork(context.database) as uow:
            audit = Seed(uow).assessment(repository_ref, kind="container")
            uow.commit()
        assert audit.id is not None
        move = IdentityMove(
            finding_id=finding_id,
            label="X-1",
            fingerprint_algo="v3",
            fingerprint=to,
            matched_by="path_set",
        )
        services.findings.intake.rebaseline(
            [move], attest(services, finding_id), assessment_id=audit.id
        )
    later = record(context, report(at_y | {"id": "Y-2"}, at_x | {"id": "X-2"}), ref, container)
    assert _rows(context, first) == [f1, f2]
    assert _rows(context, later) == [f1, f2]  # Y-2 names F1 now, X-2 F2


def test_a_report_of_the_finding_while_its_move_is_held_keeps_its_row(
    context: Context, ref: UUID
) -> None:
    """A re-audit holds the finding's move to a second manifest; before anyone answers, a later
    audit reports it at the identity it still holds and is admitted. Confirming moves it to the
    held audit's identity: the later report, admitted while the review was pending, still reads
    the identity the finding held then (a move applies to its own audit's report and to reports
    recorded after its settlement, traust-contracts#221), and every report's row binds it."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        original = uow.findings.get(old).fingerprint
    wider = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    moved = record(context, report(wider), ref, container)
    assert _rows(context, moved) == [None]
    later = record(context, report(held | {"title": "reported again as it was"}), ref, container)
    assert _rows(context, later) == [old]
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        [move] = uow.decisions.list_moves([old])
        assert uow.findings.get(old).fingerprint == move.to_fingerprint != original
    assert _rows(context, first) == _rows(context, moved) == _rows(context, later) == [old]
    after = record(context, report(wider | {"title": "after the settlement"}), ref, container)
    assert _rows(context, after) == [old]


def test_a_move_settled_from_another_repositorys_assessment_is_refused(
    context: Context, ref: UUID
) -> None:
    """A move's audit is an assessment of the finding's own repository (owner decision on
    traust-contracts#221): one naming another repository's is refused and records nothing."""
    container = AssessmentKind.CONTAINER
    first = record(context, report(finding("X-1", "src/x.py")), ref, container)
    (found,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        elsewhere = seed.repository_ref(seed.repository(url="https://forge.example/org/other"))
        foreign = seed.assessment(elsewhere, kind="container")
        uow.commit()
    assert foreign.id is not None
    services = context.services()
    move = IdentityMove(
        finding_id=found,
        label="X-1",
        fingerprint_algo="v3",
        fingerprint="0" * 64,
        matched_by="path_set",
    )
    with pytest.raises(ValidationError, match="another repository's assessment"):
        services.findings.intake.rebaseline(
            [move], attest(services, found), assessment_id=foreign.id
        )
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.decisions.list_moves([found]) == []


def test_a_report_admitted_in_the_moves_own_millisecond_reads_its_from(
    context: Context, ref: UUID
) -> None:
    """SQLite's clock is millisecond-grained: a report admitted in the same millisecond as a
    move's decision reads the move's `from` side, the safe side (owner decision 2026-12-11;
    the tie never counts as after the move), so the report that held the finding at its old
    identity still binds it."""
    if context.database.dialect.name != "sqlite":
        pytest.skip("the tie is SQLite's millisecond clock")
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    wider = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(wider), ref, container)
    tied = record(context, report(held | {"title": "reported at its old identity"}), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:  # admitted in the move's millisecond
        [move] = uow.decisions.list_moves([old])
        lift_append_only_guards(uow.connection, "assessment", "occurrence")
        for table, key in ((uow.assessments.table, "id"), (uow.occurrences.table, "assessment_id")):
            uow.connection.execute(
                table.update().where(table.c[key] == tied.id).values(created_at=move.created_at)
            )
        uow.commit()
        tied = uow.assessments.get(tied.id)
        [occurrence] = uow.occurrences.list_for_assessment(tied.id)
    assert tied.created_at == occurrence.created_at == move.created_at
    assert _rows(context, tied) == [old]


def test_two_held_audits_proposing_one_identity_both_keep_their_rows(
    context: Context, ref: UUID
) -> None:
    """Two re-audits hold one finding at the same new identity. Confirming moves it once (the
    second step moves nothing), and both audits, admitted after the move, bind it."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    one = record(context, report(web), ref, container)
    two = record(context, report(web | {"title": "the same, re-audited again"}), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert len(uow.decisions.list_moves([old])) == 1
    assert _rows(context, first) == _rows(context, one) == _rows(context, two) == [old]


def test_a_clock_set_back_past_a_move_after_the_check_refuses_the_recording(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recording checked the clock, then it was set back past a finding's recorded move: the
    finding's occurrence would be dated before the move and read its old identity, so the
    recording is refused, to retry, and stores nothing."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, container).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:  # the move, ahead of the clock now
        lift_append_only_guards(uow.connection, "decision")
        table = uow.decisions.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=later)
        )
        uow.commit()
    # the check passed before the clock went back
    monkeypatch.setattr(intake_service, "wait_past_moves", lambda uow, finding_ids: True)
    again = web | {"title": "reported at its new identity"}
    with pytest.raises(ConflictError, match="clock is behind"):
        record(context, report(again), ref, container)


def test_a_move_dated_before_a_report_that_admitted_its_finding_is_refused(
    context: Context, ref: UUID
) -> None:
    """Settling a confirmed move while the clock is behind a report that already admitted the
    finding (the clock set back since): the move would be dated before that report, which
    would then read the move's destination, so the settlement is refused, to retry."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:  # the report, ahead of the clock now
        lift_append_only_guards(uow.connection, "occurrence")
        table = uow.occurrences.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.assessment_id == first.id).values(created_at=later)
        )
        uow.commit()
    with pytest.raises(ConflictError, match="behind a report that admitted it"):
        _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.decisions.list_moves([old]) == []


def test_a_claim_dated_before_a_report_that_admitted_its_finding_is_refused(
    context: Context, ref: UUID
) -> None:
    """A distribution's first claim re-keys a legacy finding with a recorded move (D37): while
    the clock is behind a report that already admitted the finding, that report would read the
    claimed key, so the claim is refused, to retry."""
    from tests.v1.services.test_assessment_record_packages import _distro

    _store_advisory(context, ADVISORY)
    container = AssessmentKind.CONTAINER
    first = record(context, report(_distro("R-1", "Containerfile")), ref, container)
    (legacy,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves it, its report ahead
        table = uow.findings.table
        uow.connection.execute(table.update().where(table.c.id == legacy).values(package_id=None))
        lift_append_only_guards(uow.connection, "occurrence")
        occurrences = uow.occurrences.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            occurrences.update()
            .where(occurrences.c.assessment_id == first.id)
            .values(created_at=later)
        )
        uow.commit()
    claim = _distro("C-1", "Containerfile", purl="pkg:rpm/example/example-lib")
    with pytest.raises(ConflictError, match="behind a report that admitted it"):
        record(context, report(claim | {"title": "claimed"}), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.decisions.list_moves([legacy]) == []
        assert uow.findings.get(legacy).package_id is None  # nothing re-keyed or filed


def _distro_row(label: str, path: str, distribution: str) -> dict[str, Any]:
    row = _widget(label, path)
    row["dependency"] |= {
        "module": "example-lib",
        "ecosystem": "rpm",
        "purl": f"pkg:rpm/{distribution}/example-lib@1.0-1",
    }
    return row


@pytest.mark.parametrize(("distribution", "held"), [("example", True), ("example-b", False)])
def test_a_re_audit_never_moves_one_distributions_package_onto_another(
    context: Any, ref: UUID, distribution: str, held: bool
) -> None:
    """P is filed by its path as distribution example's package before its advisory is kept.
    A re-audit at the same path, once it is, is its distribution's exposure: the same
    distribution's is held as P's move; another distribution's is its own finding, never P's
    identity (it would keep P's distribution and score)."""
    container = AssessmentKind.CONTAINER
    first = record(context, report(_distro_row("R-1", "Containerfile", "example")), ref, container)
    (old,) = _occurrences(context, first.id)
    _store_advisory(context, ADVISORY)
    reaudited = _distro_row("R-1", "Containerfile", distribution) | {"title": "re-audited"}
    again = record(context, report(reaudited), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        reviews = [
            i for i in uow.review_items.list_for_finding(old) if i.reason == "rebaseline_mapping"
        ]
        admitted = [uow.findings.get(f) for f in _occurrences(context, again.id)]
    assert bool(reviews) is held
    if not held:
        [own] = admitted
        assert own.id != old and own.distribution == "example-b"


def test_a_path_finding_moved_through_an_exposure_to_another_path_keeps_its_own_link(
    context: Context, ref: UUID
) -> None:
    """A path finding carries a probable advisory link (provenance). Two re-audits hold its
    moves: to a kept advisory's exposure, then to a path identity at a second manifest (an
    advisory not kept). Confirming ends it on that path identity, linked as it was on its path
    before, never left unlinked by the exposure step."""
    container = AssessmentKind.CONTAINER
    row = _widget("H-1", "package.json")
    first = record(context, report(row), ref, container)
    (old,) = _occurrences(context, first.id)
    provenance = _store_advisory(context, "CVE-2099-0303")
    with SqlTraustUnitOfWork(context.database) as uow:
        table = uow.findings.table
        uow.connection.execute(
            table.update()
            .where(table.c.id == old)
            .values(advisory_id=provenance, advisory_match="probable")
        )
        uow.commit()
    kept = _store_advisory(context, ADVISORY)
    _link_packages(context, kept, ("npm", "example-widget"))
    record(context, report(row | {"title": "re-audited"}), ref, container)  # held: exposure
    wider = row | {
        "title": "re-audited at a second manifest",
        "locations": [{"path": "package.json"}, {"path": "web/package.json"}],
        "dependency": row["dependency"] | {"advisory": OTHER},
    }
    record(context, report(wider), ref, container)  # held: a path identity
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(old)
        moves = uow.decisions.list_moves([old])
    assert len(moves) == 2 and found.fingerprint_algo == "v3"
    assert (found.advisory_id, found.advisory_match) == (provenance, "probable")


def test_a_move_settled_from_another_branchs_assessment_of_its_repository_is_recorded(
    context: Context, ref: UUID
) -> None:
    """The twin of the foreign-audit refusal: an assessment on another ref (a release branch)
    of the finding's own repository is a move's audit like any other."""
    container = AssessmentKind.CONTAINER
    first = record(context, report(finding("X-1", "src/x.py")), ref, container)
    (found,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        repository = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
        branch = seed.repository_ref(repository, name="release-1.0", is_default=False)
        audit = seed.assessment(branch, kind="container")
        uow.commit()
    assert audit.id is not None
    services = context.services()
    move = IdentityMove(
        finding_id=found,
        label="X-1",
        fingerprint_algo="v3",
        fingerprint="0" * 64,
        matched_by="path_set",
    )
    services.findings.intake.rebaseline([move], attest(services, found), assessment_id=audit.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        [recorded] = uow.decisions.list_moves([found])
    assert (recorded.move_assessment_id, recorded.to_fingerprint) == (audit.id, "0" * 64)


def test_replaying_a_recording_while_the_clock_is_behind_a_move_returns_its_receipt(
    context: Context, ref: UUID
) -> None:
    """The twin of the clock refusal: a replay of a committed recording admits nothing new,
    so a move dated ahead of the clock neither delays nor refuses it."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:  # the move, ahead of the clock now
        lift_append_only_guards(uow.connection, "decision")
        table = uow.decisions.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=later)
        )
        uow.commit()
    again = record(context, report(held), ref, container)
    assert again.id == first.id
    assert _rows(context, first) == [old]


def test_a_recording_waits_a_bounded_time_for_the_clock_to_pass_a_move_then_is_refused(
    context: Context, ref: UUID
) -> None:
    """A move dated ahead of the database clock (set back since): a new recording waits for the
    clock to pass it, a bounded time, then is refused, to retry, storing nothing."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, container).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        lift_append_only_guards(uow.connection, "decision")
        table = uow.decisions.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=later)
        )
        uow.commit()
        before = len(uow.assessments.list_for_ref(ref))
    with pytest.raises(ConflictError, match="behind the newest recorded move"):
        record(context, report(web | {"title": "reported at its new identity"}), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert len(uow.assessments.list_for_ref(ref)) == before


class _BindingGap(Exception):
    """The strict read's refusal of a report whose row a concurrent move unbound (PR-C's)."""


def _waiting_on_a_lock(context: Context, statement: str) -> int:
    """How many sessions on this test's own database (each PostgreSQL test has a fresh copy)
    wait on a lock running a statement starting `statement`."""
    with context.database.connect() as connection:
        waiting = connection.exec_driver_sql(
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
            "AND datname = current_database() AND query LIKE %(statement)s",
            {"statement": f"{statement}%"},
        )
        return int(waiting.scalar_one())


def _clock(uow: SqlTraustUnitOfWork) -> datetime:
    """The database clock now."""
    if uow.connection.dialect.name == "sqlite":
        now = "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')"
        return datetime.fromisoformat(uow.connection.exec_driver_sql(now).scalar_one())
    return uow.connection.exec_driver_sql("SELECT clock_timestamp()").scalar_one()


def test_a_recording_waits_for_the_clock_to_pass_a_move_just_ahead_of_it(
    context: Context, ref: UUID
) -> None:
    """A move dated just ahead of the database clock: a new recording waits for the clock to
    pass it, then admits the finding after the move, so its report reads the move's `to`."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, container).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        lift_append_only_guards(uow.connection, "decision")
        table = uow.decisions.table
        ahead = _clock(uow) + timedelta(milliseconds=100)
        uow.connection.execute(
            table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=ahead)
        )
        uow.commit()
    later = record(context, report(web | {"title": "reported at its new identity"}), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        [occurrence] = uow.occurrences.list_for_assessment(later.id)
        [move] = uow.decisions.list_moves([old])
    assert occurrence.finding_id == old and occurrence.created_at > move.created_at
    assert _rows(context, later) == [old]


def test_an_audit_holding_two_moves_of_one_finding_settles_one_step_onto_its_last(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An audit gives a finding one identity: should it hold two moves of one finding, settling
    takes one step, onto the last, so no step repeats under one review and audit and the
    audit's report reads the identity the finding ends on."""
    from traust_core.v1.services.findings.service import FindingService

    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, container).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    again = record(context, report(web), ref, container)
    unheld = FindingService._held

    def twice(self: FindingService, item: Any) -> list[Any]:
        [(audit, candidate, move)] = unheld(self, item)
        onward = move.model_copy(update={"fingerprint": "0" * 64})
        return [(audit, candidate, move), (audit, candidate, onward)]

    monkeypatch.setattr(FindingService, "_held", twice)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        [step] = uow.decisions.list_moves([old])
        moved = uow.findings.get(old)
    assert (step.move_assessment_id, step.to_fingerprint) == (again.id, "0" * 64)
    assert moved.fingerprint == "0" * 64
    with SqlTraustUnitOfWork(context.database) as uow:
        intake = context.services().findings.intake
        admitted_at = intake._admitted_at(again)
        moves = uow.decisions.list_moves(list(admitted_at))
        findings = uow.findings.list_by_ids(list(admitted_at))
        held = intake_service.identities_at(
            intake._log, findings, admitted_at, moves, own_assessment_id=again.id
        )
        assert held == {("v3", "0" * 64): {old}}


def _direct_move(finding_id: UUID, fingerprint: str) -> IdentityMove:
    return IdentityMove(
        finding_id=finding_id,
        label="X-1",
        fingerprint_algo="v3",
        fingerprint=fingerprint,
        matched_by="path_set",
    )


def test_a_step_repeating_an_earlier_one_under_its_review_and_audit_is_refused(
    context: Context, ref: UUID
) -> None:
    """A to B, back to A, then A to B again under one accepted review and one audit: the last
    step's record would be the first one's (one statement), so it is refused, and the finding
    stays where its recorded history ends."""
    container = AssessmentKind.CONTAINER
    first = record(context, report(finding("X-1", "src/x.py")), ref, container)
    (found,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        a = uow.findings.get(found).fingerprint
        audit = Seed(uow).assessment(uow.repository_refs.get(ref), kind="container")
        uow.commit()
    assert audit.id is not None
    services = context.services()
    review = attest(services, found)
    b = "b" * 64
    services.findings.intake.rebaseline([_direct_move(found, b)], review, assessment_id=audit.id)
    services.findings.intake.rebaseline([_direct_move(found, a)], review, assessment_id=audit.id)
    with pytest.raises(ValidationError, match="repeats"):
        services.findings.intake.rebaseline(
            [_direct_move(found, b)], review, assessment_id=audit.id
        )
    with SqlTraustUnitOfWork(context.database) as uow:
        moves = uow.decisions.list_moves([found])
        assert uow.findings.get(found).fingerprint == a == moves[-1].to_fingerprint
    assert len(moves) == 2


def test_a_step_dated_before_the_findings_earlier_move_is_refused(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The clock set back after a step's wait passed: the step would be dated before the move it
    follows, and reads would order them the wrong way round, so it is refused, to retry."""
    container = AssessmentKind.CONTAINER
    first = record(context, report(finding("X-1", "src/x.py")), ref, container)
    (found,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        audit = Seed(uow).assessment(uow.repository_refs.get(ref), kind="container")
        uow.commit()
    assert audit.id is not None
    services = context.services()
    services.findings.intake.rebaseline(
        [_direct_move(found, "b" * 64)], attest(services, found), assessment_id=audit.id
    )
    with SqlTraustUnitOfWork(context.database) as uow:  # that move, ahead of the clock now
        lift_append_only_guards(uow.connection, "decision")
        table = uow.decisions.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=later)
        )
        uow.commit()
    monkeypatch.setattr(intake_service, "wait_past_moves", lambda uow, finding_ids: True)
    with pytest.raises(ConflictError, match="clock is behind"):
        services.findings.intake.rebaseline(
            [_direct_move(found, "c" * 64)], attest(services, found), assessment_id=audit.id
        )
    with SqlTraustUnitOfWork(context.database) as uow:
        assert len(uow.decisions.list_moves([found])) == 1
        assert uow.findings.get(found).fingerprint == "b" * 64


def test_a_no_op_move_from_another_repositorys_audit_is_refused(
    context: Context, ref: UUID
) -> None:
    """A move onto the identity the finding already holds records nothing, but its audit is
    still checked: another repository's is refused."""
    container = AssessmentKind.CONTAINER
    first = record(context, report(finding("X-1", "src/x.py")), ref, container)
    (found,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        here = uow.findings.get(found).fingerprint
        seed = Seed(uow)
        elsewhere = seed.repository_ref(seed.repository(url="https://forge.example/org/other"))
        foreign = seed.assessment(elsewhere, kind="container")
        uow.commit()
    assert foreign.id is not None
    services = context.services()
    with pytest.raises(ValidationError, match="another repository's assessment"):
        services.findings.intake.rebaseline(
            [_direct_move(found, here)], attest(services, found), assessment_id=foreign.id
        )


def clock_waits(monkeypatch: pytest.MonkeyPatch) -> tuple[list[timedelta | None], list[float]]:
    """Each lead the clock wait (`exposures.wait_past`) reads and each sleep it takes, recorded;
    the sleeps are never slept."""
    leads: list[timedelta | None] = []
    sleeps: list[float] = []
    real = exposures.wait_past

    def recorded(lead: Callable[[], timedelta | None], newest: str) -> bool:
        def read() -> timedelta | None:
            leads.append(lead())
            return leads[-1]

        return real(read, newest)

    monkeypatch.setattr(exposures, "wait_past", recorded)
    monkeypatch.setattr(exposures.time, "sleep", sleeps.append)
    return leads, sleeps


def test_a_move_far_ahead_of_the_clock_refuses_a_recording_without_waiting(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A move dated further ahead of the database clock than the bounded wait: the recording is
    refused at once, never holding its transaction open to poll."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, container).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        lift_append_only_guards(uow.connection, "decision")
        table = uow.decisions.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=later)
        )
        uow.commit()
    leads, sleeps = clock_waits(monkeypatch)
    with pytest.raises(ConflictError, match="behind the newest recorded move"):
        record(context, report(web | {"title": "reported at its new identity"}), ref, container)
    assert (len(leads), sleeps) == (1, [])


def test_intake_looks_each_identity_up_once_and_reads_no_moves_it_has_none_of(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Accepting a report finds each row's recorded finding once (the clock wait and the take
    share it), and with no recorded move neither re-reads the assessment's occurrences nor
    lists moves: the wait's one query says there are none."""
    from traust_core.v1.repositories.traust.assessments.occurrence import (
        SqlOccurrenceRepository,
    )
    from traust_core.v1.repositories.traust.findings.decision import SqlDecisionRepository
    from traust_core.v1.repositories.traust.findings.finding import SqlFindingRepository

    container = AssessmentKind.CONTAINER
    rows = [finding(f"R-{n}", f"src/r{n}.py") for n in range(3)]
    record(context, report(*rows), ref, container)
    calls = {"find": 0, "occurrences": 0, "moves": 0}
    find = SqlFindingRepository.find_by_fingerprint
    listed = SqlOccurrenceRepository.list_for_assessment

    def counted_find(self: Any, *args: Any, **kwargs: Any) -> Any:
        calls["find"] += 1
        return find(self, *args, **kwargs)

    def counted_list(self: Any, *args: Any, **kwargs: Any) -> Any:
        calls["occurrences"] += 1
        return listed(self, *args, **kwargs)

    moves = SqlDecisionRepository.list_moves

    def counted_moves(self: Any, *args: Any, **kwargs: Any) -> Any:
        calls["moves"] += 1
        return moves(self, *args, **kwargs)

    monkeypatch.setattr(SqlDecisionRepository, "list_moves", counted_moves)
    monkeypatch.setattr(SqlFindingRepository, "find_by_fingerprint", counted_find)
    monkeypatch.setattr(SqlOccurrenceRepository, "list_for_assessment", counted_list)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_ref = uow.repository_refs.get(ref)
        audit = Seed(uow).assessment(repository_ref, kind="container")
        uow.commit()
    assert audit.id is not None
    candidates = FindingCandidate.of_report(report(*rows).findings, repository_ref.repository_id)
    context.services().findings.intake.accept(audit.id, candidates)
    assert calls == {"find": 3, "occurrences": 1, "moves": 0}


def test_a_move_committed_while_a_recording_admits_its_finding_never_unbinds_the_report(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A settlement reaches the finding a recording has just looked up: it takes the recording
    lock first, as every settlement does, so its move lands after the admission and the report
    still reads the identity it named, on SQLite and PostgreSQL alike."""
    import threading

    from traust_core.v1.errors import IntegrityError
    from traust_core.v1.repositories.traust.assessments.occurrence import (
        SqlOccurrenceRepository,
    )
    from traust_core.v1.repositories.unit_of_work import RecordingLock

    container = AssessmentKind.CONTAINER
    row = finding("X-1", "src/x.py")
    first = record(context, report(row), ref, container)
    (found,) = _occurrences(context, first.id)
    added = SqlOccurrenceRepository.add
    moved = threading.Event()

    def settle() -> None:
        uow = SqlTraustUnitOfWork(context.database)
        with uow.write(RecordingLock.EXCLUSIVE):
            locked = uow.findings.get_for_update(found)
            uow.findings.update(locked.model_copy(update={"fingerprint": "e" * 64}))
            Seed(uow).decision(
                locked,
                reason="baseline_rewrite",
                validity=None,
                actor=REBASELINER,
                from_fingerprint_algo="v3",
                from_fingerprint=locked.fingerprint,
                to_fingerprint_algo="v3",
                to_fingerprint="e" * 64,
                move_assessment_id=first.id,
            )
            uow.commit()
        moved.set()

    def add(self: Any, record: Any) -> Any:
        if record.finding_id == found and not settlers:
            mover = threading.Thread(target=settle)
            settlers.append(mover)
            mover.start()
            # the gap's order exactly, were the mover not held back: its move committing after
            # the lookup and before the admission
            committed_first.append(moved.wait(1))
        return added(self, record)

    settlers: list[threading.Thread] = []
    committed_first: list[bool] = []
    monkeypatch.setattr(SqlOccurrenceRepository, "add", add)
    again = record(context, report(row | {"title": "reported again"}), ref, container)
    for mover in settlers:
        mover.join(10)
    assert committed_first == [False] and moved.is_set()
    monkeypatch.setattr(SqlOccurrenceRepository, "add", added)
    services = context.services()
    doc = services.assessment.report(again.id)
    try:
        strict = services.findings.intake.row_findings(
            again, doc, strict=True, advisories=services.findings._advisories
        )
    except IntegrityError as refused:
        if "do not cover its admitted findings" not in str(refused):
            raise
        raise _BindingGap(str(refused)) from refused
    assert strict == [found]


def test_another_findings_move_ahead_of_the_clock_never_holds_a_recording(
    context: Context, ref: UUID
) -> None:
    """The twin of the bounded wait: a recording waits only for the moves of findings it admits,
    so a move of another finding dated ahead of the clock neither delays nor refuses it."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, container).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        lift_append_only_guards(uow.connection, "decision")
        table = uow.decisions.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=later)
        )
        uow.commit()
    elsewhere = record(context, report(finding("X-1", "src/x.py")), ref, container)
    (found,) = _occurrences(context, elsewhere.id)
    assert found != old and _rows(context, elsewhere) == [found]


def test_a_settlement_failing_after_its_move_records_neither_the_move_nor_the_rows(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Settlement is one transaction (the units of work nest; only the outer owner commits): an
    admission failing after a step leaves the finding where it was, with no move recorded."""
    from traust_core.v1.services.findings.intake import FindingIntake

    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, container).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    again = record(context, report(web), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        before = uow.findings.get(old).fingerprint

    def refuse(self: FindingIntake, assessment_id: UUID, candidates: Any) -> Any:
        raise ConflictError("admission refused after the step")

    monkeypatch.setattr(FindingIntake, "accept", refuse)
    with pytest.raises(ConflictError, match="after the step"):
        _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.decisions.list_moves([old]) == []
        assert uow.findings.get(old).fingerprint == before
    assert old not in _occurrences(context, again.id)


def test_concurrent_intakes_of_one_finding_never_wait_on_each_other(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two intakes admitting one recorded finding at once (a report and a scan, say, which take
    no common artifact lock): intake takes no lock of its own on the finding, so the second
    never waits for the first to commit (PostgreSQL; SQLite has one writer)."""
    import threading

    from traust_core.v1.repositories.traust.assessments.occurrence import (
        SqlOccurrenceRepository,
    )
    from traust_core.v1.services.findings.intake import FindingIntake

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")
    container = AssessmentKind.CONTAINER
    row = finding("X-1", "src/x.py")
    first = record(context, report(row), ref, container)
    (found,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_ref = uow.repository_refs.get(ref)
        audits = [Seed(uow).assessment(repository_ref, kind="container") for _ in range(2)]
        uow.commit()
    (mine, theirs) = (a.id for a in audits)
    assert mine is not None and theirs is not None
    candidates = FindingCandidate.of_report(report(row).findings, repository_ref.repository_id)
    added = SqlOccurrenceRepository.add
    other_done = threading.Event()
    main = threading.get_ident()

    def other() -> None:
        context.services().findings.intake.accept(theirs, candidates)
        other_done.set()

    def add(self: Any, record_: Any) -> Any:
        if threading.get_ident() == main and not other_done.is_set():
            runner = threading.Thread(target=other)
            runner.start()
            runner.join(3)  # the other intake finishes while this one holds the finding
            runners.append(runner)
            while_held.append(other_done.is_set())
        return added(self, record_)

    runners: list[threading.Thread] = []
    while_held: list[bool] = []
    monkeypatch.setattr(SqlOccurrenceRepository, "add", add)
    # the restamp after each commit is a writer of the finding: it waits for a holder by design
    monkeypatch.setattr(FindingIntake, "_restamp", lambda self, finding_ids: None)
    taken = context.services().findings.intake.accept(mine, candidates)
    for runner in runners:
        runner.join(10)
    assert while_held == [True]
    assert taken.findings == {"X-1": found}
    assert found in _occurrences(context, theirs)


def test_a_recording_holding_a_move_and_an_intake_admitting_its_finding_both_commit(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One recording queues a move of finding B (its review takes B) and admits A unchanged;
    another intake admits A and B at their identities at the same time. Intake takes no lock
    of its own on either, so the two never wait on each other in a cycle: no deadlock, both
    keep their bindings (PostgreSQL; SQLite has one writer)."""
    import threading

    from traust_core.v1.services.findings.intake import FindingIntake

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")
    container = AssessmentKind.CONTAINER
    rows = [finding("P-1", "src/one.py", cwes=["CWE-79"]), finding("Q-1", "src/two.py")]
    first = record(context, report(*rows), ref, container)
    by_row = dict(zip(("P-1", "Q-1"), _rows(context, first), strict=True))
    a_label, b_label = sorted(by_row, key=lambda label: by_row[label])  # A sorts before B
    a_row, b_row = (next(r for r in rows if r["id"] == label) for label in (a_label, b_label))
    a, b = by_row[a_label], by_row[b_label]
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_ref = uow.repository_refs.get(ref)
        theirs = Seed(uow).assessment(repository_ref, kind="container")
        uow.commit()
    assert theirs.id is not None
    unchanged = FindingCandidate.of_report(
        report(a_row, b_row).findings, repository_ref.repository_id
    )
    known = FindingIntake._known
    main = threading.get_ident()
    errors: list[BaseException] = []

    def other() -> None:
        try:
            context.services().findings.intake.accept(theirs.id, unchanged)
        except BaseException as error:  # reported below, never lost in the thread
            errors.append(error)

    def racing(self: FindingIntake, *args: Any) -> Any:
        if threading.get_ident() == main and not runners:
            runner = threading.Thread(target=other)
            runners.append(runner)
            runner.start()
            for _ in range(300):  # until the other intake waits on B (its review's lock)
                if _waiting_on_a_lock(context, "INSERT INTO traust.occurrence"):
                    break
                runner.join(0.01)
            overlapped.append(_waiting_on_a_lock(context, "INSERT INTO traust.occurrence"))
        return known(self, *args)

    runners: list[threading.Thread] = []
    overlapped: list[int] = []
    monkeypatch.setattr(FindingIntake, "_known", racing)
    wider = b_row | {"locations": [*b_row["locations"], {"path": "src/three.py"}]}
    mine = record(context, report(a_row | {"title": "again"}, wider), ref, container)
    for runner in runners:
        runner.join(10)
    assert overlapped == [1]  # the other intake waited on B while this recording ran on
    assert errors == []
    assert _occurrences(context, mine.id) == {a}  # B held for its review
    assert _occurrences(context, theirs.id) == {a, b}


def test_a_settlement_admitting_into_an_audit_a_triage_reads_never_waits_in_a_cycle(
    context: Context, ref: UUID
) -> None:
    """A triage recording holds admissions into its audit off, then locks the findings the audit
    reports; settling a held move locks the moved finding, then admits into that audit. The
    moved finding is never one the audit reports (`_held`: an audit reporting it holds
    nothing), so the settlement only waits for the triage, and both commit (PostgreSQL)."""
    import threading

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, container).id)
    wider = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    holding = record(context, report(wider, finding("P-1", "src/one.py")), ref, container)
    assert holding.id is not None
    errors: list[BaseException] = []

    def settle() -> None:
        try:
            _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
        except BaseException as error:  # reported below, never lost in the thread
            errors.append(error)

    with SqlTraustUnitOfWork(context.database) as triage:  # as `_store_triage` takes them
        triage.assessments.hold_admissions(holding.id)
        reported = _occurrences(context, holding.id)
        assert old not in reported
        settling = threading.Thread(target=settle)
        settling.start()
        for _ in range(300):  # until the settlement waits on the triage's hold
            if _waiting_on_a_lock(context, "SELECT traust.assessment.id"):
                break
            settling.join(0.01)
        assert _waiting_on_a_lock(context, "SELECT traust.assessment.id") == 1
        triage.findings.lock_for_update(reported)  # never the moved finding: no cycle
        triage.commit()
    settling.join(10)
    assert errors == []
    assert old in _occurrences(context, holding.id)


def test_concurrent_intakes_queuing_one_findings_suppression_review_both_commit(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two intakes admit one recorded finding whose scanner suppression stands, so each queues
    its manual review (an exclusive lock on the finding). Intake holds no lock of its own on the
    finding, so neither waits on a lock it can't get: one queues the review, the other finds it
    pending, and both commit (PostgreSQL; SQLite has one writer)."""
    import threading

    from traust_core.v1.models.candidate_formats import SuppressionStatus
    from traust_core.v1.models.findings import Suppression
    from traust_core.v1.repositories.traust.assessments.occurrence import (
        SqlOccurrenceRepository,
    )

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")
    container = AssessmentKind.CONTAINER
    row = finding("X-1", "src/x.py")
    first = record(context, report(row), ref, container)
    (found,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_ref = uow.repository_refs.get(ref)
        audits = [Seed(uow).assessment(repository_ref, kind="container") for _ in range(2)]
        uow.commit()
    (mine, theirs) = (a.id for a in audits)
    assert mine is not None and theirs is not None
    suppressed = Suppression(status=SuppressionStatus.ACCEPTED, justification="vendored test")
    candidates = [
        c.model_copy(update={"suppression": suppressed})
        for c in FindingCandidate.of_report(report(row).findings, repository_ref.repository_id)
    ]
    added = SqlOccurrenceRepository.add
    main = threading.get_ident()
    errors: list[BaseException] = []

    def other() -> None:
        try:
            context.services().findings.intake.accept(theirs, candidates)
        except BaseException as error:  # reported below, never lost in the thread
            errors.append(error)

    def add(self: Any, record_: Any) -> Any:
        if threading.get_ident() == main and not runners:
            runner = threading.Thread(target=other)
            runners.append(runner)
            runner.start()
            runner.join(3)  # the other intake queues the review while this one is mid-intake
            overlapped.append(not runner.is_alive())
        return added(self, record_)

    runners: list[threading.Thread] = []
    overlapped: list[bool] = []
    monkeypatch.setattr(SqlOccurrenceRepository, "add", add)
    context.services().findings.intake.accept(mine, candidates)
    for runner in runners:
        runner.join(10)
    assert overlapped == [True]  # the other intake ran inside this one's transaction
    assert errors == []
    with SqlTraustUnitOfWork(context.database) as uow:
        queued = [i for i in uow.review_items.list_for_finding(found) if i.reason == "manual_queue"]
    assert len(queued) == 1
    assert found in _occurrences(context, mine) and found in _occurrences(context, theirs)


def test_a_restamp_and_a_recording_holding_a_move_both_commit(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recording queues a move of finding B (its review locks B) and admits A unchanged; a
    restamp batch over A then B runs at the same time, updating A and waiting for B. Intake
    takes no lock on A, so the recording admits A, commits, and the restamp finishes after it:
    neither is rolled back (PostgreSQL; SQLite has one writer)."""
    import threading

    from traust_core.v1.services.findings.intake import FindingIntake

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")
    container = AssessmentKind.CONTAINER
    rows = [finding("P-1", "src/one.py", cwes=["CWE-79"]), finding("Q-1", "src/two.py")]
    first = record(context, report(*rows), ref, container)
    by_row = dict(zip(("P-1", "Q-1"), _rows(context, first), strict=True))
    a_label, b_label = sorted(by_row, key=lambda label: by_row[label])  # A sorts before B
    a_row, b_row = (next(r for r in rows if r["id"] == label) for label in (a_label, b_label))
    a, b = by_row[a_label], by_row[b_label]
    known = FindingIntake._known
    main = threading.get_ident()
    errors: list[BaseException] = []

    def restamp() -> None:
        try:
            context.services().findings.intake._restamp([a, b])
        except BaseException as error:  # reported below, never lost in the thread
            errors.append(error)

    def racing(self: FindingIntake, *args: Any) -> Any:
        if threading.get_ident() == main and not runners:
            runner = threading.Thread(target=restamp)
            runners.append(runner)
            runner.start()
            for _ in range(300):  # until the restamp has updated A and waits for B's review lock
                if _waiting_on_a_lock(context, "UPDATE traust.finding"):
                    break
                runner.join(0.01)
            overlapped.append(_waiting_on_a_lock(context, "UPDATE traust.finding"))
        return known(self, *args)

    runners: list[threading.Thread] = []
    overlapped: list[int] = []
    monkeypatch.setattr(FindingIntake, "_known", racing)
    wider = b_row | {"locations": [*b_row["locations"], {"path": "src/three.py"}]}
    mine = record(context, report(a_row | {"title": "again"}, wider), ref, container)
    for runner in runners:
        runner.join(10)
    assert overlapped == [1]  # the restamp waited on B while this recording ran on
    assert errors == []
    assert _occurrences(context, mine.id) == {a}  # B held for its review
