"""A re-audit's held rows are derived in Core as of each audit's intake (D49, PR-C's C3): the
rows bind nothing until their review settles, re-deriving them later never changes which rows
were held, and settling returns exactly them, whatever order reviews settle in."""

from __future__ import annotations

from typing import Any
from uuid import UUID

import pytest

from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record import unchecked as unchecked
from tests.v1.services.test_assessment_record_findings import (
    _link_packages,
    _store_advisory,
    finding,
    report,
)
from tests.v1.services.test_assessment_record_packages import ADVISORY, _widget
from tests.v1.services.test_identity_moves import _answer, _occurrences, _review_of, _rows
from traust_core.v1.context import Context
from traust_core.v1.errors import IntegrityError
from traust_core.v1.models.assessment import Assessment, AssessmentKind
from traust_core.v1.models.attestation import AttestationDecision
from traust_core.v1.models.findings import IntakeResult
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.assessment import AssessmentService

engine, context, ref = recording.engine, recording.context, recording.ref

CONTAINER = AssessmentKind.CONTAINER
CODE = AssessmentKind.SECURE_CODE_CANONICAL
CONFIRM = AttestationDecision.CONFIRM
OTHER = "GHSA-2099-wdgt-0303"


def _at(row: dict[str, Any], *paths: str, **changes: Any) -> dict[str, Any]:
    return row | {"locations": [{"path": p} for p in paths]} | changes


def _fingerprint(context: Context, finding_id: UUID) -> tuple[str, str]:
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(finding_id)
    return found.fingerprint_algo, found.fingerprint


def _held(context: Context, finding_id: UUID) -> list[tuple[UUID, list[str], str, str]]:
    """What settling the finding's review would admit: each audit, its rows and the identity."""
    services = context.services()
    with SqlTraustUnitOfWork(context.database) as uow:
        item = uow.review_items.get(_review_of(context, finding_id))
    return [
        (audit, [str(c.label) for c in rows], move.fingerprint_algo, move.fingerprint)
        for audit, rows, move in services.findings._held(item)
    ]


def _beside(context: Context, ref: UUID) -> tuple[Assessment, UUID, UUID]:
    """D (filed by its path while its advisory wasn't kept) re-audited at a second manifest as
    the kept advisory's exposure, held as G's move; beside it S, a code row at D's paths and
    weakness, is admitted: D's base identity is S's. The re-audit, G and S's finding."""
    first = record(context, report(_widget("D-1", "package.json"), kind=CODE), ref, CODE)
    (g,) = _occurrences(context, first.id)
    _store_advisory(context, ADVISORY)
    paths = ("package.json", "web/package.json")
    held = _at(_widget("D-1", "package.json"), *paths)
    sibling = _at(finding("S-1", "package.json", cwes=["CWE-1395"]), *paths)
    again = record(context, report(held, sibling, kind=CODE), ref, CODE)
    (s,) = _occurrences(context, again.id)
    assert s != g
    return again, g, s


def test_an_audit_admitting_a_finding_and_holding_a_row_its_base_names_tells_them_apart(
    context: Context, ref: UUID
) -> None:
    """Acceptance 1: the re-audit admits S as its finding and holds D, whose base identity names
    that same finding. The audit's one occurrence of it can't say which row it came from; the
    rows' computed binding does: D binds nothing until G's review settles, then G."""
    again, g, s = _beside(context, ref)
    assert _occurrences(context, again.id) == {s}
    assert _rows(context, again) == [None, s]
    services = context.services()
    assert services.assessment.intake_bindings(again.id).findings == {"S-1": s}
    assert services.findings.report_row(s).id == "S-1"
    assert [rows for _, rows, _, _ in _held(context, g)] == [["D-1"]]

    _answer(context, _review_of(context, g), g, CONFIRM)
    assert _rows(context, again) == [g, s]
    assert _fingerprint(context, g)[0] == "exposure-v1"
    assert services.assessment.intake_bindings(again.id).findings == {"D-1": g, "S-1": s}


def test_a_replay_of_a_report_with_a_held_row_returns_the_first_receipt(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Acceptance 4 (Qodo d0232f9c): the first recording admits S and holds D; replaying the
    identical report returns the same receipt, never D bound to S's finding at its path."""
    receipts: list[IntakeResult] = []
    recorded = AssessmentService._record_findings

    def kept(self: AssessmentService, *args: Any, **kwargs: Any) -> Any:
        result = recorded(self, *args, **kwargs)
        receipts.append(result[2])
        return result

    monkeypatch.setattr(AssessmentService, "_record_findings", kept)
    again, _, s = _beside(context, ref)
    replay = record(context, context.services().assessment.report(again.id), ref, CODE)
    assert replay.id == again.id
    first, replayed = receipts[-2:]
    assert first.findings == {"S-1": s}
    assert replayed.findings == first.findings


@pytest.mark.parametrize("feed", ["alias", "link"])
def test_a_feed_change_after_a_hold_never_changes_what_settling_admits(
    context: Context, ref: UUID, feed: str
) -> None:
    """Acceptance 2: W is filed by its path (its advisory not kept, or kept with no package),
    then re-audited at a second manifest and held. A feed then keeps W's advisory as an alias,
    or links its package: today W would be an exposure. The derived hold is pinned: the same
    row and identity before and after, and confirming moves the finding onto it, so the strict
    door binds W."""
    row = _widget("W-1", "package.json")
    if feed == "link":
        advisory_id = _store_advisory(context, ADVISORY)
        row["dependency"].pop("ecosystem")
    first = record(context, report(row, kind=CODE), ref, CODE)
    (old,) = _occurrences(context, first.id)
    again = record(
        context, report(_at(row, "package.json", "web/package.json"), kind=CODE), ref, CODE
    )
    before = _held(context, old)
    assert [(audit, rows, algo) for audit, rows, algo, _ in before] == [(again.id, ["W-1"], "v3")]
    if feed == "alias":
        _store_advisory(context, OTHER, ADVISORY)
    else:
        _link_packages(context, advisory_id, ("npm", "example-widget"))
    assert _held(context, old) == before

    _answer(context, _review_of(context, old), old, CONFIRM)
    assert _fingerprint(context, old) == before[0][2:]
    assert context.services().assessment.intake_bindings(again.id).findings == {"W-1": old}


def _crossing(context: Context, ref: UUID) -> tuple[UUID, UUID, Assessment, Assessment]:
    """F2 (at x, y, z) then F1 (at x): a re-audit holds R1 (x, y) as F1's move beside F2's own
    row; a later one holds S (x, y, w) as F2's. Once F1 settled onto R1, today's findings would
    give S to F1 (F1 at x, y now)."""
    f2_row = finding("F2", "pkg/x.go", title="the shared helper's injection")
    f2_row = _at(f2_row, "pkg/x.go", "pkg/y.go", "pkg/z.go")
    (f2,) = _occurrences(context, record(context, report(f2_row), ref, CONTAINER).id)
    f1_row = finding("F1", "pkg/x.go", title="the parser's injection")
    (f1,) = _occurrences(context, record(context, report(f1_row), ref, CONTAINER).id)
    r1 = _at(finding("R1", "pkg/x.go", title="the parser's injection"), "pkg/x.go", "pkg/y.go")
    first = record(context, report(r1, f2_row), ref, CONTAINER)
    s_row = finding("S", "pkg/x.go", title="the shared helper's injection")
    second = record(context, report(_at(s_row, "pkg/x.go", "pkg/y.go", "pkg/w.go")), ref, CONTAINER)
    assert _rows(context, first) == [None, f2] and _rows(context, second) == [None]
    return f1, f2, first, second


@pytest.mark.parametrize("order", ["f1-first", "f2-first"])
def test_settling_returns_exactly_each_reviews_held_rows_in_either_order(
    context: Context, ref: UUID, order: str
) -> None:
    """Acceptance 3: two reviews, each holding one row of its own audit. Whichever settles
    first, the other's derivation is unchanged (as of its audit's intake), and each lands
    exactly its own row."""
    f1, f2, first, second = _crossing(context, ref)
    expected = {f1: _held(context, f1), f2: _held(context, f2)}
    assert [(a, rows) for a, rows, _, _ in expected[f1]] == [(first.id, ["R1"])]
    assert [(a, rows) for a, rows, _, _ in expected[f2]] == [(second.id, ["S"])]
    one, other = (f1, f2) if order == "f1-first" else (f2, f1)
    _answer(context, _review_of(context, one), one, CONFIRM)
    assert _held(context, other) == expected[other]
    _answer(context, _review_of(context, other), other, CONFIRM)
    assert _rows(context, first) == [f1, f2]
    assert _rows(context, second) == [f2]
    assert _fingerprint(context, f1) == expected[f1][0][2:]
    assert _fingerprint(context, f2) == expected[f2][0][2:]


def test_a_row_admitted_while_a_review_was_pending_is_never_held(
    context: Context, ref: UUID
) -> None:
    """Acceptance 3, Qodo 031600f3 for audits after C2: while F's review is pending, an audit
    admits T as Y's finding (Y's identity then). Y's own review then moves Y away, so today T's
    identity is no finding and T overlaps F's paths. Settling F lands only F's held row; T stays
    Y's."""
    y_row = _at(finding("Y", "pkg/x.go", title="the shared helper's injection"), "pkg/x.go", "q.go")
    f_row = finding("F", "pkg/x.go", title="the parser's injection")
    base = record(context, report(y_row, f_row), ref, CONTAINER)  # F newer: the ladder's first
    y, f = _rows(context, base)
    assert y is not None and f is not None
    r1 = _at(finding("R1", "pkg/x.go", title="the parser's injection"), "pkg/x.go", "pkg/y.go")
    held_f = record(context, report(r1, y_row), ref, CONTAINER)
    wider = _at(y_row, "pkg/x.go", "q.go", "q2.go", title="the shared helper's wider injection")
    record(context, report(wider), ref, CONTAINER)
    admitted = record(context, report(y_row | {"id": "T"}), ref, CONTAINER)
    assert _rows(context, admitted) == [y]
    _answer(context, _review_of(context, y), y, CONFIRM)

    assert [(a, rows) for a, rows, _, _ in _held(context, f)] == [(held_f.id, ["R1"])]
    _answer(context, _review_of(context, f), f, CONFIRM)
    assert _occurrences(context, admitted.id) == {y}
    assert _rows(context, admitted) == [y]
    assert _rows(context, held_f) == [f, y]


def test_settling_again_admits_nothing_more(context: Context, ref: UUID) -> None:
    """Settled rows bind their finding (D31), so a retry of the settlement finds none held and
    creates nothing (Qodo 736cbaeb)."""
    again, g, s = _beside(context, ref)
    item = _review_of(context, g)
    _answer(context, item, g, CONFIRM)
    assert _held(context, g) == []
    services = context.services()
    assert services.findings.settle_move(item) == IntakeResult(findings={}, created=())
    assert _rows(context, again) == [g, s]


def test_a_held_row_settled_by_another_review_is_held_no_more(context: Context, ref: UUID) -> None:
    """A row is held under the newest review of its finding opened by its audit's intake: once
    that review settles it, an earlier answered review of the finding settles nothing again."""
    container = CONTAINER
    row = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(row), ref, container).id)
    first = record(context, report(_at(row, "package.json", "a/package.json")), ref, container)
    earlier = _review_of(context, old)
    _answer(context, earlier, old, AttestationDecision.REJECT)
    second = record(context, report(_at(row, "package.json", "b/package.json")), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        reviews = [
            i.id for i in uow.review_items.list_for_finding(old) if i.reason == "rebaseline_mapping"
        ]
    assert len(reviews) == 2 and _rows(context, second) == [None]
    services = context.services()
    assert services.findings.settle_move(earlier) == IntakeResult(findings={}, created=())
    assert _rows(context, second) == [None]
    [newer] = [r for r in reviews if r != earlier]
    assert newer is not None
    _answer(context, newer, old, CONFIRM)
    assert _rows(context, second) == [old]
    assert _rows(context, first) != [None]


def test_the_strict_door_still_refuses_an_admitted_finding_no_row_covers(
    context: Context, ref: UUID
) -> None:
    """The twin of held-first: a row binding nothing is held, never a cover for an admission."""
    again, _, s = _beside(context, ref)
    with SqlTraustUnitOfWork(context.database) as uow:
        from tests.v1.repositories.tables.conftest import Seed

        seed = Seed(uow)
        repository = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
        seed.occurrence(seed.finding(repository), uow.assessments.get(again.id))
        uow.commit()
    with pytest.raises(IntegrityError, match="do not cover"):
        context.services().assessment.intake_bindings(again.id)
    assert _rows(context, again)[1] == s


# Ported from #592's head (2bb559c0), where holds were recorded: each now reads a derived hold.


def test_a_held_row_binds_nothing_until_settled_and_then_its_own_row(
    context: Context, ref: UUID
) -> None:
    """A re-audit holds H (no ecosystem, filed by its path, now at a second manifest too) for
    its rebaseline review and admits S, the advisory's npm exposure. A feed then names the
    module in npm and PyPI. H is still held: no read binds it to S's finding, whose page shows
    S. Accepting the review lands H's own occurrence on the reviewed finding."""
    _store_advisory(context, ADVISORY)
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    moved = _at(held, "package.json", "web/package.json")
    sibling = _widget("S-1", "tools/package.json")
    again = record(context, report(moved, sibling), ref, CONTAINER)
    (exposure,) = _occurrences(context, again.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        advisory = uow.advisories.find_by_identifier(ADVISORY)
    assert advisory is not None and advisory.id is not None
    _link_packages(context, advisory.id, ("npm", "example-widget"), ("pypi", "example-widget"))

    services = context.services()
    assert _rows(context, again) == [None, exposure]
    assert services.findings.report_row(exposure).id == "S-1"
    _answer(context, _review_of(context, old), old, CONFIRM)
    assert _rows(context, again) == [old, exposure]
    with SqlTraustUnitOfWork(context.database) as uow:
        [occurrence] = [
            o for o in uow.occurrences.list_for_assessment(again.id) if o.finding_id == old
        ]
        paths = {loc.path for loc in uow.locations.list_for_occurrences([occurrence.id])}
    assert paths == {"package.json", "web/package.json"}
    assert services.findings.report_row(old).id == "H-1"


def test_a_replayed_audit_holds_nothing_again_after_its_advisory_is_kept(
    context: Context, ref: UUID
) -> None:
    """A secure-code report names an advisory core didn't keep, so its row is filed by its
    path. Once the advisory is ingested, replaying the identical report requests no review and
    adds nothing; the strict door still binds the row."""
    row = _widget("U-1", "package.json")
    row["dependency"]["advisory"] = "CVE-2099-0999"
    first = record(context, report(row, kind=CODE), ref, CODE)
    (finding_id,) = before = _occurrences(context, first.id)
    _store_advisory(context, "CVE-2099-0999")
    again = record(context, report(row, kind=CODE), ref, CODE)
    assert again.id == first.id
    assert _occurrences(context, first.id) == before
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.review_items.list_for_finding(finding_id) == []
    assert context.services().assessment.intake_bindings(first.id).findings == {"U-1": finding_id}


def _hold(context: Context, ref: UUID, *rows: dict[str, Any]) -> tuple[UUID, Assessment, UUID]:
    """Each row filed by its path, then re-audited at a second manifest too: held. The first
    recorded finding, the re-audit, and the review holding its rows."""
    (old,) = _occurrences(context, record(context, report(rows[0]), ref, CONTAINER).id)
    moved = [r | {"locations": [*r["locations"], {"path": "web/package.json"}]} for r in rows]
    again = record(context, report(*moved), ref, CONTAINER)
    assert old not in _occurrences(context, again.id)
    return old, again, _review_of(context, old)


@pytest.mark.parametrize("decision", [CONFIRM, AttestationDecision.REJECT])
def test_a_feed_refusing_a_held_rows_identity_never_blocks_its_review(
    context: Context, ref: UUID, decision: AttestationDecision
) -> None:
    """H states an npm package URL and no ecosystem; its advisory isn't kept, so it is filed by
    its path, and a re-audit holds it. The advisory then arrives naming the module in PyPI
    only: the identity H would take today contradicts its purl. Answering the review either
    way still settles H's own row, as its report states it."""
    held = _widget("H-1", "package.json", purl="pkg:npm/example-widget@1.0.0")
    held["dependency"].pop("ecosystem")
    old, again, item_id = _hold(context, ref, held)
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("pypi", "example-widget"))
    _answer(context, item_id, old, decision)
    [bound] = _rows(context, again)
    assert bound is not None and bound in _occurrences(context, again.id)
    assert (bound == old) is (decision is CONFIRM)


def test_held_rows_of_one_finding_settle_together_and_keep_the_stated_score(
    context: Context, ref: UUID, unchecked: None
) -> None:
    """Two held rows of one report name one finding; only the later states a vector. Settled
    in one intake, the finding's one occurrence on the re-audit carries that vector."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    bare = _widget("H-1", "package.json")
    bare["dependency"].pop("ecosystem")
    scored = bare | {"cvss": {"vector": vector}, "severity": "critical"}
    old, again, item_id = _hold(context, ref, bare, scored)
    _answer(context, item_id, old, CONFIRM)
    assert _rows(context, again) == [old, old]
    with SqlTraustUnitOfWork(context.database) as uow:
        [occurrence] = [
            o for o in uow.occurrences.list_for_assessment(again.id) if o.finding_id == old
        ]
    assert occurrence.cvss_vector == vector


@pytest.mark.parametrize("decision", [CONFIRM, AttestationDecision.REJECT])
def test_a_feed_making_a_held_row_a_siblings_finding_never_blocks_its_review(
    context: Context, ref: UUID, decision: AttestationDecision
) -> None:
    """H (a weakness, no ecosystem) is filed by its path, then held at a second manifest too,
    while its sibling S (a vulnerability, npm) is admitted as the advisory's npm exposure. The
    feed then names the module in npm, so today H would be S's finding: either answer still
    settles H's own row, and only it, never onto S's."""
    advisory_id = _store_advisory(context, ADVISORY)
    held = _widget("H-1", "package.json") | {"kind": "weakness"}
    held["dependency"].pop("ecosystem")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    moved = _at(held, "package.json", "web/package.json")
    sibling = _widget("S-1", "tools/package.json") | {"kind": "vulnerability"}
    again = record(context, report(moved, sibling), ref, CONTAINER)
    (exposure,) = _occurrences(context, again.id)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    _answer(context, _review_of(context, old), old, decision)
    bound, admitted = _rows(context, again)
    assert admitted == exposure
    assert bound is not None and bound != exposure
    assert (bound == old) is (decision is CONFIRM)
    assert _occurrences(context, again.id) == {bound, exposure}


def test_a_rejected_move_never_lands_a_held_row_on_the_reviewed_finding(
    context: Context, ref: UUID
) -> None:
    """F is filed by its path before its advisory is kept. Once it is, a re-audit at the same
    path is the advisory's npm exposure (its purl's ecosystem), held as F's move. The feed then
    names the module in PyPI only. Rejecting admits the row as the npm exposure it was held as."""
    row = _widget("H-1", "package.json", purl="pkg:npm/example-widget@1.0.0")
    row["dependency"].pop("ecosystem")
    (old,) = _occurrences(context, record(context, report(row), ref, CONTAINER).id)
    advisory_id = _store_advisory(context, ADVISORY)
    reaudited = row | {"title": f"{ADVISORY} in example-widget, re-audited"}
    again = record(context, report(reaudited), ref, CONTAINER)
    assert _occurrences(context, again.id) == set()
    _link_packages(context, advisory_id, ("pypi", "example-widget"))
    _answer(context, _review_of(context, old), old, AttestationDecision.REJECT)
    [bound] = _rows(context, again)
    assert bound is not None and bound != old
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(bound)
        assert found.fingerprint_algo == "exposure-v1" and found.advisory_id == advisory_id
        assert found.package_id is not None
        assert uow.packages.get(found.package_id).ecosystem == "npm"


@pytest.mark.parametrize("decision", [CONFIRM, AttestationDecision.REJECT])
def test_a_held_row_whose_advisory_named_its_ecosystem_settles_as_that_exposure(
    context: Context, ref: UUID, decision: AttestationDecision
) -> None:
    """F is filed by its path (no ecosystem, no purl, its advisory not kept). Once the advisory
    is kept naming the module in npm, a re-audit of H is that npm exposure, held as F's move:
    confirmed, F takes it; rejected, it is its own finding, never F's path identity."""
    row = _widget("H-1", "package.json")
    row["dependency"].pop("ecosystem")
    (old,) = _occurrences(context, record(context, report(row), ref, CONTAINER).id)
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    again = record(context, report(row | {"title": "re-audited"}), ref, CONTAINER)
    assert _occurrences(context, again.id) == set()
    _answer(context, _review_of(context, old), old, decision)
    [bound] = _rows(context, again)
    assert bound is not None and (bound == old) is (decision is CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(bound)
    assert (found.fingerprint_algo, found.advisory_id) == ("exposure-v1", advisory_id)


def test_a_tied_alias_never_lets_a_held_row_borrow_its_siblings_finding(
    context: Context, ref: UUID
) -> None:
    """A re-audit holds A (a path row, its advisory id not kept) as a finding's move and admits
    B as the kept advisory's exposure. A feed keeps A's id as the advisory's alias, dated the
    audit's own instant: read back, the held A binds nothing."""
    alias = "GHSA-2099-wdgt-0101"
    row_a = _widget("A-1", "package.json", advisory=alias)
    (old,) = _occurrences(context, record(context, report(row_a), ref, CONTAINER).id)
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    wider = _at(row_a, "package.json", "web/package.json")
    row_b = _widget("B-1", "tools/package.json") | {"title": "another manifest's widget"}
    again = record(context, report(wider, row_b), ref, CONTAINER)
    (exposure,) = _occurrences(context, again.id)
    assert exposure != old
    with SqlTraustUnitOfWork(context.database) as uow:
        audit_at = uow.assessments.get(again.id).created_at
        table = uow.advisories.table
        uow.connection.execute(
            table.insert().values(identifier=alias, alias_of_id=advisory_id, created_at=audit_at)
        )
        uow.commit()
    assert _rows(context, again) == [None, exposure]
