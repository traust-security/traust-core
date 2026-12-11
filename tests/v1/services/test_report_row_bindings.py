"""Each report row keeps the finding intake admitted it as (D31), computed from the stored
report and never from today's feed: its `v3` base, else the child its stated dependency names
as the store held it at admission. A row held for its rebaseline review binds nothing until
settled; a settled move keeps every fingerprint the finding had (its recorded `from`)."""

from __future__ import annotations

from typing import Any
from uuid import UUID

import pytest
import sqlalchemy as sa

from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_reaudit_moves import PERSON
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import (
    _link_packages,
    _store_advisory,
    finding,
    report,
)
from tests.v1.services.test_assessment_record_packages import ADVISORY, _widget
from traust_core.v1.context import Context
from traust_core.v1.models.assessment import Assessment, AssessmentKind
from traust_core.v1.models.attestation import AttestationDecision
from traust_core.v1.models.dependencies import Advisory
from traust_core.v1.models.findings import REBASELINER, RecordDecision
from traust_core.v1.models.vocabulary import Severity
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

engine, context, ref = recording.engine, recording.context, recording.ref

ALIAS = "GHSA-2099-wdgt-0101"
OTHER = "GHSA-2099-wdgt-0202"
CODE = AssessmentKind.SECURE_CODE_CANONICAL


def _by_algo(context: Any, assessment_id: UUID) -> dict[str, UUID]:
    with SqlTraustUnitOfWork(context.database) as uow:
        return {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(assessment_id)
        }


def _rows(context: Any, assessment: Any) -> list[UUID | None]:
    """The rows as every production read binds them (`row_findings` over the stored report)."""
    services = context.services()
    doc = services.assessment.report(assessment.id)
    return services.findings.intake.row_findings(
        assessment, doc, advisories=services.findings._advisories
    )


def _alias(context: Any, alias: str, of: UUID) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        uow.advisories.get_or_add(Advisory(identifier=alias, alias_of_id=of))
        uow.commit()


def test_an_alias_then_another_ecosystem_never_swap_two_rows_findings(
    context: Any, ref: UUID
) -> None:
    """Two rows at one path and CWE: A states npm and an advisory core doesn't keep yet (filed
    by its path), B the stored advisory with no ecosystem (filed as its npm exposure). The feed
    then adds A's advisory as the stored one's alias, and a PyPI package of the same name. A
    rebuilt identity would now give A the exposure and B the path finding; each row keeps the
    finding it was admitted as, on the strict door and on each finding's page."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    row_a = _widget("A-1", "package.json")
    row_a["dependency"]["advisory"] = ALIAS
    row_b = _widget("B-1", "package.json")
    row_b["dependency"].pop("ecosystem")
    assessment = record(context, report(row_a, row_b), ref, CODE)
    found = _by_algo(context, assessment.id)
    assert set(found) == {"v3", "exposure-v1"}

    _alias(context, ALIAS, advisory_id)  # step one: the alias
    _link_packages(context, advisory_id, ("pypi", "example-widget"))  # step two: ambiguity

    services = context.services()
    assert _rows(context, assessment) == [found["v3"], found["exposure-v1"]]
    bound = services.assessment.intake_bindings(assessment.id).findings
    assert bound == {"A-1": found["v3"], "B-1": found["exposure-v1"]}
    path_row = services.findings.report_row(found["v3"])
    exposure_row = services.findings.report_row(found["exposure-v1"])
    assert (path_row.id, exposure_row.id) == ("A-1", "B-1")


def test_a_new_package_link_never_unbinds_a_path_row_and_a_replay_files_nothing_new(
    context: Any, ref: UUID
) -> None:
    """P (no ecosystem) is filed by its path while the advisory names no package; S (npm, the
    same path and CWE) and T (npm, another path) are the advisory's npm exposure. Linking the
    npm package afterwards would resolve P to that exposure too. P keeps its path finding,
    which keeps its report evidence, and recording the same report again admits each row as
    before and files no other finding."""
    _store_advisory(context, ADVISORY)
    row_p = _widget("P-1", "package.json")
    row_p["dependency"].pop("ecosystem")
    rows = [row_p, _widget("S-1", "package.json"), _widget("T-1", "tools/package.json")]
    assessment = record(context, report(*rows), ref, CODE)
    found = _by_algo(context, assessment.id)
    expected = [found["v3"], found["exposure-v1"], found["exposure-v1"]]
    assert _rows(context, assessment) == expected
    with SqlTraustUnitOfWork(context.database) as uow:
        advisory = uow.advisories.find_by_identifier(ADVISORY)
        assert advisory is not None and advisory.id is not None
        before = len(uow.findings.list_for_repository(uow.findings.get(found["v3"]).repository_id))
    _link_packages(context, advisory.id, ("npm", "example-widget"))

    again = record(context, report(*rows), ref, CODE)
    assert again.id == assessment.id  # the same recording, replayed
    services = context.services()
    assert _rows(context, assessment) == expected
    assert services.assessment.intake_bindings(assessment.id).findings == {
        "P-1": found["v3"],
        "S-1": found["exposure-v1"],
        "T-1": found["exposure-v1"],
    }
    assert services.findings.report_row(found["v3"]).id == "P-1"
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.findings.get(found["v3"]).repository_id
        assert len(uow.findings.list_for_repository(repository_id)) == before


def _attest(context: Any, item_id: UUID, finding_id: UUID) -> None:
    from datetime import UTC, datetime

    context.services().attestation.attest(
        item_id,
        PERSON,
        AttestationDecision.CONFIRM,
        RecordDecision(
            finding_id=finding_id,
            rationale="the same dependency finding: the re-audit added a manifest",
            severity=Severity.HIGH,
            reason="baseline_rewrite",
            occurred_at=datetime(2026, 10, 23, 9, tzinfo=UTC),
        ),
    )


def test_a_held_row_binds_nothing_until_settled_and_then_its_own_row(
    context: Any, ref: UUID
) -> None:
    """A re-audit holds H (no ecosystem, filed by its path, now at a second manifest too) for
    its rebaseline review and admits S, the advisory's npm exposure. A feed then names the
    module in npm and PyPI. H is still held: no read binds it to S's finding, whose page shows
    S. Accepting the review lands H's own occurrence on the reviewed finding."""
    container = AssessmentKind.CONTAINER  # its rows need no stamps
    _store_advisory(context, ADVISORY)
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
    first = record(context, report(held), ref, container)
    (old,) = _by_algo(context, first.id).values()

    moved = held | {"locations": [*held["locations"], {"path": "web/package.json"}]}
    sibling = _widget("S-1", "tools/package.json")
    again = record(context, report(moved, sibling), ref, container)
    reported = _by_algo(context, again.id)
    assert set(reported) == {"exposure-v1"}  # H is held, S admitted
    exposure = reported["exposure-v1"]
    with SqlTraustUnitOfWork(context.database) as uow:
        advisory = uow.advisories.find_by_identifier(ADVISORY)
        assert advisory is not None and advisory.id is not None
        [item] = [
            i for i in uow.review_items.list_for_finding(old) if i.reason == "rebaseline_mapping"
        ]
    _link_packages(context, advisory.id, ("npm", "example-widget"), ("pypi", "example-widget"))

    services = context.services()
    assert _rows(context, again) == [None, exposure]
    assert services.findings.report_row(exposure).id == "S-1"

    _attest(context, item.id, old)
    assert _rows(context, again) == [old, exposure]
    with SqlTraustUnitOfWork(context.database) as uow:
        [occurrence] = [
            o for o in uow.occurrences.list_for_assessment(again.id) if o.finding_id == old
        ]
        paths = {loc.path for loc in uow.locations.list_for_occurrences([occurrence.id])}
    assert paths == {"package.json", "web/package.json"}
    assert services.findings.report_row(old).id == "H-1"


def _occurrences(context: Any, assessment_id: UUID) -> set[UUID]:
    with SqlTraustUnitOfWork(context.database) as uow:
        return {o.finding_id for o in uow.occurrences.list_for_assessment(assessment_id)}


def test_a_replayed_report_admits_nothing_again_after_a_feed_names_a_path_rows_package(
    context: Any, ref: UUID
) -> None:
    """A container report files P by its path; the feed then names P's package, so today P
    would resolve to E's exposure. Replaying the identical report adds no occurrence, files no
    finding, and its rows bind as they did."""
    container = AssessmentKind.CONTAINER
    advisory_id = _store_advisory(context, ADVISORY)
    path_row = _widget("P-1", "package.json")
    path_row["dependency"].pop("ecosystem")
    rows = [path_row, _widget("E-1", "tools/package.json")]
    first = record(context, report(*rows), ref, container)
    before = _occurrences(context, first.id)
    bound = _rows(context, first)
    _link_packages(context, advisory_id, ("npm", "example-widget"))

    again = record(context, report(*rows), ref, container)
    assert again.id == first.id
    assert _occurrences(context, first.id) == before
    assert _rows(context, first) == bound and len(set(bound)) == 2


def test_a_replayed_audit_holds_nothing_again_after_its_advisory_is_kept(
    context: Any, ref: UUID
) -> None:
    """A secure-code report names an advisory core didn't keep, so its row is filed by its
    path. Once the advisory is ingested, replaying the identical report requests no review and
    adds nothing; the strict door still binds the row."""
    row = _widget("U-1", "package.json")
    row["dependency"]["advisory"] = "CVE-2099-0999"
    first = record(context, report(row), ref, CODE)
    (finding_id,) = before = _occurrences(context, first.id)
    _store_advisory(context, "CVE-2099-0999")

    again = record(context, report(row), ref, CODE)
    assert again.id == first.id
    assert _occurrences(context, first.id) == before
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.review_items.list_for_finding(finding_id) == []
    bound = context.services().assessment.intake_bindings(first.id).findings
    assert bound == {"U-1": finding_id}


def _hold(context: Any, ref: UUID, *rows: dict[str, Any]) -> tuple[UUID, Any, UUID]:
    """Each row filed by its path, then re-audited at a second manifest too: held. The first
    recorded finding, the re-audit, and the review holding its rows."""
    container = AssessmentKind.CONTAINER
    first = record(context, report(rows[0]), ref, container)
    (old,) = _occurrences(context, first.id)
    moved = [r | {"locations": [*r["locations"], {"path": "web/package.json"}]} for r in rows]
    again = record(context, report(*moved), ref, container)
    assert old not in _occurrences(context, again.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        [item] = [
            i for i in uow.review_items.list_for_finding(old) if i.reason == "rebaseline_mapping"
        ]
    return old, again, item.id


def _answer(context: Any, item_id: UUID, finding_id: UUID, decision: AttestationDecision) -> None:
    from datetime import UTC, datetime

    context.services().attestation.attest(
        item_id,
        PERSON,
        decision,
        RecordDecision(
            finding_id=finding_id,
            rationale="the same dependency finding at another manifest",
            severity=Severity.HIGH,
            reason="baseline_rewrite",
            occurred_at=datetime(2026, 10, 23, 9, tzinfo=UTC),
        ),
    )


@pytest.mark.parametrize("decision", [AttestationDecision.CONFIRM, AttestationDecision.REJECT])
def test_a_feed_refusing_a_held_rows_identity_never_blocks_its_review(
    context: Any, ref: UUID, decision: AttestationDecision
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
    assert (bound == old) is (decision is AttestationDecision.CONFIRM)


def test_held_rows_of_one_finding_settle_together_and_keep_the_stated_score(
    context: Any, ref: UUID
) -> None:
    """Two held rows of one report name one finding; only the later states a vector. Settled
    in one intake, the finding's one occurrence on the re-audit carries that vector."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    bare = _widget("H-1", "package.json")
    bare["dependency"].pop("ecosystem")
    scored = bare | {"cvss": {"vector": vector}, "severity": "critical"}
    old, again, item_id = _hold(context, ref, bare, scored)
    _answer(context, item_id, old, AttestationDecision.CONFIRM)
    assert _rows(context, again) == [old, old]
    with SqlTraustUnitOfWork(context.database) as uow:
        [occurrence] = [
            o for o in uow.occurrences.list_for_assessment(again.id) if o.finding_id == old
        ]
    assert occurrence.cvss_vector == vector


@pytest.mark.parametrize("kind", [AssessmentKind.CONTAINER, CODE], ids=["container", "code"])
def test_an_exact_retry_is_never_refused_by_a_feed_change(
    context: Any, ref: UUID, kind: AssessmentKind
) -> None:
    """R states an npm purl and no ecosystem, so it is filed as the advisory's npm exposure.
    The feed then names the module in PyPI only, which today's intake would refuse for R's
    purl. Recording the identical report again returns the same assessment, with its rows
    and occurrences unchanged and no review, for a re-audited kind of either schema use."""
    advisory_id = _store_advisory(context, ADVISORY)
    row = _widget("R-1", "package.json", purl="pkg:npm/example-widget@1.0.0")
    row["dependency"].pop("ecosystem")
    first = record(context, report(row), ref, kind)
    (finding_id,) = before = _occurrences(context, first.id)
    assert _rows(context, first) == [finding_id]
    _link_packages(context, advisory_id, ("pypi", "example-widget"))

    again = record(context, report(row), ref, kind)
    assert again.id == first.id
    assert _occurrences(context, first.id) == before
    assert _rows(context, first) == [finding_id]
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.review_items.list_for_finding(finding_id) == []


@pytest.mark.parametrize("decision", [AttestationDecision.CONFIRM, AttestationDecision.REJECT])
def test_a_feed_making_a_held_row_a_siblings_finding_never_blocks_its_review(
    context: Any, ref: UUID, decision: AttestationDecision
) -> None:
    """H (a weakness, no ecosystem) is filed by its path, then held at a second manifest too,
    while its sibling S (a vulnerability, npm) is admitted as the advisory's npm exposure. The
    feed then names the module in npm, so today H would be S's finding, with another kind: the
    report's identities no longer agree. Either answer still settles H's own row, and only it:
    confirmed onto the reviewed finding, rejected as its own, never S's."""
    container = AssessmentKind.CONTAINER
    advisory_id = _store_advisory(context, ADVISORY)
    held = _widget("H-1", "package.json") | {"kind": "weakness"}
    held["dependency"].pop("ecosystem")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    moved = held | {"locations": [*held["locations"], {"path": "web/package.json"}]}
    sibling = _widget("S-1", "tools/package.json") | {"kind": "vulnerability"}
    again = record(context, report(moved, sibling), ref, container)
    (exposure,) = _occurrences(context, again.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        [item] = [
            i for i in uow.review_items.list_for_finding(old) if i.reason == "rebaseline_mapping"
        ]
    _link_packages(context, advisory_id, ("npm", "example-widget"))

    _answer(context, item.id, old, decision)
    bound, admitted = _rows(context, again)
    assert admitted == exposure
    assert bound is not None and bound != exposure
    assert (bound == old) is (decision is AttestationDecision.CONFIRM)
    assert _occurrences(context, again.id) == {bound, exposure}


def test_a_rejected_move_never_lands_a_held_row_on_the_reviewed_finding(
    context: Any, ref: UUID
) -> None:
    """F is filed by its path before its advisory is kept. Once it is, a re-audit at the same
    path is the advisory's npm exposure (its purl's ecosystem) and is held as F's move. The
    feed then names the module in PyPI only. Rejecting the move admits the row as the npm
    exposure it was held as, never onto F."""
    container = AssessmentKind.CONTAINER
    row = _widget("H-1", "package.json", purl="pkg:npm/example-widget@1.0.0")
    row["dependency"].pop("ecosystem")
    first = record(context, report(row), ref, container)
    (old,) = _occurrences(context, first.id)
    advisory_id = _store_advisory(context, ADVISORY)
    reaudited = row | {"title": f"{ADVISORY} in example-widget, re-audited"}
    again = record(context, report(reaudited), ref, container)
    assert _occurrences(context, again.id) == set()  # held for its review
    with SqlTraustUnitOfWork(context.database) as uow:
        [item] = [
            i for i in uow.review_items.list_for_finding(old) if i.reason == "rebaseline_mapping"
        ]
    _link_packages(context, advisory_id, ("pypi", "example-widget"))

    _answer(context, item.id, old, AttestationDecision.REJECT)
    [bound] = _rows(context, again)
    assert bound is not None and bound != old
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(bound)
        assert found.fingerprint_algo == "exposure-v1" and found.advisory_id == advisory_id
        assert found.package_id is not None and found.distribution is None
        assert uow.packages.get(found.package_id).ecosystem == "npm"


GHSA = "GHSA-2099-aaaa-0001"
CVE = "CVE-2099-0002"


def _review_of(context: Any, finding_id: UUID) -> UUID:
    with SqlTraustUnitOfWork(context.database) as uow:
        [item] = [
            i
            for i in uow.review_items.list_for_finding(finding_id)
            if i.reason == "rebaseline_mapping"
        ]
    assert item.id is not None
    return item.id


def _held_beside(context: Any, ref: UUID, *rows: dict[str, Any]) -> tuple[Any, UUID, UUID]:
    """A secure-code re-audit of `rows` beside a code row held for its rebaseline review (filed
    at one path, re-audited at a second too): the re-audit, the held finding and its review."""
    code = finding("C-1", "src/app.py")
    first = record(context, report(code), ref, CODE)
    (old,) = _occurrences(context, first.id)
    moved = code | {"locations": [*code["locations"], {"path": "src/worker.py"}]}
    again = record(context, report(*rows, moved), ref, CODE)
    assert old not in _occurrences(context, again.id)
    return again, old, _review_of(context, old)


def _every_read(context: Any, again: Any, rows: list[UUID | None]) -> None:
    """The rows bound the same by every production read: `row_findings`, the strict intake
    bindings door, each finding's page row, prepared triage items and a replay."""
    services = context.services()
    assert _rows(context, again) == rows
    labels = ["A-1", "B-1", "C-1"]
    bound = {label: f for label, f in zip(labels, rows, strict=True) if f is not None}
    assert services.assessment.intake_bindings(again.id).findings == bound
    for label, finding_id in bound.items():
        assert services.findings.report_row(finding_id).id == label
    items = services.findings.decisions.prepare(again.id).items
    assert {i.finding.id for i in items} == set(bound.values())


def test_an_alias_rewrite_after_admission_is_refused_and_each_row_keeps_its_finding(
    context: Any, ref: UUID
) -> None:
    """Row A states a GHSA id and row B a CVE, each a kept advisory with the npm package, at
    one path and CWE: two findings. Rewriting the GHSA as the CVE's alias in place is refused
    (advisories are append-only), so every read, and settling a held row beside them, binds A
    and B to their own findings."""
    ghsa = _store_advisory(context, GHSA)
    cve = _store_advisory(context, CVE)
    _link_packages(context, ghsa, ("npm", "example-widget"))
    _link_packages(context, cve, ("npm", "example-widget"))
    row_a = _widget("A-1", "package.json", advisory=GHSA)
    row_b = _widget("B-1", "package.json", advisory=CVE)
    row_a["dependency"].pop("ecosystem")
    again, old, item_id = _held_beside(context, ref, row_a, row_b)
    with SqlTraustUnitOfWork(context.database) as uow:
        by_advisory = {
            uow.findings.get(o.finding_id).advisory_id: o.finding_id
            for o in uow.occurrences.list_for_assessment(again.id)
        }
    f_a, f_b = by_advisory[ghsa], by_advisory[cve]
    assert f_a != f_b

    with SqlTraustUnitOfWork(context.database) as uow, pytest.raises(sa.exc.DBAPIError):
        table = uow.advisories.table
        uow.connection.execute(table.update().where(table.c.id == ghsa).values(alias_of_id=cve))
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.advisories.get(ghsa).alias_of_id is None

    _every_read(context, again, [f_a, f_b, None])
    _answer(context, item_id, old, AttestationDecision.CONFIRM)
    _every_read(context, again, [f_a, f_b, old])
    assert record(context, context.services().assessment.report(again.id), ref, CODE).id == (
        again.id
    )
    _every_read(context, again, [f_a, f_b, old])


def test_a_package_link_delete_after_admission_is_refused_and_the_row_keeps_its_finding(
    context: Any, ref: UUID
) -> None:
    """Row A states no ecosystem, so it is filed as the npm exposure its advisory's one link
    names. Deleting that link is refused (links are append-only), so every read, and settling
    a held row beside it, still binds A to that finding."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    row_a = _widget("A-1", "package.json")
    row_a["dependency"].pop("ecosystem")
    row_b = _widget("B-1", "tools/package.json") | {"cwes": ["CWE-1104"]}
    row_b["dependency"]["advisory"] = "CVE-2099-0998"  # not kept: filed by its path
    again, old, item_id = _held_beside(context, ref, row_a, row_b)
    found = _by_algo(context, again.id)
    exposure, path = found["exposure-v1"], found["v3"]

    with SqlTraustUnitOfWork(context.database) as uow, pytest.raises(sa.exc.DBAPIError):
        [link] = uow.advisory_packages.list_for_advisory(advisory_id)
        table = uow.advisory_packages.table
        uow.connection.execute(table.delete().where(table.c.id == link.id))
    with SqlTraustUnitOfWork(context.database) as uow:
        assert len(uow.advisory_packages.list_for_advisory(advisory_id)) == 1

    _every_read(context, again, [exposure, path, None])
    _answer(context, item_id, old, AttestationDecision.CONFIRM)
    _every_read(context, again, [exposure, path, old])


def test_the_first_reports_row_keeps_its_finding_after_a_confirmed_rebaseline(
    context: Any, ref: UUID
) -> None:
    """H is filed at package.json, then re-audited at web/package.json too and held. Accepting
    the move gives the finding the re-audit's identity; core's own `baseline_rewrite` records
    the identity it left, so the first report's row still binds it, as the re-audit's does,
    and the person's own decision is unchanged."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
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


def _distro_row(label: str, path: str, distribution: str) -> dict[str, Any]:
    row = _widget(label, path, purl=f"pkg:rpm/{distribution}/example-lib@1.0-1")
    row["dependency"] |= {"module": "example-lib", "ecosystem": "rpm"}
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


@pytest.mark.parametrize("decision", [AttestationDecision.CONFIRM, AttestationDecision.REJECT])
def test_a_held_row_whose_advisory_named_its_ecosystem_settles_as_that_exposure(
    context: Any, ref: UUID, decision: AttestationDecision
) -> None:
    """F is filed by its path (H states no ecosystem and no purl, and its advisory isn't kept).
    Once the advisory is kept naming the module in npm, a re-audit of H is that npm exposure,
    held as F's move. Settling reads H as its audit was recorded, so it is still the exposure:
    confirmed, F takes it; rejected, it is its own finding, never F's path identity."""
    container = AssessmentKind.CONTAINER
    row = _widget("H-1", "package.json")
    row["dependency"].pop("ecosystem")
    first = record(context, report(row), ref, container)
    (old,) = _occurrences(context, first.id)
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    again = record(context, report(row | {"title": "re-audited"}), ref, container)
    assert _occurrences(context, again.id) == set()  # held for its review

    _answer(context, _review_of(context, old), old, decision)
    [bound] = _rows(context, again)
    assert bound is not None and (bound == old) is (decision is AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(bound)
    assert (found.fingerprint_algo, found.advisory_id) == ("exposure-v1", advisory_id)


def test_two_held_audits_moving_one_finding_each_keep_their_rows(context: Any, ref: UUID) -> None:
    """Two re-audits hold one finding under one review, each at another identity. Confirming
    moves the finding through each in turn, so both audits' rows still bind it, and the newest
    identity is the one it ends on."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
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
        moves = [d for d in uow.decisions.list_for_finding(old) if d.from_fingerprint]
    assert len(moves) == 2


def test_held_audits_moving_a_finding_away_and_back_leave_it_on_the_newest(
    context: Context, ref: UUID
) -> None:
    """Three re-audits hold one finding under one review, at identities A, B, then A again.
    Confirming moves it through each in turn, so it ends on A, the newest audit's, with three
    recorded moves; every audit's row still binds it."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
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
        moves = [d for d in uow.decisions.list_for_finding(old) if d.from_fingerprint]
    assert len(moves) == 3  # compared as a walk: two moves may share a millisecond
    steps = [(m.from_fingerprint, m.to_fingerprint) for m in moves]
    a = next(t for f, t in steps if f == original)
    b = next(t for f, t in steps if f == a)
    assert moved.fingerprint == a
    assert sorted(steps) == sorted([(original, a), (a, b), (b, a)])
    assert all(_rows(context, audit) == [old] for audit in (first, *audits))


def test_held_audits_crossing_one_pair_of_identities_twice_record_every_step(
    context: Context, ref: UUID
) -> None:
    """Four re-audits hold one finding at A, B, A, then B. Each step's record names its own
    audit (`move_assessment_id`), so the second A-to-B step is a move of its own and the
    history ends where the finding does."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    at_a = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    at_b = held | {"locations": [{"path": "package.json"}, {"path": "api/package.json"}]}
    for n, row in enumerate((at_a, at_b, at_a, at_b)):
        record(context, report(row | {"title": f"re-audit {n}"}), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        original = uow.findings.get(old).fingerprint
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        moved = uow.findings.get(old)
        moves = uow.decisions.list_moves([old])
    # two moves may share a millisecond, so the steps are compared as a walk, not by row order
    assert len(moves) == 4 and len({m.move_assessment_id for m in moves}) == 4
    steps = sorted((m.from_fingerprint, m.to_fingerprint) for m in moves)
    a, b = next(t for f, t in steps if f == original), moved.fingerprint
    assert a != b and steps == sorted([(original, a), (a, b), (b, a), (a, b)])


def test_settled_moves_through_two_advisories_link_the_newest(context: Context, ref: UUID) -> None:
    """A path finding (its advisory not kept yet) is held by two re-audits, each its package's
    exposure under another kept advisory. Confirming ends it on the newer exposure, linked to
    that exposure's advisory, never the one the older step linked."""
    container = AssessmentKind.CONTAINER
    row = _widget("H-1", "package.json")
    row["dependency"].pop("ecosystem")
    first = record(context, report(row), ref, container)
    (old,) = _occurrences(context, first.id)
    older = _store_advisory(context, ADVISORY)
    _link_packages(context, older, ("npm", "example-widget"))
    record(context, report(row | {"title": "re-audited"}), ref, container)
    newer = _store_advisory(context, OTHER)
    _link_packages(context, newer, ("npm", "example-widget"))
    again = row | {
        "title": "re-audited again",
        "dependency": row["dependency"] | {"advisory": OTHER},
    }
    record(context, report(again), ref, container)
    with SqlTraustUnitOfWork(context.database) as uow:
        original = uow.findings.get(old).fingerprint
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(old)
        moves = [d for d in uow.decisions.list_for_finding(old) if d.from_fingerprint]
    assert len(moves) == 2  # compared as a walk: two moves may share a millisecond
    first_step = next(m.to_fingerprint for m in moves if m.from_fingerprint == original)
    last = next(m.to_fingerprint for m in moves if m.from_fingerprint == first_step)
    assert (found.fingerprint, found.advisory_id) == (last, newer)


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
    from traust_core.v1.models.inventory import GoneReason, Repository, RepositoryDisposition

    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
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


def test_a_feed_writing_an_alias_while_a_report_records_never_swaps_its_rows(
    context: Context, ref: UUID
) -> None:
    """A feed keeps the advisory with A's stated id as its alias while a report of A and B is
    recorded. The feed and the recording take one lock, so the recording reads the alias the
    feed committed, never a link that is invisible to it yet dated before its audit: A and B
    are the one exposure on every read, and the strict door covers what was admitted."""
    import threading

    from traust_core.v1.models.dependencies import AdvisoryRecord

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    row_a = _widget("A-1", "package.json", advisory=ALIAS)
    row_b = _widget("B-1", "package.json")
    row_b["dependency"].pop("ecosystem")
    linked, go = threading.Event(), threading.Event()
    recorded: list[Assessment] = []
    failures: list[BaseException] = []

    def feed() -> None:
        try:
            exposure = context.services().exposure
            with SqlTraustUnitOfWork(context.database) as uow:
                kept = AdvisoryRecord(identifier=ADVISORY, aliases=(ALIAS,), source="osv")
                exposure._keep_advisory(uow, kept)
                linked.set()
                go.wait(10)
                uow.commit()
        except BaseException as error:
            failures.append(error)
            linked.set()

    def recording() -> None:
        try:
            linked.wait(10)
            recorded.append(record(context, report(row_a, row_b), ref, CODE))
        except BaseException as error:
            failures.append(error)

    threads = [threading.Thread(target=feed), threading.Thread(target=recording)]
    for thread in threads:
        thread.start()
    threads[1].join(2)  # without the lock the recording finishes while the feed is open
    go.set()
    for thread in threads:
        thread.join(30)
    assert failures == []
    [assessment] = recorded
    found = _by_algo(context, assessment.id)
    assert set(found) == {"exposure-v1"}
    assert _rows(context, assessment) == [found["exposure-v1"]] * 2
    bound = context.services().assessment.intake_bindings(assessment.id).findings
    assert bound == {"A-1": found["exposure-v1"], "B-1": found["exposure-v1"]}


def test_a_finding_leaving_an_exposure_for_a_path_identity_drops_its_advisory(
    context: Context, ref: UUID
) -> None:
    """A path finding is held by two re-audits: the older names a kept advisory (its package's
    exposure), the newer one an advisory not kept (a path identity at a second manifest).
    Confirming ends it on the newer path identity, with no advisory: never the older step's."""
    container = AssessmentKind.CONTAINER
    row = _widget("H-1", "package.json")
    row["dependency"].pop("ecosystem")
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
    import hashlib

    from tests.v1.repositories.tables.conftest import Seed
    from tests.v1.services.findings.test_rebaseline import attest
    from traust_core.v1.models.findings import IdentityMove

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


def test_an_alias_dated_at_the_audits_own_time_is_never_read_as_known(
    context: Context, ref: UUID
) -> None:
    """A is filed by its path (its advisory id isn't kept), B as the kept advisory's exposure.
    A feed then keeps A's id as the advisory's alias, dated the audit's own instant (SQLite's
    clock is millisecond-grained). The recording never read it, so every read binds A to its
    path finding and B to the exposure."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    row_a = _widget("A-1", "package.json", advisory=ALIAS)
    row_b = _widget("B-1", "package.json")
    row_b["dependency"].pop("ecosystem")
    assessment = record(context, report(row_a, row_b), ref, CODE)
    found = _by_algo(context, assessment.id)
    assert set(found) == {"v3", "exposure-v1"}
    with SqlTraustUnitOfWork(context.database) as uow:
        audit_at = uow.assessments.get(assessment.id).created_at
        table = uow.advisories.table
        uow.connection.execute(  # dated the audit's own instant, as a tied clock dates it
            table.insert().values(identifier=ALIAS, alias_of_id=advisory_id, created_at=audit_at)
        )
        uow.commit()
    assert _rows(context, assessment) == [found["v3"], found["exposure-v1"]]
    bound = context.services().assessment.intake_bindings(assessment.id).findings
    assert bound == {"A-1": found["v3"], "B-1": found["exposure-v1"]}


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
    held["dependency"].pop("ecosystem")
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


@pytest.mark.parametrize("ahead", ["link", "move"])
def test_a_clock_behind_the_newest_link_refuses_a_recording_promptly(
    context: Context, ref: UUID, ahead: str
) -> None:
    """A link or a recorded move dated ahead of the database clock (a clock set back since)
    never holds the writer slot or the lock: the recording waits a bounded time, then is
    refused to retry, on SQLite and PostgreSQL alike."""
    import threading
    from datetime import UTC, datetime, timedelta

    from tests.v1.conftest import lift_append_only_guards
    from traust_core.v1.errors import ConflictError

    later = datetime.now(UTC) + timedelta(days=1)
    if ahead == "link":
        advisory_id = _store_advisory(context, ADVISORY)
        with SqlTraustUnitOfWork(context.database) as uow:
            table = uow.advisories.table
            uow.connection.execute(
                table.insert().values(identifier=ALIAS, alias_of_id=advisory_id, created_at=later)
            )
            uow.commit()
    else:
        held = _widget("H-1", "package.json")
        held["dependency"].pop("ecosystem")
        (old,) = _occurrences(context, record(context, report(held), ref, CODE).id)
        web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
        record(context, report(web), ref, CODE)
        _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
        with SqlTraustUnitOfWork(context.database) as uow:
            lift_append_only_guards(uow.connection, "decision")
            table = uow.decisions.table
            uow.connection.execute(
                table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=later)
            )
            uow.commit()
    outcome: list[BaseException | None] = []

    def recording() -> None:
        try:
            record(context, report(_widget("A-1", "src/package.json")), ref, CODE)
            outcome.append(None)
        except BaseException as error:
            outcome.append(error)

    thread = threading.Thread(target=recording, daemon=True)
    thread.start()
    thread.join(10)
    assert not thread.is_alive()
    [refused] = outcome
    assert isinstance(refused, ConflictError) and "clock" in str(refused)


def test_a_link_tied_with_an_older_audit_still_binds_the_exposure_it_admitted(
    context: Context, ref: UUID
) -> None:
    """An audit recorded before recordings waited out a tied clock saw a package link dated its
    own instant, and admitted B as that exposure. Read back, B's row still names it: a tied
    link counts when nothing else binds the row."""
    from tests.v1.conftest import lift_append_only_guards

    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    row_b = _widget("B-1", "package.json")
    row_b["dependency"].pop("ecosystem")
    assessment = record(context, report(row_b), ref, CODE)
    (exposure,) = _by_algo(context, assessment.id).values()
    with SqlTraustUnitOfWork(context.database) as uow:  # dated as a tied clock dated it
        audit_at = uow.assessments.get(assessment.id).created_at
        lift_append_only_guards(uow.connection, "advisory_package")
        table = uow.advisory_packages.table
        uow.connection.execute(
            table.update().where(table.c.advisory_id == advisory_id).values(created_at=audit_at)
        )
        uow.commit()
    assert _rows(context, assessment) == [exposure]
    assert context.services().assessment.intake_bindings(assessment.id).findings == {
        "B-1": exposure
    }


def test_a_report_recorded_while_a_move_is_settling_keeps_its_row(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: while a confirmed move is settling (its move written, not yet committed), a
    later audit reports the finding at the identity it still reads. Settlement and
    recording take one lock, so the audit records after the move and its rows bind on the
    strict door, never naming the finding at an identity it had left."""
    import threading
    from collections.abc import Sequence

    from traust_core.v1.models.findings import FindingCandidate, IntakeResult
    from traust_core.v1.services.findings.intake import FindingIntake

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    wider = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(wider), ref, container)
    item = _review_of(context, old)
    read, go = threading.Event(), threading.Event()
    real = FindingIntake.accept

    def paused(
        self: FindingIntake, assessment_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> IntakeResult:
        if threading.current_thread().name == "settling":  # its moves written, not committed
            read.set()
            go.wait(10)
        return real(self, assessment_id, candidates)

    monkeypatch.setattr(FindingIntake, "accept", paused)
    recorded: list[Assessment] = []
    failures: list[BaseException] = []

    def settling() -> None:
        try:
            _answer(context, item, old, AttestationDecision.CONFIRM)
        except BaseException as error:
            failures.append(error)
            read.set()

    def recording() -> None:
        try:
            read.wait(10)
            again = held | {"title": "reported again while settling"}
            recorded.append(record(context, report(again), ref, container))
        except BaseException as error:
            failures.append(error)

    threads = [
        threading.Thread(target=settling, name="settling"),
        threading.Thread(target=recording, name="recording"),
    ]
    for thread in threads:
        thread.start()
    threads[1].join(2)  # without the lock the audit records while the move is settling
    go.set()
    for thread in threads:
        thread.join(30)
    assert failures == []
    [later] = recorded
    services = context.services()
    services.findings.intake.row_findings(
        later,
        services.assessment.report(later.id),
        strict=True,
        advisories=services.findings._advisories,
    )


def test_a_move_settled_from_another_repositorys_assessment_is_refused(
    context: Context, ref: UUID
) -> None:
    """A move's audit is an assessment of the finding's own repository (owner decision on
    traust-contracts#221): one naming another repository's is refused and records nothing."""
    from tests.v1.repositories.tables.conftest import Seed
    from tests.v1.services.findings.test_rebaseline import attest
    from traust_core.v1.errors import ValidationError
    from traust_core.v1.models.findings import IdentityMove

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
    from tests.v1.conftest import lift_append_only_guards

    if context.database.dialect.name != "sqlite":
        pytest.skip("the tie is SQLite's millisecond clock")
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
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


def test_answering_a_held_move_never_deadlocks_with_a_re_audit_of_its_finding(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: a person answers a held move's review while a re-audit proposes another move
    for the same finding. Both take the link lock before they lock the finding, so one waits
    for the other and neither is aborted."""
    import threading

    from traust_core.v1.models.findings import ReviewItem
    from traust_core.v1.models.identity import Principal
    from traust_core.v1.models.vocabulary import ReviewItemStatus
    from traust_core.v1.services.findings.review import FindingReview

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, container)
    item = _review_of(context, old)
    locked, go = threading.Event(), threading.Event()
    real = FindingReview.resolve

    def paused(
        self: FindingReview,
        review_item_id: UUID,
        statement: RecordDecision,
        principal: Principal,
        *,
        status: ReviewItemStatus = ReviewItemStatus.ACCEPTED,
    ) -> ReviewItem:
        resolved = real(self, review_item_id, statement, principal, status=status)
        if threading.current_thread().name == "answering":  # the finding locked, not committed
            locked.set()
            go.wait(10)
        return resolved

    monkeypatch.setattr(FindingReview, "resolve", paused)
    failures: list[BaseException] = []

    def answering() -> None:
        try:
            _answer(context, item, old, AttestationDecision.CONFIRM)
        except BaseException as error:
            failures.append(error)
            locked.set()

    def recording() -> None:
        try:
            locked.wait(10)
            api = held | {"locations": [{"path": "package.json"}, {"path": "api/package.json"}]}
            record(context, report(api | {"title": "another re-audit"}), ref, container)
        except BaseException as error:
            failures.append(error)

    threads = [
        threading.Thread(target=answering, name="answering"),
        threading.Thread(target=recording, name="recording"),
    ]
    for thread in threads:
        thread.start()
    threads[1].join(2)
    go.set()
    for thread in threads:
        thread.join(30)
    assert failures == []


def test_two_held_audits_proposing_one_identity_both_keep_their_rows(
    context: Context, ref: UUID
) -> None:
    """Two re-audits hold one finding at the same new identity. Confirming moves it once (the
    second step moves nothing), and both audits, admitted after the move, bind it."""
    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
    first = record(context, report(held), ref, container)
    (old,) = _occurrences(context, first.id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    one = record(context, report(web), ref, container)
    two = record(context, report(web | {"title": "the same, re-audited again"}), ref, container)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert len(uow.decisions.list_moves([old])) == 1
    assert _rows(context, first) == _rows(context, one) == _rows(context, two) == [old]


def test_a_tied_alias_never_lets_a_held_row_borrow_its_siblings_finding(
    context: Context, ref: UUID
) -> None:
    """A re-audit holds A (a path row, its advisory id not kept) as a finding's move and admits
    B as the kept advisory's exposure. A feed keeps A's id as the advisory's alias, dated the
    audit's own instant. Read back, the held A binds nothing: a tied link is a fallback, and
    never names a finding another row names by its own identity."""
    container = AssessmentKind.CONTAINER
    row_a = _widget("A-1", "package.json", advisory=ALIAS)
    first = record(context, report(row_a), ref, container)
    (old,) = _occurrences(context, first.id)
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    wider = row_a | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    row_b = _widget("B-1", "tools/package.json") | {"title": "another manifest's widget"}
    again = record(context, report(wider, row_b), ref, container)
    (exposure,) = _occurrences(context, again.id)
    assert exposure != old
    with SqlTraustUnitOfWork(context.database) as uow:
        audit_at = uow.assessments.get(again.id).created_at
        table = uow.advisories.table
        uow.connection.execute(
            table.insert().values(identifier=ALIAS, alias_of_id=advisory_id, created_at=audit_at)
        )
        uow.commit()
    assert _rows(context, again) == [None, exposure]


def test_an_identical_retry_returns_its_receipt_while_the_clock_is_behind_a_link(
    context: Context, ref: UUID
) -> None:
    """A replay of a committed report writes nothing, so it never waits on the clock: with a
    link dated ahead of a clock set back, the identical retry returns the original receipt."""
    from datetime import UTC, datetime, timedelta

    rows = report(_widget("A-1", "src/package.json"))
    first = record(context, rows, ref, CODE)
    advisory_id = _store_advisory(context, ADVISORY)
    with SqlTraustUnitOfWork(context.database) as uow:
        table = uow.advisories.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.insert().values(identifier=ALIAS, alias_of_id=advisory_id, created_at=later)
        )
        uow.commit()
    assert record(context, rows, ref, CODE).id == first.id


def test_a_clock_set_back_past_a_move_after_the_check_refuses_the_recording(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recording checked the clock, then it was set back past a finding's recorded move: the
    finding's occurrence would be dated before the move and read its old identity, so the
    recording is refused, to retry, and stores nothing."""
    from datetime import UTC, datetime, timedelta

    from tests.v1.conftest import lift_append_only_guards
    from traust_core.v1.errors import ConflictError
    from traust_core.v1.services import assessment as recording

    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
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
    monkeypatch.setattr(
        recording, "hold_links", lambda uow, advisories: advisories and advisories.hold()
    )
    again = web | {"title": "reported at its new identity"}
    with pytest.raises(ConflictError, match="clock is behind"):
        record(context, report(again), ref, container)


def test_a_clock_set_back_past_a_link_after_the_check_refuses_the_recording(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recording checked the clock, then it was set back past a link: the audit would be
    dated before a link it read, which a read as of the audit wouldn't see, so the recording
    is refused, to retry, and stores nothing."""
    from datetime import UTC, datetime, timedelta

    from traust_core.v1.errors import ConflictError
    from traust_core.v1.services import assessment as recording

    advisory_id = _store_advisory(context, ADVISORY)
    with SqlTraustUnitOfWork(context.database) as uow:  # the link, ahead of the clock now
        table = uow.advisories.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.insert().values(identifier=ALIAS, alias_of_id=advisory_id, created_at=later)
        )
        uow.commit()
    # the check passed before the clock went back
    monkeypatch.setattr(
        recording, "hold_links", lambda uow, advisories: advisories and advisories.hold()
    )
    with pytest.raises(ConflictError, match="behind an advisory link"):
        record(context, report(_widget("A-1", "package.json", advisory=ALIAS)), ref, CODE)


def test_a_move_dated_before_a_report_that_admitted_its_finding_is_refused(
    context: Context, ref: UUID
) -> None:
    """Settling a confirmed move while the clock is behind a report that already admitted the
    finding (the clock set back since): the move would be dated before that report, which
    would then read the move's destination, so the settlement is refused, to retry."""
    from datetime import UTC, datetime, timedelta

    from tests.v1.conftest import lift_append_only_guards
    from traust_core.v1.errors import ConflictError

    container = AssessmentKind.CONTAINER
    held = _widget("H-1", "package.json")
    held["dependency"].pop("ecosystem")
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


def test_a_feed_write_dated_before_a_recorded_audit_is_refused(context: Context, ref: UUID) -> None:
    """A feed keeping an advisory while the clock is behind a recorded audit (the clock set
    back since): a link it wrote would be dated before that audit, which would read it as
    already kept, so the feed's write is refused, to retry."""
    from datetime import UTC, datetime, timedelta

    from tests.v1.conftest import lift_append_only_guards
    from traust_core.v1.errors import ConflictError
    from traust_core.v1.models.dependencies import AdvisoryRecord

    audit = record(context, report(_widget("A-1", "package.json")), ref, CODE)
    with SqlTraustUnitOfWork(context.database) as uow:  # the audit, ahead of the clock now
        lift_append_only_guards(uow.connection, "assessment")
        table = uow.assessments.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.id == audit.id).values(created_at=later)
        )
        uow.commit()
    exposure = context.services().exposure
    with (
        SqlTraustUnitOfWork(context.database) as uow,
        pytest.raises(ConflictError, match="behind a recorded assessment"),
    ):
        exposure._keep_advisory(uow, AdvisoryRecord(identifier=ADVISORY, source="osv"))


def test_an_unverified_caller_answering_an_unknown_review_is_refused_as_unverified(
    context: Context, ref: UUID
) -> None:
    """An answer from a caller that isn't a verified human is refused before anything reads
    the review it names, so it can't tell a known review from an unknown one."""
    from datetime import UTC, datetime
    from uuid import uuid4

    from traust_core.v1.errors import ForbiddenError
    from traust_core.v1.models.findings import RecordDecision
    from traust_core.v1.models.identity import Principal
    from traust_core.v1.models.vocabulary import ActorKind

    stranger = Principal(identity="someone@example.com", kind=ActorKind.HUMAN, display="someone")
    with pytest.raises(ForbiddenError):
        context.services().attestation.attest(
            uuid4(),
            stranger,
            AttestationDecision.CONFIRM,
            RecordDecision(
                finding_id=uuid4(),
                rationale="probing",
                severity=Severity.HIGH,
                reason="baseline_rewrite",
                occurred_at=datetime(2026, 10, 23, 9, tzinfo=UTC),
            ),
        )


def test_a_report_admitted_in_the_moves_own_instant_never_refuses_the_move(
    context: Context, ref: UUID
) -> None:
    """A report that admitted the finding in the same instant as a move reads the move's
    `from`, the safe side: only one admitted strictly after the move refuses it."""
    from datetime import timedelta
    from uuid import uuid4

    container = AssessmentKind.CONTAINER
    first = record(context, report(_widget("H-1", "package.json")), ref, container)
    (found,) = _occurrences(context, first.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        [occurrence] = uow.occurrences.list_for_assessment(first.id)
        at = occurrence.created_at
        assert at is not None
        assert not uow.occurrences.admitted_after(found, at, uuid4())  # a tie: not after
        assert uow.occurrences.admitted_after(found, at - timedelta(milliseconds=1), uuid4())
        assert not uow.occurrences.admitted_after(found, at - timedelta(milliseconds=1), first.id)


def test_a_claim_dated_before_a_report_that_admitted_its_finding_is_refused(
    context: Context, ref: UUID
) -> None:
    """A distribution's first claim re-keys a legacy finding with a recorded move: while the
    clock is behind a report that already admitted the finding, that report would read the
    claimed key, so the claim is refused, to retry."""
    from datetime import UTC, datetime, timedelta

    from tests.v1.conftest import lift_append_only_guards
    from tests.v1.services.test_assessment_record_packages import _distro
    from traust_core.v1.errors import ConflictError

    _store_advisory(context, "CVE-2099-0101")
    container = AssessmentKind.CONTAINER
    legacy_row = _distro("R-1", "Containerfile")
    first = record(context, report(legacy_row), ref, container)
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


def test_a_feed_row_stored_before_a_recorded_audit_is_refused_after_the_clock_recovers(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The feed compares the times its new rows were stored at, not the clock after: a row
    stored before a recorded audit is refused even when the clock has recovered since."""
    from datetime import UTC, datetime, timedelta

    from tests.v1.conftest import lift_append_only_guards
    from traust_core.v1.errors import ConflictError
    from traust_core.v1.models.dependencies import AdvisoryRecord
    from traust_core.v1.services.artifact_publishing import AssessmentLog

    audit = record(context, report(_widget("A-1", "package.json")), ref, CODE)
    with SqlTraustUnitOfWork(context.database) as uow:  # an audit dated after what's written
        lift_append_only_guards(uow.connection, "assessment")
        table = uow.assessments.table
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            table.update().where(table.c.id == audit.id).values(created_at=later)
        )
        uow.commit()
    monkeypatch.setattr(AssessmentLog, "clock_past_recordings", lambda self: True)  # recovered
    exposure = context.services().exposure
    with (
        SqlTraustUnitOfWork(context.database) as uow,
        pytest.raises(ConflictError, match="behind a recorded assessment"),
    ):
        exposure._keep_advisory(uow, AdvisoryRecord(identifier=ADVISORY, source="osv"))


def test_a_path_finding_moved_through_an_exposure_to_another_path_keeps_its_own_link(
    context: Context, ref: UUID
) -> None:
    """A path finding carries a probable advisory link (provenance). Two re-audits hold its
    moves: to a kept advisory's exposure, then to a path identity at a second manifest (an
    advisory not kept). Confirming ends it on that path identity, linked as it was on its path
    before, never left unlinked by the exposure step."""
    container = AssessmentKind.CONTAINER
    row = _widget("H-1", "package.json")
    row["dependency"].pop("ecosystem")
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
