"""Each report row keeps the finding intake admitted it as (contracts 0011): reads of a
retained report take a row's finding from what was recorded, never from advisory links a
later feed changed, and a row held for its rebaseline review binds nothing until settled."""

from __future__ import annotations

from typing import Any
from uuid import UUID

import pytest

from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_reaudit_moves import PERSON
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import (
    _link_packages,
    _store_advisory,
    report,
)
from tests.v1.services.test_assessment_record_packages import ADVISORY, _widget
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.attestation import AttestationDecision
from traust_core.v1.models.dependencies import Advisory
from traust_core.v1.models.findings import RecordDecision
from traust_core.v1.models.vocabulary import Severity
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

engine, context, ref = recording.engine, recording.context, recording.ref

ALIAS = "GHSA-2099-wdgt-0101"
CODE = AssessmentKind.SECURE_CODE_CANONICAL


def _by_algo(context: Any, assessment_id: UUID) -> dict[str, UUID]:
    with SqlTraustUnitOfWork(context.database) as uow:
        return {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(assessment_id)
        }


def _rows(context: Any, assessment: Any) -> list[UUID | None]:
    """The rows as every production read binds them (its report artifact's recorded rows)."""
    services = context.services()
    artifact, doc = services.assessment._reports.report_of(assessment.id)
    return services.findings.intake.row_findings(
        assessment, doc, artifact_id=artifact.id, advisories=services.findings._advisories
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


def _forget_rows(context: Any, assessment_id: UUID) -> None:
    """The assessment's report as one recorded before contracts 0011: no recorded rows. The
    store never deletes a row, so this test lifts the guard on its throwaway database."""
    with SqlTraustUnitOfWork(context.database) as uow:
        [artifact] = uow.artifacts.list_for_assessment(assessment_id)
        table = uow.report_row_bindings.table
        name = "report_row_binding_reject_delete"
        if context.database.dialect.name == "sqlite":
            uow.connection.exec_driver_sql(f"DROP TRIGGER {name}")
        else:
            uow.connection.exec_driver_sql(
                f"ALTER TABLE traust.report_row_binding DISABLE TRIGGER {name}"
            )
        uow.connection.execute(table.delete().where(table.c.artifact_id == artifact.id))
        uow.commit()


def _occurrences(context: Any, assessment_id: UUID) -> set[UUID]:
    with SqlTraustUnitOfWork(context.database) as uow:
        return {o.finding_id for o in uow.occurrences.list_for_assessment(assessment_id)}


def test_a_replayed_report_recorded_before_its_rows_admits_nothing_again(
    context: Any, ref: UUID
) -> None:
    """A container report recorded before contracts 0011 files P by its path; the feed then
    names P's package, so today P would resolve to E's exposure. Replaying the identical report
    adds no occurrence, records no rows and files no finding."""
    container = AssessmentKind.CONTAINER
    advisory_id = _store_advisory(context, ADVISORY)
    path_row = _widget("P-1", "package.json")
    path_row["dependency"].pop("ecosystem")
    rows = [path_row, _widget("E-1", "tools/package.json")]
    first = record(context, report(*rows), ref, container)
    before = _occurrences(context, first.id)
    _forget_rows(context, first.id)
    _link_packages(context, advisory_id, ("npm", "example-widget"))

    again = record(context, report(*rows), ref, container)
    assert again.id == first.id
    assert _occurrences(context, first.id) == before
    with SqlTraustUnitOfWork(context.database) as uow:
        [artifact] = uow.artifacts.list_for_assessment(first.id)
        assert uow.report_row_bindings.list_for_artifacts([artifact.id]) == []


def test_a_replayed_audit_recorded_before_its_rows_holds_nothing_again(
    context: Any, ref: UUID
) -> None:
    """A secure-code report recorded before contracts 0011 names an advisory core didn't keep,
    so its row is filed by its path. Once the advisory is ingested, replaying the identical
    report requests no review and adds nothing; the strict door still binds the row."""
    row = _widget("U-1", "package.json")
    row["dependency"]["advisory"] = "CVE-2099-0999"
    first = record(context, report(row), ref, CODE)
    (finding_id,) = before = _occurrences(context, first.id)
    _forget_rows(context, first.id)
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


def _bindings(context: Any, assessment_id: UUID) -> list[tuple[int, UUID | None, UUID | None]]:
    with SqlTraustUnitOfWork(context.database) as uow:
        [artifact] = uow.artifacts.list_for_assessment(assessment_id)
        rows = uow.report_row_bindings.list_for_artifacts([artifact.id])
    return sorted((r.ordinal, r.finding_id, r.review_item_id) for r in rows)


@pytest.mark.parametrize("recorded_rows", [True, False], ids=["rows", "before-0011"])
def test_an_exact_retry_is_never_refused_by_a_feed_change(
    context: Any, ref: UUID, recorded_rows: bool
) -> None:
    """R states an npm purl and no ecosystem, so it is filed as the advisory's npm exposure.
    The feed then names the module in PyPI only, which today's intake would refuse for R's
    purl. Recording the identical report again returns the same assessment, with its rows
    and occurrences unchanged and no review, whether its rows were recorded or not."""
    container = AssessmentKind.CONTAINER
    advisory_id = _store_advisory(context, ADVISORY)
    row = _widget("R-1", "package.json", purl="pkg:npm/example-widget@1.0.0")
    row["dependency"].pop("ecosystem")
    first = record(context, report(row), ref, container)
    (finding_id,) = before = _occurrences(context, first.id)
    if not recorded_rows:
        _forget_rows(context, first.id)
    rows = _bindings(context, first.id)
    _link_packages(context, advisory_id, ("pypi", "example-widget"))

    again = record(context, report(row), ref, container)
    assert again.id == first.id
    assert _occurrences(context, first.id) == before
    assert _bindings(context, first.id) == rows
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
        assert found.purl == "pkg:npm/example-widget"
