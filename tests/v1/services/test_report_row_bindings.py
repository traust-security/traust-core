"""Each report row keeps the finding intake admitted it as (D31), computed from the stored
report and never from today's feed: the child its stated dependency names as the store held it
at the audit, else its `v3` base. A replay is told apart before any feed is read."""

from __future__ import annotations

import threading
from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
import sqlalchemy as sa

from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import (
    _link_packages,
    _store_advisory,
    finding,
    report,
)
from tests.v1.services.test_assessment_record_packages import ADVISORY, _widget
from tests.v1.services.test_identity_moves import (
    _answer,
    _clock,
    _occurrences,
    _review_of,
    _rows,
)
from traust_core.v1.context import Context
from traust_core.v1.models.assessment import Assessment, AssessmentKind
from traust_core.v1.models.attestation import AttestationDecision
from traust_core.v1.models.dependencies import Advisory, AdvisoryRecord
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

engine, context, ref = recording.engine, recording.context, recording.ref

ALIAS = "GHSA-2099-wdgt-0101"
GHSA = "GHSA-2099-aaaa-0001"
CVE = "CVE-2099-0002"
CODE = AssessmentKind.SECURE_CODE_CANONICAL
CONTAINER = AssessmentKind.CONTAINER


def _by_algo(context: Any, assessment_id: UUID) -> dict[str, UUID]:
    with SqlTraustUnitOfWork(context.database) as uow:
        return {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(assessment_id)
        }


def _alias(context: Any, alias: str, of: UUID) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        uow.advisories.get_or_add(Advisory(identifier=alias, alias_of_id=of))
        uow.commit()


def _held_beside(
    context: Context, ref: UUID, *rows: dict[str, Any]
) -> tuple[Assessment, UUID, UUID]:
    """A secure-code re-audit of `rows` beside a code row held for its rebaseline review (filed
    at one path, re-audited at a second too): the re-audit, the held finding and its review."""
    code = finding("C-1", "src/app.py")
    first = record(context, report(code, kind=CODE), ref, CODE)
    (old,) = _occurrences(context, first.id)
    moved = code | {"locations": [*code["locations"], {"path": "src/worker.py"}]}
    again = record(context, report(*rows, moved, kind=CODE), ref, CODE)
    assert old not in _occurrences(context, again.id)
    return again, old, _review_of(context, old)


def _every_read(context: Context, again: Assessment, rows: list[UUID | None]) -> None:
    """The rows bound the same by every production read: `row_findings`, the strict intake
    bindings door, each finding's page row and prepared triage items."""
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
    row_a = _widget("A-1", "package.json", advisory=ALIAS)
    row_b = _widget("B-1", "package.json")
    row_b["dependency"].pop("ecosystem")
    assessment = record(context, report(row_a, row_b, kind=CODE), ref, CODE)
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


def test_a_feed_writing_an_alias_while_a_report_records_never_swaps_its_rows(
    context: Context, ref: UUID
) -> None:
    """PostgreSQL: a feed keeps the advisory with A's stated id as its alias while a report of
    A and B is recorded. The feed and the recording take one lock, so the recording reads the
    alias the feed committed, never a link invisible to it yet dated before its audit: A and B
    are the one exposure on every read, and the strict door covers what was admitted."""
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
            with exposure._feed_write() as uow:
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
            recorded.append(record(context, report(row_a, row_b, kind=CODE), ref, CODE))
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
    assessment = record(context, report(row_a, row_b, kind=CODE), ref, CODE)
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


@pytest.mark.parametrize("kind", [CONTAINER, CODE], ids=["container", "code"])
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
    first = record(context, report(row, kind=kind), ref, kind)
    (finding_id,) = before = _occurrences(context, first.id)
    assert _rows(context, first) == [finding_id]
    _link_packages(context, advisory_id, ("pypi", "example-widget"))

    again = record(context, report(row, kind=kind), ref, kind)
    assert again.id == first.id
    assert _occurrences(context, first.id) == before
    assert _rows(context, first) == [finding_id]
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.review_items.list_for_finding(finding_id) == []


def test_an_identical_retry_returns_its_receipt_while_the_clock_is_behind_a_link(
    context: Context, ref: UUID
) -> None:
    """A replay of a committed report writes nothing, so it never waits on the clock: with a
    link dated ahead of a clock set back, the identical retry returns the original receipt."""
    rows = report(_widget("A-1", "src/package.json"), kind=CODE)
    first = record(context, rows, ref, CODE)
    advisory_id = _store_advisory(context, ADVISORY)
    with SqlTraustUnitOfWork(context.database) as uow:
        table = uow.advisories.table
        later = _clock(uow) + timedelta(days=1)  # ahead of the database clock: one set back
        uow.connection.execute(
            table.insert().values(identifier=ALIAS, alias_of_id=advisory_id, created_at=later)
        )
        uow.commit()
    assert record(context, rows, ref, CODE).id == first.id


def test_a_replayed_report_admits_nothing_again_after_a_feed_names_a_path_rows_package(
    context: Any, ref: UUID
) -> None:
    """A container report files P by its path; the feed then names P's package, so today P
    would resolve to E's exposure. Replaying the identical report adds no occurrence, files no
    finding, and its rows bind as they did."""
    advisory_id = _store_advisory(context, ADVISORY)
    path_row = _widget("P-1", "package.json")
    path_row["dependency"].pop("ecosystem")
    rows = [path_row, _widget("E-1", "tools/package.json")]
    first = record(context, report(*rows), ref, CONTAINER)
    before = _occurrences(context, first.id)
    bound = _rows(context, first)
    _link_packages(context, advisory_id, ("npm", "example-widget"))

    again = record(context, report(*rows), ref, CONTAINER)
    assert again.id == first.id
    assert _occurrences(context, first.id) == before
    assert _rows(context, first) == bound and len(set(bound)) == 2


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
    assessment = record(context, report(*rows, kind=CODE), ref, CODE)
    found = _by_algo(context, assessment.id)
    expected = [found["v3"], found["exposure-v1"], found["exposure-v1"]]
    assert _rows(context, assessment) == expected
    with SqlTraustUnitOfWork(context.database) as uow:
        advisory = uow.advisories.find_by_identifier(ADVISORY)
        assert advisory is not None and advisory.id is not None
        before = len(uow.findings.list_for_repository(uow.findings.get(found["v3"]).repository_id))
    _link_packages(context, advisory.id, ("npm", "example-widget"))

    again = record(context, report(*rows, kind=CODE), ref, CODE)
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


def test_validation_binds_a_stamped_audit_row_whose_finding_moved_through_its_row_binding(
    context: Context, ref: UUID
) -> None:
    """Decision I: a stamped audit row's finding was moved by a settled rebaseline since, so
    its stamp is the finding's recorded `from`, not its identity today. Validation citing that
    row binds through Core's row binding (the first report's row names the moved finding),
    never by comparing the stamp with the finding's current fingerprint; a row naming another
    finding is still refused."""
    from tests.v1.rest.validation.test_audit_source_bindings import validation
    from tests.v1.services.test_validation import PROVENANCE
    from traust_core.v1.errors import ValidationError
    from traust_core.v1.models.findings import FindingCandidate
    from traust_core.v1.models.validation import (
        ValidationFindingBinding,
        ValidationRecordInput,
        ValidationSourceBinding,
    )

    services = context.services()
    repository_id = services.portfolio.inventory.get_ref(ref).repository_id
    code, other = finding("C-1", "src/app.py"), finding("D-1", "src/db.py", cwes=["CWE-89"])
    (stamp,) = services.findings.intake.stamps(
        FindingCandidate.of_report(report(code, kind=CODE).findings, repository_id)[0]
    )
    stamped = code | {"fingerprint": stamp.value, "fingerprint_algo": stamp.algo}
    first = record(context, report(stamped, other, kind=CODE), ref, CODE)
    found = {f: services.findings.intake.get(f) for f in _occurrences(context, first.id)}
    old = next(f for f, saved in found.items() if saved.fingerprint == stamp.value)
    sibling = next(f for f in found if f != old)
    moved = code | {"locations": [*code["locations"], {"path": "src/worker.py"}]}
    record(context, report(moved, kind=CODE), ref, CODE)
    _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    assert services.findings.intake.get(old).fingerprint != stamp.value  # it moved

    (artifact,) = (a for a in services.assessment.list_artifacts(first.id) if a.kind == "report")
    doc = validation(artifact.digest, "C-1")

    def cited(finding_id: UUID) -> ValidationRecordInput:
        return ValidationRecordInput(
            sources=(
                ValidationSourceBinding(
                    source_report=doc.source_reports[0].path,
                    assessment_id=first.id,
                    artifact_id=artifact.id,
                    findings=(ValidationFindingBinding(source_id="C-1", finding_id=finding_id),),
                ),
            )
        )

    (outcome,) = services.validation.record(doc, PROVENANCE, cited(old)).findings
    assert outcome.finding_id == old
    with pytest.raises(ValidationError, match="not the finding core bound"):
        services.validation.record(doc, PROVENANCE, cited(sibling))
