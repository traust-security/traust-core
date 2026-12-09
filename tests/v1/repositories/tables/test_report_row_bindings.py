import pytest

from traust_core.v1.errors import ConflictError
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

from .conftest import Seed, same_rows


def test_a_reports_rows_read_in_row_order_and_a_held_row_binds_once(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    report, other = seed.artifact(kind="report"), seed.artifact(kind="vuln-findings")
    finding = seed.finding()
    review = seed.review_item(finding, reason="rebaseline_mapping")
    second = seed.report_row_binding(report, ordinal=1, finding_id=finding.id)
    first = seed.report_row_binding(report, ordinal=0, review_item_id=review.id)
    seed.report_row_binding(other, ordinal=0)

    rows = uow.report_row_bindings.list_for_artifacts([report.id])
    assert [(r.ordinal, r.finding_id, r.review_item_id) for r in rows] == [
        (0, None, review.id),
        (1, finding.id, None),
    ]
    assert same_rows(uow.report_row_bindings.list_held(review.id), [first])

    bound = uow.report_row_bindings.bind(first, finding.id)
    assert bound.finding_id == finding.id
    assert uow.report_row_bindings.list_held(review.id) == []
    with pytest.raises(ConflictError):  # bound once: never rebound
        uow.report_row_bindings.bind(first, second.finding_id)  # type: ignore[arg-type]
    other_finding = seed.finding()
    with pytest.raises(ConflictError):  # one binding per row
        seed.report_row_binding(report, ordinal=1, finding_id=other_finding.id)


def test_only_a_findings_documents_rows_are_recorded(seed: Seed) -> None:
    facts, finding = seed.artifact(kind="code-facts"), seed.finding()
    with pytest.raises(ConflictError):
        seed.report_row_binding(facts, ordinal=0, finding_id=finding.id)


def test_an_identical_retry_returns_the_recorded_row(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    """The store records nothing for an identical row (a racing writer recorded it first):
    adding it again answers with the recorded row, admitted or held."""
    report, finding = seed.artifact(kind="report"), seed.finding()
    review = seed.review_item(finding, reason="rebaseline_mapping")
    admitted = seed.report_row_binding(report, ordinal=0, finding_id=finding.id)
    held = seed.report_row_binding(report, ordinal=1, review_item_id=review.id)
    again = seed.new_report_row_binding(report, ordinal=0, finding_id=finding.id)
    assert uow.report_row_bindings.add(again).id == admitted.id
    again = seed.new_report_row_binding(report, ordinal=1, review_item_id=review.id)
    assert uow.report_row_bindings.add(again).id == held.id
