"""3a · Assessment repositories: latest-of-kind, artifacts, occurrences and locations."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa

from tests.v1.conftest import lift_append_only_guards
from tests.v1.repositories.tables.conftest import (
    T0,
    Seed,
    apart,
    contended,
    repository_for,
    same_rows,
)
from traust_core.v1.errors import NotFoundError, RepositoryError, ValidationError
from traust_core.v1.models.assessment import AssessmentImpact
from traust_core.v1.models.common import RecordBudget
from traust_core.v1.models.vocabulary import ImpactClassification
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.tables import batches
from traust_core.v1.services.artifact_publishing import AssessmentLog


def test_latest_assessment_per_ref_and_kind(seed: Seed) -> None:
    u = seed.uow
    ref = seed.repository_ref()
    assert u.assessments.latest(ref.id, "audit") is None
    old = seed.assessment(ref, occurred_at=T0)
    new = seed.assessment(ref, occurred_at=T0 + timedelta(days=7))
    seed.assessment(ref, kind="threat_model", occurred_at=T0 + timedelta(days=30))
    seed.assessment(occurred_at=T0 + timedelta(days=60))  # another ref
    assert u.assessments.latest(ref.id, "audit") == new
    assert u.assessments.list_for_ref(ref.id)[:2] == [old, new]  # by occurred_at


def test_latest_is_by_occurred_at_not_insert_order(seed: Seed) -> None:
    ref = seed.repository_ref()
    newer = seed.assessment(ref, occurred_at=T0 + timedelta(days=1))
    seed.assessment(ref, occurred_at=T0)  # imported later, examined earlier
    assert seed.uow.assessments.latest(ref.id, "audit") == newer


def test_latest_at_a_cutoff_is_inclusive_and_keeps_kind_status_and_ref_scope(seed: Seed) -> None:
    ref = seed.repository_ref()
    old = seed.assessment(ref, occurred_at=T0)
    at = T0 + timedelta(days=1)
    tied = [seed.assessment(ref, occurred_at=at) for _ in range(2)]
    seed.assessment(ref, occurred_at=at + timedelta(days=1))
    seed.assessment(ref, kind="threat_model", occurred_at=at)
    seed.assessment(ref, status="degraded", occurred_at=at)
    seed.assessment(seed.repository_ref(), occurred_at=at)
    repo = seed.uow.assessments
    assert repo.latest(ref.id, "audit", "completed", as_of=T0 - timedelta(seconds=1)) is None
    assert repo.latest(ref.id, "audit", "completed", as_of=T0) == old
    assert repo.latest(ref.id, "audit", "completed", as_of=at) == max(
        tied, key=lambda row: (row.created_at, row.id)
    )


def test_latest_of_a_kind_and_status_across_refs(seed: Seed) -> None:
    u = seed.uow
    a, b, other = seed.repository_ref(), seed.repository_ref(), seed.repository_ref()
    assert u.assessments.latest_for_refs([], "audit", "completed") is None
    seed.assessment(a, occurred_at=T0)
    newest = seed.assessment(b, occurred_at=T0 + timedelta(days=7))
    seed.assessment(a, status="degraded", occurred_at=T0 + timedelta(days=8))
    seed.assessment(a, kind="threat_model", occurred_at=T0 + timedelta(days=9))
    seed.assessment(other, occurred_at=T0 + timedelta(days=10))
    assert u.assessments.latest_for_refs([a.id, b.id], "audit", "completed") == newest
    assert u.assessments.latest_for_refs([other.id], "triage", "completed") is None


def test_latest_across_refs_matches_any_requested_kind_and_status(seed: Seed) -> None:
    repo = seed.uow.assessments
    first, second, other = (seed.repository_ref() for _ in range(3))
    scope = [first.id, second.id]
    kinds, statuses = ["audit", "audit-legacy"], ["completed", "degraded"]
    assert repo.latest_for_refs(scope, kinds, statuses) is None
    seed.assessment(first, kind="audit", occurred_at=T0)
    newest = seed.assessment(
        second, kind="audit-legacy", status="degraded", occurred_at=T0 + timedelta(days=1)
    )
    for status in ("pending", "failed", "future-status"):
        seed.assessment(first, status=status, occurred_at=T0 + timedelta(days=2))
    seed.assessment(first, kind="threat_model", occurred_at=T0 + timedelta(days=3))
    seed.assessment(other, occurred_at=T0 + timedelta(days=4))
    assert repo.latest_for_refs(scope, kinds, statuses) == newest
    assert repo.latest_for_refs([], kinds, statuses) is None
    assert repo.latest_for_refs(scope, [], statuses) is None
    assert repo.latest_for_refs(scope, kinds, []) is None


def test_latest_across_refs_breaks_time_ties_by_created_at_then_id(seed: Seed) -> None:
    ref = seed.repository_ref()
    assert ref.id is not None
    recorded_at(seed, ref.id, T0 + timedelta(seconds=1), count=3)
    recorded_at(seed, ref.id, T0, count=3)
    rows = seed.uow.assessments.list_for_ref(ref.id)
    expected = max(rows, key=lambda row: (row.created_at, row.id))
    assert (
        seed.uow.assessments.latest_for_refs(
            [ref.id], ["audit", "audit-legacy"], ["completed", "degraded"]
        )
        == expected
    )


def test_latest_repository_assessment_keeps_scope_aliases_status_and_time_ties(seed: Seed) -> None:
    repository = seed.repository()
    first = seed.repository_ref(repository, sha="a" * 40)
    second = seed.repository_ref(repository, sha="b" * 40)
    read = seed.uow.assessment_reads.latest_for_repository
    kinds, statuses = ("audit", "audit-legacy"), ("completed", "degraded")
    assert read(repository.id, kinds, statuses) is None
    seed.assessment(first, occurred_at=T0)
    tied = [
        seed.assessment(ref, kind=kind, status=status, occurred_at=T0 + timedelta(days=1))
        for ref, kind, status in (
            (first, "audit", "completed"),
            (second, "audit-legacy", "degraded"),
        )
    ]
    for status in ("pending", "failed", "future-status"):
        seed.assessment(first, status=status, occurred_at=T0 + timedelta(days=2))
    seed.assessment(first, kind="other", occurred_at=T0 + timedelta(days=3))
    seed.assessment(occurred_at=T0 + timedelta(days=4))
    assert read(repository.id, kinds, statuses) == max(
        tied, key=lambda row: (row.occurred_at, row.created_at, row.id)
    )
    assert read(uuid4(), kinds, statuses) is None
    assert read(repository.id, (), statuses) is None
    assert read(repository.id, kinds, ()) is None


def test_latest_repository_read_does_not_bind_reference_ids(seed: Seed) -> None:
    repository = seed.repository()
    for index in range(1100):
        ref = seed.repository_ref(repository, sha=f"{index:040x}")
    newest = seed.assessment(ref)
    connection = seed.uow.connection
    driver = connection.connection.driver_connection
    previous = None
    if connection.dialect.name == "sqlite":
        previous = driver.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 64)
    try:
        assert (
            seed.uow.assessment_reads.latest_for_repository(
                repository.id, ("audit",), ("completed",)
            )
            == newest
        )
    finally:
        if previous is not None:
            driver.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, previous)


def test_latest_per_ref_of_kinds_and_status(seed: Seed) -> None:
    u = seed.uow
    a, b, quiet = seed.repository_ref(), seed.repository_ref(), seed.repository_ref()
    assert u.assessments.latest_per_ref([], ["audit"], "completed") == []
    seed.assessment(a, occurred_at=T0)
    newest_a = seed.assessment(a, kind="audit-legacy", occurred_at=T0 + timedelta(days=2))
    seed.assessment(a, status="degraded", occurred_at=T0 + timedelta(days=3))
    seed.assessment(a, kind="threat_model", occurred_at=T0 + timedelta(days=4))
    tied = [seed.assessment(b, occurred_at=T0) for _ in range(2)]
    seed.assessment(quiet, kind="threat_model")
    found = u.assessments.latest_per_ref(
        [a.id, b.id, quiet.id, a.id, uuid4()], ["audit", "audit-legacy"], "completed"
    )
    assert same_rows(found, [newest_a, max(tied, key=lambda x: (x.created_at, x.id))])


def test_latest_per_ref_reads_past_one_batch(seed: Seed) -> None:
    refs = [seed.repository_ref() for _ in range(501)]
    latest = [seed.assessment(ref, occurred_at=T0) for ref in refs]
    found = seed.uow.assessments.latest_per_ref([r.id for r in refs], ["audit"], "completed")
    assert same_rows(found, latest)


def test_latest_per_ref_and_kind_keeps_each_kinds_newest(seed: Seed) -> None:
    u = seed.uow
    a, b, quiet = seed.repository_ref(), seed.repository_ref(), seed.repository_ref()
    assert u.assessments.latest_per_ref_and_kind([]) == []
    seed.assessment(a, occurred_at=T0)
    newest_completed = seed.assessment(a, occurred_at=T0 + timedelta(days=2))
    degraded = seed.assessment(a, occurred_at=T0 + timedelta(days=3), status="degraded")
    newest_threat = seed.assessment(a, kind="threat_model", occurred_at=T0 + timedelta(days=4))
    tied = [seed.assessment(b, occurred_at=T0) for _ in range(2)]
    quiet_threat = seed.assessment(quiet, kind="threat_model")
    found = u.assessments.latest_per_ref_and_kind([a.id, b.id, quiet.id, a.id, uuid4()])
    assert same_rows(
        found,
        [
            degraded,
            newest_threat,
            max(tied, key=lambda x: (x.created_at, x.id)),
            quiet_threat,
        ],
    )
    scoped = u.assessments.latest_per_ref_and_kind(
        [a.id, b.id, quiet.id], ["audit"], "completed", until=T0 + timedelta(days=2)
    )
    assert same_rows(scoped, [newest_completed, max(tied, key=lambda x: (x.created_at, x.id))])


def test_counts_for_refs_count_each_ref_and_kind_under_the_filters(seed: Seed) -> None:
    u = seed.uow
    a, b = seed.repository_ref(), seed.repository_ref()
    assert u.assessments.counts_for_refs([]) == []
    seed.assessment(a, occurred_at=T0)
    seed.assessment(a, occurred_at=T0 + timedelta(days=1))
    seed.assessment(a, kind="threat_model", occurred_at=T0 + timedelta(days=2))
    seed.assessment(a, occurred_at=T0 + timedelta(days=3), status="degraded")
    seed.assessment(b, occurred_at=T0 + timedelta(days=4))
    assert sorted(u.assessments.counts_for_refs([a.id, b.id, a.id, uuid4()])) == sorted(
        [(a.id, "audit", 3), (a.id, "threat_model", 1), (b.id, "audit", 1)]
    )
    assert sorted(
        u.assessments.counts_for_refs([a.id, b.id], until=T0 + timedelta(days=2))
    ) == sorted([(a.id, "audit", 2), (a.id, "threat_model", 1)])
    assert sorted(u.assessments.counts_for_refs([a.id, b.id], ["audit"], "degraded")) == [
        (a.id, "audit", 1)
    ]


def test_assessments_produced_by_a_run_order(seed: Seed) -> None:
    order = seed.run_order()
    produced = seed.assessment(run_order_id=order.id)
    seed.assessment()
    assert seed.uow.assessments.list_for_run_order(order.id) == [produced]


def test_assessments_by_ids_in_one_read(seed: Seed) -> None:
    ref = seed.repository_ref()
    first, second, _ = (seed.assessment(ref) for _ in range(3))
    assert same_rows(
        seed.uow.assessments.list_by_ids({first.id, second.id, uuid4()}), [first, second]
    )
    assert seed.uow.assessments.list_by_ids(set()) == []


def test_search_filters_by_ref_kind_and_status(seed: Seed) -> None:
    ref, other = seed.repository_ref(), seed.repository_ref()
    match = seed.assessment(ref, kind="secure-code", status="completed")
    seed.assessment(ref, kind="threat-model", status="completed")
    seed.assessment(ref, kind="secure-code", status="degraded")
    seed.assessment(other, kind="secure-code", status="completed")
    u = seed.uow
    found = u.assessments.search(
        repository_ref_id=ref.id, kind="secure-code", status="completed", limit=10
    )
    assert found == [match]


def test_assessor_version_filters_before_paging_and_bounded_ref_reads(seed: Seed) -> None:
    first_ref, second_ref = seed.repository_ref(), seed.repository_ref()
    early = seed.assessment(first_ref, assessor_version="selected", occurred_at=T0)
    late = seed.assessment(
        second_ref, assessor_version="selected", occurred_at=T0 + timedelta(days=1)
    )
    for index in range(10):
        seed.assessment(
            first_ref, assessor_version="unrelated", occurred_at=T0 + timedelta(days=2 + index)
        )
    first = seed.uow.assessments.search(kind="audit", assessor_version="selected", limit=1)
    assert first == [late]
    assert seed.uow.assessments.search(
        kind="audit", assessor_version="selected", limit=1, after=(late.occurred_at, late.id)
    ) == [early]
    log = AssessmentLog(seed.uow)
    assert log.list_of(
        "audit", assessor_version="selected", read_budget=RecordBudget(2, "selected audits")
    ) == [late, early]
    refs = [first_ref.id, second_ref.id]
    assert log.list_of(
        "audit", refs, assessor_version="selected", read_budget=RecordBudget(2, "selected audits")
    ) == [early, late]
    with pytest.raises(ValidationError):
        log.list_of(
            "audit",
            refs,
            assessor_version="selected",
            read_budget=RecordBudget(1, "selected audits"),
        )


def test_an_impact_assessments_facts_read_by_advisory_and_by_assessment(seed: Seed) -> None:
    """`assessment_impact`: one row per impact assessment, read per advisory (the summary and
    the advisory answer) and per assessment (the dues gate)."""
    ref = seed.repository_ref()
    wanted, other = seed.advisory(), seed.advisory()
    package = seed.package()
    rows = {}
    for advisory in (wanted, other, wanted):
        assessment = seed.assessment(ref, kind="impact")
        assert assessment.id is not None and advisory.id is not None and package.id is not None
        rows[assessment.id] = seed.uow.assessment_impacts.add(
            AssessmentImpact(
                assessment_id=assessment.id,
                advisory_id=advisory.id,
                package_id=package.id,
                version=None,
                classification=ImpactClassification.NOT_OBSERVED,
            )
        )
    facts = seed.uow.assessment_impacts
    assert wanted.id is not None
    assert {f.assessment_id for f in facts.list_for_advisory(wanted.id)} == {
        a for a, row in rows.items() if row.advisory_id == wanted.id
    }
    first = next(iter(rows))
    assert facts.list_for_assessments([first]) == [rows[first]]
    assert facts.list_for_assessments([]) == []


def test_search_is_newest_first_and_keyset_continues(seed: Seed) -> None:
    ref = seed.repository_ref()
    oldest = seed.assessment(ref, occurred_at=T0)
    middle = seed.assessment(ref, occurred_at=T0 + timedelta(days=1))
    newest = seed.assessment(ref, occurred_at=T0 + timedelta(days=2))
    u = seed.uow
    first_page = u.assessments.search(repository_ref_id=ref.id, limit=2)
    assert first_page == [newest, middle]
    last = first_page[-1]
    second_page = u.assessments.search(
        repository_ref_id=ref.id, limit=2, after=(last.occurred_at, last.id)
    )
    assert second_page == [oldest]


def test_search_breaks_ties_on_occurred_at_by_id_with_no_duplicates_or_gaps(seed: Seed) -> None:
    ref = seed.repository_ref()
    tied = {seed.assessment(ref, occurred_at=T0).id for _ in range(3)}
    u = seed.uow
    first_page = u.assessments.search(repository_ref_id=ref.id, limit=2)
    assert len(first_page) == 2
    last = first_page[-1]
    second_page = u.assessments.search(
        repository_ref_id=ref.id, limit=2, after=(last.occurred_at, last.id)
    )
    assert len(second_page) == 1
    assert {a.id for a in (*first_page, *second_page)} == tied


def test_a_whole_scopes_ref_set_searches_one_page_per_bind_batch(
    seed: Seed, engine: sa.Engine
) -> None:
    # A 10k-repository scope carries 240k refs at the perf rig, past Postgres's 65535
    # bind parameters: the page rides one query per bind batch, merged back into one page.
    repository = seed.repository()
    refs = [seed.repository_ref(repository, name=f"b{n}") for n in range(510)]
    oldest = seed.assessment(refs[0], occurred_at=T0)
    middle = seed.assessment(refs[1], occurred_at=T0 + timedelta(days=1))
    newest = seed.assessment(refs[-1], occurred_at=T0 + timedelta(days=2))
    ids = [r.id for r in refs if r.id is not None]
    assert len(list(batches(ids))) >= 2  # more refs than one bind batch
    issued: list[str] = []

    def record(*args: Any) -> None:
        issued.append(args[2])

    sa.event.listen(engine, "before_cursor_execute", record)
    try:
        u = seed.uow
        assert u.assessments.search(repository_ref_ids=[], limit=5) == []
        first = u.assessments.search(repository_ref_ids=ids, limit=2)
        rest = u.assessments.search(
            repository_ref_ids=ids, limit=2, after=(first[-1].occurred_at, first[-1].id)
        )
    finally:
        sa.event.remove(engine, "before_cursor_execute", record)
    assert first == [newest, middle]
    assert rest == [oldest]
    assert len(issued) == 2 * len(list(batches(ids)))


def test_list_for_refs_reads_a_whole_scopes_refs_one_batch_at_a_time(
    seed: Seed, engine: sa.Engine
) -> None:
    repository = seed.repository()
    refs = [seed.repository_ref(repository, name=f"b{n}") for n in range(510)]
    early = seed.assessment(refs[0], occurred_at=T0)
    late = seed.assessment(refs[-1], occurred_at=T0 + timedelta(days=1))
    ids = [r.id for r in refs if r.id is not None]
    issued: list[str] = []

    def record(*args: Any) -> None:
        issued.append(args[2])

    sa.event.listen(engine, "before_cursor_execute", record)
    try:
        found = seed.uow.assessments.list_for_refs(ids)
    finally:
        sa.event.remove(engine, "before_cursor_execute", record)
    assert found == [early, late]  # occurred_at order holds across the batches
    assert len(issued) == len(list(batches(ids)))
    assert seed.uow.assessments.list_for_refs(ids, until=T0) == [early]


def test_artifacts_of_an_assessment_and_imported_ones(seed: Seed) -> None:
    u = seed.uow
    a = seed.assessment()
    report = seed.artifact(a, digest="sha256:report")
    sarif = seed.artifact(a, digest="sha256:sarif", kind="sarif")
    imported = seed.artifact(assessment_id=None, digest="sha256:report")
    assert same_rows(u.artifacts.list_for_assessment(a.id), [report, sarif])
    assert u.artifacts.find(a.id, "sha256:report") == report
    assert u.artifacts.find(None, "sha256:report") == imported
    assert u.artifacts.find(None, "sha256:sarif") is None


def test_occurrences_by_scan_and_by_finding(seed: Seed) -> None:
    u = seed.uow
    a1, a2 = seed.assessment(), seed.assessment()
    f1, f2 = seed.finding(), seed.finding()
    o11 = seed.occurrence(f1, a1, cvss_vector="CVSS:3.1/AV:N", cvss_score=Decimal("9.8"))
    o21 = seed.occurrence(f2, a1)
    o12 = seed.occurrence(f1, a2)
    assert same_rows(u.occurrences.list_for_assessment(a1.id), [o11, o21])
    assert same_rows(u.occurrences.list_for_finding(f1.id), [o11, o12])
    assert u.occurrences.find(f1.id, a2.id) == o12
    assert u.occurrences.get(o11.id).cvss_score == Decimal("9.8")


def test_locations_ordered_by_path_then_line(seed: Seed) -> None:
    occurrence = seed.occurrence()
    b = seed.location(occurrence, path="b.go", line_start=1, line_end=1)
    a20 = seed.location(occurrence, path="a.go", line_start=20, line_end=21)
    a3 = seed.location(occurrence, path="a.go", line_start=3, line_end=3)
    whole = seed.location(occurrence, path="c.go", line_start=None, line_end=None)
    assert seed.uow.locations.list_for_occurrence(occurrence.id) == [a3, a20, b, whole]


def test_locations_of_many_occurrences_in_one_read(seed: Seed) -> None:
    o1, o2, other = seed.occurrence(), seed.occurrence(), seed.occurrence()
    b1 = seed.location(o1, path="b.go")
    a1 = seed.location(o1, path="a.go")
    a2 = seed.location(o2, path="a.go")
    seed.location(other)
    found = seed.uow.locations.list_for_occurrences([o1.id, o2.id])
    assert same_rows(found, [a1, b1, a2])
    assert [loc.path for loc in found if loc.occurrence_id == o1.id] == ["a.go", "b.go"]
    assert seed.uow.locations.list_for_occurrences([]) == []


def test_occurrences_by_ids_and_locations_by_symbol(seed: Seed) -> None:
    o1, o2 = seed.occurrence(), seed.occurrence()
    seed.occurrence()
    assert same_rows(seed.uow.occurrences.list_by_ids([o1.id, o2.id]), [o1, o2])
    parse = seed.location(o1, path="a.go", symbol="Parse")
    render = seed.location(o2, path="a.go", symbol="Render")
    seed.location(o2, path="b.go", symbol=None)
    assert same_rows(seed.uow.locations.list_with_symbols({"Parse", "Render"}), [parse, render])
    assert seed.uow.locations.list_with_symbols([]) == []


def test_latest_imported_artifact_of_a_kind(seed: Seed) -> None:
    artifacts = seed.uow.artifacts
    assert artifacts.latest_imported("corpus-registry") is None
    seed.artifact(kind="corpus-registry")
    seed.artifact(assessment_id=None, kind="report")
    older = seed.artifact(assessment_id=None, kind="corpus-registry")
    apart()
    newer = seed.artifact(assessment_id=None, kind="corpus-registry")
    assert artifacts.latest_imported("corpus-registry") == newer != older


def test_list_imported_is_newest_first_bounded_and_skips_produced_documents(seed: Seed) -> None:
    artifacts = seed.uow.artifacts
    assert artifacts.list_imported("compliance-scope", limit=10) == []
    seed.artifact(kind="compliance-scope")
    seed.artifact(assessment_id=None, kind="report")
    older = seed.artifact(assessment_id=None, kind="compliance-scope")
    apart()
    newer = seed.artifact(assessment_id=None, kind="compliance-scope")
    assert artifacts.list_imported("compliance-scope", limit=10) == [newer, older]
    assert artifacts.list_imported("compliance-scope", limit=1) == [newer]


def test_occurrences_a_detector_rule_matched(seed: Seed) -> None:
    hit = seed.occurrence(rule="go-exec-taint")
    seed.occurrence()
    assert seed.uow.occurrences.list_with_rule() == [hit]


def test_assessments_of_one_kind_for_several_refs(seed: Seed) -> None:
    a, b = seed.repository_ref(), seed.repository_ref()
    early = seed.assessment(a, kind="remediation", occurred_at=T0)
    late = seed.assessment(b, kind="remediation", occurred_at=T0 + timedelta(days=1))
    seed.assessment(a, kind="audit")
    seed.assessment(kind="remediation")  # another ref
    assert seed.uow.assessments.list_for_refs([a.id, b.id], "remediation") == [early, late]
    assert len(seed.uow.assessments.list_for_refs([a.id, b.id])) == 3
    assert seed.uow.assessments.list_for_refs([a.id], "triage") == []


@pytest.mark.parametrize(
    ("since", "until", "expected"),
    [
        (None, None, ["d2", "d1", "d0"]),
        (1, None, ["d2", "d1"]),
        (None, 2, ["d1", "d0"]),
        (1, 2, ["d1"]),
        (2, 2, []),
        (3, None, []),
    ],
)
def test_search_bounds_occurred_at_since_inclusive_until_exclusive(
    seed: Seed, since: int | None, until: int | None, expected: list[str]
) -> None:
    ref = seed.repository_ref()
    made = {f"d{d}": seed.assessment(ref, occurred_at=T0 + timedelta(days=d)) for d in range(3)}
    seed.assessment(occurred_at=T0 + timedelta(days=1))  # another ref, outside the ref filter
    found = seed.uow.assessments.search(
        repository_ref_id=ref.id,
        since=None if since is None else T0 + timedelta(days=since),
        until=None if until is None else T0 + timedelta(days=until),
        limit=10,
    )
    assert found == [made[k] for k in expected]


def test_a_bounded_search_keyset_continues_inside_the_window(seed: Seed) -> None:
    ref = seed.repository_ref()
    inside = [seed.assessment(ref, occurred_at=T0 + timedelta(hours=h)) for h in range(1, 4)]
    seed.assessment(ref, occurred_at=T0 + timedelta(hours=5))
    u = seed.uow
    first = u.assessments.search(
        repository_ref_id=ref.id, since=T0, until=T0 + timedelta(hours=4), limit=2
    )
    last = first[-1]
    rest = u.assessments.search(
        repository_ref_id=ref.id,
        since=T0,
        until=T0 + timedelta(hours=4),
        limit=2,
        after=(last.occurred_at, last.id),
    )
    assert [*first, *rest] == inside[::-1]


def recorded_at(seed: Seed, ref_id: UUID, at: datetime, count: int = 1) -> None:
    """Assessments with a given created_at, in one INSERT."""
    table = repository_for(seed.uow, "assessment").table
    row = {
        "repository_ref_id": ref_id,
        "kind": "audit",
        "status": "completed",
        "assessor": "skill:audit",
        "assessor_version": "1.0",
        "occurred_at": T0,
        "created_at": at,
    }
    seed.uow.connection.execute(sa.insert(table), [row] * count)


def test_feed_after_reads_assessments_by_record_time_and_resumes_after_ties(seed: Seed) -> None:
    u = seed.uow
    assert u.assessments.feed_after(None, 10) == []
    ref = seed.repository_ref()
    assert ref.id is not None
    recorded_at(seed, ref.id, T0 + timedelta(seconds=1))
    recorded_at(seed, ref.id, T0, count=3)
    rows = sorted(u.assessments.list_for_ref(ref.id), key=lambda a: (a.created_at, a.id))
    assert u.assessments.feed_after(None, 10) == rows
    assert u.assessments.feed_after(None, 2) == rows[:2]
    for i, row in enumerate(rows):
        assert row.created_at is not None and row.id is not None
        assert u.assessments.feed_after((row.created_at, row.id), 10) == rows[i + 1 :]


def test_assessment_lock_returns_the_exact_record_and_refuses_unknown_identity(seed: Seed) -> None:
    assessment = seed.assessment()
    assert seed.uow.assessments.get_for_update(assessment.id) == assessment
    assert AssessmentLog(seed.uow).lock(assessment.id) == assessment
    with pytest.raises(NotFoundError):
        seed.uow.assessments.get_for_update(UUID(int=999))


@pytest.mark.parametrize("lock", ["lock_for_admission", "hold_admissions"])
def test_an_assessment_lock_refuses_an_unknown_assessment(seed: Seed, lock: str) -> None:
    getattr(seed.uow.assessments, lock)(seed.assessment().id)
    with pytest.raises(NotFoundError):
        getattr(seed.uow.assessments, lock)(UUID(int=999))


@pytest.mark.parametrize(
    ("held", "taken", "waits"),
    [
        ("hold_admissions", "lock_for_admission", True),
        ("lock_for_admission", "hold_admissions", True),
        ("lock_for_admission", "lock_for_admission", True),
        ("hold_admissions", "hold_admissions", False),  # two readers never wait on each other
    ],
)
def test_an_admission_and_a_reader_holding_admissions_off_take_turns(
    engine: sa.Engine, held: str, taken: str, waits: bool
) -> None:
    if engine.dialect.name != "postgresql":
        pytest.skip("SQLite's write intent keeps every other writer out")
    with SqlTraustUnitOfWork(engine) as setup:
        seed = Seed(setup)
        assessment = seed.assessment()
        setup.commit()
    with SqlTraustUnitOfWork(engine) as holder:
        getattr(holder.assessments, held)(assessment.id)
        contender = contended(engine)
        try:
            Seed(contender).artifact(assessment)  # a row referencing it never waits
            if waits:
                with pytest.raises(RepositoryError):
                    getattr(contender.assessments, taken)(assessment.id)
            else:
                getattr(contender.assessments, taken)(assessment.id)
        finally:
            contender.__exit__(None, None, None)


def test_an_admission_lock_on_sqlite_is_its_transactions_write_intent(engine: sa.Engine) -> None:
    if engine.dialect.name != "sqlite":
        pytest.skip("PostgreSQL's row lock is the test above")
    with SqlTraustUnitOfWork(engine) as setup:
        assessment = Seed(setup).assessment()
        setup.commit()
    with SqlTraustUnitOfWork(engine).write() as holder:
        holder.assessments.lock_for_admission(assessment.id)
        contender = contended(engine)
        try:
            contender.assessments.hold_admissions(assessment.id)  # a read
            with pytest.raises(RepositoryError):
                Seed(contender).artifact(assessment)
        finally:
            contender.__exit__(None, None, None)


def test_an_assessments_newest_occurrence_lead(seed: Seed) -> None:
    assessment = seed.assessment()
    assert seed.uow.occurrences.newest_lead(assessment.id) is None
    seed.occurrence(seed.finding(), assessment)
    lead = seed.uow.occurrences.newest_lead(assessment.id)
    assert lead is not None and lead <= timedelta(0)
    assert seed.uow.occurrences.newest_lead(seed.assessment().id) is None


def test_a_findings_newest_occurrence_lead(seed: Seed) -> None:
    finding = seed.finding()
    assert seed.uow.occurrences.newest_lead_for_finding(finding.id) is None
    seed.occurrence(finding, seed.assessment())
    lead = seed.uow.occurrences.newest_lead_for_finding(finding.id)
    assert lead is not None and lead <= timedelta(0)
    assert seed.uow.occurrences.newest_lead_for_finding(seed.finding().id) is None


def test_occurrences_located_before_an_instant(seed: Seed) -> None:
    """`located(before=...)` counts only places written before that instant."""
    placed, bare = seed.occurrence(), seed.occurrence()
    location = seed.location(placed)
    assert location.created_at is not None
    ids = [placed.id, bare.id]
    assert seed.uow.locations.located(ids) == {placed.id}
    assert seed.uow.locations.located(ids, before=location.created_at) == set()
    later = location.created_at + timedelta(milliseconds=1)  # SQLite keeps milliseconds
    assert seed.uow.locations.located(ids, before=later) == {placed.id}


def test_census_by_ids_carries_the_line_columns(seed: Seed) -> None:
    """(id, repository_ref_id, baseline_assessment_id) in bounded batches: the census
    folds decision lines without a model per assessment."""
    u = seed.uow
    ref = seed.repository_ref()
    original = seed.assessment(ref, occurred_at=T0)
    rewritten = seed.assessment(ref, occurred_at=T0 + timedelta(days=1))
    baseline = seed.assessment(
        seed.repository_ref(), occurred_at=T0, baseline_assessment_id=original.id
    )
    found = u.assessments.census_by_ids([original.id, rewritten.id, baseline.id, original.id])
    assert sorted(found) == sorted(
        [
            (original.id, ref.id, None),
            (rewritten.id, ref.id, None),
            (baseline.id, baseline.repository_ref_id, original.id),
        ]
    )
    assert u.assessments.census_by_ids([]) == []


def test_occurrences_carry_the_latest_report_and_the_firsts_time(seed: Seed) -> None:
    """The census's occurrence reads: each finding's latest report's severity and CVSS in
    the views' own report order (the assessment's time, then the occurrence's own), and
    the first report's time the SLA clock reads — reports after `until` left out."""
    u = seed.uow
    repo = seed.repository()
    finding, other = seed.finding(repo), seed.finding(repo)
    early = seed.assessment(occurred_at=T0)
    same_time = seed.assessment(occurred_at=T0 + timedelta(days=2))
    seed.occurrence(finding, early, severity="medium")
    apart()
    seed.occurrence(finding, same_time, severity="critical", cvss_score="9.1")
    apart()
    # two reports at the same assessment time: the occurrence's own (created_at, id) order
    # picks the latest, exactly as the views' stable fold does
    also_same_time = seed.assessment(occurred_at=T0 + timedelta(days=2))
    newest = seed.occurrence(finding, also_same_time, severity="high", cvss_score="7.5")
    seed.occurrence(other, early, severity="low")
    latest = {row[0]: row[1:] for row in u.census_reads.occurrences_for_repositories([repo.id])}
    assert latest == {
        finding.id: ("high", None, newest.cvss_score, T0),
        other.id: ("low", None, None, T0),
    }
    until = {
        row[0]: row[1:]
        for row in u.census_reads.occurrences_for_repositories(
            [repo.id], until=T0 + timedelta(days=1)
        )
    }
    assert until == {
        finding.id: ("medium", None, None, T0),
        other.id: ("low", None, None, T0),
    }
    assert u.census_reads.occurrences_for_repositories([]) == []


def test_an_assessments_newest_lead_and_rows_since_read_only_their_kinds(seed: Seed) -> None:
    """Only `kinds` count: None with none of them; negative once the clock has passed the newest;
    positive while one is dated ahead, however far (the clock set back since)."""
    from traust_core.v1.models.assessment import AssessmentKind

    container, rpm = [AssessmentKind.CONTAINER], [AssessmentKind.RPM]
    u = seed.uow
    audit = seed.assessment(kind="container")
    seed.assessment(kind="threat_model")
    assert audit.created_at is not None
    assert u.assessments.newest_lead(rpm) is None
    apart()
    passed = u.assessments.newest_lead(container)
    assert passed is not None and passed < timedelta(0)
    assert u.assessments.any_since(audit.created_at, container)
    assert not u.assessments.any_since(audit.created_at, rpm)
    assert not u.assessments.any_since(audit.created_at + timedelta(seconds=1), container)
    lift_append_only_guards(u.connection, "assessment")
    table = u.assessments.table
    ahead = audit.created_at + timedelta(days=1)
    u.connection.execute(table.update().where(table.c.id == audit.id).values(created_at=ahead))
    lead = u.assessments.newest_lead(container)
    assert lead is not None and timedelta(hours=23) < lead <= timedelta(days=1)
    assert u.assessments.any_since(ahead, container)
