from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID

import pytest
import sqlalchemy as sa

from perf.conftest import Clocked
from perf.harness import Explained, Profile
from perf.seed import DECISIONS, HOT_REPOSITORY, REPOSITORIES, TYPICAL_REPOSITORY
from traust_core.v1.errors import ConflictError, NotFoundError
from traust_core.v1.models.common import PageRequest
from traust_core.v1.models.findings import (
    Decision,
    Finding,
    FindingExternalRef,
    FindingSort,
    RecordDecision,
    Restatement,
    ReviewFilter,
    SortDirection,
)
from traust_core.v1.models.identity import IdentitySource, Principal, Role
from traust_core.v1.models.integrity import Fingerprint
from traust_core.v1.models.vocabulary import (
    ActorKind,
    EvidenceGrade,
    ReviewItemStatus,
    ReviewReason,
    Severity,
)
from traust_core.v1.providers.clock import FixedClock, SystemClock
from traust_core.v1.repositories import InMemoryObjectStore
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.findings import (
    FindingIntake,
    FindingPrecedents,
    FindingReview,
    FindingService,
    FindingViewQuery,
    IdentityPolicy,
    RatingPolicy,
    ReviewPolicy,
    TaxonomyPolicy,
)
from traust_core.v1.services.findings.decisions import FindingDecisions
from traust_core.v1.services.findings.rating import RatingConfig
from traust_core.v1.services.lint import Lint

ADMIN = Principal(
    identity="admin@example.com",
    kind=ActorKind.HUMAN,
    display="admin",
    verified_by=IdentitySource.OIDC,
    roles=frozenset({Role.RESTATE}),
)
N = DECISIONS // 2 + 1  # a typical repository's finding (every 25th is the hot one's)


@pytest.mark.parametrize("repository_url", [TYPICAL_REPOSITORY, HOT_REPOSITORY])
@pytest.mark.parametrize("with_algorithm", [False, True])
def test_exact_fingerprint_lookup_is_nonempty_and_index_scoped_at_volume(
    engine: sa.Engine,
    explained: Profile,
    repository_url: str,
    with_algorithm: bool,
) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        repository = unit.repositories.find_by_url(repository_url)
        assert repository is not None and repository.id is not None
        table = unit.findings.table
        expected = unit.connection.execute(
            sa.select(table.c.id, table.c.fingerprint, table.c.fingerprint_algo)
            .where(table.c.repository_id == repository.id)
            .order_by(table.c.fingerprint.desc(), table.c.fingerprint_algo.desc())
            .limit(1)
        ).one()

    def lookup(unit: SqlTraustUnitOfWork) -> None:
        found = unit.findings.find_by_fingerprint(
            repository.id,
            expected.fingerprint_algo if with_algorithm else None,
            expected.fingerprint,
        )
        assert found is not None and found.id == expected.id
        assert found.fingerprint == expected.fingerprint
        assert found.fingerprint_algo == expected.fingerprint_algo

    (statement,) = explained(lookup)
    assert statement.execution_ms < 5, statement.plan


def test_ambiguous_fingerprint_lookup_reads_only_two_matches_at_volume(
    engine: sa.Engine, explained: Profile
) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        original = _finding(unit)

    def lookup(unit: SqlTraustUnitOfWork) -> None:
        for algorithm in ("perf-alternate-1", "perf-alternate-2"):
            unit.findings.add(
                original.model_copy(
                    update={
                        "id": None,
                        "created_at": None,
                        "updated_at": None,
                        "fingerprint_algo": algorithm,
                    }
                )
            )
        with pytest.raises(ConflictError):
            unit.findings.find_by_fingerprint(original.repository_id, None, original.fingerprint)

    _, _, statement = explained(lookup)
    assert statement.execution_ms < 5, statement.plan


@pytest.mark.parametrize("repository_url", [TYPICAL_REPOSITORY, HOT_REPOSITORY])
def test_algorithm_free_fingerprint_miss_is_bounded_at_volume(
    engine: sa.Engine, explained: Profile, repository_url: str
) -> None:
    with SqlTraustUnitOfWork(engine) as unit:
        repository = unit.repositories.find_by_url(repository_url)
        assert repository is not None and repository.id is not None

    def lookup(unit: SqlTraustUnitOfWork) -> None:
        assert (
            unit.findings.find_by_fingerprint(
                repository.id, None, "not-a-recorded-perf-fingerprint"
            )
            is None
        )

    (statement,) = explained(lookup)
    assert statement.execution_ms < 5, statement.plan


def test_statement_resend_is_idempotent_at_volume(explained: Profile) -> None:
    def resend(uow: SqlTraustUnitOfWork) -> None:
        decision = _decision(uow)
        assert uow.decisions.add_statement(decision) == decision

    _, _, _, inserted, reread = explained(resend)
    assert any("Conflict Arbiter Indexes:" in line for line in inserted.plan), inserted.plan
    assert any(line.strip() == "Conflicting Tuples: 1" for line in inserted.plan), inserted.plan
    assert inserted.execution_ms < 5, inserted.plan
    fast(reread, None, 5)


def test_new_statement_is_retrievable_at_volume(explained: Profile) -> None:
    def insert(uow: SqlTraustUnitOfWork) -> None:
        original = _decision(uow)
        new = original.model_copy(
            update={"id": None, "created_at": None, "statement_key": "perf-new-statement"}
        )
        saved = uow.decisions.add_statement(new)
        assert saved.id is not None and saved.id != original.id
        assert saved.created_at is not None and saved.statement_key == new.statement_key
        assert uow.decisions.find_by_statement(new.finding_id, new.statement_key) == saved

    _, _, _, inserted, reread = explained(insert)
    assert any(line.strip() == "Tuples Inserted: 1" for line in inserted.plan), inserted.plan
    assert inserted.execution_ms < 10, inserted.plan
    fast(reread, None, 5)


def test_missing_statement_lookup_does_not_scan_at_volume(explained: Profile) -> None:
    def lookup(uow: SqlTraustUnitOfWork) -> None:
        finding = _finding(uow)
        assert finding.id is not None
        assert uow.decisions.find_by_statement(finding.id, "perf-missing-statement") is None

    _, _, missing = explained(lookup)
    fast(missing, None, 5)


def test_strong_proof_history_uses_the_finding_index_at_volume(explained: Profile) -> None:
    def history(uow: SqlTraustUnitOfWork) -> None:
        finding = _finding(uow)
        assert finding.id is not None
        rows = uow.decisions.list_for_finding(finding.id)
        assert len(rows) == 1
        assert rows[0].validity == "confirmed" and rows[0].evidence_grade == EvidenceGrade.E0

    _, _, listed = explained(history)
    fast(listed, "idx_decision_finding_occurred", 5)


@pytest.mark.parametrize(
    ("reason", "expected"),
    [(None, 100), (ReviewReason.NEEDS_MANUAL_TEST, 100), (ReviewReason.STALE_BASELINE, 0)],
)
def test_review_page_uses_the_pending_index_at_volume(
    explained: Profile, reason: ReviewReason | None, expected: int
) -> None:
    def page(uow: SqlTraustUnitOfWork) -> None:
        rows = uow.review_items.page(
            ReviewFilter(reason=reason), None, 100, (ReviewItemStatus.PENDING,)
        )
        assert len(rows) == expected
        assert all(row.status == ReviewItemStatus.PENDING for row in rows)
        assert reason is None or all(row.reason == reason for row in rows)
        assert rows == sorted(rows, key=lambda row: (row.created_at, row.id))

    (listed,) = explained(page)
    fast(listed, "idx_review_item_pending", 20)


def test_pending_review_cursor_pages_through_tied_timestamps(explained: Profile) -> None:
    def page(uow: SqlTraustUnitOfWork) -> None:
        first = uow.review_items.page(ReviewFilter(), None, 100, (ReviewItemStatus.PENDING,))
        assert len(first) == 100 and first[-1].id is not None
        second = uow.review_items.page(
            ReviewFilter(),
            (first[-1].created_at, first[-1].id),
            100,
            (ReviewItemStatus.PENDING,),
        )
        assert len(second) == 100
        assert all(row.status == ReviewItemStatus.PENDING for row in second)
        assert {row.id for row in first}.isdisjoint(row.id for row in second)
        assert first[-1].created_at == second[0].created_at
        assert first[-1].id < second[0].id
        assert second == sorted(second, key=lambda row: (row.created_at, row.id))

    first, second = explained(page)
    fast(first, "idx_review_item_pending", 20)
    fast(second, "idx_review_item_pending", 20)


def test_review_cases_batch_current_context_and_history_by_index(
    engine: sa.Engine, explained: Profile
) -> None:
    observed = {}

    def queue(uow: SqlTraustUnitOfWork) -> None:
        policy = ReviewPolicy()
        decisions = FindingDecisions(
            uow,
            None,
            Lint({}),
            FindingPrecedents(uow),
            clock=SystemClock(),
            objects=InMemoryObjectStore(),
            review=policy,
            rating=RatingPolicy(RatingConfig()),
        )
        review = FindingReview(
            uow, policy, decisions, FindingViewQuery(RatingPolicy(RatingConfig()))
        )
        page = review.cases(
            ReviewFilter(reason=ReviewReason.AMBIGUOUS_STATEMENT), PageRequest(limit=100)
        )
        assert len(page.items) == 100 and page.next is not None
        assert all(
            case.review_item.finding_id == case.finding.finding.id
            and all(item.finding_id == case.finding.finding.id for item in case.history)
            for case in page.items
        )
        observed.update({case.finding.finding.id: case.history for case in page.items})
        reported = [case for case in page.items if case.finding.occurrence is not None]
        assert reported
        assert all(case.finding.locations and case.finding.cwes for case in reported)

    got = explained(queue)
    with SqlTraustUnitOfWork(engine) as unit:
        expected = unit.decisions.list_for_findings(list(observed))
    assert {
        (finding_id, item.id) for finding_id, history in observed.items() for item in history
    } == {(item.finding_id, item.id) for item in expected}
    fast(on(got, "review_item"), "idx_review_item_pending", 20)
    fast(on(got, "finding"), "finding_pkey", 10)
    fast(on(got, "decision"), None, 10)
    fast(on(got, "occurrence"), "occurrence_finding_id_assessment_id_key", 10)
    fast(on(got, "assessment"), "assessment_pkey", 10)
    fast(on(got, "location"), "uq_location_range", 10)
    fast(on(got, "finding_cwe"), "finding_cwe_finding_id_cwe_id_key", 10)
    assert all(on(got, table).execution_ms < 10 for table in ("cwe", "finding_label"))


def test_pending_review_page_filters_by_finding_and_reason(explained: Profile) -> None:
    def page(uow: SqlTraustUnitOfWork) -> None:
        (item,) = uow.review_items.page(ReviewFilter(), None, 1, (ReviewItemStatus.PENDING,))
        rows = uow.review_items.page(
            ReviewFilter(finding_id=item.finding_id, reason=item.reason),
            None,
            100,
            (ReviewItemStatus.PENDING,),
        )
        assert rows == [item]

    first, filtered = explained(page)
    fast(first, "idx_review_item_pending", 20)
    fast(filtered, "idx_review_item_finding", 5)


def test_settled_severity_reviews_are_an_indexed_read(explained: Profile) -> None:
    """D16: the decisions a settled review took out of the fold, read per finding batch."""

    def settled(uow: SqlTraustUnitOfWork) -> None:
        (item,) = uow.review_items.page(ReviewFilter(), None, 1, (ReviewItemStatus.PENDING,))
        uow.review_items.settled_decisions(
            [item.finding_id], ReviewReason.SEVERITY_WITHOUT_EVIDENCE
        )

    _, read = explained(settled)
    fast(read, "idx_review_item_finding", 5)


def test_review_presence_is_an_indexed_exists_query(explained: Profile) -> None:
    def presence(uow: SqlTraustUnitOfWork) -> None:
        (item,) = uow.review_items.page(ReviewFilter(), None, 1, (ReviewItemStatus.PENDING,))
        assert uow.review_items.has_pending(item.finding_id)
        assert not uow.review_items.has_pending(UUID(int=0))

    _, present, absent = explained(presence)
    fast(present, "idx_review_item_finding", 5)
    fast(absent, "idx_review_item_finding", 5)


@pytest.mark.parametrize("missing", [False, True])
def test_finding_admission_lock_is_a_primary_key_lookup(explained: Profile, missing: bool) -> None:
    def lock(uow: SqlTraustUnitOfWork) -> None:
        finding = _finding(uow)
        assert finding.id is not None
        if missing:
            with pytest.raises(NotFoundError):
                uow.findings.get_for_update(UUID(int=0))
        else:
            assert uow.findings.get_for_update(finding.id) == finding

    _, _, locked = explained(lock)
    assert any("LockRows" in line for line in locked.plan), locked.plan
    fast(locked, "finding_pkey", 5)


def test_scoped_tracker_write_admission_stays_bounded_at_volume(
    engine: sa.Engine, explained: Profile
) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        assessment_id = uow.connection.scalar(sa.select(uow.assessments.table.c.id).limit(1))
        assert assessment_id is not None
        assessment = uow.assessments.get(assessment_id)
        repository_ref = uow.repository_refs.get(assessment.repository_ref_id)
        finding = uow.findings.list_for_repository(repository_ref.repository_id)[0]
        assert finding.id is not None
        tracker = FindingExternalRef(
            finding_id=finding.id,
            assessment_id=assessment_id,
            system="perf-pairing",
            ref="SEC-PAIRING",
        )

    statements = explained(lambda uow: uow.finding_external_refs.add(tracker))
    for table in ("finding", "assessment", "repository_ref"):
        fast(on(statements, table), None, 5)


@pytest.mark.parametrize("missing", [False, True])
def test_review_transition_lock_is_a_primary_key_lookup(explained: Profile, missing: bool) -> None:
    def lock(uow: SqlTraustUnitOfWork) -> None:
        (item,) = uow.review_items.page(ReviewFilter(), None, 1, (ReviewItemStatus.PENDING,))
        assert item.id is not None
        if missing:
            with pytest.raises(NotFoundError):
                uow.review_items.get_for_update(UUID(int=0))
        else:
            assert uow.review_items.get_for_update(item.id) == item

    _, locked = explained(lock)
    fast(locked, "review_item_pkey", 5)


def _finding(uow: SqlTraustUnitOfWork) -> Finding:
    # perf-10040 lives in r41 (1 + 10040 % REPOSITORIES) and its fingerprint number is
    # 10040 % 100 = 40, so the seed judges it confirmed at E0 — and it sits outside the
    # hot repository, whose findings the remediation-fold fixture gives extra candidate
    # decisions, so its history stays exactly that one decision.
    repository = uow.repositories.find_by_url("https://forge.example/org/r41")
    assert repository is not None and repository.id is not None
    finding = uow.findings.find_by_fingerprint(repository.id, "v3", "perf-10040")
    assert finding is not None and finding.id is not None
    return finding


def _decision(uow: SqlTraustUnitOfWork) -> Decision:
    finding = _finding(uow)
    assert finding.id is not None
    decision = uow.decisions.find_by_statement(finding.id, finding.fingerprint)
    assert decision is not None
    return decision


def fast(plan: Explained, index: str | None, budget_ms: float) -> None:
    if index is not None:
        assert plan.uses_index(index), plan.plan
    assert not plan.seq_scans(), plan.plan
    assert plan.execution_ms < budget_ms, plan.plan


def _decision_id(uow: SqlTraustUnitOfWork) -> UUID:
    repo = uow.repositories.find_by_url(f"https://forge.example/org/r{1 + N % REPOSITORIES}")
    assert repo is not None and repo.id is not None
    finding = uow.findings.find_by_fingerprint(repo.id, "v2", f"fp-{N}")
    assert finding is not None and finding.id is not None
    decision = uow.decisions.find_by_statement(finding.id, f"sk-fp-{N}")
    assert decision is not None and decision.id is not None
    return decision.id


def restate(uow: SqlTraustUnitOfWork) -> None:
    decisions = FindingDecisions(
        uow,
        None,
        Lint({}),
        FindingPrecedents(uow),
        clock=FixedClock(datetime.now(UTC)),
        objects=InMemoryObjectStore(),
        review=ReviewPolicy(),
        rating=RatingPolicy(RatingConfig()),
    )
    restatement = Restatement(
        decision_id=_decision_id(uow),
        validity="confirmed",
        reason="data_error",
        ticket="SEC-1",
        rationale="the triage misread the sink",
    )
    decisions.restate(restatement, ADMIN)


def reads(statements: list[Explained]) -> list[Explained]:
    return [e for e in statements if e.sql.lstrip().upper().startswith("SELECT")]


def test_restate_reads_the_decision_and_its_history_by_index(explained: Profile) -> None:
    queries = reads(explained(restate))
    decision = next(query for query in queries if "decision.id =" in query.sql)
    history = next(
        query
        for query in queries
        if "decision.finding_id =" in query.sql and "decision.statement_key =" not in query.sql
    )
    fast(decision, "decision_pkey", 1)
    fast(history, "idx_decision_finding_occurred", 5)


def test_approvers_of_a_decision_read_by_index(explained: Profile) -> None:
    *_, approvers = explained(
        lambda uow: uow.decision_approvers.list_for_decision(_decision_id(uow))
    )
    fast(approvers, "decision_approver_decision_id_approver_key", 1)


def decide(uow: SqlTraustUnitOfWork) -> None:
    decision = uow.decisions.get(_decision_id(uow))
    decisions = FindingDecisions(
        uow,
        None,
        Lint({}),
        FindingPrecedents(uow),
        clock=FixedClock(datetime.now(UTC)),
        objects=InMemoryObjectStore(),
        review=ReviewPolicy(),
        rating=RatingPolicy(RatingConfig()),
    )
    statement = RecordDecision(
        finding_id=decision.finding_id,
        validity="confirmed",
        evidence_grade=EvidenceGrade.E0,
        rationale="reproduced it",
    )
    decisions.decide(statement, ADMIN)


def test_decide_reads_the_finding_its_statement_and_history_by_index(explained: Profile) -> None:
    queries = reads(explained(decide))
    finding = next(query for query in queries if "finding.id =" in query.sql)
    statement = next(
        query for query in reversed(queries) if "decision.statement_key =" in query.sql
    )
    history = next(
        query
        for query in queries
        if "decision.finding_id =" in query.sql and "decision.statement_key =" not in query.sql
    )
    fast(finding, "finding_pkey", 1)
    fast(statement, None, 1)
    fast(history, "idx_decision_finding_occurred", 5)


def findings_service(uow: SqlTraustUnitOfWork) -> FindingService:
    precedents = FindingPrecedents(uow)
    rating = RatingPolicy(RatingConfig())
    decisions = FindingDecisions(
        uow,
        None,
        Lint({}),
        precedents,
        clock=FixedClock(datetime.now(UTC)),
        objects=InMemoryObjectStore(),
        review=ReviewPolicy(),
        rating=rating,
    )
    return FindingService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy()),
        decisions,
        FindingReview(uow, ReviewPolicy(), decisions, FindingViewQuery(rating)),
        precedents,
        rating,
        InMemoryObjectStore(),
    )


def _repository_id(uow: SqlTraustUnitOfWork, url: str) -> UUID:
    repo = uow.repositories.find_by_url(url)
    assert repo is not None and repo.id is not None
    return repo.id


def baseline(url: str) -> Callable[[SqlTraustUnitOfWork], None]:
    def run(uow: SqlTraustUnitOfWork) -> None:
        assert findings_service(uow).baseline(_repository_id(uow, url), datetime.now(UTC))

    return run


def open_count(url: str) -> Callable[[SqlTraustUnitOfWork], None]:
    def run(uow: SqlTraustUnitOfWork) -> None:
        findings_service(uow).open_count(_repository_id(uow, url), list(Severity))

    return run


def on(statements: list[Explained], table: str) -> Explained:
    """The statement reading `table` (a baseline reads each table once, except the distinct
    claim-candidates query that shares the decision table)."""
    (found, *_rest) = [e for e in statements if re.search(rf"\bFROM traust\.{table}\b", e.sql)]
    return found


def test_baseline_of_a_typical_repository_reads_by_index(explained: Profile) -> None:
    got = explained(baseline(TYPICAL_REPOSITORY))
    fast(on(got, "finding"), None, 5)
    fast(on(got, "decision"), None, 5)
    fast(on(got, "occurrence"), "occurrence_finding_id_assessment_id_key", 5)
    fast(on(got, "assessment"), "assessment_pkey", 5)
    fast(on(got, "location"), "uq_location_range", 5)
    fast(on(got, "finding_cwe"), "finding_cwe_finding_id_cwe_id_key", 5)
    # cwe (reference data, a few hundred rows) and finding_label are small: a scan is the plan.
    assert all(on(got, t).execution_ms < 5 for t in ("cwe", "finding_label"))


def test_baseline_of_the_hot_repository_stays_fast(explained: Profile) -> None:
    # 10k findings, 4% of each table: Postgres rightly scans rather than probe 10k ids.
    got = explained(baseline(HOT_REPOSITORY))
    fast(on(got, "finding"), None, 100)
    assert all(e.execution_ms < 100 for e in got)


def test_open_count_of_a_typical_repository_reads_by_index(explained: Profile) -> None:
    got = explained(open_count(TYPICAL_REPOSITORY))
    fast(on(got, "finding"), None, 5)
    fast(on(got, "decision"), "idx_decision_finding_occurred", 5)
    fast(on(got, "occurrence"), "occurrence_finding_id_assessment_id_key", 5)
    fast(on(got, "assessment"), "assessment_pkey", 5)
    fast(on(got, "finding_cwe"), "finding_cwe_finding_id_cwe_id_key", 5)


def test_open_count_of_the_hot_repository_stays_fast(explained: Profile, clocked: Clocked) -> None:
    got = explained(open_count(HOT_REPOSITORY))
    fast(on(got, "finding"), None, 100)
    assert all(e.execution_ms < 100 for e in got)
    clocked("open_count(typical repository)", open_count(TYPICAL_REPOSITORY))
    clocked("open_count(hot repository)", open_count(HOT_REPOSITORY))


def test_review_surfaces_reads_refs_assessments_and_artifacts_by_index(explained: Profile) -> None:
    def surfaces(uow: SqlTraustUnitOfWork) -> None:
        repo = uow.repositories.find_by_url(TYPICAL_REPOSITORY)
        assert repo is not None and repo.id is not None
        refs = [r.id for r in uow.repository_refs.list_for(repo.id) if r.id]
        runs = [a.id for a in uow.assessments.list_for_refs(refs) if a.id]
        uow.artifacts.list_for_assessments(runs, ("report", "vuln-findings", "verification"))

    *_, refs, runs, docs = explained(surfaces)
    fast(refs, "idx_repository_ref_repository", 1)
    fast(runs, "idx_assessment_ref_kind_occurred", 5)
    fast(docs, "idx_artifact_assessment", 5)


def test_intake_looks_up_each_natural_key_by_index(explained: Profile) -> None:
    # Inserts can't be replayed against generated ids; intake's lookups are what grow.
    def lookups(uow: SqlTraustUnitOfWork) -> None:
        seen = uow.connection.execute(sa.select(uow.occurrences.table).limit(1)).one()
        finding = uow.findings.get(seen.finding_id)
        uow.findings.find_by_fingerprint(finding.repository_id, "v3", "0" * 64)
        uow.occurrences.find(seen.finding_id, seen.assessment_id)
        uow.cwes.find_by_identifier("CWE-89")
        uow.finding_cwes.list_for_finding(seen.finding_id)
        uow.finding_labels.list_for_finding(seen.finding_id)

    *_, fingerprint, occurrence, cwe, linked, labelled = explained(lookups)
    fast(fingerprint, None, 1)
    fast(occurrence, "occurrence_finding_id_assessment_id_key", 1)
    fast(cwe, "cwe_identifier_key", 1)
    fast(linked, "finding_cwe_finding_id_cwe_id_key", 1)
    fast(labelled, "finding_label_finding_id_taxonomy_label_key", 1)


def test_import_and_queue_lookups_read_by_index(explained: Profile) -> None:
    def lookups(uow: SqlTraustUnitOfWork) -> None:
        finding_id = _decision(uow).finding_id
        fingerprint = uow.findings.get(finding_id).fingerprint
        uow.finding_external_refs.list_for_ref(
            "forge", f"https://forge.example/org/mr/{fingerprint}#note_1"
        )
        uow.review_items.find_pending(finding_id, "ambiguous_statement", None)
        uow.review_items.pending(100)

    *_, seen, waiting, queue = explained(lookups)
    fast(seen, "finding_external_ref_system_ref_finding_id_key", 1)
    fast(waiting, "idx_review_item_finding", 1)
    fast(queue, "idx_review_item_pending", 5)


def test_review_sources_batch_uses_the_finding_index(explained: Profile) -> None:
    def sources(uow: SqlTraustUnitOfWork) -> None:
        table = uow.finding_external_refs.table
        reference = uow.connection.execute(sa.select(table).limit(1)).mappings().one()
        rows = uow.finding_external_refs.list_for_findings({reference["finding_id"]})
        assert (reference["finding_id"], reference["system"], reference["ref"]) in {
            (row.finding_id, row.system, row.ref) for row in rows
        }

    *_, refs = explained(sources)
    fast(refs, "idx_finding_external_ref_finding", 5)


def test_a_triage_recordings_finding_lock_is_a_primary_key_lookup(explained: Profile) -> None:
    """Recording a triage locks its baseline's findings (`FindingDecisions._triage_findings`)."""

    def lock(uow: SqlTraustUnitOfWork) -> None:
        finding = _finding(uow)
        assert finding.id is not None
        uow.findings.lock_for_update([finding.id, UUID(int=0)])

    *_, locked = explained(lock)
    assert any("LockRows" in line for line in locked.plan), locked.plan
    fast(locked, "finding_pkey", 5)


def test_retained_claim_candidate_query_at_volume(explained: Profile) -> None:
    def lookup(unit: SqlTraustUnitOfWork) -> None:
        assert unit.decisions.list_finding_ids_with_claims() == []

    (statement,) = explained(lookup)
    assert statement.execution_ms < 100, statement.plan


def test_rebaseline_moves_query_at_volume(explained: Profile) -> None:
    """A document read takes its admitted findings' recorded moves once (`row_candidates`)."""

    def lookup(unit: SqlTraustUnitOfWork) -> None:
        finding_id = _decision(unit).finding_id
        assert unit.decisions.list_moves([finding_id]) == []

    *_, moves = explained(lookup)  # the finding's lookups first, then the moves
    fast(moves, "idx_decision_finding_occurred", 5)


def test_the_moves_clock_check_at_volume(explained: Profile) -> None:
    """Admitting a finding checks the clock against its newest recorded move (`accept`)."""

    def check(unit: SqlTraustUnitOfWork) -> None:
        finding_id = _decision(unit).finding_id
        assert unit.decisions.newest_move_lead([finding_id]) is None

    *_, clock = explained(check)  # the finding's lookups first, then the clock
    fast(clock, "idx_decision_finding_occurred", 5)


def test_a_claims_re_key_updates_one_finding_by_its_key_at_volume(explained: Profile) -> None:
    """D37's re-key is a compare-and-set on the finding's primary key (`FindingIntake._rekey`)."""

    def rekey(unit: SqlTraustUnitOfWork) -> None:
        finding = _finding(unit)
        assert finding.id is not None
        elsewhere, to = Fingerprint("v3", "0" * 64), Fingerprint("exposure-v1", "1" * 64)
        assert not unit.findings.rekey(finding.id, elsewhere, to)  # it holds another identity

    *_, update = explained(rekey)
    fast(update, "finding_pkey", 5)


def test_a_later_filings_package_updates_one_finding_by_its_key_at_volume(
    engine: sa.Engine, explained: Profile
) -> None:
    """A later filing fills in the package on the finding's primary key (`record_package`)."""

    with SqlTraustUnitOfWork(engine) as uow:  # a seeded package: the replay can't see one added
        package_id = uow.connection.scalar(sa.select(uow.packages.table.c.id).limit(1))

    def record(unit: SqlTraustUnitOfWork) -> None:
        finding = _finding(unit)
        assert finding.id is not None
        assert unit.findings.record_package(finding.id, package_id, "vendor-a")

    *_, update = explained(record)
    fast(update, "finding_pkey", 5)


def test_the_cross_repository_page_uses_the_repository_index_at_volume(
    engine: sa.Engine, explained: Profile
) -> None:
    # a worklist's join set: a page's worth of repositories (the `repository_ids` batch
    # shape the orders filter set), never one query per repository
    with SqlTraustUnitOfWork(engine) as unit:
        wanted = [
            repository.id
            for repository in (
                unit.repositories.find_by_url(f"https://forge.example/org/r{n}")
                for n in range(2, 202)
            )
            if repository is not None
        ]

    def page(unit: SqlTraustUnitOfWork) -> None:
        found = unit.findings.page_for_repositories(wanted, 1001)
        assert len(found) == 1001
        after = found[-1]
        assert after.created_at is not None and after.id is not None
        resumed = unit.findings.page_for_repositories(wanted, 1001, (after.created_at, after.id))
        assert len(resumed) == 1001
        assert {f.id for f in found}.isdisjoint(f.id for f in resumed)

    first, second = explained(page)
    for statement in (first, second):
        assert not statement.seq_scans(), statement.plan
        assert statement.execution_ms < 50, statement.plan


def test_newest_person_statement_reads_the_nonmachine_partial_index(explained: Profile) -> None:
    (statement,) = explained(lambda unit: unit.decisions.newest_person_statement())
    fast(statement, "idx_decision_nonmachine_recorded", 50)


def test_the_advisories_findings_name_are_read_from_the_advisory_index(
    explained: Profile,
) -> None:
    """The daily document refresh's estate-wide read (`refresh_advisory_documents`)."""
    (linked,) = explained(lambda uow: uow.findings.linked_advisory_ids())
    fast(linked, "idx_finding_advisory", 100)


@pytest.mark.parametrize("column", [FindingSort.SEVERITY, FindingSort.CVSS])
@pytest.mark.parametrize(
    "cuts",
    [{}, {"states": ("open",), "severities": ("critical", "high")}],
    ids=["uncut", "dashboard"],
)
def test_the_estate_top_n_window_at_volume(
    explained: Profile, column: FindingSort, cuts: dict[str, tuple[str, ...]]
) -> None:
    # no repository set: the whole estate's top 10, the dashboard card's shape and the uncut one
    def window(unit: SqlTraustUnitOfWork) -> None:
        ids = unit.findings.window_ids_for_repositories(
            None, column, SortDirection.DESC, 10, **cuts
        )
        assert len(ids) == 10

    (statement,) = explained(window)
    assert statement.execution_ms < 100, statement.plan
