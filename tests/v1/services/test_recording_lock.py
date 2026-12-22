"""One transaction lock serialises feed link writes, recordings and settlements (PR-C's C1):
recordings take it shared, so they overlap one another; a feed's link write and a settlement
take it exclusive, so neither overlaps a recording. It is the first statement of each of those
transactions. And the clock invariant: every link a recording read is dated strictly before
its audit, and every link a feed writes is dated after every recorded audit."""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa

from tests.v1.conftest import lift_append_only_guards
from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import (
    _store_advisory,
    finding,
    report,
)
from tests.v1.services.test_exposure_advisories import GRPC, FakeLookup, service
from tests.v1.services.test_exposure_impact import provenance as impact_provenance
from tests.v1.services.test_exposure_impact import service as impact_service
from tests.v1.services.test_exposure_impact_answer import CVE, OPERATOR, _order_bound
from tests.v1.services.test_identity_moves import (
    ADVISORY,
    _answer,
    _occurrences,
    _review_of,
    _widget,
    clock_waits,
)
from tests.v1.services.test_operations import LEASE, W1
from traust_core.v1.context import Context
from traust_core.v1.errors import ConflictError, ForbiddenError
from traust_core.v1.models.assessment import Assessment, AssessmentKind
from traust_core.v1.models.attestation import AttestationDecision
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    AffectedSpan,
    ImpactInput,
    Version,
)
from traust_core.v1.models.findings import FindingCandidate, IntakeResult, RecordDecision
from traust_core.v1.models.identity import Principal
from traust_core.v1.models.operations import AssetName, OrderRequest
from traust_core.v1.models.vocabulary import ActorKind, Ecosystem, Validity
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.exposure import ExposureService
from traust_core.v1.services.findings.intake import FindingIntake

engine, context, ref = recording.engine, recording.context, recording.ref

CONTAINER = AssessmentKind.CONTAINER
ALIAS = "GHSA-2099-wdgt-0101"
_INSERT = re.compile(r"INSERT INTO (?:traust\.)?(\w+)", re.IGNORECASE)


def _postgres_only(context: Context) -> None:
    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer")


def _audit_ahead(context: Context, assessment_id: UUID) -> None:
    """The assessment dated a day ahead of the database clock: a clock set back since."""
    later = datetime.now(UTC) + timedelta(days=1)
    with SqlTraustUnitOfWork(context.database) as uow:
        lift_append_only_guards(uow.connection, "assessment")
        table = uow.assessments.table
        uow.connection.execute(
            table.update().where(table.c.id == assessment_id).values(created_at=later)
        )
        uow.commit()


def _link_ahead(context: Context) -> None:
    """An alias of the stored advisory dated a day ahead of the clock."""
    advisory_id = _store_advisory(context, ADVISORY)
    with SqlTraustUnitOfWork(context.database) as uow:
        later = datetime.now(UTC) + timedelta(days=1)
        uow.connection.execute(
            uow.advisories.table.insert().values(
                identifier=ALIAS, alias_of_id=advisory_id, created_at=later
            )
        )
        uow.commit()


class _Transaction:
    def __init__(self, first: str, modes: frozenset[str]) -> None:
        self.first, self.modes, self.inserted = first, modes, set[str]()


@contextmanager
def _transactions(engine: sa.Engine) -> Iterator[list[_Transaction]]:
    """Every committed transaction on `engine`: its first statement, the tables it inserted
    into, and (PostgreSQL) the advisory locks its session held right after that first
    statement, as pg_locks shows them to another session."""
    postgres = engine.dialect.name == "postgresql"
    probe = sa.create_engine(engine.url) if postgres else None
    committed: list[_Transaction] = []

    def executed(conn: sa.Connection, cursor: Any, statement: str, *_: Any) -> None:
        open_ = conn.info.get("probe")
        if open_ is None:
            modes: frozenset[str] = frozenset()
            if probe is not None:
                pid = conn.connection.dbapi_connection.info.backend_pid  # type: ignore[union-attr]
                with probe.connect() as side:
                    modes = frozenset(
                        side.execute(
                            sa.text(
                                "SELECT mode FROM pg_locks WHERE locktype = 'advisory' "
                                "AND granted AND pid = :pid"
                            ),
                            {"pid": pid},
                        ).scalars()
                    )
            open_ = conn.info["probe"] = _Transaction(statement, modes)
        if found := _INSERT.match(statement.lstrip()):
            open_.inserted.add(found.group(1).lower())

    def ended(conn: sa.Connection) -> None:
        open_ = conn.info.pop("probe", None)
        if open_ is not None and open_.inserted:
            committed.append(open_)

    def dropped(conn: sa.Connection) -> None:
        conn.info.pop("probe", None)

    sa.event.listen(engine, "after_cursor_execute", executed)
    sa.event.listen(engine, "commit", ended)
    sa.event.listen(engine, "rollback", dropped)
    try:
        yield committed
    finally:
        sa.event.remove(engine, "after_cursor_execute", executed)
        sa.event.remove(engine, "commit", ended)
        sa.event.remove(engine, "rollback", dropped)
        if probe is not None:
            probe.dispose()


def _first(transaction: _Transaction, mode: str, postgres: bool) -> None:
    if postgres:
        assert transaction.modes == {mode}, (transaction.first, transaction.modes)
    else:
        assert transaction.first.upper().startswith("BEGIN IMMEDIATE"), transaction.first


def test_the_lock_is_the_first_statement_of_each_participating_transaction(
    context: Context, ref: UUID
) -> None:
    """A recording takes the lock shared, a feed's link write and a settlement exclusive, each
    as its transaction's first statement (pg_locks shows it held right after it); SQLite takes
    write intent first."""
    postgres = context.database.dialect.name == "postgresql"
    held = _widget("H-1", "package.json")
    first = record(context, report(held), ref, CONTAINER)
    (old,) = _occurrences(context, first.id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    with _transactions(context.database) as seen:
        record(context, report(web), ref, CONTAINER)
    [recorded] = [t for t in seen if "assessment" in t.inserted]
    _first(recorded, "ShareLock", postgres)

    with _transactions(context.database) as seen:
        _answer(context, _review_of(context, old), old, AttestationDecision.CONFIRM)
    [settled] = [t for t in seen if "decision" in t.inserted]
    _first(settled, "ExclusiveLock", postgres)

    with _transactions(context.database) as seen:
        service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier)
    [fed] = [t for t in seen if "advisory" in t.inserted]
    _first(fed, "ExclusiveLock", postgres)


def _second_repository(context: Context) -> UUID:
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        other = seed.repository(url="https://forge.example.test/org/example-lib")
        saved = seed.repository_ref(other, is_default=True)
        uow.commit()
    assert saved.id is not None
    return saved.id


def _advisory_waiters(context: Context) -> int:
    """Sessions on this test's own database waiting for the recording lock."""
    with context.database.connect() as connection:
        return int(
            connection.exec_driver_sql(
                "SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database "
                "WHERE l.locktype = 'advisory' AND NOT l.granted AND l.objid = 0 "
                "AND l.classid = (hashtext('traust_recording_lock')::bigint & 4294967295)::oid "
                "AND d.datname = current_database()"
            ).scalar_one()
        )


def _until(condition: Callable[[], bool], seconds: float = 10) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


def test_recordings_overlap_while_a_settlement_and_a_feed_write_wait_for_them(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL, decision C: while one recording is inside its transaction, a recording of
    another repository runs to its end; a settlement and a feed's link write each wait for the
    lock until the first recording commits, and then both finish. The second is a vuln scan:
    two recordings of one document schema already queue on that schema's artifact stream lock
    until they commit (`lock_imported`), which this lock leaves as it is."""
    from tests.v1.services.test_assessment_record import RECORDABLE

    _postgres_only(context)
    other = _second_repository(context)
    scan = AssessmentKind.VULN_SCAN_CANONICAL
    elsewhere = next(doc for kind, doc in RECORDABLE if kind == scan)
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, CONTAINER)
    item = _review_of(context, old)
    inside, go = threading.Event(), threading.Event()
    real = FindingIntake.accept

    def paused(
        self: FindingIntake, assessment_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> IntakeResult:
        if threading.current_thread().name == "first":
            inside.set()
            go.wait(20)
        return real(self, assessment_id, candidates)

    monkeypatch.setattr(FindingIntake, "accept", paused)
    finished: list[str] = []
    failures: list[BaseException] = []

    def run(name: str, work: Callable[[], object]) -> threading.Thread:
        def body() -> None:
            try:
                work()
                finished.append(name)
            except BaseException as error:
                failures.append(error)
                inside.set()

        thread = threading.Thread(target=body, name=name)
        thread.start()
        return thread

    first = run(
        "first", lambda: record(context, report(finding("A-1", "src/a.py")), ref, CONTAINER)
    )
    assert inside.wait(10)
    record(context, elsewhere, other, scan)  # overlaps the first
    assert finished == [] and first.is_alive()
    settling = run("settling", lambda: _answer(context, item, old, AttestationDecision.CONFIRM))
    assert _until(lambda: _advisory_waiters(context) == 1), "the settlement never waited"
    feeding = run(
        "feeding",
        lambda: service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier),
    )
    assert _until(lambda: _advisory_waiters(context) == 2), "the feed write never waited"
    assert finished == [] and settling.is_alive() and feeding.is_alive()
    go.set()
    for thread in (first, settling, feeding):
        thread.join(30)
    assert failures == []
    assert finished[0] == "first" and set(finished) == {"first", "settling", "feeding"}


def test_a_move_committed_while_a_recording_admits_its_finding_waits_for_the_recording(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A settlement reaching the finding a recording has just looked up waits for that
    recording's commit, so the report still reads the identity it named (PR-M's gap, closed),
    on SQLite and PostgreSQL alike."""
    from traust_core.v1.repositories.traust.assessments.occurrence import (
        SqlOccurrenceRepository,
    )

    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, CONTAINER)
    item = _review_of(context, old)
    added = SqlOccurrenceRepository.add
    settled = threading.Event()
    settlers: list[threading.Thread] = []
    committed_first: list[bool] = []

    def settle() -> None:
        _answer(context, item, old, AttestationDecision.CONFIRM)
        settled.set()

    def add(self: Any, row: Any) -> Any:
        if row.finding_id == old and not settlers:
            mover = threading.Thread(target=settle)
            settlers.append(mover)
            mover.start()
            committed_first.append(settled.wait(1))
        return added(self, row)

    monkeypatch.setattr(SqlOccurrenceRepository, "add", add)
    again = record(context, report(held | {"title": "reported again"}), ref, CONTAINER)
    for mover in settlers:
        mover.join(30)
    monkeypatch.setattr(SqlOccurrenceRepository, "add", added)
    assert committed_first == [False] and settled.is_set()
    services = context.services()
    strict = services.findings.intake.row_findings(
        again,
        services.assessment.report(again.id),
        strict=True,
        advisories=services.findings._advisories,
    )
    assert strict == [old]


def test_answering_a_held_move_never_deadlocks_with_a_re_audit_of_its_finding(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: a person answers a held move's review while a re-audit proposes another move
    for the same finding. The answer takes the lock before it locks the finding, as the
    re-audit does, so one waits for the other and neither is aborted."""
    from traust_core.v1.models.findings import ReviewItem
    from traust_core.v1.models.vocabulary import ReviewItemStatus
    from traust_core.v1.services.findings.review import FindingReview

    _postgres_only(context)
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, CONTAINER)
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

    def reauditing() -> None:
        try:
            locked.wait(10)
            api = held | {"locations": [{"path": "package.json"}, {"path": "api/package.json"}]}
            record(context, report(api | {"title": "another re-audit"}), ref, CONTAINER)
        except BaseException as error:
            failures.append(error)

    threads = [
        threading.Thread(target=answering, name="answering"),
        threading.Thread(target=reauditing, name="reauditing"),
    ]
    for thread in threads:
        thread.start()
    threads[1].join(2)
    go.set()
    for thread in threads:
        thread.join(30)
    assert failures == []


def test_a_report_recorded_while_a_move_is_settling_keeps_its_row(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: while a confirmed move is settling (its move written, not yet committed), a
    later audit reports the finding at the identity it still reads. It records after the move,
    so its row binds on the strict door, never naming the finding at an identity it left."""
    _postgres_only(context)
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, CONTAINER)
    item = _review_of(context, old)
    read, go = threading.Event(), threading.Event()
    real = FindingIntake.accept

    def paused(
        self: FindingIntake, assessment_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> IntakeResult:
        if threading.current_thread().name == "settling":  # its move written, not committed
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

    def reporting() -> None:
        try:
            read.wait(10)
            again = held | {"title": "reported again while settling"}
            recorded.append(record(context, report(again), ref, CONTAINER))
        except BaseException as error:
            failures.append(error)

    threads = [
        threading.Thread(target=settling, name="settling"),
        threading.Thread(target=reporting, name="reporting"),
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
    strict = services.findings.intake.row_findings(
        later,
        services.assessment.report(later.id),
        strict=True,
        advisories=services.findings._advisories,
    )
    # recorded after the move, its row reports the identity the finding left: a move of its
    # own, held for review, never the finding at an identity it no longer holds
    with SqlTraustUnitOfWork(context.database) as uow:
        pending = [
            i.id
            for i in uow.review_items.list_for_finding(old)
            if i.reason == "rebaseline_mapping" and i.status == "pending"
        ]
    assert strict == [None] and len(pending) == 1 and pending != [item]


def test_an_unverified_caller_answering_an_unknown_review_is_refused_as_unverified(
    context: Context,
) -> None:
    """An answer from a caller that isn't a verified human is refused before anything reads
    the review it names (the read that picks the settlement's lock), so it can't tell a known
    review from an unknown one."""
    stranger = Principal(identity="someone@example.com", kind=ActorKind.HUMAN, display="someone")
    with pytest.raises(ForbiddenError):
        context.services().attestation.attest(
            uuid4(),
            stranger,
            AttestationDecision.CONFIRM,
            RecordDecision(
                finding_id=uuid4(),
                rationale="probing",
                validity=Validity.CONFIRMED,
                reason="baseline_rewrite",
                occurred_at=datetime(2026, 10, 23, 9, tzinfo=UTC),
            ),
        )


def test_a_clock_behind_the_newest_link_refuses_a_recording_promptly(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A link dated ahead of the database clock (a clock set back since): a recording reading
    links is refused at once, to retry, and stores nothing."""
    _link_ahead(context)
    leads, sleeps = clock_waits(monkeypatch)
    with pytest.raises(ConflictError, match="behind the newest advisory link"):
        record(context, report(_widget("A-1", "src/package.json")), ref, CONTAINER)
    assert (len(leads), sleeps) == (1, [])
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


def test_a_recording_reading_no_link_is_never_held_by_one_ahead(
    context: Context, ref: UUID
) -> None:
    """The twin: a report whose rows state no dependency reads no link, so a link ahead of the
    clock neither delays nor refuses it."""
    _link_ahead(context)
    recorded = record(context, report(finding("A-1", "src/a.py")), ref, CONTAINER)
    assert len(_occurrences(context, recorded.id)) == 1


def test_a_clock_set_back_past_a_link_after_the_check_refuses_the_recording(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recording checked the clock, then it was set back past a link: the audit would be
    dated before a link it read, which a read as of the audit wouldn't see, so the recording
    is refused, to retry, and stores nothing."""
    from traust_core.v1.services.findings import exposures

    _link_ahead(context)
    monkeypatch.setattr(exposures, "wait_past", lambda lead, newest: False)  # the check passed
    with pytest.raises(ConflictError, match="behind an advisory link"):
        record(context, report(_widget("A-1", "package.json")), ref, CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


def test_a_replay_is_never_refused_by_a_link_written_since(context: Context, ref: UUID) -> None:
    """The twin: an exact retry of a recorded report returns its receipt even when a link was
    written since, dated ahead of the clock; it writes nothing, so it reads no link."""
    doc = report(_widget("A-1", "package.json"))
    first = record(context, doc, ref, CONTAINER)
    _link_ahead(context)
    assert record(context, doc, ref, CONTAINER).id == first.id


def _recorded_ahead(context: Context, ref: UUID) -> None:
    audit = record(context, report(_widget("A-1", "package.json")), ref, CONTAINER)
    assert audit.id is not None
    _audit_ahead(context, audit.id)


def test_a_feed_write_dated_before_a_recorded_audit_is_refused(context: Context, ref: UUID) -> None:
    """A feed keeping an advisory while the clock is behind a recorded audit (the clock set
    back since): a link it wrote would be dated before that audit, which would read it as
    already kept, so the feed's write is refused, to retry, and keeps nothing."""
    _recorded_ahead(context, ref)
    with pytest.raises(ConflictError, match="behind the newest recorded assessment"):
        service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.advisories.find_by_identifier(GRPC.identifier) is None


def test_a_feed_row_stored_before_a_recorded_audit_is_refused_after_the_clock_recovers(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The feed compares the times its new rows were stored at, not the clock after: a row
    stored before a recorded audit is refused even when the clock check passed."""
    from traust_core.v1.services import exposure

    _recorded_ahead(context, ref)
    monkeypatch.setattr(exposure, "wait_past", lambda lead, newest: False, raising=False)
    with pytest.raises(ConflictError, match="behind a recorded assessment"):
        service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.advisories.find_by_identifier(GRPC.identifier) is None


def test_a_feed_write_is_never_held_by_an_assessment_no_recording_lock_covers(
    context: Context, ref: UUID
) -> None:
    """The twin: an assessment of a kind whose findings intake never reads (a threat model)
    dated ahead of the clock neither delays nor refuses a feed's write."""
    from tests.v1.services.test_assessment_record import RECORDABLE

    kind, doc = next((k, d) for k, d in RECORDABLE if k == AssessmentKind.THREAT_MODEL_CANONICAL)
    modelled = record(context, doc, ref, kind)
    assert modelled.id is not None
    _audit_ahead(context, modelled.id)
    kept = service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier)
    assert kept is not None and kept.advisory_id is not None


def test_a_link_written_after_a_recording_is_dated_after_its_audit(
    context: Context, ref: UUID
) -> None:
    """The invariant on both engines: a feed write right after a recording dates every row it
    keeps after that audit, so a read as of the audit never sees it."""
    audit = record(context, report(_widget("A-1", "package.json")), ref, CONTAINER)
    service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier)
    with SqlTraustUnitOfWork(context.database) as uow:
        kept = uow.advisories.find_by_identifier(GRPC.identifier)
        stored = uow.assessments.get(audit.id)
        assert kept is not None and kept.id is not None
        links = uow.advisory_packages.list_for_advisory(kept.id)
    assert stored.created_at is not None and kept.created_at is not None
    assert links and all(
        row.created_at is not None and row.created_at > stored.created_at for row in (kept, *links)
    )


def test_a_recording_right_after_a_feed_write_is_dated_after_every_link(
    context: Context, ref: UUID
) -> None:
    """And the other way: a recording reading links right after a feed write is dated after
    every link that write kept, so a read as of its audit sees them all."""
    service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier)
    audit = record(context, report(_widget("A-1", "package.json")), ref, CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        kept = uow.advisories.find_by_identifier(GRPC.identifier)
        stored = uow.assessments.get(audit.id)
        assert kept is not None and kept.id is not None
        links = uow.advisory_packages.list_for_advisory(kept.id)
    assert stored.created_at is not None
    assert all(
        row.created_at is not None and row.created_at < stored.created_at for row in (kept, *links)
    )


def test_a_rebaseline_answer_composed_after_its_finding_is_locked_is_refused(
    context: Context, ref: UUID
) -> None:
    """PostgreSQL: answering a held move's review inside a transaction that already locked the
    finding would wait for the lock while a recording waits for that finding, so it is refused;
    composed after plain reads, the answer settles."""
    from traust_core.v1.errors import RepositoryError

    _postgres_only(context)
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    web = held | {"locations": [{"path": "package.json"}, {"path": "web/package.json"}]}
    record(context, report(web), ref, CONTAINER)
    item = _review_of(context, old)
    services = context.services()
    uow = services.attestation._uow
    with uow.write(), pytest.raises(RepositoryError, match="comes before any row"):
        uow.findings.get_for_update(old)
        _answer_with(services, item, old)
    with uow:
        uow.findings.get(old)
        _answer_with(services, item, old)
        uow.commit()
    with SqlTraustUnitOfWork(context.database) as check:
        assert len(check.decisions.list_moves([old])) == 1


def _answer_with(services: Any, item_id: UUID, finding_id: UUID) -> None:
    from tests.v1.services.test_assessment_reaudit_moves import PERSON

    services.attestation.attest(
        item_id,
        PERSON,
        AttestationDecision.CONFIRM,
        RecordDecision(
            finding_id=finding_id,
            rationale="the same dependency finding at another manifest",
            validity=Validity.CONFIRMED,
            reason="baseline_rewrite",
            occurred_at=datetime(2026, 10, 23, 9, tzinfo=UTC),
        ),
    )


def test_a_lookup_of_a_kept_advisory_never_waits_for_a_recording(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: a feed lookup whose advisory, aliases and package links are all kept writes
    nothing, so it takes no lock and answers while a recording holds it shared."""
    _postgres_only(context)
    service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier)
    inside, go = threading.Event(), threading.Event()
    real = FindingIntake.accept

    def paused(
        self: FindingIntake, assessment_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> IntakeResult:
        if threading.current_thread().name == "first":
            inside.set()
            go.wait(20)
        return real(self, assessment_id, candidates)

    monkeypatch.setattr(FindingIntake, "accept", paused)
    first = threading.Thread(
        target=lambda: record(context, report(finding("A-1", "src/a.py")), ref, CONTAINER),
        name="first",
    )
    first.start()
    try:
        assert inside.wait(10)
        started = time.monotonic()
        again = service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier)
        assert again is not None and again.advisory_id is not None
        assert time.monotonic() - started < 5 and first.is_alive()
    finally:
        go.set()
        first.join(30)


WIDGET = AdvisoryRecord(
    identifier=AdvisoryIdentifier(ADVISORY),
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.NPM,
            name="example-widget",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.0.1")),),
        ),
    ),
)
_WIDGET_SBOM = json.dumps(
    {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/example-widget@1.0.0"}]}
).encode()


def _impact_door(context: Context, ref: UUID) -> tuple[ExposureService, list[ImpactInput]]:
    """The impact door on the context's store, its advisory kept, and the commit's prepared
    scope for it (the commit holds example-widget 1.0.0, in range)."""
    exposure = impact_service(context.database, WIDGET)
    exposure.ingest_sbom(_WIDGET_SBOM, ref)
    kept = exposure.find_advisory(AdvisoryIdentifier(ADVISORY))
    assert kept is not None and kept.advisory_id is not None
    return exposure, list(exposure.prepare(kept.advisory_id, ref))


def _file_scope(exposure: ExposureService, ref: UUID, prepared: Sequence[ImpactInput]) -> UUID:
    """The scope recorded through the impact door; the finding its one verdict filed."""
    [analysis] = exposure.record_scope(ref, prepared, [p.document("1.0.0") for p in prepared])
    assert analysis.finding_id is not None
    return analysis.finding_id


def _held_onto_the_exposure(context: Context, ref: UUID) -> tuple[UUID, UUID]:
    """A path finding (its advisory not kept when first reported) and the review holding its
    move onto the exposure identity a re-audit gives it once the advisory is kept: the
    identity the impact door files for that advisory and package."""
    held = _widget("H-1", "package.json")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    impact_service(context.database, WIDGET).find_advisory(AdvisoryIdentifier(ADVISORY))
    again = held | {"title": "re-audited once its advisory is kept"}
    record(context, report(again), ref, CONTAINER)
    return old, _review_of(context, old)


@pytest.mark.parametrize("door", ["record", "record_scope", "leased record_scope"])
def test_an_impact_filing_takes_the_lock_shared_as_its_first_statement(
    context: Context, ref: UUID, tmp_path: Path, door: str
) -> None:
    """The impact door files findings through intake as recordings do, so its transaction
    takes the lock shared before any other statement, the order's lock included (pg_locks
    shows it held right after the first statement); SQLite takes write intent first."""
    postgres = context.database.dialect.name == "postgresql"
    if door == "leased record_scope":
        exposure, ops, _, ref, repository_id = _order_bound(context.database, tmp_path)
        answer = exposure.impact(CVE)
        assert answer.advisory_id is not None
        prepared = exposure.prepare(answer.advisory_id, ref)
        held = ops.start(
            OrderRequest(
                asset=AssetName("impact_evidence"), priority=30, repository_id=repository_id
            ),
            OPERATOR,
            W1,
            LEASE,
        )
        with _transactions(context.database) as seen:
            exposure.record_scope(
                ref,
                prepared,
                [p.document("4.17.20") for p in prepared],
                run_order_id=held.id,
                worker=W1,
                lease_generation=held.lease_generation,
            )
    else:
        exposure, prepared = _impact_door(context, ref)
        with _transactions(context.database) as seen:
            if door == "record":
                [item] = prepared
                exposure.record(ref, item.document("1.0.0"), impact_provenance())
            else:
                _file_scope(exposure, ref, prepared)
    [filed] = [t for t in seen if "assessment" in t.inserted]
    assert "occurrence" in filed.inserted
    _first(filed, "ShareLock", postgres)


def test_an_impact_filing_while_a_held_move_settles_waits_and_files_the_moved_finding(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A held move onto an exposure identity is settling (its move written, not committed)
    when the impact door files that exposure. The filing waits for the settlement's commit,
    then files the moved finding: never a second finding at the identity, nor a refused
    insert. The re-audit holding the move still binds it."""
    old, item = _held_onto_the_exposure(context, ref)
    exposure, prepared = _impact_door(context, ref)
    settling, go = threading.Event(), threading.Event()
    real = FindingIntake.accept

    def paused(
        self: FindingIntake, assessment_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> IntakeResult:
        if threading.current_thread().name == "settling":  # its move written, not committed
            settling.set()
            go.wait(10)
        return real(self, assessment_id, candidates)

    monkeypatch.setattr(FindingIntake, "accept", paused)
    filed: list[UUID] = []
    failures: list[BaseException] = []

    def settle() -> None:
        try:
            _answer(context, item, old, AttestationDecision.CONFIRM)
        except BaseException as error:
            failures.append(error)
            settling.set()

    def file() -> None:
        try:
            settling.wait(10)
            filed.append(_file_scope(exposure, ref, prepared))
        except BaseException as error:
            failures.append(error)

    threads = [
        threading.Thread(target=settle, name="settling"),
        threading.Thread(target=file, name="filing"),
    ]
    for thread in threads:
        thread.start()
    threads[1].join(2)  # without the lock the filing runs while the move is settling
    waited = threads[1].is_alive()
    go.set()
    for thread in threads:
        thread.join(30)
    assert failures == []
    with SqlTraustUnitOfWork(context.database) as uow:
        moved = uow.findings.get(old)
        at_identity = [
            f.id
            for f in uow.findings.list_for_repository(moved.repository_id)
            if (f.fingerprint_algo, f.fingerprint) == (moved.fingerprint_algo, moved.fingerprint)
        ]
    assert moved.fingerprint_algo == "exposure-v1"
    assert filed == [old] and at_identity == [old]
    assert waited or context.database.dialect.name == "sqlite"


def test_an_impact_filing_during_a_feed_link_write_waits_for_it(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: while a feed is writing another advisory's links, the impact door's filing
    waits for the lock until the feed commits, then files."""
    _postgres_only(context)
    exposure, prepared = _impact_door(context, ref)
    inside, go = threading.Event(), threading.Event()
    real = ExposureService._after_recordings

    def paused(self: ExposureService, written: Sequence[Any]) -> None:
        real(self, written)
        if threading.current_thread().name == "feeding":  # its links written, not committed
            inside.set()
            go.wait(20)

    monkeypatch.setattr(ExposureService, "_after_recordings", paused)
    finished: list[str] = []
    failures: list[BaseException] = []

    def run(name: str, work: Callable[[], object]) -> threading.Thread:
        def body() -> None:
            try:
                work()
                finished.append(name)
            except BaseException as error:
                failures.append(error)
                inside.set()

        thread = threading.Thread(target=body, name=name)
        thread.start()
        return thread

    feeding = run(
        "feeding",
        lambda: service(context.database, FakeLookup(GRPC)).find_advisory(GRPC.identifier),
    )
    try:
        assert inside.wait(10)
        filing = run("filing", lambda: _file_scope(exposure, ref, prepared))
        assert _until(lambda: _advisory_waiters(context) == 1), "the impact filing never waited"
        assert finished == [] and filing.is_alive()
    finally:
        go.set()
        feeding.join(30)
    filing.join(30)
    assert failures == []
    assert finished == ["feeding", "filing"]


def test_an_impact_scope_and_an_audit_of_another_schema_overlap(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: the impact door takes the lock shared, so while an impact scope is inside
    its transaction a report's recording runs to its end; a settlement waits for the scope's
    commit, then finishes."""
    _postgres_only(context)
    held = finding("H-1", "src/h.py")
    (old,) = _occurrences(context, record(context, report(held), ref, CONTAINER).id)
    wider = held | {"locations": [{"path": "src/h.py"}, {"path": "src/i.py"}]}
    record(context, report(wider), ref, CONTAINER)
    item = _review_of(context, old)
    other = _second_repository(context)
    exposure, prepared = _impact_door(context, ref)
    inside, go = threading.Event(), threading.Event()
    real = FindingIntake.accept

    def paused(
        self: FindingIntake, assessment_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> IntakeResult:
        if threading.current_thread().name == "impact":
            inside.set()
            go.wait(20)
        return real(self, assessment_id, candidates)

    monkeypatch.setattr(FindingIntake, "accept", paused)
    finished: list[str] = []
    failures: list[BaseException] = []

    def run(name: str, work: Callable[[], object]) -> threading.Thread:
        def body() -> None:
            try:
                work()
                finished.append(name)
            except BaseException as error:
                failures.append(error)
                inside.set()

        thread = threading.Thread(target=body, name=name)
        thread.start()
        return thread

    impact = run("impact", lambda: _file_scope(exposure, ref, prepared))
    try:
        assert inside.wait(10)
        record(context, report(finding("A-1", "src/a.py")), other, CONTAINER)  # overlaps it
        assert finished == [] and impact.is_alive()
        settling = run("settling", lambda: _answer(context, item, old, AttestationDecision.CONFIRM))
        assert _until(lambda: _advisory_waiters(context) == 1), "the settlement never waited"
        assert finished == [] and settling.is_alive()
    finally:
        go.set()
        impact.join(30)
    settling.join(30)
    assert failures == []
    assert finished == ["impact", "settling"]


def test_an_impact_filing_reads_no_link_so_one_ahead_of_the_clock_never_holds_it(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The clock rule's twin for the impact door: a filing's identity is its kept advisory and
    the package the document names, never a stored link (`reads_links`), and no read binds an
    impact analysis as of its audit. A link dated ahead of the clock neither delays nor
    refuses it."""
    _link_ahead(context)
    exposure, prepared = _impact_door(context, ref)
    _, sleeps = clock_waits(monkeypatch)
    filed = _file_scope(exposure, ref, prepared)
    assert sleeps == []
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.findings.get(filed).fingerprint_algo == "exposure-v1"
