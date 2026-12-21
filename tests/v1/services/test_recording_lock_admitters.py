"""C1's recording lock on the remaining finding doors: a scanner run, a below-range review and a
verification's regressions file findings through intake, so each takes the lock shared as an
audit recording does; a claim correction moves a finding's identity, so it takes the lock alone
as a settlement does. Each takes it as its transaction's first statement."""

from __future__ import annotations

import ast
import json
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services import test_assessment_record as recording
from tests.v1.services import test_verification as verifying
from tests.v1.services.findings.test_decisions import ADMIN
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import _store_advisory, finding, report
from tests.v1.services.test_assessment_record_packages import ADVISORY, _distro, _filed
from tests.v1.services.test_below_range_lane import (
    CASE,
    PROVENANCE,
    Lane,
    go_lane,
    review,
    verdicts,
)
from tests.v1.services.test_identity_moves import _answer, _occurrences, _review_of
from tests.v1.services.test_recording_lock import (
    _advisory_waiters,
    _first,
    _postgres_only,
    _second_repository,
    _transactions,
    _until,
)
from traust_core.v1.context import Context
from traust_core.v1.errors import ConfigError
from traust_core.v1.models.artifacts import BelowRangeVerdictsArtifact, ReportArtifact
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.attestation import AttestationDecision
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.dependencies import AdvisoryIdentifier
from traust_core.v1.models.findings import CandidateFormat, FindingCandidate, IntakeResult, Label
from traust_core.v1.models.remediation import Verification
from traust_core.v1.models.vocabulary import SourceType
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.unit_of_work import RecordingLock
from traust_core.v1.services.findings.exposures import with_exposures
from traust_core.v1.services.findings.intake import FindingIntake
from traust_core.v1.services.ledger import LedgerConfig

engine, context, ref = recording.engine, recording.context, recording.ref

CONTAINER = AssessmentKind.CONTAINER
CODE = AssessmentKind.SECURE_CODE_CANONICAL
LIB_ADVISORY = "GHSA-test-0001"
NARROWED = finding("H-1", "src/h.py")
WIDE = NARROWED | {"locations": [{"path": "src/h.py"}, {"path": "src/i.py"}]}
CORRECTED = {"cwes": ["CWE-120"], "locations": [{"path": "corrected/buffer.c"}]}


def _sarif(path: str, cwe: str = "CWE-250", label: str = "S-1") -> bytes:
    """One scanner hit: its identity is its CWE at its one path, as a report row's is."""
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "example-scanner",
                            "version": "1.0.0",
                            "rules": [{"id": "root", "properties": {"tags": [cwe]}}],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "root",
                            "guid": label,
                            "level": "error",
                            "message": {"text": "runs as root"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": path},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    ).encode()


def _scan(context: Context, ref: UUID, raw: bytes) -> IntakeResult:
    provenance = Provenance(
        run_id=uuid4(), source=SourceType.VULN_SCAN_REPORT, occurred_at=recording.WHEN
    )
    return context.services().assessment.record_scan(ref, raw, CandidateFormat.SARIF, provenance)[1]


def _narrowing(context: Context, ref: UUID) -> tuple[UUID, UUID]:
    """A finding at two paths and the review holding its move onto one of them, which a
    re-audit reports alone: the identity a scanner hit or a regression at that path files."""
    (old,) = _occurrences(context, record(context, report(WIDE), ref, CONTAINER).id)
    record(context, report(NARROWED | {"title": "re-audited at one path"}), ref, CONTAINER)
    return old, _review_of(context, old)


def _lib_row(label: str) -> dict[str, object]:
    """A report row stating the below-range lane's dependency (no ecosystem: filed by its path
    until its advisory is kept)."""
    return finding(
        label,
        "go.mod",
        title=f"{LIB_ADVISORY} in example.com/lib",
        category="supply-chain",
        cwes=["CWE-1395"],
        dependency={
            "advisory": LIB_ADVISORY,
            "module": "example.com/lib",
            "installed_version": "v1.4.0",
        },
    )


def _below_range(context: Context, tmp_path: Path) -> tuple[Lane, UUID, BelowRangeVerdictsArtifact]:
    """The below-range lane on the context's store, its repository's default ref, and the
    applicable review of the lane's one case; the advisory not kept yet."""
    lane = go_lane(context.database)
    repository_id = lane.repository()
    with SqlTraustUnitOfWork(context.database) as uow:
        [head] = [r for r in uow.repository_refs.list_for(repository_id) if r.is_default]
    assert head.id is not None
    scan = lane.service().scan(repository_id, tmp_path)
    return lane, head.id, verdicts(scan.assessment_id, review())


def _file_review(lane: Lane, doc: BelowRangeVerdictsArtifact) -> UUID:
    """The finding the review's one applicable case files."""
    return lane.service().record(doc, PROVENANCE).findings[CASE]


def _verifying(context: Context, tmp_path: Path) -> tuple[Context, verifying.World]:
    """A verification door on the context's store (its own context, as the verification tests
    wire it) and a world: confirmed findings on a default branch, a patched commit."""
    verifier = verifying.make_context(context.database, tmp_path / "verify")
    world = verifying.World(context.database, patched_name="main")
    verifying.audited(context.database, world, world.base)
    return verifier, world


REGRESSION = {
    "id": "EXAMPLE_SERVICE-89abcde-REG-002",
    "title": "H-1 runs as root",
    "severity": "high",
    "cwes": ["CWE-250"],
    "locations": [{"path": "src/h.py"}],
    "description": "The patched image still runs its entrypoint as root.",
    "remediation": "Set a non-root USER in the image.",
    "introduced_by": "89abcde",
}


def _verify(verifier: Context, world: verifying.World) -> Verification:
    """A verification of the world's findings stating one regression (`REGRESSION`)."""
    return verifier.services().verification.record(
        verifying.report(world, regressions=[REGRESSION]), verifying.provenance()
    )


def _claim_correction(context: Context, ref: UUID) -> tuple[UUID, UUID]:
    """A finding a secure-code report admitted and a pending correction of its claim (another
    weakness at another path): its accepting moves the finding onto that identity."""
    with SqlTraustUnitOfWork(context.database) as uow:
        head = uow.repository_refs.get(ref)
        url = uow.repositories.get(head.repository_id).url
    body = json.loads(report(finding("C-1", "src/buffer.c"), kind=CODE).payload)
    body["metadata"] |= {"repository": url, "commit": head.sha}
    original = ReportArtifact.from_document(body)
    audit = record(context, original, ref, CODE)
    (finding_id,) = _occurrences(context, audit.id)
    body = json.loads(original.payload)
    body["findings"][0].update(CORRECTED)
    item = context.services().findings.request_claim_correction(
        finding_id,
        audit.id,
        ReportArtifact.from_document(body),
        Label("C-1"),
        ticket="SEC-417",
        rationale="Reviewed the original report and corrected its claim.",
        principal=ADMIN,
    )
    assert item.id is not None
    return finding_id, item.id


def _correct(context: Context, item_id: UUID) -> UUID:
    return (
        context.services()
        .findings.correct_claim(
            item_id,
            ticket="SEC-417",
            rationale="Reviewed the exact retained claim against the original evidence.",
            principal=ADMIN,
        )
        .finding.id
    )  # type: ignore[return-value]


def _one_at_its_identity(context: Context, finding_id: UUID) -> list[UUID]:
    """Every finding of its repository at the identity `finding_id` now holds."""
    with SqlTraustUnitOfWork(context.database) as uow:
        held = uow.findings.get(finding_id)
        return [
            f.id  # type: ignore[misc]
            for f in uow.findings.list_for_repository(held.repository_id)
            if (f.fingerprint_algo, f.fingerprint) == (held.fingerprint_algo, held.fingerprint)
        ]


# the lock is each transaction's first statement


@pytest.mark.parametrize(
    ("door", "table", "mode"),
    [
        ("scanner", "assessment", "ShareLock"),
        ("below-range", "occurrence", "ShareLock"),
        ("verification", "assessment", "ShareLock"),
        ("leased verification", "assessment", "ShareLock"),
        ("claim correction", "decision", "ExclusiveLock"),
    ],
)
def test_each_door_takes_the_lock_as_its_first_statement(
    context: Context, ref: UUID, tmp_path: Path, door: str, table: str, mode: str
) -> None:
    """A filer takes the lock shared and a mover alone, before any other statement of the
    transaction that files or moves (pg_locks shows it held right after that statement; a
    leased verification's order lock comes after it); SQLite takes write intent first."""
    postgres = context.database.dialect.name == "postgresql"
    work: Callable[[], object]
    if door == "scanner":
        work = lambda: _scan(context, ref, _sarif("src/a.py"))  # noqa: E731
    elif door == "below-range":
        lane, _, review_doc = _below_range(context, tmp_path)
        work = lambda: _file_review(lane, review_doc)  # noqa: E731
    elif door == "verification":
        verifier, world = _verifying(context, tmp_path)
        work = lambda: _verify(verifier, world)  # noqa: E731
    elif door == "leased verification":
        verifier, world = _verifying(context, tmp_path)
        verifier.config = verifier.config.model_copy(update={"ledger": LedgerConfig()})
        order = verifying.start_verification(verifier, world)
        assert order.id is not None
        origin = verifying.provenance().model_copy(update={"run_id": order.id})
        doc = verifying.report(world, regressions=[REGRESSION])
        work = lambda: verifier.services().verification.record_order(  # noqa: E731
            doc, origin, order.id, verifying.OWNER, lease_generation=order.lease_generation
        )
    else:
        _, item = _claim_correction(context, ref)
        work = lambda: _correct(context, item)  # noqa: E731
    with _transactions(context.database) as seen:
        work()
    [filed] = [t for t in seen if table in t.inserted and "occurrence" in t.inserted] or [
        t for t in seen if table in t.inserted
    ]
    _first(filed, mode, postgres)


# a door racing a settlement or a recording of the same finding


def _while_held(
    context: Context,
    holder: Callable[[], object],
    pause: tuple[type, str],
    racer: Callable[[], object],
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[bool, list[object], list[BaseException]]:
    """Run `racer` while `holder` is inside its transaction, paused at `pause` (an attribute on
    a class, wrapped on the holder's thread only); whether `racer` waited for the recording lock
    meanwhile, what each returned and what either raised."""
    owner, name = pause
    real = getattr(owner, name)
    inside, go = threading.Event(), threading.Event()

    def paused(*args: object, **kwargs: object) -> object:
        if threading.current_thread().name == "holder" and not inside.is_set():
            inside.set()
            go.wait(20)
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, name, paused)
    results: list[object] = []
    failures: list[BaseException] = []

    def run(name: str, work: Callable[[], object]) -> threading.Thread:
        def body() -> None:
            try:
                results.append(work())
            except BaseException as error:
                failures.append(error)
                inside.set()

        thread = threading.Thread(target=body, name=name)
        thread.start()
        return thread

    holding = run("holder", holder)
    racing = None
    try:
        assert inside.wait(20)
        racing = run("racer", racer)
        waited = _until(lambda: _advisory_waiters(context) == 1, 5)
    finally:
        go.set()
        holding.join(30)
        if racing is not None:
            racing.join(30)
    monkeypatch.setattr(owner, name, real)
    return waited, results, failures


def _settling(
    context: Context, old: UUID, item: UUID
) -> tuple[Callable[[], object], tuple[type, str]]:
    """A held move's settlement, paused once its move is written (at its own intake)."""
    return (lambda: _answer(context, item, old, AttestationDecision.CONFIRM)), (
        FindingIntake,
        "accept",
    )


def test_a_scanner_hit_filed_while_a_held_move_settles_waits_and_files_the_moved_finding(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: a scanner hit at the identity a held move is settling onto waits for the
    settlement's commit, then files the moved finding: never a second finding there."""
    _postgres_only(context)
    old, item = _narrowing(context, ref)
    holder, pause = _settling(context, old, item)
    waited, results, failures = _while_held(
        context,
        holder,
        pause,
        lambda: _scan(context, ref, _sarif("src/h.py")).findings[Label("S-1")],
        monkeypatch,
    )
    assert failures == []
    assert waited, "the scanner run never waited"
    assert old in results and _one_at_its_identity(context, old) == [old]


def test_a_below_range_finding_filed_while_a_held_move_settles_waits_and_files_it(
    context: Context, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: a below-range review filing the exposure a held move is settling onto waits
    for the settlement's commit, then files the moved finding: never a second finding there."""
    _postgres_only(context)
    lane, head, review_doc = _below_range(context, tmp_path)
    (old,) = _occurrences(context, record(context, report(_lib_row("H-1")), head, CONTAINER).id)
    lane.service()._exposure.find_advisory(AdvisoryIdentifier(LIB_ADVISORY))
    again = _lib_row("H-1") | {"title": "re-audited once its advisory is kept"}
    record(context, report(again), head, CONTAINER)
    holder, pause = _settling(context, old, _review_of(context, old))
    waited, results, failures = _while_held(
        context, holder, pause, lambda: _file_review(lane, review_doc), monkeypatch
    )
    assert failures == []
    assert waited, "the below-range review never waited"
    assert old in results and _one_at_its_identity(context, old) == [old]


def test_a_below_range_review_composed_into_a_callers_transaction_files(
    context: Context, tmp_path: Path
) -> None:
    """A caller composing the review into its own open transaction: the review writes nothing
    before the lock (its advisory keeping, then the lock, then its assessment and findings),
    so the lock is never refused for a row the review itself wrote."""
    lane, _, review_doc = _below_range(context, tmp_path)
    service = lane.service()
    uow = service._recording().intake._uow
    with uow:
        outcome = service.record(review_doc, PROVENANCE)
        uow.commit()
    assert list(outcome.findings) == [CASE]
    with SqlTraustUnitOfWork(context.database) as check:
        assert check.findings.get(outcome.findings[CASE]).fingerprint_algo == "exposure-v1"


def test_a_regression_filed_while_a_held_move_settles_waits_and_files_the_moved_finding(
    context: Context, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: a verification's regression at the identity a held move is settling onto
    waits for the settlement's commit, then files the moved finding: never a second there."""
    _postgres_only(context)
    verifier, world = _verifying(context, tmp_path)
    old, item = _narrowing(verifier, world.base.id)
    holder, pause = _settling(verifier, old, item)

    def regressions() -> object:
        return _verify(verifier, world).regression_ids

    waited, results, failures = _while_held(context, holder, pause, regressions, monkeypatch)
    assert failures == []
    assert waited, "the verification never waited"
    assert (old,) in results and _one_at_its_identity(context, old) == [old]


def test_a_recording_while_a_claim_correction_moves_its_finding_waits_and_binds_it(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: an audit reporting the corrected claim's identity while the correction is
    moving the finding there (moved, not committed) waits for the correction's commit, then
    admits the corrected finding: never a second finding at its new identity."""
    from traust_core.v1.repositories.traust.findings.review_item import SqlReviewItemRepository

    _postgres_only(context)
    finding_id, item = _claim_correction(context, ref)
    corrected = finding("R-1", "corrected/buffer.c") | CORRECTED
    waited, results, failures = _while_held(
        context,
        lambda: _correct(context, item),
        (SqlReviewItemRepository, "update"),  # its fingerprint written, not committed
        lambda: _occurrences(context, record(context, report(corrected), ref, CONTAINER).id),
        monkeypatch,
    )
    assert failures == []
    assert waited, "the recording never waited"
    assert {finding_id} in results and _one_at_its_identity(context, finding_id) == [finding_id]


# the shared filers overlap audit recordings


@pytest.mark.parametrize("door", ["scanner", "below-range", "verification"])
def test_a_filer_overlaps_an_audit_recording_of_another_schema(
    context: Context, ref: UUID, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: str
) -> None:
    """PostgreSQL: while an audit recording is inside its transaction (sharing the lock), each
    filer runs to its end, sharing the lock too: it never waits for a recording."""
    _postgres_only(context)
    other = _second_repository(context)
    work: Callable[[], object]
    if door == "scanner":
        work = lambda: _scan(context, ref, _sarif("src/a.py"))  # noqa: E731
    elif door == "below-range":
        lane, _, review_doc = _below_range(context, tmp_path)
        work = lambda: _file_review(lane, review_doc)  # noqa: E731
        # kept first: keeping it is a feed write, which waits for every recording
        lane.service()._exposure.find_advisory(AdvisoryIdentifier(LIB_ADVISORY))
    else:
        verifier, world = _verifying(context, tmp_path)
        work = lambda: _verify(verifier, world)  # noqa: E731
    inside, go = threading.Event(), threading.Event()
    real = FindingIntake.accept

    def paused(
        self: FindingIntake, assessment_id: UUID, candidates: Sequence[FindingCandidate]
    ) -> IntakeResult:
        if threading.current_thread().name == "recording":
            inside.set()
            go.wait(20)
        return real(self, assessment_id, candidates)

    monkeypatch.setattr(FindingIntake, "accept", paused)
    audit = threading.Thread(
        target=lambda: record(context, report(finding("A-1", "src/a.py")), other, CONTAINER),
        name="recording",
    )
    audit.start()
    try:
        assert inside.wait(20)
        with _transactions(context.database) as seen:
            work()
        assert audit.is_alive()
    finally:
        go.set()
        audit.join(30)
    [filed] = [t for t in seen if "occurrence" in t.inserted]
    _first(filed, "ShareLock", True)


# a distribution's claim (`FindingIntake._rekey`) moves a finding under its caller's lock


def _legacy_claim(context: Context, ref: UUID) -> tuple[UUID, UUID, list[FindingCandidate]]:
    """A finding filed before Core recorded a finding's package (as 0011 leaves one), an audit of
    its repository, and a distro row whose intake claims it (D37): taking it in rekeys the
    finding onto that distribution's key."""
    _store_advisory(context, ADVISORY)
    (legacy,) = _filed(context, ref, _distro("R-1", "Containerfile"))
    claim = report(_distro("R-1", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-1"))
    with SqlTraustUnitOfWork(context.database) as uow:
        table = uow.findings.table
        uow.connection.execute(
            table.update().where(table.c.id == legacy.id).values(package_id=None)
        )
        head = uow.repository_refs.get(ref)
        audit = Seed(uow).assessment(head, kind=CONTAINER, occurred_at=recording.WHEN)
        uow.commit()
    assert legacy.id is not None and audit.id is not None
    stated = FindingCandidate.of_report(claim.findings, head.repository_id)
    advisories = context.services().findings._advisories
    return legacy.id, audit.id, with_exposures(claim, stated, advisories)


def _moves(context: Context, finding_id: UUID) -> int:
    with SqlTraustUnitOfWork(context.database) as uow:
        return len(uow.decisions.list_moves([finding_id]))


def test_a_distribution_claim_taken_in_with_no_recording_lock_is_refused(
    context: Context, ref: UUID
) -> None:
    """Intake that would rekey a legacy finding without the recording lock held is refused
    before anything moves: every door that takes findings in holds the lock."""
    legacy, audit, candidates = _legacy_claim(context, ref)
    intake = context.services().findings.intake
    with pytest.raises(ConfigError, match="under the recording lock"):
        intake.accept(audit, candidates)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.findings.get(legacy).distribution is None
    assert _moves(context, legacy) == 0


@pytest.mark.parametrize("mode", [RecordingLock.SHARED, RecordingLock.EXCLUSIVE])
def test_a_distribution_claim_rekeys_under_its_callers_lock_shared_or_alone(
    context: Context, ref: UUID, mode: RecordingLock
) -> None:
    """The claim runs under whichever lock its caller holds: shared in a recording, alone in a
    settlement. It moves the legacy finding onto the distribution's key and records the move."""
    legacy, audit, candidates = _legacy_claim(context, ref)
    intake = context.services().findings.intake
    with intake._uow.write(mode) as uow:
        taken = intake.accept(audit, candidates)
        uow.commit()
    assert taken.findings[Label("R-1")] == legacy
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.findings.get(legacy).distribution == "example"
    assert _moves(context, legacy) == 1


# Every door that takes findings in, each taking the recording lock first (its lock-first test
# above, #647's and #652's); a new caller of `FindingIntake.accept` is reviewed here first.
_LOCKED_DOORS = frozenset(
    {
        ("assessment.py", "record_scan"),
        ("assessment.py", "_record_findings"),
        ("below_range.py", "record"),
        ("exposure.py", "_record_impact_member"),
        ("remediation.py", "_record"),
        ("findings/service.py", "settle_move"),
    }
)


def _named(receiver: ast.expr) -> str | None:
    """The name a call's receiver goes by: `intake`, `self._intake`, `store.intake` alike."""
    if isinstance(receiver, ast.Attribute):
        return receiver.attr
    return receiver.id if isinstance(receiver, ast.Name) else None


def test_every_caller_of_intake_is_a_door_that_takes_the_recording_lock() -> None:
    """Intake may rekey a finding, a move that needs the recording lock held (`_rekey` refuses
    without it). Every function in `src` calling `FindingIntake.accept` is one of the doors that
    take the lock first, so a new caller fails here until it takes the lock and is listed."""
    services = Path(recording.__file__).parents[3] / "src" / "traust_core" / "v1" / "services"
    callers = set()
    for path in services.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for call in ast.walk(function):
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "accept"
                    and _named(call.func.value) in ("intake", "_intake")
                ):
                    callers.add((path.relative_to(services).as_posix(), function.name))
    assert callers == _LOCKED_DOORS
