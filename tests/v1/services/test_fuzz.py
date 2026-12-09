"""A fuzz run recorded as an assessment of kind `fuzz` holding its fuzz report: crashers taken in
as findings through FindingIntake (one naming a finding confirms it), and the validation-fuzz view
over each target's latest run."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_record import WHEN, fixture
from traust_core.v1.context import Context
from traust_core.v1.errors import (
    ConfigError,
    NotFoundError,
    ServiceError,
    ValidationError,
    ViewContractError,
)
from traust_core.v1.models.artifacts import FuzzReportArtifact, IsolationReviewArtifact
from traust_core.v1.models.assessment import Assessment, AssessmentKind
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.findings import AssessedJudgment, Decision, FindingCandidate
from traust_core.v1.models.insight import ValidationFuzz, ViewFilter, ViewName
from traust_core.v1.models.operations import RunOrder, WorkerId
from traust_core.v1.models.validation import ValidationRollup
from traust_core.v1.models.vocabulary import DispositionAssurance, SourceType, Validity
from traust_core.v1.rendering.markdown import MarkdownRenderer
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.traust.findings.decision import SqlDecisionRepository
from traust_core.v1.services.artifact_publishing import PublishSpec, PublishSpecs
from traust_core.v1.services.assessment import AssessmentService
from traust_core.v1.services.findings.decisions import FindingDecisions
from traust_core.v1.services.findings.intake import FindingIntake
from traust_core.v1.services.fuzz import FuzzHarnessReferences
from traust_core.v1.services.lint import LintContext
from traust_core.v1.services.validation import ValidationService

engine, context = recording.engine, recording.context

BODY: dict[str, Any] = json.loads(fixture("assessments/widget-fuzz-report.json"))
CRASHER: dict[str, Any] = BODY["crashers"][0]


def report(*crashers: dict[str, Any], **changes: Any) -> FuzzReportArtifact:
    return FuzzReportArtifact.from_document({**BODY, "crashers": list(crashers), **changes})


def crasher(label: str, *drop: str, **changes: Any) -> dict[str, Any]:
    return {k: v for k, v in {**CRASHER, "id": label, **changes}.items() if k not in drop}


@pytest.fixture
def ref(engine: Engine) -> UUID:
    with SqlTraustUnitOfWork(engine) as uow:
        saved = Seed(uow).repository_ref(is_default=True)
        uow.commit()
    assert saved.id is not None
    return saved.id


def record(
    context: Context,
    doc: FuzzReportArtifact,
    ref: UUID,
    at: Any = WHEN,
    *,
    order: RunOrder | None = None,
) -> Assessment:
    return context.services().assessment.record(
        doc,
        ref,
        AssessmentKind.FUZZ,
        "skill:create-fuzzing",
        "0.1.0",
        Provenance(run_id=uuid4(), source=SourceType.INTERACTIVE, occurred_at=at),
        run_order_id=order.id if order else None,
        worker=WorkerId("machine:runner") if order else None,
        lease_generation=order.lease_generation if order else None,
    )


def occurrences(context: Context, assessment: Assessment) -> dict[UUID, str]:
    """Per finding the assessment reported: its title."""
    assert assessment.id is not None
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.occurrences.list_for_assessment(assessment.id)
        return {
            f.id: f.title  # type: ignore[misc]
            for f in uow.findings.list_by_ids([o.finding_id for o in found])
        }


def finding_count(context: Context, ref: UUID) -> int:
    with SqlTraustUnitOfWork(context.database) as uow:
        return len(uow.findings.list_for_repository(uow.repository_refs.get(ref).repository_id))


def test_a_fuzz_run_takes_its_crashers_in_as_findings(context: Context, ref: UUID) -> None:
    doc = FuzzReportArtifact.parse(fixture("assessments/widget-fuzz-report.json"))
    assessment = record(context, doc, ref)

    assert assessment.kind == AssessmentKind.FUZZ
    [(finding_id, title)] = occurrences(context, assessment).items()
    assert title == CRASHER["title"]
    view = context.services().findings.list_by_ids([finding_id])[0]
    assert list(view.cwes) == ["CWE-129"]


def test_the_same_run_again_adds_nothing(context: Context, ref: UUID) -> None:
    doc = report(crasher("C-1"))
    first, again = record(context, doc, ref), record(context, doc, ref)
    assert again.id == first.id
    assert finding_count(context, ref) == 1


def test_a_clean_run_records_no_finding(context: Context, ref: UUID) -> None:
    assessment = record(context, report(), ref)
    assert occurrences(context, assessment) == {}
    assert finding_count(context, ref) == 0


def test_a_leased_fuzz_run_needs_a_ledger_only_for_a_reproduced_finding(
    context: Context, ref: UUID
) -> None:
    run = recording.order(context, ref)
    with pytest.raises(ServiceError, match="requires a ledger"):
        record(context, report(crasher("C-1")), ref, order=run)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.artifacts.latest_imported(FuzzReportArtifact.schema) is None
    assert finding_count(context, ref) == 0

    clean = record(context, report(), ref, order=run)
    assert clean.run_order_id == run.id
    assert occurrences(context, clean) == {}


def test_a_crasher_naming_a_finding_confirms_it_rather_than_minting_one(
    context: Context, ref: UUID
) -> None:
    first = record(context, report(crasher("C-1")), ref)
    [(finding_id, _)] = occurrences(context, first).items()
    confirming = crasher("C-9", "location", title="reproduced", cwes=[])
    later = record(
        context, report({**confirming, "finding_id": str(finding_id)}), ref, WHEN + timedelta(1)
    )

    assert list(occurrences(context, later)) == [finding_id]
    assert finding_count(context, ref) == 1


def test_a_crasher_confirming_another_repositorys_finding_is_refused(
    context: Context, ref: UUID
) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        other = seed.repository_ref(seed.repository(url="https://github.com/org/other"))
        uow.commit()
    assert other.id is not None
    recorded = record(context, report(crasher("C-1")), other.id)
    [finding_id] = occurrences(context, recorded)
    with pytest.raises(ValidationError, match=r"confirms finding .* of repository"):
        record(context, report(crasher("C-2", finding_id=str(finding_id))), ref)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


def test_a_crasher_confirming_an_unknown_finding_records_nothing(
    context: Context, ref: UUID
) -> None:
    with pytest.raises(NotFoundError):
        record(context, report(crasher("C-1", finding_id=str(uuid4()))), ref)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


def test_a_new_crasher_without_a_location_is_refused(context: Context, ref: UUID) -> None:
    with pytest.raises(ValidationError, match="no usable location"):
        record(context, report(crasher("C-1", "location")), ref)
    assert finding_count(context, ref) == 0


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        (report(crasher("C-1", harness="FuzzMissing")), "does not match any target harness"),
        (report(crasher("C-1"), crasher("C-1")), "crasher id 'C-1' is not unique"),
        (
            report(
                target={
                    **BODY["target"],
                    "harnesses": [BODY["target"]["harnesses"][0]] * 2,
                }
            ),
            "harness name 'FuzzParseRange' is not unique",
        ),
    ],
    ids=["unknown-harness", "duplicate-crasher", "duplicate-harness"],
)
def test_a_report_failing_its_gate_is_refused(
    context: Context, ref: UUID, doc: FuzzReportArtifact, message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        record(context, doc, ref)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


def test_the_gate_checks_only_fuzz_reports() -> None:
    other = IsolationReviewArtifact.parse(fixture("assessments/widget-isolation-review.json"))
    with pytest.raises(ValidationError, match="checks fuzz reports"):
        FuzzHarnessReferences().check(other, LintContext())


def view(context: Context, **scope: Any) -> ValidationFuzz:
    model = context.services().insight.build(ViewName.VALIDATION_FUZZ, ViewFilter(**scope))
    assert isinstance(model, ValidationFuzz)
    return model


def test_the_view_is_each_targets_latest_run(context: Context, ref: UUID) -> None:
    record(context, report(crasher("C-1")), ref)
    latest = record(
        context,
        report(
            crasher("C-2", "cvss", severity_proposal="low"),
            crasher("C-3", location={"path": "api/v1/other.go"}),
        ),
        ref,
        WHEN + timedelta(1),
    )
    other_target = record(
        context, report(target={**BODY["target"], "id": "widget-refined"}), ref, WHEN
    )

    model = view(context)

    assert [(t.target, t.assessment_id, t.crashers) for t in model.targets] == [
        ("widget-operator", latest.id, 2),
        ("widget-refined", other_target.id, 0),
    ]
    first = model.targets[0]
    assert (first.engines, dict(first.outcomes), first.execs) == (
        ("go_native",),
        {"crashed": 1, "clean": 1},
        4812330,
    )
    assert (first.lines_covered, first.lines_total, first.gaps) == (812, 1540, 2)
    assert [c.crasher for c in model.crashers] == ["C-3", "C-2"]  # CVSS, then severity
    assert [(g.reason, g.surface) for g in model.gaps] == [
        ("fuzzed_upstream", "pkg/dns"),
        ("fuzzed_upstream", "pkg/dns"),
        ("needs_live_environment", "pkg/webhook"),
        ("needs_live_environment", "pkg/webhook"),
    ]


def test_the_view_as_of_reads_the_run_held_then(context: Context, ref: UUID) -> None:
    first = record(context, report(crasher("C-1")), ref)
    record(context, report(), ref, WHEN + timedelta(1))
    model = view(context, as_of=WHEN + timedelta(hours=1))
    assert [(t.assessment_id, t.crashers) for t in model.targets] == [(first.id, 1)]


def test_a_run_on_a_commit_off_the_default_line_is_in_the_view(context: Context) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        bare = Seed(uow).repository_ref(name=None, kind=None)
        uow.commit()
    assert bare.id is not None
    recorded = record(context, report(crasher("C-1")), bare.id)
    assert [t.assessment_id for t in view(context).targets] == [recorded.id]


def test_an_unmeasured_run_reports_no_coverage_or_execs(context: Context, ref: UUID) -> None:
    harness = {**BODY["target"]["harnesses"][1], "execs": None}
    record(context, report(coverage=None, target={**BODY["target"], "harnesses": [harness]}), ref)
    [target] = view(context).targets
    assert (target.execs, target.lines_covered, target.lines_total) == (None, None, None)


def test_the_view_renders_crashers_targets_and_gaps(context: Context, ref: UUID) -> None:
    record(context, report(crasher("C-1")), ref)
    insight = context.services().insight
    md = MarkdownRenderer().render(insight.report(ViewName.VALIDATION_FUZZ, ViewFilter())).decode()
    assert "1 targets across 1 repositories; 2 harnesses ran, 1 clean, 1 crashed." in md
    assert "1 crashers (0 confirm a recorded finding), 2 surfaces left unfuzzed" in md
    assert "| index_out_of_range | medium | 4.4 | CWE-129 | - |" in md
    assert "| fuzzed_upstream |" in md and "812/1540" in md


def test_an_empty_scope_renders_its_empty_tables(context: Context) -> None:
    md = (
        MarkdownRenderer()
        .render(context.services().insight.report(ViewName.VALIDATION_FUZZ, ViewFilter()))
        .decode()
    )
    assert "0 targets across 0 repositories; 0 harnesses ran. 0 crashers" in md
    assert "_No crashers recorded._" in md and "_No fuzz runs recorded._" in md
    assert "_No gaps recorded._" in md


def test_recording_a_fuzz_run_publishes_the_report_it_holds(context: Context, ref: UUID) -> None:
    doc = report(crasher("C-1"))
    assessment = record(context, doc, ref)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
    [(owner, held, read)] = context.services().assessment.fuzz_reports([repository_id], WHEN)
    assert (owner, held.id, read.payload) == (repository_id, assessment.id, doc.payload)


def decisions_on(context: Context, finding_id: UUID) -> list[Decision]:
    return context.services().findings.decisions.list_for_finding(finding_id)


def test_a_crasher_confirms_its_finding_execution_proven(context: Context, ref: UUID) -> None:
    assessment = record(context, report(crasher("C-1")), ref)
    [finding_id] = occurrences(context, assessment)
    [decision] = decisions_on(context, finding_id)
    assert (decision.validity, decision.evidence_grade, decision.assessment_id) == (
        Validity.CONFIRMED,
        "E0",
        assessment.id,
    )
    with SqlTraustUnitOfWork(context.database) as uow:
        [held] = uow.artifacts.list_for_assessment(assessment.id)  # type: ignore[arg-type]
    assert decision.artifact_id == held.id
    [view] = context.services().findings.list_by_ids([finding_id])
    assert (view.disposition.validity, view.disposition.assurance) == (
        Validity.CONFIRMED,
        DispositionAssurance.EXECUTION_PROVEN,
    )


def test_recording_the_same_run_again_adds_no_decision(context: Context, ref: UUID) -> None:
    doc = report(crasher("C-1"))
    [finding_id] = occurrences(context, record(context, doc, ref))
    record(context, doc, ref)
    assert len(decisions_on(context, finding_id)) == 1


def test_a_confirming_crasher_confirms_the_named_finding(context: Context, ref: UUID) -> None:
    first = record(context, report(crasher("C-1")), ref)
    [finding_id] = occurrences(context, first)
    later = record(
        context,
        report(crasher("C-9", "location", finding_id=str(finding_id))),
        ref,
        WHEN + timedelta(1),
    )
    assert [d.assessment_id for d in decisions_on(context, finding_id)] == [first.id, later.id]


def test_a_finding_without_a_reproducer_gets_no_decision(context: Context, ref: UUID) -> None:
    # the schema requires a reproducer digest, so the door is driven directly
    services = context.services()
    assessment = record(context, report(crasher("C-1")), ref)
    [finding_id] = occurrences(context, assessment)
    assert (
        services.findings.decisions.record_reproduced(assessment, uuid4(), {finding_id: None}) == []
    )
    assert len(decisions_on(context, finding_id)) == 1


def test_an_earlier_machine_false_positive_folds_under_the_confirmation(
    context: Context, ref: UUID
) -> None:
    services = context.services()
    audit = record(context, report(crasher("C-1")), ref)
    [finding_id] = occurrences(context, audit)
    with SqlTraustUnitOfWork(context.database) as uow:
        [held] = uow.artifacts.list_for_assessment(audit.id)  # type: ignore[arg-type]
    assert held.id is not None and audit.id is not None
    services.findings.decisions.record_assessed(
        audit.id,
        held.id,
        [(finding_id, AssessedJudgment(validity=Validity.FALSE_POSITIVE, rationale="harness bug"))],
    )
    record(
        context,
        report(crasher("C-9", "location", finding_id=str(finding_id))),
        ref,
        WHEN + timedelta(1),
    )

    [view] = services.findings.list_by_ids([finding_id])
    d = view.disposition
    assert (d.validity, d.assurance, d.conflict, d.fp_overridden, d.awaiting_signoff) == (
        Validity.CONFIRMED,
        DispositionAssurance.EXECUTION_PROVEN,
        True,
        False,
        False,
    )


def test_recording_a_fuzz_run_needs_decisions(context: Context, ref: UUID) -> None:
    services = context.services()
    unwired = AssessmentService(
        SqlTraustUnitOfWork(context.database),
        services.findings.intake,
        publisher=context.artifact_publisher(PublishSpecs(PublishSpec(FuzzReportArtifact))),
    )
    with pytest.raises(ConfigError, match="needs finding decisions"):
        unwired.record(
            report(crasher("C-1")),
            ref,
            AssessmentKind.FUZZ,
            "skill:create-fuzzing",
            "0.1.0",
            Provenance(run_id=uuid4(), source=SourceType.INTERACTIVE, occurred_at=WHEN),
        )


def test_a_campaign_outside_its_contract_is_refused_by_the_build(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    record(context, report(crasher("C-1")), ref)

    def drifted(self: object, filter: Any, group_by: Any) -> list[ValidationRollup]:
        return [ValidationRollup(key=str(repository_id), findings=0, by_verdict={})
                for repository_id in filter.repository_ids]  # fmt: skip

    monkeypatch.setattr(ValidationService, "summary", drifted)
    with pytest.raises(ViewContractError) as error:
        view(context)
    assert "validation/0/findings" in {issue.path for issue in error.value.issues}


# --- a crash beside a challenged vector proposes no severity (contracts #209) -----------


AUDITED = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"  # 8.1 high, the audit's finding
RAISED = AUDITED.replace("PR:L", "PR:N")  # 9.1 critical: the crash needs no privilege


def audited(context: Context, ref: UUID) -> UUID:
    """The audit finding the crash confirms: the one reported at `AUDITED`."""
    saved = recording.record(
        context, recording.authored_report(), ref, AssessmentKind.SECURE_CODE_CANONICAL
    )
    with SqlTraustUnitOfWork(context.database) as uow:
        [found] = [
            o.finding_id
            for o in uow.occurrences.list_for_assessment(saved.id)  # type: ignore[arg-type]
            if o.cvss_vector == AUDITED
        ]
    return found


def challenging(label: str, finding_id: UUID, *keep: str) -> dict[str, Any]:
    """A crasher confirming `finding_id`, its vector challenged on its own reproducer, stating
    no severity proposal and no CVSS of its own."""
    sha = CRASHER["reproducer"]["sha256"]
    return crasher(
        label,
        *(f for f in ("severity_proposal", "cvss", "location") if f not in keep),
        finding_id=str(finding_id),
        challenged_vector={
            "vector": RAISED,
            "metrics": [
                {
                    "metric": "PR",
                    "value": "N",
                    "rationale": "the reproducer reaches the parser with no credential",
                    "evidence": [{"kind": "fuzz_reproducer", "crasher": label, "sha256": sha}],
                }
            ],
        },
    )


def test_a_crash_challenging_its_finding_needs_no_severity_proposal(
    context: Context, ref: UUID
) -> None:
    finding_id = audited(context, ref)
    later = record(context, report(challenging("C-9", finding_id)), ref, WHEN + timedelta(1))

    with SqlTraustUnitOfWork(context.database) as uow:
        occurrence = uow.occurrences.find(finding_id, later.id)  # type: ignore[arg-type]
    assert occurrence is not None and occurrence.severity == "unrated"
    [confirmed] = decisions_on(context, finding_id)
    assert (confirmed.validity, confirmed.challenged_cvss_vector) == (Validity.CONFIRMED, RAISED)
    challenge = context.services().findings.get(finding_id).cvss.challenge  # type: ignore[union-attr]
    assert challenge is not None
    assert (challenge.vector, challenge.severity, challenge.status) == (
        RAISED,
        "critical",
        "applied",
    )


def test_the_view_serves_no_severity_for_a_crash_that_proposed_none(
    context: Context, ref: UUID
) -> None:
    finding_id = audited(context, ref)
    record(
        context,
        # the unproposed crash comes first in the report and by id, so only the severity key
        # can rank it last
        report(
            challenging("C-1", finding_id),
            crasher("C-2", "cvss", severity_proposal="low"),
        ),
        ref,
        WHEN + timedelta(1),
    )

    model = view(context)
    rows = {c.crasher: c for c in model.crashers}
    assert (rows["C-1"].severity, rows["C-1"].confirms_finding_id) == (None, finding_id)
    # equal (no) CVSS: none proposed after any proposed severity
    assert [c.crasher for c in model.crashers] == ["C-2", "C-1"]
    md = MarkdownRenderer().render(
        context.services().insight.report(ViewName.VALIDATION_FUZZ, ViewFilter())
    )
    assert f"| index_out_of_range | — | - | CWE-129 | {finding_id} |" in md.decode()


def test_a_crash_proposing_no_severity_needs_a_scored_finding_to_challenge(
    context: Context, ref: UUID
) -> None:
    """A finding rated `high` by a severity word alone has no vector a challenge can be admitted
    against: a crash that proposes no severity is refused there, before anything is written, so
    no unrated report replaces the finding's severity or deadline."""
    first = record(context, report(crasher("C-1", "cvss", severity_proposal="high")), ref)
    [finding_id] = occurrences(context, first)
    before = context.services().findings.get(finding_id)

    with pytest.raises(ValidationError, match="no CVSS vector to challenge"):
        record(context, report(challenging("C-9", finding_id)), ref, WHEN + timedelta(1))

    with SqlTraustUnitOfWork(context.database) as uow:
        assert [a.id for a in uow.assessments.list_for_ref(ref)] == [first.id]
    after = context.services().findings.get(finding_id)
    assert (after.effective_severity, after.sla_due) == ("high", before.sla_due)
    assert [d.assessment_id for d in decisions_on(context, finding_id)] == [first.id]


@pytest.mark.parametrize("unproposed_first", [True, False])
@pytest.mark.parametrize("spelling", [str, lambda u: str(u).upper()])
def test_crashes_of_one_run_on_one_finding_keep_the_severity_one_states(
    context: Context, ref: UUID, unproposed_first: bool, spelling: Any
) -> None:
    """One occurrence per finding and run: it carries the severity a crasher states, whichever
    order the report lists them in and however the stating one names the finding."""
    finding_id = audited(context, ref)
    stated = {
        **challenging("C-2", finding_id, "severity_proposal"),
        "finding_id": spelling(finding_id),
        "severity_proposal": "low",
    }
    del stated["challenged_vector"]
    pair = [challenging("C-1", finding_id), stated]
    listed = pair if unproposed_first else pair[::-1]
    run = record(context, report(*listed), ref, WHEN + timedelta(1))

    with SqlTraustUnitOfWork(context.database) as uow:
        occurrence = uow.occurrences.find(finding_id, run.id)  # type: ignore[arg-type]
    assert occurrence is not None and occurrence.severity == "low"


def test_crashers_stating_a_severity_are_taken_in_first() -> None:
    """However later crashers land on a finding (its id in any spelling, or a fingerprint
    match), the one that writes the run's occurrence states a severity when any of them does:
    the intake order puts stated proposals first, the report's order kept within each."""
    finding_id = uuid4()
    doc = report(
        challenging("C-1", finding_id),
        crasher("C-2", severity_proposal="low"),
        challenging("C-3", finding_id),
        crasher("C-4", severity_proposal="high"),
    )
    taken = FindingCandidate.of_fuzz(doc.crashers, uuid4())
    assert [(str(c.label), c.reported_severity) for c in taken] == [
        ("C-2", "low"),
        ("C-4", "high"),
        ("C-1", "unrated"),
        ("C-3", "unrated"),
    ]


def unscored(context: Context, ref: UUID) -> UUID:
    """A finding rated `high` by a crash's severity word alone: no vector to challenge."""
    [finding_id] = occurrences(
        context, record(context, report(crasher("C-0", "cvss", severity_proposal="high")), ref)
    )
    return finding_id


def stated_on(label: str, finding_id: UUID, sha: str, severity: str = "low") -> dict[str, Any]:
    """A crasher confirming `finding_id` that states a severity and challenges nothing."""
    return crasher(
        label,
        "cvss",
        "location",
        finding_id=str(finding_id),
        severity_proposal=severity,
        reproducer={**CRASHER["reproducer"], "sha256": sha},
    )


def stored_objects(context: Context) -> set[Any]:
    return {
        p
        for p in context.config.home.rglob("*")
        if p.is_file() and not p.name.endswith((".db", ".db-wal", ".db-shm", ".sqlite"))
    }


def test_a_sibling_stating_a_severity_lets_an_unscored_finding_be_confirmed(
    context: Context, ref: UUID
) -> None:
    """The run's occurrence on a finding carries the severity a sibling states, so a crash that
    proposes none beside it is no unrated report: the run records."""
    finding_id = unscored(context, ref)
    run = record(
        context,
        report(challenging("C-1", finding_id), stated_on("C-2", finding_id, "b" * 64, "high")),
        ref,
        WHEN + timedelta(1),
    )
    with SqlTraustUnitOfWork(context.database) as uow:
        occurrence = uow.occurrences.find(finding_id, run.id)  # type: ignore[arg-type]
    assert occurrence is not None and occurrence.severity == "high"
    assert context.services().findings.get(finding_id).effective_severity == "high"


def test_a_challenge_rides_its_own_reproducer_not_a_siblings(context: Context, ref: UUID) -> None:
    """Two crashers on one finding with different reproducers: the confirmation cites the
    challenging crasher's digest, so its challenge's evidence binds whichever is listed last."""
    finding_id = audited(context, ref)
    record(
        context,
        report(challenging("C-1", finding_id), stated_on("C-2", finding_id, "b" * 64)),
        ref,
        WHEN + timedelta(1),
    )
    [confirmed] = decisions_on(context, finding_id)
    assert confirmed.challenged_cvss_vector == RAISED
    assert CRASHER["reproducer"]["sha256"] in (confirmed.rationale or "")


def test_a_refused_run_leaves_no_stored_bytes(context: Context, ref: UUID) -> None:
    finding_id = unscored(context, ref)
    held = stored_objects(context)
    with pytest.raises(ValidationError, match="no CVSS vector to challenge"):
        record(context, report(challenging("C-9", finding_id)), ref, WHEN + timedelta(1))
    assert stored_objects(context) == held


OTHER = {"path": "cmd/other.go"}  # a crash elsewhere: another fingerprint than `unscored`'s


@pytest.mark.parametrize("lands_on", ["a new finding", "another recorded finding"])
def test_a_refused_mixed_run_leaves_no_stored_bytes(
    context: Context, ref: UUID, lands_on: str
) -> None:
    """A stating crasher without a finding id is bound by intake's read-only match before the
    run's bytes are staged: landing anywhere but the unscored finding, it leaves that finding
    with no stated severity, so the run is refused there, with nothing stored."""
    finding_id = unscored(context, ref)
    if lands_on == "another recorded finding":
        record(context, report(crasher("C-5", "cvss", location=OTHER)), ref, WHEN + timedelta(1))
    held, findings = stored_objects(context), finding_count(context, ref)
    elsewhere = crasher("C-2", "cvss", location=OTHER, severity_proposal="low")
    with pytest.raises(ValidationError, match="no CVSS vector to challenge"):
        record(context, report(challenging("C-1", finding_id), elsewhere), ref, WHEN + timedelta(2))
    assert stored_objects(context) == held
    assert finding_count(context, ref) == findings


def test_a_mixed_run_reads_retained_claims_once(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Binding a run's stating crashers that name no finding, before its bytes are staged, reads
    the repository's retained claim identities once for all of them, not once per crasher."""
    finding_id = unscored(context, ref)
    reads: list[UUID] = []
    claimed = FindingIntake._claimed_identities

    def counted(self: FindingIntake, uow: Any, repository_id: UUID) -> Any:
        reads.append(repository_id)
        return claimed(self, uow, repository_id)

    monkeypatch.setattr(FindingIntake, "_claimed_identities", counted)
    elsewhere = [
        crasher(f"C-{n}", "cvss", location={"path": f"cmd/other{n}.go"}, severity_proposal="low")
        for n in (2, 3, 4)
    ]
    with pytest.raises(ValidationError, match="no CVSS vector to challenge"):
        record(
            context, report(challenging("C-1", finding_id), *elsewhere), ref, WHEN + timedelta(1)
        )
    assert len(reads) == 1


def test_a_stating_crasher_matched_by_fingerprint_lets_an_unscored_finding_be_confirmed(
    context: Context, ref: UUID
) -> None:
    """A stating crasher with no finding id whose fingerprint is the unscored finding's lands on
    it, so the run's occurrence there states a severity: the check before staging matches it,
    and the run records."""
    finding_id = unscored(context, ref)
    same = crasher("C-2", "cvss", severity_proposal="low")
    run = record(context, report(challenging("C-1", finding_id), same), ref, WHEN + timedelta(1))
    with SqlTraustUnitOfWork(context.database) as uow:
        occurrence = uow.occurrences.find(finding_id, run.id)  # type: ignore[arg-type]
    assert occurrence is not None and occurrence.severity == "low"


def test_the_transaction_refuses_what_its_intake_bound(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The transaction that admits the challenge checks again after intake bound every crasher,
    on its own: with the check before staging gone, it still refuses the run and rolls back
    everything the run wrote."""
    monkeypatch.setattr(AssessmentService, "_refuse_unchallengeable", lambda *_: None)
    finding_id = unscored(context, ref)
    elsewhere = crasher("C-2", "cvss", location=OTHER, severity_proposal="low")
    with pytest.raises(ValidationError, match="no CVSS vector to challenge"):
        record(context, report(challenging("C-1", finding_id), elsewhere), ref, WHEN + timedelta(1))
    with SqlTraustUnitOfWork(context.database) as uow:
        assert len(uow.assessments.list_for_ref(ref)) == 1
    assert finding_count(context, ref) == 1


@pytest.mark.parametrize("scored", [True, False])
def test_another_repositorys_finding_is_refused_alike_scored_or_not(
    context: Context, ref: UUID, scored: bool
) -> None:
    """Whether a finding outside the repository has a vector is never revealed: the refusal is
    intake's, the same either way."""
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        other = seed.repository_ref(seed.repository(url="https://github.com/org/other"))
        uow.commit()
    assert other.id is not None
    foreign = audited(context, other.id) if scored else unscored(context, other.id)
    with pytest.raises(ValidationError, match=r"confirms finding .* of repository"):
        record(context, report(challenging("C-1", foreign)), ref)


def test_a_recorded_run_is_never_refused_again_on_replay(context: Context, ref: UUID) -> None:
    """A finding holding this run's statement was judged when the run was recorded: the check
    leaves it, even if the vector it was judged against has gone since."""
    finding_id = unscored(context, ref)
    run = record(
        context,
        report(challenging("C-1", finding_id), stated_on("C-2", finding_id, "b" * 64, "high")),
        ref,
        WHEN + timedelta(1),
    )
    decisions = context.services().findings.decisions
    with SqlTraustUnitOfWork(context.database) as uow:
        [artifact] = uow.artifacts.list_for_assessment(run.id)  # type: ignore[arg-type]
        repository_id = uow.repository_refs.get(ref).repository_id
    decisions.require_challengeable(repository_id, {finding_id}, replay=(run.id, artifact.id))
    with pytest.raises(ValidationError, match="no CVSS vector to challenge"):
        decisions.require_challengeable(repository_id, {finding_id})


def test_a_replay_keeps_what_an_older_core_decided(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run an older Core recorded with the last-listed crasher's digest declined its challenge
    (the evidence cited another reproducer). Recording the same run again keeps that decision:
    no vector it declined is admitted, and no new statement is appended."""
    finding_id = audited(context, ref)
    doc = report(
        challenging("C-1", finding_id, "severity_proposal"),
        stated_on("C-2", finding_id, "b" * 64),
    )
    with monkeypatch.context() as older:
        reproduced = FindingDecisions.record_reproduced

        def last_listed(
            self: FindingDecisions,
            assessment: Assessment,
            artifact_id: UUID,
            reproducers: Mapping[UUID, str | None],
            challenges: Mapping[UUID, tuple[str, Any]] | None = None,
        ) -> list[Decision]:
            return reproduced(
                self, assessment, artifact_id, dict.fromkeys(reproducers, "b" * 64), challenges
            )

        older.setattr(FindingDecisions, "record_reproduced", last_listed)
        first = record(context, doc, ref, WHEN + timedelta(1))
    before = decisions_on(context, finding_id)
    assert [d.challenged_cvss_vector for d in before] == [None]  # declined

    again = record(context, doc, ref, WHEN + timedelta(1))

    assert again.id == first.id
    assert decisions_on(context, finding_id) == before
    view = context.services().findings.get(finding_id)
    assert view.cvss is not None and view.cvss.challenge is None
    assert view.effective_severity == "high"


def test_a_replay_keeps_every_statement_the_run_holds_however_they_are_read(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two statements of one run on a finding (an older Core declined the challenge, and a retry
    under #567's rule admitted it) share the run's time, and nothing stored orders them. The
    replay picks neither: it returns both as recorded, whichever the store reads first, and
    appends nothing."""
    finding_id = audited(context, ref)
    sha = CRASHER["reproducer"]["sha256"]
    challenger = challenging("C-1", finding_id, "severity_proposal")
    with monkeypatch.context() as older:
        reproduced = FindingDecisions.record_reproduced
        older.setattr(
            FindingDecisions,
            "record_reproduced",
            lambda self, a, art, reproducers, challenges=None: reproduced(
                self, a, art, dict.fromkeys(reproducers, "b" * 64), challenges
            ),
        )
        run = record(context, report(challenger), ref, WHEN + timedelta(1))
    decisions = context.services().findings.decisions
    [declined] = decisions_on(context, finding_id)
    retried = declined.model_copy(
        update={
            "id": None,
            "created_at": None,
            "challenged_cvss_vector": RAISED,
            "rationale": f"reproduced by a kept input (sha256 {sha})",
        }
    )
    retried = retried.model_copy(update={"statement_key": decisions.statement_key(retried)})
    with SqlTraustUnitOfWork(context.database) as uow:
        uow.decisions.add_statement(retried)
        [artifact] = uow.artifacts.list_for_assessment(run.id)  # type: ignore[arg-type]
        uow.commit()
    held = {d.id: d.challenged_cvss_vector for d in decisions_on(context, finding_id)}
    assert sorted(held.values(), key=str) == sorted([None, RAISED], key=str)
    listed = SqlDecisionRepository.list_for_finding

    for first in (None, RAISED):  # each statement read first in turn, by what it decided

        def ordered(
            self: SqlDecisionRepository, f: UUID, first: str | None = first
        ) -> list[Decision]:
            rows = listed(self, f)
            return sorted(rows, key=lambda row: row.challenged_cvss_vector != first)

        monkeypatch.setattr(SqlDecisionRepository, "list_for_finding", ordered)
        assert artifact.id is not None
        kept = decisions.record_reproduced(
            run,
            artifact.id,
            {finding_id: sha},
            {finding_id: ("C-1", challenger["challenged_vector"])},
        )
        assert {d.id: d.challenged_cvss_vector for d in kept} == held
        assert {d.id for d in decisions_on(context, finding_id)} == set(held)  # none appended


def test_a_first_recording_reads_each_finding_history_once(
    context: Context, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Recording a run's confirmations reads each finding's decision history once: the replay
    check, the new statement's dedupe and its stamp share that read."""
    finding_id = audited(context, ref)
    reads: list[UUID] = []
    listed = SqlDecisionRepository.list_for_finding

    def counted(self: SqlDecisionRepository, f: UUID) -> list[Decision]:
        reads.append(f)
        return listed(self, f)

    reproduced = FindingDecisions.record_reproduced

    def watched(self: FindingDecisions, *args: Any, **kwargs: Any) -> list[Decision]:
        monkeypatch.setattr(SqlDecisionRepository, "list_for_finding", counted)
        try:
            return reproduced(self, *args, **kwargs)
        finally:
            monkeypatch.setattr(SqlDecisionRepository, "list_for_finding", listed)

    monkeypatch.setattr(FindingDecisions, "record_reproduced", watched)
    record(context, report(stated_on("C-1", finding_id, "b" * 64)), ref, WHEN + timedelta(1))
    assert reads.count(finding_id) == 1
