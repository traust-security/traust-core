"""Each report row keeps the finding intake admitted it as (contracts 0011): reads of a
retained report take a row's finding from what was recorded, never from advisory links a
later feed changed, and a row held for its rebaseline review binds nothing until settled."""

from __future__ import annotations

from typing import Any
from uuid import UUID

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
