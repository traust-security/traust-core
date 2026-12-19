"""A report's dependency finding and the impact analysis of the same advisory and package are
one finding (`ExposureKey`); an impact occurrence recorded after the report, carrying neither
places nor CVSS, doesn't hide the report's."""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services.test_assessment_record import checked, widget_report
from tests.v1.services.test_exposure_impact import (
    GHSA,
    SAMPLE,
    advisory_id,
    affected_doc,
    one,
    provenance,
    service,
)
from tests.v1.services.test_exposure_impact import engine as engine
from traust_core.v1.context import Config, Context
from traust_core.v1.models.artifacts import SecurityAuditArtifact
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.inventory import RepositoryRef
from traust_core.v1.models.vocabulary import ImpactGovulncheck, SourceType
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

BODY = widget_report()
BODY["remediation_roadmap"] = [
    {**item, "priority": "p3", "effort": None} for item in BODY["remediation_roadmap"]
]
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"


def _report(path: str = "go.mod") -> SecurityAuditArtifact:
    body = copy.deepcopy(BODY)
    first = body["findings"][0]
    first.update(
        title=f"{GHSA} in google.golang.org/grpc",
        category="supply-chain",
        cwes=["CWE-400"],
        locations=[{"path": path, "lines": "7"}],
        cvss={"vector": VECTOR, "score": 7.5},
        severity="high",
        dependency={
            "advisory": str(GHSA),
            "module": "google.golang.org/grpc",
            "ecosystem": "go",
            "classification": "likely_affected",
            "evidence_level": "manifest",
        },
    )
    body["findings"] = [first]
    for row in body["findings_summary"]:
        row["finding_ids"] = [first["id"]] if row["severity"] == "high" else []
        row["count"] = len(row["finding_ids"])
    body["executive_summary"]["severity_counts"] = {
        k: (1 if k == "high" else 0) for k in body["executive_summary"]["severity_counts"]
    }
    body["remediation_roadmap"] = [{**body["remediation_roadmap"][0], "addresses": [first["id"]]}]
    return SecurityAuditArtifact.from_document(checked(body))


def audited_ref(engine: Engine) -> RepositoryRef:
    """A commit of the repository the report names."""
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        made = seed.repository_ref(seed.repository(url=BODY["metadata"]["repository"]))
        uow.commit()
    return made


def _services(engine: Engine, tmp_path: Path) -> Any:
    ctx = Context(Config(home=tmp_path))
    ctx.__dict__["database"] = engine
    return ctx.services()


def test_an_impact_after_the_report_is_the_same_finding_and_keeps_its_places_and_score(
    engine: Engine, tmp_path: Path
) -> None:
    app = audited_ref(engine)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    found = advisory_id(exposure)  # the advisory is stored before the report records
    services = _services(engine, tmp_path)
    audit = services.assessment.record(
        _report(),
        app.id,
        AssessmentKind.SECURE_CODE_CANONICAL,
        "skill:secure-code-audit",
        "0.1.0",
        Provenance(
            run_id=uuid4(),
            source=SourceType.INTERACTIVE,
            occurred_at=datetime(2026, 10, 22, 9, tzinfo=UTC),
        ),
    )
    assert audit.id is not None
    impact = exposure.record(
        app.id, affected_doc(one(exposure.prepare(found, app.id))), provenance()
    )
    with SqlTraustUnitOfWork(engine) as uow:
        [reported] = uow.occurrences.list_for_assessment(audit.id)
        occurrences = uow.occurrences.list_for_finding(reported.finding_id)
    assert impact.finding_id == reported.finding_id and len(occurrences) == 2
    [view] = services.findings.list_by_ids([reported.finding_id])
    assert view.occurrence is not None and view.occurrence.assessment_id == impact.assessment_id
    assert [(p.path, p.line_start) for p in view.locations] == [("go.mod", 7)]
    assert view.cvss is not None and view.cvss.vector == VECTOR


def _audit(services: Any, ref: UUID, path: str, day: int) -> UUID:
    saved = services.assessment.record(
        _report(path),
        ref,
        AssessmentKind.SECURE_CODE_CANONICAL,
        "skill:secure-code-audit",
        "0.1.0",
        Provenance(
            run_id=uuid4(),
            source=SourceType.INTERACTIVE,
            occurred_at=datetime(2026, 10, day, 9, tzinfo=UTC),
        ),
    )
    assert saved.id is not None
    return saved.id  # type: ignore[no-any-return]


def test_the_newest_located_occurrence_is_shown_and_only_it_is_read(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two audits, then an impact analysis: the view shows the newer audit's places, read by
    stepping back one occurrence, never by reading the whole history."""
    from traust_core.v1.repositories.traust.assessments import SqlLocationRepository

    app = audited_ref(engine)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    found = advisory_id(exposure)
    services = _services(engine, tmp_path)
    _audit(services, app.id, "go.mod", 20)
    newer = _audit(services, app.id, "vendor/modules.txt", 21)
    exposure.record(app.id, affected_doc(one(exposure.prepare(found, app.id))), provenance())
    with SqlTraustUnitOfWork(engine) as uow:
        [occurrence] = uow.occurrences.list_for_assessment(newer)
    asked: list[list[UUID]] = []
    original = SqlLocationRepository.list_for_occurrences

    def spy(self: Any, ids: Any, **kwargs: Any) -> Any:
        asked.append(list(ids))
        return original(self, ids, **kwargs)

    monkeypatch.setattr(SqlLocationRepository, "list_for_occurrences", spy)
    [view] = services.findings.list_by_ids([occurrence.finding_id])
    assert [p.path for p in view.locations] == ["vendor/modules.txt"]
    assert [len(ids) for ids in asked] == [1, 1] and asked[1] == [occurrence.id]


def test_many_impact_occurrences_cost_two_reads_not_one_per_occurrence(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A located audit followed by many placeless impact occurrences: the view finds the audit's
    places with one ids-only read and one location read, however long the history."""
    from traust_core.v1.repositories.traust.assessments import SqlLocationRepository

    app = audited_ref(engine)
    assert app.id is not None
    exposure = service(engine)
    exposure.ingest_sbom(SAMPLE, app.id)
    found = advisory_id(exposure)
    services = _services(engine, tmp_path)
    audit = _audit(services, app.id, "go.mod", 20)
    prepared = one(exposure.prepare(found, app.id))
    reached = prepared.evidence.model_copy(
        update={"govulncheck": ImpactGovulncheck.SYMBOL_REACHABLE}
    )
    for run in range(12):  # distinct analyses: a replayed document adds no occurrence
        doc = prepared.model_copy(update={"evidence": reached}).document(f"1.0.{run}")
        exposure.record(app.id, doc, provenance())
    with SqlTraustUnitOfWork(engine) as uow:
        [occurrence] = uow.occurrences.list_for_assessment(audit)
        history = uow.occurrences.list_for_finding(occurrence.finding_id)
    assert len(history) == 13
    calls: list[str] = []
    for name in ("list_for_occurrences", "located"):
        original = getattr(SqlLocationRepository, name)

        def spy(self: Any, ids: Any, _o: Any = original, _n: str = name, **kw: Any) -> Any:
            calls.append(_n)
            return _o(self, ids, **kw)

        monkeypatch.setattr(SqlLocationRepository, name, spy)
    [view] = services.findings.list_by_ids([occurrence.finding_id])
    assert [p.path for p in view.locations] == ["go.mod"]
    assert calls == ["list_for_occurrences", "located", "list_for_occurrences"]


def _ids(engine: Engine, assessment_id: UUID) -> set[UUID]:
    with SqlTraustUnitOfWork(engine) as uow:
        return {o.finding_id for o in uow.occurrences.list_for_assessment(assessment_id)}


CVE_ALIAS = "CVE-2023-44487"
V_FORK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
V_A = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
V_B = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"


def _audit_of(*rows: dict[str, Any]) -> SecurityAuditArtifact:
    body = copy.deepcopy(BODY)
    template = body["findings"][0]
    findings = [{**copy.deepcopy(template), **row} for row in rows]
    body["findings"] = findings
    ids = [f["id"] for f in findings]
    for summary in body["findings_summary"]:
        summary["finding_ids"] = [f["id"] for f in findings if f["severity"] == summary["severity"]]
        summary["count"] = len(summary["finding_ids"])
    body["executive_summary"]["severity_counts"] = {
        k: sum(f["severity"] == k for f in findings)
        for k in body["executive_summary"]["severity_counts"]
    }
    body["remediation_roadmap"] = [{**body["remediation_roadmap"][0], "addresses": ids}]
    return SecurityAuditArtifact.from_document(checked(body))


def _row(label: str, path: str, vector: str, **dependency: Any) -> dict[str, Any]:
    stated = {"advisory": str(GHSA), "module": "google.golang.org/grpc", "ecosystem": "go"}
    return {
        "id": label,
        "title": f"{GHSA} in {(stated | dependency)['module']}",
        "category": "supply-chain",
        "cwes": ["CWE-400"],
        "locations": [{"path": path, "lines": "7"}],
        "cvss": {"vector": vector},
        "severity": "high" if vector != V_FORK else "medium",
        "dependency": stated | dependency,
    }


def _occurrences(engine: Engine, assessment_id: UUID) -> list[Any]:
    with SqlTraustUnitOfWork(engine) as uow:
        return uow.occurrences.list_for_assessment(assessment_id)


def _paths(engine: Engine, occurrence_id: UUID | None) -> set[str]:
    assert occurrence_id is not None
    with SqlTraustUnitOfWork(engine) as uow:
        return {loc.path for loc in uow.locations.list_for_occurrences([occurrence_id])}


def test_one_advisory_across_scanning_points_is_one_finding_with_each_its_own_evidence(
    engine: Engine, tmp_path: Path
) -> None:
    """Plan test 15 (2026-12-10): a vuln scan names the CVE and an audit names its GHSA alias,
    for one repository and package, at different paths. One finding UUID, one occurrence per
    assessment each keeping its own locations, a replay changes neither count, and a later
    impact-only occurrence doesn't hide the report's selected CVSS. A fork of the package and
    two distributions' builds are each their own identity with their own UUID and CVSS basis."""
    from tests.v1.services.test_assessment_record_findings import scan, scanned
    from tests.v1.services.test_exposure_impact import GRPC
    from traust_core.v1.models.dependencies import AdvisoryIdentifier

    app = audited_ref(engine)
    assert app.id is not None
    aliased = GRPC.model_copy(update={"aliases": (*GRPC.aliases, AdvisoryIdentifier(CVE_ALIAS))})
    exposure = service(engine, aliased)
    exposure.ingest_sbom(SAMPLE, app.id)
    found = advisory_id(exposure)  # the GHSA, with its CVE alias, kept before either records
    services = _services(engine, tmp_path)

    def recorded(doc: Any, kind: AssessmentKind, day: int) -> UUID:
        saved = services.assessment.record(
            doc,
            app.id,
            kind,
            "skill:test",
            "0.1.0",
            Provenance(
                run_id=uuid4(),
                source=SourceType.INTERACTIVE,
                occurred_at=datetime(2026, 10, day, 9, tzinfo=UTC),
            ),
        )
        assert saved.id is not None
        return saved.id

    swept = scan(
        scanned(
            "REPO-abcdef0-015",
            "vendor/modules.txt",
            2,
            category="supply-chain",
            dependency={
                "advisory": CVE_ALIAS,
                "module": "google.golang.org/grpc",
                "ecosystem": "go",
            },
        )
    )
    audit = _audit_of(
        _row("GRPC-0123456-001", "go.mod", VECTOR),
        _row("FORK-0123456-001", "third_party/grpc/server.go", V_FORK, fork=True),
        _row("LIB_A-0123456-001", "Containerfile", V_A, module="example-lib", ecosystem="rpm",
             purl="pkg:rpm/vendor-a/example-lib@1.0-1?arch=x86_64"),
        _row("LIB_B-0123456-001", "Containerfile", V_B, module="example-lib", ecosystem="rpm",
             purl="pkg:rpm/vendor-b/example-lib@1.0-1?arch=x86_64"),
    )  # fmt: skip
    scan_id = recorded(swept, AssessmentKind.VULN_SCAN_CANONICAL, 21)
    audit_id = recorded(audit, AssessmentKind.SECURE_CODE_CANONICAL, 22)

    [scanned_occurrence] = _occurrences(engine, scan_id)
    by_finding = {o.finding_id: o for o in _occurrences(engine, audit_id)}
    finding_id = scanned_occurrence.finding_id
    assert finding_id in by_finding and len(by_finding) == 4  # one UUID across both
    assert _paths(engine, scanned_occurrence.id) == {"vendor/modules.txt"}
    assert _paths(engine, by_finding[finding_id].id) == {"go.mod"}

    assert recorded(swept, AssessmentKind.VULN_SCAN_CANONICAL, 21) == scan_id  # replays
    assert recorded(audit, AssessmentKind.SECURE_CODE_CANONICAL, 22) == audit_id
    with SqlTraustUnitOfWork(engine) as uow:
        assert len(uow.occurrences.list_for_finding(finding_id)) == 2
        assert len(uow.occurrences.list_for_assessment(audit_id)) == 4

    impact = exposure.record(
        app.id, affected_doc(one(exposure.prepare(found, app.id))), provenance()
    )
    assert impact.finding_id == finding_id
    views = {v.finding.id: v for v in services.findings.list_by_ids(list(by_finding))}
    assert views[finding_id].cvss is not None and views[finding_id].cvss.vector == VECTOR
    rows = services.findings.intake.row_findings(
        services.assessment.get(audit_id),
        audit,
        advisories=services.findings._advisories,
    )
    own = dict(
        zip(
            ["GRPC-0123456-001", "FORK-0123456-001", "LIB_A-0123456-001", "LIB_B-0123456-001"],
            rows,
            strict=True,
        )
    )
    assert len(set(own.values())) == 4 and own["GRPC-0123456-001"] == finding_id
    for label, vector in (
        ("FORK-0123456-001", V_FORK),
        ("LIB_A-0123456-001", V_A),
        ("LIB_B-0123456-001", V_B),
    ):
        view = views[own[label]]
        assert view.cvss is not None and view.cvss.vector == vector  # its own basis
