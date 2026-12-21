"""`AssessmentService.record` of a container or RPM audit or a vuln-scan: the document's findings
are taken in as findings of the assessment through FindingIntake, as `record_audit` does."""

from __future__ import annotations

import json
import logging
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

import pydantic
import pytest

from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_record import (
    CONTAINER_REPORT,
    REPORT,
    checked,
    fixture,
    profiled,
    provenance,
    record,
)
from tests.v1.services.test_assessment_record import unchecked as unchecked
from traust_core.v1.errors import ConfigError, ConflictError, IntegrityError, ValidationError
from traust_core.v1.models.artifacts import SecurityAuditArtifact, VulnFindingsArtifact
from traust_core.v1.models.assessment import REPORTED_FINDINGS, Assessment, AssessmentKind
from traust_core.v1.models.findings import FindingCandidate, StatedAdvisory
from traust_core.v1.models.integrity import Fingerprint
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.artifact_publishing import PublishSpec, PublishSpecs
from traust_core.v1.services.assessment import AssessmentService

engine, context, ref = recording.engine, recording.context, recording.ref

DESCRIPTION = "The image runs its entrypoint as root, so a process escape lands with uid 0 rights."


def finding(label: str, path: str, lines: str | None = None, **changes: Any) -> dict[str, Any]:
    location = {"path": path} | ({"lines": lines} if lines else {})
    return {
        "id": label,
        "title": f"{label} runs as root",
        "severity": "high",
        "cwes": ["CWE-250"],
        "locations": [location],
        "description": DESCRIPTION,
        "remediation": "Set a non-root USER in the image.",
        **changes,
    }


def report(
    *findings: dict[str, Any], kind: AssessmentKind = AssessmentKind.CONTAINER
) -> SecurityAuditArtifact:
    """`kind`'s audit stating `findings`; the fixture is a container audit by default."""
    return profiled(
        SecurityAuditArtifact.from_document(
            checked({**json.loads(REPORT.payload), "findings": list(findings)})
        ),
        kind,
    )


def audit(kind: AssessmentKind = AssessmentKind.CONTAINER) -> SecurityAuditArtifact:
    return report(
        finding("WIDGET-1", "Dockerfile", "12-14", category="insecure-workload-config"),
        finding(
            "WIDGET-2", "usr/lib/widget/plugin.so", severity="low", cwes=["CWE-276", "CWE-732"]
        ),
        kind=kind,
    )


AUDIT = audit()


def taken(context: Any, assessment: Assessment) -> dict[str, tuple[str, str, int | None]]:
    """Per finding title: its occurrence's severity and first location on this assessment."""
    assert assessment.id is not None
    with SqlTraustUnitOfWork(context.database) as uow:
        occurrences = uow.occurrences.list_for_assessment(assessment.id)
        findings = {f.id: f for f in uow.findings.list_by_ids([o.finding_id for o in occurrences])}
        out = {}
        for o in occurrences:
            assert o.id is not None
            (place,) = uow.locations.list_for_occurrences([o.id])
            out[findings[o.finding_id].title] = (o.severity, place.path, place.line_start)
    return out


@pytest.mark.parametrize("kind", [AssessmentKind.CONTAINER, AssessmentKind.RPM])
def test_a_container_or_rpm_audit_takes_its_report_findings_in(
    context: Any, ref: UUID, kind: AssessmentKind
) -> None:
    assessment = record(context, audit(kind), ref, kind)
    assert taken(context, assessment) == {
        "WIDGET-1 runs as root": ("high", "Dockerfile", 12),
        "WIDGET-2 runs as root": ("low", "usr/lib/widget/plugin.so", None),
    }


def test_the_report_states_cwes_and_category_on_the_findings(context: Any, ref: UUID) -> None:
    assessment = record(context, AUDIT, ref, AssessmentKind.CONTAINER)
    assert assessment.id is not None
    views = context.services().findings.list_by_ids(
        [o.finding_id for o in _occurrences(context, assessment.id)]
    )
    assert {v.finding.title: (sorted(v.cwes), v.label("category")) for v in views} == {
        "WIDGET-1 runs as root": (["CWE-250"], "insecure-workload-config"),
        "WIDGET-2 runs as root": (["CWE-276", "CWE-732"], None),
    }


def _occurrences(context: Any, assessment_id: UUID) -> list[Any]:
    with SqlTraustUnitOfWork(context.database) as uow:
        return uow.occurrences.list_for_assessment(assessment_id)


def test_recording_the_same_run_again_adds_no_finding(context: Any, ref: UUID) -> None:
    first = record(context, AUDIT, ref, AssessmentKind.CONTAINER)
    again = record(context, AUDIT, ref, AssessmentKind.CONTAINER)
    assert again.id == first.id
    assert first.id is not None
    assert len(_occurrences(context, first.id)) == 2


def test_the_same_finding_in_a_later_audit_is_the_same_finding(context: Any, ref: UUID) -> None:
    first = record(context, AUDIT, ref, AssessmentKind.CONTAINER)
    later = record(
        context,
        report(finding("WIDGET-9", "Dockerfile", "30"), kind=AssessmentKind.RPM),
        ref,
        AssessmentKind.RPM,
    )
    assert first.id is not None and later.id is not None
    (rerun,) = _occurrences(context, later.id)
    assert rerun.finding_id in {o.finding_id for o in _occurrences(context, first.id)}


@pytest.mark.parametrize("kind", [AssessmentKind.BENCHMARK_AUDIT], ids=str)
def test_other_report_kinds_record_the_document_only(
    context: Any, ref: UUID, kind: AssessmentKind
) -> None:
    assessment = record(context, AUDIT, ref, kind)
    assert assessment.id is not None
    assert _occurrences(context, assessment.id) == []


def test_a_report_with_no_findings_takes_nothing_in(context: Any, ref: UUID) -> None:
    assessment = record(context, CONTAINER_REPORT, ref, AssessmentKind.CONTAINER)
    assert assessment.id is not None
    assert _occurrences(context, assessment.id) == []


@pytest.mark.parametrize("root", [".", "./", "/"])
def test_a_finding_intake_refuses_records_nothing(context: Any, ref: UUID, root: str) -> None:
    doc = report(finding("WIDGET-1", "Dockerfile"), finding("ROOT", root))
    with pytest.raises(ValidationError, match="no usable location"):
        record(context, doc, ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


def test_recording_findings_needs_intake(context: Any, ref: UUID) -> None:
    publisher = context.artifact_publisher(PublishSpecs(PublishSpec(SecurityAuditArtifact)))
    service = AssessmentService(SqlTraustUnitOfWork(context.database), publisher=publisher)
    with pytest.raises(ConfigError, match="needs finding intake"):
        service.record(AUDIT, ref, AssessmentKind.CONTAINER, "skill:test", "0.1.0", provenance())
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


SCAN = json.loads(fixture("assessments/widget-vuln-findings.json"))


def scan(*findings: dict[str, Any], **changes: Any) -> VulnFindingsArtifact:
    return VulnFindingsArtifact.from_document({**SCAN, "findings": list(findings), **changes})


def scanned(label: str, file: str, line: int | None, **changes: Any) -> dict[str, Any]:
    return {
        "id": label,
        "file": file,
        "line": line,
        "category": "auth-bypass",
        "severity": "high",
        "confidence": 0.9,
        "title": f"{label} skips its ownership check",
        "description": DESCRIPTION,
        "recommendation": "Check ownership before returning the record.",
        **changes,
    }


VULN = scan(
    scanned("REPO-abcdef0-001", "auth.py", 41, cwe="CWE-862"),
    scanned("REPO-abcdef0-002", "debug.py", None, severity="low", category="info-leak"),
)


def test_a_vuln_scan_takes_its_findings_in(context: Any, ref: UUID) -> None:
    assessment = record(context, VULN, ref, AssessmentKind.VULN_SCAN_CANONICAL)
    assert taken(context, assessment) == {
        "REPO-abcdef0-001 skips its ownership check": ("high", "auth.py", 41),
        "REPO-abcdef0-002 skips its ownership check": ("low", "debug.py", None),
    }
    assert assessment.id is not None
    views = context.services().findings.list_by_ids(
        [o.finding_id for o in _occurrences(context, assessment.id)]
    )
    assert {v.finding.title: (list(v.cwes), v.label("category")) for v in views} == {
        "REPO-abcdef0-001 skips its ownership check": (["CWE-862"], "auth-bypass"),
        "REPO-abcdef0-002 skips its ownership check": ([], "info-leak"),
    }


@pytest.mark.parametrize(
    ("doc", "count"),
    [
        (scan(), 0),
        (scan(known_findings=[{"title": "old", "matches_baseline_id": "WIDGET-1"}]), 0),
        (VULN, 2),
    ],
    ids=["clean", "known-only", "two"],
)
def test_a_vuln_scan_takes_in_only_its_new_findings_once(
    context: Any, ref: UUID, doc: VulnFindingsArtifact, count: int
) -> None:
    first = record(context, doc, ref, AssessmentKind.VULN_SCAN_CANONICAL)
    again = record(context, doc, ref, AssessmentKind.VULN_SCAN_CANONICAL)
    assert again.id == first.id and first.id is not None
    assert len(_occurrences(context, first.id)) == count


def test_a_vuln_scan_finding_intake_refuses_records_nothing(context: Any, ref: UUID) -> None:
    doc = scan(scanned("REPO-abcdef0-001", "auth.py", 3), scanned("REPO-abcdef0-002", ".", 1))
    with pytest.raises(ValidationError, match="no usable location"):
        record(context, doc, ref, AssessmentKind.VULN_SCAN_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []


def test_a_vuln_scan_kind_holding_a_report_is_refused(context: Any, ref: UUID) -> None:
    with pytest.raises(ValidationError, match="holds a vuln-findings document"):
        record(context, AUDIT, ref, AssessmentKind.VULN_SCAN_CANONICAL)


def test_recording_a_vuln_scan_needs_intake(context: Any, ref: UUID) -> None:
    publisher = context.artifact_publisher(PublishSpecs(PublishSpec(VulnFindingsArtifact)))
    service = AssessmentService(SqlTraustUnitOfWork(context.database), publisher=publisher)
    with pytest.raises(ConfigError, match="needs finding intake"):
        service.record(
            VULN, ref, AssessmentKind.VULN_SCAN_CANONICAL, "skill:test", "0.1.0", provenance()
        )


STAMPED_KINDS = [
    AssessmentKind.SECURE_CODE_CANONICAL,
    AssessmentKind.CONTAINER,
    AssessmentKind.VULN_SCAN_CANONICAL,
]


def _stamped(kind: AssessmentKind, **stamp: str) -> SecurityAuditArtifact | VulnFindingsArtifact:
    """`kind`'s document stating one finding, carrying `stamp` (fingerprint fields) as given."""
    if kind == AssessmentKind.VULN_SCAN_CANONICAL:
        return scan(scanned("REPO-abcdef0-001", "auth.py", 41, cwe="CWE-862", **stamp))
    return report(finding("WIDGET-1", "Dockerfile", "12-14", **stamp), kind=kind)


def _native(context: Any, ref: UUID, kind: AssessmentKind) -> Fingerprint:
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
    (candidate,) = REPORTED_FINDINGS[kind](_stamped(kind), repository_id)
    return context.services().findings.intake.fingerprint(candidate)


@pytest.mark.parametrize("kind", STAMPED_KINDS, ids=str)
@pytest.mark.parametrize("stamp", ["wrong-value", "wrong-algo"])
def test_a_stamp_core_does_not_compute_is_refused_and_records_nothing(
    context: Any, ref: UUID, kind: AssessmentKind, stamp: str
) -> None:
    native = _native(context, ref, kind)
    doc = _stamped(
        kind,
        fingerprint="f" * 64 if stamp == "wrong-value" else native.value,
        fingerprint_algo="v999" if stamp == "wrong-algo" else native.algo,
    )
    with pytest.raises(ValidationError, match="fingerprint stamp mismatch"):
        record(context, doc, ref, kind)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.findings.list_for_repository(uow.repository_refs.get(ref).repository_id) == []


@pytest.mark.parametrize("kind", STAMPED_KINDS, ids=str)
@pytest.mark.parametrize("stamp", ["matching", "value-only", "unstamped"])
def test_a_stamp_equal_to_cores_or_none_records_cores_identity(
    context: Any, ref: UUID, kind: AssessmentKind, stamp: str
) -> None:
    native = _native(context, ref, kind)
    stamps = {
        "matching": {"fingerprint": native.value, "fingerprint_algo": native.algo},
        "value-only": {"fingerprint": native.value},
        "unstamped": {},
    }[stamp]
    assessment = record(context, _stamped(kind, **stamps), ref, kind)
    assert assessment.id is not None
    (occurrence,) = _occurrences(context, assessment.id)
    saved = context.services().findings.intake.get(occurrence.finding_id)
    assert (saved.fingerprint_algo, saved.fingerprint) == (native.algo, native.value)


def _store_advisory(context: Any, identifier: str, *aliases: str) -> UUID:
    from traust_core.v1.models.dependencies import Advisory

    with SqlTraustUnitOfWork(context.database) as uow:
        canonical = uow.advisories.get_or_add(Advisory(identifier=identifier))
        assert canonical.id is not None
        for alias in aliases:
            uow.advisories.get_or_add(Advisory(identifier=alias, alias_of_id=canonical.id))
        uow.commit()
    return canonical.id


def _dependency_finding(label: str, advisory: str) -> dict[str, Any]:
    return finding(
        label,
        "go.mod",
        title=f"{advisory} in google.golang.org/grpc",
        category="supply-chain",
        cwes=["CWE-1395"],
        dependency={
            "advisory": advisory,
            "module": "google.golang.org/grpc",
            "ecosystem": "go",
            "installed_version": "v1.56.0",
            "classification": "likely_affected",
            "evidence_level": "manifest",
        },
    )


def test_a_report_dependency_on_a_stored_advisory_is_the_exposure_finding(
    context: Any, ref: UUID
) -> None:
    """A report finding whose dependency names a stored advisory is identified the way an
    impact analysis identifies its dependency finding: (repository, advisory, package)."""
    canonical = _store_advisory(context, "GHSA-m425-mq94-257g", "CVE-2023-44487")
    first = record(
        context,
        report(_dependency_finding("GRPC-1", "GHSA-m425-mq94-257g")),
        ref,
        AssessmentKind.CONTAINER,
    )
    # a later audit names the CVE alias, at another path: still the same finding
    alias = _dependency_finding("GRPC-9", "CVE-2023-44487")
    alias["locations"] = [{"path": "vendor/modules.txt"}]
    second = record(context, report(alias), ref, AssessmentKind.CONTAINER)
    [a] = _occurrences(context, first.id)
    [b] = _occurrences(context, second.id)
    assert a.finding_id == b.finding_id
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(a.finding_id)
    assert (found.advisory_id, found.fingerprint_algo) == (canonical, "exposure-v1")


@pytest.mark.parametrize("stamp", ["exposure", "path"])
def test_a_dependency_rows_stamp_is_checked_against_its_exposure_identity(
    context: Any, ref: UUID, stamp: str
) -> None:
    """A row naming a stored advisory is filed under its exposure identity, so that is the stamp
    Core computes; the path recipe it would have without the advisory is refused."""
    _store_advisory(context, "GHSA-m425-mq94-257g")
    row = _dependency_finding("GRPC-1", "GHSA-m425-mq94-257g")
    [first] = _occurrences(context, record(context, report(row), ref, AssessmentKind.CONTAINER).id)
    with SqlTraustUnitOfWork(context.database) as uow:
        filed = uow.findings.get(first.finding_id)
        repository_id = uow.repository_refs.get(ref).repository_id
    (bare,) = FindingCandidate.of_report(report(row).findings, repository_id)
    path = context.services().findings.intake.fingerprint(bare)
    assert (filed.fingerprint_algo, path.algo) == ("exposure-v1", "v3")
    # the report schema names only `v<N>` recipes, so an exposure stamp states its value alone
    stated = (
        {"fingerprint": filed.fingerprint}
        if stamp == "exposure"
        else {"fingerprint": path.value, "fingerprint_algo": path.algo}
    )
    later = report(row | {"title": "reported again", **stated})
    if stamp == "path":
        with pytest.raises(ValidationError, match="fingerprint stamp mismatch"):
            record(context, later, ref, AssessmentKind.CONTAINER)
        return
    [again] = _occurrences(context, record(context, later, ref, AssessmentKind.CONTAINER).id)
    assert again.finding_id == first.finding_id


def test_a_report_dependency_on_an_unknown_advisory_keeps_its_report_identity(
    context: Any, ref: UUID
) -> None:
    assessment = record(
        context,
        report(_dependency_finding("GRPC-1", "GHSA-xxxx-yyyy-zzzz")),
        ref,
        AssessmentKind.CONTAINER,
    )
    [o] = _occurrences(context, assessment.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = uow.findings.get(o.finding_id)
    assert found.advisory_id is None and found.fingerprint_algo != "exposure-v1"


def _link_packages(context: Any, advisory_id: UUID, *packages: tuple[str, str]) -> None:
    """The stored advisory names each (ecosystem, name) package."""
    from traust_core.v1.models.dependencies import AdvisoryPackage, Package

    with SqlTraustUnitOfWork(context.database) as uow:
        for ecosystem, name in packages:
            stored = uow.packages.get_or_add(Package(ecosystem=ecosystem, name=name))
            assert stored.id is not None
            uow.advisory_packages.get_or_add(
                AdvisoryPackage(advisory_id=advisory_id, package_id=stored.id)
            )
        uow.commit()


def _finding_of(context: Any, assessment: Assessment) -> Any:
    assert assessment.id is not None
    [o] = _occurrences(context, assessment.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        return uow.findings.get(o.finding_id)


def _with_dependency(label: str, path: str, **dependency: Any) -> dict[str, Any]:
    entry = _dependency_finding(label, "GHSA-m425-mq94-257g")
    entry["locations"] = [{"path": path}]
    entry["dependency"] = {"advisory": "GHSA-m425-mq94-257g", **dependency}
    return entry


@pytest.mark.parametrize(
    ("ecosystem", "spellings"),
    [
        ("pypi", ("Requests", "requests")),
        ("pypi", ("zope.interface", "Zope_Interface")),
        ("npm", ("Lodash", "lodash")),
    ],
)
def test_equivalent_package_spellings_are_one_exposure_finding(
    context: Any, ref: UUID, ecosystem: str, spellings: tuple[str, str]
) -> None:
    """The package is keyed as core stores it (`package_name`), so a report's spelling and an
    impact analysis's stored name land on one finding."""
    from traust_core.v1.models.dependencies import Advisory
    from traust_core.v1.services.findings.exposures import exposure_key

    _store_advisory(context, "GHSA-m425-mq94-257g")
    first, second = (
        _finding_of(
            context,
            record(
                context,
                report(_with_dependency(f"DEP-{i}", path, module=name, ecosystem=ecosystem)),
                ref,
                AssessmentKind.CONTAINER,
            ),
        )
        for i, (name, path) in enumerate(zip(spellings, ("a/manifest", "b/manifest"), strict=True))
    )
    assert first.id == second.id and first.fingerprint_algo == "exposure-v1"
    advisory = Advisory(id=first.advisory_id, identifier="GHSA-m425-mq94-257g")
    assert len({exposure_key(advisory, ecosystem, name) for name in spellings}) == 1


def test_an_omitted_ecosystem_is_the_one_the_stored_advisory_names(context: Any, ref: UUID) -> None:
    """The contract lets a report omit `ecosystem`; when the stored advisory names the module
    in exactly one ecosystem, that is the finding's exposure identity."""
    canonical = _store_advisory(context, "GHSA-m425-mq94-257g")
    _link_packages(context, canonical, ("go", "google.golang.org/grpc"))
    bare = _finding_of(
        context,
        record(
            context,
            report(_with_dependency("DEP-1", "go.mod", module="google.golang.org/grpc")),
            ref,
            AssessmentKind.CONTAINER,
        ),
    )
    stated = _finding_of(
        context,
        record(
            context,
            report(
                _with_dependency(
                    "DEP-2", "vendor/x", module="google.golang.org/grpc", ecosystem="go"
                )
            ),
            ref,
            AssessmentKind.CONTAINER,
        ),
    )
    assert bare.id == stated.id and bare.fingerprint_algo == "exposure-v1"


@pytest.mark.parametrize("names", [(), (("npm", "widget"), ("pypi", "widget"))])
def test_an_ecosystem_the_advisory_cant_settle_is_never_guessed(
    context: Any, ref: UUID, names: tuple[tuple[str, str], ...]
) -> None:
    """No stored package, or the module named in two ecosystems: the report identity stays."""
    canonical = _store_advisory(context, "GHSA-m425-mq94-257g")
    _link_packages(context, canonical, *names)
    found = _finding_of(
        context,
        record(
            context,
            report(_with_dependency("DEP-1", "package.json", module="widget")),
            ref,
            AssessmentKind.CONTAINER,
        ),
    )
    assert found.advisory_id is None and found.fingerprint_algo != "exposure-v1"


def test_a_vuln_scans_advisory_score_is_kept_on_the_occurrence_and_view(
    context: Any, ref: UUID
) -> None:
    """traust-contracts#190: a vuln-scan finding's `cvss` is taken in as a report's is, so the
    occurrence holds it and the finding view shows it (risk weight and SLA read it)."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    doc = scan(
        scanned(
            "REPO-abcdef0-003",
            "go.mod",
            3,
            category="supply-chain",
            severity="critical",
            cvss={"vector": vector, "score": 9.8},
            dependency={"advisory": "CVE-2024-0001", "module": "golang.org/x/net"},
        )
    )
    assessment = record(context, doc, ref, AssessmentKind.VULN_SCAN_CANONICAL)
    assert assessment.id is not None
    [occurrence] = _occurrences(context, assessment.id)
    assert (occurrence.cvss_vector, occurrence.cvss_score) == (vector, Decimal("9.8"))
    [view] = context.services().findings.list_by_ids([occurrence.finding_id])
    assert view.cvss is not None and view.cvss.vector == vector


def test_a_vuln_scan_dependency_on_a_stored_advisory_is_the_exposure_finding(
    context: Any, ref: UUID
) -> None:
    """A vuln-scan finding's `dependency` (traust-contracts#190) is identified as a report's is:
    the same advisory and package in one repository is one finding across both kinds."""
    _store_advisory(context, "GHSA-m425-mq94-257g")
    audit = _finding_of(
        context,
        record(
            context,
            report(
                _with_dependency("DEP-1", "go.mod", module="google.golang.org/grpc", ecosystem="go")
            ),
            ref,
            AssessmentKind.CONTAINER,
        ),
    )
    scanned_finding = scanned(
        "REPO-abcdef0-009",
        "vendor/modules.txt",
        2,
        category="supply-chain",
        dependency={
            "advisory": "GHSA-m425-mq94-257g",
            "module": "google.golang.org/grpc",
            "ecosystem": "go",
        },
    )
    swept = _finding_of(
        context, record(context, scan(scanned_finding), ref, AssessmentKind.VULN_SCAN_CANONICAL)
    )
    assert swept.id == audit.id and swept.fingerprint_algo == "exposure-v1"


@pytest.mark.parametrize("kind", [AssessmentKind.CONTAINER, AssessmentKind.VULN_SCAN_CANONICAL])
def test_a_vector_without_a_score_is_scored_at_intake(
    context: Any, ref: UUID, kind: AssessmentKind
) -> None:
    """D14: a producer reports the vector; intake computes cvss_score from it with Core's
    calculator (the data model's `cvss_score`, computed from `cvss_vector` at intake)."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    entry = (
        finding("VEC-1", "Dockerfile", cvss={"vector": vector})
        if kind is AssessmentKind.CONTAINER
        else scanned("REPO-abcdef0-010", "go.mod", 3, cvss={"vector": vector})
    )
    doc = report(entry) if kind is AssessmentKind.CONTAINER else scan(entry)
    assessment = record(context, doc, ref, kind)
    assert assessment.id is not None
    [occurrence] = _occurrences(context, assessment.id)
    assert (occurrence.cvss_vector, occurrence.cvss_score) == (vector, Decimal("7.5"))


def test_a_stated_score_that_differs_from_the_vector_is_still_refused(
    context: Any, ref: UUID
) -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    with pytest.raises(ValidationError, match="not what its vector computes"):
        record(
            context,
            report(finding("VEC-2", "Dockerfile", cvss={"vector": vector, "score": 9.8})),
            ref,
            AssessmentKind.CONTAINER,
        )


def test_a_later_entry_s_vector_scores_the_shared_occurrence(context: Any, ref: UUID) -> None:
    """Two entries with one fingerprint are one append-only occurrence: the first entry with a
    vector supplies its CVSS, even when an unscored entry comes before it."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    doc = report(
        finding("DUP-1", "Dockerfile"),
        finding("DUP-2", "Dockerfile", cvss={"vector": vector}),
    )
    assessment = record(context, doc, ref, AssessmentKind.CONTAINER)
    assert assessment.id is not None
    [occurrence] = _occurrences(context, assessment.id)
    assert (occurrence.cvss_vector, occurrence.cvss_score) == (vector, Decimal("7.5"))


def test_a_score_only_entry_keeps_its_own_score(context: Any, ref: UUID) -> None:
    """Only an entry with no CVSS at all takes a same-fingerprint entry's vector; a score-only
    entry's stated score is never overwritten."""
    from traust_core.v1.models.findings import FindingCandidate
    from traust_core.v1.models.integrity import Fingerprint
    from traust_core.v1.services.findings.intake import _scored_per_fingerprint

    base = FindingCandidate.model_validate(
        {
            "label": "S-1",
            "repository_id": "00000000-0000-0000-0000-000000000001",
            "title": "t",
            "description": "d",
            "reported_severity": "high",
        }
    )
    score_only = base.model_copy(update={"cvss_score": Decimal("5.0")})
    unprefixed = base.model_copy(update={"label": "S-2", "cvss_vector": "AV:N/AC:L"})
    bare = base.model_copy(update={"label": "S-3"})
    key = Fingerprint("v3", "a" * 64)
    out = _scored_per_fingerprint([score_only, unprefixed, bare], [key, key, key])
    assert (out[0].cvss_vector, out[0].cvss_score) == (None, Decimal("5.0"))
    assert (out[2].cvss_vector, out[2].cvss_score) == ("AV:N/AC:L", None)


def test_a_prepared_triage_item_carries_its_rows_advisory_evidence(context: Any, ref: UUID) -> None:
    """Triage reads `dependency.gap` on a prepared item as on a report: the exposure finding's
    row is bound as recording identified it, a code finding's row states no dependency."""
    _store_advisory(context, "GHSA-m425-mq94-257g", "CVE-2023-44487")
    undetermined = _dependency_finding("GRPC-1", "GHSA-m425-mq94-257g")
    undetermined["advisory_backed"] = True
    undetermined["dependency"].update(
        classification="version_not_in_range",
        impact_artifact="0b0e6c2c-3f7e-4d0a-9d3c-7e1f2a4b5c6d",
        gap="undetermined",
    )
    code = finding("CODE-1", "cmd/main.go", "12")
    assessment = record(context, report(undetermined, code), ref, AssessmentKind.CONTAINER)
    assert assessment.id is not None
    items = context.services().findings.decisions.prepare(assessment.id).items
    by_title = {i.finding.title: i.stated for i in items}
    [advisory] = by_title[undetermined["title"]] or ()
    assert advisory.advisory_backed is True and advisory.dependency is not None
    assert (advisory.dependency.classification, advisory.dependency.gap) == (
        "version_not_in_range",
        "undetermined",
    )
    # the row is known: it states no advisory, so no gap
    assert by_title[code["title"]] == (StatedAdvisory(),)


def _prepared(context: Any, assessment: Assessment) -> dict[str, Any]:
    assert assessment.id is not None
    items = context.services().findings.decisions.prepare(assessment.id).items
    return {i.finding.title: i.stated for i in items}


def test_every_row_of_one_exposure_is_stated_whatever_their_order(context: Any, ref: UUID) -> None:
    """Two pins of one advisory and package are one exposure finding: a gap on either row
    reaches triage, in row order."""
    _store_advisory(context, "GHSA-m425-mq94-257g")
    settled = _dependency_finding("GRPC-1", "GHSA-m425-mq94-257g")
    gapped = _dependency_finding("GRPC-2", "GHSA-m425-mq94-257g")
    gapped["locations"] = [{"path": "tools/go.mod"}]
    gapped["dependency"].update(
        installed_version="v1.57.0",
        classification="not_imported",
        impact_artifact="0b0e6c2c-3f7e-4d0a-9d3c-7e1f2a4b5c6d",
        gap="undetermined",
    )
    for rows in ((settled, gapped), (gapped, settled)):
        stated = _prepared(context, record(context, report(*rows), ref, AssessmentKind.CONTAINER))
        [evidence] = [v for t, v in stated.items() if "grpc" in t]
        assert evidence is not None
        assert [e.dependency.gap if e.dependency else None for e in evidence] == [
            r["dependency"].get("gap") for r in rows
        ]


def test_a_row_recorded_before_its_advisory_was_stored_still_binds(context: Any, ref: UUID) -> None:
    """An advisory stored after the report was recorded leaves the occurrence under the
    report's own identity: the row binds by that identity."""
    row = _dependency_finding("GRPC-1", "GHSA-m425-mq94-257g")
    assessment = record(context, report(row), ref, AssessmentKind.CONTAINER)
    _store_advisory(context, "GHSA-m425-mq94-257g")
    [evidence] = _prepared(context, assessment)[row["title"]] or ()
    assert evidence.dependency is not None
    assert evidence.dependency.advisory == "GHSA-m425-mq94-257g"


def test_a_prepared_item_binds_each_documents_own_rows(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Triage binds the rows of each document the assessment holds: with two documents, each
    is read and bound once, its own, never the first again."""
    from collections.abc import Collection, Iterable

    from traust_core.v1.models.artifacts import ReportArtifact
    from traust_core.v1.models.assessment import Artifact
    from traust_core.v1.repositories.objects.store import ObjectStore
    from traust_core.v1.services.artifact_publishing import AssessmentLog
    from traust_core.v1.services.exposure import StoredAdvisories
    from traust_core.v1.services.findings import decisions
    from traust_core.v1.services.findings.intake import FindingIntake

    assessment = record(
        context, report(finding("CODE-1", "cmd/main.go")), ref, AssessmentKind.CONTAINER
    )
    read: list[tuple[UUID | None, bytes]] = []
    bound: list[bytes] = []
    documents = AssessmentLog.documents
    stored, candidates = decisions.stored_bytes, FindingIntake.row_candidates

    def two(
        self: AssessmentLog, assessments: Iterable[Assessment], kinds: Collection[str] | None
    ) -> list[tuple[Assessment, Artifact]]:
        [(held, row)] = documents(self, assessments, kinds)
        return [(held, row), (held, row.model_copy(update={"id": uuid4()}))]

    def reading(objects: ObjectStore, artifact: Artifact) -> bytes:
        # each document's own bytes (trailing whitespace apart), so a binding names its source
        payload = stored(objects, artifact) + b"\n" * (len(read) + 1)
        read.append((artifact.id, payload))
        return payload

    def binding(
        self: FindingIntake,
        assessment: Assessment,
        doc: ReportArtifact | VulnFindingsArtifact,
        *,
        advisories: StoredAdvisories | None = None,
    ) -> list[frozenset[UUID]]:
        bound.append(doc.payload)
        return candidates(self, assessment, doc, advisories=advisories)

    monkeypatch.setattr(AssessmentLog, "documents", two)
    monkeypatch.setattr(decisions, "stored_bytes", reading)
    monkeypatch.setattr(FindingIntake, "row_candidates", binding)
    assert list(_prepared(context, assessment).values()) == [(StatedAdvisory(), StatedAdvisory())]
    assert len({artifact_id for artifact_id, _ in read}) == 2
    assert bound == [payload for _, payload in read] and len(set(bound)) == 2


def test_a_missing_document_leaves_the_items_unknown_not_the_request_failed(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.errors import NotFoundError
    from traust_core.v1.services.findings import decisions

    assessment = record(
        context, report(finding("CODE-1", "cmd/main.go")), ref, AssessmentKind.CONTAINER
    )

    def gone(*_: Any) -> bytes:
        raise NotFoundError("object missing")

    monkeypatch.setattr(decisions, "stored_bytes", gone)
    assert [s for s in _prepared(context, assessment).values()] == [None]


def test_a_store_failure_is_raised_not_read_as_unknown(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.errors import RepositoryError
    from traust_core.v1.services.findings import decisions

    assessment = record(
        context, report(finding("CODE-1", "cmd/main.go")), ref, AssessmentKind.CONTAINER
    )

    def failed(*_: Any) -> bytes:
        raise RepositoryError("the store is down")

    monkeypatch.setattr(decisions, "stored_bytes", failed)
    with pytest.raises(RepositoryError):
        _prepared(context, assessment)


def test_an_unreadable_row_is_refused_and_the_gap_is_one_vocabulary() -> None:
    import typing

    from traust_core.v1 import contracts
    from traust_core.v1.models.dependencies import ImpactState, MatchDependency
    from traust_core.v1.models.findings import DependencyGap, FindingDependency, StatedRow

    with pytest.raises(pydantic.ValidationError):
        StatedRow.model_validate({"dependency": {"advisory": "x", "module": "y", "gap": "stale"}})
    with pytest.raises(pydantic.ValidationError):  # the marker is the contract's boolean
        StatedRow.model_validate({"advisory_backed": "yes"})
    assert StatedRow.model_validate({"id": "X-1", "title": "t"}) == StatedRow()
    [vocabulary, _] = typing.get_args(FindingDependency.model_fields["gap"].annotation)
    assert vocabulary is DependencyGap
    assert (
        MatchDependency.model_fields["gap"].annotation
        == FindingDependency.model_fields["gap"].annotation
    )
    # the one value the contract admits, spelled as the adjudicator's own gap state
    schema = contracts.schema("report")["$defs"]["finding"]["properties"]["dependency"]
    assert schema["properties"]["gap"]["enum"] == [DependencyGap.UNDETERMINED.value]
    assert DependencyGap.UNDETERMINED.value == ImpactState.UNDETERMINED.value


def _gapped(row: dict[str, Any]) -> dict[str, Any]:
    row["dependency"].update(
        classification="not_imported",
        impact_artifact="0b0e6c2c-3f7e-4d0a-9d3c-7e1f2a4b5c6d",
        gap="undetermined",
    )
    return row


def test_rows_sharing_a_label_are_each_identified_by_their_own_dependency(
    context: Any, ref: UUID, unchecked: None
) -> None:
    """A report may repeat a label: each row's exposure is its own dependency's, so a gap on
    one advisory's row never reaches the other advisory's finding."""
    first = _store_advisory(context, "GHSA-m425-mq94-257g")
    second = _store_advisory(context, "GHSA-qppj-fm5r-hxr3")
    gapped = _gapped(_dependency_finding("DEP-1", "GHSA-m425-mq94-257g"))
    settled = _dependency_finding("DEP-1", "GHSA-qppj-fm5r-hxr3")
    assessment = record(context, report(gapped, settled), ref, AssessmentKind.CONTAINER)
    assert assessment.id is not None
    items = context.services().findings.decisions.prepare(assessment.id).items
    stated = {
        i.finding.advisory_id: [(e.dependency.advisory, e.dependency.gap) for e in i.stated or ()]
        for i in items
    }
    assert stated == {
        first: [("GHSA-m425-mq94-257g", "undetermined")],
        second: [("GHSA-qppj-fm5r-hxr3", None)],
    }
    # each finding's current answer is stamped, not only the label's last one
    import sqlalchemy as sa

    with SqlTraustUnitOfWork(context.database) as uow:
        stamped = {
            i.finding.advisory_id: uow.connection.execute(
                sa.text("SELECT current_severity FROM finding WHERE id = :id"),
                {"id": str(i.finding.id)},
            ).scalar_one()
            for i in items
        }
    assert stamped == {first: "high", second: "high"}


def test_an_alias_stored_later_never_binds_a_row_to_another_finding(
    context: Any, ref: UUID
) -> None:
    """A row filed under an advisory unknown at recording keeps its report identity; once the
    advisory is stored as an alias of another row's advisory, today's exposure would be that
    other row's finding. Each row is read as the store held it when its audit was recorded
    (D31), so each binds the finding it was admitted as: its gap stays with its own finding
    and never lands on the canonical one."""
    canonical = _store_advisory(context, "GHSA-m425-mq94-257g")
    known = _dependency_finding("GRPC-1", "GHSA-m425-mq94-257g")
    alias = _gapped(_dependency_finding("GRPC-2", "CVE-2023-44487"))
    alias["locations"] = [{"path": "vendor/modules.txt"}]
    assessment = record(context, report(known, alias), ref, AssessmentKind.CONTAINER)
    from traust_core.v1.models.dependencies import Advisory

    with SqlTraustUnitOfWork(context.database) as uow:
        uow.advisories.get_or_add(Advisory(identifier="CVE-2023-44487", alias_of_id=canonical))
        uow.commit()
    assert assessment.id is not None
    items = context.services().findings.decisions.prepare(assessment.id).items
    stated = {i.finding.advisory_id: i.stated for i in items}
    assert set(stated) == {canonical, None}
    [own] = stated[canonical] or ()
    [aliased] = stated[None] or ()
    assert own.dependency is not None and own.dependency.advisory == "GHSA-m425-mq94-257g"
    assert aliased.dependency is not None and aliased.dependency.gap == "undetermined"


@pytest.mark.parametrize(
    "error",
    [
        IntegrityError("finding x has a broken claim history"),
        ConflictError("a retained claim identity belongs to multiple findings"),
    ],
)
def test_a_corrupt_claim_history_is_raised_not_read_as_unknown(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    from traust_core.v1.services.findings.intake import FindingIntake

    assessment = record(
        context, report(finding("CODE-1", "cmd/main.go")), ref, AssessmentKind.CONTAINER
    )

    def corrupt(*_: Any) -> Any:
        raise error

    monkeypatch.setattr(FindingIntake, "_claimed_identities", corrupt)
    with pytest.raises(type(error)):
        _prepared(context, assessment)


def test_a_row_the_identity_rules_refuse_leaves_its_document_unknown(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.services.findings.intake import FindingIntake

    assessment = record(
        context, report(finding("CODE-1", "cmd/main.go")), ref, AssessmentKind.CONTAINER
    )

    def refused(*_: Any, **__: Any) -> Any:
        raise ValidationError("CODE-1: no severity reported")

    monkeypatch.setattr(FindingIntake, "_fingerprint", refused)
    assert list(_prepared(context, assessment).values()) == [None]


def _one_unreadable(monkeypatch: pytest.MonkeyPatch, unreadable: str) -> None:
    """The row on `unreadable`'s path states advisory evidence its model refuses."""
    from traust_core.v1.models.findings import FindingDependency

    real = StatedAdvisory.of_row

    def of_row(row: Any) -> StatedAdvisory:
        stated = real(row)
        if stated.dependency is not None and stated.dependency.installed_version == unreadable:
            FindingDependency.model_validate({"advisory": "x", "module": "y", "gap": "stale"})
        return stated

    monkeypatch.setattr(StatedAdvisory, "of_row", of_row)


def _two_pins(context: Any, ref: UUID, *, gapped: bool) -> Assessment:
    _store_advisory(context, "GHSA-m425-mq94-257g")
    readable = _dependency_finding("GRPC-1", "GHSA-m425-mq94-257g")
    if gapped:
        _gapped(readable)
    other = _dependency_finding("GRPC-2", "GHSA-m425-mq94-257g")
    other["locations"] = [{"path": "tools/go.mod"}]
    other["dependency"]["installed_version"] = "v1.57.0"
    return record(context, report(readable, other), ref, AssessmentKind.CONTAINER)


def test_an_unreadable_row_never_hides_a_siblings_gap(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One exposure, two pins: one row's evidence can't be read, the other states a gap. The
    gap stands whatever the unreadable row says, so triage still reads it."""
    assessment = _two_pins(context, ref, gapped=True)
    _one_unreadable(monkeypatch, "v1.57.0")
    [evidence] = [v for t, v in _prepared(context, assessment).items() if "grpc" in t]
    assert [e.dependency.gap if e.dependency else None for e in evidence or ()] == ["undetermined"]


def test_an_unreadable_row_leaves_an_ungapped_finding_unknown(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no gap read, the unreadable row may hold one: unknown, never "no gap"."""
    assessment = _two_pins(context, ref, gapped=False)
    _one_unreadable(monkeypatch, "v1.57.0")
    [evidence] = [v for t, v in _prepared(context, assessment).items() if "grpc" in t]
    assert evidence is None


def test_a_degraded_read_logs_no_document_text(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A host's own formatter renders whatever a record carries: the warning names the
    assessment, artifact and error class, never the error's document-derived text."""
    import logging

    from traust_core.v1.errors import DocumentError, Issue
    from traust_core.v1.services.findings import decisions

    marker = "SECRET-DOCUMENT-VALUE"
    assessment = _two_pins(context, ref, gapped=False)
    _one_unreadable(monkeypatch, "v1.57.0")
    with caplog.at_level(logging.WARNING, logger=decisions.__name__):
        _prepared(context, assessment)

    def unreadable(*_: Any) -> bytes:
        raise DocumentError("report", [Issue("findings[0].dependency", marker)])

    monkeypatch.setattr(decisions, "stored_bytes", unreadable)
    with caplog.at_level(logging.WARNING, logger=decisions.__name__):
        _prepared(context, assessment)
    records = [r for r in caplog.records if r.name == decisions.__name__]
    assert {getattr(r, "error_type", None) for r in records} == {
        "ValidationError",
        "DocumentError",
    }
    formatted = "\n".join(logging.Formatter().format(r) for r in records)
    assert marker not in formatted and "stale" not in formatted
    assert all(r.exc_info is None for r in records)


def _scanned_dependency(label: str, advisory: str, file: str, **dependency: Any) -> dict[str, Any]:
    return scanned(
        label,
        file,
        None,
        category="supply-chain",
        title=f"{advisory} in google.golang.org/grpc ({label})",
        dependency={
            "advisory": advisory,
            "module": "google.golang.org/grpc",
            "ecosystem": "go",
            "installed_version": "v1.56.0",
            **dependency,
        },
    )


def test_a_row_only_its_exposure_identifies_still_binds(context: Any, ref: UUID) -> None:
    """A scan row whose location no report identity accepts (`file: "."`) is recorded by its
    exposure alone: it binds by that, and the scan's other rows keep their evidence."""
    _store_advisory(context, "GHSA-m425-mq94-257g")
    _store_advisory(context, "GHSA-qppj-fm5r-hxr3")
    root = _scanned_dependency("REPO-abcdef0-001", "GHSA-m425-mq94-257g", ".")
    gapped = _scanned_dependency(
        "REPO-abcdef0-002",
        "GHSA-qppj-fm5r-hxr3",
        "go.mod",
        classification="not_imported",
        impact_artifact="0b0e6c2c-3f7e-4d0a-9d3c-7e1f2a4b5c6d",
        gap="undetermined",
    )
    assessment = record(context, scan(root, gapped), ref, AssessmentKind.VULN_SCAN_CANONICAL)
    stated = {
        t: [(e.dependency.advisory, e.dependency.gap) for e in v or ()]
        for t, v in _prepared(context, assessment).items()
    }
    assert sorted(stated.values()) == [
        [("GHSA-m425-mq94-257g", None)],
        [("GHSA-qppj-fm5r-hxr3", "undetermined")],
    ]


def test_a_row_whose_ecosystem_the_advisory_no_longer_settles_still_binds(
    context: Any, ref: UUID
) -> None:
    """A row that omitted its ecosystem was recorded under the one the stored advisory named.
    Once the advisory names the module in a second ecosystem too, each named ecosystem's
    exposure is tried: the gapped row still reaches its finding, which never reads as
    gap-free from its other pin."""
    canonical = _store_advisory(context, "GHSA-m425-mq94-257g")
    _link_packages(context, canonical, ("go", "google.golang.org/grpc"))
    bare = _gapped(_with_dependency("DEP-1", "go.mod", module="google.golang.org/grpc"))
    pinned = _with_dependency(
        "DEP-2",
        "tools/go.mod",
        module="google.golang.org/grpc",
        ecosystem="go",
        installed_version="v1.57.0",
    )
    assessment = record(context, report(bare, pinned), ref, AssessmentKind.CONTAINER)
    _link_packages(context, canonical, ("pypi", "google.golang.org/grpc"))
    [evidence] = list(_prepared(context, assessment).values())
    assert [e.dependency.gap if e.dependency else None for e in evidence or ()] == [
        "undetermined",
        None,
    ]


def test_a_document_that_cant_be_read_leaves_every_finding_incomplete(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two documents, one unreadable: it may state a gap for any finding, so the readable
    one's ungapped rows never read as gap-free."""
    from traust_core.v1.errors import NotFoundError
    from traust_core.v1.services.artifact_publishing import AssessmentLog
    from traust_core.v1.services.findings import decisions

    _store_advisory(context, "GHSA-m425-mq94-257g")
    assessment = record(
        context,
        report(_dependency_finding("GRPC-1", "GHSA-m425-mq94-257g")),
        ref,
        AssessmentKind.CONTAINER,
    )
    documents, read = AssessmentLog.documents, decisions.stored_bytes
    monkeypatch.setattr(AssessmentLog, "documents", lambda *a: documents(*a) * 2)
    calls: list[int] = []

    def second_gone(*args: Any) -> bytes:
        calls.append(1)
        if len(calls) == 2:
            raise NotFoundError("object missing")
        return read(*args)

    monkeypatch.setattr(decisions, "stored_bytes", second_gone)
    assert list(_prepared(context, assessment).values()) == [None]


def test_a_gapped_row_that_binds_nothing_leaves_every_finding_incomplete(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A gapped row no identity binds now (a rebaseline moved its finding) may be any admitted
    finding's: a sibling's ungapped row never reads as that finding's whole evidence."""
    import logging

    from traust_core.v1.services.findings import decisions
    from traust_core.v1.services.findings.intake import FindingIntake

    _store_advisory(context, "GHSA-m425-mq94-257g")
    gapped = _gapped(_dependency_finding("GRPC-1", "GHSA-m425-mq94-257g"))
    settled = _dependency_finding("GRPC-2", "GHSA-m425-mq94-257g")
    settled["locations"] = [{"path": "tools/go.mod"}]
    settled["dependency"]["installed_version"] = "v1.57.0"
    assessment = record(context, report(gapped, settled), ref, AssessmentKind.CONTAINER)
    real = FindingIntake.row_candidates

    def moved(self: Any, *args: Any, **kwargs: Any) -> list[frozenset[UUID]]:
        _, second = real(self, *args, **kwargs)
        return [frozenset(), second]

    monkeypatch.setattr(FindingIntake, "row_candidates", moved)
    with caplog.at_level(logging.WARNING, logger=decisions.__name__):
        assert list(_prepared(context, assessment).values()) == [None]
    # the withheld evidence is diagnosable in the deployed JSON logs: why and how many, never
    # the rows' text
    [warning] = [_deployed_json(r) for r in caplog.records if r.name == decisions.__name__]
    assert (warning["reason"], warning["count"]) == ("unattributed", 1)
    assert "GHSA-m425-mq94-257g" not in json.dumps(warning)


def test_an_ungapped_row_that_binds_two_findings_hides_no_gap(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row binding two findings matters only if it could carry a gap: an ungapped one leaves
    both findings' own rows standing."""
    from traust_core.v1.services.findings.intake import FindingIntake

    assessment = _two_pins(context, ref, gapped=False)
    real = FindingIntake.row_candidates

    def ambiguous(self: Any, *args: Any, **kwargs: Any) -> list[frozenset[UUID]]:
        first, second = real(self, *args, **kwargs)
        return [first, second | {uuid4()}]

    monkeypatch.setattr(FindingIntake, "row_candidates", ambiguous)
    [evidence] = list(_prepared(context, assessment).values())
    assert [e.dependency.installed_version for e in evidence or () if e.dependency] == ["v1.56.0"]


def test_a_resolved_ecosystem_is_read_once_per_row(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row whose omitted ecosystem the stored advisory settles is read once when its evidence
    is prepared (`StoredAdvisories.kept`, one read per advisory and module)."""
    from traust_core.v1.services.exposure import StoredAdvisories

    canonical = _store_advisory(context, "GHSA-m425-mq94-257g")
    _link_packages(context, canonical, ("go", "google.golang.org/grpc"))
    bare = _with_dependency("DEP-1", "go.mod", module="google.golang.org/grpc")
    assessment = record(context, report(bare), ref, AssessmentKind.CONTAINER)
    calls: list[str] = []
    real = StoredAdvisories.kept

    def counted(self: Any, identifier: str, module: str) -> Any:
        calls.append(module)
        return real(self, identifier, module)

    monkeypatch.setattr(StoredAdvisories, "kept", counted)
    [evidence] = list(_prepared(context, assessment).values())
    assert evidence is not None
    assert calls == ["google.golang.org/grpc"]


def test_a_gapped_row_binding_two_findings_is_logged_once_per_artifact(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from traust_core.v1.services.findings import decisions
    from traust_core.v1.services.findings.intake import FindingIntake

    assessment = _two_pins(context, ref, gapped=True)
    real = FindingIntake.row_candidates

    def ambiguous(self: Any, *args: Any, **kwargs: Any) -> list[frozenset[UUID]]:
        first, second = real(self, *args, **kwargs)
        return [first | {uuid4()}, second]

    monkeypatch.setattr(FindingIntake, "row_candidates", ambiguous)
    with caplog.at_level(logging.WARNING, logger=decisions.__name__):
        [evidence] = list(_prepared(context, assessment).values())
    assert evidence is None  # its only gapped row can't be attributed
    [warning] = [_deployed_json(r) for r in caplog.records if r.name == decisions.__name__]
    assert (warning["reason"], warning["count"]) == ("ambiguous", 1)


def _deployed_json(record: logging.LogRecord) -> dict[str, Any]:
    """The record as Core's deployed JSON formatter writes it: only its allowlisted fields."""
    from traust_core.v1.context.logging import _CorrelationFilter, _SafeFormatter

    copy = logging.makeLogRecord(record.__dict__)
    _CorrelationFilter().filter(copy)
    return json.loads(_SafeFormatter("json").format(copy))
