"""CVSS remediation plan step 6: severity and dependency evidence errors on new reports and
scans."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from tests.v1.services.reporting.documents import (
    HIGH_VECTOR,
    MEDIUM_VECTOR,
    Doc,
    severity_evidence_report,
    severity_evidence_scan,
    write,
)
from traust_core.v1 import contracts
from traust_core.v1.services.reporting import ReportingService, ReportValidation
from traust_core.v1.services.reporting.checks import (
    _ELIMINATING,
    SEVERITY_EVIDENCE_SINCE,
    cross_validate,
    cross_validate_vuln_findings,
)

Build = Callable[[], Doc]
FAMILIES = [
    pytest.param(severity_evidence_report, cross_validate, "x-security-audit.json", id="report"),
    pytest.param(
        severity_evidence_scan,
        cross_validate_vuln_findings,
        "x-vuln-findings.json",
        id="vuln-findings",
    ),
]


def _errors(check: Callable[[Doc, ReportValidation], None], document: Doc) -> list[str]:
    result = ReportValidation("<test>")
    check(document, result)
    return result.errors


def _evidence_errors(check: Callable[[Doc, ReportValidation], None], document: Doc) -> list[str]:
    """The severity-evidence errors only: a changed severity also unbalances the counts."""
    marks = ("CVSS calculator", "precision_gates", "dependency", "impact_artifact", "not_affected")
    return [e for e in _errors(check, document) if any(m in e for m in marks)]


def _predate(document: Doc) -> None:
    eve = (date.fromisoformat(SEVERITY_EVIDENCE_SINCE) - timedelta(days=1)).isoformat()
    if "scanned_at" in document:
        document["scanned_at"] = f"{eve}T23:59:00Z"
    else:
        document["metadata"]["date"] = eve


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_new_document_whose_severities_are_their_bands_passes(
    reporting: ReportingService, tmp_path: Path, build: Build, check: Any, name: str
) -> None:
    assert _errors(check, build()) == []
    (result,) = reporting.validate_reports(write(tmp_path, name, build()))
    assert result.passed, result.errors


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
@pytest.mark.parametrize("severity", ["critical", "medium", "low", "informational"])
def test_a_severity_that_is_not_its_vectors_band_is_an_error(
    reporting: ReportingService,
    tmp_path: Path,
    build: Build,
    check: Any,
    name: str,
    severity: str,
) -> None:
    document = build()
    document["findings"][0]["severity"] = severity
    [error] = _evidence_errors(check, document)
    assert f"severity '{severity}' is not 'high'" in error
    assert HIGH_VECTOR in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_no_class_of_finding_is_exempt_from_its_band(build: Build, check: Any, name: str) -> None:
    # a former floor class (credential transport at least high) files at its vector's band
    document = build()
    finding = document["findings"][0]
    finding.update(severity="high", category="secrets-management", cwe="CWE-319")
    finding["cvss"] = {"vector": MEDIUM_VECTOR}
    assert any("is not 'medium'" in e for e in _evidence_errors(check, document))


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_vector_the_calculator_cannot_score_is_an_error(
    build: Build, check: Any, name: str
) -> None:
    document = build()
    document["findings"][0]["cvss"] = {"vector": "CVSS:3.1/AV:N"}
    assert any("can't score" in e for e in _errors(check, document))


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_missing_precision_gates_block_is_an_error(build: Build, check: Any, name: str) -> None:
    document = build()
    del document["metadata"]["additional"]["precision_gates"]
    [error] = _evidence_errors(check, document)
    assert "metadata.additional.precision_gates is required" in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
@pytest.mark.parametrize(
    "gates",
    [
        "ran",
        [],
        {},
        {"crit_high_evaluated": 1},
        {"fired": []},
        {"crit_high_evaluated": -1, "fired": []},
        {"crit_high_evaluated": True, "fired": []},
        {"crit_high_evaluated": 1, "fired": [{"candidate": "x", "gate": "dependency"}]},
        {"crit_high_evaluated": 1.5, "fired": []},
        {
            "crit_high_evaluated": 1,
            "fired": [{"candidate": "x", "gate": "g", "action": "downgard"}],
        },
        {
            "crit_high_evaluated": 1,
            "fired": [{"candidate": " ", "gate": "g", "action": "downgraded"}],
        },
        {
            "crit_high_evaluated": 1,
            "fired": [{"candidate": "x", "gate": "", "action": "downgraded"}],
        },
    ],
)
def test_a_precision_gates_block_that_records_nothing_is_an_error(
    build: Build, check: Any, name: str, gates: Any
) -> None:
    document = build()
    document["metadata"]["additional"]["precision_gates"] = gates
    [error] = _evidence_errors(check, document)
    assert "metadata.additional.precision_gates is malformed" in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_fired_gate_record_passes(build: Build, check: Any, name: str) -> None:
    document = build()
    document["metadata"]["additional"]["precision_gates"] = {
        "crit_high_evaluated": 2,
        "fired": [{"candidate": "x", "gate": "dependency", "action": "dependency_audit"}],
    }
    assert _evidence_errors(check, document) == []


def test_a_new_scan_is_checked_by_its_own_date_never_a_cumulative_stamp() -> None:
    scan = severity_evidence_scan()
    scan["metadata"]["additional"]["cumulative"] = {"original_report_date": "2026-01-01"}
    scan["findings"][0]["severity"] = "low"
    assert any("is not 'high'" in e for e in _errors(cross_validate_vuln_findings, scan))


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
@pytest.mark.parametrize(("score", "errs"), [(7.5, False), (7, True), (9.8, True), (5.3, True)])
def test_a_stated_score_is_the_one_its_vector_computes(
    build: Build, check: Any, name: str, score: float, errs: bool
) -> None:
    document = build()
    document["findings"][0]["cvss"]["score"] = score
    found = [e for e in _evidence_errors(check, document) if "cvss.score" in e]
    assert bool(found) is errs, found


def test_the_eliminating_classifications_are_the_contracts_own() -> None:
    assert {str(c) for c in _ELIMINATING} == {"version_not_in_range", "not_imported"}
    assert {str(c) for c in _ELIMINATING} <= set(contracts.enum_values("impact-classification"))


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_document_dated_before_the_rules_is_not_corrected(
    build: Build, check: Any, name: str
) -> None:
    document = build()
    _predate(document)
    document["findings"][0]["severity"] = "low"
    del document["metadata"]["additional"]["precision_gates"]
    assert _evidence_errors(check, document) == []


IMPACT_ARTIFACT = "0b0e6c2c-3f7e-4d0a-9d3c-7e1f2a4b5c6d"


def _advisory(document: Doc, **dependency: Any) -> dict[str, Any]:
    finding = document["findings"][0]
    finding["advisory_backed"] = True
    finding["dependency"] = {
        "advisory": "CVE-2026-0001",
        "module": "example.com/widget/lib",
        "ecosystem": "go",
        "installed_version": "v1.2.3",
        "vulnerable_range": "< 1.2.4",
        "classification": "affected",
        "evidence_level": "symbol",
        "impact_artifact": IMPACT_ARTIFACT,
        **dependency,
    }
    finding["dependency"] = {k: v for k, v in finding["dependency"].items() if v is not None}
    return finding


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_an_advisory_backed_finding_with_its_evidence_passes(
    build: Build, check: Any, name: str
) -> None:
    document = build()
    _advisory(document)
    assert _errors(check, document) == []


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_an_advisory_backed_finding_without_its_dependency_is_an_error(
    build: Build, check: Any, name: str
) -> None:
    document = build()
    del _advisory(document)["dependency"]
    [error] = _evidence_errors(check, document)
    assert "advisory-backed finding carries finding.dependency" in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
@pytest.mark.parametrize("marker", [False, None])
def test_a_finding_not_marked_advisory_backed_needs_no_dependency(
    build: Build, check: Any, name: str, marker: bool | None
) -> None:
    # the marker decides, never the finding's prose: a code finding citing a CVE is not one
    document = build()
    finding = document["findings"][0]
    finding["title"] = "Regression of the CVE-2026-0001 fix in the widget handler"
    if marker is not None:
        finding["advisory_backed"] = marker
    assert _evidence_errors(check, document) == []


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
@pytest.mark.parametrize("classification", ["version_not_in_range", "not_imported"])
def test_a_filed_finding_its_row_eliminates_belongs_in_not_affected(
    build: Build, check: Any, name: str, classification: str
) -> None:
    document = build()
    _advisory(document, classification=classification, evidence_level="manifest")
    [error] = _evidence_errors(check, document)
    assert f"classified '{classification}' belongs in not_affected" in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_range_conflict_is_a_finding_not_an_error(
    reporting: ReportingService, tmp_path: Path, build: Build, check: Any, name: str
) -> None:
    # D7: the sources' ranges disagree on the installed version; the adjudicator files it,
    # marked undetermined, at the published score
    document = build()
    finding = _advisory(
        document,
        classification="version_not_in_range",
        evidence_level="manifest",
        gap="undetermined",
    )
    finding["description"] += (
        " The sources disagree: one advisory's range (< 1.2.3) excludes v1.2.3, the other's "
        "(< 1.2.4) includes it."
    )
    assert _errors(check, document) == []
    (result,) = reporting.validate_reports(write(tmp_path, name, document))
    assert result.passed, result.errors


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
@pytest.mark.parametrize("artifact", [None, "", "  "])
@pytest.mark.parametrize("classification", ["affected", "likely_affected", "not_observed"])
def test_a_classification_with_no_impact_artifact_is_an_error(
    build: Build, check: Any, name: str, artifact: str | None, classification: str
) -> None:
    document = build()
    _advisory(document, classification=classification, impact_artifact=artifact)
    [error] = _evidence_errors(check, document)
    assert f"classification '{classification}' has no impact_artifact" in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_dependency_with_no_impact_row_names_no_classification(
    build: Build, check: Any, name: str
) -> None:
    document = build()
    _advisory(document, classification=None, evidence_level=None, impact_artifact=None)
    assert _errors(check, document) == []


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_whole_number_count_is_a_count(build: Build, check: Any, name: str) -> None:
    # JSON Schema's integer admits 0.0, so the content check does too
    document = build()
    document["metadata"]["additional"]["precision_gates"] = {
        "crit_high_evaluated": 0.0,
        "fired": [],
    }
    assert _evidence_errors(check, document) == []


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_an_overflowing_count_is_a_malformed_record_and_the_sweep_goes_on(
    reporting: ReportingService, tmp_path: Path, build: Build, check: Any, name: str
) -> None:
    # JSON decodes an exponent beyond float range to infinity: no count, never a crash
    document = build()
    document["metadata"]["additional"]["precision_gates"] = {
        "crit_high_evaluated": "@COUNT@",
        "fired": [],
    }
    overflowing = write(tmp_path / "a", name, document)
    overflowing.write_text(overflowing.read_text().replace('"@COUNT@"', "1e400"))
    write(tmp_path / "b", name, build())
    first, second = reporting.validate_reports(tmp_path)
    assert any("crit_high_evaluated" in e or "is malformed" in e for e in first.errors)
    assert second.passed, second.errors
    document["metadata"]["additional"]["precision_gates"]["crit_high_evaluated"] = float("inf")
    [error] = _evidence_errors(check, document)
    assert "metadata.additional.precision_gates is malformed" in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_the_gate_action_vocabulary_is_read_once_not_per_fired_gate(
    build: Build, check: Any, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.services.reporting import checks

    document = build()
    document["metadata"]["additional"]["precision_gates"] = {
        "crit_high_evaluated": 3,
        "fired": [
            {"candidate": f"c{i}", "gate": "dependency", "action": "dependency_audit"}
            for i in range(3)
        ],
    }
    getattr(checks, "_gate_actions", lambda: None)()  # warm, where the vocabulary is shared
    reads: list[Path] = []
    real = contracts._read_json
    monkeypatch.setattr(contracts, "_read_json", lambda p: reads.append(p) or real(p))
    assert _evidence_errors(check, document) == []
    assert [p for p in reads if "precision-gate-action" in p.name] == []
