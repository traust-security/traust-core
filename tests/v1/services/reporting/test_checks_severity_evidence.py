"""CVSS remediation plan step 6: severity and dependency evidence errors on new reports and
scans."""

from __future__ import annotations

from collections.abc import Callable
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
from traust_core.v1.services.reporting import ReportingService, ReportValidation
from traust_core.v1.services.reporting.checks import cross_validate, cross_validate_vuln_findings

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
    marks = ("CVSS calculator", "precision_gates")
    return [e for e in _errors(check, document) if any(m in e for m in marks)]


def _predate(document: Doc) -> None:
    if "scanned_at" in document:
        document["scanned_at"] = "2026-12-07T23:59:00Z"
    else:
        document["metadata"]["date"] = "2026-12-07"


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
@pytest.mark.parametrize("gates", [None, "ran", []])
def test_a_missing_precision_gates_block_is_an_error(
    build: Build, check: Any, name: str, gates: Any
) -> None:
    document = build()
    if gates is None:
        del document["metadata"]["additional"]["precision_gates"]
    else:
        document["metadata"]["additional"]["precision_gates"] = gates
    [error] = _evidence_errors(check, document)
    assert "metadata.additional.precision_gates is required" in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_document_dated_before_the_rules_is_not_corrected(
    build: Build, check: Any, name: str
) -> None:
    document = build()
    _predate(document)
    document["findings"][0]["severity"] = "low"
    del document["metadata"]["additional"]["precision_gates"]
    assert _evidence_errors(check, document) == []
