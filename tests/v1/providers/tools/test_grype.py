"""grype's candidates: the scan's argv and env, its exit codes, and the matches as findings.
Ported from traust-engine's test_adapter_contract_boundary grype cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.v1.providers.tools.osv_support import CLOCK, STAMP
from traust_core.v1.errors import DocumentError
from traust_core.v1.providers.process import ProcessResult
from traust_core.v1.providers.tools import grype

MATCHES = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2026-0001",
                "severity": "High",
                "urls": [
                    "https://cwe.mitre.org/CWE-79",
                    "https://cwe.mitre.org/x",
                    "https://x.test",
                ],
                "fix": {"versions": [{"version": "1.1"}, {"version": "1.2"}]},
            },
            "relatedVulnerabilities": [{"description": "from the related record"}],
            "artifact": {
                "name": "example-package",
                "type": "rpm",
                "version": "1.0",
                "locations": [{"path": "usr/lib/example.so"}],
            },
        },
        {
            "vulnerability": {"id": "CVE-2026-0002", "severity": "Low", "description": "own"},
            "artifact": {"name": "lib", "type": "npm", "version": "2.0"},
        },
    ]
}


class Runner:
    def __init__(self, returncode: int = 0, stdout: bytes = b"", stderr: bytes = b"") -> None:
        self.result = (returncode, stdout, stderr)
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def run(self, argv: list[str], **kw: Any) -> ProcessResult:
        self.calls.append((list(argv), kw))
        return ProcessResult(tuple(argv), *self.result, 0.1)


def test_the_command_scans_the_target_as_json() -> None:
    assert grype.command("/sbom.json") == ["grype", "/sbom.json", "-o", "json"]


def test_matches_become_findings_with_cwes_fix_and_locations() -> None:
    first, second = grype.parse_matches(MATCHES)
    assert first == {
        "id": "CVE-2026-0001:example-package@1.0",
        "title": "CVE-2026-0001 in example-package 1.0",
        "severity": "high",
        "cwes": ["CWE-79"],
        "locations": [{"path": "usr/lib/example.so"}],
        "description": "from the related record",
        "remediation": "Upgrade example-package to 1.1, 1.2",
        "category": "dependency_vulnerability",
    }
    assert second["locations"] == [{"path": "npm:lib"}]  # no locations: the package itself
    assert (second["description"], second["remediation"], second["cwes"]) == ("own", "", [])
    assert grype.parse_matches({}) == []


def test_package_locations_survive_conversion(tmp_path: Path) -> None:
    runner = Runner(1, json.dumps(MATCHES).encode())
    result = grype.scan(tmp_path, runner, CLOCK, scanner_version="0.115.0")  # type: ignore[arg-type]
    assert result.findings[0].locations[0].path == "usr/lib/example.so"
    assert result.metadata.tool == "grype" and result.metadata.scanner_version == "0.115.0"
    doc = json.loads(result.payload)
    assert (doc["target"], doc["scanned_at"]) == (str(tmp_path), STAMP)
    assert doc["summary"] == {"total": 2, "by_severity": {"high": 1, "low": 1}}


def test_the_scan_freezes_the_database_by_default(tmp_path: Path) -> None:
    runner = Runner(0, b'{"matches": []}')
    grype.scan(tmp_path, runner, CLOCK, scanner_version="")  # type: ignore[arg-type]
    grype.scan(tmp_path, runner, CLOCK, scanner_version="", freeze=False)  # type: ignore[arg-type]
    (argv, frozen), (_, thawed) = runner.calls
    assert argv == ["grype", str(tmp_path), "-o", "json"]
    assert frozen == {
        "env": {"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"},
        "check": False,
        "timeout_seconds": grype.SCAN_SECONDS,
    }
    assert thawed["env"] is None


def test_an_exit_above_one_is_a_tool_failure(tmp_path: Path) -> None:
    runner = Runner(2, b"", b"db is stale " * 100)
    with pytest.raises(RuntimeError, match=r"grype failed \(exit 2\): db is stale") as raised:
        grype.scan(tmp_path, runner, CLOCK, scanner_version="")  # type: ignore[arg-type]
    assert len(str(raised.value)) < 600


def test_output_that_is_not_json_is_a_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        grype.scan(tmp_path, Runner(0, b"oops"), CLOCK, scanner_version="")  # type: ignore[arg-type]


@pytest.mark.parametrize("severity", ["Unknown", "urgent"])
def test_native_unknown_scanner_severity_cannot_be_relabelled_as_low(
    tmp_path: Path, severity: str
) -> None:
    raw = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2026-0001", "severity": severity},
                "artifact": {"name": "fixture", "type": "rpm", "version": "1"},
            }
        ]
    }
    with pytest.raises(DocumentError):
        grype.scan(tmp_path, Runner(1, json.dumps(raw).encode()), CLOCK, scanner_version="")  # type: ignore[arg-type]


def test_an_empty_severity_reads_as_low() -> None:
    raw = {"matches": [{"vulnerability": {"id": "X", "severity": ""}, "artifact": {}}]}
    assert grype.parse_matches(raw)[0]["severity"] == "low"


def test_a_fix_listed_as_grype_prints_it_still_fails_as_in_the_engine() -> None:
    # grype prints fix versions as strings; the engine read dicts and failed on them. Kept as is
    raw = {"matches": [{"vulnerability": {"id": "X", "fix": {"versions": ["1.1"]}}}]}
    with pytest.raises(AttributeError):
        grype.parse_matches(raw)


def test_the_dedupes_grype_input_feeds_the_adjudicators_matches() -> None:
    from traust_core.v1.models.vocabulary import Ecosystem
    from traust_core.v1.providers.tools import osv_sbom

    doc = {
        "matches": [
            {
                "artifact": {"purl": "pkg:pypi/requests@2.19.0"},
                "vulnerability": {"id": "CVE-2018-18074"},
            },
            {
                "artifact": {"purl": "pkg:golang/golang.org/x/net@v0.18.0"},
                "vulnerability": {"id": "GHSA-4374-p667-p6c8"},
            },
            {
                "artifact": {"purl": "pkg:rpm/redhat/openssl@3.0.7-1.el9?arch=x86_64"},
                "vulnerability": {"id": "CVE-2026-9998"},
            },
        ]
    }
    matches, leads = grype.scanner_matches(doc)
    # Purl's identity, the version as the SBOM rows the adjudicator joins state it
    assert [(m.ecosystem, m.module, m.installed_version) for m in matches] == [
        (Ecosystem.PYPI, "requests", "2.19.0"),
        (Ecosystem.GO, "golang.org/x/net", "v0.18.0"),
        (Ecosystem.RPM, "openssl", "3.0.7-1.el9"),
    ]
    assert leads == []
    # the same packages the OSV dedupe keys (one reader of grype's matches, `match_parts`)
    assert [osv_sbom.parse_purl(m["artifact"]["purl"])[:2] for m in doc["matches"][:2]] == [
        ("PyPI", "requests"),
        ("Go", "golang.org/x/net"),
    ]


def test_a_grype_lead_keeps_the_purls_version_and_names_a_missing_one() -> None:
    from traust_core.v1.models.dependencies import LeadReason

    doc = {
        "matches": [
            {  # an advisory id Core doesn't model: the purl still states the version
                "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
                "vulnerability": {"id": "RHSA-2026:0001"},
            },
            {  # a readable OS package without a version
                "artifact": {"purl": "pkg:rpm/redhat/openssl"},
                "vulnerability": {"id": "CVE-2026-9998"},
            },
        ]
    }
    matches, (unmodelled, versionless) = grype.scanner_matches(doc)
    assert matches == []
    assert (unmodelled.declared_version, unmodelled.reason) == (
        "4.17.20",
        LeadReason.ADVISORY_ID_UNMODELLED,
    )
    assert (versionless.module, versionless.reason) == ("openssl", LeadReason.NO_INSTALLED_VERSION)


def test_a_distro_matchs_distribution_is_its_purls_namespace_in_lower_case() -> None:
    """The distribution is read from the package URL grype states (rpm, deb, apk namespace,
    case-insensitive per the PURL spec), with the artifact's locations; never inferred."""
    doc = {
        "matches": [
            {
                "artifact": {
                    "purl": "pkg:rpm/Vendor-A/libexample@1.0-1?arch=x86_64",
                    "locations": [{"path": "/var/lib/rpm/rpmdb.sqlite"}],
                },
                "vulnerability": {"id": "CVE-2099-0101"},
            },
            {
                "artifact": {"purl": "pkg:npm/example-widget@1.0.0"},
                "vulnerability": {"id": "CVE-2099-0101"},
            },
        ]
    }
    distro, npm = grype.scanner_matches(doc)[0]
    assert (distro.distribution, distro.locations) == ("vendor-a", ("/var/lib/rpm/rpmdb.sqlite",))
    assert distro.purl == "pkg:rpm/Vendor-A/libexample@1.0-1?arch=x86_64"
    assert (npm.distribution, npm.fork) == (None, None)


def test_a_package_location_is_a_stated_path_and_nothing_else() -> None:
    """grype's JSON is read as untyped data: a location counts only as a string path, kept as
    grype reports it (a trailing space is part of a file's name); a number, an object, a blank
    or a missing path is left out."""
    from traust_core.v1.providers.tools.grype import _paths

    artifact: dict[str, object] = {
        "locations": [
            {"path": "/usr/lib/libexample.so "},
            {"path": 7},
            {"path": {"nested": "x"}},
            {"path": "  "},
            {},
            "not-a-location",
        ]
    }
    assert _paths(artifact) == ["/usr/lib/libexample.so "]  # the name as grype reports it
    assert _paths({"locations": "not-a-list"}) == []
