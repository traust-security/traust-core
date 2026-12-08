"""Report intake records a dependency finding's package (contracts 0009): the stored package,
its version-less purl, and whether the dependency is a fork, which is its own finding."""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import UUID

import pytest

from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import (
    _finding_of,
    _store_advisory,
    finding,
    report,
    scan,
    scanned,
)
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.findings import ExposureKey
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.findings.identity import IdentityPolicy, canon_repo

engine, context, ref = recording.engine, recording.context, recording.ref

ADVISORY = "CVE-2099-0101"


def _widget(label: str, path: str, **dependency: Any) -> dict[str, Any]:
    return finding(
        label,
        path,
        title=f"{ADVISORY} in example-widget",
        category="supply-chain",
        cwes=["CWE-1395"],
        dependency={
            "advisory": ADVISORY,
            "module": "example-widget",
            "ecosystem": "npm",
            "installed_version": "1.0.0",
            **dependency,
        },
    )


def _filed(context: Any, ref: UUID, *entries: dict[str, Any]) -> list[Any]:
    assessment = record(context, report(*entries), ref, AssessmentKind.CONTAINER)
    assert assessment.id is not None
    with SqlTraustUnitOfWork(context.database) as uow:
        occurrences = uow.occurrences.list_for_assessment(assessment.id)
        return [uow.findings.get(o.finding_id) for o in occurrences]


def _package(context: Any, package_id: UUID | None) -> tuple[str, str]:
    assert package_id is not None
    with SqlTraustUnitOfWork(context.database) as uow:
        stored = uow.packages.get(package_id)
    return stored.ecosystem, stored.name


def test_a_dependency_finding_records_its_package_and_version_less_purl(
    context: Any, ref: UUID
) -> None:
    _store_advisory(context, ADVISORY)
    (found,) = _filed(
        context, ref, _widget("W-1", "package.json", purl="pkg:npm/Example-Widget@1.0.0")
    )
    assert found.fingerprint_algo == "exposure-v1"
    assert _package(context, found.package_id) == ("npm", "example-widget")
    assert (found.purl, found.fork) == ("pkg:npm/example-widget", False)  # canonical form


def test_a_dependency_finding_stating_no_purl_records_its_package_alone(
    context: Any, ref: UUID
) -> None:
    _store_advisory(context, ADVISORY)
    (found,) = _filed(context, ref, _widget("W-1", "package.json"))
    assert _package(context, found.package_id) == ("npm", "example-widget")
    assert (found.purl, found.fork) == (None, False)


def test_a_finding_with_no_dependency_records_no_package(context: Any, ref: UUID) -> None:
    (found,) = _filed(context, ref, finding("ROOT-1", "Dockerfile"))
    assert (found.package_id, found.purl, found.fork) == (None, None, False)


def test_a_fork_and_an_import_of_one_package_are_two_findings(context: Any, ref: UUID) -> None:
    _store_advisory(context, ADVISORY)
    imported, forked = _filed(
        context,
        ref,
        _widget("W-1", "package.json"),
        _widget("W-2", "third_party/example-widget/index.js", fork=True),
    )
    assert imported.id != forked.id
    assert (imported.fork, forked.fork) == (False, True)
    assert imported.package_id == forked.package_id  # one package, two findings
    assert imported.advisory_id == forked.advisory_id


def test_an_import_keeps_the_identity_it_had_before_forks_were_told_apart(
    context: Any, ref: UUID
) -> None:
    advisory_id = _store_advisory(context, ADVISORY)
    (imported,) = _filed(context, ref, _widget("W-1", "package.json", fork=False))
    with SqlTraustUnitOfWork(context.database) as uow:
        url = uow.repositories.get(imported.repository_id).url
    before = "|".join([canon_repo(url), ADVISORY, "npm", "example-widget"])
    assert imported.fingerprint == hashlib.sha256(before.encode()).hexdigest()
    key = ExposureKey(
        advisory_id=advisory_id, advisory=ADVISORY, ecosystem="npm", package="example-widget"
    )
    forked = IdentityPolicy().exposure_key(url, key.model_copy(update={"fork": True}))
    assert forked.value != imported.fingerprint


def test_a_fork_reported_again_is_the_same_fork_finding(context: Any, ref: UUID) -> None:
    _store_advisory(context, ADVISORY)
    (first,) = _filed(context, ref, _widget("W-2", "vendor/a.js", fork=True))
    (again,) = _filed(context, ref, _widget("W-9", "vendor/b.js", fork=True))
    assert first.id == again.id and again.fork


def test_a_vuln_scans_fork_is_the_reports_fork(context: Any, ref: UUID) -> None:
    _store_advisory(context, ADVISORY)
    (audited,) = _filed(context, ref, _widget("W-2", "vendor/a.js", fork=True))
    swept = _finding_of(
        context,
        record(
            context,
            scan(
                scanned(
                    "REPO-abcdef0-001",
                    "vendor/a.js",
                    1,
                    category="supply-chain",
                    dependency={
                        "advisory": ADVISORY,
                        "module": "example-widget",
                        "ecosystem": "npm",
                        "fork": True,
                    },
                )
            ),
            ref,
            AssessmentKind.VULN_SCAN_CANONICAL,
        ),
    )
    assert swept.id == audited.id


@pytest.mark.parametrize(
    ("purl", "why"),
    [
        ("pkg:npm/example-gadget@1.0.0", "names another package"),
        ("pkg:pypi/example-widget", "names another package"),
        ("pkg:generic/example-widget", "names another package"),
        ("not-a-purl", "not a package URL"),
    ],
)
def test_a_purl_that_isnt_the_dependencys_package_is_refused(
    context: Any, ref: UUID, purl: str, why: str
) -> None:
    _store_advisory(context, ADVISORY)
    with pytest.raises(ValidationError, match=why):
        _filed(context, ref, _widget("W-1", "package.json", purl=purl))


def test_a_prepared_triage_item_carries_the_fork_marker(context: Any, ref: UUID) -> None:
    _store_advisory(context, ADVISORY)
    assessment = record(
        context,
        report(_widget("W-1", "package.json"), _widget("W-2", "vendor/widget.js", fork=True)),
        ref,
        AssessmentKind.CONTAINER,
    )
    assert assessment.id is not None
    prepared = context.services().findings.decisions.prepare(assessment.id)
    assert sorted((i.fork, i.finding.fork) for i in prepared.items) == [
        (False, False),
        (True, True),
    ]
    served = prepared.model_dump(mode="json")["items"]
    assert sorted(item["fork"] for item in served) == [False, True]  # the wire carries it
    assert all("fork" not in item["finding"] for item in served)  # the finding row's view
