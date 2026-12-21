"""Report intake records a dependency finding's package (contracts 0011): the stored package,
a distro package's distribution (its purl's namespace), and whether the dependency is a fork,
which is its own finding. No purl is stored: qualifiers stay in the report."""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import UUID, uuid4

import pytest

from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import (
    _finding_of,
    _link_packages,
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
from traust_core.v1.repositories.unit_of_work import RecordingLock
from traust_core.v1.services.findings.identity import IdentityPolicy, canon_repo

engine, context, ref = recording.engine, recording.context, recording.ref
unchecked = recording.unchecked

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


def test_a_dependency_finding_records_its_package_and_no_purl(context: Any, ref: UUID) -> None:
    _store_advisory(context, ADVISORY)
    (found,) = _filed(
        context, ref, _widget("W-1", "package.json", purl="pkg:npm/Example-Widget@1.0.0")
    )
    assert found.fingerprint_algo == "exposure-v1"
    assert _package(context, found.package_id) == ("npm", "example-widget")
    assert (found.distribution, found.fork) == (None, False)  # npm names no distribution


def test_a_dependency_finding_stating_no_purl_records_its_package_alone(
    context: Any, ref: UUID
) -> None:
    _store_advisory(context, ADVISORY)
    (found,) = _filed(context, ref, _widget("W-1", "package.json"))
    assert _package(context, found.package_id) == ("npm", "example-widget")
    assert (found.distribution, found.fork) == (None, False)


def test_a_finding_with_no_dependency_records_no_package(context: Any, ref: UUID) -> None:
    (found,) = _filed(context, ref, finding("ROOT-1", "Dockerfile"))
    assert (found.package_id, found.distribution, found.fork) == (None, None, False)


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


def test_an_unstored_advisorys_dependency_still_records_its_stated_package(
    context: Any, ref: UUID
) -> None:
    """No stored advisory: the finding keeps its report identity, but the block's package and
    fork marker are recorded all the same, and its purl is checked the same way."""
    (forked,) = _filed(
        context, ref, _widget("W-1", "vendor/widget.js", fork=True, purl="pkg:npm/example-widget")
    )
    assert forked.fingerprint_algo != "exposure-v1" and forked.advisory_id is None
    assert _package(context, forked.package_id) == ("npm", "example-widget")
    assert (forked.distribution, forked.fork) == (None, True)
    with pytest.raises(ValidationError, match="names another package"):
        _filed(context, ref, _widget("W-2", "package.json", purl="pkg:npm/example-gadget"))


def test_a_purl_with_no_ecosystem_names_it_before_the_advisory_is_stored(
    context: Any, ref: UUID
) -> None:
    """The block may leave its ecosystem out (the stored advisory settles it once stored): with
    no advisory yet, the purl's own type names it, and the filing is recorded, never refused."""
    entry = _widget("W-1", "package.json", purl="pkg:npm/example-widget@1.0.0")
    entry["dependency"].pop("ecosystem")
    (found,) = _filed(context, ref, entry)
    assert found.advisory_id is None
    assert _package(context, found.package_id) == ("npm", "example-widget")
    assert found.distribution is None
    other = _widget("W-2", "package.json", purl="pkg:npm/example-gadget")
    other["dependency"].pop("ecosystem")
    with pytest.raises(ValidationError, match="names another package"):
        _filed(context, ref, other)


def test_a_purl_naming_no_known_ecosystem_with_none_stated_records_no_package(
    context: Any, ref: UUID
) -> None:
    entry = _widget("W-1", "package.json", purl="pkg:generic/example-widget")
    entry["dependency"].pop("ecosystem")
    (found,) = _filed(context, ref, entry)
    assert (found.package_id, found.distribution) == (None, None)


def _path_fingerprint(context: Any, found: Any, path: str, *, fork: bool) -> str:
    with SqlTraustUnitOfWork(context.database) as uow:
        url = uow.repositories.get(found.repository_id).url
    parts = [canon_repo(url), path, "CWE-1395"]
    return hashlib.sha256("|".join([*parts, "fork"] if fork else parts).encode()).hexdigest()


@pytest.mark.parametrize("fork_first", [False, True])
def test_a_fork_and_an_import_at_one_path_are_two_findings_without_a_stored_advisory(
    context: Any, ref: UUID, fork_first: bool
) -> None:
    """No stored advisory, so each is identified by its path and weakness: the fork's marker
    keeps it apart from the import there, and the import keeps the fingerprint it had."""
    imported = _widget("W-1", "vendor/widget.js")
    forked = _widget("W-2", "vendor/widget.js", fork=True)
    first, second = (forked, imported) if fork_first else (imported, forked)
    (one,) = _filed(context, ref, first)
    (other,) = _filed(context, ref, second)
    by_fork = {f.fork: f for f in (one, other)}
    assert set(by_fork) == {False, True} and one.id != other.id
    for fork, found in by_fork.items():
        assert found.fingerprint == _path_fingerprint(context, found, "vendor/widget.js", fork=fork)


def test_a_fork_filed_where_a_package_less_import_was_is_its_own_fork_finding(
    context: Any, ref: UUID
) -> None:
    """The import named no ecosystem, so it has no package; the fork filed later at its path is
    another finding, and its prepared triage item says it is a fork."""
    imported = _widget("W-1", "vendor/widget.js")
    imported["dependency"].pop("ecosystem")
    (first,) = _filed(context, ref, imported)
    assert (first.package_id, first.fork) == (None, False)
    assessment = record(
        context,
        report(_widget("W-2", "vendor/widget.js", fork=True)),
        ref,
        AssessmentKind.CONTAINER,
    )
    assert assessment.id is not None
    (item,) = context.services().findings.decisions.prepare(assessment.id).items
    assert item.finding.id != first.id
    assert (item.fork, item.finding.fork) == (True, True)


@pytest.mark.parametrize("fork_first", [False, True])
def test_two_rows_sharing_a_label_are_a_fork_and_an_import(
    context: Any, ref: UUID, fork_first: bool, unchecked: None
) -> None:
    _store_advisory(context, ADVISORY)
    rows = [_widget("W-1", "package.json"), _widget("W-1", "vendor/widget.js", fork=True)]
    found = _filed(context, ref, *(reversed(rows) if fork_first else rows))
    assert len({f.id for f in found}) == 2
    assert sorted(f.fork for f in found) == [False, True]


def test_a_retained_report_binds_its_rows_whatever_its_purls_say(context: Any, ref: UUID) -> None:
    """Binding reads a recorded report's identities back: a report recorded before the purl
    rules (here, one naming another package) still binds its row, never refuses."""
    assessment = record(
        context,
        report(_widget("W-1", "package.json", purl="pkg:npm/example-widget")),
        ref,
        AssessmentKind.CONTAINER,
    )
    (found,) = _filed(context, ref, _widget("W-1", "package.json"))
    retained = report(_widget("W-1", "package.json", purl="pkg:npm/example-gadget"))
    rows = context.services().findings.intake.row_findings(assessment, retained)
    assert rows == [found.id]


def _distro(label: str, path: str, **more: Any) -> dict[str, Any]:
    entry = _widget(label, path, **more)
    entry["dependency"] |= {"module": "example-lib", "ecosystem": "rpm"}
    return entry


def test_a_later_filing_never_replaces_the_package_a_finding_was_filed_against(
    context: Any, ref: UUID
) -> None:
    _store_advisory(context, ADVISORY)
    (first,) = _filed(context, ref, _widget("W-1", "package.json"))
    (again,) = _filed(
        context, ref, _widget("W-1", "package.json", purl="pkg:npm/example-widget@1.0.0")
    )
    assert again.id == first.id  # one identity: an npm purl names nothing its name doesn't
    assert (again.package_id, again.distribution) == (first.package_id, None)
    assert again.updated_at == first.updated_at  # nothing to fill in


def test_one_distributions_package_is_never_another_distributions_finding(
    context: Any, ref: UUID
) -> None:
    """traust-contracts#214: `pkg:rpm/example/example-lib` and `pkg:rpm/example-b/example-lib`
    share a name but not a distribution, so one advisory reaching both is two findings, each
    recording its own distribution, whether two images file them or one report does; and a
    filing stating no purl, whose distribution is unknown, is neither's."""
    _store_advisory(context, ADVISORY)
    (bare,) = _filed(context, ref, _distro("R-1", "Containerfile"))
    (own,) = _filed(
        context, ref, _distro("R-1", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-1")
    )
    (other,) = _filed(
        context, ref, _distro("R-1", "Containerfile", purl="pkg:rpm/example-b/example-lib@1.0-1")
    )
    assert len({bare.id, own.id, other.id}) == 3
    assert {f.fingerprint_algo for f in (bare, own, other)} == {"exposure-v1"}
    assert (bare.distribution, own.distribution, other.distribution) == (
        None,
        "example",
        "example-b",
    )
    assert own.package_id == other.package_id == bare.package_id  # one package row, by name
    both = _filed(
        context,
        ref,
        _distro("A-1", "Containerfile", purl="pkg:rpm/example-b/example-lib@1.0-2"),
        _distro("B-1", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-2"),
    )
    assert {f.id for f in both} == {own.id, other.id}


def test_a_distro_finding_filed_before_its_package_is_refiled_by_one_distribution(
    context: Any, ref: UUID
) -> None:
    """A finding Core filed before it recorded a finding's package (keyed with no distribution)
    is the first distribution's to refile, once: it records that distribution, and
    another distribution in the same report, or later, files its own finding."""
    _store_advisory(context, ADVISORY)
    (legacy,) = _filed(context, ref, _distro("R-1", "Containerfile"))
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
        table = uow.findings.table
        uow.connection.execute(
            table.update().where(table.c.id == legacy.id).values(package_id=None)
        )
        uow.commit()
    first = _filed(
        context,
        ref,
        _distro("A-1", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-1"),
        _distro("B-1", "Containerfile", purl="pkg:rpm/example-b/example-lib@1.0-1"),
    )
    by = {f.distribution: f for f in first}
    assert set(by) == {"example", "example-b"}
    assert by["example"].id == legacy.id
    assert _package(context, by["example"].package_id) == ("rpm", "example-lib")
    assert by["example-b"].id != legacy.id
    later = _filed(
        context,
        ref,
        _distro("A-1", "Containerfile", purl="pkg:rpm/example-b/example-lib@1.0-2"),
        _distro("B-1", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-2"),
    )
    assert {f.distribution: f.id for f in later} == {
        "example": legacy.id,
        "example-b": by["example-b"].id,
    }


def test_a_finding_filed_before_packages_were_recorded_gains_its_package_when_filed_again(
    context: Any, ref: UUID
) -> None:
    _store_advisory(context, ADVISORY)
    (found,) = _filed(context, ref, _widget("W-1", "package.json"))
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
        table = uow.findings.table
        uow.connection.execute(table.update().where(table.c.id == found.id).values(package_id=None))
        uow.commit()
    (again,) = _filed(context, ref, _widget("W-1", "package.json", purl="pkg:npm/example-widget"))
    assert again.id == found.id
    assert _package(context, again.package_id) == ("npm", "example-widget")
    assert again.distribution is None


def test_an_impact_analysis_files_the_import_never_the_fork() -> None:
    """An impact analysis reads a manifest's imported packages, so its key is the import's: a
    report's fork of the package stays its own finding (traust-contracts#215)."""

    from traust_core.v1.models.dependencies import Advisory
    from traust_core.v1.services.findings.exposures import exposure_key

    advisory = Advisory(id=uuid4(), identifier=ADVISORY)
    analysis = exposure_key(advisory, "npm", "example-widget")  # `_exposure_candidate`'s call
    imported = exposure_key(advisory, "npm", "Example-Widget")
    forked = exposure_key(advisory, "npm", "example-widget", fork=True)
    policy, url = IdentityPolicy(), "https://github.com/example-org/widget-app"
    assert policy.exposure_key(url, analysis) == policy.exposure_key(url, imported)
    assert policy.exposure_key(url, analysis) != policy.exposure_key(url, forked)


def test_a_mixed_case_action_and_its_lower_case_purl_are_one_package(
    context: Any, ref: UUID
) -> None:
    entry = _widget("A-1", ".github/workflows/ci.yml", purl="pkg:github/Example-Org/setup-widget")
    entry["dependency"] |= {"module": "Example-Org/setup-widget", "ecosystem": "actions"}
    (found,) = _filed(context, ref, entry)
    assert found.distribution is None
    assert _package(context, found.package_id) == ("actions", "Example-Org/setup-widget")


@pytest.mark.parametrize("purl", ["pkg:maven/org.example/widget", "pkg:maven/org.example/WIDGET"])
def test_a_maven_purl_naming_another_case_is_another_artifact(
    context: Any, ref: UUID, purl: str
) -> None:
    entry = _widget("M-1", "pom.xml", purl=purl)
    entry["dependency"] |= {"module": "org.example:Widget", "ecosystem": "maven"}
    with pytest.raises(ValidationError, match="names another package"):
        _filed(context, ref, entry)
    entry["dependency"]["purl"] = "pkg:maven/org.example/Widget@1.0"
    (found,) = _filed(context, ref, entry)
    assert _package(context, found.package_id) == ("maven", "org.example:Widget")


def test_a_dependency_of_another_shape_is_refused_never_read_as_no_package() -> None:
    from traust_core.v1.models.findings import StatedPackage

    with pytest.raises(ValidationError, match="not an object"):
        StatedPackage.of({"module": "example-widget", "fork": True})  # type: ignore[arg-type]
    (row,) = report(_widget("W-1", "vendor/widget.js", fork=True)).findings
    assert StatedPackage.of(row.dependency) == StatedPackage(
        ecosystem="npm", module="example-widget", fork=True
    )
    assert StatedPackage.of(None) is None


def _stamped(context: Any, finding_ids: list[UUID]) -> dict[UUID, str | None]:
    import sqlalchemy as sa

    with SqlTraustUnitOfWork(context.database) as uow:
        row = sa.table(
            "finding", sa.column("id"), sa.column("current_state"), schema=uow.findings.table.schema
        )
        found = uow.connection.execute(sa.select(row.c.id, row.c.current_state)).all()
    return {UUID(str(i)): state for i, state in found if UUID(str(i)) in finding_ids}


@pytest.mark.parametrize("fork_first", [False, True])
def test_rows_sharing_a_label_are_each_their_own_dependency(
    context: Any, ref: UUID, fork_first: bool, unchecked: None
) -> None:
    """A label two rows share names neither's dependency for the other: each is filed against
    its own package, both are stamped, and both are reported created."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"), ("npm", "example-gadget"))
    rows = [
        _widget("W-1", "package.json", purl="pkg:npm/example-widget"),
        _widget("W-1", "vendor/gadget.js", fork=True) | {},
    ]
    rows[1]["dependency"] |= {"module": "example-gadget"}
    assessment = record(
        context, report(*(reversed(rows) if fork_first else rows)), ref, AssessmentKind.CONTAINER
    )
    assert assessment.id is not None
    with SqlTraustUnitOfWork(context.database) as uow:
        occurrences = uow.occurrences.list_for_assessment(assessment.id)
        found = [uow.findings.get(o.finding_id) for o in occurrences]
    filed = {(f.fork, _package(context, f.package_id)[1]) for f in found}
    assert filed == {(False, "example-widget"), (True, "example-gadget")}
    stamped = _stamped(context, [f.id for f in found])
    assert set(stamped) == {f.id for f in found} and None not in stamped.values()


@pytest.mark.parametrize("kind", [AssessmentKind.CONTAINER, AssessmentKind.SECURE_CODE_CANONICAL])
def test_a_purl_names_the_ecosystem_an_advisory_leaves_ambiguous(
    context: Any, ref: UUID, kind: AssessmentKind
) -> None:
    """The advisory names the module in two ecosystems, so it can't settle the one a block
    leaves out; the purl's own names it, and the finding is the advisory's exposure. The
    saved row binds to it, so its page has the report's evidence."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"), ("pypi", "example-widget"))
    entry = _widget("W-1", "package.json", purl="pkg:npm/example-widget@1.0.0")
    entry["dependency"].pop("ecosystem")
    assessment = record(context, report(entry, kind=kind), ref, kind)
    assert assessment.id is not None
    with SqlTraustUnitOfWork(context.database) as uow:
        (occurrence,) = uow.occurrences.list_for_assessment(assessment.id)
        found = uow.findings.get(occurrence.finding_id)
    assert (found.fingerprint_algo, found.advisory_id) == ("exposure-v1", advisory_id)
    assert _package(context, found.package_id) == ("npm", "example-widget")
    assert _row_ids(context, assessment) == [found.id]
    services = context.services()
    row = services.findings.report_row(found.id)
    assert row is not None and row.id == "W-1"
    if kind is AssessmentKind.SECURE_CODE_CANONICAL:
        bound = services.assessment.intake_bindings(assessment.id).findings
        assert bound == {"W-1": found.id}


def _row_ids(context: Any, assessment: Any) -> list[UUID | None]:
    services = context.services()
    report_doc = services.assessment.report(assessment.id)
    return services.findings.intake.row_findings(
        assessment, report_doc, advisories=services.findings._advisories
    )


def test_a_purl_contradicting_the_ecosystem_the_advisory_settles_is_refused(
    context: Any, ref: UUID
) -> None:
    """The advisory names the module only in npm: a same-name PyPI purl doesn't override it,
    it contradicts the filing and is refused."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    entry = _widget("W-1", "package.json", purl="pkg:pypi/example-widget@1.0.0")
    entry["dependency"].pop("ecosystem")
    with pytest.raises(ValidationError, match="purl"):
        _filed(context, ref, entry)


@pytest.mark.parametrize("purl", ["pkg:nuget/newtonsoft.json", "pkg:nuget/NEWTONSOFT.JSON@13.0.1"])
def test_a_nuget_purl_in_another_case_is_the_same_package(
    context: Any, ref: UUID, purl: str
) -> None:
    entry = _widget("N-1", "packages.config", purl=purl)
    entry["dependency"] |= {"module": "Newtonsoft.Json", "ecosystem": "nuget"}
    (found,) = _filed(context, ref, entry)
    assert _package(context, found.package_id) == ("nuget", "Newtonsoft.Json")


def test_a_nuget_filing_keeps_the_identity_its_report_spelling_gave_it(
    context: Any, ref: UUID
) -> None:
    """The exposure is spelled as the report states the package, even where the advisory spells
    it in another case: a finding filed before stays the one an identical report files again."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("nuget", "Newtonsoft.Json"))
    entry = _widget("N-1", "packages.config", purl="pkg:nuget/newtonsoft.json")
    entry["dependency"] |= {"module": "newtonsoft.json", "ecosystem": "nuget"}
    (first,) = _filed(context, ref, entry)
    (again,) = _filed(context, ref, entry)
    with SqlTraustUnitOfWork(context.database) as uow:
        url = uow.repositories.get(first.repository_id).url
    stated = "|".join([canon_repo(url), ADVISORY, "nuget", "newtonsoft.json"])
    assert first.fingerprint == hashlib.sha256(stated.encode()).hexdigest()
    assert again.id == first.id


def test_an_unstated_fork_marker_is_an_import_but_stays_unstated(context: Any, ref: UUID) -> None:
    from traust_core.v1.models.findings import StatedPackage

    unstated, imported = (
        report(_widget("W-1", "package.json")).findings[0],
        report(_widget("W-1", "package.json", fork=False)).findings[0],
    )
    assert (
        StatedPackage.of(unstated.dependency).fork,
        StatedPackage.of(imported.dependency).fork,
    ) == (
        None,
        False,
    )
    (one,) = _filed(context, ref, _widget("W-1", "package.json"))
    (other,) = _filed(context, ref, _widget("W-1", "package.json", fork=False))
    assert one.id == other.id and not one.fork  # the contract reads both as the import


@pytest.mark.parametrize("purl", [None, "pkg:generic/example-widget"])
def test_a_fork_naming_no_package_is_refused_never_stored_as_an_import(
    context: Any, ref: UUID, purl: str | None
) -> None:
    """A fork's identity carries its marker, and the store records a fork only with its
    package (contracts 0009): one whose block names no package (a candidate no schema checked)
    is refused, so its row, its fingerprint and the ladder never disagree."""
    from traust_core.v1.models.common import CodeSpan, RepoPath
    from traust_core.v1.models.findings import FindingCandidate, Label, StatedPackage
    from traust_core.v1.models.vocabulary import ScannerSeverity

    assessment = record(
        context, report(finding("ROOT-1", "Dockerfile")), ref, AssessmentKind.CONTAINER
    )
    assert assessment.id is not None
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
    forked = FindingCandidate(
        label=Label("F-1"),
        repository_id=repository_id,
        title=f"{ADVISORY} in example-widget",
        cwes=("CWE-1395",),
        locations=(CodeSpan(path=RepoPath("vendor/widget.js")),),
        reported_severity=ScannerSeverity("medium"),
        package=StatedPackage(module="example-widget", fork=True, purl=purl),
    )
    intake = context.services().findings.intake
    with pytest.raises(ValidationError, match="a fork names the package it was copied from"):
        intake.check(repository_id, [forked])
    with pytest.raises(ValidationError, match="a fork names the package it was copied from"):
        intake.accept(assessment.id, [forked])


@pytest.mark.parametrize("settled", [False, True])
def test_a_fork_naming_no_ecosystem_is_refused_whatever_the_feed_settles(
    context: Any, ref: UUID, settled: bool
) -> None:
    """A fork must name its package itself, as the report schema requires of its block: one
    stating no ecosystem and no purl is refused the same whether or not the stored advisory
    settled its exposure (a candidate no schema checked)."""
    from traust_core.v1.models.common import CodeSpan, RepoPath
    from traust_core.v1.models.findings import FindingCandidate, Label, StatedPackage
    from traust_core.v1.models.vocabulary import ScannerSeverity

    advisory_id = _store_advisory(context, ADVISORY)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref).repository_id
    exposure = ExposureKey(
        advisory_id=advisory_id,
        advisory=ADVISORY,
        ecosystem="npm",
        package="example-widget",
        fork=True,
    )
    forked = FindingCandidate(
        label=Label("F-1"),
        repository_id=repository_id,
        title=f"{ADVISORY} in example-widget",
        cwes=("CWE-1395",),
        locations=(CodeSpan(path=RepoPath("vendor/widget.js")),),
        reported_severity=ScannerSeverity("medium"),
        package=StatedPackage(module="example-widget", fork=True),
        exposure=exposure if settled else None,
    )
    with pytest.raises(ValidationError, match="a fork names the package it was copied from"):
        context.services().findings.intake.check(repository_id, [forked])


def test_a_fork_rows_stamp_may_be_the_recipe_without_its_marker(context: Any, ref: UUID) -> None:
    """The pinned report schema states the recipe without the fork marker: the stamps a fork
    row may carry are its own and that one (the row is filed under its own); an import's is
    its own alone."""
    from traust_core.v1.models.findings import FindingCandidate

    with SqlTraustUnitOfWork(context.database) as uow:
        repository = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
    path = "vendor/widget.js"
    parts = [canon_repo(repository.url), path, "CWE-1395"]
    plain = hashlib.sha256("|".join(parts).encode()).hexdigest()
    marked = hashlib.sha256("|".join([*parts, "fork"]).encode()).hexdigest()
    assert repository.id is not None
    rows = report(_widget("W-1", path, fork=True), _widget("W-2", path)).findings
    forked, imported = FindingCandidate.of_report(rows, repository.id)
    intake = context.services().findings.intake
    assert [(s.algo, s.value) for s in intake.stamps(forked)] == [("v3", marked), ("v3", plain)]
    assert [(s.algo, s.value) for s in intake.stamps(imported)] == [("v3", plain)]
    assert intake.fingerprint(forked).value == marked


def test_a_filing_that_loses_a_race_for_a_package_less_finding_is_refused(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two concurrent filings of a finding filed before its package was recorded, for two
    distributions: the one whose fill finds the package already recorded by the other is
    refused, so its row never lands on another distribution's package (it retries)."""
    from traust_core.v1.errors import ConflictError
    from traust_core.v1.repositories.traust.findings.finding import SqlFindingRepository

    _store_advisory(context, ADVISORY)
    (legacy,) = _filed(context, ref, _distro("R-1", "Containerfile"))
    package_id = legacy.package_id
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
        table = uow.findings.table
        uow.connection.execute(
            table.update().where(table.c.id == legacy.id).values(package_id=None)
        )
        uow.commit()
    fill = SqlFindingRepository.record_package

    def raced(repo: Any, finding_id: UUID, package: UUID, distribution: str | None) -> bool:
        # the other distribution's filing commits between this one's read and its fill
        table = repo.table
        repo._connection.execute(
            table.update()
            .where(table.c.id == finding_id)
            .values(package_id=package_id, distribution="example-b")
        )
        return fill(repo, finding_id, package, distribution)

    monkeypatch.setattr(SqlFindingRepository, "record_package", raced)
    entry = _distro("R-1", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-1")
    with pytest.raises(ConflictError, match="another distribution's package"):
        _filed(context, ref, entry)
    monkeypatch.undo()
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.findings.get(legacy.id).package_id is None  # the refused filing wrote nothing
        assert len(uow.occurrences.list_for_finding(legacy.id)) == 1


def test_a_distro_namespace_in_another_case_is_the_same_distribution(
    context: Any, ref: UUID
) -> None:
    """The PURL spec makes an rpm, deb or apk vendor namespace case-insensitive: two filings
    whose purls differ only in its case are one finding, recorded in lower case."""
    _store_advisory(context, ADVISORY)
    (upper,) = _filed(
        context, ref, _distro("R-1", "Containerfile", purl="pkg:rpm/Example/example-lib@1.0-1")
    )
    (lower,) = _filed(
        context, ref, _distro("R-2", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-2")
    )
    assert upper.id == lower.id and upper.distribution == "example"


def test_a_claim_that_loses_the_re_key_race_is_refused(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two distributions claim one legacy finding at once: the one whose re-key finds it moved
    already is refused and writes nothing (it retries, and then files its own finding)."""
    from traust_core.v1.errors import ConflictError
    from traust_core.v1.repositories.traust.findings.finding import SqlFindingRepository

    _store_advisory(context, ADVISORY)
    (legacy,) = _filed(context, ref, _distro("R-1", "Containerfile"))
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
        table = uow.findings.table
        uow.connection.execute(
            table.update().where(table.c.id == legacy.id).values(package_id=None)
        )
        uow.commit()
    rekey = SqlFindingRepository.rekey

    def raced(repo: Any, finding_id: UUID, current: Any, to: Any) -> bool:
        table = repo.table  # the other distribution's claim commits first
        repo._connection.execute(
            table.update().where(table.c.id == finding_id).values(fingerprint="moved-elsewhere")
        )
        return rekey(repo, finding_id, current, to)

    monkeypatch.setattr(SqlFindingRepository, "rekey", raced)
    entry = _distro("R-1", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-1")
    with pytest.raises(ConflictError, match="claimed by another filing first"):
        _filed(context, ref, entry)
    monkeypatch.undo()
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.findings.get(legacy.id).fingerprint == legacy.fingerprint
        assert [d for d in uow.decisions.list_for_finding(legacy.id) if d.from_fingerprint] == []


@pytest.mark.parametrize(
    ("ecosystem", "module", "purl"),
    [
        ("npm", "@example-org/widget", "pkg:npm/%40example-org/widget@1.0.0"),
        ("maven", "org.example:widget", "pkg:maven/org.example/widget@1.0.0"),
        ("go", "example.com/org/widget", "pkg:golang/example.com/org/widget@v1.0.0"),
    ],
)
def test_a_non_distro_purls_namespace_is_never_a_distribution(
    context: Any, ref: UUID, ecosystem: str, module: str, purl: str
) -> None:
    """Only a distro package (rpm, deb, apk) records a distribution: an npm scope, a Maven group
    or a Go module path is part of the package's name, so the finding records none."""
    entry = _widget("W-1", "package.json", purl=purl)
    entry["dependency"] |= {"module": module, "ecosystem": ecosystem}
    (found,) = _filed(context, ref, entry)
    assert found.package_id is not None and found.distribution is None


def test_two_distributions_at_one_path_are_two_findings_before_the_advisory_is_stored(
    context: Any, ref: UUID
) -> None:
    """With the advisory not kept yet, each row is filed by its path. Two distributions'
    packages at one path and weakness are two findings, each with its own distribution, and
    a row naming no distribution keeps the path identity it had."""
    path = "usr/lib/libexample.so"
    (bare,) = _filed(context, ref, _distro("R-0", path))
    rows = [
        _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib@1.0-1"),
        _distro("R-B", path, purl="pkg:rpm/vendor-b/example-lib@1.0-1"),
        _distro("R-0", path),
    ]
    found = _filed(context, ref, *rows)
    by_distribution = {f.distribution: f for f in found}
    assert set(by_distribution) == {"vendor-a", "vendor-b", None}
    assert len({f.id for f in found}) == 3
    assert {f.fingerprint_algo for f in found} == {"v3"}
    assert by_distribution[None].id == bare.id
    assert by_distribution[None].fingerprint == bare.fingerprint


@pytest.mark.parametrize("legacy", ["dependency", "code"])
def test_a_distro_row_at_a_package_less_path_finding_is_held_never_re_keyed(
    context: Any, ref: UUID, legacy: str
) -> None:
    """A path finding with no package recorded (a dependency finding filed before Core
    recorded one, or a code finding at the same path and weakness) is never claimed by a
    distro row there: the row is held as its rebaseline move, for a person to review, and the
    finding keeps its identity."""
    path = "usr/lib/libexample.so"
    if legacy == "dependency":
        (found,) = _filed(context, ref, _distro("R-0", path))
        with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
            table = uow.findings.table
            uow.connection.execute(
                table.update().where(table.c.id == found.id).values(package_id=None)
            )
            uow.commit()
    else:
        (found,) = _filed(context, ref, finding("C-0", path, cwes=["CWE-1395"]))
    assert _filed(context, ref, _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib")) == []
    with SqlTraustUnitOfWork(context.database) as uow:
        kept = uow.findings.get(found.id)
        reviews = [
            i
            for i in uow.review_items.list_for_finding(found.id)
            if i.reason == "rebaseline_mapping"
        ]
        moves = uow.decisions.list_moves([found.id])
    assert (kept.fingerprint, kept.package_id, kept.distribution) == (found.fingerprint, None, None)
    assert len(reviews) == 1 and moves == []


def test_a_distro_path_rows_stamp_may_be_the_recipe_without_its_distribution(
    context: Any, ref: UUID
) -> None:
    """The pinned report schema states the path recipe without a distribution: a distro row's
    stamps are its own and that one (the row is filed under its own)."""
    from traust_core.v1.models.findings import FindingCandidate

    with SqlTraustUnitOfWork(context.database) as uow:
        repository = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
    path = "usr/lib/libexample.so"
    parts = [canon_repo(repository.url), path, "CWE-1395"]
    plain = hashlib.sha256("|".join(parts).encode()).hexdigest()
    named = hashlib.sha256("|".join([*parts, "distribution:vendor-a"]).encode()).hexdigest()
    assert repository.id is not None
    rows = report(_distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib")).findings
    (candidate,) = FindingCandidate.of_report(rows, repository.id)
    intake = context.services().findings.intake
    assert [(s.algo, s.value) for s in intake.stamps(candidate)] == [("v3", named), ("v3", plain)]
    stamped = _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib")
    stamped |= {"fingerprint": plain, "fingerprint_algo": "v3"}
    (filed,) = _filed(context, ref, stamped)
    assert filed.fingerprint == named


def test_a_report_label_names_a_distro_path_finding_by_its_distribution(
    context: Any, ref: UUID
) -> None:
    """A report's own label (`review_surface_coverage`, a regression) resolves to the finding
    it is: for a distro package's path finding, the key with its distribution."""
    from traust_core.v1.models.integrity import FingerprintInput

    entry = _distro("R-A", "usr/lib/libexample.so", purl="pkg:rpm/vendor-a/example-lib@1.0-1")
    (found,) = _filed(context, ref, entry)
    assert found.distribution == "vendor-a"
    with SqlTraustUnitOfWork(context.database) as uow:
        repository = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
    assert repository.id is not None
    stated = FingerprintInput.from_report(entry, repository.url)
    assert stated.distribution == "vendor-a"
    assert context.services().findings.intake.match(repository.id, stated) == found.id


@pytest.mark.parametrize("kept", [True, False], ids=["exposure", "path"])
def test_a_report_from_before_distributions_still_binds_its_finding(
    context: Any, ref: UUID, kept: bool
) -> None:
    """A report stating a distro purl, admitted by a Core that keyed no distribution (filed
    under the bare key, no package recorded), whether before this store's upgrade or after it
    by an older Core redeployed against it (contracts tolerate a store ahead of its Core): its
    row still names that finding, on every read and on the strict door."""
    from tests.v1.services.test_identity_moves import _rows
    from traust_core.v1.models.integrity import FingerprintInput, FingerprintLocation

    if kept:
        _store_advisory(context, ADVISORY)
    entry = _distro("R-A", "usr/lib/libexample.so", purl="pkg:rpm/vendor-a/example-lib@1.0-1")
    assessment = record(context, report(entry), ref, AssessmentKind.CONTAINER)
    (found,) = _filed(context, ref, entry)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
        advisory = uow.advisories.find_by_identifier(ADVISORY)
    policy = IdentityPolicy()
    if kept:
        assert advisory is not None
        bare = policy.exposure_key(
            repository.url,
            ExposureKey(
                advisory_id=advisory.id, advisory=ADVISORY, ecosystem="rpm", package="example-lib"
            ),
        )
    else:
        bare = policy.match_key(
            FingerprintInput(
                repo=repository.url,
                cwes=("CWE-1395",),
                locations=(FingerprintLocation(path="usr/lib/libexample.so"),),
            )
        )
    with SqlTraustUnitOfWork(context.database) as uow:  # as the store held it then
        table = uow.findings.table
        uow.connection.execute(
            table.update()
            .where(table.c.id == found.id)
            .values(fingerprint=bare.value, package_id=None, distribution=None)
        )
        uow.commit()
    assert _rows(context, assessment) == [found.id]
    services = context.services()
    strict = services.findings.intake.row_findings(
        assessment,
        services.assessment.report(assessment.id),
        strict=True,
        advisories=services.findings._advisories,
    )
    assert strict == [found.id]


def test_a_report_from_before_distributions_binds_after_its_finding_is_re_filed_or_moved(
    context: Any, ref: UUID
) -> None:
    """A pre-upgrade report's distro path row (its finding filed under the bare key) still
    names its finding after a later filing records the package without a URL, and after the
    finding is rebaselined to vendor-a's identity at a second path."""
    from tests.v1.services.test_identity_moves import _answer, _review_of, _rows
    from traust_core.v1.models.attestation import AttestationDecision
    from traust_core.v1.models.integrity import FingerprintInput, FingerprintLocation

    path = "usr/lib/libexample.so"
    purl = "pkg:rpm/vendor-a/example-lib@1.0-1"
    entry = _distro("R-A", path, purl=purl)
    first = record(context, report(entry), ref, AssessmentKind.CONTAINER)
    (found,) = _filed(context, ref, entry)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
    bare = IdentityPolicy().match_key(
        FingerprintInput(
            repo=repository.url, cwes=("CWE-1395",), locations=(FingerprintLocation(path=path),)
        )
    )
    with SqlTraustUnitOfWork(context.database) as uow:  # as the store held it then
        table = uow.findings.table
        uow.connection.execute(
            table.update()
            .where(table.c.id == found.id)
            .values(fingerprint=bare.value, package_id=None, distribution=None)
        )
        uow.commit()
    (refiled,) = _filed(context, ref, _distro("R-0", path) | {"title": "no package URL"})
    assert refiled.id == found.id and refiled.package_id is not None
    assert _rows(context, first) == [found.id]
    both = [{"path": path}, {"path": "usr/lib64/libexample.so"}]
    moved = record(
        context,
        report(_distro("R-B", path, purl=purl) | {"locations": both}),
        ref,
        AssessmentKind.CONTAINER,
    )
    _answer(context, _review_of(context, found.id), found.id, AttestationDecision.CONFIRM)
    assert _rows(context, moved) == [found.id]
    assert _rows(context, first) == [found.id]


def test_a_report_from_before_distributions_binds_both_rows_it_admitted_to_one_finding(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pre-upgrade report filed two rows at one path and weakness as one finding, one stating
    vendor-a's purl and one stating none: the Core before keyed no distribution, so the bare
    key named both. Read back, the bare row names that finding; the distro row's fallback onto
    a finding another row names by its own identity binds none, as a row held for review beside
    it must (D31's exact read, PR-C, tells the two apart). The finding stays covered."""
    from tests.v1.services.test_identity_moves import _rows
    from traust_core.v1.services.findings import intake

    path = "usr/lib/libexample.so"
    stated = _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib@1.0-1")
    bare = _distro("R-0", path) | {"title": "no package URL"}
    with monkeypatch.context() as before:  # the Core before keyed no distribution
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        both = record(context, report(stated, bare), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        (found,) = {o.finding_id for o in uow.occurrences.list_for_assessment(both.id)}
        uow.commit()
    assert _rows(context, both) == [None, found]
    services = context.services()
    strict = services.findings.intake.row_findings(
        both,
        services.assessment.report(both.id),
        strict=True,
        advisories=services.findings._advisories,
    )
    assert strict == [None, found]


def _claimed_legacy(context: Any, ref: UUID) -> tuple[Any, Any, Any]:
    """A finding filed before Core recorded a finding's package (keyed with no distribution),
    then claimed by distribution example's filing (D37): the first report, the legacy finding
    as filed, and the claiming filing's finding."""
    _store_advisory(context, ADVISORY)
    first = record(context, report(_distro("R-1", "Containerfile")), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
        [occurrence] = uow.occurrences.list_for_assessment(first.id)
        legacy = uow.findings.get(occurrence.finding_id)
        table = uow.findings.table
        uow.connection.execute(
            table.update().where(table.c.id == legacy.id).values(package_id=None)
        )
        uow.commit()
    claim = _distro("C-1", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-1")
    (claimed,) = _filed(context, ref, claim)
    return first, legacy, claimed


def _bound(context: Any, assessment: Any) -> list[UUID | None]:
    services = context.services()
    doc = services.assessment.report(assessment.id)
    return services.findings.intake.row_findings(
        assessment, doc, advisories=services.findings._advisories
    )


def test_a_distribution_claiming_a_legacy_finding_re_keys_it_with_the_move_recorded(
    context: Any, ref: UUID
) -> None:
    """The claim moves the finding to its distribution's exposure key, recorded on Core's own
    `baseline_rewrite` (from, to and the claiming audit); it keeps its id and files its
    package and distribution."""
    from traust_core.v1.models.findings import REBASELINER

    first, legacy, claimed = _claimed_legacy(context, ref)
    assert claimed.id == legacy.id
    assert claimed.fingerprint != legacy.fingerprint and claimed.distribution == "example"
    assert _package(context, claimed.package_id) == ("rpm", "example-lib")
    with SqlTraustUnitOfWork(context.database) as uow:
        [move] = uow.decisions.list_moves([legacy.id])
        audits = {o.assessment_id for o in uow.occurrences.list_for_finding(legacy.id)}
    assert (move.actor, move.reason) == (REBASELINER, "baseline_rewrite")
    assert (move.from_fingerprint, move.to_fingerprint) == (legacy.fingerprint, claimed.fingerprint)
    assert move.move_assessment_id in audits - {first.id}  # the claiming report's own audit


def test_a_filing_stating_no_package_url_after_the_claim_is_its_own_finding(
    context: Any, ref: UUID
) -> None:
    """After the claim, a filing with no package URL is not the claimed finding (D33: one with
    a package URL and one without are two findings), and has no distribution."""
    _, legacy, _ = _claimed_legacy(context, ref)
    later = _distro("R-1", "Containerfile") | {"title": f"{ADVISORY} in example-lib, re-audited"}
    (bare,) = _filed(context, ref, later)
    assert bare.id != legacy.id
    assert bare.distribution is None


def test_the_first_reports_row_binds_the_re_keyed_finding_through_its_from(
    context: Any, ref: UUID
) -> None:
    """The first report's row (no package URL) still binds the finding it was filed as, now
    under its distribution's key, through the move's recorded `from`."""
    first, legacy, claimed = _claimed_legacy(context, ref)
    assert claimed.fingerprint != legacy.fingerprint  # it did move
    assert _bound(context, first) == [legacy.id]


def test_one_report_claiming_a_legacy_finding_and_filing_a_bare_row_binds_each(
    context: Any, ref: UUID
) -> None:
    """One report files the claimed finding for distribution example and a row with no package
    URL, now its own finding under the identity the claimed one left: each row binds its own
    finding, and the first report still binds the claimed one."""
    first, legacy, _ = _claimed_legacy(context, ref)
    both = record(
        context,
        report(
            _distro("C-2", "Containerfile", purl="pkg:rpm/example/example-lib@1.0-1")
            | {"title": "claimed again"},
            _distro("B-2", "Containerfile") | {"title": "no package URL"},
        ),
        ref,
        AssessmentKind.CONTAINER,
    )
    claimed, bare = _bound(context, both)
    assert claimed == legacy.id and bare is not None and bare != legacy.id
    assert _bound(context, first) == [legacy.id]


def _at(entry: dict[str, Any], *paths: str, title: str | None = None) -> dict[str, Any]:
    moved = entry | {"locations": [{"path": p} for p in paths]}
    return moved | ({"title": title} if title else {})


def _held_for(context: Any, finding_id: UUID) -> list[Any]:
    with SqlTraustUnitOfWork(context.database) as uow:
        return [
            i
            for i in uow.review_items.list_for_finding(finding_id)
            if i.reason == "rebaseline_mapping"
        ]


def _confirm(context: Any, finding_id: UUID) -> None:
    from tests.v1.services.test_identity_moves import _answer, _review_of
    from traust_core.v1.models.attestation import AttestationDecision

    _answer(context, _review_of(context, finding_id), finding_id, AttestationDecision.CONFIRM)


VENDOR_A = "pkg:rpm/vendor-a/example-lib@1.0-1"
VENDOR_B = "pkg:rpm/vendor-b/example-lib@1.0-1"
LIB = "usr/lib/libexample.so"


def test_a_distributions_finding_never_moves_onto_a_bare_identity(context: Any, ref: UUID) -> None:
    """P is vendor-a's package at one path; a re-audit at that path and another states no purl.
    Moving P there would leave vendor-a's distribution on a bare identity, so the ladder
    proposes nothing: the row is its own finding."""
    (old,) = _filed(context, ref, _distro("R-1", LIB, purl=VENDOR_A))
    (bare,) = _filed(context, ref, _at(_distro("R-1", LIB), LIB, "usr/lib64/libexample.so"))
    assert bare.id != old.id and bare.distribution is None
    assert _held_for(context, old.id) == []


def test_an_accepted_move_onto_a_distributions_identity_records_its_distribution(
    context: Any, ref: UUID
) -> None:
    """P was filed stating no purl (its package recorded, no distribution); a re-audit at its
    path and another states vendor-a's purl and is held as P's move. Confirmed, P takes the
    identity and the distribution with it, so a later re-audit of vendor-b's build is never
    proposed as P's move."""
    (old,) = _filed(context, ref, _distro("R-1", LIB))
    assert old.package_id is not None and old.distribution is None
    record(
        context,
        report(_at(_distro("R-1", LIB, purl=VENDOR_A), LIB, "usr/lib64/libexample.so")),
        ref,
        AssessmentKind.CONTAINER,
    )
    assert len(_held_for(context, old.id)) == 1
    _confirm(context, old.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        moved = uow.findings.get(old.id)
    assert moved.fingerprint != old.fingerprint and moved.distribution == "vendor-a"


def test_one_review_never_moves_a_finding_onto_two_distributions(context: Any, ref: UUID) -> None:
    """Two re-audits are held under one review of P (no distribution): one at vendor-a's
    build, then one at vendor-b's. Confirming moves P onto vendor-a's identity first; vendor-b's
    row is then another distribution's package, admitted as its own finding."""
    (old,) = _filed(context, ref, _distro("R-1", LIB))
    container = AssessmentKind.CONTAINER
    first = record(
        context, report(_at(_distro("R-1", LIB, purl=VENDOR_A), LIB, "a/lib.so")), ref, container
    )
    second = record(
        context, report(_at(_distro("R-1", LIB, purl=VENDOR_B), LIB, "b/lib.so")), ref, container
    )
    assert len(_held_for(context, old.id)) == 1
    _confirm(context, old.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        moved = uow.findings.get(old.id)
        [own] = [
            uow.findings.get(o.finding_id) for o in uow.occurrences.list_for_assessment(second.id)
        ]
        firsts = {o.finding_id for o in uow.occurrences.list_for_assessment(first.id)}
    assert firsts == {old.id} and moved.distribution == "vendor-a"
    assert own.id != old.id and own.distribution == "vendor-b"


def test_a_held_distro_row_never_binds_the_bare_row_admitted_beside_it(
    context: Any, ref: UUID
) -> None:
    """A re-audit holds vendor-a's row as P's move and admits a row stating no purl at the same
    paths as its own finding. The held row binds nothing until it is settled: its key with no
    distribution is the bare row's own finding, never a legacy admission of it."""
    (old,) = _filed(context, ref, _distro("R-1", LIB, purl=VENDOR_A))
    paths = (LIB, "usr/lib64/libexample.so")
    again = record(
        context,
        report(
            _at(_distro("R-1", LIB, purl=VENDOR_A), *paths),
            _at(_distro("B-1", LIB), *paths, title="no package URL at both paths"),
        ),
        ref,
        AssessmentKind.CONTAINER,
    )
    assert len(_held_for(context, old.id)) == 1
    with SqlTraustUnitOfWork(context.database) as uow:
        (bare,) = {o.finding_id for o in uow.occurrences.list_for_assessment(again.id)}
    assert _row_ids(context, again) == [None, bare]


@pytest.mark.parametrize("kept", [True, False], ids=["exposure", "path"])
def test_a_report_from_before_forks_still_binds_its_fork_row(
    context: Any, ref: UUID, kept: bool
) -> None:
    """A fork row a Core before fork identity admitted under the recipe with no marker (the
    import's) still names that finding, on every read and on the strict door."""
    from traust_core.v1.models.integrity import FingerprintInput, FingerprintLocation

    if kept:
        _store_advisory(context, ADVISORY)
    entry = _widget("F-1", "third_party/widget/index.js", fork=True)
    secure_code = AssessmentKind.SECURE_CODE_CANONICAL
    assessment = record(context, report(entry, kind=secure_code), ref, secure_code)
    (found,) = _filed(context, ref, entry)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository = uow.repositories.get(uow.repository_refs.get(ref).repository_id)
        advisory = uow.advisories.find_by_identifier(ADVISORY)
    policy = IdentityPolicy()
    if kept:
        assert advisory is not None and advisory.id is not None
        unmarked = policy.exposure_key(
            repository.url,
            ExposureKey(
                advisory_id=advisory.id,
                advisory=ADVISORY,
                ecosystem="npm",
                package="example-widget",
            ),
        )
    else:
        unmarked = policy.match_key(
            FingerprintInput(
                repo=repository.url,
                cwes=("CWE-1395",),
                locations=(FingerprintLocation(path="third_party/widget/index.js"),),
            )
        )
    with SqlTraustUnitOfWork(context.database) as uow:  # as the store held it then
        table = uow.findings.table
        uow.connection.execute(
            table.update()
            .where(table.c.id == found.id)
            .values(fingerprint=unmarked.value, package_id=None, fork=False)
        )
        uow.commit()
    assert _row_ids(context, assessment) == [found.id]
    assert context.services().assessment.intake_bindings(assessment.id).findings == {
        "F-1": found.id
    }


def test_a_canonical_audits_exposure_row_binds_on_the_strict_door(context: Any, ref: UUID) -> None:
    """The doors read a report's rows with the advisories, as recording filed them: an exposure
    row binds on `intake_bindings` and on its finding's page, never refused as uncovered."""
    _store_advisory(context, ADVISORY)
    assessment = record(
        context,
        report(_widget("W-1", "package.json"), kind=AssessmentKind.SECURE_CODE_CANONICAL),
        ref,
        AssessmentKind.SECURE_CODE_CANONICAL,
    )
    services = context.services()
    with SqlTraustUnitOfWork(context.database) as uow:
        (occurrence,) = uow.occurrences.list_for_assessment(assessment.id)
    assert services.assessment.intake_bindings(assessment.id).findings == {
        "W-1": occurrence.finding_id
    }
    row = services.findings.report_row(occurrence.finding_id)
    assert row is not None and row.id == "W-1"


def test_a_claim_and_a_bare_row_at_one_place_are_checked_as_the_two_findings_they_are(
    context: Any, ref: UUID
) -> None:
    """A report claims a legacy finding for vendor-a and files a row stating no purl, at one
    place with two symbols: the check before recording reads them as intake files them (the
    claimed finding and a new bare one), never as one finding stating two symbols."""
    from traust_core.v1.models.common import CodeSpan, RepoPath
    from traust_core.v1.models.findings import FindingCandidate, Label, StatedPackage
    from traust_core.v1.models.vocabulary import ScannerSeverity

    advisory_id = _store_advisory(context, ADVISORY)
    first = record(context, report(_distro("R-1", "Containerfile")), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
        [occurrence] = uow.occurrences.list_for_assessment(first.id)
        table = uow.findings.table
        uow.connection.execute(
            table.update().where(table.c.id == occurrence.finding_id).values(package_id=None)
        )
        repository_id = uow.repository_refs.get(ref).repository_id
        uow.commit()
    key = ExposureKey(
        advisory_id=advisory_id, advisory=ADVISORY, ecosystem="rpm", package="example-lib"
    )

    def row(label: str, symbol: str, distribution: str | None) -> FindingCandidate:
        purl = f"pkg:rpm/{distribution}/example-lib" if distribution else None
        return FindingCandidate(
            label=Label(label),
            repository_id=repository_id,
            title=f"{ADVISORY} in example-lib",
            cwes=("CWE-1395",),
            locations=(CodeSpan(path=RepoPath("Containerfile"), line=3, symbol=symbol),),
            reported_severity=ScannerSeverity("medium"),
            exposure=key.model_copy(update={"distribution": distribution}),
            package=StatedPackage(module="example-lib", ecosystem="rpm", purl=purl),
        )

    rows = [row("C-1", "install_claimed", "vendor-a"), row("B-1", "install_bare", None)]
    intake = context.services().findings.intake
    intake.check(repository_id, rows)
    second = record(context, report(finding("ROOT-1", "Dockerfile")), ref, AssessmentKind.CONTAINER)
    # a claim rekeys the legacy finding: intake runs under the recording lock, as a door takes it
    with intake._uow.write(RecordingLock.SHARED) as uow:
        taken = intake.accept(second.id, rows)
        uow.commit()
    assert taken.findings[Label("C-1")] == occurrence.finding_id
    assert taken.findings[Label("B-1")] != occurrence.finding_id


def test_a_bare_filing_overtaken_by_a_claim_never_lands_on_the_claimed_finding(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostgreSQL: a bare filing looks up the legacy finding, then a distribution's claim
    commits on another connection and re-keys it. The bare filing is refused, to retry (it
    would file its occurrence on vendor-a's finding); retried, it is its own finding."""
    from traust_core.v1.context import Context
    from traust_core.v1.errors import ConflictError
    from traust_core.v1.models.common import CodeSpan, RepoPath
    from traust_core.v1.models.findings import FindingCandidate, Label, StatedPackage
    from traust_core.v1.models.vocabulary import ScannerSeverity
    from traust_core.v1.services.findings.intake import FindingIntake

    if context.database.dialect.name != "postgresql":
        pytest.skip("SQLite has one writer: a claim can't commit inside a bare filing")
    advisory_id = _store_advisory(context, ADVISORY)
    first = record(context, report(_distro("R-1", "Containerfile")), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
        [occurrence] = uow.occurrences.list_for_assessment(first.id)
        legacy = occurrence.finding_id
        table = uow.findings.table
        uow.connection.execute(table.update().where(table.c.id == legacy).values(package_id=None))
        repository_id = uow.repository_refs.get(ref).repository_id
        uow.commit()
    audit = record(context, report(finding("ROOT-1", "Dockerfile")), ref, AssessmentKind.CONTAINER)
    bare = FindingCandidate(
        label=Label("B-1"),
        repository_id=repository_id,
        title=f"{ADVISORY} in example-lib",
        cwes=("CWE-1395",),
        locations=(CodeSpan(path=RepoPath("Containerfile")),),
        reported_severity=ScannerSeverity("medium"),
        exposure=ExposureKey(
            advisory_id=advisory_id, advisory=ADVISORY, ecosystem="rpm", package="example-lib"
        ),
        package=StatedPackage(module="example-lib", ecosystem="rpm"),
    )
    looked_up = FindingIntake._known
    claims: list[Any] = []

    def then_claimed(self: Any, *args: Any) -> Any:
        known = looked_up(self, *args)
        if not claims:  # the claim commits on its own connection, once
            claims.append(None)
            other = Context(context.config)
            other.__dict__["database"] = context.database
            claim = _distro("C-1", "Containerfile", purl=VENDOR_A)
            claims[0] = record(other, report(claim), ref, AssessmentKind.CONTAINER)
        return known

    intake = context.services().findings.intake
    with monkeypatch.context() as racing:
        racing.setattr(FindingIntake, "_known", then_claimed)
        with pytest.raises(ConflictError, match="retry"):
            intake.accept(audit.id, [bare])
    own = intake.accept(audit.id, [bare]).findings[Label("B-1")]
    with SqlTraustUnitOfWork(context.database) as uow:
        on_legacy = {o.assessment_id for o in uow.occurrences.list_for_finding(legacy)}
    assert own != legacy and on_legacy == {first.id, claims[0].id}


def test_a_confirmed_move_never_files_another_package_onto_the_finding(
    context: Any, ref: UUID
) -> None:
    """P is example-lib's path finding (no purl, so no distribution). A re-audit at its path and
    another reports example-other as vendor-a's package, and is held as P's move. Confirmed,
    that row is another package's: it settles as its own finding, and P keeps its identity and
    package facts."""
    (old,) = _filed(context, ref, _distro("R-1", LIB))
    other = _at(_distro("R-1", LIB, purl="pkg:rpm/vendor-a/example-other@1.0-1"), LIB, "a/lib.so")
    other["dependency"]["module"] = "example-other"
    again = record(context, report(other), ref, AssessmentKind.CONTAINER)
    assert len(_held_for(context, old.id)) == 1
    _confirm(context, old.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        kept = uow.findings.get(old.id)
        [own] = [
            uow.findings.get(o.finding_id) for o in uow.occurrences.list_for_assessment(again.id)
        ]
        package = uow.packages.get(own.package_id)
    assert (kept.fingerprint, kept.package_id, kept.distribution) == (
        old.fingerprint,
        old.package_id,
        None,
    )
    assert own.id != old.id and (package.name, own.distribution) == ("example-other", "vendor-a")


def test_a_confirmed_move_never_files_another_module_stating_no_ecosystem_onto_the_finding(
    context: Any, ref: UUID
) -> None:
    """P is example-lib's rpm path finding. A re-audit at its path and another names
    example-other with no ecosystem and no purl, and is held as P's move. Read in P's
    ecosystem, that module is another package: confirmed, it settles as its own finding and P
    keeps its identity and package. (Rows naming P's module with no ecosystem still move P:
    `test_identity_moves.py`'s path moves.)"""
    (old,) = _filed(context, ref, _distro("R-1", LIB))
    other = _at(_distro("R-1", LIB), LIB, "a/lib.so")
    other["dependency"] |= {"module": "example-other"}
    other["dependency"].pop("ecosystem")
    again = record(context, report(other), ref, AssessmentKind.CONTAINER)
    assert len(_held_for(context, old.id)) == 1
    _confirm(context, old.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        kept = uow.findings.get(old.id)
        admitted = {o.finding_id for o in uow.occurrences.list_for_assessment(again.id)}
    assert (kept.fingerprint, kept.package_id) == (old.fingerprint, old.package_id)
    assert len(admitted) == 1 and old.id not in admitted


def test_a_row_still_binds_once_a_feed_makes_its_advisory_ambiguous(
    context: Any, ref: UUID
) -> None:
    """Filed when the advisory named the module in npm alone; a later feed adds PyPI, so the
    row (no ecosystem, no purl) no longer resolves today. Read as the store held it at its
    audit, it binds its finding, and the strict door (a retry's) still covers the finding."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    entry = _widget("W-1", "package.json")
    entry["dependency"].pop("ecosystem")
    code = AssessmentKind.SECURE_CODE_CANONICAL
    assessment = record(context, report(entry, kind=code), ref, code)
    with SqlTraustUnitOfWork(context.database) as uow:
        (occurrence,) = uow.occurrences.list_for_assessment(assessment.id)
    _link_packages(context, advisory_id, ("pypi", "example-widget"))
    assert _row_ids(context, assessment) == [occurrence.finding_id]
    bound = context.services().assessment.intake_bindings(assessment.id).findings
    assert bound == {"W-1": occurrence.finding_id}


def test_a_path_row_never_binds_the_exposure_another_row_was_filed_under(
    context: Any, ref: UUID
) -> None:
    """Row P was filed under its path (no ecosystem, nothing linked yet) and row E under the
    advisory's npm exposure. A later link would resolve P to E's exposure: P still binds its
    own finding."""
    _store_advisory(context, ADVISORY)
    path_row = _widget("P-1", "tools/package.json")
    path_row["dependency"].pop("ecosystem")
    exposure_row = _widget("E-1", "package.json")
    assessment = record(context, report(path_row, exposure_row), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(assessment.id)
        }
        advisory = uow.advisories.find_by_identifier(ADVISORY)
    assert advisory is not None and advisory.id is not None
    assert set(found) == {"v3", "exposure-v1"}
    _link_packages(context, advisory.id, ("npm", "example-widget"))
    assert _row_ids(context, assessment) == [found["v3"], found["exposure-v1"]]


def test_rows_sharing_a_path_bind_the_path_finding_and_the_exposure_each(
    context: Any, ref: UUID
) -> None:
    """At one manifest path and CWE, a row naming an advisory core doesn't keep is filed by its
    path and a row naming a stored one as its exposure: each binds its own finding, and the
    strict door (a retry's) covers both."""
    _store_advisory(context, ADVISORY)
    unknown = _widget("U-1", "package.json")
    unknown["dependency"]["advisory"] = "CVE-2099-0999"
    known = _widget("K-1", "package.json")
    code = AssessmentKind.SECURE_CODE_CANONICAL
    assessment = record(context, report(unknown, known, kind=code), ref, code)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(assessment.id)
        }
    assert set(found) == {"v3", "exposure-v1"}
    assert _row_ids(context, assessment) == [found["v3"], found["exposure-v1"]]
    bound = context.services().assessment.intake_bindings(assessment.id).findings
    assert bound == {"U-1": found["v3"], "K-1": found["exposure-v1"]}


def test_many_rows_of_one_advisory_ask_the_store_once_per_module(context: Any) -> None:
    """Identifying a report's dependency rows reads the advisory store once per advisory and
    module however many rows name it, whether or not they state an ecosystem."""
    from traust_core.v1.models.findings import FindingCandidate
    from traust_core.v1.services import exposure
    from traust_core.v1.services.findings.exposures import with_exposures

    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"), ("npm", "example-gadget"))
    rows = [_widget(f"S-{n}", f"app-{n}/package.json") for n in range(20)]
    for n in range(20):
        row = _widget(f"U-{n}", f"svc-{n}/package.json")
        row["dependency"].pop("ecosystem")
        rows.append(row)
    doc = report(*rows)
    asked: list[tuple[str, str]] = []

    class Counted(exposure.StoredAdvisories):
        def kept(self, identifier: str, module: str) -> Any:
            asked.append((identifier, module))
            return super().kept(identifier, module)  # type: ignore[misc]

    candidates = FindingCandidate.of_report(doc.findings, uuid4())
    found = with_exposures(doc, candidates, Counted(SqlTraustUnitOfWork(context.database)))
    assert all(c.exposure is not None for c in found)
    assert asked == [(ADVISORY, "example-widget")]
