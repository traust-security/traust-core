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
    context: Any, ref: UUID, fork_first: bool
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
    from uuid import uuid4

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
    context: Any, ref: UUID, fork_first: bool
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
    assessment = record(context, report(entry), ref, kind)
    assert assessment.id is not None
    services = context.services()
    with SqlTraustUnitOfWork(context.database) as uow:
        (occurrence,) = uow.occurrences.list_for_assessment(assessment.id)
        found = uow.findings.get(occurrence.finding_id)
    assert (found.fingerprint_algo, found.advisory_id) == ("exposure-v1", advisory_id)
    assert _package(context, found.package_id) == ("npm", "example-widget")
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


def test_a_row_still_binds_once_a_feed_makes_its_advisory_ambiguous(
    context: Any, ref: UUID
) -> None:
    """Filed when the advisory named the module in npm alone; a later feed adds PyPI, so the
    row (no ecosystem, no purl) no longer resolves. It binds through the finding's stored
    advisory, package and fork, and the strict door (a retry's) still covers the finding."""
    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("npm", "example-widget"))
    entry = _widget("W-1", "package.json")
    entry["dependency"].pop("ecosystem")
    assessment = record(context, report(entry), ref, AssessmentKind.SECURE_CODE_CANONICAL)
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
        advisory_id = uow.advisories.find_by_identifier(ADVISORY).id
    assert set(found) == {"v3", "exposure-v1"}
    _link_packages(context, advisory_id, ("npm", "example-widget"))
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
    assessment = record(context, report(unknown, known), ref, AssessmentKind.SECURE_CODE_CANONICAL)
    with SqlTraustUnitOfWork(context.database) as uow:
        found = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(assessment.id)
        }
    assert set(found) == {"v3", "exposure-v1"}
    assert _row_ids(context, assessment) == [found["v3"], found["exposure-v1"]]
    bound = context.services().assessment.intake_bindings(assessment.id).findings
    assert bound == {"U-1": found["v3"], "K-1": found["exposure-v1"]}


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


def test_many_rows_of_one_advisory_ask_the_store_once_per_module(context: Any) -> None:
    """Identifying a report's dependency rows reads the advisory store once per advisory and
    module however many rows name it, whether or not they state an ecosystem."""
    from traust_core.v1.models.findings import FindingCandidate
    from traust_core.v1.services.exposure import KeptAdvisory, StoredAdvisories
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

    class Counted(StoredAdvisories):
        def kept(self, identifier: str, module: str) -> KeptAdvisory | None:
            asked.append((identifier, module))
            return super().kept(identifier, module)

    candidates = FindingCandidate.of_report(doc.findings, uuid4())
    found = with_exposures(doc, candidates, Counted(SqlTraustUnitOfWork(context.database)))
    assert all(c.exposure is not None for c in found)
    assert asked == [(ADVISORY, "example-widget")]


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


def test_a_held_distro_row_never_binds_a_bare_sibling_at_its_path(context: Any, ref: UUID) -> None:
    """A re-audit holds vendor-a's row (now at a second path too) as its finding's move and
    admits a sibling stating no package URL at the same paths and weakness. Before anyone
    answers, the held row binds nothing: never the sibling's finding."""
    from tests.v1.services.test_report_row_bindings import _rows

    one = "usr/lib/libexample.so"
    purl = "pkg:rpm/vendor-a/example-lib"
    (found,) = _filed(context, ref, _distro("R-0", one, purl=purl))
    both = [{"path": one}, {"path": "usr/lib64/libexample.so"}]
    held = _distro("R-1", one, purl=purl) | {"locations": both}
    bare = _distro("R-2", one) | {"locations": both, "title": "a package stated without a URL"}
    again = record(context, report(held, bare), ref, AssessmentKind.CONTAINER)
    rows = _rows(context, again)
    assert rows[0] is None and rows[1] not in (None, found.id)


@pytest.mark.parametrize("kept", [True, False], ids=["exposure", "path"])
def test_a_report_from_before_distributions_still_binds_its_finding(
    context: Any, ref: UUID, kept: bool
) -> None:
    """A report stating a distro purl, admitted by a Core that keyed no distribution (filed
    under the bare key, no package recorded), whether before this store's upgrade or after it
    by an older Core redeployed against it (contracts tolerate a store ahead of its Core): its
    row still names that finding, on every read and on the strict door."""
    from tests.v1.services.test_report_row_bindings import _rows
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
    from tests.v1.services.test_report_row_bindings import _answer, _review_of, _rows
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
    key named both. Read back, each row names that finding."""
    from tests.v1.services.test_report_row_bindings import _rows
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
    assert _rows(context, both) == [found, found]


def test_a_report_from_before_distributions_prefers_its_exposure_over_a_path_sibling(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pre-upgrade report admitted a distro row as its advisory's bare exposure and a code
    finding at the same path and weakness. After vendor-a claims the exposure, the distro row
    still names its exposure (the exposure's legacy key before the path's), never neither."""
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.services.findings import exposures, intake

    _store_advisory(context, ADVISORY)
    path = "usr/lib/libexample.so"
    stated = _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib@1.0-1")
    code = finding("C-1", path, cwes=["CWE-1395"])
    with monkeypatch.context() as before:  # the Core before keyed no distribution
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        first = record(context, report(stated, code), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        by_algo = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(first.id)
        }
        table = uow.findings.table  # as 0011 leaves a row filed before it
        uow.connection.execute(
            table.update().where(table.c.id == by_algo["exposure-v1"]).values(package_id=None)
        )
        uow.commit()
    (claimed,) = _filed(context, ref, stated | {"title": "claimed by vendor-a"})
    assert claimed.id == by_algo["exposure-v1"] and claimed.distribution == "vendor-a"
    assert _rows(context, first) == [by_algo["exposure-v1"], by_algo["v3"]]


def test_a_report_from_before_0013_prefers_a_tied_exposure_over_a_path_sibling(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pre-upgrade audit saw an advisory alias dated its own instant and admitted a distro row
    as that advisory's bare exposure, beside a code finding at the same path and weakness. Read
    back, the distro row names its exposure (the tied link's, an exposure before a path)."""
    from tests.v1.conftest import lift_append_only_guards
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.services.findings import exposures, intake

    advisory_id = _store_advisory(context, ADVISORY, "GHSA-2099-wdgt-0101")
    _link_packages(context, advisory_id, ("rpm", "example-lib"))
    path = "usr/lib/libexample.so"
    stated = _distro(
        "R-A", path, purl="pkg:rpm/vendor-a/example-lib@1.0-1", advisory="GHSA-2099-wdgt-0101"
    )
    code = finding("C-1", path, cwes=["CWE-1395"])
    with monkeypatch.context() as before:  # the Core before keyed no distribution
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        first = record(context, report(stated, code), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        by_algo = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(first.id)
        }
        audit_at = uow.assessments.get(first.id).created_at
        lift_append_only_guards(uow.connection, "advisory")  # the alias, dated its instant
        table = uow.advisories.table
        uow.connection.execute(
            table.update()
            .where(table.c.identifier == "GHSA-2099-wdgt-0101")
            .values(created_at=audit_at)
        )
        uow.commit()
    assert set(by_algo) == {"exposure-v1", "v3"}
    assert _rows(context, first) == [by_algo["exposure-v1"], by_algo["v3"]]


def test_a_report_from_before_0013_never_binds_a_tied_exposure_its_sibling_names(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pre-upgrade audit admitted a distro row stating an advisory id it didn't keep by its
    bare path, and a sibling stating the kept advisory as its exposure. A feed then keeps the
    first id as the advisory's alias, dated the audit's own instant. Read back, the distro row
    keeps its path finding: the tied exposure is the sibling's own."""
    from tests.v1.conftest import lift_append_only_guards
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.models.dependencies import Advisory
    from traust_core.v1.services.findings import exposures, intake

    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("rpm", "example-lib"))
    unknown = "GHSA-2099-wdgt-0101"
    stated = _distro(
        "R-A", "usr/lib/libexample.so", purl="pkg:rpm/vendor-a/example-lib@1.0-1", advisory=unknown
    )
    sibling = _distro("R-B", "usr/lib64/libexample.so") | {"title": "the kept advisory"}
    with monkeypatch.context() as before:  # the Core before keyed no distribution
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        first = record(context, report(stated, sibling), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        by_algo = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(first.id)
        }
        audit_at = uow.assessments.get(first.id).created_at
        alias = uow.advisories.get_or_add(Advisory(identifier=unknown, alias_of_id=advisory_id))
        lift_append_only_guards(uow.connection, "advisory")  # dated the audit's own instant
        table = uow.advisories.table
        uow.connection.execute(
            table.update().where(table.c.id == alias.id).values(created_at=audit_at)
        )
        uow.commit()
    assert set(by_algo) == {"exposure-v1", "v3"}
    assert _rows(context, first) == [by_algo["v3"], by_algo["exposure-v1"]]


def test_a_pre_distribution_reports_exposure_rows_keep_their_exposure_after_a_claim(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A report from the Core that keyed no distribution filed two rows as one advisory's bare
    exposure (one stating vendor-a's purl, one stating none) and a third row, its advisory id
    not kept and its purl vendor-a's, by its bare path. After vendor-a claims the exposure, the
    purl row still names the exposure the store's links named when it was filed, never the path
    row's finding (which no other row names by its own identity)."""
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.services.findings import exposures, intake

    _store_advisory(context, ADVISORY)
    path = "usr/lib/libexample.so"
    stated = _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib@1.0-1")
    bare = _distro("R-B", path) | {"title": "no package URL"}
    unknown = _distro(
        "R-C", path, advisory="GHSA-2099-wdgt-0101", purl="pkg:rpm/vendor-a/example-lib@1.0-1"
    ) | {"title": "unknown id"}  # its own key names vendor-a too, so it falls back as well
    with monkeypatch.context() as before:  # the Core before keyed no distribution
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        first = record(context, report(stated, bare, unknown), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        by_algo = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(first.id)
        }
        table = uow.findings.table  # as 0011 leaves a row filed before it
        uow.connection.execute(
            table.update().where(table.c.id == by_algo["exposure-v1"]).values(package_id=None)
        )
        uow.commit()
    (claimed,) = _filed(context, ref, stated | {"title": "claimed by vendor-a"})
    assert claimed.id == by_algo["exposure-v1"]
    exposure, path_finding = by_algo["exposure-v1"], by_algo["v3"]
    assert _rows(context, first) == [exposure, exposure, path_finding]


def test_an_old_audit_never_binds_a_row_to_an_exposure_only_its_purl_settles(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Core before settled a row's ecosystem from its stated ecosystem or its advisory's one
    link, never from its purl: it filed a distro row stating no ecosystem (its advisory linking
    no package) by its bare path, and an explicit rpm sibling as the bare exposure. Read back,
    the first row keeps its path finding, never the sibling's exposure only its purl settles."""
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.services.findings import exposures, intake

    _store_advisory(context, ADVISORY)
    path = "usr/lib/libexample.so"
    stated = _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib@1.0-1")
    stated["dependency"].pop("ecosystem")
    sibling = _distro("R-B", "usr/lib64/libexample.so") | {"title": "rpm stated"}
    with monkeypatch.context() as before:  # the Core before: no distribution, no purl ecosystem
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        before.setattr(exposures, "purl_ecosystem", lambda candidate: None)
        first = record(context, report(stated, sibling), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        by_algo = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(first.id)
        }
    assert set(by_algo) == {"exposure-v1", "v3"}
    assert _rows(context, first) == [by_algo["v3"], by_algo["exposure-v1"]]


def test_an_old_audit_binds_a_row_its_writer_resolved_through_a_tied_link(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Core before resolved a distro row stating no ecosystem through its advisory's one
    link, stored in the audit's own instant, and filed it as that advisory's bare exposure with
    an explicit-rpm sibling; an unrelated distro row at the first row's path went by its bare
    path. Read back, the first row keeps the exposure its writer resolved, never the path
    finding."""
    from tests.v1.conftest import lift_append_only_guards
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.services.findings import exposures, intake

    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("rpm", "example-lib"))
    path = "usr/lib/libexample.so"
    stated = _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib@1.0-1")
    stated["dependency"].pop("ecosystem")
    sibling = _distro("R-B", "usr/lib64/libexample.so") | {"title": "rpm stated"}
    unrelated = _distro(
        "R-C", path, advisory="GHSA-2099-wdgt-0101", purl="pkg:rpm/vendor-a/example-lib@1.0-1"
    ) | {"title": "another advisory"}
    with monkeypatch.context() as before:  # the Core before: no distribution, no purl ecosystem
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        before.setattr(exposures, "purl_ecosystem", lambda candidate: None)
        first = record(context, report(stated, sibling, unrelated), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        by_algo = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(first.id)
        }
        audit_at = uow.assessments.get(first.id).created_at
        lift_append_only_guards(uow.connection, "advisory_package")  # the link, its instant
        table = uow.advisory_packages.table
        uow.connection.execute(
            table.update().where(table.c.advisory_id == advisory_id).values(created_at=audit_at)
        )
        uow.commit()
    assert set(by_algo) == {"exposure-v1", "v3"}
    exposure, path_finding = by_algo["exposure-v1"], by_algo["v3"]
    assert _rows(context, first) == [exposure, exposure, path_finding]


def test_an_old_audit_keeps_a_path_row_a_link_tied_after_it_never_resolved(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Core before filed a distro row stating no ecosystem by its bare path (its advisory
    linked no package yet) and an explicit-rpm sibling as the bare exposure; a feed then linked
    the package in the audit's own instant. The tie can't tell the order, but the report's
    coverage does: the path finding is only the first row's to cover, so it keeps it."""
    from tests.v1.conftest import lift_append_only_guards
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.services.findings import exposures, intake

    advisory_id = _store_advisory(context, ADVISORY)
    path = "usr/lib/libexample.so"
    stated = _distro("R-A", path, purl="pkg:rpm/vendor-a/example-lib@1.0-1")
    stated["dependency"].pop("ecosystem")
    sibling = _distro("R-B", "usr/lib64/libexample.so") | {"title": "rpm stated"}
    with monkeypatch.context() as before:  # the Core before: no distribution, no purl ecosystem
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        before.setattr(exposures, "purl_ecosystem", lambda candidate: None)
        first = record(context, report(stated, sibling), ref, AssessmentKind.CONTAINER)
    _link_packages(context, advisory_id, ("rpm", "example-lib"))
    with SqlTraustUnitOfWork(context.database) as uow:
        by_algo = {
            uow.findings.get(o.finding_id).fingerprint_algo: o.finding_id
            for o in uow.occurrences.list_for_assessment(first.id)
        }
        audit_at = uow.assessments.get(first.id).created_at
        lift_append_only_guards(uow.connection, "advisory_package")  # linked in its instant
        table = uow.advisory_packages.table
        uow.connection.execute(
            table.update().where(table.c.advisory_id == advisory_id).values(created_at=audit_at)
        )
        uow.commit()
    assert set(by_algo) == {"exposure-v1", "v3"}
    assert _rows(context, first) == [by_algo["v3"], by_algo["exposure-v1"]]


def test_an_old_audit_covers_every_finding_when_its_rows_are_equally_ambiguous(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Core before filed two distro rows naming an advisory id it didn't keep by their bare
    paths (A, B) and a third, its ecosystem from the kept advisory's one link, as the bare
    exposure. A feed then kept the first id as the advisory's alias, and the link reads as
    stored, in the audit's own instant. Every row is equally ambiguous; read back, each finding
    the report admitted is still some row's: A, B and the exposure."""
    from tests.v1.conftest import lift_append_only_guards
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.models.dependencies import Advisory
    from traust_core.v1.services.findings import exposures, intake

    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("rpm", "example-lib"))
    alias = "GHSA-2099-wdgt-0101"
    purl = "pkg:rpm/vendor-a/example-lib@1.0-1"
    at_a = _distro("R-A", "usr/lib/a/libexample.so", purl=purl, advisory=alias)
    at_b = _distro("R-B", "usr/lib/b/libexample.so", purl=purl, advisory=alias) | {
        "title": "the second path"
    }
    canonical = _distro("R-C", "usr/lib/b/libexample.so", purl=purl) | {"title": "kept id"}
    canonical["dependency"].pop("ecosystem")
    with monkeypatch.context() as before:  # the Core before: no distribution, no purl ecosystem
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        before.setattr(exposures, "purl_ecosystem", lambda candidate: None)
        first = record(context, report(at_a, at_b, canonical), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        admitted = {
            o.finding_id: uow.findings.get(o.finding_id)
            for o in uow.occurrences.list_for_assessment(first.id)
        }
        audit_at = uow.assessments.get(first.id).created_at
        kept = uow.advisories.get_or_add(Advisory(identifier=alias, alias_of_id=advisory_id))
        lift_append_only_guards(uow.connection, "advisory", "advisory_package")
        for table, where in (
            (uow.advisories.table, uow.advisories.table.c.id == kept.id),
            (
                uow.advisory_packages.table,
                uow.advisory_packages.table.c.advisory_id == advisory_id,
            ),
        ):
            uow.connection.execute(table.update().where(where).values(created_at=audit_at))
        uow.commit()
    paths = {f.id: f for f in admitted.values() if f.fingerprint_algo == "v3"}
    assert len(admitted) == 3 and len(paths) == 2
    rows = _rows(context, first)
    assert set(rows) == set(admitted)  # every admitted finding is some row's
    assert rows[2] not in paths  # the kept id's row keeps the exposure


def test_an_old_audit_keeps_its_canonical_row_on_the_exposure_when_it_comes_first(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As the equally-ambiguous report below, its kept id's row filed first: a free candidate
    is taken before any earlier row is displaced for it, so that row keeps the exposure it was
    filed under and each path row its path. The Core before filed two distro rows naming an
    advisory id it didn't keep by their bare
    paths (A, B) and a third, its ecosystem from the kept advisory's one link, as the bare
    exposure. A feed then kept the first id as the advisory's alias, and the link reads as
    stored, in the audit's own instant. Every row is equally ambiguous; read back, each finding
    the report admitted is still some row's: A, B and the exposure."""
    from tests.v1.conftest import lift_append_only_guards
    from tests.v1.services.test_report_row_bindings import _rows
    from traust_core.v1.models.dependencies import Advisory
    from traust_core.v1.services.findings import exposures, intake

    advisory_id = _store_advisory(context, ADVISORY)
    _link_packages(context, advisory_id, ("rpm", "example-lib"))
    alias = "GHSA-2099-wdgt-0101"
    purl = "pkg:rpm/vendor-a/example-lib@1.0-1"
    at_a = _distro("R-A", "usr/lib/a/libexample.so", purl=purl, advisory=alias)
    at_b = _distro("R-B", "usr/lib/b/libexample.so", purl=purl, advisory=alias) | {
        "title": "the second path"
    }
    canonical = _distro("R-C", "usr/lib/b/libexample.so", purl=purl) | {"title": "kept id"}
    canonical["dependency"].pop("ecosystem")
    with monkeypatch.context() as before:  # the Core before: no distribution, no purl ecosystem
        before.setattr(intake, "_path_distribution", lambda candidate: None)
        before.setattr(exposures, "stated_distribution", lambda candidate, ecosystem: None)
        before.setattr(exposures, "purl_ecosystem", lambda candidate: None)
        first = record(context, report(canonical, at_a, at_b), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        admitted = {
            o.finding_id: uow.findings.get(o.finding_id)
            for o in uow.occurrences.list_for_assessment(first.id)
        }
        audit_at = uow.assessments.get(first.id).created_at
        kept = uow.advisories.get_or_add(Advisory(identifier=alias, alias_of_id=advisory_id))
        lift_append_only_guards(uow.connection, "advisory", "advisory_package")
        for table, where in (
            (uow.advisories.table, uow.advisories.table.c.id == kept.id),
            (
                uow.advisory_packages.table,
                uow.advisory_packages.table.c.advisory_id == advisory_id,
            ),
        ):
            uow.connection.execute(table.update().where(where).values(created_at=audit_at))
        uow.commit()
    paths = {f.id: f for f in admitted.values() if f.fingerprint_algo == "v3"}
    assert len(admitted) == 3 and len(paths) == 2
    rows = _rows(context, first)
    assert set(rows) == set(admitted)  # every admitted finding is some row's
    assert rows[0] not in paths  # the kept id's row, first, keeps the exposure
    assert rows[1] in paths and rows[2] in paths  # each path row its own path finding


def test_a_row_an_older_core_admitted_during_a_pending_review_is_never_held(
    context: Any, ref: UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-audit holds a path finding's move for its review (its hold recorded). While the
    review is pending, a Core that recorded no holds admits a report whose distro row and bare
    sibling at the re-audit's paths are one finding. The distro row has no hold record, so it
    is never read as held: it binds the finding it was admitted to, as its sibling does."""
    from tests.v1.services.test_report_row_bindings import _review_of, _rows
    from traust_core.v1.services.findings import intake
    from traust_core.v1.services.findings.service import FindingService

    one = "usr/lib/libexample.so"
    both = [{"path": one}, {"path": "usr/lib64/libexample.so"}]
    (found,) = _filed(context, ref, _distro("R-0", one))
    held = record(
        context, report(_distro("R-0", one) | {"locations": both}), ref, AssessmentKind.CONTAINER
    )
    item = _review_of(context, found.id)
    with SqlTraustUnitOfWork(context.database) as uow:
        [hold] = uow.review_item_rows.list_for_review(item)
        report_artifacts = {a.id for a in uow.artifacts.list_for_assessment(held.id)}
    assert hold.ordinal == 0 and hold.artifact_id in report_artifacts  # recorded as held
    stated = _distro("R-A", one, purl="pkg:rpm/vendor-a/example-lib") | {"locations": both}
    sibling = _distro("R-B", one) | {"locations": both, "title": "no package URL"}
    with monkeypatch.context() as older:  # a Core keying no distribution and holding nothing
        older.setattr(intake, "_path_distribution", lambda candidate: None)
        older.setattr(FindingService, "hold_moves", lambda self, repository_id, c: [])
        admitted = record(context, report(stated, sibling), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:
        (shared,) = {o.finding_id for o in uow.occurrences.list_for_assessment(admitted.id)}
        assert (
            uow.review_item_rows.list_for_artifacts(
                [a.id for a in uow.artifacts.list_for_assessment(admitted.id)]
            )
            == []
        )
    assert _rows(context, admitted) == [shared, shared]
