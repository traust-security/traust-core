"""ExposureService.vex_status on SQLite and Postgres: a vendor's CSAF product statuses for the
finding's package (D33), read from kept documents only, each saying whether it clears the
installed version (CVSS plan D8, step 3)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.services.test_advisory_names import AT, Http
from traust_core.v1.models.cvss import CvssPublisher, FindingPackage, VexStatus
from traust_core.v1.models.dependencies import Advisory, AdvisoryIdentifier, Version
from traust_core.v1.models.vocabulary import Ecosystem
from traust_core.v1.providers.base import ProviderRegistry
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.feeds import FeedProvider, FeedSource
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import InMemoryObjectStore
from traust_core.v1.services.exposure import ExposureService
from traust_core.v1.services.findings import FindingIntake, IdentityPolicy, TaxonomyPolicy

CVE = AdvisoryIdentifier("CVE-2099-0202")
GHSA = AdvisoryIdentifier("GHSA-2222-3333-4444")
TEMPLATE = "https://vex.test/{year}/{ident_lower}.json"
VEX = (
    Path(__file__).parents[2]
    / "fixtures/dependencies/cvss/csaf-example-vendor-statuses-CVE-2099-0202.json"
)
VENDOR = CvssPublisher(name="Example Vendor PSIRT", namespace="https://vendor.example")
PARSE_KIT = FindingPackage(ecosystem=Ecosystem.NPM, name="@acme/parse-kit")
LIBEXAMPLE = FindingPackage(ecosystem=Ecosystem.RPM, name="libexample", distribution="example")
FIXED_LIB = "EXP-9:libexample-1:2.4.1-3.ex9.x86_64"


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as eng:
        yield eng


def exposure(engine: Engine, http: Http) -> ExposureService:
    """No advisory lookup is wired: a status read never reaches the advisory source."""
    source = FeedSource(
        "vex", TEMPLATE, template=TEMPLATE, ident="cve", post=False, probe=None,
        http=http, probe_http=http,  # type: ignore[arg-type]
        clock=FixedClock(AT),
    )  # fmt: skip
    registry: ProviderRegistry[FeedSource] = ProviderRegistry("feed-source")
    registry.register("vex", lambda: source)
    uow = SqlTraustUnitOfWork(engine)
    return ExposureService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy()),
        feeds=ProviderRegistry[FeedProvider]("feed"),
        feed_sources=registry,
        objects=InMemoryObjectStore(),
        clock=FixedClock(AT),
    )


@pytest.fixture
def kept(engine: Engine) -> ExposureService:
    """A service whose `vex` source kept the vendor's document for the CVE."""
    http = Http()
    http.answers["https://vex.test/2099/cve-2099-0202.json"] = VEX.read_bytes()
    with SqlTraustUnitOfWork(engine) as uow:  # a GHSA kept canonical, its CVE an alias
        canonical = uow.advisories.add(Advisory(identifier=GHSA))
        uow.advisories.add(Advisory(identifier=CVE, alias_of_id=canonical.id))
        uow.commit()
    service = exposure(engine, http)
    service.refresh_documents("vex", [CVE])
    return service


def said(
    service: ExposureService, package: FindingPackage, installed: str, advisory: str = CVE
) -> list[tuple[str, VexStatus, str | None, bool | None]]:
    return [
        (s.product_id, s.status, s.version, s.clears)
        for s in service.vex_status(
            AdvisoryIdentifier(advisory), package, Version(installed)
        ).statements
    ]


def test_each_status_of_a_product_that_is_the_package_is_stated_with_its_citation(
    kept: ExposureService,
) -> None:
    read = kept.vex_status(CVE, PARSE_KIT, Version("2.3.0"))
    assert read.unreadable == ()
    first, second = read.statements
    assert (first.product_id, first.status, first.clears) == (
        "EXP-8:parse-kit",
        VexStatus.NOT_AFFECTED,
        True,
    )
    assert first.flags == ("vulnerable_code_not_present",)
    assert (first.document, first.publisher, first.acquired_at) == (
        "csaf:EXAMPLE-VEX-2099-0202",
        VENDOR,
        AT,
    )
    assert first.purl == "pkg:npm/%40acme/parse-kit"  # the product's own URL that matched
    # the vendor's other platform is affected: the statements disagree (Q3 decides, later)
    assert (second.product_id, second.status, second.clears) == (
        "EXP-9:parse-kit",
        VexStatus.AFFECTED,
        False,
    )


@pytest.mark.parametrize(
    ("installed", "clears"),
    [
        ("1:2.4.1-2.ex9", False),  # before the fix
        ("1:2.4.1-3.ex9", True),  # the fixed EVR itself
        ("1:2.4.1-10.ex9", True),  # leading numbers alone would call it equal to -3
        ("2.4.1-5.ex9", None),  # no epoch where the fix states 1: never guessed
    ],
)
def test_a_fixed_rpm_clears_only_at_or_after_its_epoch_version_and_release(
    kept: ExposureService, installed: str, clears: bool | None
) -> None:
    assert said(kept, LIBEXAMPLE, installed) == [
        ("EXP-8:libexample", VexStatus.NOT_AFFECTED, None, True),
        (FIXED_LIB, VexStatus.FIXED, "1:2.4.1-3.ex9", clears),
    ]


def test_a_package_of_another_distribution_or_name_matches_no_product(
    kept: ExposureService,
) -> None:
    elsewhere = LIBEXAMPLE.model_copy(update={"distribution": "other"})
    unnamed = LIBEXAMPLE.model_copy(update={"distribution": None})
    assert said(kept, elsewhere, "1:2.4.1-3.ex9") == []
    assert said(kept, unnamed, "1:2.4.1-3.ex9") == []  # a distro package needs its distribution
    other = FindingPackage(ecosystem=Ecosystem.NPM, name="@acme/other-kit")
    assert said(kept, other, "1.0.0") == []


def test_a_ghsa_reads_the_documents_of_its_stored_cve_aliases(kept: ExposureService) -> None:
    assert [s[0] for s in said(kept, PARSE_KIT, "2.3.0", advisory=GHSA)] == [
        "EXP-8:parse-kit",
        "EXP-9:parse-kit",
    ]
    assert said(kept, PARSE_KIT, "2.3.0", advisory="GHSA-9999-9999-9999") == []  # not stored


def test_nothing_is_fetched_and_a_cve_with_no_kept_document_states_nothing(
    engine: Engine,
) -> None:
    http = Http()
    service = exposure(engine, http)
    assert said(service, PARSE_KIT, "2.3.0") == []
    assert http.asked == []
    http.answers["https://vex.test/2099/cve-2099-0202.json"] = VEX.read_bytes()
    service.refresh_documents("vex", [CVE])
    assert said(service, PARSE_KIT, "2.3.0", advisory="CVE-2099-0303") == []
    assert http.asked == ["https://vex.test/2099/cve-2099-0202.json"]


def test_a_versioned_not_affected_product_clears_only_its_own_version(engine: Engine) -> None:
    doc = json.loads(VEX.read_text())
    [kit] = [
        b["product"]
        for b in doc["product_tree"]["branches"][0]["branches"]
        if b.get("product", {}).get("product_id") == "parse-kit"
    ]
    kit["product_identification_helper"]["purl"] = "pkg:npm/%40acme/parse-kit@2.2.0"
    http = Http()
    http.answers["https://vex.test/2099/cve-2099-0202.json"] = json.dumps(doc).encode()
    service = exposure(engine, http)
    service.refresh_documents("vex", [CVE])
    assert said(service, PARSE_KIT, "2.2.0")[0] == (
        "EXP-8:parse-kit",
        VexStatus.NOT_AFFECTED,
        "2.2.0",
        True,
    )
    assert said(service, PARSE_KIT, "2.3.0")[0][3] is None  # about another version


def keep(engine: Engine, doc: dict[str, object], *cves: str) -> ExposureService:
    http = Http()
    for cve in cves:
        http.answers[f"https://vex.test/2099/{cve.lower()}.json"] = json.dumps(doc).encode()
    service = exposure(engine, http)
    service.refresh_documents("vex", list(cves))
    return service


def test_an_rpm_url_whose_two_epochs_disagree_is_undecided_never_versionless(
    engine: Engine,
) -> None:
    doc = json.loads(VEX.read_text())
    [lib] = [
        b["product"]
        for b in doc["product_tree"]["branches"][0]["branches"]
        if b.get("product", {}).get("product_id") == "libexample"
    ]
    lib["product_identification_helper"]["purl"] = (
        "pkg:rpm/example/libexample@2:2.4.1-3.ex9?epoch=1"
    )
    service = keep(engine, doc, CVE)
    assert said(service, LIBEXAMPLE, "1:2.4.1-2.ex9")[0] == (
        "EXP-8:libexample",
        VexStatus.NOT_AFFECTED,
        None,
        None,
    )


def test_an_unreadable_document_is_named_and_another_cves_statuses_still_read(
    engine: Engine,
) -> None:
    doc = json.loads(VEX.read_text())
    doc["vulnerabilities"][0]["product_status"]["known_affected"].append("EXP-8:parse-kit")
    other = "CVE-2099-0303"  # the same document states it, readable
    service = keep(engine, doc, CVE, other)
    with SqlTraustUnitOfWork(engine) as uow:
        canonical = uow.advisories.add(Advisory(identifier=GHSA))
        for cve in (CVE, other):
            uow.advisories.add(Advisory(identifier=cve, alias_of_id=canonical.id))
        uow.commit()
    read = service.vex_status(GHSA, PARSE_KIT, Version("2.3.0"))
    assert read.unreadable == (f"vex:{CVE}",)  # contradicting statuses: unknown, never none
    assert [(s.product_id, s.status, s.clears) for s in read.statements] == [
        ("EXP-9:parse-kit", VexStatus.UNDER_INVESTIGATION, False)
    ]


def test_a_product_whose_definitions_disagree_on_its_version_is_undecided(
    engine: Engine,
) -> None:
    doc = json.loads(VEX.read_text())
    [kit] = [
        b["product"]
        for b in doc["product_tree"]["branches"][0]["branches"]
        if b.get("product", {}).get("product_id") == "parse-kit"
    ]
    kit["product_identification_helper"]["purl"] = "pkg:npm/%40acme/parse-kit@1.0.0"
    again = {"purl": "pkg:npm/%40acme/parse-kit@2.0.0"}  # CSAF forbids it; vendors do it
    doc["product_tree"]["full_product_names"] = [
        {"name": "parse-kit", "product_id": "parse-kit", "product_identification_helper": again}
    ]
    service = keep(engine, doc, CVE)
    assert said(service, PARSE_KIT, "3.0.0")[0] == (
        "EXP-8:parse-kit",
        VexStatus.NOT_AFFECTED,
        None,
        None,  # neither definition names 3.0.0: never read as versionless
    )


def test_a_status_reached_by_two_urls_of_differing_versions_is_undecided(
    engine: Engine,
) -> None:
    doc = json.loads(VEX.read_text())
    [kit] = [
        b["product"]
        for b in doc["product_tree"]["branches"][0]["branches"]
        if b.get("product", {}).get("product_id") == "parse-kit"
    ]
    kit["product_identification_helper"]["purl"] = "pkg:npm/%40acme/parse-kit@2.0.0"
    [on_8] = [
        r for r in doc["product_tree"]["relationships"]
        if r["full_product_name"]["product_id"] == "EXP-8:parse-kit"
    ]  # fmt: skip
    on_8["full_product_name"]["product_identification_helper"] = {
        "purl": "pkg:npm/%40acme/parse-kit@1.0.0"
    }
    service = keep(engine, doc, CVE)
    assert said(service, PARSE_KIT, "1.0.0")[0] == (
        "EXP-8:parse-kit",
        VexStatus.NOT_AFFECTED,
        None,
        None,  # its own URL says 1.0.0, its component's 2.0.0: never the first one found
    )
