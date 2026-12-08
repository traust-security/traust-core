"""D2 end to end, on SQLite and Postgres: a vendor's CSAF VEX document is an authority source,
and a finding shows the vendor's score for its own package, else the normal order."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
import sqlalchemy as sa

from tests.v1.services import test_assessment_record as recording
from tests.v1.services.test_advisory_names import AT, Http
from tests.v1.services.test_assessment_record import record
from tests.v1.services.test_assessment_record_findings import _store_advisory, finding, report
from traust_core.v1 import contracts
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.cvss import CvssPublisher, CvssSource
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.feeds import FeedSource
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.findings.census import FindingCensus
from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy

engine, context, ref = recording.engine, recording.context, recording.ref

CVE = "CVE-2099-0101"
NIST_31 = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"  # 5.4 medium
VEX = (
    Path(__file__).parents[2] / "fixtures/dependencies/cvss/csaf-example-vendor-CVE-2099-0101.json"
)
TEMPLATES = {
    "nvd": "https://nvd.test/cves?cveId={ident_upper}",
    "vex": "https://vex.test/{year}/{ident_lower}.json",
    "rh-cve": "https://vendor.test/cve/{ident_upper}.json",
}
VENDOR = CvssPublisher(name="Example Vendor PSIRT", namespace="https://vendor.example")


def _nvd(vector: str = NIST_31, score: float = 5.4) -> bytes:
    metric = {
        "source": "nvd@nist.gov",
        "type": "Primary",
        "cvssData": {"version": "3.1", "vectorString": vector, "baseScore": score},
    }
    cve = {
        "id": CVE,
        "sourceIdentifier": "cna@example.test",
        "metrics": {"cvssMetricV31": [metric]},
    }
    return json.dumps({"vulnerabilities": [{"cve": cve}]}).encode()


class Feeds:
    """The feed sources a context serves, each answering from `http`."""

    def __init__(self, context: Any, *names: str) -> None:
        self.http = Http()
        for name in names:
            template = TEMPLATES[name]
            source = FeedSource(
                name, template, template=template, ident="cve", post=False, probe=None,
                http=self.http, probe_http=self.http,  # type: ignore[arg-type]
                clock=FixedClock(AT), publisher=VENDOR if name == "rh-cve" else None,
            )  # fmt: skip
            context.feed_sources.register(name, lambda source=source: source)

    def serve(self, nvd: bytes | None = None, vex: bytes | None = None) -> None:
        self.http.answers["https://nvd.test/cves?cveId=CVE-2099-0101"] = nvd or _nvd()
        self.http.answers["https://vex.test/2099/cve-2099-0101.json"] = vex or VEX.read_bytes()


def _dependency(label: str, path: str, module: str, **more: Any) -> dict[str, Any]:
    stated = {"advisory": CVE, "module": module, "ecosystem": "npm", "installed_version": "1.0.0"}
    return finding(
        label,
        path,
        title=f"{CVE} in {module}",
        category="supply-chain",
        cwes=["CWE-1395"],
        dependency=stated | more,
    )


def _views(context: Any, ref: UUID, *entries: dict[str, Any]) -> list[Any]:
    assessment = record(context, report(*entries), ref, AssessmentKind.CONTAINER)
    assert assessment.id is not None
    with SqlTraustUnitOfWork(context.database) as uow:
        ids = [o.finding_id for o in uow.occurrences.list_for_assessment(assessment.id)]
    context.services().exposure.refresh_advisory_documents()
    views = {v.finding.id: v for v in context.services().findings.list_by_ids(ids)}
    return [views[i] for i in ids]


def _within_contract(view: Any) -> None:
    """The finding and its cvss block are the finding-records view's own shapes."""
    served = view.model_dump(mode="json")
    assert contracts.is_view_value("finding-records", "finding", served["finding"])
    assert contracts.is_view_value("finding-records", "finding_cvss", served["cvss"])


@pytest.fixture
def feeds(context: Any) -> Feeds:
    made = Feeds(context, "nvd", "vex")
    made.serve()
    _store_advisory(context, CVE)
    return made


def test_a_finding_shows_the_vendors_score_for_its_own_package(
    context: Any, ref: UUID, feeds: Feeds
) -> None:
    (view,) = _views(
        context,
        ref,
        _dependency("G-1", "package.json", "example-gadget", purl="pkg:npm/example-gadget@2.0.0"),
    )
    selected = view.cvss.selected
    assert (selected.source, selected.score) == (CvssSource.VENDOR, Decimal("4.4"))
    assert selected.publisher == VENDOR.model_copy(update={"name": "Example Vendor PSIRT"})
    assert selected.product_scope.scored == ("EXP-2:example-gadget",)
    assert selected.reason == "precedence"
    sources = [(s.source, s.score) for s in view.cvss.authority_scores]
    assert sources[0] == (CvssSource.NIST, Decimal("5.4"))  # every statement kept, NIST's too
    assert len(sources) == 4
    assert view.effective_severity == "medium"
    _within_contract(view)


def test_several_matching_products_show_the_highest_vendor_score(
    context: Any, ref: UUID, feeds: Feeds
) -> None:
    (view,) = _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    assert (view.cvss.selected.source, view.cvss.selected.score) == (
        CvssSource.VENDOR,
        Decimal("9.8"),
    )
    assert view.effective_severity == "critical"
    assert view.cvss.conflict  # the vendor's critical for this package, NIST's medium


def test_a_package_the_vendor_doesnt_score_follows_the_normal_order(
    context: Any, ref: UUID, feeds: Feeds
) -> None:
    (view,) = _views(context, ref, _dependency("O-1", "package.json", "example-other"))
    assert (view.cvss.selected.source, view.cvss.selected.score) == (
        CvssSource.NIST,
        Decimal("5.4"),
    )
    assert not view.cvss.conflict  # the vendor's scores are for other products
    assert len(view.cvss.authority_scores) == 4  # kept, never selected
    _within_contract(view)


def test_a_fork_and_an_import_of_one_package_are_two_findings_each_scored(
    context: Any, ref: UUID, feeds: Feeds
) -> None:
    imported, forked = _views(
        context,
        ref,
        _dependency("W-1", "package.json", "example-widget"),
        _dependency("W-2", "third_party/example-widget/index.js", "example-widget", fork=True),
    )
    assert imported.finding.id != forked.finding.id
    assert {imported.cvss.selected.score, forked.cvss.selected.score} == {Decimal("9.8")}


def test_the_census_and_the_stamp_count_the_severity_the_views_show(
    context: Any, ref: UUID, feeds: Feeds
) -> None:
    views = _views(
        context,
        ref,
        _dependency("W-1", "package.json", "example-widget"),
        _dependency("O-1", "lib/package.json", "example-other"),
    )
    shown = {v.finding.id: (v.effective_severity, v.cvss.selected.source) for v in views}
    census = FindingCensus(RatingPolicy(RatingConfig()), None, context._advisory_cvss())
    with SqlTraustUnitOfWork(context.database) as uow:
        counted = {
            row.finding_id: (row.severity, row.cvss_source)
            for batch in census.rows(uow, [views[0].finding.repository_id])
            for row in batch
        }
        stamp = sa.table(
            "finding",
            sa.column("id"),
            sa.column("current_severity"),
            schema=uow.findings.table.schema,
        )
        query = sa.select(stamp.c.id, stamp.c.current_severity)
        stamped = {UUID(str(i)): s for i, s in uow.connection.execute(query).all()}
    assert counted == shown
    assert shown == {
        views[0].finding.id: ("critical", CvssSource.VENDOR),
        views[1].finding.id: ("medium", CvssSource.NIST),
    }
    assert stamped == {i: severity for i, (severity, _) in shown.items()}


def test_a_vendor_cve_record_is_named_by_its_feeds_publisher(context: Any, ref: UUID) -> None:
    feeds = Feeds(context, "rh-cve")
    record_body = {
        "name": CVE,
        "cvss3": {
            "cvss3_base_score": "9.8",
            "cvss3_scoring_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        },
    }
    feeds.http.answers["https://vendor.test/cve/CVE-2099-0101.json"] = json.dumps(
        record_body
    ).encode()
    _store_advisory(context, CVE)
    (view,) = _views(context, ref, _dependency("O-1", "package.json", "example-other"))
    selected = view.cvss.selected
    assert (selected.source, selected.publisher, selected.product_scope) == (
        CvssSource.VENDOR,
        VENDOR,
        None,
    )


def test_a_vex_document_stating_another_cve_too_is_read_for_the_one_asked(
    context: Any, ref: UUID
) -> None:
    feeds = Feeds(context, "nvd", "vex")
    doc = json.loads(VEX.read_text())
    doc["vulnerabilities"].append({"cve": "CVE-2099-0999", "scores": []})
    feeds.serve(vex=json.dumps(doc).encode())
    _store_advisory(context, CVE)
    (view,) = _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    assert view.cvss.selected.score == Decimal("9.8")


def test_a_vex_document_for_another_cve_scores_nothing_and_says_so(context: Any, ref: UUID) -> None:
    feeds = Feeds(context, "nvd", "vex")
    doc = json.loads(VEX.read_text())
    doc["vulnerabilities"][0]["cve"] = "CVE-2099-0999"
    feeds.serve(vex=json.dumps(doc).encode())
    _store_advisory(context, CVE)
    (view,) = _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    assert view.cvss.selected.source is CvssSource.NIST
    assert {s.source for s in view.cvss.authority_scores} == {CvssSource.NIST}
    built = context.services().exposure.refresh_advisory_cvss()
    assert built.unreadable == (f"vex:{CVE}",)


def test_a_distro_package_takes_its_vendor_score_once_a_filing_states_its_purl(
    context: Any, ref: UUID
) -> None:
    feeds = Feeds(context, "nvd", "vex")
    doc = json.loads(VEX.read_text())
    gadget = doc["product_tree"]["branches"][0]["branches"][2]["product"]
    gadget["product_identification_helper"]["purl"] = "pkg:rpm/example/example-lib?arch=src"
    feeds.serve(vex=json.dumps(doc).encode())
    _store_advisory(context, CVE)
    distro = {"ecosystem": "rpm"}
    (bare,) = _views(context, ref, _dependency("R-1", "Containerfile", "example-lib", **distro))
    assert bare.cvss.selected.source is CvssSource.NIST  # a name alone can't tell distros apart
    (stated,) = _views(
        context,
        ref,
        _dependency(
            "R-1", "Containerfile", "example-lib", purl="pkg:rpm/example/example-lib@1-1", **distro
        ),
    )
    assert stated.finding.id == bare.finding.id
    assert (stated.cvss.selected.source, stated.cvss.selected.score) == (
        CvssSource.VENDOR,
        Decimal("4.4"),
    )


def test_a_malformed_vex_relationship_leaves_the_build_and_its_other_sources(
    context: Any, ref: UUID
) -> None:
    feeds = Feeds(context, "nvd", "vex")
    doc = json.loads(VEX.read_text())
    doc["product_tree"]["relationships"][0]["relates_to_product_reference"] = ""
    feeds.serve(vex=json.dumps(doc).encode())
    _store_advisory(context, CVE)
    (view,) = _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    assert view.cvss.selected.source is CvssSource.NIST
    assert context.services().exposure.refresh_advisory_cvss().unreadable == (f"vex:{CVE}",)


def test_a_refused_vex_document_logs_none_of_its_own_strings(
    context: Any, ref: UUID, caplog: pytest.LogCaptureFixture
) -> None:
    feeds = Feeds(context, "nvd", "vex")
    doc = json.loads(VEX.read_text())
    doc["vulnerabilities"][0]["cve"] = "CVE-2099-0999"
    doc["document"]["tracking"]["id"] = "TRACKING-PLANTED-TEXT"
    feeds.serve(vex=json.dumps(doc).encode())
    _store_advisory(context, CVE)
    _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    with caplog.at_level("WARNING"):
        context.services().exposure.refresh_advisory_cvss()
    assert f"vex:{CVE} unreadable" in caplog.text
    assert "CVE-2099-0999" not in caplog.text and "PLANTED" not in caplog.text


def test_a_withdrawn_vex_document_is_never_carried_forward(context: Any, ref: UUID) -> None:
    from traust_core.v1.errors import ServiceError

    feeds = Feeds(context, "nvd", "vex")
    feeds.serve()
    _store_advisory(context, CVE)
    (view,) = _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    assert view.cvss.selected.source is CvssSource.VENDOR
    feeds.http.answers["https://vex.test/2099/cve-2099-0101.json"] = ServiceError(  # type: ignore[assignment]
        "HTTP 404", status=404
    )
    context.services().exposure.refresh_advisory_documents()
    (gone,) = context.services().findings.list_by_ids([view.finding.id])
    assert gone.cvss.selected.source is CvssSource.NIST  # the vendor's withdrawn score is gone
    feeds.http.answers["https://vex.test/2099/cve-2099-0101.json"] = ServiceError(  # type: ignore[assignment]
        "HTTP 503", status=503
    )
    feeds.serve()
    context.services().exposure.refresh_advisory_documents()
    feeds.http.answers["https://vex.test/2099/cve-2099-0101.json"] = ServiceError(  # type: ignore[assignment]
        "HTTP 503", status=503
    )
    context.services().exposure.refresh_advisory_documents()
    (kept,) = context.services().findings.list_by_ids([view.finding.id])
    assert kept.cvss.selected.source is CvssSource.VENDOR  # an outage keeps the last document


def test_an_older_build_reads_its_vendor_statements_once_the_feed_is_registered() -> None:
    from uuid import uuid4

    from traust_core.v1.services.exposure import AdvisoryCvssCache

    advisory = str(uuid4())
    statement = {
        "source": "red-hat",
        "version": "3.1",
        "vector": NIST_31,
        "score": "5.4",
        "document": "rh-cve:CVE-2099-0101",
        "scored_by": "example",
        "acquired_at": None,
    }
    raw = json.dumps({"scores": {advisory: [statement]}, "unreadable": []}).encode()
    declared: dict[str, CvssPublisher] = {}
    cache, publication = AdvisoryCvssCache(lambda: declared), uuid4()
    before = cache.parse(publication, lambda: raw)
    assert before is not None and before.unreadable == ("rh-cve-documents",)
    declared["rh-cve"] = VENDOR  # the feeds register after the store first opened
    after = cache.parse(publication, lambda: raw)
    assert after is not None and after.unreadable == ()
    (stated,) = after.scores[UUID(advisory)]
    assert (stated.source, stated.publisher) == (CvssSource.VENDOR, VENDOR)
