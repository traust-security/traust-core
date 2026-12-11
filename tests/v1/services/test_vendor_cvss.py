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
    scope = selected.product_scope
    assert (scope.matched, scope.scored_count) == (("EXP-2:example-gadget",), 1)
    assert set(scope.products) == {"EXP-2:example-gadget", "example-gadget", "EXP-2"}
    gadget = Decimal("4.4")
    unmatched = [
        s.product_scope for s in view.cvss.authority_scores if s.product_scope and s.score != gadget
    ]
    # the vendor's other scores are kept, but carry only their count: nothing of theirs matched
    assert [(u.matched, dict(u.products), u.scored_count) for u in unmatched] == [((), {}, 1)] * 2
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


def _distro_vex(context: Any) -> None:
    """The vendor scores its own distribution's `example-lib` (`pkg:rpm/example/...`)."""
    feeds = Feeds(context, "nvd", "vex")
    doc = json.loads(VEX.read_text())
    gadget = doc["product_tree"]["branches"][0]["branches"][2]["product"]
    gadget["product_identification_helper"]["purl"] = "pkg:rpm/example/example-lib?arch=src"
    feeds.serve(vex=json.dumps(doc).encode())
    _store_advisory(context, CVE)


def _distro(label: str, distribution: str | None) -> dict[str, Any]:
    purl = {"purl": f"pkg:rpm/{distribution}/example-lib@1-1"} if distribution else {}
    return _dependency(label, "Containerfile", "example-lib", ecosystem="rpm", **purl)


def test_a_distro_package_takes_its_vendor_score_only_from_a_filing_stating_its_purl(
    context: Any, ref: UUID
) -> None:
    """A name alone can't tell distributions apart: a filing stating no purl follows the normal
    order, and is not the finding a filing stating the vendor's distribution is."""
    _distro_vex(context)
    (bare,) = _views(context, ref, _distro("R-1", None))
    assert bare.cvss.selected.source is CvssSource.NIST
    (stated,) = _views(context, ref, _distro("R-1", "example"))
    assert stated.finding.id != bare.finding.id
    assert (stated.cvss.selected.source, stated.cvss.selected.score) == (
        CvssSource.VENDOR,
        Decimal("4.4"),
    )


def test_another_distributions_image_never_inherits_the_vendors_score(
    context: Any, ref: UUID
) -> None:
    """traust-contracts#214: two images report the advisory's `example-lib`, one from the
    vendor's distribution and one from another's (`pkg:rpm/example-b/...`). They are two
    findings: the vendor's score is selected for its own package only, and the other image's
    package follows the normal order, whichever image files first and in one report too."""
    _distro_vex(context)
    (other,) = _views(context, ref, _distro("R-1", "example-b"))
    (own,) = _views(context, ref, _distro("R-1", "example"))
    assert other.finding.id != own.finding.id
    assert other.cvss.selected.source is CvssSource.NIST
    assert (own.cvss.selected.source, own.cvss.selected.score) == (
        CvssSource.VENDOR,
        Decimal("4.4"),
    )
    for view in (own, other):
        _within_contract(view)
    both = _views(context, ref, _distro("A-1", "example"), _distro("B-1", "example-b"))
    assert {v.finding.id: v.cvss.selected.source for v in both} == {
        own.finding.id: CvssSource.VENDOR,
        other.finding.id: CvssSource.NIST,
    }


V21 = VEX.with_name("csaf-2.1-example-vendor-CVE-2099-0101.json")


def test_a_product_listing_alternative_purls_is_shown_by_the_first_naming_the_package(
    context: Any, ref: UUID
) -> None:
    """Qualifiers aren't matched (D33): a product listing two module streams is the finding's
    package whichever stream its row states, and both the selected statement and the
    authority's own show it by the first purl naming that package."""
    stream = "pkg:rpm/example/example-lib?arch=x86_64&rpmmod=stream:{}"
    feeds = Feeds(context, "nvd", "vex")
    doc = json.loads(V21.read_text())
    lib = doc["product_tree"]["branches"][0]["branches"][3]["product"]
    lib["product_identification_helper"]["purls"] = [stream.format(1), stream.format(2)]
    feeds.serve(vex=json.dumps(doc).encode())
    _store_advisory(context, CVE)
    (view,) = _views(
        context,
        ref,
        _dependency("R-1", "Containerfile", "example-lib", ecosystem="rpm", purl=stream.format(2)),
    )
    _within_contract(view)
    selected = view.cvss.selected
    assert selected.source is CvssSource.VENDOR
    vendors = [s for s in view.cvss.authority_scores if s.product_scope and s.product_scope.matched]
    assert vendors
    for scope in (selected.product_scope, *(s.product_scope for s in vendors)):
        shown = {p.purl for p in scope.products.values() if p.purl}
        assert stream.format(1) in shown and stream.format(2) not in shown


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


def test_a_vex_self_reference_no_parser_reads_marks_it_unreadable_and_keeps_the_rest(
    context: Any, ref: UUID
) -> None:
    """A `self` URL whose authority can't be parsed refuses its document alone: the build is
    still published, the finding scored from NIST."""
    feeds = Feeds(context, "nvd", "vex")
    doc = json.loads(VEX.read_text())
    doc["document"]["references"] = [{"category": "self", "summary": "s", "url": "https://[vex"}]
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


OTHER = "CVE-2099-0102"
OTHER_URL = "https://vex.test/2099/cve-2099-0102.json"
VEX_URL = "https://vex.test/2099/cve-2099-0101.json"


def _other_vex() -> bytes:
    doc = json.loads(VEX.read_text())
    doc["document"]["tracking"]["id"] = OTHER
    doc["vulnerabilities"][0]["cve"] = OTHER
    return json.dumps(doc).encode()


def _answer(feeds: Feeds, url: str, status: int) -> None:
    from traust_core.v1.errors import ServiceError

    feeds.http.answers[url] = ServiceError(f"HTTP {status}", status=status)  # type: ignore[assignment]


def test_a_withdrawn_vex_document_is_never_carried_forward(context: Any, ref: UUID) -> None:
    feeds = Feeds(context, "nvd", "vex")
    feeds.serve()
    feeds.http.answers[OTHER_URL] = _other_vex()
    _store_advisory(context, CVE)
    exposure = context.services().exposure
    (view,) = _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    assert view.cvss.selected.source is CvssSource.VENDOR
    assert exposure.refresh_documents("vex", [CVE, OTHER]).withdrawn == ()
    _answer(feeds, VEX_URL, 404)
    refreshed = exposure.refresh_documents("vex", [CVE, OTHER])
    # the source served the other document, so its 404 is an answer: withdrawn, never failed
    assert (refreshed.withdrawn, refreshed.failed, refreshed.fetched) == ((CVE,), (), (OTHER,))
    exposure.refresh_advisory_cvss()
    (gone,) = context.services().findings.list_by_ids([view.finding.id])
    assert gone.cvss.selected.source is CvssSource.NIST  # the vendor's withdrawn score is gone


@pytest.mark.parametrize("other", [404, 503])
def test_a_source_that_serves_no_document_withdraws_none(
    context: Any, ref: UUID, other: int
) -> None:
    """Every answer a 404 (a moved URL template), or a 404 beside an outage: the source served
    nothing, so the last manifest stands and the vendor's scores with it."""
    from traust_core.v1.errors import ServiceError

    feeds = Feeds(context, "nvd", "vex")
    feeds.serve()
    feeds.http.answers[OTHER_URL] = _other_vex()
    _store_advisory(context, CVE)
    exposure = context.services().exposure
    (view,) = _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    exposure.refresh_documents("vex", [CVE, OTHER])
    before = exposure.document_manifest("vex")
    _answer(feeds, VEX_URL, 404)
    _answer(feeds, OTHER_URL, other)
    with pytest.raises(ServiceError, match="no document fetched"):
        exposure.refresh_documents("vex", [CVE, OTHER])
    assert exposure.document_manifest("vex") == before
    exposure.refresh_advisory_cvss()
    (kept,) = context.services().findings.list_by_ids([view.finding.id])
    assert kept.cvss.selected.source is CvssSource.VENDOR


def test_an_outage_keeps_the_last_vex_document(context: Any, ref: UUID) -> None:
    feeds = Feeds(context, "nvd", "vex")
    feeds.serve()
    _store_advisory(context, CVE)
    (view,) = _views(context, ref, _dependency("W-1", "package.json", "example-widget"))
    _answer(feeds, VEX_URL, 503)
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


def _wide_vex(count: int) -> bytes:
    """One score for `count` products, the gadget among them: a widely shipped package."""
    doc = json.loads(VEX.read_text())
    tree = doc["product_tree"]
    tree["full_product_names"] = [
        {
            "name": f"example-part-{n}",
            "product_id": f"part-{n}",
            "product_identification_helper": {"purl": f"pkg:npm/example-part-{n}"},
        }
        for n in range(count)
    ]
    tree["relationships"] += [
        {
            "category": "default_component_of",
            "full_product_name": {"name": "a part of Example Platform 2", "product_id": f"P:{n}"},
            "product_reference": f"part-{n}",
            "relates_to_product_reference": "EXP-2",
        }
        for n in range(count)
    ]
    gadget = doc["vulnerabilities"][0]["scores"][2]
    gadget["products"] += [f"P:{n}" for n in range(count)]
    return json.dumps(doc).encode()


def test_a_finding_page_carries_only_what_matched_of_a_wide_vendor_scope(
    context: Any, ref: UUID
) -> None:
    """A page of findings sharing one score of thousands of products stays the size of what
    each matched: the whole scope stays in the stored build."""
    feeds = Feeds(context, "nvd", "vex")
    feeds.serve(vex=_wide_vex(3000))
    _store_advisory(context, CVE)
    views = _views(
        context,
        ref,
        *(
            _dependency(
                f"G-{n}", f"app-{n}/package.json", "example-gadget", purl="pkg:npm/example-gadget"
            )
            for n in range(5)
        ),
    )
    for view in views:
        _within_contract(view)
        scope = view.cvss.selected.product_scope
        assert (scope.matched, scope.scored_count) == (("EXP-2:example-gadget",), 3001)
    page = json.dumps([v.model_dump(mode="json") for v in views])
    assert len(page) < 40_000  # the 3,001-product scope, once per finding, is over a megabyte


THIRD = "CVE-2099-0103"
THIRD_URL = "https://vex.test/2099/cve-2099-0103.json"


def _held_vex(context: Any) -> tuple[Feeds, Any]:
    feeds = Feeds(context, "nvd", "vex")
    feeds.serve()
    feeds.http.answers[OTHER_URL] = _other_vex()
    exposure = context.services().exposure
    exposure.refresh_documents("vex", [CVE, OTHER])
    return feeds, exposure


def test_a_404_for_a_document_never_held_is_a_failure_not_a_withdrawal(context: Any) -> None:
    feeds, exposure = _held_vex(context)
    _answer(feeds, VEX_URL, 404)
    _answer(feeds, THIRD_URL, 404)
    refreshed = exposure.refresh_documents("vex", [CVE, OTHER, THIRD])
    assert refreshed.withdrawn == (CVE,)
    assert [f.identifier for f in refreshed.failed] == [THIRD]


def test_a_reply_for_another_record_never_corroborates_a_withdrawal(context: Any) -> None:
    """The only document served answers for another CVE: no served document states its own
    record, so the held one's 404 may be a fault, and it is kept."""
    feeds, exposure = _held_vex(context)
    _answer(feeds, VEX_URL, 404)
    feeds.http.answers[OTHER_URL] = VEX.read_bytes()  # CVE-2099-0101's document, for 0102
    refreshed = exposure.refresh_documents("vex", [CVE, OTHER])
    assert refreshed.withdrawn == ()
    assert CVE in refreshed.carried and CVE in {f.identifier for f in refreshed.failed}
    assert CVE in exposure.document_manifest("vex").documents


def test_a_reply_the_build_cant_read_never_corroborates_a_withdrawal(context: Any) -> None:
    """The only document served names its own CVE but its product tree is malformed, so the
    build would refuse it: the held document's 404 may be a fault, and it is kept."""
    feeds, exposure = _held_vex(context)
    _answer(feeds, VEX_URL, 404)
    doc = json.loads(_other_vex())
    doc["product_tree"]["relationships"][0]["relates_to_product_reference"] = ""
    feeds.http.answers[OTHER_URL] = json.dumps(doc).encode()
    refreshed = exposure.refresh_documents("vex", [CVE, OTHER])
    assert refreshed.withdrawn == ()
    assert CVE in refreshed.carried and CVE in exposure.document_manifest("vex").documents


def test_a_refresh_with_nothing_withdrawn_reads_no_served_document(
    context: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Served documents are read for their scores only to corroborate a withdrawal: a refresh
    where every held document came back reads none (the build reads them once, later)."""
    from traust_core.v1.services.exposure import ExposureService

    _feeds, exposure = _held_vex(context)
    read: list[str] = []
    real = ExposureService._document_scores

    def counted(self: Any, source: str, identifier: str, entry: Any) -> Any:
        read.append(identifier)
        return real(self, source, identifier, entry)

    monkeypatch.setattr(ExposureService, "_document_scores", counted)
    refreshed = exposure.refresh_documents("vex", [CVE, OTHER])
    assert refreshed.failed == () and refreshed.withdrawn == ()
    assert read == []


def test_a_snapshot_says_what_it_did_as_an_outcome(
    context: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.services.exposure import ExposureService, SnapshotOutcome

    said: list[object] = []
    real = ExposureService._snapshot

    def kept(self: Any, *args: Any) -> Any:
        said.append(outcome := real(self, *args))
        return outcome

    monkeypatch.setattr(ExposureService, "_snapshot", kept)
    _held_vex(context)
    assert said and all(isinstance(outcome, SnapshotOutcome) for outcome in said)


@pytest.mark.parametrize("snapshot", ["recorded", "repeated", "superseded", "raises"])
def test_a_withdrawal_is_announced_only_once_its_manifest_is_recorded(
    context: Any, snapshot: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from traust_core.v1.errors import ServiceError
    from traust_core.v1.services.exposure import ExposureService, SnapshotOutcome

    feeds, exposure = _held_vex(context)
    _answer(feeds, VEX_URL, 404)
    if snapshot != "recorded":

        def stand_in(*_: object) -> SnapshotOutcome:
            if snapshot == "raises":
                raise ServiceError("the store failed")
            return SnapshotOutcome(snapshot)

        monkeypatch.setattr(ExposureService, "_snapshot", stand_in)
    caplog.set_level(logging.INFO, logger="traust_core.v1.services.exposure")
    if snapshot == "raises":
        with pytest.raises(ServiceError):
            exposure.refresh_documents("vex", [CVE, OTHER])
    else:
        refreshed = exposure.refresh_documents("vex", [CVE, OTHER])
        assert refreshed.withdrawn == (() if snapshot == "superseded" else (CVE,))
    announced = [r for r in caplog.records if "withdrawn" in r.getMessage()]
    assert len(announced) == (1 if snapshot == "recorded" else 0)


def test_a_container_row_reselects_from_the_build_its_views_were_read_at(
    context: Any, ref: UUID, feeds: Feeds, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rebuild between the container view's findings read and its per-image re-selection
    never mixes builds: the row's score is the one its view was read with."""
    from datetime import UTC, datetime
    from uuid import uuid4

    from traust_core.v1.models.artifacts import SecurityAuditArtifact
    from traust_core.v1.models.common import Provenance
    from traust_core.v1.models.insight import ContainerFindings, ViewFilter, ViewName
    from traust_core.v1.models.vocabulary import SourceType
    from traust_core.v1.services.findings.service import FindingService

    image = "registry.example:5000/apps/widget@sha256:aaa"
    body = json.loads(report(_dependency("O-1", "package.json", "example-other")).payload)
    body["metadata"] = body["metadata"] | {"repository": image, "scope": image}
    services = context.services()
    container = services.assessment.record(
        SecurityAuditArtifact.from_document(body),
        ref,
        AssessmentKind.CONTAINER,
        "skill:secure-container-audit",
        "test",
        Provenance(
            run_id=uuid4(),
            source=SourceType.INTERACTIVE,
            occurred_at=datetime(2099, 1, 2, tzinfo=UTC),
        ),
    )
    services.exposure.refresh_advisory_documents()
    read = FindingService.all

    def then_rebuilt(self: FindingService, filter: Any) -> Any:
        views = read(self, filter)
        feeds.http.answers["https://nvd.test/cves?cveId=CVE-2099-0101"] = _nvd(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8
        )
        services.exposure.refresh_advisory_documents()
        return views

    monkeypatch.setattr(FindingService, "all", then_rebuilt)
    scope = ViewFilter(assessment_id=container.id, report_stem="widget-container-audit")
    model = services.insight.build(ViewName.CONTAINER_FINDINGS, scope)
    assert isinstance(model, ContainerFindings)
    (row,) = model.findings
    assert (row.view.cvss.selected.source, row.view.cvss.selected.score) == (
        CvssSource.NIST,
        Decimal("5.4"),
    )
    assert row.view.effective_severity == "medium"


def _claimed_legacy(context: Any, ref: UUID) -> tuple[Any, Any, Any]:
    """A finding filed before Core recorded a finding's package (keyed with no distribution),
    then claimed by the vendor's distribution: the first report, the legacy finding as filed,
    and the claiming filing's view (owner decision 2026-12-09, Qodo 76a04b0d)."""
    _distro_vex(context)
    first = record(context, report(_distro("R-1", None)), ref, AssessmentKind.CONTAINER)
    with SqlTraustUnitOfWork(context.database) as uow:  # as 0011 leaves an existing row
        [occurrence] = uow.occurrences.list_for_assessment(first.id)
        legacy = uow.findings.get(occurrence.finding_id)
        table = uow.findings.table
        uow.connection.execute(
            table.update().where(table.c.id == legacy.id).values(package_id=None)
        )
        uow.commit()
    (claimed,) = _views(context, ref, _distro("C-1", "example"))
    return first, legacy, claimed


def _moved(context: Any, legacy: Any) -> Any:
    with SqlTraustUnitOfWork(context.database) as uow:
        return uow.findings.get(legacy.id)


def test_a_distribution_claiming_a_legacy_finding_re_keys_it_with_the_move_recorded(
    context: Any, ref: UUID
) -> None:
    """The claim moves the finding to its distribution's exposure key, recorded on Core's own
    `baseline_rewrite` (from and to); it keeps its id and takes the vendor's score."""
    from traust_core.v1.models.findings import REBASELINER

    _, legacy, claimed = _claimed_legacy(context, ref)
    assert claimed.finding.id == legacy.id
    assert (claimed.cvss.selected.source, claimed.cvss.selected.score) == (
        CvssSource.VENDOR,
        Decimal("4.4"),
    )
    moved = _moved(context, legacy)
    with SqlTraustUnitOfWork(context.database) as uow:
        [move] = [d for d in uow.decisions.list_for_finding(legacy.id) if d.from_fingerprint]
    assert moved.fingerprint != legacy.fingerprint and moved.distribution == "example"
    assert (move.actor, move.reason) == (REBASELINER, "baseline_rewrite")
    assert (move.from_fingerprint, move.to_fingerprint) == (legacy.fingerprint, moved.fingerprint)


def test_a_filing_stating_no_package_url_after_the_claim_is_its_own_finding(
    context: Any, ref: UUID
) -> None:
    """After the claim, a filing with no package URL is not the claimed finding (D33: one with
    a package URL and one without are two findings): it has no distribution and no vendor
    score."""
    _, legacy, _ = _claimed_legacy(context, ref)
    later = _distro("R-1", None) | {"title": f"{CVE} in example-lib, re-audited"}
    (bare,) = _views(context, ref, later)
    assert bare.finding.id != legacy.id
    assert bare.cvss.selected.source is CvssSource.NIST
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.findings.get(bare.finding.id).distribution is None


def test_the_first_reports_row_binds_the_re_keyed_finding_through_its_from(
    context: Any, ref: UUID
) -> None:
    """The first report's row (no package URL) still binds the finding it was filed as, now
    under its distribution's key, through the move's recorded `from`."""
    first, legacy, _ = _claimed_legacy(context, ref)
    assert _moved(context, legacy).fingerprint != legacy.fingerprint  # it did move
    services = context.services()
    rows = services.findings.intake.row_findings(
        first, services.assessment.report(first.id), advisories=services.findings._advisories
    )
    assert rows == [legacy.id]


def test_one_report_claiming_a_legacy_finding_and_filing_a_bare_row_binds_each(
    context: Any, ref: UUID
) -> None:
    """One report claims the legacy finding for the vendor's distribution and files a row with
    no package URL, now its own finding under the identity the claimed one left: each row binds
    its own finding (the current owner of an identity before what a move left there)."""
    first, legacy, _ = _claimed_legacy(context, ref)
    both = record(
        context,
        report(
            _distro("C-2", "example") | {"title": "claimed again"},
            _distro("B-2", None) | {"title": "no package URL"},
        ),
        ref,
        AssessmentKind.CONTAINER,
    )
    services = context.services()
    claimed, bare = services.findings.intake.row_findings(
        both, services.assessment.report(both.id), advisories=services.findings._advisories
    )
    assert claimed == legacy.id and bare is not None and bare != legacy.id
    first_rows = services.findings.intake.row_findings(
        first, services.assessment.report(first.id), advisories=services.findings._advisories
    )
    assert first_rows == [legacy.id]
