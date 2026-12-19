"""CVSS from every advisory source, ranked: NIST > GHSA > CNA > ADP > vendor > scanner."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import JsonValue
from pydantic import ValidationError as PydanticValidationError
from referencing import Registry, Resource

from traust_core.v1 import contracts
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.cvss import (
    AdvisoryCvss,
    CvssMatchedScope,
    CvssProduct,
    CvssProductScope,
    CvssPublisher,
    CvssScore,
    CvssSource,
    CvssStatement,
    FindingPackage,
    SelectedCvss,
    VexProductStatus,
    VexStatus,
    csaf_scores,
    csaf_statuses,
    cve_list_scores,
    cvss_base_score,
    cvss_computed_score,
    distinct,
    nvd_scores,
    nvd_v2_quotes,
    osv_scores,
    record_ids,
    rh_cve_scores,
    score_of,
)
from traust_core.v1.services.exposure import stored_build
from traust_core.v1.services.findings.cvss import covers, effective

FIXTURES = Path(__file__).parents[2] / "fixtures" / "dependencies" / "cvss"
V31 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 8.1
V31_CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
V30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"  # 9.1
V40 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
# the publisher a vendor's feed declares (`feeds.yaml` `publisher`)
VENDOR = CvssPublisher(name="Example Vendor PSIRT", namespace="https://vendor.example")
# the vendor fixtures' statements, each scored by the calculator
CRIT_SCORE = cvss_computed_score(V31_CRIT)
LOCAL_SCORE = cvss_computed_score("CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N")
GADGET_SCORE = cvss_computed_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")
LIB_SCORE = cvss_computed_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
IMAGE_SCORE = cvss_computed_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
V40_SCORE = cvss_computed_score(V40)


def _raw(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _doc(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text())


def parse_nvd(doc: Any) -> tuple[CvssScore, ...]:
    return nvd_scores(json.dumps(doc).encode())


def parse_osv(doc: Any) -> tuple[CvssScore, ...]:
    return osv_scores(json.dumps(doc).encode())


# a fictional vendor, as its feed declares it (`feeds.yaml` `publisher`)
VENDOR = CvssPublisher(name="Example Vendor PSIRT", namespace="https://vendor.example")
EXAMPLE_VEX = "csaf-example-vendor-CVE-2099-0101.json"


def parse_rh_cve(doc: Any) -> tuple[CvssScore, ...]:
    return rh_cve_scores(json.dumps(doc).encode(), publisher=VENDOR)


def parse_cve_list(doc: Any) -> tuple[CvssScore, ...]:
    return cve_list_scores(json.dumps(doc).encode())


def parse_csaf(doc: Any, cve_id: str) -> tuple[CvssScore, ...]:
    return csaf_scores(json.dumps(doc).encode(), cve_id)


def _by(scores: tuple[CvssScore, ...]) -> set[tuple[str, str, Decimal | None]]:
    return {(s.source.value, s.version, s.score) for s in scores}


# ---- the public documents -----------------------------------------------------------------


def test_the_dashboard_case_takes_the_cnas_31_score_with_its_40_alongside() -> None:
    # CVE-2026-9277: NVD Deferred (no NIST score); the CNA scored 3.1 8.1 and 4.0 9.2
    scores = parse_nvd(_doc("nvd-CVE-2026-9277.json"))
    assert _by(scores) == {
        ("cna", "3.1", Decimal("8.1")),
        ("cna", "4.0", Decimal("9.2")),
        ("adp", "3.1", Decimal("8.1")),  # another source's Secondary metric
    }
    result = effective(scores)
    assert (result.source, result.score) == (CvssSource.CNA, Decimal("8.1"))
    assert result.v4 is not None and result.v4.score == Decimal("9.2")


def test_nist_wins_when_nvd_has_analysed_the_cve() -> None:
    scores = parse_nvd(_doc("nvd-CVE-2021-44228.json"))
    assert _by(scores) == {("nist", "3.1", Decimal("10.0")), ("adp", "3.1", Decimal("10.0"))}
    assert all(s.version != "2.0" for s in scores)  # CVSS 2 is never read
    assert effective(scores).source is CvssSource.NIST


def test_a_github_reviewed_advisory_is_ghsa_and_its_temporal_metrics_dont_change_the_base() -> None:
    (score,) = parse_osv(_doc("osv-GHSA-jfh8-c2jp-5v3q.json"))
    assert (score.source, score.version, score.score) == (CvssSource.GHSA, "3.1", Decimal("10.0"))
    assert score.vector.endswith("/E:H") and score.document == "osv:GHSA-jfh8-c2jp-5v3q"


def test_the_cve_list_record_names_the_cna_and_each_adp() -> None:
    scores = cve_list_scores(_raw("cve-list-CVE-2026-9277.json"))
    assert {(s.source.value, s.version, s.score, s.scored_by) for s in scores} == {
        ("cna", "3.1", Decimal("8.1"), "harborist"),
        ("cna", "4.0", Decimal("9.2"), "harborist"),
        ("adp", "3.1", Decimal("8.1"), "redhat-SADP"),
    }
    assert {s.document for s in scores} == {"cve-list:CVE-2026-9277"}
    result = effective(scores)
    assert (result.source, result.score) == (CvssSource.CNA, Decimal("8.1"))
    assert result.v4 is not None and result.v4.score == Decimal("9.2")


def test_osvs_copy_of_a_cve_record_ranks_nowhere() -> None:
    # it dropped the CNA's 3.1 score (8.1) and kept only 4.0; the CVE List record is the source
    assert parse_osv(_doc("osv-CVE-2026-9277.json")) == ()


def _cve_list(state: str = "PUBLISHED", provider: Any = None, **cvss: Any) -> dict[str, Any]:
    if provider is not None:
        return {
            "cveMetadata": {"cveId": "CVE-2099-0001", "state": state},
            "containers": {"cna": {"providerMetadata": provider, "metrics": [cvss]}},
        }
    return {
        "cveMetadata": {"cveId": "CVE-2099-0001", "state": state},
        "containers": {
            "cna": {
                "providerMetadata": {"orgId": "org-1", "shortName": "cna-1"},
                "metrics": [cvss],
            },
            "adp": [{"providerMetadata": {"orgId": "adp-org"}, "metrics": [cvss]}],
        },
    }


def test_a_record_that_isnt_published_states_nothing() -> None:
    cvss = {"cvssV3_1": {"version": "3.1", "vectorString": V31, "baseScore": 8.1}}
    assert parse_cve_list(_cve_list("REJECTED", **cvss)) == ()
    # cve.org serves a reserved id with no containers at all: nothing to state, never an error
    reserved = {"cveMetadata": {"cveId": "CVE-2099-0001", "state": "RESERVED"}}
    assert parse_cve_list(reserved) == ()
    rejected = {"cveMetadata": {"cveId": "CVE-2099-0001", "state": "REJECTED"}}
    assert parse_cve_list(rejected) == ()
    # an unpublished record's containers are never read, so their shape can't fail the refresh
    odd = {**rejected, "containers": {"cna": {"rejectedReasons": [{"lang": "en", "value": "x"}]}}}
    assert parse_cve_list(odd) == ()


def test_an_adp_without_a_short_name_is_named_by_its_org_id() -> None:
    cvss = {"cvssV3_1": {"version": "3.1", "vectorString": V31, "baseScore": 8.1}}
    adp = [s for s in parse_cve_list(_cve_list(**cvss)) if s.source is CvssSource.ADP]
    assert [s.scored_by for s in adp] == ["adp-org"]


def test_a_cve_list_block_and_its_version_must_agree() -> None:
    mismatched = {"cvssV3_1": {"version": "3.0", "vectorString": V30, "baseScore": 9.1}}
    assert parse_cve_list(_cve_list(**mismatched)) == ()
    # the parser's own block check refuses it (score_of's version check has its own case above):
    # the block says 3.1 and so does the vector, but the CVSS object states 3.0
    stated_wrong = {"cvssV3_1": {"version": "3.0", "vectorString": V31, "baseScore": 8.1}}
    assert parse_cve_list(_cve_list(**stated_wrong)) == ()


def test_a_vendor_cve_record_is_the_vendor_source_named_by_its_feeds_publisher() -> None:
    (score,) = parse_rh_cve(_doc("rhcve-CVE-2021-44228.json"))
    assert (score.source, score.version, score.score) == (CvssSource.VENDOR, "3.1", CRIT_SCORE)
    assert (score.publisher, score.scored_by, score.product_scope) == (VENDOR, VENDOR.name, None)


def test_a_vendor_cve_record_whose_feed_declares_no_publisher_is_refused() -> None:
    raw = _raw("rhcve-CVE-2021-44228.json")
    with pytest.raises(ValidationError, match="declares no publisher"):
        rh_cve_scores(raw)
    assert rh_cve_scores(json.dumps({"name": "CVE-2099-1"}).encode()) == ()  # nothing to name


def test_a_vex_documents_scores_keep_their_publisher_and_products() -> None:
    scores = csaf_scores(_raw(EXAMPLE_VEX), "CVE-2099-0101")
    by_score = {s.score: s for s in scores}
    assert set(by_score) == {CRIT_SCORE, LOCAL_SCORE, GADGET_SCORE}
    publisher = CvssPublisher(name="Example Vendor PSIRT", namespace="https://vendor.example")
    assert {(s.source, s.publisher, s.document) for s in scores} == {
        (CvssSource.VENDOR, publisher, "csaf:CVE-2099-0101")
    }
    scope = by_score[CRIT_SCORE].product_scope
    assert scope is not None and scope.scored == ("EXP-1:example-widget",)
    # the scored relationship, and both of its ends with their identifiers
    assert scope.products["example-widget"].purl == "pkg:npm/example-widget"
    assert scope.products["EXP-1"].cpe == "cpe:/o:example:platform:1"
    link = scope.products["EXP-1:example-widget"].relationship
    assert link is not None
    assert (link.category, link.product_reference, link.relates_to_product_reference) == (
        "default_component_of",
        "example-widget",
        "EXP-1",
    )
    assert set(scope.products) == {"EXP-1:example-widget", "example-widget", "EXP-1"}
    assert csaf_scores(_raw(EXAMPLE_VEX), "CVE-2099-0001") == ()


def test_a_vex_documents_two_scores_of_one_vector_for_two_products_are_both_kept() -> None:
    doc = _doc(EXAMPLE_VEX)
    first, second = doc["vulnerabilities"][0]["scores"][:2]
    second["cvss_v3"] = first["cvss_v3"]
    scores = parse_csaf(doc, "CVE-2099-0101")
    assert len([s for s in scores if s.score == CRIT_SCORE]) == 2  # one per product scope


@pytest.mark.parametrize(
    ("edit", "match"),
    [
        (lambda d: d["document"].pop("publisher"), "names no publisher"),
        (lambda d: d["document"]["publisher"].update(namespace="vendor"), "publisher is malformed"),
        (
            lambda d: d["vulnerabilities"][0]["scores"][0].update(products=["EXP-9:missing"]),
            "isn't in its product tree",
        ),
        (
            lambda d: d["product_tree"]["relationships"][0].update(
                product_reference="EXP-1:example-widget"
            ),
            "reaches itself",
        ),
        (
            lambda d: d["product_tree"]["branches"][0]["branches"][1]["product"][
                "product_identification_helper"
            ].update(purl="pkg:npm/example widget"),
            "cvss_purl is malformed",
        ),
        (
            lambda d: d["product_tree"]["branches"][0]["branches"][0]["branches"][0]["product"][
                "product_identification_helper"
            ].update(cpe="cpe:not a cpe"),
            "cvss_cpe is malformed",
        ),
    ],
)
def test_a_vex_document_csaf_would_refuse_scores_nothing(edit: Any, match: str) -> None:
    doc = _doc(EXAMPLE_VEX)
    edit(doc)
    with pytest.raises(ValidationError, match=match):
        parse_csaf(doc, "CVE-2099-0101")


@pytest.mark.parametrize("reverse", [False, True])
def test_a_product_defined_twice_keeps_what_its_definitions_agree_on(reverse: bool) -> None:
    """CSAF forbids it, but vendor documents define one id twice (a module build per stream):
    the common identity stands, whatever the definitions' order."""
    doc = _doc(EXAMPLE_VEX)
    twins = [
        {
            "product_id": "example-widget",
            "name": "example-widget, one stream",
            "product_identification_helper": {
                "purl": f"pkg:npm/example-widget@1.0.0?arch=src&stream={stream}"
            },
        }
        for stream in ("1", "2")
    ]
    doc["product_tree"]["full_product_names"] = list(reversed(twins)) if reverse else twins
    widget = doc["product_tree"]["branches"][0]["branches"][1]["product"]
    widget["product_identification_helper"]["purl"] = "pkg:npm/example-widget@1.0.0?arch=src"
    scope = next(s.product_scope for s in parse_csaf(doc, "CVE-2099-0101") if s.score == CRIT_SCORE)
    assert scope is not None
    assert scope.products["example-widget"].purl == "pkg:npm/example-widget@1.0.0?arch=src"


def test_definitions_naming_two_packages_under_one_id_name_neither() -> None:
    doc = _doc(EXAMPLE_VEX)
    doc["product_tree"]["full_product_names"] = [
        {"product_id": "example-widget", "product_identification_helper": {"purl": "pkg:npm/x"}}
    ]
    scope = next(s.product_scope for s in parse_csaf(doc, "CVE-2099-0101") if s.score == CRIT_SCORE)
    assert scope is not None and scope.products["example-widget"].purl is None


def test_a_publisher_namespace_is_an_absolute_uri_as_the_contract_has_it() -> None:
    assert CvssPublisher(name="x", namespace="urn:example:vendor").namespace
    for bad in ("https://vendor.example/%zz", "vendor.example", "https://bad host"):
        with pytest.raises(ValueError, match="absolute URI"):
            CvssPublisher(name="x", namespace=bad)
    doc = _doc(EXAMPLE_VEX)
    doc["document"]["publisher"]["namespace"] = "https://vendor.example/%zz"
    with pytest.raises(ValidationError, match="publisher is malformed"):
        parse_csaf(doc, "CVE-2099-0101")


def test_two_vendors_or_two_product_sets_are_two_statements() -> None:
    (vex,) = [s for s in csaf_scores(_raw(EXAMPLE_VEX), "CVE-2099-0101") if s.score == GADGET_SCORE]
    other = CvssPublisher(name=vex.publisher.name, namespace="urn:example:another")  # type: ignore[union-attr]
    assert len(distinct([vex, vex.model_copy(update={"publisher": other})])) == 2
    scope = vex.product_scope
    assert scope is not None
    moved = {
        k: v.model_copy(update={"purl": "pkg:npm/elsewhere"}) for k, v in scope.products.items()
    }
    elsewhere = scope.model_copy(update={"products": moved})
    assert len(distinct([vex, vex.model_copy(update={"product_scope": elsewhere})])) == 2
    assert len(distinct([vex, vex])) == 1


def test_naming_a_csaf_documents_cves_never_reads_its_product_tree() -> None:
    doc = _doc(EXAMPLE_VEX)
    doc["product_tree"] = {"relationships": [{"category": "not-a-category"}]}
    assert record_ids("csaf", json.dumps(doc).encode()) == ("CVE-2099-0101",)
    with pytest.raises(ValidationError):
        parse_csaf(doc, "CVE-2099-0101")


def test_an_identifier_outside_the_scored_products_is_never_checked() -> None:
    doc = _doc(EXAMPLE_VEX)
    doc["product_tree"]["full_product_names"] = [
        {"product_id": "EXP-9", "product_identification_helper": {"cpe": "cpe:not a cpe"}}
    ]
    assert len(parse_csaf(doc, "CVE-2099-0101")) == 3


@pytest.mark.parametrize("products", [None, []])
def test_a_vex_score_listing_no_products_is_refused_never_cve_wide(products: Any) -> None:
    """CSAF requires a score's products: one without them would reach every package."""
    doc = _doc(EXAMPLE_VEX)
    score = doc["vulnerabilities"][0]["scores"][0]
    if products is None:
        score.pop("products")
    else:
        score["products"] = products
    with pytest.raises(ValidationError, match="lists no product"):
        parse_csaf(doc, "CVE-2099-0101")


@pytest.mark.parametrize("end", ["product_reference", "relates_to_product_reference"])
def test_an_empty_relationship_end_is_a_malformed_document(end: str) -> None:
    doc = _doc(EXAMPLE_VEX)
    doc["product_tree"]["relationships"][0][end] = ""
    with pytest.raises(ValidationError, match=r"^not a CSAF VEX document"):
        parse_csaf(doc, "CVE-2099-0101")


def test_a_shared_product_is_resolved_and_checked_once() -> None:
    """A converging tree (each layer's two products both made of the next) has 2^depth paths
    but depth*2 products: the walk is linear in the products."""
    depth = 24
    tree: dict[str, Any] = {"relationships": []}
    leaves = [{"product_id": "leaf", "product_identification_helper": {"purl": "pkg:npm/x"}}]
    tree["full_product_names"] = leaves
    below = "leaf"
    for level in range(depth):
        for side in ("a", "b"):
            tree["relationships"].append(
                {
                    "category": "default_component_of",
                    "product_reference": below,
                    "relates_to_product_reference": below,
                    "full_product_name": {"product_id": f"{side}{level}", "name": "layer"},
                }
            )
        below = f"a{level}"
    tree["relationships"] += [
        {
            "category": "default_component_of",
            "product_reference": f"a{level}",
            "relates_to_product_reference": f"b{level}",
            "full_product_name": {"product_id": f"top{level}", "name": "top"},
        }
        for level in range(depth)
    ]
    doc = _doc(EXAMPLE_VEX)
    doc["product_tree"] = tree
    doc["vulnerabilities"][0]["scores"] = [
        {**doc["vulnerabilities"][0]["scores"][0], "products": [f"top{depth - 1}"]}
    ]
    from unittest import mock

    from traust_core.v1 import contracts

    with mock.patch.object(contracts, "is_view_value", wraps=contracts.is_view_value) as checked:
        (score,) = parse_csaf(doc, "CVE-2099-0101")
    assert score.product_scope is not None
    assert "leaf" in score.product_scope.products
    identifiers = [c for c in checked.call_args_list if c.args[1] in ("cvss_purl", "cvss_cpe")]
    assert len(identifiers) == 1  # the one purl, once, however many paths reach it


def test_a_csaf_21_documents_metrics_are_read_3x_and_40() -> None:
    doc = _doc(EXAMPLE_VEX)
    vulnerability = doc["vulnerabilities"][0]
    v31, products = vulnerability["scores"][0]["cvss_v3"], vulnerability["scores"][0]["products"]
    v40 = {"version": "4.0", "vectorString": V40}
    vulnerability.pop("scores")
    vulnerability["metrics"] = [{"content": {"cvss_v3": v31, "cvss_v4": v40}, "products": products}]
    scores = parse_csaf(doc, "CVE-2099-0101")
    assert {(s.version, s.score) for s in scores} == {
        ("3.1", CRIT_SCORE),
        ("4.0", score_of(CvssSource.CNA, V40, document="x").score),  # type: ignore[union-attr]
    }
    assert {s.product_scope.scored for s in scores if s.product_scope} == {tuple(products)}


def test_a_refusal_names_the_cve_asked_never_the_documents_own_strings() -> None:
    doc = _doc(EXAMPLE_VEX)
    doc["document"]["tracking"]["id"] = "TRACKING-" + "x" * 500
    doc["vulnerabilities"][0]["scores"][0]["products"] = ["UNDEFINED-" + "y" * 500]
    with pytest.raises(ValidationError) as refused:
        parse_csaf(doc, "CVE-2099-0101")
    assert str(refused.value) == "csaf:CVE-2099-0101: a scored product isn't in its product tree"


def test_a_csaf_document_names_every_cve_it_states() -> None:
    doc = _doc(EXAMPLE_VEX)
    doc["vulnerabilities"].append({"cve": "CVE-2099-0102"})
    assert record_ids("csaf", json.dumps(doc).encode()) == ("CVE-2099-0101", "CVE-2099-0102")


def test_only_a_vendor_names_a_publisher_and_only_a_vendor_is_scoped() -> None:
    with pytest.raises(ValueError, match="names its publisher"):
        score_of(CvssSource.VENDOR, V31, document="test")
    with pytest.raises(ValueError, match="names its publisher"):
        score_of(CvssSource.NIST, V31, document="test", publisher=VENDOR)
    vex = csaf_scores(_raw(EXAMPLE_VEX), "CVE-2099-0101")[0]
    with pytest.raises(ValueError, match="scoped to products"):
        CvssScore.model_validate({**vex.model_dump(), "source": "adp", "publisher": None})


def test_a_product_scope_names_every_product_it_references() -> None:
    with pytest.raises(ValueError, match="doesn't define"):
        CvssProductScope.model_validate({"scored": ["EXP-1:example-widget"], "products": {}})
    with pytest.raises(ValueError, match="each scored product once"):
        CvssProductScope.model_validate({"scored": ["a", "a"], "products": {"a": {}}})


def test_a_vendor_document_whose_feed_declares_no_publisher_is_refused() -> None:
    # a CVE-wide record needs its feed's publisher; a CSAF document names its own
    with pytest.raises(ValidationError, match="declares no publisher"):
        rh_cve_scores(_raw("rhcve-CVE-2021-44228.json"))


def test_only_a_vendors_statement_names_a_publisher() -> None:
    with pytest.raises(PydanticValidationError):
        CvssScore(source=CvssSource.VENDOR, version="3.1", vector=V31, score=None, document="x")
    with pytest.raises(PydanticValidationError):
        score_of(CvssSource.NIST, V31, document="nvd:CVE-2099-1", publisher=VENDOR)
    with pytest.raises(PydanticValidationError):
        CvssPublisher(name="Example Vendor PSIRT", namespace="vendor.example")  # not absolute


def _legacy_build(advisory: str) -> bytes:
    """An advisory CVSS build stored before traust-contracts#214, its vendor named `red-hat`."""
    vendor = {
        "source": "red-hat",
        "version": "3.1",
        "vector": V31_CRIT,
        "score": "9.8",
        "document": "rh-cve:CVE-2021-44228",
        "scored_by": "redhat",
        "acquired_at": None,
    }
    nist = vendor | {"source": "nist", "document": "nvd:CVE-2021-44228", "scored_by": "nvd"}
    return json.dumps({"scores": {advisory: [nist, vendor]}, "unreadable": []}).encode()


def test_a_stored_red_hat_build_reads_its_vendor_statements_as_vendor_with_the_publisher() -> None:
    advisory = "00000000-0000-4000-8000-000000000001"
    build = stored_build(_legacy_build(advisory), {"rh-cve": VENDOR})
    (nist, vendor) = next(iter(build.scores.values()))
    assert nist.source is CvssSource.NIST and nist.publisher is None
    assert (vendor.source, vendor.publisher, vendor.score) == (
        CvssSource.VENDOR,
        VENDOR,
        Decimal("9.8"),
    )
    assert build.unreadable == ()


def test_a_stored_red_hat_statement_no_feed_names_is_left_out_and_its_documents_unreadable() -> (
    None
):
    advisory = "00000000-0000-4000-8000-000000000001"
    build = stored_build(_legacy_build(advisory), {})
    assert [s.source for s in next(iter(build.scores.values()))] == [CvssSource.NIST]
    assert build.unreadable == ("rh-cve-documents",)


def test_the_build_model_reads_only_its_own_shape_and_leaves_the_rename_to_the_reader() -> None:
    # which stored `red-hat` statements become `vendor` is configuration, the service's call
    advisory = "00000000-0000-4000-8000-000000000001"
    with pytest.raises(ValidationError, match="not an advisory CVSS build"):
        AdvisoryCvss.from_bytes(_legacy_build(advisory))


def test_every_document_together_ranks_nist_first_and_keeps_every_source() -> None:
    every = [
        *parse_nvd(_doc("nvd-CVE-2021-44228.json")),
        *parse_osv(_doc("osv-GHSA-jfh8-c2jp-5v3q.json")),
        *parse_rh_cve(_doc("rhcve-CVE-2021-44228.json")),
    ]
    result = effective(every)
    assert result.source is CvssSource.NIST
    # every document's statement kept, in ranking order
    assert [(s.source, s.document) for s in result.scores] == [
        (CvssSource.NIST, "nvd:CVE-2021-44228"),
        (CvssSource.GHSA, "osv:GHSA-jfh8-c2jp-5v3q"),
        (CvssSource.ADP, "nvd:CVE-2021-44228"),
        (CvssSource.VENDOR, "rh-cve:CVE-2021-44228"),
    ]


@pytest.mark.parametrize("unreadable", [1, "rh-cve-documents", [1], {"a": 1}])
def test_a_malformed_stored_build_is_refused_never_a_crash(unreadable: object) -> None:
    advisory = "00000000-0000-4000-8000-000000000001"
    body = json.loads(_legacy_build(advisory))
    body["unreadable"] = unreadable
    with pytest.raises(ValidationError, match="not an advisory CVSS build"):
        stored_build(json.dumps(body).encode(), {"rh-cve": VENDOR})
    with pytest.raises(ValidationError, match="not an advisory CVSS build"):
        stored_build(b"not json", {"rh-cve": VENDOR})


# ---- precedence and ties --------------------------------------------------------------------


def _score(source: CvssSource, vector: str, stated: str | None = None) -> CvssScore:
    made = score_of(source, vector, document=f"test:{source.value}", stated=stated)
    assert made is not None
    return made


@pytest.mark.parametrize(
    ("vector", "version", "stated"),
    [
        ("CVSS:3.1/AV:N/AC:H", None, None),  # missing base metrics
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:Q", None, None),  # a value no metric has
        ("CVSS:3.1/AV:N/AV:P/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", None, None),  # a repeated metric
        ("cvss:3.1/av:n/ac:h/pr:n/ui:n/s:u/c:h/i:h/a:h", None, None),  # not the canonical form
        (V31 + "\n", None, None),  # trailing text
        (V31, "3.0", None),  # stated version disagrees with the vector
        (V31, None, "9.8"),  # stated score disagrees with the vector (8.1)
        (V31, None, "11"),  # outside 0-10
        (V31, None, "-1"),
        (V31, None, "NaN"),
        (V31, None, True),
        ("AV:N/AC:M/Au:N/C:C/I:C/A:C", None, None),  # CVSS 2
        ("CVSS:4.0/AV:N/AC:L", None, "9.2"),  # 4.0 missing base metrics
        (V40, None, "12"),
        (5, None, None),  # not a string
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H", None, None),  # a scope that isn't U or C
        (V31 + "/E:Z", None, None),  # a temporal value no metric has
        (V31 + "/XYZ:Q", None, None),  # a metric CVSS doesn't define
        ("CVSS:4.0/AV:Z/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None, "9.2"),
        (V40 + "/U:Purple", None, "9.2"),  # an urgency no metric has
        (V40 + "/U:clear", None, None),  # 4.0 not in the canonical case
        (V40 + "/S:C", None, None),  # a 3.x value under 4.0's Safety metric
        (V40 + "/ZZ:Q", None, None),  # a metric 4.0 doesn't define
        (V40 + "/SA:N", None, None),  # a repeated 4.0 metric, still in order
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", None, None),  # 3.0 missing a base metric
        (V31, None, "8.14"),  # stated more precisely than its vector computes
        (V31, None, "8.1000001"),
        (V31, None, "1e1"),
        (V31, None, " 8.1 "),
        (V31, None, "8_1"),
        (V31, None, float("nan")),
    ],
)
def test_an_untrustworthy_score_is_refused(vector: object, version: object, stated: object) -> None:
    assert score_of(CvssSource.CNA, vector, document="test", version=version, stated=stated) is None


def test_a_stated_31_score_that_matches_its_vector_is_kept() -> None:
    assert _score(CvssSource.CNA, V31, stated="8.1").score == Decimal("8.1")


def _nvd(metric_key: str, **metric: Any) -> dict[str, Any]:
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2099-0001",
                    "sourceIdentifier": "cna@example.test",
                    "metrics": {metric_key: [metric]},
                }
            }
        ]
    }


def test_a_primary_metric_from_anyone_but_nist_is_not_nists() -> None:
    doc = _nvd(
        "cvssMetricV31",
        source="cna@example.test",
        type="Primary",
        cvssData={"version": "3.1", "vectorString": V31, "baseScore": 8.1},
    )
    assert parse_nvd(doc) == ()


def test_a_metric_filed_under_the_wrong_versions_block_is_refused() -> None:
    doc = _nvd(
        "cvssMetricV31",
        source="nvd@nist.gov",
        type="Primary",
        cvssData={"version": "3.0", "vectorString": V30, "baseScore": 9.1},
    )
    assert parse_nvd(doc) == ()


def test_an_unreviewed_ghsa_and_another_databases_record_rank_nowhere() -> None:
    reviewed = _doc("osv-GHSA-jfh8-c2jp-5v3q.json")
    unreviewed = copy.deepcopy(reviewed)
    unreviewed["database_specific"]["github_reviewed"] = False
    other = copy.deepcopy(reviewed)
    other["id"] = "PYSEC-2099-1"
    assert parse_osv(unreviewed) == () and parse_osv(other) == ()


@pytest.mark.parametrize(
    ("parse", "doc"),
    [
        (parse_nvd, {}),  # no vulnerabilities
        (parse_nvd, {"vulnerabilities": "x"}),
        (parse_nvd, {"vulnerabilities": [None]}),
        (
            parse_nvd,
            {"vulnerabilities": [{"cve": {"id": 5}}]},
        ),  # a mistyped field fails, never drops
        (parse_nvd, []),
        (parse_osv, {"id": 5}),
        (parse_osv, {"id": "GHSA-x", "severity": [None]}),
        (parse_osv, {"id": "GHSA-x", "database_specific": {"github_reviewed": "yes"}}),
        (parse_rh_cve, {"name": "CVE-2099-1", "cvss3": "x"}),
        (parse_rh_cve, {"cvss3": {}}),
        (parse_csaf, {"vulnerabilities": "x"}),
        (parse_cve_list, {"containers": {}}),  # no cveMetadata
        (parse_cve_list, {"cveMetadata": {"cveId": "CVE-2099-1"}}),  # no state
        (
            parse_cve_list,
            {"cveMetadata": {"cveId": "CVE-2099-1", "state": "PUBLISHED"}},
        ),  # truncated
        (
            parse_cve_list,
            {"cveMetadata": {"cveId": "CVE-2099-1", "state": "PUBLISHED"}, "containers": {}},
        ),
        (
            parse_cve_list,
            {**_cve_list(), "cveMetadata": {"cveId": "CVE-2099-1", "state": "Published"}},
        ),
        (parse_cve_list, _cve_list(provider={})),  # nobody named as the scorer
        (parse_cve_list, _cve_list(cvssV3_1={"version": "3.1", "baseScore": 8.1})),  # no vector
        # a score block that's present must carry its vector: a renamed field fails, never drops
        (
            parse_nvd,
            _nvd(
                "cvssMetricV31",
                source="nvd@nist.gov",
                type="Primary",
                cvssData={"version": "3.1", "baseScore": 8.1},
            ),
        ),
        (
            parse_nvd,
            _nvd(
                "cvssMetricV31",
                source="nvd@nist.gov",
                type="Primary",
                cvssData={"vectorString": V31, "baseScore": 8.1},
            ),
        ),
        (parse_rh_cve, {"name": "CVE-2099-1", "cvss3": {"cvss3_base_score": "8.1"}}),
        (
            parse_csaf,
            {
                "vulnerabilities": [
                    {
                        "cve": "CVE-2021-44228",
                        "scores": [{"cvss_v3": {"version": "3.1", "baseScore": 8.1}}],
                    }
                ]
            },
        ),
    ],
)
def test_a_document_that_doesnt_fit_its_shape_is_a_validation_error(parse: Any, doc: Any) -> None:
    args = (doc, "CVE-2021-44228") if parse is parse_csaf else (doc,)
    with pytest.raises(ValidationError, match=r"^not "):
        parse(*args)


def test_a_well_formed_document_with_no_scores_states_nothing() -> None:
    assert parse_nvd({"vulnerabilities": [{"cve": {"id": "CVE-2099-1"}}]}) == ()
    assert parse_osv({"id": "GHSA-x"}) == ()
    assert parse_rh_cve({"name": "CVE-2099-1"}) == ()
    assert parse_csaf({}, "CVE-2099-1") == ()


def test_a_well_formed_40_vector_with_its_supplemental_metrics_is_kept() -> None:
    score = score_of(CvssSource.CNA, V40 + "/E:X/AU:Y/U:Clear", document="test", stated="9.2")
    assert score is not None and score.score == Decimal("9.2")


def test_each_exact_statement_is_kept_once() -> None:
    nvd = score_of(CvssSource.CNA, V40, document="nvd:CVE-2099-1", stated="9.2")
    osv = score_of(CvssSource.CNA, V40, document="osv:CVE-2099-1")
    assert nvd is not None and osv is not None
    assert distinct([osv, nvd, osv, nvd]) == (osv, nvd)


def test_two_authorities_with_one_vector_are_both_kept_in_either_order() -> None:
    def adp(by: str, stated: str) -> CvssScore:
        made = score_of(CvssSource.ADP, V40, document="nvd:CVE-2099-1", stated=stated, scored_by=by)
        assert made is not None
        return made

    first, second = adp("adp-a", "9.2"), adp("adp-b", "9.2")
    assert set(distinct([first, second])) == set(distinct([second, first])) == {first, second}


def test_a_40_score_is_the_one_its_vector_computes() -> None:
    computed = score_of(CvssSource.GHSA, V40, document="osv:GHSA-x")  # stated without a score
    assert computed is not None and computed.score == Decimal("9.2")
    # the whole vector, threat and supplemental metrics included, as CNAs score it: these are
    # two published CNA statements (NVD Secondary), each stated with this score
    for vector, stated in (
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P/CR:X/IR:X/AR:X"
            "/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X"
            "/V:X/RE:X/U:X",
            "9.3",
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:U/CR:X/IR:X/AR:X"
            "/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:U"
            "/V:X/RE:L/U:Green",
            "2.3",
        ),
    ):
        agreed = score_of(CvssSource.CNA, vector, document="test", stated=stated)
        assert agreed is not None and agreed.score == Decimal(stated)
    assert score_of(CvssSource.ADP, V40, document="test", stated="8.7") is None  # disagrees


def test_a_40_vector_its_formula_refuses_states_nothing() -> None:
    no_impact = V40.replace("/VC:H/VI:H/VA:H", "/VC:N/VI:N/VA:N")
    zero = score_of(CvssSource.CNA, no_impact, document="test")
    assert zero is not None and zero.score == Decimal("0.0")
    assert score_of(CvssSource.CNA, V40.replace("AV:N", "AV:Q"), document="test") is None


def test_a_40_vector_out_of_the_specs_metric_order_is_refused() -> None:
    swapped = "CVSS:4.0/AC:L/AV:N/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert score_of(CvssSource.CNA, swapped, document="test", stated="9.2") is None
    late_base = V40.replace("/SA:N", "") + "/E:X/SA:N"
    assert score_of(CvssSource.CNA, late_base, document="test", stated="9.2") is None


def test_a_31_vector_may_list_its_metrics_in_any_order() -> None:
    reordered = "CVSS:3.1/AC:H/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H"
    score = score_of(CvssSource.CNA, reordered, document="test")
    assert score is not None and score.score == Decimal("8.1")


def test_an_osv_cvss_v3_entry_carrying_a_40_vector_is_refused() -> None:
    record = _doc("osv-GHSA-jfh8-c2jp-5v3q.json")
    record["severity"] = [{"type": "CVSS_V3", "score": V40}]
    assert parse_osv(record) == ()


def test_a_secondary_metric_from_nist_is_neither_nists_nor_an_adps() -> None:
    doc = _nvd(
        "cvssMetricV31",
        source="nvd@nist.gov",
        type="Secondary",
        cvssData={"version": "3.1", "vectorString": V31, "baseScore": 8.1},
    )
    assert parse_nvd(doc) == ()


def test_a_30_vector_rounds_as_30_does() -> None:
    assert cvss_base_score(V30) == 9.1
    assert cvss_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H") is None


# ---- CSAF 2.1 ----------------------------------------------------------------------------

V21_VEX = "csaf-2.1-example-vendor-CVE-2099-0101.json"


Edit = Callable[[dict[str, JsonValue]], None]


def _v21(edit: Edit | None = None) -> tuple[CvssScore, ...]:
    doc = _doc(V21_VEX)
    if edit is not None:
        edit(doc)
    return parse_csaf(doc, "CVE-2099-0101")


def _scoped(scores: tuple[CvssScore, ...], score: Decimal | None) -> CvssProductScope:
    (scope,) = [s.product_scope for s in scores if s.score == score and s.version != "4.0"]
    assert scope is not None
    return scope


def test_a_csaf_21_documents_products_are_its_paths_and_purls() -> None:
    """A schema-valid 2.1 document: products named by `purls` (one package's spellings) and
    defined by `product_paths`."""
    scores = _v21()
    assert {(s.version, s.score) for s in scores} == {
        ("3.1", CRIT_SCORE),
        ("3.1", LIB_SCORE),
        ("4.0", V40_SCORE),
        ("3.1", IMAGE_SCORE),
    }
    widget = _scoped(scores, CRIT_SCORE)
    assert widget.products["example-widget"].purl == "pkg:npm/example-widget"
    link = widget.products["EXP-1:example-widget"].relationship
    assert link is not None
    assert (link.category, link.product_reference, link.relates_to_product_reference) == (
        "default_component_of",
        "example-widget",
        "EXP-1",
    )
    lib = _scoped(scores, LIB_SCORE)
    assert lib.products["example-lib"].purl == "pkg:rpm/example/example-lib?arch=x86_64"
    image = _scoped(scores, IMAGE_SCORE)
    assert set(image.products) == {
        "EXP-2:example-image:example-widget",
        "example-widget",
        "example-image",
        "EXP-2",
    }
    first = image.products["EXP-2:example-image:example-widget"].relationship
    assert first is not None
    assert (first.product_reference, first.relates_to_product_reference) == (
        "example-widget",
        "example-image",
    )


def test_a_metric_another_party_determined_is_never_the_vendors() -> None:
    """A 2.1 metric's `source` names who determined it: the gadget's is a CNA's, quoted."""
    assert GADGET_SCORE not in {s.score for s in _v21()}
    own = "https://vendor.example/csaf/2099/cve-2099-0101.json"

    def sourced(value: str | None) -> Edit:
        def edit(doc: dict[str, Any]) -> None:
            metric = doc["vulnerabilities"][0]["metrics"][2]
            metric.pop("source")
            if value is not None:
                metric["source"] = value

        return edit

    assert GADGET_SCORE in {s.score for s in _v21(sourced(None))}  # the author's own
    assert GADGET_SCORE in {s.score for s in _v21(sourced(own))}  # its own document


@pytest.mark.parametrize(
    ("edit", "match"),
    [
        (
            lambda d: d["product_tree"]["product_paths"][0]["subpaths"][0].update(
                next_product_reference="EXP-9"
            ),
            "isn't in its product tree",
        ),
        (
            lambda d: d["product_tree"]["product_paths"][3]["subpaths"][1].update(
                next_product_reference="EXP-2:example-image:example-widget"
            ),
            "reaches itself",
        ),
        (
            lambda d: d["product_tree"]["branches"][0]["branches"][1]["product"][
                "product_identification_helper"
            ]["purls"].append("pkg:npm/example widget"),
            "cvss_purl is malformed",
        ),
    ],
)
def test_a_csaf_21_document_csaf_would_refuse_scores_nothing(edit: Any, match: str) -> None:
    with pytest.raises(ValidationError, match=match):
        _v21(edit)


def _defined_twice(*purls: str, reverse: bool) -> CvssProduct:
    doc = _doc(EXAMPLE_VEX)
    twins = [
        {"product_id": "example-widget", "name": "a", "product_identification_helper": {"purl": p}}
        for p in purls
    ]
    doc["product_tree"]["full_product_names"] = list(reversed(twins)) if reverse else twins
    doc["product_tree"]["branches"][0]["branches"].pop(1)  # the widget's own branch leaf
    return _scoped(parse_csaf(doc, "CVE-2099-0101"), CRIT_SCORE).products["example-widget"]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(
    "purls",
    [
        (
            "pkg:rpm/example/example-widget?arch=x86_64",
            "pkg:rpm/example/example-widget?arch=aarch64",
        ),
        ("pkg:maven/org.example/widget?classifier=a", "pkg:maven/org.example/widget?classifier=b"),
        ("pkg:rpm/example/example-widget?arch=x86_64", "pkg:rpm/example/example-widget?distro=el9"),
    ],
)
def test_definitions_no_one_purl_covers_name_no_package(
    purls: tuple[str, str], reverse: bool
) -> None:
    """Two architectures (or classifiers) under one id: no single purl matches exactly what
    either does, so the product names none rather than a wider one."""
    assert _defined_twice(*purls, reverse=reverse).purl is None


@pytest.mark.parametrize("reverse", [False, True])
def test_a_definition_every_other_refines_is_the_package(reverse: bool) -> None:
    product = _defined_twice(
        "pkg:rpm/example/example-widget@1.0?arch=x86_64",
        "pkg:rpm/example/example-widget@2.0?arch=x86_64&rpmmod=stream:2",
        reverse=reverse,
    )
    assert product.purl == "pkg:rpm/example/example-widget?arch=x86_64"


@pytest.mark.parametrize("reverse", [False, True])
def test_a_malformed_definition_is_refused_whatever_its_twin_states(reverse: bool) -> None:
    doc = _doc(EXAMPLE_VEX)
    twins = [
        {"product_id": "EXP-1", "name": "a", "product_identification_helper": {"cpe": cpe}}
        for cpe in ("cpe:not a cpe", "cpe:/o:example:platform:9")
    ]
    doc["product_tree"]["full_product_names"] = list(reversed(twins)) if reverse else twins
    with pytest.raises(ValidationError, match="cvss_cpe is malformed"):
        parse_csaf(doc, "CVE-2099-0101")


@pytest.mark.parametrize("reverse", [False, True])
def test_a_twins_undefined_relationship_end_is_refused(reverse: bool) -> None:
    doc = _doc(EXAMPLE_VEX)
    relationships = doc["product_tree"]["relationships"]
    twin = {**relationships[0], "relates_to_product_reference": "EXP-9"}
    doc["product_tree"]["relationships"] = (
        [twin, *relationships] if reverse else [*relationships, twin]
    )
    with pytest.raises(ValidationError, match="isn't in its product tree"):
        parse_csaf(doc, "CVE-2099-0101")


def test_the_same_scope_in_another_order_is_one_statement() -> None:
    (vex,) = [s for s in _v21() if s.score == IMAGE_SCORE]
    scope = vex.product_scope
    assert scope is not None
    reordered = CvssProductScope(
        scored=tuple(reversed(scope.scored)), products=dict(reversed(scope.products.items()))
    )
    assert list(reordered.products) != list(scope.products)
    assert len(distinct([vex, vex.model_copy(update={"product_scope": reordered})])) == 1


def _sourced_metric(source: str | None, *, namespace: str | None = None) -> Edit:
    def edit(doc: dict[str, Any]) -> None:
        doc["document"]["references"] = []  # no `self` reference: the namespace alone attributes
        if namespace is not None:
            doc["document"]["publisher"]["namespace"] = namespace
        metric = doc["vulnerabilities"][0]["metrics"][2]
        metric.pop("source")
        if source is not None:
            metric["source"] = source

    return edit


@pytest.mark.parametrize(
    ("source", "namespace", "kept"),
    [
        ("https://vendor.example", None, True),  # the namespace itself
        ("https://vendor.example/advisories/CVE-2099-0101.html", None, True),
        ("HTTPS://Vendor.Example/cve/CVE-2099-0101", None, True),
        ("https://vendor.example.attacker.test/CVE-2099-0101", None, False),
        ("http://vendor.example/CVE-2099-0101", None, False),  # another scheme
        ("https://cna.example/CVE-2099-0101", None, False),
        ("https://vendor.example/psirt/CVE-2099-0101", "https://vendor.example/psirt", True),
        ("https://vendor.example/psirtx/CVE-2099-0101", "https://vendor.example/psirt", False),
        ("https://vendor.example/other/CVE-2099-0101", "https://vendor.example/psirt", False),
        # under the namespace as written, outside it once its dot segments resolve
        (
            "https://vendor.example/psirt/../other/CVE-2099-0101",
            "https://vendor.example/psirt",
            False,
        ),
        ("https://vendor.example/psirt/%2e%2E/other/CVE", "https://vendor.example/psirt", False),
        ("https://vendor.example/psirt/./CVE-2099-0101", "https://vendor.example/psirt", False),
    ],
)
def test_a_metric_sourced_under_the_publishers_namespace_is_the_vendors(
    source: str, namespace: str | None, kept: bool
) -> None:
    scores = _v21(_sourced_metric(source, namespace=namespace))
    assert (GADGET_SCORE in {s.score for s in scores}) is kept


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not a uri",
        "/relative/CVE-2099-0101",
        "https://[vendor.example/CVE-2099-0101",  # an authority urlsplit can't parse
        "https://vendor.example:port/CVE-2099-0101",
        "https://vendor.example/advisories/%zz",  # not a percent escape
    ],
)
def test_a_malformed_metric_source_or_self_reference_is_refused(bad: str) -> None:
    with pytest.raises(ValidationError, match="source or self reference is malformed"):
        _v21(_sourced_metric(bad))

    def bad_self(doc: dict[str, Any]) -> None:
        doc["document"]["references"][0]["url"] = bad or " "

    with pytest.raises(ValidationError, match="source or self reference is malformed"):
        _v21(bad_self)


@pytest.mark.parametrize(
    "url", [None, "", "https://[vendor.example/self", "https://vendor.example/self/%zz"]
)
def test_a_bad_self_reference_refuses_the_document_whatever_its_metrics_name(
    url: str | None,
) -> None:
    """Every `self` reference is checked before any metric is attributed, so a metric with no
    `source` (or a 2.0 score) is never the vendor's from a document with a malformed one."""

    def bad_self(doc: dict[str, Any]) -> None:
        reference = {"category": "self", "summary": "this document"}
        doc["document"]["references"] = [reference | ({} if url is None else {"url": url})]
        for metric in doc["vulnerabilities"][0]["metrics"]:
            metric.pop("source", None)

    with pytest.raises(ValidationError, match="source or self reference is malformed"):
        _v21(bad_self)


def test_a_products_alternative_purls_are_each_its_own() -> None:
    """One definition's `purls` (CSAF 2.1) are alternative spellings of its product: each is
    matched, and the view shows the first."""

    def streams(doc: dict[str, Any]) -> None:
        lib = doc["product_tree"]["branches"][0]["branches"][3]["product"]
        lib["product_identification_helper"]["purls"] = [
            "pkg:rpm/example/example-lib?arch=x86_64&rpmmod=stream:1",
            "pkg:rpm/example/example-lib?arch=x86_64&rpmmod=stream:2",
        ]

    lib = _scoped(_v21(streams), LIB_SCORE).products["example-lib"]
    assert lib.purl == "pkg:rpm/example/example-lib?arch=x86_64&rpmmod=stream:1"
    assert lib.alternatives == ("pkg:rpm/example/example-lib?arch=x86_64&rpmmod=stream:2",)
    assert lib.shown().model_dump() == {"purl": lib.purl, "cpe": None, "relationship": None}


@pytest.mark.parametrize(
    "other",
    [
        "pkg:rpm/example-b/example-lib?arch=x86_64",  # another distribution
        "pkg:rpm/example/example-other?arch=x86_64",  # another package
        "pkg:npm/example-lib",  # another type
        "pkg:rpm/example/example-lib@2.0?arch=x86_64",  # another version
        "pkg:rpm/example/example-lib?arch=x86_64#docs",  # another subpath
    ],
)
def test_a_products_alternative_purls_naming_another_package_make_the_document_unreadable(
    other: str,
) -> None:
    """CSAF lets one product's `purls` differ only in qualifiers (Qodo 114490b9): a product
    listing another package, distribution, version or subpath beside its own is refused,
    never a scope that widens to both."""

    def two(doc: dict[str, Any]) -> None:
        _defined(doc, "example-lib")["product_identification_helper"]["purls"] = [
            "pkg:rpm/example/example-lib?arch=x86_64",
            other,
        ]

    with pytest.raises(ValidationError, match="name more than one package"):
        _v21(two)


def test_alternative_purls_differing_in_case_only_where_the_type_ignores_it_are_one_package() -> (
    None
):
    """The twin: a scored npm product spelled in two cases, and a scored distro product whose
    namespace is in two cases, are one package each, so the document reads and each matches
    (both products are in a vendor score's scope, so `_csaf_scope` checks them: Qodo
    8004f4cd). A Maven artifact keeps its case: two cases are two packages."""

    def cased(doc: dict[str, Any]) -> None:
        _defined(doc, "example-lib")["product_identification_helper"]["purls"] = [
            "pkg:rpm/example/example-lib?arch=x86_64",
            "pkg:rpm/Example/example-lib?arch=aarch64",
        ]
        _defined(doc, "example-widget")["product_identification_helper"]["purls"] = [
            "pkg:npm/example-widget",
            "pkg:npm/Example-Widget?repository_url=https://registry.example",
        ]

    scores = _v21(cased)
    lib, widget = _scoped(scores, LIB_SCORE), _scoped(scores, CRIT_SCORE)
    assert lib.products["example-lib"].alternatives == ("pkg:rpm/Example/example-lib?arch=aarch64",)
    assert covers(lib, FindingPackage(ecosystem="rpm", name="example-lib", distribution="example"))
    assert widget.products["example-widget"].alternatives == (
        "pkg:npm/Example-Widget?repository_url=https://registry.example",
    )
    assert covers(widget, FindingPackage(ecosystem="npm", name="example-widget"))

    def maven(doc: dict[str, Any]) -> None:
        _defined(doc, "example-widget")["product_identification_helper"]["purls"] = [
            "pkg:maven/org.example/widget",
            "pkg:maven/org.example/Widget",
        ]

    with pytest.raises(ValidationError, match="name more than one package"):
        _v21(maven)


def test_alternative_pypi_purls_differing_only_in_separators_are_one_package() -> None:
    """PyPI names one package however its separators are spelled (PEP 503, `package_name`,
    which finding matching uses too): such alternatives read, and each matches (Qodo
    ac42a3f3)."""

    def separators(doc: dict[str, Any]) -> None:
        _defined(doc, "example-widget")["product_identification_helper"]["purls"] = [
            "pkg:pypi/example.widget",
            "pkg:pypi/Example_Widget",
        ]

    widget = _scoped(_v21(separators), CRIT_SCORE)
    assert widget.products["example-widget"].alternatives == ("pkg:pypi/Example_Widget",)
    assert covers(widget, FindingPackage(ecosystem="pypi", name="example-widget"))


def _defined(doc: dict[str, Any], product_id: str) -> dict[str, Any]:
    """The product tree's one branch leaf defining `product_id`, found by id, never position."""
    pending, found = list(doc["product_tree"]["branches"]), []
    while pending:
        branch = pending.pop()
        if branch.get("product", {}).get("product_id") == product_id:
            found.append(branch["product"])
        pending += branch.get("branches", [])
    (product,) = found
    return product


def _reachable(shown: CvssMatchedScope) -> set[str]:
    """The product ids a consumer reaches from `matched` through the serialized relationships."""
    seen: set[str] = set()
    pending = list(shown.matched)
    while pending:
        if (product_id := pending.pop()) not in seen:
            seen.add(product_id)
            if (link := shown.products[product_id].relationship) is not None:
                pending += [link.product_reference, link.relates_to_product_reference]
    return seen


@pytest.mark.parametrize("reverse", [False, True])
def test_repeated_definitions_listing_the_same_purls_keep_each_one(reverse: bool) -> None:
    """Two definitions of one product listing the same two streams, in either order, agree:
    both are kept, and the product is its distribution's package (D33), never another's."""
    stream = "pkg:rpm/example/example-lib?arch=x86_64&rpmmod=stream:{}"
    listed = [stream.format(1), stream.format(2)]

    def repeated(doc: dict[str, Any]) -> None:
        lib = doc["product_tree"]["branches"][0]["branches"][3]["product"]
        lib["product_identification_helper"]["purls"] = listed
        twin = {
            "product_id": lib["product_id"],
            "name": lib["name"],
            "product_identification_helper": {"purls": list(reversed(listed))},
        }
        names = doc["product_tree"].setdefault("full_product_names", [])
        names[:0] = [twin] if reverse else []
        names += [] if reverse else [twin]

    scope = _scoped(_v21(repeated), LIB_SCORE)
    assert {scope.products["example-lib"].purl, *scope.products["example-lib"].alternatives} == {
        *listed
    }

    def finding(distribution: str) -> FindingPackage:
        return FindingPackage(ecosystem="rpm", name="example-lib", distribution=distribution)

    assert covers(scope, finding("example"))
    assert not covers(scope, finding("example-b"))


def test_a_paths_later_nodes_stay_in_the_build_and_out_of_the_view() -> None:
    """A view's products are exactly what its serialized relationships reach from what
    matched (traust-contracts' `cvss_product_scope`): a 2.1 path's later step can't be
    serialized, so its node stays in the stored build only."""
    image = _scoped(_v21(), IMAGE_SCORE)
    path = image.products["EXP-2:example-image:example-widget"]
    assert path.path == ("EXP-2",)
    shown = image.narrowed({"EXP-2:example-image:example-widget"})
    assert (
        set(shown.products)
        == _reachable(shown)
        == {
            "EXP-2:example-image:example-widget",
            "example-widget",
            "example-image",
        }
    )
    assert contracts.is_view_value(
        "finding-records", "cvss_product_scope", shown.model_dump(mode="json")
    )
    widget = _scoped(_v21(), CRIT_SCORE).narrowed({"EXP-1:example-widget"})
    assert set(widget.products) == _reachable(widget)


def test_a_view_shows_the_package_url_a_finding_matched() -> None:
    lib = "pkg:rpm/example/example-lib?arch=x86_64"
    scope = CvssProductScope.model_validate(
        {
            "scored": ["lib"],
            "products": {
                "lib": {"purl": f"{lib}&rpmmod=s:1", "alternatives": [f"{lib}&rpmmod=s:2"]}
            },
        }
    )
    assert scope.narrowed({"lib"}, {"lib": f"{lib}&rpmmod=s:2"}).products["lib"].purl == (
        f"{lib}&rpmmod=s:2"
    )
    assert scope.narrowed({"lib"}).products["lib"].purl == f"{lib}&rpmmod=s:1"


class _Asked(frozenset[str]):
    """A matched set that counts how often it is asked whether it holds a product."""

    asked = 0

    def __contains__(self, product_id: object) -> bool:
        type(self).asked += 1
        return super().__contains__(product_id)


@pytest.mark.parametrize("matched", [(), ("p7",)])
def test_narrowing_never_scans_the_scored_products(matched: tuple[str, ...]) -> None:
    """A page of findings narrows each shared statement: the work is in what matched, never
    in the thousands of products the score lists."""
    products = {f"p{n}": {"purl": f"pkg:npm/example-part-{n}"} for n in range(500)}
    scope = CvssProductScope.model_validate({"scored": list(products), "products": products})
    _Asked.asked = 0
    shown = scope.narrowed(_Asked(matched))
    assert (shown.matched, shown.scored_count) == (matched, 500)
    assert _Asked.asked <= len(matched)


def _finding_records_def(name: str) -> Draft202012Validator:
    """A validator for one `$defs` entry of the finding-records view contract, beside every
    view it references."""
    views = contracts.schema_dir().parents[1] / "views_schema" / "v1"
    registry: Registry = Registry().with_resources(
        (str(view["$id"]), Resource.from_contents(view))
        for view in (
            contracts.view_schema(p.name.removesuffix(".schema.json"))
            for p in sorted(views.glob("*.schema.json"))
        )
    )
    uri = contracts.view_schema("finding-records")["$id"]
    return Draft202012Validator({"$ref": f"{uri}#/$defs/{name}"}, registry=registry)


@pytest.mark.parametrize(
    ("source", "document"),
    [(CvssSource.NIST, "nvd:CVE-2099-1"), (CvssSource.SCANNER, "occurrence:x")],
)
def test_a_statement_and_its_selection_carry_the_contracts_null_publisher_and_scope(
    source: CvssSource, document: str
) -> None:
    # traust-contracts#214: every statement names `publisher` and `product_scope`, null for
    # every source but a vendor's
    stated = score_of(source, V31, document=document)
    assert stated is not None
    statement = CvssStatement.of(stated)
    selected = SelectedCvss(**statement.model_dump())
    for name, shown in (("cvss_statement", statement), ("selected_cvss", selected)):
        body = shown.model_dump(mode="json")
        assert body["publisher"] is None and body["product_scope"] is None
        assert list(_finding_records_def(name).iter_errors(body)) == []
    assert statement.stated() == stated


def test_a_stored_build_with_a_score_where_its_list_belongs_is_unreadable() -> None:
    advisory = "00000000-0000-4000-8000-000000000001"
    score = {
        "source": "nist",
        "version": "3.1",
        "vector": V31_CRIT,
        "score": "9.8",
        "document": "nvd:CVE-2021-44228",
        "scored_by": "nvd",
        "acquired_at": None,
    }
    malformed = json.dumps({"scores": {advisory: score}, "unreadable": []}).encode()
    with pytest.raises(ValidationError, match="not an advisory CVSS build"):
        stored_build(malformed, {"rh-cve": VENDOR})


def test_two_vendors_with_one_name_are_two_statements() -> None:
    other = CvssPublisher(name=VENDOR.name, namespace="urn:example:another-vendor")
    made = [
        score_of(
            CvssSource.VENDOR,
            V31,
            document="rh-cve:CVE-2099-1",
            scored_by=VENDOR.name,
            publisher=publisher,
        )
        for publisher in (VENDOR, other)
    ]
    assert [s.publisher for s in distinct(made)] == [VENDOR, other]


def test_a_malformed_stored_red_hat_statement_refuses_the_build_named_or_not() -> None:
    advisory = "00000000-0000-4000-8000-000000000001"
    body = json.loads(_legacy_build(advisory))
    del body["scores"][advisory][1]["version"]  # the vendor's statement, now no whole score
    raw = json.dumps(body).encode()
    for publishers in ({}, {"rh-cve": VENDOR}):
        with pytest.raises(ValidationError, match="not an advisory CVSS build"):
            stored_build(raw, publishers)


@pytest.mark.parametrize(
    "change",
    [
        {"score": "5.0"},  # a score its vector doesn't compute (9.8)
        {"vector": "CVSS:3.1/AV:N/AC:L"},  # a vector no calculator scores
        {"version": "3.0"},  # a version its vector disagrees with
        {"score": None},  # no score, which a stored statement always carried
    ],
)
def test_a_stored_red_hat_statement_that_isnt_a_trustworthy_score_refuses_the_build(
    change: dict[str, str | None],
) -> None:
    advisory = "00000000-0000-4000-8000-000000000001"
    body = json.loads(_legacy_build(advisory))
    body["scores"][advisory][1].update(change)  # the vendor's statement
    raw = json.dumps(body).encode()
    for publishers in ({}, {"rh-cve": VENDOR}):
        with pytest.raises(ValidationError, match="not an advisory CVSS build"):
            stored_build(raw, publishers)


STATUSES_VEX = "csaf-example-vendor-statuses-CVE-2099-0202.json"
FIXED_LIB = "EXP-9:libexample-1:2.4.1-3.ex9.x86_64"


def test_a_csaf_documents_product_statuses_are_read_per_product() -> None:
    read = csaf_statuses(_raw(STATUSES_VEX), "cve-2099-0202", acquired_at=None)
    assert read is not None
    assert (read.document, read.publisher) == ("csaf:EXAMPLE-VEX-2099-0202", VENDOR)
    # first_fixed and fixed are one status; `recommended` names a version to install, no status
    assert read.statuses == (
        VexProductStatus(
            product_id="EXP-8:parse-kit",
            status=VexStatus.NOT_AFFECTED,
            flags=("vulnerable_code_not_present",),  # set on its product group
        ),
        VexProductStatus(
            product_id="EXP-8:libexample",
            status=VexStatus.NOT_AFFECTED,
            flags=("component_not_present",),
        ),
        VexProductStatus(product_id=FIXED_LIB, status=VexStatus.FIXED),
        VexProductStatus(product_id="EXP-9:parse-kit", status=VexStatus.AFFECTED),
    )
    # every product they name resolves, as a score's scope does, down to its package URL
    assert read.scope.scored == tuple(s.product_id for s in read.statuses)
    fixed = read.scope.products["libexample-1:2.4.1-3.ex9.x86_64"]
    assert fixed.purl == "pkg:rpm/example/libexample@2.4.1-3.ex9?arch=x86_64&epoch=1"
    assert read.scope.products["EXP-9"].cpe == "cpe:/o:example:platform:9"


def test_only_the_asked_cves_statuses_are_read_and_none_listed_is_none() -> None:
    other = csaf_statuses(_raw(STATUSES_VEX), "CVE-2099-0303")
    assert other is not None and [(s.product_id, s.status) for s in other.statuses] == [
        ("EXP-9:parse-kit", VexStatus.UNDER_INVESTIGATION)
    ]
    assert csaf_statuses(_raw(STATUSES_VEX), "CVE-2099-9999") is None
    assert csaf_statuses(_raw(EXAMPLE_VEX), "CVE-2099-0101") is not None  # a scored document


@pytest.mark.parametrize("category", ["known_affected", "under_investigation", "fixed"])
def test_a_product_under_contradicting_statuses_is_refused(category: str) -> None:
    doc = _doc(STATUSES_VEX)
    doc["vulnerabilities"][0]["product_status"][category] = ["EXP-8:parse-kit"]
    with pytest.raises(ValidationError, match="contradicting statuses"):
        csaf_statuses(json.dumps(doc).encode(), "CVE-2099-0202")


def test_a_status_the_parser_refuses_never_costs_the_document_its_scores() -> None:
    doc = _doc(EXAMPLE_VEX)
    doc["vulnerabilities"][0]["flags"] = [{"label": "not_a_csaf_label"}]
    doc["vulnerabilities"][0]["product_status"]["fixed"] = [{"not": "an id"}]
    doc["product_tree"]["product_groups"] = [{"group_id": ""}]
    assert len(parse_csaf(doc, "CVE-2099-0101")) == 3
    with pytest.raises(ValidationError, match="not a CSAF VEX document"):
        csaf_statuses(json.dumps(doc).encode(), "CVE-2099-0101")


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (
            lambda d: d["vulnerabilities"][0]["product_status"]["known_affected"].append("NOPE"),
            "isn't in its product tree",
        ),
        (
            lambda d: d["vulnerabilities"][0]["flags"].append(
                {"label": "component_not_present", "group_ids": ["NOPE"]}
            ),
            "a flag names 1 undefined group",
        ),
        (
            lambda d: d["vulnerabilities"][0]["flags"].append({"label": "not_a_csaf_label"}),
            "not a CSAF VEX document",
        ),
        (lambda d: d["document"].pop("publisher"), "names no publisher"),
    ],
)
def test_a_status_document_csaf_would_refuse_is_refused(
    change: Callable[[dict[str, Any]], object], error: str
) -> None:
    doc = _doc(STATUSES_VEX)
    change(doc)
    with pytest.raises(ValidationError, match=error):
        csaf_statuses(json.dumps(doc).encode(), "CVE-2099-0202")


def test_nvd_cvss_2_statements_are_quoted_attributed_and_checked_never_ranked() -> None:
    v2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"  # 7.5

    def metric(source: str, kind: str, score: float) -> dict[str, object]:
        data = {"version": "2.0", "vectorString": v2, "baseScore": score}
        return {"source": source, "type": kind, "cvssData": data}

    cve = {
        "id": "CVE-2099-0404",
        "sourceIdentifier": "cna@example.test",
        "metrics": {
            "cvssMetricV2": [
                metric("nvd@nist.gov", "Primary", 7.5),
                metric("cna@example.test", "Secondary", 7.5),
                metric("adp@example.test", "Secondary", 9.0),  # not what its vector computes
            ]
        },
    }
    raw = json.dumps({"vulnerabilities": [{"cve": cve}]}).encode()
    quotes = nvd_v2_quotes(raw)
    assert [(q.source, q.vector, str(q.score)) for q in quotes] == [
        (CvssSource.NIST, v2, "7.5"),
        (CvssSource.CNA, v2, "7.5"),
    ]
    assert nvd_scores(raw) == ()  # a CVSS 2 statement ranks nowhere


def test_a_malformed_cvss_2_block_never_costs_nvd_its_ranked_scores() -> None:
    v31 = {"version": "3.1", "vectorString": V31_CRIT, "baseScore": 9.8}
    metrics = {
        "cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": v31}],
        "cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {}}],
    }
    raw = json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2099-0405", "metrics": metrics}}]})
    assert [s.source for s in nvd_scores(raw.encode())] == [CvssSource.NIST]
    with pytest.raises(ValidationError):
        nvd_v2_quotes(raw.encode())


def test_two_cves_in_one_nvd_response_each_keep_their_cvss_2_quote() -> None:
    data = {"version": "2.0", "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "baseScore": 7.5}
    metric = {"source": "nvd@nist.gov", "type": "Primary", "cvssData": data}
    vulns = [
        {"cve": {"id": c, "metrics": {"cvssMetricV2": [metric]}}}
        for c in ("CVE-2099-0406", "CVE-2099-0407")
    ]
    raw = json.dumps({"vulnerabilities": vulns}).encode()
    assert [q.document for q in nvd_v2_quotes(raw)] == ["nvd:CVE-2099-0406", "nvd:CVE-2099-0407"]
