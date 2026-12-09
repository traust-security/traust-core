"""The score a finding shows: a vendor's own score for the finding's own package first (D2),
else NIST > GHSA > CNA > ADP > vendor > scanner, 3.1 before 3.0, and 4.0 only when no source
has a 3.x score."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError as PydanticValidationError

from traust_core.v1.models.cvss import (
    CvssProductScope,
    CvssPublisher,
    CvssScore,
    CvssSource,
    FindingPackage,
    csaf_scores,
    cvss_computed_score,
    scanner_score,
    score_of,
)
from traust_core.v1.services.findings.cvss import (
    PRECEDENCE,
    conflicting,
    covers,
    effective,
    matched,
    selection,
)

V31 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 8.1
V31_CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
V30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"  # 9.1
V40 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


EXAMPLE_VEX = (
    Path(__file__).parents[3] / "fixtures/dependencies/cvss/csaf-example-vendor-CVE-2099-0101.json"
)
VENDOR = CvssPublisher(name="Example Vendor PSIRT", namespace="https://vendor.example")
OTHER_VENDOR = CvssPublisher(name="Other Vendor", namespace="urn:example:other-vendor")
WIDGET = FindingPackage(ecosystem="npm", name="example-widget")
GADGET = FindingPackage(ecosystem="npm", name="example-gadget")
UNSCORED = FindingPackage(ecosystem="npm", name="example-unscored")
OPENSSL = FindingPackage(ecosystem="rpm", name="openssl", distribution="example")


def _score(
    source: CvssSource, vector: str, stated: str | None = None, **vendor: object
) -> CvssScore:
    if source is CvssSource.VENDOR:
        vendor.setdefault("publisher", VENDOR)
    made = score_of(source, vector, document=f"test:{source.value}", stated=stated, **vendor)  # type: ignore[arg-type]
    assert made is not None
    return made


def _vex() -> tuple[CvssScore, ...]:
    return csaf_scores(EXAMPLE_VEX.read_bytes(), "CVE-2099-0101")


def _scope(*products: tuple[str, str | None, str | None]) -> CvssProductScope:
    """A scope scoring one `<platform>:<package>` relationship per (package, purl, cpe)."""
    entries: dict[str, object] = {}
    scored = []
    for package, purl, cpe in products:
        entries[package] = {"purl": purl, "cpe": None, "relationship": None}
        entries["PLATFORM"] = {"purl": None, "cpe": cpe, "relationship": None}
        link = {
            "category": "default_component_of",
            "product_reference": package,
            "relates_to_product_reference": "PLATFORM",
        }
        entries[f"PLATFORM:{package}"] = {"purl": None, "cpe": None, "relationship": link}
        scored.append(f"PLATFORM:{package}")
    return CvssProductScope.model_validate({"scored": scored, "products": entries})


@pytest.mark.parametrize("winner", PRECEDENCE)
def test_each_tier_wins_over_every_tier_below_it(winner: CvssSource) -> None:
    below = PRECEDENCE[PRECEDENCE.index(winner) + 1 :]
    scores = [_score(winner, V31)] + [_score(s, V31_CRIT) for s in below]
    assert effective(scores).source is winner  # rank decides, never the higher number


def test_the_order_is_nist_ghsa_cna_adp_vendor_scanner() -> None:
    assert PRECEDENCE == (
        CvssSource.NIST,
        CvssSource.GHSA,
        CvssSource.CNA,
        CvssSource.ADP,
        CvssSource.VENDOR,
        CvssSource.SCANNER,
    )


def test_within_a_source_31_wins_over_30_even_when_lower() -> None:
    result = effective([_score(CvssSource.CNA, V30), _score(CvssSource.CNA, V31)])
    assert (result.chosen.version, result.score) == ("3.1", Decimal("8.1"))  # type: ignore[union-attr]


def test_a_sources_30_still_wins_over_a_lower_sources_31() -> None:
    result = effective([_score(CvssSource.CNA, V30), _score(CvssSource.VENDOR, V31_CRIT)])
    assert (result.source, result.chosen.version) == (CvssSource.CNA, "3.0")  # type: ignore[union-attr]


def test_a_tie_within_a_source_and_version_takes_the_highest() -> None:
    result = effective([_score(CvssSource.ADP, V31), _score(CvssSource.ADP, V31_CRIT)])
    assert result.score == Decimal("9.8")


def test_no_score_anywhere_is_none_never_zero() -> None:
    result = effective([])
    assert result.chosen is None and result.score is None and result.v4 is None


def test_the_scanners_vector_ranks_last() -> None:
    scanner = scanner_score(V31_CRIT, document="occurrence:1")
    assert scanner is not None and scanner.source is CvssSource.SCANNER
    assert effective([scanner]).source is CvssSource.SCANNER
    assert effective([scanner, _score(CvssSource.VENDOR, V31)]).source is CvssSource.VENDOR
    assert scanner_score(None, document="occurrence:1") is None


# ---- adversarial twins: each looks like a score, none can be trusted -------------------------


def test_any_3x_score_beats_every_40_and_a_40_rides_alongside() -> None:
    four = score_of(CvssSource.NIST, V40, document="test", stated="9.2")
    assert four is not None
    # NIST's 4.0 outranks nothing that is 3.x: even the scanner's 3.1 wins over it
    beside = effective([four, _score(CvssSource.SCANNER, V31)])
    assert beside.source is CvssSource.SCANNER and beside.v4 == four


def test_with_no_3x_score_anywhere_the_40_score_is_the_findings() -> None:
    """Owner, 2026-11-19 (revising D2): a 4.0 score sets the score only when no 3.x one exists."""
    four = score_of(CvssSource.NIST, V40, document="test", stated="9.2")
    assert four is not None
    alone = effective([four])
    assert (alone.chosen, alone.score, alone.source, alone.v4) == (
        four,
        Decimal("9.2"),
        CvssSource.NIST,
        four,
    )


def test_the_40_fallback_takes_sources_in_the_same_order_and_the_highest_on_a_tie() -> None:
    ghsa = score_of(CvssSource.GHSA, V40, document="test:ghsa")  # 9.2, computed
    low = V40.replace("VC:H/VI:H/VA:H", "VC:L/VI:N/VA:N")
    cna_low = score_of(CvssSource.CNA, low, document="test:cna")
    adp_hi = score_of(CvssSource.ADP, V40, document="test:adp", stated="9.2")
    assert ghsa is not None and cna_low is not None and adp_hi is not None
    assert effective([cna_low, adp_hi, ghsa]).source is CvssSource.GHSA
    assert effective([cna_low, adp_hi]).source is CvssSource.CNA  # rank before score
    other = score_of(CvssSource.CNA, V40, document="test:cna-2")
    assert other is not None
    assert effective([cna_low, other]).chosen == other  # within one source, the highest


def test_a_zero_score_is_a_real_score_and_can_win() -> None:
    zero = _score(CvssSource.NIST, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert zero.score == Decimal("0.0")
    result = effective([zero, _score(CvssSource.VENDOR, V31_CRIT)])
    assert (result.source, result.score) == (CvssSource.NIST, Decimal("0.0"))


# ---- D2: a vendor's own score for its own product ------------------------------------------


def test_a_vendor_score_for_the_findings_own_package_wins_over_nist() -> None:
    nist = _score(CvssSource.NIST, V31)  # 8.1, CVE-wide
    result = effective([nist, *_vex()], GADGET)
    assert result.source is CvssSource.VENDOR and result.score == Decimal("4.4")
    assert result.chosen is not None and result.chosen.product_scope is not None
    assert result.chosen.product_scope.scored == ("EXP-2:example-gadget",)
    assert len(result.scores) == 4  # every statement kept, the other products' included


def test_several_matching_products_take_the_highest_vendor_score_never_a_lower_one() -> None:
    nist = _score(CvssSource.NIST, V31)
    result = effective([nist, *_vex()], WIDGET)  # EXP-1's 9.8 and EXP-2's 4.7 both match
    assert (result.source, result.score) == (CvssSource.VENDOR, Decimal("9.8"))
    low_first = effective([*reversed(_vex()), nist], WIDGET)
    assert low_first.score == Decimal("9.8")  # order of the statements decides nothing


def test_with_no_matching_product_the_normal_order_applies_among_unscoped_statements() -> None:
    nist, cna = _score(CvssSource.NIST, V31), _score(CvssSource.CNA, V31_CRIT)
    for package in (UNSCORED, None):
        result = effective([*_vex(), cna, nist], package)
        assert (result.source, result.score) == (CvssSource.NIST, Decimal("8.1"))
        assert {s.source for s in result.eligible} == {CvssSource.NIST, CvssSource.CNA}
        assert len(result.scores) == 5  # the vendor's scoped statements are kept, unselected


def test_scores_scoped_only_to_other_products_select_nothing() -> None:
    result = effective(_vex(), UNSCORED)
    assert result.chosen is None and result.eligible == () and len(result.scores) == 3


def test_a_vendor_cve_wide_record_keeps_its_place_in_the_normal_order() -> None:
    wide = _score(CvssSource.VENDOR, V31_CRIT)  # no product scope
    adp = _score(CvssSource.ADP, V31)
    assert effective([wide, adp, *_vex()], UNSCORED).source is CvssSource.ADP
    assert effective([wide, *_vex()], UNSCORED).chosen == wide


def test_a_matching_vendor_score_wins_whatever_its_version_and_3x_comes_first() -> None:
    v4 = _score(CvssSource.VENDOR, V40, product_scope=_scope(("w", "pkg:npm/example-widget", None)))
    v31 = _score(
        CvssSource.VENDOR, V31, product_scope=_scope(("w", "pkg:npm/example-widget", None))
    )
    nist = _score(CvssSource.NIST, V31_CRIT)
    assert effective([nist, v4], WIDGET).chosen == v4
    assert effective([nist, v4, v31], WIDGET).chosen == v31  # 3.x before 4.0, even lower


def test_the_v4_beside_the_choice_is_an_eligible_one() -> None:
    other = _score(CvssSource.VENDOR, V40, product_scope=_scope(("o", "pkg:npm/other", None)))
    assert effective([other], WIDGET).v4 is None
    assert effective([other], FindingPackage(ecosystem="npm", name="other")).v4 == other


def test_selection_passes_the_package_through() -> None:
    picked = selection(_vex(), None, None, reported=True, document="occurrence:1", package=GADGET)
    assert picked.score == Decimal("4.4")
    unreported = selection(_vex(), None, None, reported=False, document="", package=GADGET)
    assert unreported.chosen is None


@pytest.mark.parametrize(
    ("purl", "package", "matches"),
    [
        # the purl type of the finding's ecosystem and its canonical name (D33)
        ("pkg:npm/example-widget", WIDGET, True),
        ("pkg:npm/Example-Widget", WIDGET, True),  # npm names compare lower-case
        ("pkg:npm/example-widget@1.2.3", GADGET, False),
        ("pkg:pypi/Example_Widget", FindingPackage(ecosystem="pypi", name="example-widget"), True),
        ("pkg:npm/%40scope/widget", FindingPackage(ecosystem="npm", name="@scope/widget"), True),
        ("pkg:pypi/example-widget", WIDGET, False),  # another ecosystem
        # a versioned product purl matches the version-less finding
        ("pkg:npm/example-gadget@4.0.0", GADGET, True),
        # a distribution's package is told apart by its namespace, so needs its distribution
        ("pkg:rpm/example/openssl", FindingPackage(ecosystem="rpm", name="openssl"), False),
        ("pkg:rpm/example/openssl?arch=src", OPENSSL, True),
        ("pkg:rpm/other-distro/openssl", OPENSSL, False),
        ("pkg:rpm/Example/openssl", OPENSSL, True),  # a distro namespace ignores case
        ("pkg:rpm/example/openssl?arch=x86_64&distro=example-9", OPENSSL, True),  # qualifiers
        ("pkg:deb/example/openssl", OPENSSL, False),  # another type
        ("not a purl", WIDGET, False),
    ],
)
def test_a_scored_products_purl_matches_the_findings_package(
    purl: str, package: FindingPackage, matches: bool
) -> None:
    assert covers(_scope(("pkg", purl, None)), package) is matches


def test_neither_a_cpe_nor_the_platform_end_of_a_relationship_matches_a_package() -> None:
    by_platform = CvssProductScope.model_validate(
        {
            "scored": ["P:x"],
            "products": {
                "P": {"purl": "pkg:npm/example-widget", "cpe": None, "relationship": None},
                "x": {"purl": "pkg:npm/unrelated", "cpe": None, "relationship": None},
                "P:x": {
                    "purl": None,
                    "cpe": None,
                    "relationship": {
                        "category": "installed_on",
                        "product_reference": "x",
                        "relates_to_product_reference": "P",
                    },
                },
            },
        }
    )
    assert not covers(by_platform, WIDGET)  # the package is the platform end here
    cpe_only = _scope(("pkg", None, "cpe:/a:example:widget"))
    assert not covers(cpe_only, WIDGET)
    assert not covers(_scope(("pkg", "pkg:npm/example-widget", None)), None)


def test_a_relationship_cycle_ends_the_walk() -> None:
    looped = CvssProductScope.model_validate(
        {
            "scored": ["a"],
            "products": {
                "a": {
                    "purl": None,
                    "cpe": None,
                    "relationship": {
                        "category": "default_component_of",
                        "product_reference": "a",
                        "relates_to_product_reference": "a",
                    },
                }
            },
        }
    )
    assert not covers(looped, WIDGET)


def test_two_vendors_are_two_authorities_one_vendors_two_products_are_not() -> None:
    scope = _scope(("w", "pkg:npm/example-widget", None))
    high = _score(CvssSource.VENDOR, V31_CRIT, product_scope=scope)
    low = _score(CvssSource.VENDOR, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")
    assert not conflicting([high, low])  # one vendor
    other = _score(
        CvssSource.VENDOR, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", publisher=OTHER_VENDOR
    )
    assert conflicting([high, other])  # two namespaces, two bands


def test_a_conflict_counts_only_the_statements_eligible_for_the_finding() -> None:
    nist = _score(CvssSource.NIST, V31_CRIT)  # critical
    medium_elsewhere = effective([nist, *_vex()], UNSCORED)
    assert not conflicting(medium_elsewhere.eligible)  # the vendor's medium scores other products
    gadget = effective([nist, *_vex()], GADGET)
    assert conflicting(gadget.eligible)  # its own product's medium against NIST's critical


def test_a_case_insensitive_purl_type_matches_its_packages_spelling() -> None:
    """packageurl spells `github` purls lower case; the actions ecosystem keeps the case."""
    action = FindingPackage(ecosystem="actions", name="Example-Org/setup-widget")
    assert covers(_scope(("a", "pkg:github/example-org/setup-widget", None)), action)


def test_a_package_outside_the_ecosystem_vocabulary_never_matches() -> None:
    """A stored package's ecosystem is free text (an SBOM's); one no purl type names can't
    match, so the normal order applies rather than a guessed vendor score."""
    stray = FindingPackage.of("NPM", "example-widget", None)
    assert stray is None
    assert not covers(_scope(("w", "pkg:npm/example-widget", None)), stray)
    assert effective(_vex(), stray).chosen is None
    with pytest.raises(PydanticValidationError):
        FindingPackage(ecosystem="NPM", name="example-widget")  # type: ignore[arg-type]


MAVEN = "pkg:maven/org.example/Widget"


@pytest.mark.parametrize(
    ("package", "matches"),
    [
        (FindingPackage(ecosystem="maven", name="org.example:Widget"), True),
        (FindingPackage(ecosystem="maven", name="org.example:widget"), False),
    ],
)
def test_a_case_sensitive_purl_type_never_matches_another_case(
    package: FindingPackage, matches: bool
) -> None:
    """Maven keeps its artifacts' case: `Widget` and `widget` are two artifacts."""
    assert covers(_scope(("m", MAVEN, None)), package) is matches


V21_VEX = EXAMPLE_VEX.with_name("csaf-2.1-example-vendor-CVE-2099-0101.json")
LIB = "pkg:rpm/example/example-lib"


@pytest.mark.parametrize(
    ("package", "selected"),
    [
        (FindingPackage(ecosystem="rpm", name="example-lib", distribution="example"), "7.5"),
        (FindingPackage(ecosystem="rpm", name="example-lib", distribution="example-b"), None),
        (FindingPackage(ecosystem="rpm", name="example-lib"), None),  # no distribution
        (WIDGET, "9.8"),  # through two paths: the highest
        (GADGET, None),  # its only score is another party's, quoted
        (FindingPackage(ecosystem="docker", name="example-image"), None),
    ],
)
def test_a_csaf_21_documents_scores_select_for_their_own_packages(
    package: FindingPackage, selected: str | None
) -> None:
    """The image is a path's platform node, never its component, so its score isn't the
    image's; the library is its distribution's package whatever its qualifiers (D33)."""
    chosen = effective(csaf_scores(V21_VEX.read_bytes(), "CVE-2099-0101"), package).chosen
    assert (chosen.score if chosen is not None else None) == (
        Decimal(selected) if selected is not None else None
    )


def test_a_scope_is_indexed_once_however_many_findings_it_is_selected_for() -> None:
    from unittest import mock

    from traust_core.v1.models.purl import Purl

    scores = _vex()
    stated = sum(
        1
        for s in scores
        if s.product_scope is not None
        for p in s.product_scope.products.values()
        if p.purl is not None
    )
    with mock.patch.object(Purl, "try_parse", side_effect=Purl.try_parse) as parsed:
        for _ in range(50):
            effective(scores, WIDGET)
            effective(scores, GADGET)
    assert parsed.call_count <= stated  # each scope's purls once


def test_a_long_shared_chain_is_indexed_in_proportion_to_its_products() -> None:
    """Many scored products made of one long chain: a lookup walks up from the products naming
    the package, never down every scored product's chain."""
    length, scored = 300, 300
    products: dict[str, object] = {"c0": {"purl": "pkg:npm/example-leaf"}}
    for n in range(1, length):
        link = {
            "category": "default_component_of",
            "product_reference": f"c{n - 1}",
            "relates_to_product_reference": "PLATFORM",
        }
        products[f"c{n}"] = {"purl": f"pkg:npm/example-part-{n}", "relationship": link}
    products["PLATFORM"] = {"cpe": "cpe:/o:example:platform:1"}
    for n in range(scored):
        link = {
            "category": "default_component_of",
            "product_reference": f"c{length - 1}",
            "relates_to_product_reference": "PLATFORM",
        }
        products[f"s{n}"] = {"relationship": link}
    scope = CvssProductScope.model_validate(
        {"scored": [f"s{n}" for n in range(scored)], "products": products}
    )
    leaf = FindingPackage(ecosystem="npm", name="example-leaf")
    assert len(matched(scope, leaf)) == scored
    assert matched(scope, FindingPackage(ecosystem="npm", name="example-none")) == frozenset()
    assert sum(len(found) for found in scope.packages.values()) == length


def test_a_scopes_index_is_released_with_its_build() -> None:
    import gc
    from uuid import uuid4

    from traust_core.v1.models.purl import Purl

    tag = f"example-gone-{uuid4().hex[:8]}"
    scope = _scope(*((f"p{n}", f"pkg:npm/{tag}-{n}", None) for n in range(20)))
    assert matched(scope, FindingPackage(ecosystem="npm", name=f"{tag}-3")) == {"PLATFORM:p3"}
    del scope
    gc.collect()
    alive = [o for o in gc.get_objects() if isinstance(o, Purl) and o.name.startswith(tag)]
    assert alive == []


@pytest.mark.parametrize(
    ("package", "matches"),
    [
        (FindingPackage(ecosystem="nuget", name="Example.Widget"), True),
        (FindingPackage(ecosystem="nuget", name="example.widget"), True),
        (FindingPackage(ecosystem="nuget", name="EXAMPLE.widget"), True),
        (FindingPackage(ecosystem="nuget", name="Example.Gadget"), False),
    ],
)
def test_a_nuget_id_matches_whatever_its_case(package: FindingPackage, matches: bool) -> None:
    """NuGet resolves package ids without regard to case."""
    assert covers(_scope(("n", "pkg:nuget/Example.Widget", None)), package) is matches


def test_each_of_a_products_alternative_purls_matches() -> None:
    lib = "pkg:rpm/example/example-lib?arch=x86_64"
    scope = CvssProductScope.model_validate(
        {
            "scored": ["lib"],
            "products": {
                "lib": {"purl": f"{lib}&rpmmod=s:1", "alternatives": [f"{lib}&rpmmod=s:2"]}
            },
        }
    )

    def finding(distribution: str) -> FindingPackage:
        return FindingPackage(ecosystem="rpm", name="example-lib", distribution=distribution)

    assert covers(scope, finding("example"))  # either module stream: qualifiers aren't matched
    assert not covers(scope, finding("example-b"))


HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
LOW = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
LIBEXAMPLE = "pkg:rpm/vendor-a/libexample"


@pytest.mark.parametrize(("distribution", "vendors"), [("vendor-a", True), ("vendor-b", False)])
def test_a_vendor_product_matches_on_type_name_and_distribution_never_qualifiers(
    distribution: str, vendors: bool
) -> None:
    """D33: vendor-a scores its x86_64 build higher than its aarch64 one. A vendor-a finding
    on libexample matches both and takes the higher; a vendor-b finding matches neither and
    follows the normal order."""
    x86 = _score(
        CvssSource.VENDOR, HIGH, product_scope=_scope(("x", f"{LIBEXAMPLE}?arch=x86_64", None))
    )
    arm = _score(
        CvssSource.VENDOR, LOW, product_scope=_scope(("a", f"{LIBEXAMPLE}?arch=aarch64", None))
    )
    nist = _score(CvssSource.NIST, V31)
    package = FindingPackage(ecosystem="rpm", name="libexample", distribution=distribution)
    chosen = effective([arm, nist, x86], package).chosen
    assert chosen is not None
    expected = x86 if vendors else nist
    assert (chosen.source, chosen.vector) == (expected.source, expected.vector)
    assert chosen.score == cvss_computed_score(expected.vector)
    assert cvss_computed_score(HIGH) > cvss_computed_score(LOW)  # type: ignore[operator]
