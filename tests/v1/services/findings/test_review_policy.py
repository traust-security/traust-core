"""The countersign terms, the auto-accept bar and the salted audit valve."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

import pytest

from traust_core.v1.models.findings import Decision
from traust_core.v1.models.vocabulary import Severity, Validity
from traust_core.v1.services.findings.review import (
    SHIPPED_TERMS,
    CountersignConfig,
    CountersignTerms,
    ReviewPolicy,
)

KEYS = [f"statement-{i}" for i in range(1000)]


def auto_fp(key: str, **kw: object) -> Decision:
    values: dict[str, object] = {
        "finding_id": UUID(int=1),
        "statement_key": key,
        "validity": "false_positive",
        "auto_accept_tier": True,
        "occurred_at": datetime(2026, 10, 23, tzinfo=UTC),
    }
    return Decision(**{**values, **kw})  # type: ignore[arg-type]


def sampled(policy: ReviewPolicy) -> set[str]:
    return {k for k in KEYS if policy.needs_signoff(auto_fp(k)) is not None}


def test_a_salted_valve_samples_about_one_in_ten_and_the_same_keys_every_time() -> None:
    first = sampled(ReviewPolicy("s3cret"))
    assert len(first) == 108
    assert sampled(ReviewPolicy("s3cret")) == first


def test_the_salt_decides_which_keys_are_sampled() -> None:
    assert sampled(ReviewPolicy("other")) != sampled(ReviewPolicy("s3cret"))


def test_without_a_salt_every_auto_accepted_false_positive_is_audited() -> None:
    assert len(sampled(ReviewPolicy())) == len(KEYS)


def test_unsampled_machine_refutations_still_need_an_analyst() -> None:
    policy = ReviewPolicy()
    assert policy.needs_signoff(auto_fp("k", auto_accept_tier=False)) == "analyst_review"
    assert policy.needs_signoff(auto_fp("k", validity="confirmed")) is None
    assert policy.needs_signoff(auto_fp("k", actor="human:reviewer")) is None


PRODUCT_A, PRODUCT_B = UUID(int=0xA), UUID(int=0xB)
REPOSITORY = UUID(int=0xC)
VOTES = {"true_positive": 0, "hardening": 0, "false_positive": 2, "not_affected": 0}


def bar(**kw: object) -> dict[str, object]:
    return {"false_positive": {"auto_accept": kw}}


def resolved(
    countersign: dict[str, object] | None = None, products: Collection[UUID] = ()
) -> CountersignTerms:
    config = CountersignConfig.model_validate(countersign or {})
    return ReviewPolicy(countersign=config).terms(REPOSITORY, products)


def test_the_shipped_terms_are_todays_rules() -> None:
    assert (
        resolved()
        == SHIPPED_TERMS
        == CountersignTerms(
            auto_accept=True,
            min_votes=2,
            min_confidence=8,
            claimed_severities=frozenset({Severity.LOW, Severity.INFORMATIONAL}),
            require_clean_citations=True,
            allow_dissent=False,
            audit_one_in=10,
            validation_auto_accept=False,
        )
    )


@pytest.mark.parametrize(
    ("countersign", "products", "expected"),
    [
        ({"default": {"audit_one_in": 5}}, (), {"audit_one_in": 5}),
        ({"default": bar(min_votes=3)}, (), {"min_votes": 3}),
        ({"default": {"false_positive": {"auto_accept": False}}}, (), {"auto_accept": False}),
        (
            {"default": {"audit_one_in": 5}, "products": {str(PRODUCT_A): {"audit_one_in": 3}}},
            (PRODUCT_A,),
            {"audit_one_in": 3},
        ),
        (
            {"default": {"audit_one_in": 5}, "products": {str(PRODUCT_A): {"audit_one_in": 3}}},
            (PRODUCT_B,),
            {"audit_one_in": 5},
        ),
        (
            {"products": {str(PRODUCT_A): bar(min_confidence=9)}},
            (PRODUCT_A,),
            {"min_confidence": 9},
        ),
        (
            {
                "default": {"false_positive": {"auto_accept": False}},
                "products": {str(PRODUCT_A): bar()},
            },
            (PRODUCT_A,),
            {},
        ),
        (
            {"repositories": {str(REPOSITORY): bar(claimed_severities=["informational"])}},
            (),
            {"claimed_severities": frozenset({Severity.INFORMATIONAL})},
        ),
        (
            {"repositories": {str(UUID(int=0xD)): {"audit_one_in": 1}}},
            (),
            {},
        ),
    ],
    ids=[
        "default-rate",
        "default-partial-bar-inherits",
        "default-no-auto-accept",
        "product-overrides-default",
        "unrelated-product-ignored",
        "product-partial-bar-inherits",
        "product-bar-re-enables-over-default-false",
        "repository-partial-bar",
        "other-repository-ignored",
    ],
)
def test_terms_resolve_per_condition(
    countersign: dict[str, object], products: tuple[UUID, ...], expected: dict[str, object]
) -> None:
    assert resolved(countersign, products) == replace(SHIPPED_TERMS, **expected)


def test_the_strictest_value_among_a_repositorys_products_wins() -> None:
    countersign = {
        "default": {"audit_one_in": 50, **bar(min_votes=5)},
        "products": {
            str(PRODUCT_A): {
                "audit_one_in": 4,
                **bar(
                    min_votes=3,
                    min_confidence=9,
                    claimed_severities=["low", "informational", "medium"],
                    require_clean_citations=False,
                    allow_dissent=True,
                ),
            },
            str(PRODUCT_B): {
                "audit_one_in": 7,
                **bar(
                    min_votes=2,
                    min_confidence=8.5,
                    claimed_severities=["informational", "medium"],
                    require_clean_citations=True,
                    allow_dissent=False,
                ),
            },
        },
    }
    assert resolved(countersign, (PRODUCT_A, PRODUCT_B)) == CountersignTerms(
        auto_accept=True,
        min_votes=3,
        min_confidence=9,
        claimed_severities=frozenset({Severity.INFORMATIONAL, Severity.MEDIUM}),
        require_clean_citations=True,
        allow_dissent=False,
        audit_one_in=4,
    )


def test_a_product_that_disables_auto_accept_beats_any_other_products_bar() -> None:
    countersign = {
        "products": {
            str(PRODUCT_A): {"false_positive": {"auto_accept": False}},
            str(PRODUCT_B): bar(min_votes=1),
        }
    }
    terms = resolved(countersign, (PRODUCT_A, PRODUCT_B))
    # product A's own min_votes is the shipped 2: each product's value counts, set or not
    assert (terms.auto_accept, terms.min_votes) == (False, 2)


def test_an_unset_product_holds_the_floor_at_a_stricter_default() -> None:
    countersign = {
        "default": {"audit_one_in": 2, **bar(min_votes=4)},
        "products": {str(PRODUCT_A): {"audit_one_in": 20, **bar(min_votes=1)}},
    }
    assert resolved(countersign, (PRODUCT_A, PRODUCT_B)) == replace(
        SHIPPED_TERMS, audit_one_in=2, min_votes=4
    )
    assert resolved(countersign, (PRODUCT_A,)) == replace(
        SHIPPED_TERMS, audit_one_in=20, min_votes=1
    )


def test_products_set_only_the_conditions_they_name() -> None:
    countersign = {
        "default": {"audit_one_in": 20},
        "products": {str(PRODUCT_A): {"audit_one_in": 3}, str(PRODUCT_B): bar(min_votes=4)},
    }
    assert resolved(countersign, (PRODUCT_A, PRODUCT_B)) == replace(
        SHIPPED_TERMS, audit_one_in=3, min_votes=4
    )


def loosened(countersign: dict[str, object], products: Collection[UUID] = ()) -> list[str]:
    config = CountersignConfig.model_validate(countersign)
    return ReviewPolicy(countersign=config).loosened(REPOSITORY, products)


def test_a_repository_never_loosens_its_products_floor() -> None:
    countersign = {
        "products": {str(PRODUCT_A): {"false_positive": {"auto_accept": False}, "audit_one_in": 2}},
        "repositories": {
            str(REPOSITORY): {"audit_one_in": 10, **bar(min_votes=1, allow_dissent=True)}
        },
    }
    assert resolved(countersign, (PRODUCT_A,)) == replace(
        SHIPPED_TERMS, auto_accept=False, audit_one_in=2
    )
    assert loosened(countersign, (PRODUCT_A,)) == [
        "false_positive.auto_accept",
        "false_positive.auto_accept.min_votes",
        "false_positive.auto_accept.allow_dissent",
        "audit_one_in",
    ]


def test_a_repository_tightens_its_products_floor() -> None:
    countersign = {
        "products": {str(PRODUCT_A): {"audit_one_in": 5, **bar(min_votes=3)}},
        "repositories": {
            str(REPOSITORY): {
                "audit_one_in": 1,
                **bar(min_confidence=9.5, claimed_severities=["informational"]),
            }
        },
    }
    assert resolved(countersign, (PRODUCT_A,)) == replace(
        SHIPPED_TERMS,
        min_votes=3,
        min_confidence=9.5,
        claimed_severities=frozenset({Severity.INFORMATIONAL}),
        audit_one_in=1,
    )
    assert loosened(countersign, (PRODUCT_A,)) == []


@pytest.mark.parametrize(
    ("own", "expected", "looser"),
    [
        ({"audit_one_in": 2}, {"audit_one_in": 2}, []),
        ({"audit_one_in": 10}, {"audit_one_in": 5}, ["audit_one_in"]),
        (
            bar(claimed_severities=["low", "medium"]),
            {"audit_one_in": 5, "claimed_severities": frozenset({Severity.LOW})},
            ["false_positive.auto_accept.claimed_severities"],
        ),
    ],
    ids=["tightens", "loosens-rate", "loosens-severities"],
)
def test_a_repository_in_no_product_has_the_default_as_its_floor(
    own: dict[str, object], expected: dict[str, object], looser: list[str]
) -> None:
    countersign = {"default": {"audit_one_in": 5}, "repositories": {str(REPOSITORY): own}}
    assert resolved(countersign) == replace(SHIPPED_TERMS, **expected)
    assert loosened(countersign) == looser


def test_only_product_policies_need_the_products_of_a_repository() -> None:
    assert not ReviewPolicy().reads_products
    config = CountersignConfig.model_validate({"repositories": {str(REPOSITORY): {}}})
    assert not ReviewPolicy(countersign=config).reads_products
    config = CountersignConfig.model_validate({"products": {str(PRODUCT_A): {}}})
    assert ReviewPolicy(countersign=config).reads_products


@pytest.mark.parametrize(
    ("terms", "votes", "confidence", "claimed", "lint_clean", "auto"),
    [
        (SHIPPED_TERMS, VOTES, 8, "low", True, True),
        (SHIPPED_TERMS, VOTES, 8, " Informational ", True, True),
        (SHIPPED_TERMS, {**VOTES, "false_positive": 1}, 9, "low", True, False),
        (SHIPPED_TERMS, {**VOTES, "true_positive": 1}, 9, "low", True, False),
        (SHIPPED_TERMS, {**VOTES, "hardening": 1}, 9, "low", True, False),
        (SHIPPED_TERMS, {**VOTES, "not_affected": 1}, 9, "low", True, False),
        (SHIPPED_TERMS, VOTES, 7.9, "low", True, False),
        (SHIPPED_TERMS, VOTES, None, "low", True, False),
        (SHIPPED_TERMS, VOTES, 9, "medium", True, False),
        (SHIPPED_TERMS, VOTES, 9, None, True, False),
        (SHIPPED_TERMS, VOTES, 9, "low", False, False),
        (SHIPPED_TERMS, {}, 9, "low", True, False),
        (replace(SHIPPED_TERMS, auto_accept=False), VOTES, 10, "low", True, False),
        (
            replace(SHIPPED_TERMS, allow_dissent=True),
            {**VOTES, "true_positive": 1},
            9,
            "low",
            True,
            True,
        ),
        (
            replace(SHIPPED_TERMS, allow_dissent=True),
            {**VOTES, "hardening": 2},
            9,
            "low",
            True,
            True,
        ),
        (
            replace(SHIPPED_TERMS, allow_dissent=True),
            {**VOTES, "not_affected": 1},
            9,
            "low",
            True,
            True,
        ),
        (replace(SHIPPED_TERMS, require_clean_citations=False), VOTES, 9, "low", False, True),
        (replace(SHIPPED_TERMS, min_votes=3), VOTES, 9, "low", True, False),
        (replace(SHIPPED_TERMS, min_confidence=9.5), VOTES, 9, "low", True, False),
        (replace(SHIPPED_TERMS, min_confidence=0), VOTES, None, "low", True, True),
        (
            replace(SHIPPED_TERMS, claimed_severities=frozenset({Severity.MEDIUM})),
            VOTES,
            9,
            "medium",
            True,
            True,
        ),
        (replace(SHIPPED_TERMS, claimed_severities=frozenset()), VOTES, 9, "low", True, False),
    ],
)
def test_the_auto_accept_bar_follows_the_terms(
    terms: CountersignTerms,
    votes: dict[str, int],
    confidence: float | None,
    claimed: str | None,
    lint_clean: bool,
    auto: bool,
) -> None:
    assert ReviewPolicy().auto_accepts(terms, votes, confidence, claimed, lint_clean) is auto


def test_audit_one_in_sets_the_sample_rate() -> None:
    policy = ReviewPolicy("s3cret")

    def sampled_at(one_in: int) -> set[str]:
        terms = replace(SHIPPED_TERMS, audit_one_in=one_in)
        return {k for k in KEYS if policy.needs_signoff(auto_fp(k), terms) is not None}

    assert sampled_at(10) == sampled(policy)
    assert sampled_at(1) == set(KEYS)
    assert 0 < len(sampled_at(100)) < len(sampled_at(10))


def test_without_a_salt_every_auto_accept_is_audited_whatever_the_rate() -> None:
    terms = replace(SHIPPED_TERMS, audit_one_in=1000)
    assert all(ReviewPolicy().needs_signoff(auto_fp(k), terms) for k in KEYS[:50])


VALIDATION = {"validation_refutation": {"auto_accept": True}}
VALIDATION_OFF = {"validation_refutation": {"auto_accept": False}}


@pytest.mark.parametrize(
    ("countersign", "products", "on", "looser"),
    [
        ({"default": VALIDATION}, (), True, []),
        ({"products": {str(PRODUCT_A): VALIDATION}}, (PRODUCT_A,), True, []),
        ({"products": {str(PRODUCT_A): VALIDATION}}, (PRODUCT_A, PRODUCT_B), False, []),
        (
            {"products": {str(PRODUCT_A): VALIDATION, str(PRODUCT_B): VALIDATION_OFF}},
            (PRODUCT_A, PRODUCT_B),
            False,
            [],
        ),
        ({"default": VALIDATION, "repositories": {str(REPOSITORY): VALIDATION_OFF}}, (), False, []),
        (
            {"repositories": {str(REPOSITORY): VALIDATION}},
            (),
            False,
            ["validation_refutation.auto_accept"],
        ),
    ],
    ids=[
        "default-on",
        "product-on",
        "unset-product-holds-off",
        "off-beats-on",
        "repository-tightens",
        "repository-cannot-loosen",
    ],
)
def test_validation_auto_accept_is_strictest_off_under_the_floor(
    countersign: dict[str, object], products: tuple[UUID, ...], on: bool, looser: list[str]
) -> None:
    assert resolved(countersign, products).validation_auto_accept is on
    assert loosened(countersign, products) == looser


@pytest.mark.parametrize(
    ("enabled", "validity", "stamped"),
    [
        (True, "false_positive", True),
        (True, "not_affected", False),
        (True, "confirmed", False),
        (False, "false_positive", False),
    ],
)
def test_only_a_validation_false_positive_takes_the_tier(
    enabled: bool, validity: str, stamped: bool
) -> None:
    terms = replace(SHIPPED_TERMS, validation_auto_accept=enabled)
    assert ReviewPolicy().validation_auto_accepts(terms, validity) is stamped


def na_bar(**kw: object) -> dict[str, object]:
    return {"not_affected": {"auto_accept": kw}}


def na(**kw: object) -> dict[str, object]:
    return {f"not_affected_{name}": value for name, value in kw.items()}


@pytest.mark.parametrize(
    ("countersign", "products", "expected", "looser"),
    [
        ({}, (), {}, []),
        ({"default": na_bar()}, (), na(auto_accept=True), []),
        ({"default": na_bar(min_votes=3)}, (), na(auto_accept=True, min_votes=3), []),
        (
            {
                "products": {
                    str(PRODUCT_A): {"not_affected": {"auto_accept": False}},
                    str(PRODUCT_B): na_bar(min_votes=1),
                }
            },
            (PRODUCT_A, PRODUCT_B),
            {},
            [],
        ),
        (
            {
                "products": {
                    str(PRODUCT_A): na_bar(
                        min_votes=3,
                        min_confidence=9,
                        claimed_severities=["low", "informational", "medium"],
                        require_clean_citations=False,
                        allow_dissent=True,
                    ),
                    str(PRODUCT_B): na_bar(
                        min_votes=2,
                        min_confidence=8.5,
                        claimed_severities=["informational", "medium"],
                        require_clean_citations=True,
                        allow_dissent=False,
                    ),
                }
            },
            (PRODUCT_A, PRODUCT_B),
            na(
                auto_accept=True,
                min_votes=3,
                min_confidence=9,
                claimed_severities=frozenset({Severity.INFORMATIONAL, Severity.MEDIUM}),
                require_clean_citations=True,
                allow_dissent=False,
            ),
            [],
        ),
        (
            {"products": {str(PRODUCT_A): na_bar()}},
            (PRODUCT_A, PRODUCT_B),
            {},
            [],
        ),
        (
            {"default": na_bar(), "repositories": {str(REPOSITORY): na_bar(min_confidence=9.5)}},
            (),
            na(auto_accept=True, min_confidence=9.5),
            [],
        ),
        (
            {"repositories": {str(REPOSITORY): na_bar(min_votes=1, allow_dissent=True)}},
            (),
            {},
            [
                "not_affected.auto_accept",
                "not_affected.auto_accept.min_votes",
                "not_affected.auto_accept.allow_dissent",
            ],
        ),
        (
            {"default": na_bar(), "repositories": {str(REPOSITORY): na_bar(min_votes=1)}},
            (),
            na(auto_accept=True),
            ["not_affected.auto_accept.min_votes"],
        ),
    ],
    ids=[
        "shipped-off",
        "default-bar-on",
        "default-partial-bar-inherits",
        "false-beats-any-bar",
        "field-wise-strictest",
        "unset-product-holds-off",
        "repository-tightens",
        "repository-cannot-switch-it-on",
        "repository-cannot-loosen-the-bar",
    ],
)
def test_the_not_affected_bar_resolves_strictest_under_the_floor(
    countersign: dict[str, object],
    products: tuple[UUID, ...],
    expected: dict[str, object],
    looser: list[str],
) -> None:
    assert resolved(countersign, products) == replace(SHIPPED_TERMS, **expected)
    assert loosened(countersign, products) == looser


LOWER = {"cvss_lowering": {"countersign": False}}
LOWER_ON = {"cvss_lowering": {"countersign": True}}


@pytest.mark.parametrize(
    ("countersign", "products", "required", "looser"),
    [
        ({}, (), True, []),
        ({"default": LOWER}, (), False, []),
        ({"products": {str(PRODUCT_A): LOWER}}, (PRODUCT_A,), False, []),
        ({"products": {str(PRODUCT_A): LOWER}}, (PRODUCT_A, PRODUCT_B), True, []),
        (
            {"products": {str(PRODUCT_A): LOWER, str(PRODUCT_B): LOWER_ON}},
            (PRODUCT_A, PRODUCT_B),
            True,
            [],
        ),
        ({"default": LOWER, "repositories": {str(REPOSITORY): LOWER_ON}}, (), True, []),
        (
            {"repositories": {str(REPOSITORY): LOWER}},
            (),
            True,
            ["cvss_lowering.countersign"],
        ),
    ],
    ids=[
        "shipped-required",
        "default-waives",
        "product-waives",
        "unset-product-holds-required",
        "required-beats-waived",
        "repository-tightens",
        "repository-cannot-loosen",
    ],
)
def test_the_lowering_countersign_is_strictest_required_under_the_floor(
    countersign: dict[str, object], products: tuple[UUID, ...], required: bool, looser: list[str]
) -> None:
    assert resolved(countersign, products).cvss_lowering_countersign is required
    assert loosened(countersign, products) == looser


NA_VOTES = {"true_positive": 0, "hardening": 0, "false_positive": 0, "not_affected": 2}
NA_ON = replace(SHIPPED_TERMS, not_affected_auto_accept=True)


@pytest.mark.parametrize(
    ("terms", "votes", "validity", "auto"),
    [
        (SHIPPED_TERMS, NA_VOTES, "not_affected", False),
        (NA_ON, NA_VOTES, "not_affected", True),
        (NA_ON, {**NA_VOTES, "false_positive": 1}, "not_affected", False),
        (NA_ON, {**NA_VOTES, "not_affected": 1}, "not_affected", False),
        (replace(NA_ON, not_affected_allow_dissent=True), {**NA_VOTES, "true_positive": 1},
         "not_affected", True),
        (replace(NA_ON, not_affected_min_votes=3), NA_VOTES, "not_affected", False),
        (replace(NA_ON, auto_accept=False), NA_VOTES, "not_affected", True),
        (NA_ON, NA_VOTES, "false_positive", False),
        (NA_ON, NA_VOTES, "confirmed", False),
    ],
    ids=[
        "shipped-off",
        "bar-met",
        "a-false-positive-vote-is-dissent",
        "too-few-votes",
        "dissent-allowed",
        "own-min-votes",
        "independent-of-the-fp-bar",
        "fp-votes-are-not-na-votes",
        "no-bar-for-a-confirmation",
    ],
)  # fmt: skip
def test_the_not_affected_bar_counts_its_own_votes(
    terms: CountersignTerms, votes: dict[str, int], validity: str, auto: bool
) -> None:
    policy = ReviewPolicy()
    assert policy.auto_accepts(terms, votes, 9, "low", True, Validity(validity)) is auto


def test_a_waived_not_affected_goes_through_the_audit_valve_never_to_an_analyst() -> None:
    machine_na = auto_fp("k", validity="not_affected", auto_accept_tier=False)
    assert ReviewPolicy().needs_signoff(machine_na) == "analyst_review"
    assert ReviewPolicy().needs_signoff(machine_na, waived=True) == "fp_audit_valve"
    salted = ReviewPolicy("s3cret")
    keys = {
        k
        for k in KEYS
        if salted.needs_signoff(auto_fp(k, validity="not_affected", auto_accept_tier=False),
                                waived=True)
    }  # fmt: skip
    assert keys == sampled(salted)
