"""CVSS scores as each advisory source states them, read from its stored document."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from functools import cached_property
from typing import TYPE_CHECKING, Annotated, Literal, Self, TypeVar
from urllib.parse import SplitResult, unquote, urlsplit
from uuid import UUID

import pydantic
from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError
from pydantic import Field, StrictBool, StrictFloat, StrictInt, StrictStr

from traust_core.v1 import contracts
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.base import Dto, Model
from traust_core.v1.models.values import canonical_decimal
from traust_core.v1.models.vocabulary import Ecosystem, Severity

if TYPE_CHECKING:
    from traust_core.v1.models.purl import Purl


class CvssSource(StrEnum):
    """Who stated a score, in ranking order."""

    NIST = "nist"
    GHSA = "ghsa"
    CNA = "cna"
    ADP = "adp"
    VENDOR = "vendor"
    SCANNER = "scanner"


class VexStatus(StrEnum):
    """A vendor's status for one of its products, as its CSAF VEX `product_status` states it."""

    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"


class CsafFlagLabel(StrEnum):
    """CSAF's flag labels: why a vendor's product is not affected."""

    COMPONENT_NOT_PRESENT = "component_not_present"
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    )
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"


log = logging.getLogger(__name__)

# the vendor source's value before traust-contracts#214, in builds stored before it
LEGACY_VENDOR_SOURCE = "red-hat"


def _current_source(value: object) -> object:
    return CvssSource.VENDOR.value if value == LEGACY_VENDOR_SOURCE else value


# who stated a score, as a stored view reads it: one written before traust-contracts#214 named
# the vendor source by its old value, which reads as `vendor`
StoredCvssSource = Annotated[CvssSource, pydantic.BeforeValidator(_current_source)]


CvssVersion = Literal["3.0", "3.1", "4.0"]

_VECTOR: dict[CvssVersion, re.Pattern[str]] = {
    "3.0": re.compile(r"CVSS:3\.0(/[A-Z]{1,3}:[A-Z])+"),
    "3.1": re.compile(r"CVSS:3\.1(/[A-Z]{1,3}:[A-Z])+"),
    "4.0": re.compile(r"CVSS:4\.0(/[A-Z]{1,3}:[A-Za-z]{1,5})+"),
}
# The spec's 4.0 metric order, which the library doesn't check; it refuses every other malformation.
_V4_ORDER = (
    *("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA", "E", "CR", "IR", "AR"),
    *("MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"),
    *("S", "AU", "R", "V", "RE", "U"),
)
_DECIMAL = re.compile(r"\d{1,2}(\.\d{1,3})?")
# an absolute URI, as the contract's `cvss_publisher` namespace is one: a scheme, then no space
_ABSOLUTE_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:\S+")
_NIST = "nvd@nist.gov"
_NVD_BLOCKS: tuple[tuple[str, CvssVersion], ...] = (("v31", "3.1"), ("v30", "3.0"), ("v40", "4.0"))
_OSV_TYPES: dict[str, CvssVersion | None] = {"CVSS_V3": None, "CVSS_V4": "4.0"}
_Stated = StrictFloat | StrictInt | StrictStr | None
# CSAF's product_status categories as statuses, each one of CSAF's four exclusive groups (its
# test 6.1.6); `recommended` names a version to install, no status
_CSAF_STATUSES: dict[str, VexStatus] = {
    "known_not_affected": VexStatus.NOT_AFFECTED,
    "first_fixed": VexStatus.FIXED,
    "fixed": VexStatus.FIXED,
    "first_affected": VexStatus.AFFECTED,
    "known_affected": VexStatus.AFFECTED,
    "last_affected": VexStatus.AFFECTED,
    "under_investigation": VexStatus.UNDER_INVESTIGATION,
}
_D = TypeVar("_D", bound=Dto)


class CvssPublisher(Model):
    """A vendor that publishes CVSS statements, as CSAF's `document.publisher` names one: the
    namespace URL identifies it. Declared by a vendor feed (`feeds.yaml` `publisher`), or by a
    CSAF document itself (`document.publisher`)."""

    name: str = Field(min_length=1)
    namespace: str

    @pydantic.model_validator(mode="after")
    def _absolute(self) -> Self:
        if not contracts.is_view_value("finding-records", "cvss_publisher", self.model_dump()):
            raise ValueError("a publisher's namespace is an absolute URI, as CSAF names one")
        return self


CsafRelationshipCategory = Literal[
    "default_component_of",
    "external_component_of",
    "installed_on",
    "installed_with",
    "optional_component_of",
]


class CvssProductRelationship(Model):
    """A CSAF relationship: the component (`product_reference`) and what it relates to."""

    category: CsafRelationshipCategory
    product_reference: str = Field(min_length=1)
    relates_to_product_reference: str = Field(min_length=1)


class CvssProduct(Model):
    """One product of a vendor's CSAF product tree as a view shows it: its identifiers, and for
    a relationship product the relationship that defines it."""

    purl: str | None = None
    cpe: str | None = None
    relationship: CvssProductRelationship | None = None


class CvssScopedProduct(CvssProduct):
    """A product as the stored build keeps it: also the other package URLs its one definition
    lists (CSAF 2.1 `purls`, each matched) and the later nodes of the CSAF 2.1 path that
    defines it (`path`, named but never matched)."""

    alternatives: tuple[str, ...] = ()
    path: tuple[str, ...] = ()

    def shown(self, purl: str | None = None) -> CvssProduct:
        """The product as a view shows it: by `purl`, the one of its package URLs a finding
        matched, else by its first."""
        shown = self.purl if purl is None else purl
        return CvssProduct(purl=shown, cpe=self.cpe, relationship=self.relationship)

    def linked(self) -> tuple[str, ...]:
        """The product ids its relationship names: what a view can serialize of it."""
        link = self.relationship
        return () if link is None else (link.relates_to_product_reference, link.product_reference)

    def names(self) -> tuple[str, ...]:
        """Every product id it names: its relationship's ends and its path's nodes."""
        return (*self.linked(), *self.path)


class CvssProductScope(Model):
    """The products a vendor's CSAF score is for, as the stored build keeps them: the ids it
    lists (`scored`), and every product they name by id down to the leaves, each once."""

    scored: tuple[str, ...] = Field(min_length=1)
    products: Mapping[str, CvssScopedProduct]

    @pydantic.model_validator(mode="after")
    def _resolved(self) -> Self:
        if len(set(self.scored)) != len(self.scored):
            raise ValueError("a scope lists each scored product once")
        named = {end for product in self.products.values() for end in product.names()}
        if missing := (set(self.scored) | named) - set(self.products):
            raise ValueError(f"a scope names products it doesn't define: {sorted(missing)}")
        return self

    def model_copy(self, *, update: Mapping[str, object] | None = None, deep: bool = False) -> Self:
        # a copy with other products is another scope: what was read of this one isn't kept
        copied = super().model_copy(update=update, deep=deep)
        for read in ("key", "packages", "_made_of", "_order"):
            copied.__dict__.pop(read, None)
        return copied

    @cached_property
    def key(self) -> tuple[frozenset[str], frozenset[tuple[str, CvssScopedProduct]]]:
        """The scope as sets: the same products in another order are the same scope."""
        return frozenset(self.scored), frozenset(self.products.items())

    @cached_property
    def packages(self) -> Mapping[tuple[str, str], tuple[tuple[Purl, str, str], ...]]:
        """Each package URL a product states, by purl type and name (`package_key`), with the
        product stating it and the URL as stated, in the product's order: built once per
        scope, so once per stored build."""
        from traust_core.v1.models.purl import Purl, package_key  # see `_one_package`

        index: dict[tuple[str, str], list[tuple[Purl, str, str]]] = {}
        for product_id, product in self.products.items():
            for text in (product.purl, *product.alternatives):
                if text is not None and (purl := Purl.try_parse(text)) is not None:
                    key = (purl.type, package_key(purl.type, purl.package_id))
                    index.setdefault(key, []).append((purl, product_id, text))
        return {key: tuple(found) for key, found in index.items()}

    @cached_property
    def _made_of(self) -> Mapping[str, tuple[str, ...]]:
        """Each product id to the relationship products it is the component end of."""
        made: dict[str, list[str]] = {}
        for product_id, product in self.products.items():
            if (link := product.relationship) is not None:
                made.setdefault(link.product_reference, []).append(product_id)
        return {component: tuple(of) for component, of in made.items()}

    @cached_property
    def _order(self) -> Mapping[str, int]:
        return {product_id: n for n, product_id in enumerate(self.scored)}

    def scored_of(self, product_ids: Iterable[str]) -> frozenset[str]:
        """The scored products that are, or are made of through their relationships' component
        ends, any of `product_ids`: never through a relationship's platform end."""
        seen: set[str] = set()
        pending = list(product_ids)
        while pending:
            if (product_id := pending.pop()) not in seen:
                seen.add(product_id)
                pending += self._made_of.get(product_id, ())
        return frozenset(product_id for product_id in seen if product_id in self._order)

    def narrowed(
        self, matched: Collection[str], via: Mapping[str, str] | None = None
    ) -> CvssMatchedScope:
        """The scope as a finding's view shows it: the `matched` scored products, every product
        their serialized relationships reach (a path's later nodes stay in the stored build),
        and how many the score covers. `via`: a product's package URL that matched, shown."""
        count = len(self.scored)
        if not matched:
            return CvssMatchedScope(matched=(), products={}, scored_count=count)
        kept = sorted(matched, key=self._order.__getitem__)
        products: dict[str, CvssProduct] = {}
        pending = list(reversed(kept))
        while pending:
            if (product_id := pending.pop()) in products:
                continue
            product = self.products[product_id]
            products[product_id] = product.shown((via or {}).get(product_id))
            pending += reversed(product.linked())
        return CvssMatchedScope(matched=tuple(kept), products=products, scored_count=count)


class CvssMatchedScope(Model):
    """A vendor score's scope as a finding's view shows it (traust-contracts#214): the scored
    products that matched the finding's package, every product they name, and how many the
    score covers. The whole scope stays in the stored build."""

    matched: tuple[str, ...]
    products: Mapping[str, CvssProduct]
    scored_count: int = Field(ge=1)

    @pydantic.model_validator(mode="after")
    def _resolved(self) -> Self:
        if len(set(self.matched)) != len(self.matched) or len(self.matched) > self.scored_count:
            raise ValueError("a view's scope lists each matched product once, at most its count")
        if bool(self.matched) != bool(self.products):
            raise ValueError("a view's scope names products exactly when one matched")
        named = {
            end
            for product in self.products.values()
            if (link := product.relationship) is not None
            for end in (link.product_reference, link.relates_to_product_reference)
        }
        if missing := (set(self.matched) | named) - set(self.products):
            raise ValueError(f"a scope names products it doesn't define: {sorted(missing)}")
        return self


def vendor_names_publisher(source: CvssSource | None, publisher: CvssPublisher | None) -> None:
    """A vendor's statement, and only a vendor's, names its publisher."""
    if (source is CvssSource.VENDOR) != (publisher is not None):
        raise ValueError("a vendor's statement, and only a vendor's, names its publisher")


class CvssScore(Model):
    """One score as one source stated it; `score` is None only for a 4.0 vector stated alone.
    A vendor names its `publisher`, and a CSAF score the products it is for (`product_scope`)."""

    source: CvssSource
    version: CvssVersion
    vector: str
    score: Decimal | None
    document: str
    scored_by: str | None = None
    acquired_at: datetime | None = None
    publisher: CvssPublisher | None = None
    product_scope: CvssProductScope | None = None

    @pydantic.model_validator(mode="after")
    def _vendor_named(self) -> Self:
        vendor_names_publisher(self.source, self.publisher)
        if self.product_scope is not None and self.source is not CvssSource.VENDOR:
            raise ValueError("only a vendor's statement is scoped to products")
        return self


class CvssStatement(Model):
    """One source's statement as a view shows it: its score with FIRST's band beside it.
    A vendor's names its `publisher` (traust-contracts#214); a vendor's CSAF score carries its
    `product_scope` narrowed to the products that matched the finding's package (D29), null on
    every other statement."""

    source: CvssSource
    version: CvssVersion
    vector: str
    score: Decimal | None
    band: Severity | None
    scored_by: str | None
    document: str
    acquired_at: datetime | None
    publisher: CvssPublisher | None
    product_scope: CvssMatchedScope | None

    @classmethod
    def of(
        cls,
        stated: CvssScore,
        matched: Collection[str] = (),
        via: Mapping[str, str] | None = None,
    ) -> Self:
        """The statement as a finding's view shows it: a vendor's scope narrowed to the
        products that `matched` the finding's package, each by the URL it matched (`via`)."""
        band = severity_of(stated.vector) if stated.score is not None else None
        scope = stated.product_scope
        return cls(
            **stated.model_dump(exclude={"product_scope"}),
            band=band,
            product_scope=None if scope is None else scope.narrowed(matched, via),
        )

    def stated(self) -> CvssScore:
        """The statement as stated, without the band a view adds or the products it shows."""
        return CvssScore(**self.model_dump(exclude={"band", "product_scope"}))

    @pydantic.field_serializer("score", when_used="json")
    def _score(self, value: Decimal | None) -> str | None:
        return canonical_decimal(value)


class SelectedCvss(CvssStatement):
    """The statement a finding's score follows, chosen by precedence: never an unscored one."""

    score: Decimal
    band: Severity
    reason: Literal["precedence"] = "precedence"


class AuthorityCvss(Model):
    """Every authority's statement, the one a reader is shown (by precedence) and whether two
    authorities disagree on a band: what a finding's and an advisory's CVSS both carry."""

    authority_scores: tuple[CvssStatement, ...] = ()
    selected: SelectedCvss | None = None
    conflict: bool = False


class AdvisoryCvss(Model):
    """Every authority's scores for each linked advisory, ranked, from one day's kept documents,
    by canonical id and every id a finding names; `unreadable`: what scored nothing, and why."""

    scores: Mapping[UUID, tuple[CvssScore, ...]]
    unreadable: tuple[str, ...] = ()

    def to_bytes(self) -> bytes:
        # canonical: the same scores are the same bytes, so an unchanged day is one artifact
        body = self.model_dump(mode="json")
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> AdvisoryCvss:
        try:
            return cls.model_validate_json(raw)
        except pydantic.ValidationError as e:
            raise ValidationError(
                f"not an advisory CVSS build ({e.error_count()} problem(s))"
            ) from e

    @classmethod
    def from_body(cls, body: object) -> AdvisoryCvss:
        """A build from its parsed JSON body, refused as `from_bytes` refuses one."""
        try:
            return cls.model_validate(body)
        except pydantic.ValidationError as e:
            raise ValidationError(
                f"not an advisory CVSS build ({e.error_count()} problem(s))"
            ) from e


class FindingPackage(Model):
    """The package URL identity a finding is filed against (D33): its stored package and, for a
    distro package, its distribution. What a vendor's product scope is matched with."""

    ecosystem: Ecosystem
    name: str
    distribution: str | None = None

    @classmethod
    def of(cls, ecosystem: str, name: str, distribution: str | None) -> FindingPackage | None:
        """A stored package's; None for an ecosystem outside the vocabulary (SBOM intake stores
        any), which no vendor's product names."""
        try:
            return cls(ecosystem=Ecosystem(ecosystem), name=name, distribution=distribution)
        except ValueError:
            return None


class EffectiveCvss(Model):
    """A finding's chosen score (3.x; 4.0 only when no source has 3.x), the highest-ranked 4.0
    beside it, every source's, and those eligible for the finding (scoped to no product, or to
    its `package`, the one they were selected for)."""

    chosen: CvssScore | None
    v4: CvssScore | None
    scores: tuple[CvssScore, ...]
    eligible: tuple[CvssScore, ...] = ()
    package: FindingPackage | None = None

    @property
    def score(self) -> Decimal | None:
        return self.chosen.score if self.chosen is not None else None

    @property
    def source(self) -> CvssSource | None:
        return self.chosen.source if self.chosen is not None else None


def cvss_base_score(vector: str) -> float | None:
    """A `CVSS:3.0/` or `CVSS:3.1/` vector's base score; None for any other, or one FIRST's
    formula refuses (`AdvisoryRecord.cvss_score` ranks 3.x vectors only)."""
    score = _v3_base_score(vector)
    return None if score is None else float(score)


def severity_of(vector: str | None) -> Severity | None:
    """A vector's qualitative rating — FIRST's bands, Red Hat's `cvss` — or None when the
    vector doesn't parse: never a guess at a malformed one. CVSS "None" reads informational."""
    if not isinstance(vector, str) or (version := _version(vector)) is None:
        return None
    # the spec's 4.0 metric order, the same refusal `score_of` applies — a vector the
    # scoring path rejects as malformed never supplies a computed label either
    if version == "4.0" and not _in_spec_order(vector, version):
        return None
    try:
        parsed = CVSS4(vector) if version == "4.0" else CVSS3(vector)
        label = parsed.severities()[0]
    except CVSSError:
        return None
    return Severity.INFORMATIONAL if label == "None" else Severity(label.lower())


def cvss_computed_score(vector: str) -> Decimal | None:
    """The base score FIRST's formula computes for a 3.x or 4.0 vector, or None when the
    vector doesn't parse — the number a stated score must agree with."""
    if (version := _version(vector)) is None:
        return None
    if version == "4.0":
        return _v4_base_score(vector) if _in_spec_order(vector, version) else None
    return _v3_base_score(vector)


def cvss_challenge_score(vector: str) -> Decimal | None:
    """The score FIRST's formula computes for a challenged vector (D9, D13): a 3.x vector's
    environmental score (its base score when it modifies nothing), a 4.0 vector's score over
    the whole vector; None when the vector doesn't parse. Never a stated score."""
    if (version := _version(vector)) is None:
        return None
    if version == "4.0":
        return _v4_base_score(vector) if _in_spec_order(vector, version) else None
    try:
        return (
            CVSS3(vector).environmental_score
            if vector.startswith(("CVSS:3.0/", "CVSS:3.1/"))
            else None
        )
    except CVSSError:
        return None


def challenge_severity_of(vector: str | None) -> Severity | None:
    """FIRST's qualitative rating of `cvss_challenge_score` (CVSS "None" reads informational),
    or None when the vector doesn't parse."""
    if not isinstance(vector, str) or (version := _version(vector)) is None:
        return None
    if version == "4.0":
        return severity_of(vector)
    try:
        label = CVSS3(vector).severities()[2]
    except CVSSError:
        return None
    return Severity.INFORMATIONAL if label == "None" else Severity(label.lower())


def _v3_base_score(vector: str) -> Decimal | None:
    """FIRST's 3.0/3.1 formula, each version's own rounding (Red Hat's `cvss`)."""
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    try:
        return CVSS3(vector).base_score
    except CVSSError:
        return None


def _v4_base_score(vector: str) -> Decimal | None:
    """FIRST's 4.0 formula over the whole vector, as sources state it (Red Hat's `cvss`)."""
    try:
        return Decimal(str(CVSS4(vector).base_score))
    except CVSSError:
        return None


def score_of(
    source: CvssSource,
    vector: object,
    *,
    document: str,
    version: object = None,
    stated: object = None,
    scored_by: str | None = None,
    acquired_at: datetime | None = None,
    publisher: CvssPublisher | None = None,
    product_scope: CvssProductScope | None = None,
) -> CvssScore | None:
    """A score, or None when it can't be trusted: never a guess at a malformed one. The score
    is the one its vector computes (FIRST's formula), which a stated score must agree with."""
    if not isinstance(vector, str) or (detected := _version(vector)) is None:
        return None
    if version is not None and str(version) != detected:
        return None
    claimed = _bounded(stated)
    if not _in_spec_order(vector, detected) or (stated is not None and claimed is None):
        return None
    computed = _v4_base_score(vector) if detected == "4.0" else _v3_base_score(vector)
    if computed is None or (claimed is not None and claimed != computed):
        return None
    score = computed
    return CvssScore(
        source=source,
        version=detected,
        vector=vector,
        score=score,
        document=document,
        scored_by=scored_by,
        acquired_at=acquired_at,
        publisher=publisher,
        product_scope=product_scope,
    )


class _NvdCvssData(Dto):
    version: StrictStr
    vector: StrictStr = Field(alias="vectorString")
    stated: _Stated = Field(None, alias="baseScore")


class _NvdMetric(Dto):
    source: StrictStr | None = None
    type: StrictStr | None = None
    data: _NvdCvssData = Field(alias="cvssData")


class _NvdMetrics(Dto):
    """The CVSS blocks only; NVD's other metrics (SSVC, CVSS 2) are not read."""

    v31: tuple[_NvdMetric, ...] = Field((), alias="cvssMetricV31")
    v30: tuple[_NvdMetric, ...] = Field((), alias="cvssMetricV30")
    v40: tuple[_NvdMetric, ...] = Field((), alias="cvssMetricV40")


class _NvdCve(Dto):
    cve_id: StrictStr = Field(alias="id")
    cna: StrictStr | None = Field(None, alias="sourceIdentifier")
    metrics: _NvdMetrics = Field(default_factory=_NvdMetrics)


class _NvdVulnerability(Dto):
    cve: _NvdCve


class _NvdRecord(Dto):
    vulnerabilities: tuple[_NvdVulnerability, ...]


class _OsvSeverity(Dto):
    type: StrictStr
    score: StrictStr


class _OsvDatabase(Dto):
    github_reviewed: StrictBool | None = None


class _OsvRecord(Dto):
    record_id: StrictStr = Field(alias="id")
    severity: tuple[_OsvSeverity, ...] = ()
    database: _OsvDatabase = Field(default_factory=_OsvDatabase, alias="database_specific")


class _RhCvss3(Dto):
    stated: _Stated = Field(None, alias="cvss3_base_score")
    vector: StrictStr = Field(alias="cvss3_scoring_vector")


class _RhCveRecord(Dto):
    cve_id: StrictStr = Field(alias="name")
    cvss3: _RhCvss3 | None = None


class _CsafCvssV3(Dto):
    version: StrictStr
    vector: StrictStr = Field(alias="vectorString")
    stated: _Stated = Field(None, alias="baseScore")


_CsafId = Annotated[StrictStr, Field(min_length=1)]


class _CsafScore(Dto):
    """A CSAF 2.0 `scores[]` entry, or a CSAF 2.1 `metrics[]` entry's `content`."""

    cvss_v3: _CsafCvssV3 | None = None
    cvss_v4: _CsafCvssV3 | None = None
    products: tuple[_CsafId, ...] = ()


class _CsafMetric(Dto):
    content: _CsafScore
    products: tuple[_CsafId, ...] = ()
    # CSAF 2.1: the party that originally determined the metric; absent, the document's author
    source: StrictStr | None = None


class _CsafProductStatus(Dto):
    first_affected: tuple[_CsafId, ...] = ()
    first_fixed: tuple[_CsafId, ...] = ()
    fixed: tuple[_CsafId, ...] = ()
    known_affected: tuple[_CsafId, ...] = ()
    known_not_affected: tuple[_CsafId, ...] = ()
    last_affected: tuple[_CsafId, ...] = ()
    under_investigation: tuple[_CsafId, ...] = ()


class _CsafFlag(Dto):
    label: CsafFlagLabel
    product_ids: tuple[_CsafId, ...] = ()
    group_ids: tuple[_CsafId, ...] = ()


class _CsafVulnerability(Dto):
    cve_id: StrictStr | None = Field(None, alias="cve")
    scores: tuple[_CsafScore, ...] = ()
    metrics: tuple[_CsafMetric, ...] = ()

    def stated(self) -> list[tuple[_CsafCvssV3, tuple[str, ...], str | None]]:
        """Each CVSS statement, the products it lists, and the party a 2.1 metric names as
        having determined it (`source`): 2.0's 3.x `scores`, 2.1's 3.x and 4.0 `metrics`."""
        found = [(e.cvss_v3, e.products, None) for e in self.scores if e.cvss_v3 is not None]
        for metric in self.metrics:
            found += [
                (cvss, metric.products, metric.source)
                for cvss in (metric.content.cvss_v3, metric.content.cvss_v4)
                if cvss is not None
            ]
        return found


class _CsafTracking(Dto):
    tracking_id: StrictStr | None = Field(None, alias="id")


class _CsafPublisher(Dto):
    name: StrictStr
    namespace: StrictStr


class _CsafReference(Dto):
    category: StrictStr | None = None
    url: StrictStr | None = None


class _CsafMeta(Dto):
    tracking: _CsafTracking = Field(default_factory=_CsafTracking)
    publisher: _CsafPublisher | None = None
    references: tuple[_CsafReference, ...] = ()


class _CsafHelper(Dto):
    purl: StrictStr | None = None  # CSAF 2.0
    purls: tuple[StrictStr, ...] = ()  # CSAF 2.1: one package's alternative spellings
    cpe: StrictStr | None = None


class _CsafProductName(Dto):
    product_id: _CsafId
    helper: _CsafHelper | None = Field(None, alias="product_identification_helper")


class _CsafBranch(Dto):
    product: _CsafProductName | None = None
    branches: tuple[_CsafBranch, ...] = ()


class _CsafRelationship(Dto):
    category: CsafRelationshipCategory
    product_reference: _CsafId
    relates_to_product_reference: _CsafId
    full_product_name: _CsafProductName


class _CsafSubpath(Dto):
    category: CsafRelationshipCategory
    next_product_reference: _CsafId


class _CsafProductPath(Dto):
    """A CSAF 2.1 product path: the beginning product, then each node it relates to in turn."""

    beginning_product_reference: _CsafId
    full_product_name: _CsafProductName
    subpaths: tuple[_CsafSubpath, ...] = Field(min_length=1)


class _CsafProductTree(Dto):
    branches: tuple[_CsafBranch, ...] = ()
    full_product_names: tuple[_CsafProductName, ...] = ()
    relationships: tuple[_CsafRelationship, ...] = ()
    product_paths: tuple[_CsafProductPath, ...] = ()


class _CsafDocument(Dto):
    meta: _CsafMeta = Field(default_factory=_CsafMeta, alias="document")
    product_tree: _CsafProductTree = Field(default_factory=_CsafProductTree)
    vulnerabilities: tuple[_CsafVulnerability, ...] = ()


class _CsafProductGroup(Dto):
    group_id: _CsafId
    product_ids: tuple[_CsafId, ...] = ()


class _CsafStatusTree(_CsafProductTree):
    product_groups: tuple[_CsafProductGroup, ...] = ()


class _CsafStatusVulnerability(Dto):
    cve_id: StrictStr | None = Field(None, alias="cve")
    product_status: _CsafProductStatus = Field(default_factory=_CsafProductStatus)
    flags: tuple[_CsafFlag, ...] = ()


class _CsafStatusDocument(Dto):
    """What `csaf_statuses` reads, apart from `_CsafDocument`, so a status error never costs a
    document its scores."""

    meta: _CsafMeta = Field(default_factory=_CsafMeta, alias="document")
    product_tree: _CsafStatusTree = Field(default_factory=_CsafStatusTree)
    vulnerabilities: tuple[_CsafStatusVulnerability, ...] = ()


def _parsed(shape: type[_D], raw: bytes, kind: str) -> _D:
    try:
        return shape.model_validate_json(raw)
    except pydantic.ValidationError as e:
        raise ValidationError(f"not {kind} ({e.error_count()} problem(s))") from e


class _CveListCvss(Dto):
    version: StrictStr
    vector: StrictStr = Field(alias="vectorString")
    stated: _Stated = Field(None, alias="baseScore")


class _CveListMetric(Dto):
    v31: _CveListCvss | None = Field(None, alias="cvssV3_1")
    v30: _CveListCvss | None = Field(None, alias="cvssV3_0")
    v40: _CveListCvss | None = Field(None, alias="cvssV4_0")


class _CveListProvider(Dto):
    org_id: StrictStr = Field(alias="orgId")
    short_name: StrictStr | None = Field(None, alias="shortName")


class _CveListContainer(Dto):
    provider: _CveListProvider = Field(alias="providerMetadata")
    metrics: tuple[_CveListMetric, ...] = ()


class _CveListContainers(Dto):
    cna: _CveListContainer
    adp: tuple[_CveListContainer, ...] = ()


class CveRecordState(StrEnum):
    """A CVE List record's lifecycle state (CVE JSON 5 `cveMetadata.state`)."""

    PUBLISHED = "PUBLISHED"
    REJECTED = "REJECTED"
    RESERVED = "RESERVED"


class _CveListMetadata(Dto):
    cve_id: StrictStr = Field(alias="cveId")
    state: CveRecordState


class _CveListHeader(Dto):
    metadata: _CveListMetadata = Field(alias="cveMetadata")


class _CveListRecord(_CveListHeader):
    containers: _CveListContainers


def cve_list_scores(raw: bytes, *, acquired_at: datetime | None = None) -> tuple[CvssScore, ...]:
    """A CVE List record's (CVE JSON 5): the CNA's container, then each ADP's, by name. A
    record that isn't PUBLISHED states nothing."""
    # the state first: a reserved or rejected record's containers are never read
    if _parsed(_CveListHeader, raw, "a CVE List record").metadata.state is not (
        CveRecordState.PUBLISHED
    ):
        return ()
    record = _parsed(_CveListRecord, raw, "a CVE List record")
    containers = record.containers
    tagged = [(CvssSource.CNA, containers.cna), *((CvssSource.ADP, adp) for adp in containers.adp)]
    found = [
        score_of(
            source,
            cvss.vector,
            document=f"cve-list:{record.metadata.cve_id}",
            version=version,
            stated=cvss.stated,
            scored_by=container.provider.short_name or container.provider.org_id,
            acquired_at=acquired_at,
        )
        for source, container in tagged
        for metric in container.metrics
        for block, version in _NVD_BLOCKS
        if (cvss := getattr(metric, block)) is not None and cvss.version == version
    ]
    return distinct(found)


def nvd_scores(raw: bytes, *, acquired_at: datetime | None = None) -> tuple[CvssScore, ...]:
    """An NVD CVE record's: NIST's "Primary", the CNA's "Secondary" (from the record's own
    `sourceIdentifier`), and any other "Secondary" as an ADP's."""
    record = _parsed(_NvdRecord, raw, "an NVD API 2.0 CVE record")
    found = []
    for vulnerability in record.vulnerabilities:
        cve = vulnerability.cve
        for block, version in _NVD_BLOCKS:
            for metric in getattr(cve.metrics, block):
                if (source := _nvd_source(metric, cve)) is None or metric.data.version != version:
                    continue
                found.append(
                    score_of(
                        source,
                        metric.data.vector,
                        document=f"nvd:{cve.cve_id}",
                        version=version,
                        stated=metric.data.stated,
                        scored_by=metric.source,
                        acquired_at=acquired_at,
                    )
                )
    return distinct(found)


def _nvd_source(metric: _NvdMetric, cve: _NvdCve) -> CvssSource | None:
    """NIST's "Primary", the record's CNA's "Secondary", any other "Secondary" an ADP's."""
    if metric.type == "Primary" and metric.source == _NIST:
        return CvssSource.NIST
    if metric.type == "Secondary" and metric.source not in (None, _NIST):
        return CvssSource.CNA if metric.source == cve.cna else CvssSource.ADP
    return None


class CvssV2Quote(Model):
    """A CVSS 2 statement NVD publishes, quoted for an advisory with no 3.x or 4.0 score: never
    ranked, and no 3.x vector is made from it (CVSS plan step 3)."""

    source: CvssSource
    vector: str
    score: Decimal
    document: str
    scored_by: str | None = None
    acquired_at: datetime | None = None

    @pydantic.field_serializer("score", when_used="json")
    def _score(self, value: Decimal) -> str | None:
        return canonical_decimal(value)


class _NvdV2Metrics(Dto):
    v2: tuple[_NvdMetric, ...] = Field((), alias="cvssMetricV2")


class _NvdV2Cve(_NvdCve):
    """Parsed apart from `_NvdCve`, so a bad CVSS 2 block never costs a record its scores."""

    v2_metrics: _NvdV2Metrics = Field(default_factory=_NvdV2Metrics, alias="metrics")


class _NvdV2Vulnerability(Dto):
    cve: _NvdV2Cve


class _NvdV2Record(Dto):
    vulnerabilities: tuple[_NvdV2Vulnerability, ...]


def nvd_v2_quotes(raw: bytes, *, acquired_at: datetime | None = None) -> tuple[CvssV2Quote, ...]:
    """An NVD CVE record's CVSS 2 statements, attributed as `nvd_scores` attributes; one whose
    stated score isn't the one its vector computes is left out, as `score_of` refuses one."""
    record = _parsed(_NvdV2Record, raw, "an NVD API 2.0 CVE record")
    found: dict[tuple[object, ...], CvssV2Quote] = {}
    for vulnerability in record.vulnerabilities:
        cve = vulnerability.cve
        for metric in cve.v2_metrics.v2:
            source = _nvd_source(metric, cve)
            stated = _bounded(metric.data.stated)
            if source is None or metric.data.version != "2.0" or stated is None:
                continue
            try:
                computed = Decimal(str(CVSS2(metric.data.vector).base_score))
            except (CVSSError, ValueError):
                continue
            if computed != stated:
                continue
            quote = CvssV2Quote(
                source=source,
                vector=metric.data.vector,
                score=stated,
                document=f"nvd:{cve.cve_id}",
                scored_by=metric.source,
                acquired_at=acquired_at,
            )
            found.setdefault(
                (quote.document, source, quote.vector, quote.score, metric.source), quote
            )
    return tuple(found.values())


def osv_scores(raw: bytes, *, acquired_at: datetime | None = None) -> tuple[CvssScore, ...]:
    """A GitHub-reviewed GHSA record's. Any other OSV record ranks nowhere: the CNA's scores
    come from the CVE List record itself (`cve_list_scores`), never OSV's lossy copy of it."""
    record = _parsed(_OsvRecord, raw, "an OSV record")
    if not (record.record_id.startswith("GHSA-") and record.database.github_reviewed is True):
        return ()
    source, by = CvssSource.GHSA, "github"
    found = [
        score_of(
            source,
            entry.score,
            document=f"osv:{record.record_id}",
            version=_OSV_TYPES[entry.type],
            scored_by=by,
            acquired_at=acquired_at,
        )
        for entry in record.severity
        if entry.type in _OSV_TYPES
        and (entry.type != "CVSS_V3" or entry.score.startswith("CVSS:3."))
    ]
    return distinct(found)


def rh_cve_scores(
    raw: bytes, *, acquired_at: datetime | None = None, publisher: CvssPublisher | None = None
) -> tuple[CvssScore, ...]:
    """A vendor's CVE-wide CVSS 3 score from a Security Data API CVE record (the `rh-cve`
    feed), named by the `publisher` its feed declares (`feeds.yaml`)."""
    record = _parsed(_RhCveRecord, raw, "a Red Hat Security Data CVE record")
    if record.cvss3 is None:
        return ()
    if publisher is None:
        raise ValidationError(f"rh-cve:{record.cve_id}: its feed declares no publisher")
    score = score_of(
        CvssSource.VENDOR,
        record.cvss3.vector,
        document=f"rh-cve:{record.cve_id}",
        stated=record.cvss3.stated,
        scored_by=publisher.name,
        acquired_at=acquired_at,
        publisher=publisher,
    )
    return distinct([score])


def csaf_scores(
    raw: bytes, cve_id: str, *, acquired_at: datetime | None = None, whole: bool = False
) -> tuple[CvssScore, ...]:
    """A CSAF VEX document's distinct CVSS scores for `cve_id` (2.0's 3.x `scores`, 2.1's 3.x
    and 4.0 `metrics` its author determined), each named by the document's own publisher and
    scoped to the products it lists. A score listing no product, which CSAF forbids, is
    refused, never CVE-wide. `whole`: refuse a document with a score left out as untrusted."""
    document = _parsed(_CsafDocument, raw, "a CSAF VEX document")
    stated = [
        entry
        for vulnerability in document.vulnerabilities
        if (vulnerability.cve_id or "").upper() == cve_id.upper()
        for entry in vulnerability.stated()
    ]
    if not stated:
        return ()
    # errors name the CVE asked for, never the document's own strings (logged on refusal)
    where = f"csaf:{cve_id}"
    if any(not products for _, products, _ in stated):
        raise ValidationError(f"{where}: a score lists no product")
    publisher = _csaf_publisher(document, where)
    references = _self_references(document, where)
    own = [
        (c, products) for c, products, by in stated if _authored(by, references, publisher, where)
    ]
    if quoted := len(stated) - len(own):
        log.info("%s: %d metric(s) another party determined, never the vendor's", where, quoted)
    if not own:
        return ()
    tree = _csaf_products(document.product_tree)
    name = document.meta.tracking.tracking_id or cve_id
    found = [
        score_of(
            CvssSource.VENDOR,
            cvss.vector,
            document=f"csaf:{name}",
            version=cvss.version,
            stated=cvss.stated,
            scored_by=publisher.name,
            acquired_at=acquired_at,
            publisher=publisher,
            product_scope=_csaf_scope(tree, products, where),
        )
        for cvss, products in own
    ]
    if whole and None in found:
        raise ValidationError(f"{where}: a vendor score isn't the one its vector computes")
    return distinct(found)


class VexProductStatus(Model):
    """One product's status in a vendor's CSAF document; not affected with its flag labels."""

    product_id: str = Field(min_length=1)
    status: VexStatus
    flags: tuple[CsafFlagLabel, ...] = ()


class VexStatuses(Model):
    """A vendor's CSAF product statuses for one CVE; `scope` resolves the listed products
    (`scored`) as a score's are."""

    document: str
    publisher: CvssPublisher
    statuses: tuple[VexProductStatus, ...] = Field(min_length=1)
    scope: CvssProductScope
    acquired_at: datetime | None = None
    # products whose several definitions state differing versions, which their merged URL drops
    versions_dropped: frozenset[str] = frozenset()


def csaf_statuses(
    raw: bytes, cve_id: str, *, acquired_at: datetime | None = None
) -> VexStatuses | None:
    """A CSAF VEX document's product statuses for `cve_id`, per product (README: Vendor
    statuses); None when it lists none."""
    document = _parsed(_CsafStatusDocument, raw, "a CSAF VEX document")
    where = f"csaf:{cve_id}"
    groups = {g.group_id: g.product_ids for g in document.product_tree.product_groups}
    flags: dict[str, set[CsafFlagLabel]] = {}
    listed: dict[tuple[str, VexStatus], None] = {}
    for vulnerability in document.vulnerabilities:
        if (vulnerability.cve_id or "").upper() != cve_id.upper():
            continue
        for flag in vulnerability.flags:
            if missing := set(flag.group_ids) - set(groups):
                raise ValidationError(f"{where}: a flag names {len(missing)} undefined group(s)")
            for product_id in (*flag.product_ids, *(p for g in flag.group_ids for p in groups[g])):
                flags.setdefault(product_id, set()).add(flag.label)
        for category, status in _CSAF_STATUSES.items():
            listed |= dict.fromkeys(
                (p, status) for p in getattr(vulnerability.product_status, category)
            )
    if not listed:
        return None
    if len({product_id for product_id, _ in listed}) < len(listed):
        raise ValidationError(f"{where}: a product is listed under contradicting statuses")
    statuses = tuple(
        VexProductStatus(
            product_id=product_id,
            status=status,
            flags=tuple(sorted(flags.get(product_id, ())))
            if status is VexStatus.NOT_AFFECTED
            else (),
        )
        for product_id, status in listed
    )
    tree = _csaf_products(document.product_tree)
    scope = _csaf_scope(tree, [s.product_id for s in statuses], where)
    return VexStatuses(
        document=f"csaf:{document.meta.tracking.tracking_id or cve_id}",
        publisher=_csaf_publisher(document, where),
        statuses=statuses,
        scope=scope,
        acquired_at=acquired_at,
        versions_dropped=_versions_dropped(tree, scope),
    )


def _versions_dropped(
    tree: Mapping[str, Sequence[_Definition]], scope: CvssProductScope
) -> frozenset[str]:
    from traust_core.v1.models.purl import Purl  # see `_one_package`

    def version(purl: str | None) -> str | None:
        parsed = Purl.try_parse(purl) if purl else None
        return parsed.version if parsed is not None else None

    return frozenset(
        product_id
        for product_id, product in scope.products.items()
        if product.purl is not None
        and version(product.purl) is None
        and any(version(p) for d in tree[product_id] for p in d.purls)
    )


def _authored(
    source: str | None, own: frozenset[str], publisher: CvssPublisher, where: str
) -> bool:
    """Whether a metric is the document publisher's own: it names no `source` (CSAF: its
    author's), or one of the document's `self` references (`own`), the publisher's namespace,
    or a URL under it (the same scheme and host, the namespace's path segments a prefix of its
    own). Any other source is another party's, quoted; so is one whose path has a dot segment,
    which could resolve outside the namespace. A source that isn't an absolute URI is an error."""
    if source is None:
        return True
    stated = _uri(source, where)
    if source in own or source == publisher.namespace:
        return True
    home = _uri(publisher.namespace, where)
    segments, under = _segments(stated.path), _segments(home.path)
    return (
        bool(home.netloc)
        and (stated.scheme.lower(), stated.netloc.lower())
        == (home.scheme.lower(), home.netloc.lower())
        and segments is not None
        and under is not None
        and segments[: len(under)] == under
    )


def _self_references(document: _CsafDocument, where: str) -> frozenset[str]:
    """The document's `self` references, every one checked before any metric is attributed:
    one that is missing, empty or not an absolute URI makes the document unreadable."""
    own = [r.url for r in document.meta.references if r.category == "self"]
    for url in own:
        _uri(url, where)
    return frozenset(url for url in own if url)


def _uri(url: str | None, where: str) -> SplitResult:
    """`url` split as an absolute URI, checked as the contract checks a publisher's namespace
    (RFC 3986: a bad percent escape or authority is refused); anything else is refused naming
    only `where`, never the document's string."""
    malformed = ValidationError(f"{where}: a metric's source or self reference is malformed")
    if not url or not _ABSOLUTE_URI.fullmatch(url) or not _rfc3986(url):
        raise malformed
    try:
        split = urlsplit(url)
        _ = split.port  # a non-numeric or out-of-range port only fails when read
    except ValueError as e:
        raise malformed from e
    return split


def _rfc3986(url: str) -> bool:
    return contracts.is_view_value(
        "finding-records", "cvss_publisher", {"name": "uri", "namespace": url}
    )


def _segments(path: str) -> tuple[str, ...] | None:
    """A URL path's segments, an empty trailing one dropped; None when one is a dot segment,
    plain or percent-encoded, so it is never compared unresolved."""
    segments = tuple(path.rstrip("/").split("/"))
    if any(unquote(segment) in {".", ".."} for segment in segments):
        return None
    return segments


def _csaf_publisher(document: _CsafDocument, where: str) -> CvssPublisher:
    stated = document.meta.publisher
    if stated is None:
        raise ValidationError(f"{where}: the document names no publisher")
    try:
        return CvssPublisher(name=stated.name, namespace=stated.namespace)
    except pydantic.ValidationError as e:
        raise ValidationError(f"{where}: the document's publisher is malformed") from e


@dataclass(frozen=True, slots=True)
class _Definition:
    """One definition of a product id: its package URLs, CPE, the relationship that defines it
    (a 2.1 path's first step) and the path's later nodes."""

    purls: tuple[str, ...]
    cpe: str | None
    relationship: CvssProductRelationship | None = None
    path: tuple[str, ...] = ()

    def names(self) -> tuple[str, ...]:
        link = self.relationship
        ends = () if link is None else (link.relates_to_product_reference, link.product_reference)
        return (*ends, *self.path)


def _csaf_products(tree: _CsafProductTree) -> dict[str, list[_Definition]]:
    """Every definition of each product id: branch leaves, full product names, 2.0
    relationships and 2.1 product paths. CSAF forbids defining an id twice, but vendor
    documents do it (one module build's purl per stream): every definition is kept."""
    named: list[tuple[_CsafProductName, CvssProductRelationship | None, tuple[str, ...]]] = []
    pending = list(reversed(tree.branches))
    while pending:
        branch = pending.pop()
        pending.extend(reversed(branch.branches))
        if branch.product is not None:
            named.append((branch.product, None, ()))
    named += [(p, None, ()) for p in tree.full_product_names]
    named += [
        (
            r.full_product_name,
            CvssProductRelationship(
                category=r.category,
                product_reference=r.product_reference,
                relates_to_product_reference=r.relates_to_product_reference,
            ),
            (),
        )
        for r in tree.relationships
    ]
    for path in tree.product_paths:
        first, *later = path.subpaths
        # the view's relationship states a path's first step; its later nodes are named
        link = CvssProductRelationship(
            category=first.category,
            product_reference=path.beginning_product_reference,
            relates_to_product_reference=first.next_product_reference,
        )
        named.append((path.full_product_name, link, tuple(s.next_product_reference for s in later)))
    products: dict[str, list[_Definition]] = {}
    for product, link, nodes in named:
        helper = product.helper or _CsafHelper()
        purls = (*((helper.purl,) if helper.purl is not None else ()), *helper.purls)
        definition = _Definition(purls=purls, cpe=helper.cpe, relationship=link, path=nodes)
        products.setdefault(product.product_id, []).append(definition)
    return products


def _merged(definitions: Sequence[_Definition]) -> CvssScopedProduct:
    """What every definition of one product id states, whatever their order. One definition
    keeps every package URL it lists, each matched, and so do several listing the same ones;
    several that differ name the one package their URLs agree on (`_one_package`). The CPE,
    relationship and path stand only when all agree."""
    cpes = {d.cpe for d in definitions}
    links = {(d.relationship, d.path) for d in definitions}
    link, path = next(iter(links)) if len(links) == 1 else (None, ())
    listed = {tuple(dict.fromkeys(d.purls)) for d in definitions}
    if len(listed) == 1:
        purls = list(next(iter(listed)))
    elif len({frozenset(map(_spelling, purls)) for purls in listed}) == 1:
        purls = sorted(min(listed), key=_spelling)  # one set, listed in several orders
    else:
        purls = [p] if (p := _one_package([p for d in definitions for p in d.purls])) else []
    purl, alternatives = (purls[0], tuple(purls[1:])) if purls else (None, ())
    return CvssScopedProduct(
        purl=purl,
        alternatives=alternatives,
        cpe=next(iter(cpes)) if len(cpes) == 1 else None,
        relationship=link,
        path=path,
    )


def _spelling(purl: str) -> str:
    """A package URL compared by its identity, whatever order its qualifiers are written in."""
    from traust_core.v1.models.purl import Purl  # see `_one_package`

    parsed = Purl.try_parse(purl)
    return purl if parsed is None else parsed.canonical


def _alternative(purl: str) -> tuple[object, ...]:
    """What CSAF lets one product's alternative package URLs share: all but their qualifiers.
    The package compares by the identity finding matching uses (`Purl.package_id`, folded as
    its type compares names), a distro namespace in any case; an unparsable URL is only itself."""
    from traust_core.v1.models.purl import Purl, package_key  # see `_one_package`

    if (parsed := Purl.try_parse(purl)) is None:
        return (purl,)
    return (
        parsed.type,
        parsed.distribution,
        package_key(parsed.type, parsed.package_id),
        parsed.version,
        parsed.subpath,
    )


def _one_package(purls: Sequence[str]) -> str | None:
    """The package URL that matches exactly what any of `purls` (several definitions' URLs)
    matches: the least qualified one, when every other states its identity qualifiers and more
    (versions are never matched, so differing ones are dropped). URLs that no one covers, such
    as two architectures, name no package: never matched rather than matched wider."""
    from traust_core.v1.models.purl import Purl  # models.purl imports this module's importers

    stated = list(dict.fromkeys(purls))
    if len(stated) <= 1:
        return stated[0] if stated else None
    parsed = [Purl.try_parse(p) for p in stated]
    known = [p for p in parsed if p is not None]
    if len(known) != len(parsed) or len({(p.type, p.namespace, p.name) for p in known}) != 1:
        return None
    least = min(known, key=lambda p: len(p.qualifiers))
    if not all(set(least.qualifiers) <= set(p.qualifiers) for p in known):
        return None
    versions, subpaths = {p.version for p in known}, {p.subpath for p in known}
    return Purl(
        raw="",
        type=least.type,
        namespace=least.namespace,
        name=least.name,
        version=next(iter(versions)) if len(versions) == 1 else None,
        subpath=next(iter(subpaths)) if len(subpaths) == 1 else None,
        canonical="",
        qualifiers=least.qualifiers,
    ).spelled


def _csaf_scope(
    tree: Mapping[str, Sequence[_Definition]], scored: Sequence[str], where: str
) -> CvssProductScope:
    """The scored products and every product their definitions name, each resolved once (a
    depth-first walk). Every definition is checked before they are merged: a reference the
    tree doesn't define, a relationship that reaches itself, or an identifier CSAF would
    refuse is an error, whichever definition states it."""
    products: dict[str, CvssScopedProduct] = {}
    walking: set[str] = set()
    pending = [(product_id, False) for product_id in reversed(dict.fromkeys(scored))]
    while pending:
        product_id, done = pending.pop()
        if done:
            walking.discard(product_id)
            continue
        if product_id in walking:
            raise ValidationError(f"{where}: a product relationship reaches itself")
        if product_id in products:
            continue
        if (definitions := tree.get(product_id)) is None:
            raise ValidationError(f"{where}: a scored product isn't in its product tree")
        for definition in definitions:
            stated = [("cvss_purl", p) for p in definition.purls]
            for kind, value in [*stated, ("cvss_cpe", definition.cpe)]:
                if value is not None and not contracts.is_view_value(
                    "finding-records", kind, value
                ):
                    raise ValidationError(f"{where}: a product's {kind} is malformed")
            if len({_alternative(p) for p in definition.purls}) > 1:
                raise ValidationError(
                    f"{where}: a product's package URLs name more than one package"
                )
        products[product_id] = _merged(definitions)
        walking.add(product_id)
        pending.append((product_id, True))
        pending += [(end, False) for d in definitions for end in d.names()]
    return CvssProductScope(scored=tuple(dict.fromkeys(scored)), products=products)


def scanner_score(vector: str | None, *, document: str) -> CvssScore | None:
    """The vector a scanner reported on an occurrence, as reported."""
    return score_of(CvssSource.SCANNER, vector, document=document) if vector else None


def _version(vector: str) -> CvssVersion | None:
    return next((v for v, pattern in _VECTOR.items() if pattern.fullmatch(vector)), None)


def _in_spec_order(vector: str, version: CvssVersion) -> bool:
    """4.0 requires the spec's metric order; 3.x allows any."""
    if version != "4.0":
        return True
    keys = [pair.split(":", 1)[0] for pair in vector.split("/")[1:]]
    if not set(keys) <= set(_V4_ORDER):
        return False
    positions = [_V4_ORDER.index(key) for key in keys]
    return positions == sorted(positions)


def _bounded(value: object) -> Decimal | None:
    """A plain decimal score in 0-10: never a bool, an exponent, padding or digit separators."""
    if isinstance(value, bool) or not isinstance(value, int | float | str | Decimal):
        return None
    text = str(value)
    if not _DECIMAL.fullmatch(text):
        return None
    try:
        number = Decimal(text)
    except InvalidOperation:
        return None
    return number if 0 <= number <= 10 else None


def distinct(scores: Iterable[CvssScore | None]) -> tuple[CvssScore, ...]:
    """The trusted scores, each exact statement once: two authorities, or two scores for one
    vector, are both kept."""
    seen: dict[tuple[object, ...], CvssScore] = {}
    for score in scores:
        if score is not None:
            key = (score.source, score.version, score.vector, score.document, score.scored_by)
            named = score.publisher.namespace if score.publisher is not None else None
            scope = score.product_scope.key if score.product_scope is not None else None
            seen.setdefault((*key, score.score, named, scope), score)
    return tuple(seen.values())


class _CsafCve(Dto):
    cve_id: StrictStr | None = Field(None, alias="cve")


class _CsafRecords(Dto):
    """A CSAF document's CVEs alone: naming them never validates its product tree."""

    vulnerabilities: tuple[_CsafCve, ...] = ()


def record_ids(kind: str, raw: bytes) -> tuple[str, ...]:
    """The record ids a document names, `kind` being its scores' `document` prefix: each CVE an
    NVD response holds, else the one record's; checked against the id asked for."""
    if kind == "nvd":
        record = _parsed(_NvdRecord, raw, "an NVD API 2.0 CVE record")
        return tuple(v.cve.cve_id for v in record.vulnerabilities)
    if kind == "cve-list":
        return (_parsed(_CveListHeader, raw, "a CVE List record").metadata.cve_id,)
    if kind == "osv":
        return (_parsed(_OsvRecord, raw, "an OSV record").record_id,)
    if kind == "rh-cve":
        return (_parsed(_RhCveRecord, raw, "a Red Hat Security Data CVE record").cve_id,)
    if kind == "csaf":
        records = _parsed(_CsafRecords, raw, "a CSAF VEX document")
        return tuple(dict.fromkeys(v.cve_id for v in records.vulnerabilities if v.cve_id))
    raise ValidationError(f"{kind}: not a document kind with record ids")
