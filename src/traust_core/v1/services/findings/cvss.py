"""Which advisory source's CVSS a finding shows: a vendor's own score for the finding's own
package first (D2), then independent sources first, 3.x before 4.0."""

from __future__ import annotations

from collections.abc import Sequence
from decimal import Decimal
from functools import lru_cache

from traust_core.v1.models.cvss import (
    CvssProductScope,
    CvssScore,
    CvssSource,
    CvssVersion,
    EffectiveCvss,
    FindingPackage,
    distinct,
    score_of,
    severity_of,
)
from traust_core.v1.models.purl import Purl
from traust_core.v1.models.values import canonical_decimal
from traust_core.v1.models.vocabulary import Ecosystem

PRECEDENCE: tuple[CvssSource, ...] = (
    CvssSource.NIST,
    CvssSource.GHSA,
    CvssSource.CNA,
    CvssSource.ADP,
    CvssSource.VENDOR,
    CvssSource.SCANNER,
)
RANKED_VERSIONS: tuple[CvssVersion, ...] = ("3.1", "3.0")
# used only when no source has a 3.x score (owner, 2026-11-19, revising D2)
FALLBACK_VERSION: CvssVersion = "4.0"
# Distro packages carry the distribution as their purl namespace: their name alone, without
# the finding's own purl, can't tell one distribution's package from another's.
_NAMESPACED = frozenset({Ecosystem.RPM, Ecosystem.DEB, Ecosystem.APK})


def effective(scores: Sequence[CvssScore], package: FindingPackage | None = None) -> EffectiveCvss:
    """A vendor's score scoped to a product that is the finding's `package` wins, the highest
    when several match (3.x before 4.0). Otherwise, among the statements scoped to no product,
    the first source in PRECEDENCE with a 3.x score wins, its 3.1 before its 3.0, the highest on
    a tie; with no 3.x score anywhere, its 4.0 score does. A score scoped only to other products
    is kept, never selected. The highest-ranked eligible 4.0 rides alongside either way."""
    kept = distinct(scores)
    matching = [s for s in kept if s.product_scope is not None and covers(s.product_scope, package)]
    eligible = [s for s in kept if s.product_scope is None] + matching
    # NEED(cvss-platform): several matching products are told apart by the finding's platform
    # (its image or product CPE) once Core records one; until then the highest matching score.
    chosen = _highest(matching) or _chosen([s for s in kept if s.product_scope is None])
    return EffectiveCvss(
        chosen=chosen,
        v4=_v4(eligible),
        scores=tuple(sorted(kept, key=_rank)),
        eligible=tuple(sorted(eligible, key=_rank)),
    )


def selection(
    authority: Sequence[CvssScore],
    vector: str | None,
    score: Decimal | None,
    *,
    reported: bool,
    document: str,
    package: FindingPackage | None = None,
) -> EffectiveCvss:
    """`effective` over every authority's statement and the latest report's own: the scanner's
    only when it reported a score its vector computes. An unreported finding selects nothing."""
    if not reported:
        return effective(())
    scanner = None
    if score is not None:
        # the canonical form: SQLite reads 5.3 back as 5.3000000000
        stated = canonical_decimal(score)
        scanner = score_of(CvssSource.SCANNER, vector, document=document, stated=stated)
    return effective([*authority, *([scanner] if scanner is not None else [])], package)


def covers(scope: CvssProductScope, package: FindingPackage | None) -> bool:
    """Whether a scored product is the finding's package: its own package URL, or one it is a
    component of through its relationships, names the package. A CPE names a platform, so it
    never matches a package; the platform end of a relationship never does either."""
    if package is None:
        return False
    return any(
        product.purl is not None and _same_package(product.purl, package)
        for scored in scope.scored
        for product in scope.components(scored)
    )


def conflicting(scores: Sequence[CvssScore]) -> bool:
    """Whether two different authorities' scored statements of one 3.x version fall in
    different bands; one source's differing statements (two CVEs, or one vendor's two
    products) are no conflict, and two vendors are two authorities. `scores`: the statements
    eligible for the finding (`EffectiveCvss.eligible`)."""
    said = {
        (s.version, _authority(s), severity_of(s.vector))
        for s in scores
        if s.source is not CvssSource.SCANNER
        and s.version in RANKED_VERSIONS
        and s.score is not None
    }
    return any(
        v == w and source != other and band != theirs
        for v, source, band in said
        for w, other, theirs in said
    )


def _authority(score: CvssScore) -> tuple[CvssSource, str | None]:
    return score.source, score.publisher.namespace if score.publisher is not None else None


def _same_package(purl: str, package: FindingPackage) -> bool:
    """A product's package URL names the finding's package: with the finding's own purl, the
    same type, namespace, name and identity qualifiers both state; without one, the same
    ecosystem and canonical name, except where a namespace names the distribution."""
    product = _purl(purl)
    if product is None:
        return False
    if package.purl is not None:
        own = _purl(package.purl)
        if own is None or (product.type, product.namespace) != (own.type, own.namespace):
            return False
        agreed = dict(own.qualifiers)
        stated = dict(product.qualifiers)
        return product.package_id.casefold() == own.package_id.casefold() and all(
            agreed[key] == value for key, value in stated.items() if key in agreed
        )
    ecosystem = product.ecosystem
    # casefolded: a purl type that is case-insensitive (`github`) is spelled lower case
    return (
        ecosystem is not None
        and ecosystem not in _NAMESPACED
        and ecosystem.value == package.ecosystem
        and product.package_id.casefold() == package.name.casefold()
    )


# a vendor's scope can list tens of thousands of products, read for every finding it scores
@lru_cache(maxsize=1 << 16)
def _purl(text: str) -> Purl | None:
    return Purl.try_parse(text)


def _highest(scores: Sequence[CvssScore]) -> CvssScore | None:
    for versions in (RANKED_VERSIONS, (FALLBACK_VERSION,)):
        if tier := [s for s in scores if s.version in versions and s.score is not None]:
            return max(tier, key=lambda s: (s.score, s.vector))
    return None


def _chosen(scores: Sequence[CvssScore]) -> CvssScore | None:
    for versions in (RANKED_VERSIONS, (FALLBACK_VERSION,)):
        for source in PRECEDENCE:
            for version in versions:
                tier = [
                    s
                    for s in scores
                    if (s.source, s.version) == (source, version) and s.score is not None
                ]
                if tier:
                    return max(tier, key=lambda s: (s.score, s.vector))
    return None


def _v4(scores: Sequence[CvssScore]) -> CvssScore | None:
    for source in PRECEDENCE:
        if tier := [s for s in scores if (s.source, s.version) == (source, "4.0")]:
            return max(tier, key=lambda s: (s.score is not None, s.score or 0, s.vector))
    return None


def _rank(score: CvssScore) -> tuple[int, int]:
    order = (*RANKED_VERSIONS, "4.0")
    return PRECEDENCE.index(score.source), order.index(score.version)
