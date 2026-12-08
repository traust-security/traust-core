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
from traust_core.v1.models.purl import PURL_ECOSYSTEMS, Purl, package_key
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
        package=package,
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
    """Whether a scored product is the finding's package (`matched`)."""
    return bool(matched(scope, package))


def matched(scope: CvssProductScope, package: FindingPackage | None) -> frozenset[str]:
    """The scored products that are the finding's package: their own package URL, or one they
    are a component of through their relationships, names it (`matched_purls`)."""
    stating = matched_purls(scope, package)
    return scope.scored_of(stating) if stating else frozenset()


def matched_purls(scope: CvssProductScope, package: FindingPackage | None) -> dict[str, str]:
    """Each product one of whose own package URLs is the finding's package, with the first of
    them that is. With the finding's own purl, the same type, namespace, name and the identity
    qualifiers both state; without one, the same ecosystem and name, except where a namespace
    names the distribution. A CPE names a platform, so it never matches a package."""
    if package is None:
        return {}
    named = scope.packages
    if package.purl is not None:
        if (own := _purl(package.purl)) is None:
            return {}
        found = named.get((own.type, package_key(own.type, own.package_id)), ())
        stating = [
            (p, t) for purl, p, t in found if purl.namespace == own.namespace and _agree(own, purl)
        ]
    elif package.ecosystem in _NAMESPACED:
        return {}
    else:
        stating = [
            (product_id, text)
            for kind, ecosystem in PURL_ECOSYSTEMS.items()
            if ecosystem is package.ecosystem
            for _, product_id, text in named.get((kind, package_key(kind, package.name)), ())
        ]
    first: dict[str, str] = {}
    for product_id, text in stating:
        first.setdefault(product_id, text)
    return first


def _agree(own: Purl, product: Purl) -> bool:
    stated = dict(own.qualifiers)
    return all(stated[key] == value for key, value in product.qualifiers if key in stated)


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


# a finding's own purl, read for each scoped statement it is matched against
@lru_cache(maxsize=1 << 12)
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
