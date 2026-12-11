"""A dependency finding's identity: the exposure key (repository, advisory, package) that an
impact analysis and a report both mint, so one advisory reaching one package in one
repository is one finding, whichever records first."""

from __future__ import annotations

import time
from collections.abc import Sequence
from datetime import datetime
from typing import TYPE_CHECKING

from traust_core.v1.errors import ConflictError
from traust_core.v1.models.artifacts import AssessmentArtifact, ReportArtifact, VulnFindingsArtifact
from traust_core.v1.models.dependencies import Advisory, Ecosystem, package_name
from traust_core.v1.models.findings import ExposureKey, FindingCandidate
from traust_core.v1.models.purl import Purl

if TYPE_CHECKING:
    from traust_core.v1.repositories.contract import TraustUnitOfWork
    from traust_core.v1.services.exposure import KeptAdvisory, StoredAdvisories


def stored_name(ecosystem: str, module: str) -> str:
    """The package name as core stores it for its ecosystem (`package_name`): PyPI names
    compare normalised, npm names lower-case; other ecosystems keep their spelling."""
    try:
        return package_name(Ecosystem(ecosystem), module)
    except ValueError:
        return module


def exposure_key(
    advisory: Advisory,
    ecosystem: str,
    module: str,
    *,
    fork: bool = False,
    distribution: str | None = None,
) -> ExposureKey:
    """The key both an impact analysis and a report use, the package spelled as core stores it;
    a fork of the package (`fork`), and a distro package of another `distribution`, are keyed
    apart."""
    assert advisory.id is not None
    return ExposureKey(
        advisory_id=advisory.id,
        advisory=advisory.identifier,
        ecosystem=ecosystem,
        package=stored_name(ecosystem, module),
        fork=fork,
        distribution=distribution,
    )


def stated_distribution(candidate: FindingCandidate, ecosystem: str) -> str | None:
    """The distribution the candidate's stated purl names for its package in `ecosystem`
    (`pkg:rpm/vendor-a/x`: `vendor-a`); None when it states none, or names another package,
    which intake refuses."""
    stated = candidate.package
    purl = Purl.try_parse(stated.purl) if stated is not None and stated.purl else None
    if stated is None or purl is None or purl.ecosystem is None:
        return None
    if purl.ecosystem.value != ecosystem or not purl.names(stored_name(ecosystem, stated.module)):
        return None
    return purl.distribution


def purl_ecosystem(candidate: FindingCandidate) -> str | None:
    """The ecosystem the candidate's stated purl names, when its package is the stated module."""
    stated = candidate.package
    purl = Purl.try_parse(stated.purl) if stated is not None and stated.purl else None
    if stated is None or purl is None or (ecosystem := purl.ecosystem) is None:
        return None
    return ecosystem.value if purl.names(stored_name(ecosystem.value, stated.module)) else None


def with_exposures(
    doc: AssessmentArtifact,
    candidates: Sequence[FindingCandidate],
    advisories: StoredAdvisories | None,
    *,
    as_of: datetime | None = None,
) -> list[FindingCandidate]:
    """A report or vuln-scan finding whose `dependency` names a stored advisory and its module
    is identified as the dependency finding an impact analysis files for it. An omitted
    ecosystem is the stored advisory's when it names the module in exactly one, else the
    stated purl's when that names the module; a dependency naming an advisory core doesn't
    keep stays fingerprinted as reported.
    Recording and the settling of held moves both call this, so a candidate has one identity
    in either. `candidates` are the document's findings, in row order: each is identified by
    its own row's dependency, never by another row sharing its label. A distro package's key
    names the distribution its purl states. `as_of` reads the store as it was then (the
    identity a held row had when its audit was recorded): advisories and their links are
    append-only (contracts 0012), so what the store kept then is exact."""
    if advisories is None or not isinstance(doc, ReportArtifact | VulnFindingsArtifact):
        # a report's and a vuln-scan's findings state `dependency` (traust-contracts#190)
        return list(candidates)
    rows = doc.findings
    if all(e.dependency is None for e in rows):
        return list(candidates)
    out = []
    kept: dict[tuple[str, str], KeptAdvisory | None] = {}  # one read per advisory and module
    for entry, candidate in zip(rows, candidates, strict=True):
        if str(entry.id) != str(candidate.label):
            raise ValueError(f"candidate {candidate.label} is not row {entry.id}'s")
        dependency = entry.dependency
        if dependency is None or candidate.exposure is not None or not dependency.module:
            out.append(candidate)
            continue
        asked = (dependency.advisory, dependency.module)
        if asked not in kept:
            kept[asked] = advisories.kept(*asked)
        advisory = kept[asked]
        canonical = (
            None
            if advisory is None
            else advisory.canonical
            if as_of is None
            else advisory.canonical_as_of(as_of)
        )
        ecosystem = str(dependency.ecosystem) if dependency.ecosystem else None
        if ecosystem is None and canonical is not None and advisory is not None:
            # the advisory's ecosystem stands, so intake refuses a purl contradicting it
            linked = advisory.ecosystem_as_of(as_of) if as_of is not None else advisory.ecosystem
            ecosystem = linked or purl_ecosystem(candidate)
        if canonical is None or ecosystem is None:
            out.append(candidate)
            continue
        key = exposure_key(
            canonical,
            ecosystem,
            dependency.module,
            fork=candidate.fork,
            distribution=stated_distribution(candidate, ecosystem),
        )
        out.append(candidate.model_copy(update={"exposure": key}))
    return out


# how long a SQLite recording or settlement waits for its millisecond clock to pass the newest
# link and recorded move
_CLOCK_WAIT_S = 0.25


def hold_links(uow: TraustUnitOfWork, advisories: StoredAdvisories | None) -> None:
    """Until the transaction ends, no feed writes a link and no other recording or settlement
    runs (PostgreSQL's link lock, through the advisories' door; SQLite has one writer), and the
    database clock has passed the newest link and recorded move (SQLite's is
    millisecond-grained, and either may be set back): what this transaction writes next is
    dated strictly after every link it reads and every move settled before it. A clock set
    back is refused to retry, never holding the writer slot or the lock. With no advisories'
    door, nothing reads a link, so only the moves are waited for."""
    if advisories is not None:
        advisories.hold()
    deadline = time.monotonic() + _CLOCK_WAIT_S
    while not (
        (advisories is None or advisories.clock_past()) and uow.decisions.clock_past_moves()
    ):
        if time.monotonic() > deadline:
            raise ConflictError(
                "the database clock is behind the newest advisory link or recorded move; "
                "retry once it has passed it"
            )
        time.sleep(0.001)
