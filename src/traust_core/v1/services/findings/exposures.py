"""A dependency finding's identity: the exposure key (repository, advisory, package) that an
impact analysis and a report both mint, so one advisory reaching one package in one
repository is one finding, whichever records first."""

from __future__ import annotations

import time
from collections.abc import Collection, Sequence
from datetime import timedelta
from typing import TYPE_CHECKING
from uuid import UUID

from traust_core.v1.errors import ConflictError
from traust_core.v1.models.artifacts import AssessmentArtifact, ReportArtifact, VulnFindingsArtifact
from traust_core.v1.models.dependencies import (
    Advisory,
    Ecosystem,
)
from traust_core.v1.models.findings import ExposureKey, FindingCandidate
from traust_core.v1.models.purl import package_name, stated_purl

if TYPE_CHECKING:
    from traust_core.v1.repositories.contract import TraustUnitOfWork
    from traust_core.v1.services.exposure import StoredAdvisories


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
    purl = stated_purl(stated.purl, stated.module, ecosystem) if stated is not None else None
    return purl.distribution if purl is not None else None


def purl_ecosystem(candidate: FindingCandidate) -> str | None:
    """The ecosystem the candidate's stated purl names, when its package is the stated module."""
    stated = candidate.package
    purl = stated_purl(stated.purl, stated.module, None) if stated is not None else None
    return purl.ecosystem.value if purl is not None and purl.ecosystem is not None else None


def _keyed(
    candidate: FindingCandidate, advisory: Advisory, ecosystem: str, module: str
) -> FindingCandidate:
    """The candidate as the exposure of `advisory` reaching `module` in `ecosystem`: a distro
    package's key names the distribution its purl states, and a fork's its marker."""
    key = exposure_key(
        advisory,
        ecosystem,
        module,
        fork=candidate.fork,
        distribution=stated_distribution(candidate, ecosystem),
    )
    return candidate.model_copy(update={"exposure": key})


def with_exposures(
    doc: AssessmentArtifact,
    candidates: Sequence[FindingCandidate],
    advisories: StoredAdvisories | None,
) -> list[FindingCandidate]:
    """A report or vuln-scan finding whose `dependency` names a stored advisory and its module
    is identified as the dependency finding an impact analysis files for it. An omitted
    ecosystem is the stored advisory's when it names the module in exactly one, else the
    stated purl's when that names the module; a dependency naming an advisory core doesn't
    keep stays fingerprinted as reported. A distro package's key names the distribution its
    purl states, and a fork's its marker. Recording and the settling of held moves both call
    this, so a candidate has one identity in either. `candidates` are the document's findings,
    in row order: each is identified by its own row's dependency, never by another row sharing
    its label."""
    if advisories is None or not isinstance(doc, ReportArtifact | VulnFindingsArtifact):
        # a report's and a vuln-scan's findings state `dependency` (traust-contracts#190)
        return list(candidates)
    rows = doc.findings
    if all(e.dependency is None for e in rows):
        return list(candidates)
    out = []
    for entry, candidate in zip(rows, candidates, strict=True):
        if str(entry.id) != str(candidate.label):
            raise ValueError(f"candidate {candidate.label} is not row {entry.id}'s")
        dependency = entry.dependency
        if dependency is None or candidate.exposure is not None or not dependency.module:
            out.append(candidate)
            continue
        canonical = advisories.canonical(dependency.advisory)
        ecosystem = (
            str(dependency.ecosystem)
            if dependency.ecosystem
            # the advisory's ecosystem stands, so intake refuses a purl contradicting it
            else advisories.ecosystem_of(canonical.id, dependency.module)
            or purl_ecosystem(candidate)
            if canonical is not None and canonical.id is not None
            else None
        )
        if canonical is None or ecosystem is None:
            out.append(candidate)
            continue
        out.append(_keyed(candidate, canonical, ecosystem, dependency.module))
    return out


def recorded_identities(
    doc: AssessmentArtifact,
    candidates: Sequence[FindingCandidate],
    advisories: StoredAdvisories | None,
) -> list[tuple[FindingCandidate, ...]]:
    """Each row's identities a reader of a recorded document tries, in row order: the one
    recording gives it today (`with_exposures`); for a dependency that omits its ecosystem,
    the exposure in each ecosystem the stored advisory names its module in (recording may have
    resolved one before the advisory named the module in another, so they are tried only when
    no single ecosystem resolves it now); and the report's own."""
    exposed = with_exposures(doc, candidates, advisories)
    if advisories is None or not isinstance(doc, ReportArtifact | VulnFindingsArtifact):
        return [(c,) for c in exposed]
    out = []
    for entry, plain, candidate in zip(doc.findings, candidates, exposed, strict=True):
        tried = [candidate]
        dependency = entry.dependency
        if (
            dependency is not None
            and dependency.module
            and not dependency.ecosystem
            and candidate.exposure is None  # one ecosystem resolved it: that one only
            and (canonical := advisories.canonical(dependency.advisory)) is not None
            and canonical.id is not None
        ):
            tried += [
                _keyed(plain, canonical, ecosystem, dependency.module)
                for ecosystem in sorted(advisories.ecosystems_of(canonical.id, dependency.module))
            ]
        out.append(tuple(dict.fromkeys((*tried, plain))))
    return out


# the longest an admission or a move sleeps for the database clock to pass a finding's newest
# move; a move further ahead (the clock set back) is refused at once
_CLOCK_WAIT = timedelta(milliseconds=250)


def wait_past_moves(uow: TraustUnitOfWork, finding_ids: Collection[UUID]) -> bool:
    """Sleep until the database clock has passed these findings' newest recorded move, else
    refuse to retry (SQLite's clock is millisecond-grained, and either may be set back); whether
    they have one."""
    for _ in range(2):  # sleep out the lead once, then check once more
        lead = uow.decisions.newest_move_lead(finding_ids)
        if lead is None or lead < timedelta(0):
            return lead is not None
        if lead > _CLOCK_WAIT:
            break
        time.sleep(lead.total_seconds() + 0.001)
    raise ConflictError(
        "the database clock is behind the newest recorded move; retry once it has passed it"
    )
