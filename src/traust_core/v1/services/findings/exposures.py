"""A dependency finding's identity: the exposure key (repository, advisory, package) that an
impact analysis and a report both mint, so one advisory reaching one package in one
repository is one finding, whichever records first."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING
from uuid import UUID

from traust_core.v1.models.artifacts import AssessmentArtifact, ReportArtifact, VulnFindingsArtifact
from traust_core.v1.models.dependencies import Advisory, Ecosystem, package_name
from traust_core.v1.models.findings import ExposureKey, FindingCandidate
from traust_core.v1.models.purl import Purl

if TYPE_CHECKING:
    from traust_core.v1.services.exposure import StoredAdvisories


def stored_name(ecosystem: str, module: str) -> str:
    """The package name as core stores it for its ecosystem (`package_name`): PyPI names
    compare normalised, npm names lower-case; other ecosystems keep their spelling."""
    try:
        return package_name(Ecosystem(ecosystem), module)
    except ValueError:
        return module


def exposure_key(
    advisory: Advisory, ecosystem: str, module: str, *, fork: bool = False
) -> ExposureKey:
    """The key both an impact analysis and a report use, the package spelled as core stores it;
    a fork of the package (`fork`) is keyed apart from an import of it."""
    assert advisory.id is not None
    return ExposureKey(
        advisory_id=advisory.id,
        advisory=advisory.identifier,
        ecosystem=ecosystem,
        package=stored_name(ecosystem, module),
        fork=fork,
    )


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
) -> list[FindingCandidate]:
    """A report or vuln-scan finding whose `dependency` names a stored advisory and its module
    is identified as the dependency finding an impact analysis files for it. An omitted
    ecosystem is the stored advisory's when it names the module in exactly one, else the
    stated purl's when that names the module; a dependency naming an advisory core doesn't
    keep stays fingerprinted as reported.
    Recording and the settling of held moves both call this, so a candidate has one identity
    in either. `candidates` are the document's findings, in row order: each is identified by
    its own row's dependency, never by another row sharing its label."""
    if advisories is None or not isinstance(doc, ReportArtifact | VulnFindingsArtifact):
        # a report's and a vuln-scan's findings state `dependency` (traust-contracts#190)
        return list(candidates)
    rows = doc.findings
    if all(e.dependency is None for e in rows):
        return list(candidates)
    out = []
    settled: dict[tuple[UUID, str], str | None] = {}  # one read per advisory and module
    for entry, candidate in zip(rows, candidates, strict=True):
        if str(entry.id) != str(candidate.label):
            raise ValueError(f"candidate {candidate.label} is not row {entry.id}'s")
        dependency = entry.dependency
        if dependency is None or candidate.exposure is not None or not dependency.module:
            out.append(candidate)
            continue
        canonical = advisories.canonical(dependency.advisory)
        ecosystem = str(dependency.ecosystem) if dependency.ecosystem else None
        if ecosystem is None and canonical is not None and canonical.id is not None:
            # the advisory's ecosystem stands, so intake refuses a purl contradicting it
            asked = (canonical.id, dependency.module)
            if asked not in settled:
                settled[asked] = advisories.ecosystem_of(*asked)
            ecosystem = settled[asked] or purl_ecosystem(candidate)
        if canonical is None or ecosystem is None:
            out.append(candidate)
            continue
        key = exposure_key(canonical, ecosystem, dependency.module, fork=candidate.fork)
        out.append(candidate.model_copy(update={"exposure": key}))
    return out
