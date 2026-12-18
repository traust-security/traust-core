from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Body, Query

from traust_core.v1.errors import NotFoundError
from traust_core.v1.models.dependencies import (
    Advisory,
    AdvisoryIdentifier,
    AdvisoryPackage,
    AdvisoryRecord,
    AffectedDependency,
    ImpactAnswer,
    ImpactExport,
    ImpactGroupBy,
    ImpactInput,
    SymbolResolution,
    parse_advisory_identifier,
)
from traust_core.v1.models.operations import InvestigateRequest, InvestigationPlan
from traust_core.v1.rest.common.deps import Caller
from traust_core.v1.rest.common.problems import PROBLEMS
from traust_core.v1.rest.exposure.service import Exposure

router = APIRouter()


@router.get("/v1/advisories", responses=PROBLEMS(401, 404, 422))
def find_advisory(
    exposure: Exposure,
    _: Caller,
    identifier: Annotated[str, Query(min_length=1, max_length=128)],
) -> AdvisoryRecord:
    """An advisory by any id (CVE-, GHSA-, GO-, MAL-…) as its source states it now, kept with its
    aliases and packages; `advisory_id` is what `/affected` takes. 404 when the source has none."""
    found = exposure.find_advisory(AdvisoryIdentifier(identifier))
    if found is None:
        raise NotFoundError(f"advisory {identifier}: its source doesn't know it")
    return found


@router.get("/v1/advisories/{advisory_id}", responses=PROBLEMS(401, 404))
def get_advisory(advisory_id: UUID, exposure: Exposure, _: Caller) -> Advisory:
    return exposure.get_advisory(advisory_id)


@router.get("/v1/advisories/{advisory_id}/packages", responses=PROBLEMS(401))
def packages_affected(advisory_id: UUID, exposure: Exposure, _: Caller) -> list[AdvisoryPackage]:
    return exposure.packages_affected(advisory_id)


@router.get("/v1/advisories/{advisory_id}/affected", responses=PROBLEMS(401))
def affected(advisory_id: UUID, exposure: Exposure, _: Caller) -> list[AffectedDependency]:
    """The advisory's blast radius: the commits and the path by which each is affected."""
    return exposure.affected(advisory_id)


@router.get("/v1/advisories/{advisory_id}/symbols", responses=PROBLEMS(401, 404))
def resolve_advisory_symbols(
    advisory_id: UUID, exposure: Exposure, _: Caller, include_fix_commits: bool = False
) -> SymbolResolution:
    """The advisory's candidate vulnerable functions, each with its source (`published`: what
    OSV publishes; `fix_commit`: what a fix commit changes, read only when nothing is published
    unless `include_fix_commits`), its module-level changes, and each gap in what could be read.
    Candidates, never a verdict; read live, nothing is recorded."""
    return exposure.resolve_symbols(advisory_id, include_fix_commits=include_fix_commits)


@router.get("/v1/advisories/{identifier}/impact", responses=PROBLEMS(401, 404, 422))
def advisory_impact(
    identifier: str,
    exposure: Exposure,
    _: Caller,
    group_by: ImpactGroupBy = ImpactGroupBy.REPOSITORY,
    repository_ids: Annotated[list[UUID] | None, Query()] = None,
    scoped: bool = False,
) -> ImpactAnswer:
    """Every tracked ref's outcome for the advisory (any id its source knows, or its recorded
    id): branch rows for the refs using its ecosystems, counts for the proven rest and every
    gap, what a fill could fix, and how old the head observations are. Each in-range row
    carries its evidence grade — a range match alone is `likely_affected`; `affected` and
    `not_observed` rest on a reachability verdict recorded at that exact head — and the
    answer's caveats name what its evidence cannot see. The answer always carries every
    rollup of the same branches: `repositories` (canonical), `products` with releases that
    reference them by id, and the `unassigned` integrity lane; `group_by` is reserved.
    `scoped=true` makes `repository_ids` the whole scope even when none are given: an empty
    scope answers incomplete, never "not affected"."""
    scope = repository_ids if repository_ids or not scoped else []
    return exposure.impact(_advisory(identifier), group_by=group_by, repository_ids=scope)


@router.post(
    "/v1/advisories/{identifier}/impact/investigate", responses=PROBLEMS(401, 403, 404, 422)
)
def investigate_advisory_impact(
    identifier: str,
    exposure: Exposure,
    caller: Caller,
    request: Annotated[InvestigateRequest, Body(default_factory=InvestigateRequest)],
) -> InvestigationPlan:
    """The one request door: core plans each repository (a scan when one is due, else the
    analysis when evidence is due, else nothing, saying why) and queues the orders in one
    batch a poll watches (`ListOrders(run_batch_id)`). Without `repository_ids` (or a body),
    every repository in the answer with a gap or evidence due; ids outside it are ignored."""
    return exposure.investigate(_advisory(identifier), caller, request.repository_ids)


def _advisory(identifier: str) -> AdvisoryIdentifier | UUID:
    try:
        return UUID(identifier)
    except ValueError:
        return parse_advisory_identifier(AdvisoryIdentifier(identifier))


@router.get("/v1/advisories/{advisory_id}/impact-report", responses=PROBLEMS(401, 404))
def export_advisory_impacts(advisory_id: UUID, exposure: Exposure, _: Caller) -> ImpactExport:
    """Every commit's latest recorded verdicts for the advisory, one row per package and
    installed version, each with its complete document; read from what is kept, never refreshed."""
    return exposure.export_impacts(advisory_id)


@router.get("/v1/advisories/{advisory_id}/impact-inputs", responses=PROBLEMS(401, 404, 422))
def prepare_advisory_impacts(
    advisory_id: UUID, repository_ref_id: UUID, exposure: Exposure, _: Caller
) -> tuple[ImpactInput, ...]:
    """What one commit's analysis would work from, one input per package and installed version
    (the SBOM pass; nothing is recorded)."""
    return exposure.prepare(advisory_id, repository_ref_id)
