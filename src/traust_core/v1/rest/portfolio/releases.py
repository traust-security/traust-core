"""The release resources: an admin re-points a component at one commit of a branch.
Until component changes are recorded in the append-only audit trail, the door refuses
them with 409 'audit trail pending'."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter

from traust_core.v1.models.inventory import Component, ComponentRef
from traust_core.v1.models.values import GitSha
from traust_core.v1.rest.common.deps import Caller
from traust_core.v1.rest.common.problems import PROBLEMS
from traust_core.v1.rest.portfolio.service import Portfolio

router = APIRouter()


@router.put(
    "/v1/releases/{release_id}/components/{repository_id}",
    responses=PROBLEMS(401, 403, 404, 409, 422),
)
def set_release_component(
    release_id: UUID,
    repository_id: UUID,
    portfolio: Portfolio,
    caller: Caller,
    request: ComponentRef,
) -> Component:
    """An admin (403 otherwise) points the release's component of this repository at one
    commit of a branch the repository keeps on record (a sha the branch never carried is
    refused): the release keeps its id, the component names the ref. A repository the
    release ships none of is added."""
    return portfolio.set_component(
        release_id, repository_id, request.branch, GitSha.parse(request.sha), caller
    )
