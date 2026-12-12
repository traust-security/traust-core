"""The portfolio (inventory) REST resources: repositories, refs, owners, teams and products."""

from __future__ import annotations

from fastapi import APIRouter

from traust_core.v1.rest.portfolio import onboarding, products, releases, repositories, teams

router = APIRouter(tags=["portfolio"])
router.include_router(repositories.router)
router.include_router(products.router)
router.include_router(onboarding.router)
router.include_router(teams.router)
router.include_router(releases.router)

__all__ = ["router"]
