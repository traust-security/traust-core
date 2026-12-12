"""The impact answer and its investigate door over REST: the HTTP answer is the in-process
answer."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.rest.conftest import bearer, same_as_in_process

# the advisory source stub, alias lookups (related) included
from tests.v1.services.test_exposure_impact import Lookup
from traust_core.v1.context import Context
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    AffectedSpan,
    ImpactState,
    Version,
)
from traust_core.v1.models.vocabulary import Ecosystem
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

AT = datetime(2026, 11, 3, tzinfo=UTC)
CVE = AdvisoryIdentifier("CVE-2026-0001")
LODASH = AdvisoryRecord(
    identifier=CVE,
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.NPM,
            name="lodash",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("4.17.21")),),
        ),
    ),
)


def seeded(context: Context, *, with_sbom: bool, count: int = 1) -> list[UUID]:
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        made = []
        for _ in range(count):
            sbom = seed.sbom() if with_sbom else None
            ref = seed.repository_ref(is_default=True, manifest_sbom_id=sbom.id if sbom else None)
            if sbom is not None:
                package = seed.package(ecosystem="npm", name="lodash")
                seed.dependency(sbom=sbom, package=package, version="4.17.20")
            assert ref.id is not None
            made.append(ref.id)
        uow.commit()
    return made


def test_the_impact_answer_over_http(context: Context, client: TestClient) -> None:
    context.advisories = Lookup(LODASH)  # type: ignore[assignment]
    seeded(context, with_sbom=True)
    seeded(context, with_sbom=False)

    answer = client.get(f"/v1/advisories/{CVE}/impact", headers=bearer(context))
    assert answer.status_code == 200
    same_as_in_process(answer.json(), context.services().exposure.impact(CVE))
    counts = answer.json()["counts"]
    assert counts == {ImpactState.COVERAGE_UNKNOWN.value: 1, ImpactState.NO_SBOM.value: 1}


def test_an_explicitly_empty_scope_over_http(context: Context, client: TestClient) -> None:
    context.advisories = Lookup(LODASH)  # type: ignore[assignment]
    seeded(context, with_sbom=False)
    url = f"/v1/advisories/{CVE}/impact"

    empty = client.get(url, params={"scoped": "true"}, headers=bearer(context)).json()
    same_as_in_process(empty, context.services().exposure.impact(CVE, repository_ids=[]))
    assert (empty["complete"], empty["verdict"]) == (False, "under_investigation")
    unscoped = client.get(url, headers=bearer(context)).json()
    assert unscoped["counts"] == {ImpactState.NO_SBOM.value: 1}


def test_impact_by_recorded_id_unknown_and_malformed(context: Context, client: TestClient) -> None:
    context.advisories = Lookup(LODASH)  # type: ignore[assignment]
    seeded(context, with_sbom=False)
    by_id = client.get(f"/v1/advisories/{CVE}/impact", headers=bearer(context))
    advisory_id = by_id.json()["advisory_id"]
    assert (
        client.get(f"/v1/advisories/{advisory_id}/impact", headers=bearer(context)).status_code
        == 200
    )
    assert (
        client.get("/v1/advisories/CVE-0000-0000/impact", headers=bearer(context)).status_code
        == 404
    )
    assert client.get("/v1/advisories/not-an-id/impact", headers=bearer(context)).status_code == 422
    assert client.get(f"/v1/advisories/{CVE}/impact").status_code == 401


def test_the_investigate_door_queues_one_batch(context: Context, client: TestClient) -> None:
    context.advisories = Lookup(LODASH)  # type: ignore[assignment]
    seeded(context, with_sbom=False, count=2)
    url = f"/v1/advisories/{CVE}/impact/investigate"

    resolved = client.post(url, json={}, headers=bearer(context))
    assert resolved.status_code == 200
    plan = resolved.json()
    assert {(p["action"], p["reason"]) for p in plan["repositories"]} == {("scan", "scan_due")}
    batch = plan["batch"]
    orders = client.get("/v1/orders", params={"run_batch_id": batch["id"]}, headers=bearer(context))
    assert orders.status_code == 200
    # planned until the engine's admission queues them (c129551d)
    assert sorted((o["asset"], o["state"]) for o in orders.json()["items"]) == [
        ("manifest_sbom", "planned"),
        ("manifest_sbom", "planned"),
        ("repo_state", "planned"),
        ("repo_state", "planned"),
    ]
    again = client.post(url, json={}, headers=bearer(context))
    assert again.json()["batch"]["id"] == batch["id"]
    assert client.post(url, json={}).status_code == 401


def test_the_investigate_door_returns_no_batch_with_nothing_to_investigate(
    context: Context, client: TestClient
) -> None:
    context.advisories = Lookup(LODASH)  # type: ignore[assignment]
    [ref_id] = seeded(context, with_sbom=True)
    with SqlTraustUnitOfWork(context.database) as uow:
        repository_id = uow.repository_refs.get(ref_id).repository_id

    resolved = client.post(
        f"/v1/advisories/{CVE}/impact/investigate",
        json={"repository_ids": [str(repository_id)]},
        headers=bearer(context),
    )
    assert resolved.status_code == 200
    assert resolved.json()["batch"] is None
    # no body: the advisory-wide investigate, with nothing an order closes
    unscoped = client.post(f"/v1/advisories/{CVE}/impact/investigate", headers=bearer(context))
    assert unscoped.status_code == 200
    assert unscoped.json() == {
        "batch": None,
        "repositories": [
            {"repository_id": str(repository_id), "action": "none", "reason": "tool_gap"}
        ],
    }


def test_attaching_a_branch_needs_a_known_repository_and_a_token(
    context: Context, client: TestClient
) -> None:
    body = {"branch": "release-4.16"}
    assert (
        client.post(
            f"/v1/repositories/{uuid4()}/branches", json=body, headers=bearer(context)
        ).status_code
        == 404
    )
    with SqlTraustUnitOfWork(context.database) as uow:
        repo = Seed(uow).repository()
        uow.commit()
    assert client.post(f"/v1/repositories/{repo.id}/branches", json=body).status_code == 401
    assert (
        client.post(
            f"/v1/repositories/{repo.id}/branches", json={"branch": ""}, headers=bearer(context)
        ).status_code
        == 422
    )
