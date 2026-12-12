from __future__ import annotations

import json
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.rest.conftest import bearer, same_as_in_process
from tests.v1.services.test_exposure_impact import Lookup, refs
from traust_core.v1.context import Context
from traust_core.v1.models.common import PageRequest, Provenance, TimeBucket
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    AffectedSpan,
    ExposureDimension,
    ExposureFilter,
    ImpactFilter,
    Version,
)
from traust_core.v1.models.vocabulary import Ecosystem, SourceType
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork


def test_impacts_summary_and_timeline_match_in_process(
    context: Context, client: TestClient
) -> None:
    svc = context.services().exposure
    impacts = client.get("/v1/impacts", headers=bearer(context)).json()
    same_as_in_process(impacts, svc.impacts(ImpactFilter(), PageRequest(limit=100)))
    summary = client.get(
        "/v1/exposure/summary", params={"group_by": "advisory"}, headers=bearer(context)
    ).json()
    assert summary == [
        r.model_dump(mode="json") for r in svc.summary(ExposureFilter(), ExposureDimension.ADVISORY)
    ]
    series = client.get("/v1/exposure/timeline", headers=bearer(context)).json()
    expected = svc.timeline(ExposureFilter(), TimeBucket.MONTH)
    assert series == [p.model_dump(mode="json") for p in expected]


def test_the_summary_route_narrows_to_the_callers_repositories(
    context: Context, client: TestClient
) -> None:
    advisory = AdvisoryRecord(
        identifier=AdvisoryIdentifier("GHSA-nnnn-mmmm-llll"),
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.NPM,
                name="lodash",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("4.17.21")),),
            ),
        ),
        source="https://osv.test/fixture",
    )
    context.advisories = Lookup(advisory)  # type: ignore[assignment]
    exposure = context.services().exposure
    known = exposure.find_advisory(advisory.identifier)
    assert known is not None and known.advisory_id is not None
    made = refs(context.database, 2)
    for ref in made:
        assert ref.id is not None
        exposure.ingest_sbom(
            json.dumps(
                {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/lodash@9.0.5"}]}
            ).encode(),
            ref.id,
        )
        [prepared] = exposure.prepare(known.advisory_id, ref.id)
        exposure.record(
            ref.id,
            prepared.document("1.0.0"),
            Provenance(
                run_id=uuid4(),
                source=SourceType("impact_report"),
                occurred_at=context.clock.now(),
            ),
        )
    with SqlTraustUnitOfWork(context.database) as uow:
        repos = [r.repository_id for r in uow.repository_refs.list_by_ids([m.id for m in made])]

    unscoped = client.get(
        "/v1/exposure/summary", params={"group_by": "repository"}, headers=bearer(context)
    )
    assert len(unscoped.json()) == 2
    asked = client.get(
        "/v1/exposure/summary",
        params={"group_by": "repository", "repository_ids": str(repos[0])},
        headers=bearer(context),
    )
    assert asked.json() == [
        r.model_dump(mode="json")
        for r in exposure.summary(
            ExposureFilter(repository_ids=(repos[0],)), ExposureDimension.REPOSITORY
        )
    ]
    assert len(asked.json()) == 1
    # scoped with no repositories is the empty scope: zero counts where the same fixture
    # holds a two-group fleet (asserted above), never the fleet
    empty = client.get(
        "/v1/exposure/summary",
        params={"group_by": "repository", "scoped": "true"},
        headers=bearer(context),
    )
    assert empty.json() == []
    fleet_default = client.get(
        "/v1/exposure/summary",
        params={"group_by": "repository", "scoped": "false"},
        headers=bearer(context),
    )
    assert fleet_default.json() == unscoped.json()
    scoped_ids = client.get(
        "/v1/exposure/summary",
        params={"group_by": "repository", "scoped": "true", "repository_ids": str(repos[0])},
        headers=bearer(context),
    )
    assert scoped_ids.json() == asked.json()


def test_a_findings_advisories_canonical_first(context: Context, client: TestClient) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        s = Seed(uow)
        canonical = s.advisory()
        alias = s.advisory(alias_of_id=canonical.id)
        finding = s.finding(advisory_id=alias.id, advisory_match="confirmed")
        uow.commit()
    found = client.get(f"/v1/findings/{finding.id}/advisories", headers=bearer(context)).json()
    assert [a["id"] for a in found] == [str(canonical.id), str(alias.id)]
    assert found == [
        a.model_dump(mode="json") for a in context.services().exposure.advisories_for(finding.id)
    ]
    gone = client.get(f"/v1/findings/{uuid4()}/advisories", headers=bearer(context))
    assert gone.status_code == 404


def test_feed_statuses_match_in_process(context: Context, client: TestClient) -> None:
    feeds = client.get("/v1/feeds", headers=bearer(context)).json()
    assert feeds == [f.model_dump(mode="json") for f in context.services().exposure.feed_statuses()]


@pytest.mark.parametrize(
    ("url", "params"),
    [
        ("/v1/exposure/summary", {}),
        ("/v1/exposure/summary", {"group_by": "nonsense"}),
        ("/v1/impacts", {"classification": "nonsense"}),
        ("/v1/exposure/timeline", {"ecosystem": "nonsense"}),
    ],
)
def test_exposure_reads_reject_bad_parameters(
    context: Context, client: TestClient, url: str, params: dict[str, str]
) -> None:
    assert client.get(url, params=params, headers=bearer(context)).status_code == 422


@pytest.mark.parametrize("url", ["/v1/impacts", "/v1/exposure/summary", "/v1/feeds"])
def test_exposure_reads_need_a_token(client: TestClient, url: str) -> None:
    assert client.get(url).status_code == 401
