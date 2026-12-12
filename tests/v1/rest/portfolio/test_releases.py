"""The re-point door over REST: an admin moves a release's component to a recorded branch
commit; anyone else is a 403."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.rest.conftest import bearer
from traust_core.v1.context import Config, Context
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.identity import IdentityConfig
from traust_core.v1.services.portfolio import PortfolioService

ADMIN = "admin@example.com"
ANALYST = "alice@example.com"


@pytest.fixture
def audited(monkeypatch: pytest.MonkeyPatch) -> None:
    """The internal flag the future audit commit flips; the change tests borrow it."""
    monkeypatch.setattr(PortfolioService, "component_changes_audited", True)


@pytest.fixture
def context(tmp_path: Path) -> Context:
    return Context(
        Config(home=tmp_path, identity=IdentityConfig(trust_local=True, admins=(ADMIN,)))
    )


def released(context: Context) -> tuple[UUID, UUID, UUID, UUID]:
    """A release shipped the repository's main line; its release-4.19 branch carries a
    recorded head. (release_id, repository_id, the shipped ref id, the branch head's)."""
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        repository = seed.repository()
        wrong = seed.repository_ref(repository=repository)  # imported with the wrong line
        head = seed.repository_ref(repository=repository, name="release-4.19", sha="b" * 40)
        release = seed.release()
        seed.component(release, wrong)
        uow.commit()
        assert all(i is not None for i in (repository.id, wrong.id, head.id, release.id))
        return release.id, repository.id, wrong.id, head.id


def test_an_admin_re_points_the_release_component(
    context: Context, client: TestClient, audited: None
) -> None:
    release_id, repository_id, _, head_id = released(context)
    response = client.put(
        f"/v1/releases/{release_id}/components/{repository_id}",
        json={"branch": "release-4.19", "sha": "b" * 40},
        headers=bearer(context, ADMIN),
    )
    assert response.status_code == 200
    assert response.json()["repository_ref_id"] == str(head_id)
    with SqlTraustUnitOfWork(context.database) as uow:
        assert {c.repository_ref_id for c in uow.components.list_for_release(release_id)} == {
            head_id
        }


def test_an_admin_re_point_is_refused_until_the_audit_trail_exists(
    context: Context, client: TestClient
) -> None:
    release_id, repository_id, shipped_id, _ = released(context)
    response = client.put(
        f"/v1/releases/{release_id}/components/{repository_id}",
        json={"branch": "release-4.19", "sha": "b" * 40},
        headers=bearer(context, ADMIN),
    )
    assert response.status_code == 409
    problem = response.json()
    assert problem["title"] == "audit trail pending"
    assert "recorded in the append-only audit trail" in problem["detail"]
    with SqlTraustUnitOfWork(context.database) as uow:
        assert {c.repository_ref_id for c in uow.components.list_for_release(release_id)} == {
            shipped_id
        }


def test_a_re_point_without_the_admin_role_is_a_403(context: Context, client: TestClient) -> None:
    release_id, repository_id, _, _ = released(context)
    body = {"branch": "release-4.19", "sha": "b" * 40}
    denied = client.put(
        f"/v1/releases/{release_id}/components/{repository_id}",
        json=body,
        headers=bearer(context, ANALYST),
    )
    assert denied.status_code == 403
    assert (
        client.put(f"/v1/releases/{release_id}/components/{repository_id}", json=body).status_code
        == 401
    )


def test_a_re_point_of_an_unknown_release_is_a_404(context: Context, client: TestClient) -> None:
    _, repository_id, _, _ = released(context)
    response = client.put(
        f"/v1/releases/{uuid4()}/components/{repository_id}",
        json={"branch": "release-4.19", "sha": "b" * 40},
        headers=bearer(context, ADMIN),
    )
    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"


def test_a_sha_the_branch_never_carried_is_refused(context: Context, client: TestClient) -> None:
    release_id, repository_id, shipped_id, _ = released(context)
    response = client.put(
        f"/v1/releases/{release_id}/components/{repository_id}",
        json={"branch": "release-4.19", "sha": "c" * 40},
        headers=bearer(context, ADMIN),
    )
    assert response.status_code == 422
    with SqlTraustUnitOfWork(context.database) as uow:
        assert {c.repository_ref_id for c in uow.components.list_for_release(release_id)} == {
            shipped_id
        }
