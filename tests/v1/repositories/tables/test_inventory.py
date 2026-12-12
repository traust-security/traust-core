"""1 · Inventory repositories: natural-key lookups and the temporal ownership reads."""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

import pytest
import sqlalchemy as sa

from tests.v1.repositories.tables.conftest import (
    SHA,
    T0,
    Seed,
    apart,
    repository_for,
    same_rows,
)
from traust_core.v1.errors import NotFoundError

B = "b" * 40


def test_lookups_by_natural_key(seed: Seed) -> None:
    u = seed.uow
    product = seed.product(slug="ocp")
    release = seed.release(product, version="4.22")
    repo = seed.repository(url="https://github.com/org/x")
    team = seed.team(name="core")
    assert u.products.find_by_slug("ocp") == product
    assert u.releases.find(product.id, "4.22") == release
    assert u.repositories.find_by_url("https://github.com/org/x") == repo
    assert u.teams.find_by_name("core") == team
    assert u.products.find_by_slug("nope") is None
    assert u.releases.find(product.id, "9.9") is None


def test_the_batch_url_lookup_answers_the_exact_spellings(seed: Seed) -> None:
    """The resolution door's first tier: the rows registered at these URLs, one statement
    per batch — misses answered by absence, never an error."""
    u = seed.uow
    one = seed.repository(url="https://github.com/org/one")
    two = seed.repository(url="https://gitlab.com/org/two")
    found = u.repositories.find_by_urls(
        ["https://github.com/org/one", "https://github.com/org/missing", two.url]
    )
    assert same_rows(found, [one, two])
    assert u.repositories.find_by_urls([]) == []


def test_the_batch_casefold_lookup_answers_every_folded_row(seed: Seed) -> None:
    """The resolution door's GitHub tier: every row whose URL matches one of the spellings
    ignoring case — several rows under one folded key included (the door lists them as
    candidates, never picks), oldest first."""
    u = seed.uow
    first = seed.repository(url="https://github.com/org/casey")
    apart()  # separate the creation stamps: the candidates answer oldest first
    second = seed.repository(url="https://github.com/Org/CASEY")
    found = u.repositories.find_by_urls_casefold(
        ["https://github.com/ORG/casey", "https://gitlab.com/ORG/OTHER"]
    )
    assert same_rows(found, [first, second])
    assert u.repositories.find_by_urls_casefold([]) == []


def test_releases_and_components_list_by_parent(seed: Seed) -> None:
    u = seed.uow
    product, other = seed.product(), seed.product()
    r1, r2 = seed.release(product), seed.release(product)
    seed.release(other)
    ref = seed.repository_ref()
    c1, c2 = seed.component(r1, ref), seed.component(r2, ref)
    assert same_rows(u.releases.list_for_product(product.id), [r1, r2])
    assert u.components.list_for_release(r1.id) == [c1]
    assert same_rows(u.components.list_for_ref(ref.id), [c1, c2])
    assert u.components.find(r2.id, ref.id) == c2


def test_component_remove_deletes_one_release_component_only(seed: Seed) -> None:
    u = seed.uow
    product = seed.product()
    release, other = seed.release(product), seed.release(product)
    keeping, gone_ref = seed.repository_ref(), seed.repository_ref()
    kept, removed = seed.component(release, keeping), seed.component(release, gone_ref)
    apart = seed.component(other, gone_ref)
    u.components.remove(release.id, gone_ref.id)
    assert u.components.list_for_release(release.id) == [kept]
    assert u.components.list_for_ref(gone_ref.id) == [apart]
    assert u.components.find(release.id, removed.repository_ref_id) is None


def test_ref_lookup_separates_named_and_bare_commits(seed: Seed) -> None:
    u = seed.uow
    repo = seed.repository()
    main = seed.repository_ref(repo, name="main", sha=SHA)
    bare = seed.repository_ref(repo, name=None, kind=None, sha=B)
    assert u.repository_refs.find(repo.id, "main", SHA) == main
    assert u.repository_refs.find(repo.id, None, B) == bare
    assert u.repository_refs.find(repo.id, None, SHA) is None
    assert u.repository_refs.find(repo.id, "main", B) is None
    assert same_rows(u.repository_refs.list_for(repo.id), [main, bare])


def test_default_ref_is_the_latest_recorded_default(seed: Seed) -> None:
    u = seed.uow
    repo = seed.repository()
    assert u.repository_refs.default(repo.id) is None
    seed.repository_ref(repo, name="dev", sha=SHA)
    first = seed.repository_ref(repo, name="main", sha=SHA, is_default=True)
    assert u.repository_refs.default(repo.id) == first
    u.commit()  # a later scan, a later transaction
    apart()
    later = seed.repository_ref(repo, name="main", sha=B, is_default=True)
    assert u.repository_refs.default(repo.id) == later


def test_tracked_lines_across_the_fleet(seed: Seed) -> None:
    u = seed.uow
    repo_a, repo_b = seed.repository(), seed.repository()
    assert u.repository_refs.list_lines() == []
    dev = seed.repository_ref(repo_a, name="dev", sha=SHA)  # an attached line, never default
    a_first = seed.repository_ref(repo_a, name="main", sha=SHA, is_default=True)
    b_head = seed.repository_ref(repo_b, name="main", sha=B, is_default=True)
    seed.repository_ref(repo_a, name=None, kind=None, sha=B)  # a bare commit: no line
    seed.repository_ref(repo_a, name="v1.0", kind="tag", sha=B)  # a tag: not a line
    u.commit()
    apart()
    a_later = seed.repository_ref(repo_a, name="main", sha=B, is_default=True)
    u.commit()
    assert same_rows(u.repository_refs.list_lines(), [dev, a_later, b_head])
    assert a_first not in u.repository_refs.list_lines()
    assert u.repository_refs.list_lines(repo_a.id) == [dev, a_later]
    assert u.repository_refs.list_lines(repo_b.id) == [b_head]


def test_refs_carrying_a_manifest_sbom(seed: Seed) -> None:
    sbom = seed.sbom()
    ref = seed.repository_ref(manifest_sbom_id=sbom.id)
    seed.repository_ref()
    assert seed.uow.repository_refs.list_for_manifest_sbom(sbom.id) == [ref]


def test_ownership_current_and_as_of(seed: Seed) -> None:
    u = seed.uow
    repo, platform, core = seed.repository(), seed.team(), seed.team()
    day = timedelta(days=1)
    old = seed.ownership(repo, platform, valid_from=T0, valid_to=T0 + 10 * day)
    new = seed.ownership(repo, core, valid_from=T0 + 10 * day)
    assert u.ownerships.current(repo.id) == [new]
    assert u.ownerships.as_of(repo.id, T0 - day) == []
    assert u.ownerships.as_of(repo.id, T0) == [old]  # valid_from is inclusive
    assert u.ownerships.as_of(repo.id, T0 + 10 * day) == [new]  # valid_to is exclusive
    assert u.ownerships.list_for_team(platform.id) == [old]


def test_closing_ownership_moves_it_out_of_current(seed: Seed) -> None:
    u = seed.uow
    owned = seed.ownership()
    closed = u.ownerships.update(owned.model_copy(update={"valid_to": T0 + timedelta(days=3)}))
    assert u.ownerships.current(owned.repository_id) == []
    assert u.ownerships.as_of(owned.repository_id, T0 + timedelta(days=1)) == [closed]


def test_archived_is_unknown_until_observed(seed: Seed) -> None:
    repos = seed.uow.repositories
    unobserved, archived = seed.repository(), seed.repository(archived=True)
    assert repos.get(unobserved.id).archived is None
    assert repos.get(archived.id).archived is True
    assert repos.update(unobserved.model_copy(update={"archived": False})).archived is False


def test_products_list_by_slug_after_a_position(seed: Seed) -> None:
    u = seed.uow
    b, a, c = seed.product(slug="b"), seed.product(slug="a"), seed.product(slug="c")
    assert u.products.list_after(None, 2) == [a, b]
    assert u.products.list_after("b", 2) == [c]
    assert u.products.list_after("c", 2) == []


def test_a_private_mirror_is_a_non_public_fork(seed: Seed) -> None:
    upstream = seed.repository()
    assert seed.uow.repositories.find_private_mirror(upstream.id) is None
    seed.repository(upstream_id=upstream.id, public=True)
    mirror = seed.repository(upstream_id=upstream.id, public=False)
    seed.repository(public=False)
    assert seed.uow.repositories.find_private_mirror(upstream.id) == mirror
    assert seed.uow.repositories.find_private_mirror(mirror.id) is None


def test_forks_list_by_upstream_in_one_read(seed: Seed) -> None:
    u = seed.uow
    one, two = seed.repository(), seed.repository()
    fork, mirror = seed.repository(upstream_id=one.id), seed.repository(upstream_id=one.id)
    second_fork = seed.repository(upstream_id=two.id, archived=True)
    unrelated = seed.repository()
    assert same_rows(
        u.repositories.list_by_upstreams([one.id, two.id]), [fork, mirror, second_fork]
    )
    assert u.repositories.list_by_upstreams([unrelated.id]) == []
    assert u.repositories.list_by_upstreams([]) == []


def test_feed_after_reads_releases_by_record_time_and_resumes_after_ties(seed: Seed) -> None:
    releases = seed.uow.releases
    assert releases.feed_after(None, 10) == []
    product = seed.product()
    late = seed.release(product)
    tied = [seed.release(product) for _ in range(3)]
    table = repository_for(seed.uow, "release").table
    seed.uow.connection.execute(
        sa.update(table)
        .where(table.c.id.in_([r.id for r in tied]))
        .values(created_at=T0 - timedelta(days=1))
    )
    rows = sorted(
        (r for r in releases.list_for_product(product.id) if r.id != late.id),
        key=lambda r: str(r.id),
    )
    assert releases.feed_after(None, 10) == [*rows, late]
    assert releases.feed_after(None, 2) == rows[:2]
    for i, row in enumerate(rows):
        assert row.created_at is not None and row.id is not None
        assert releases.feed_after((row.created_at, row.id), 10) == [*rows[i + 1 :], late]


def test_refs_list_by_id(seed: Seed) -> None:
    refs = seed.uow.repository_refs
    one, two = seed.repository_ref(), seed.repository_ref()
    seed.repository_ref()
    assert same_rows(refs.list_by_ids([one.id, two.id]), [one, two])  # type: ignore[list-item]
    assert refs.list_by_ids([]) == []


def test_repositories_list_by_id(seed: Seed) -> None:
    repositories = seed.uow.repositories
    one, two = seed.repository(), seed.repository()
    seed.repository()
    assert same_rows(repositories.list_by_ids([one.id, two.id]), [one, two])  # type: ignore[list-item]
    assert repositories.list_by_ids([]) == []


def test_a_ref_locked_for_update_is_the_ref_and_a_missing_one_raises(seed: Seed) -> None:
    ref = seed.repository_ref()
    assert ref.id is not None
    assert seed.uow.repository_refs.get_for_update(ref.id) == ref
    with pytest.raises(NotFoundError):
        seed.uow.repository_refs.get_for_update(uuid4())


def test_repository_get_for_update_finds_the_row_or_raises(seed: Seed) -> None:
    repository = seed.repository()
    assert repository.id is not None
    assert seed.uow.repositories.get_for_update(repository.id) == repository
    with pytest.raises(NotFoundError, match="repository"):
        seed.uow.repositories.get_for_update(uuid4())


def test_ref_census_columns_read_the_repositories_in_batches(seed: Seed) -> None:
    """(id, repository_id, name, kind, sha, is_default) in (created_at, id) order: the
    census folds default lines without a model per ref."""
    u = seed.uow
    repo, out = seed.repository(), seed.repository()
    head = seed.repository_ref(repo, name="main", kind="branch", is_default=True)
    apart()
    bare = seed.repository_ref(repo, name=None, kind=None, is_default=False)
    seed.repository_ref(out)
    found = u.repository_refs.census_for_repositories([repo.id, repo.id])
    assert found == [
        (head.id, repo.id, "main", "branch", head.sha, True),
        (bare.id, repo.id, None, None, bare.sha, False),
    ]
    assert u.repository_refs.census_for_repositories([]) == []
