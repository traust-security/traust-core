"""Fix-commit references, ported from traust src/traust/cli/resolve_advisory_symbols.py
(development); the changed-function scenarios live with their owner,
tests/v1/providers/test_changed_functions.py."""

from __future__ import annotations

import pytest

from traust_core.v1.models.fix_commits import fix_commits

URL = "https://github.com/org/lib/commit/abc1234"


@pytest.mark.parametrize(
    ("url", "found"),
    [
        (URL, ("github.com", "org/lib", "abc1234")),
        (
            "https://gitlab.com/group/sub/lib/-/commit/0123abcd",
            ("gitlab.com", "group/sub/lib", "0123abcd"),
        ),
        (
            "https://git.example.org/cgit/glibc.git/commit/?id=deadbeef1",
            ("git.example.org", "cgit/glibc.git/commit", "deadbeef1"),
        ),
        (
            "https://git.example.org/cgit/sqlite.git/commit/?h=cafebabe1",
            ("git.example.org", "cgit/sqlite.git/commit", "cafebabe1"),
        ),
    ],
)
def test_commit_references_name_the_repository_and_sha(
    url: str, found: tuple[str, str, str]
) -> None:
    [commit], pulls = fix_commits([url])
    assert (commit.host, commit.repo, commit.sha, commit.url) == (*found, url)
    assert pulls == []


def test_pull_requests_are_listed_and_repeats_collapse() -> None:
    pull = "https://github.com/org/lib/pull/42"
    commits, pulls = fix_commits([URL, URL + "#diff", pull, "https://nvd.nist.gov/vuln/CVE-1"])
    assert [c.sha for c in commits] == ["abc1234"]
    assert pulls == [pull]
