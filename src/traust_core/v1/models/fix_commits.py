"""An advisory's fix commits, read from its references, and what reading one found.

Facts only: nothing here classifies. A release-tag SHA in an OSV GIT range is release plumbing,
not the patch, so only commit references count.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from traust_core.v1.models.base import Model
from traust_core.v1.models.dependencies import ModuleChange, VulnerableSymbol

# GitHub, GitLab, and the cgit/gitweb shapes C projects use (glibc, gnutls, sqlite).
_COMMIT = re.compile(
    r"(?:github|gitlab)\.com/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+?)/-?/?commit/([0-9a-f]{7,40})"
)
_CGIT = re.compile(
    r"https?://([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.~-]+)*?)[/?]?(?:[?;&](?:id|h)=)([0-9a-f]{7,40})"
)
_PULL = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/(\d+)")


class FixCommit(Model):
    host: str
    repo: str
    sha: str
    url: str


def fix_commits(urls: Iterable[str]) -> tuple[list[FixCommit], list[str]]:
    """(commit references, pull-request URLs) among an advisory's reference URLs."""
    commits: dict[tuple[str, str], FixCommit] = {}
    pulls: list[str] = []
    for url in urls:
        if m := _COMMIT.search(url):
            host = "gitlab.com" if "gitlab.com" in url else "github.com"
            commits.setdefault((m[1], m[2]), FixCommit(host=host, repo=m[1], sha=m[2], url=url))
        elif m := _CGIT.search(url):
            host, _, repo = m[1].partition("/")
            commits.setdefault((m[1], m[2]), FixCommit(host=host, repo=repo, sha=m[2], url=url))
        elif _PULL.search(url):
            pulls.append(url)
    return list(commits.values()), pulls


class FixCommitRead(Model):
    """One fix commit's changed functions and module-level changes; each gap names what could
    not be read (the commit, a file, a parse), so an empty read is never a clean one."""

    symbols: tuple[VulnerableSymbol, ...] = ()
    module_changes: tuple[ModuleChange, ...] = ()
    gaps: tuple[str, ...] = ()
