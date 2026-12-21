from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from traust_core.v1.errors import ServiceError, ValidationError
from traust_core.v1.models.inventory import OrgName
from traust_core.v1.models.observation import ComparisonStatus
from traust_core.v1.models.values import GitSha, HttpsRepoUrl, RepoPath
from traust_core.v1.models.vocabulary import LivenessStatus
from traust_core.v1.providers.base import Acquisition, Readiness, Result
from traust_core.v1.providers.clock import Clock
from traust_core.v1.providers.forge_api import ForgeApi
from traust_core.v1.providers.sources import (
    ChangedFile,
    Commit,
    CommitFile,
    Comparison,
    OwnerHint,
    OwnerOrigin,
    Quota,
    RepoInfo,
    RepoTree,
    SourceError,
)

GH_COMPARE_FILE_CAP = 300
GITLAB_DIFF_CAP = 1000
TRIPWIRE_PATCH_CAP = 2_000_000
OWNERS_FILES = ("OWNERS", "CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")
TOP_CONTRIBUTORS = 5
_BOT = re.compile(r"\[bot\]$|^web-flow$|-bot$|-robot$|^dependabot", re.IGNORECASE)
_ORG_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def approvers_from_owners(text: str) -> list[str]:
    """The `approvers:` of an OWNERS file, or the handles a CODEOWNERS file names, in order."""
    found: list[str] = []
    in_block = False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^approvers\s*:", s):
            rest = s.split(":", 1)[1].strip()
            in_block = not rest.startswith("[")
            found += [x.strip(" '\"") for x in rest.strip("[]").split(",") if x.strip()]
            continue
        if in_block and s.startswith("- "):
            found.append(s[2:].strip(" '\""))
            continue
        in_block = False
        found += [h[1:] for h in re.findall(r"@[A-Za-z0-9_./-]+", s)]
    return list(dict.fromkeys(a for a in found if a))


def _base64(content: str) -> str:
    try:
        return base64.b64decode("".join(content.split()), validate=True).decode(errors="replace")
    except (binascii.Error, ValueError) as exc:
        raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc


def _check_baseline(baseline: str) -> None:
    # Existing audit reports contain abbreviated SHAs; do not weaken GitSha.parse().
    if not re.fullmatch(r"[0-9a-f]{7,40}", baseline):
        raise SourceError("unsafe comparison baseline", ComparisonStatus.ERROR)


def _gitlab_listing(project: Mapping[str, Any]) -> Mapping[str, Any]:
    return dict(
        url=project["web_url"],
        archived=project["archived"],
        visibility=project["visibility"],
        fork=bool(project.get("forked_from_project")),
    )


def _github_content(answer: Any) -> str | None:
    """The decoded content of a contents-API answer, or None when the path is
    not a plain file (the caller falls through to the next candidate)."""
    try:
        if answer.get("type") != "file" or not isinstance(answer.get("content"), str):
            return None
        return _base64(answer["content"])
    except AttributeError as exc:
        raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc


# Every read goes over the forge's REST API through the shared ForgeApi (HttpFetcher underneath:
# retries, Retry-After, request-id correlation); tokens ride its headers from
# Config.forge_token_values(). No forge CLI on the runner.


# GitHub lists a commit's files 300 to a page, at most 3000 in all.
_GITHUB_COMMIT_FILES = 300
_GITHUB_COMMIT_PAGES = 10


class CommandSourceProvider:
    name = "forge-cli"

    def __init__(self, clock: Clock, hosts: Mapping[str, str], api: ForgeApi) -> None:
        self._clock, self._hosts, self._api = clock, dict(hosts), api

    def check(self) -> Readiness:
        return Readiness(ready=True)

    def _kind(self, repo: HttpsRepoUrl) -> str:
        checked = HttpsRepoUrl.parse(str(repo), self._hosts)
        kind = self._hosts[checked.host]
        if kind == "github" and len(checked.path.split("/")) != 2:
            raise ValidationError("GitHub source requires an owner/repository URL")
        if kind not in ("github", "gitlab"):
            raise ValidationError(f"unsupported forge kind: {kind}")
        return kind

    def _refused(self, exc: ServiceError) -> SourceError:
        """A failed REST read as an observation status. The fetcher
        retries 429 and 5xx itself (Retry-After, capped backoff), so what
        arrives here failed fast (4xx) or gave up (status None); ForgeApi's
        JSON errors chain a ValueError and stay plain errors. A give-up the
        transport answered positively (NXDOMAIN, refused, TLS) carries that
        word, so the observation can count it as unreachable-from-here —
        a timeout or a 5xx said nothing and never counts."""
        if isinstance(exc.__cause__, ValueError):
            return SourceError(str(exc)[:120], ComparisonStatus.ERROR)
        if exc.status == 401:
            return SourceError(str(exc)[:120], ComparisonStatus.NO_CREDENTIALS)
        if exc.status is None:
            return SourceError(
                str(exc)[:120],
                ComparisonStatus.UNREACHABLE,
                endpoint_unreachable=exc.endpoint_unreachable,
            )
        return SourceError(str(exc)[:120], ComparisonStatus.ERROR)

    def _object(self, host: str, endpoint: str) -> Mapping[str, Any]:
        """One REST read, parsed as an object; a non-object answer is malformed."""
        try:
            payload = self._api.get(host, endpoint)
        except ServiceError as exc:
            raise self._refused(exc) from exc
        if not isinstance(payload, dict):
            raise SourceError("malformed forge response", ComparisonStatus.ERROR)
        return payload

    def _optional(self, host: str, endpoint: str) -> Any | None:
        """One REST read; None only when the forge answers 404."""
        try:
            return self._api.find(host, endpoint)
        except ServiceError as exc:
            raise self._refused(exc) from exc

    def _raw(self, host: str, endpoint: str) -> str | None:
        """One raw-file read (GitLab `files/…/raw`); None only when the forge answers 404."""
        try:
            body = self._api.stream(host, endpoint, lambda r: r.read())
        except ServiceError as exc:
            if exc.status == 404:
                return None
            raise self._refused(exc) from exc
        return body.decode(errors="replace")

    def _items(self, host: str, endpoint: str) -> list[Any]:
        """Every item of a paginated list."""
        try:
            return list(self._api.items(host, endpoint))
        except ServiceError as exc:
            raise self._refused(exc) from exc

    def _result(self, data: Any, repo: HttpsRepoUrl) -> Result[Any]:
        return Result(
            data, Acquisition(provider=self.name, acquired_at=self._clock.now(), source=str(repo))
        )

    def info(self, repo: HttpsRepoUrl) -> Result[RepoInfo]:
        kind = self._kind(repo)
        try:
            if kind == "github":
                payload = self._object(repo.host, f"repos/{repo.path}")
            else:
                payload = self._object(repo.host, f"projects/{quote(repo.path, safe='')}")
        except SourceError as exc:
            # The repository read itself answered 404/410 - visible on the refused
            # read's cause, the fetcher's own error, because _refused flattens every
            # fast 4xx into a plain error: the forge positively reports no such
            # repository, so
            # liveness is `missing`, the gone-class signal the unreachable disposition
            # counts (a private repository the token cannot see answers the same way;
            # the disposition's evidence names the forge's word, and a person's verify
            # or URL correction settles which it was). Other reads' 404s (a file, a
            # branch) stay plain errors.
            cause = exc.__cause__
            if isinstance(cause, ServiceError) and cause.status in (404, 410):
                raise SourceError(
                    f"{repo}: the forge reports no such repository",
                    ComparisonStatus.ERROR,
                    liveness_status=LivenessStatus.MISSING,
                ) from exc
            raise
        if kind == "github":
            try:
                parent = (payload.get("parent") or {}).get("full_name")
            except (AttributeError, TypeError) as exc:
                raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
            data = {
                "pushed_at": payload.get("pushed_at"),
                "archived": payload.get("archived"),
                "default_branch": payload.get("default_branch"),
                "visibility": payload.get("visibility"),
                "fork": payload.get("fork"),
                "parent": parent,
            }
        else:
            try:
                parent = (payload.get("forked_from_project") or {}).get("path_with_namespace")
            except (AttributeError, TypeError) as exc:
                raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
            data = dict(
                pushed_at=payload.get("last_activity_at"),
                archived=payload.get("archived"),
                default_branch=payload.get("default_branch"),
                visibility=payload.get("visibility"),
                fork=bool(parent),
                parent=parent,
            )
        try:
            raw_canonical = payload.get("html_url" if kind == "github" else "web_url")
            canonical = (
                HttpsRepoUrl.parse(raw_canonical, self._hosts)
                if raw_canonical is not None
                else None
            )
            moved = canonical is not None and (
                str(canonical).lower() != str(repo).lower()
                if kind == "github"
                else canonical != repo
            )
            disabled = payload.get("disabled")
            if disabled is not None and not isinstance(disabled, bool):
                raise ValueError("forge disabled flag is not boolean")
            data["liveness_status"] = (
                LivenessStatus.DISABLED
                if disabled is True
                else LivenessStatus.MOVED
                if moved
                else LivenessStatus.ARCHIVED
                if data["archived"] is True
                else LivenessStatus.ACTIVE
                if data["archived"] is False
                else LivenessStatus.UNKNOWN
            )
            data["canonical_url"] = str(canonical) if moved else None
            info = RepoInfo.model_validate(dict(repo=repo, **data), strict=True)
        except (ValueError, TypeError) as exc:
            raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        return self._result(info, repo)

    def owners(self, repo: HttpsRepoUrl) -> Result[list[OwnerHint]]:
        """Approvers from the first OWNERS / CODEOWNERS file found, then top contributors."""
        github = self._kind(repo) == "github"
        project = quote(repo.path, safe="")
        hints: list[OwnerHint] = []
        for name in OWNERS_FILES:
            if github:
                answer = self._optional(repo.host, f"repos/{repo.path}/contents/{name}")
                text = None if answer is None else _github_content(answer)
            else:
                text = self._raw(
                    repo.host,
                    f"projects/{project}/repository/files/{quote(name, safe='')}/raw?ref=HEAD",
                )
            if text is not None:
                hints += [
                    OwnerHint(handle=h, origin=OwnerOrigin.OWNERS_FILE, file=name)
                    for h in approvers_from_owners(text)
                ]
                break
        if github:
            answer = self._optional(repo.host, f"repos/{repo.path}/contributors?per_page=10")
            try:
                names = [c["login"] for c in answer or []]
            except (TypeError, KeyError) as exc:
                raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        else:
            answer = self._optional(
                repo.host, f"projects/{project}/repository/contributors?per_page=10"
            )
            try:
                names = [c.get("name") or c.get("email") or "" for c in answer or []]
            except (ValueError, TypeError, AttributeError) as exc:
                raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        people = [n for n in names if n and not _BOT.search(n)][:TOP_CONTRIBUTORS]
        hints += [OwnerHint(handle=n, origin=OwnerOrigin.CONTRIBUTOR) for n in people]
        return self._result(hints, repo)

    def file(self, repo: HttpsRepoUrl, path: RepoPath, sha: GitSha) -> Result[str | None]:
        """One file's text at a commit; None when the forge has no such file there."""
        if not isinstance(path, RepoPath) or not isinstance(sha, GitSha):
            raise ValidationError("a forge file read needs a RepoPath and a full GitSha")
        GitSha.parse(sha.value)
        if self._kind(repo) == "github":
            answer = self._optional(repo.host, f"repos/{repo.path}/contents/{path}?ref={sha}")
            text = None if answer is None else self._github_file(answer, path)
        else:
            project, name = quote(repo.path, safe=""), quote(str(path), safe="")
            text = self._raw(repo.host, f"projects/{project}/repository/files/{name}/raw?ref={sha}")
        return self._result(text, repo)

    def _github_file(self, answer: Any, path: RepoPath) -> str:
        try:
            kind, encoding, content = answer["type"], answer["encoding"], answer["content"]
        except (ValueError, TypeError, KeyError) as exc:
            raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        if (kind, encoding) != ("file", "base64") or not isinstance(content, str):
            # Directories, symlinks and files over the contents API's 1 MB cap come back so.
            raise SourceError(
                f"{path} is a {kind} the forge returns as {encoding}", ComparisonStatus.ERROR
            )
        return _base64(content)

    def list_org(self, org: OrgName, host: str) -> Result[list[RepoInfo]]:
        """An organisation's (GitLab: group's, with subgroups) non-archived, non-fork repos."""
        kind = self._hosts.get(host)
        segments = org.split("/")
        if kind not in ("github", "gitlab") or not all(map(_ORG_SEGMENT.fullmatch, segments)):
            raise ValidationError(f"cannot list {org!r} on {host!r}")
        if kind == "github":
            if len(segments) != 1:
                raise ValidationError("a GitHub organization has no subgroups")
            try:
                rows = [
                    {
                        "url": row.get("html_url"),
                        "archived": row.get("archived"),
                        "visibility": row.get("visibility"),
                        "fork": row.get("fork"),
                    }
                    for row in map(dict, self._api.items(host, f"orgs/{org}/repos?per_page=100"))
                ]
            except (ValueError, TypeError) as e:
                raise SourceError(
                    f"malformed forge response from list_org: {e}", ComparisonStatus.ERROR
                ) from e
            except ServiceError as exc:
                raise self._refused(exc) from exc
        else:
            endpoint = (
                f"groups/{quote(org, safe='')}/projects?"
                "include_subgroups=true&archived=false&per_page=100"
            )
            try:
                rows = [_gitlab_listing(row) for row in self._items(host, endpoint)]
            except (TypeError, KeyError) as exc:
                raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        try:
            infos = [
                RepoInfo.model_validate(
                    {**row, "repo": HttpsRepoUrl.parse(row.pop("url"), (host,))}, strict=True
                )
                for row in map(dict, rows)
            ]
        except (ValueError, TypeError, KeyError, AttributeError, ValidationError) as exc:
            raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        kept = sorted((i for i in infos if not (i.archived or i.fork)), key=lambda i: str(i.repo))
        return Result(
            kept,
            Acquisition(provider=self.name, acquired_at=self._clock.now(), source=f"{host}/{org}"),
        )

    def compare(self, repo: HttpsRepoUrl, baseline: str, branch: str) -> Result[Comparison]:
        kind = self._kind(repo)
        _check_baseline(baseline)
        if kind == "github":
            payload = self._object(repo.host, f"repos/{repo.path}/compare/{baseline}...HEAD")
        else:
            endpoint = (
                f"projects/{quote(repo.path, safe='')}/repository/compare?"
                f"from={baseline}&to={quote(branch or 'HEAD', safe='')}"
            )
            payload = self._object(repo.host, endpoint)
        try:
            if kind == "github":
                files = tuple(
                    ChangedFile.model_validate(f, strict=True) for f in payload.get("files") or []
                )
                # Boolean/float/null ahead_by must not coerce into a measurement.
                ahead = payload.get("ahead_by")
                if isinstance(ahead, bool) or not isinstance(ahead, int):
                    raise ValueError("ahead_by must be an integer")
                result = Comparison(
                    ahead_by=ahead, files=files, truncated=len(files) >= GH_COMPARE_FILE_CAP
                )
            else:
                diffs = payload.get("diffs") or []
                files = tuple(
                    ChangedFile(
                        filename=d.get("new_path") or d.get("old_path") or "",
                        changes=sum(
                            line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
                            for line in (d.get("diff") or "").splitlines()
                        ),
                    )
                    for d in diffs
                )
                # GitLab omits diff content under collapsed / too_large: the comparison
                # is incomplete, never a complete zero-line measurement.
                omitted = bool(payload.get("too_large")) or any(
                    d.get("collapsed") or d.get("too_large") for d in diffs
                )
                result = Comparison(
                    ahead_by=len(payload.get("commits") or []),
                    files=files,
                    truncated=omitted
                    or bool(payload.get("compare_timeout"))
                    or len(diffs) >= GITLAB_DIFF_CAP,
                    patch="\n".join(d.get("diff") or "" for d in diffs)[:TRIPWIRE_PATCH_CAP],
                )
        except (ValueError, TypeError, AttributeError, KeyError) as exc:
            raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        return self._result(result, repo)

    def compare_patch(self, repo: HttpsRepoUrl, baseline: str) -> Result[str]:
        """The unified diff from the baseline to HEAD, capped (GitHub only: GitLab's `compare`
        already carries it)."""
        if self._kind(repo) != "github":
            raise ValidationError("a compare patch fetch needs a GitHub repository")
        _check_baseline(baseline)
        try:
            raw = self._api.stream(
                repo.host,
                f"repos/{repo.path}/compare/{baseline}...HEAD",
                lambda body: body.read(),
                headers={"Accept": "application/vnd.github.v3.diff"},
            )
            patch = raw.decode(errors="replace")
        except ServiceError as exc:
            raise self._refused(exc) from exc
        return self._result(patch[:TRIPWIRE_PATCH_CAP], repo)

    def tree(self, repo: HttpsRepoUrl, ref: str) -> Result[RepoTree]:
        """Every file path in a branch's or commit's tree, paginating GitLab listings."""
        if self._kind(repo) == "github":
            payload = self._object(
                repo.host, f"repos/{repo.path}/git/trees/{quote(ref, safe='')}?recursive=1"
            )
            try:
                payload = {
                    "truncated": payload["truncated"],
                    "paths": [t["path"] for t in payload["tree"] if t["type"] == "blob"],
                }
            except (TypeError, KeyError) as exc:
                raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        else:
            endpoint = (
                f"projects/{quote(repo.path, safe='')}/repository/tree?"
                f"ref={quote(ref, safe='')}&recursive=true&per_page=100"
            )
            try:
                rows = self._items(repo.host, endpoint)
                paths = []
                for row in rows:
                    if row["type"] not in ("blob", "tree", "commit") or not isinstance(
                        row["path"], str
                    ):
                        raise TypeError("expected a repository tree entry")
                    if row["type"] == "blob":
                        paths.append(row["path"])
                payload = {"paths": paths, "truncated": False}
            except (ValueError, TypeError, KeyError, AttributeError) as exc:
                raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        try:
            tree = RepoTree.model_validate(
                {"paths": tuple(payload.get("paths") or ()), "truncated": payload["truncated"]},
                strict=True,
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        return self._result(tree, repo)

    def head(self, repo: HttpsRepoUrl, branch: str) -> Result[GitSha]:
        """The commit a branch points at."""
        name = quote(branch, safe="")
        try:
            if self._kind(repo) == "github":
                payload = self._object(repo.host, f"repos/{repo.path}/branches/{name}")
                try:
                    sha = (payload.get("commit") or {}).get("sha")
                except (AttributeError, TypeError) as exc:
                    raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
            else:
                endpoint = f"projects/{quote(repo.path, safe='')}/repository/branches/{name}"
                try:
                    sha = (self._object(repo.host, endpoint).get("commit") or {}).get("id")
                except (AttributeError, TypeError) as exc:
                    raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        except SourceError as exc:
            # A repository whose own read answered but whose branch names no commit
            # reads 404 (the unborn ref) or 409 ("Git Repository is empty") - the
            # empty repository's signature when the branch is the default (the only
            # caller that reads the empty marker; a branch import of a missing name
            # carries the same error without the marker mattering), never a
            # transport failure (Qodo #474).
            cause = exc.__cause__
            if isinstance(cause, ServiceError) and cause.status in (404, 409):
                raise SourceError(
                    f"{repo}: no commit on branch {branch}",
                    ComparisonStatus.ERROR,
                    empty_repository=True,
                ) from exc
            raise
        try:
            return self._result(GitSha.parse(sha), repo)
        except (ValidationError, TypeError) as exc:
            raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc

    def commit(self, repo: HttpsRepoUrl, sha: str) -> Result[Commit]:
        """One commit's changed files and their patches, its full sha and its parents."""
        if not re.fullmatch(r"[0-9a-f]{7,40}", sha):
            raise SourceError("unsafe commit sha", ComparisonStatus.ERROR)
        github = self._kind(repo) == "github"
        try:
            if github:
                endpoint = f"repos/{repo.path}/commits/{sha}"
                payload = self._object(repo.host, endpoint)
                full, parents = payload.get("sha") or sha, [p["sha"] for p in payload["parents"]]
                listed = list(payload.get("files") or ())
                page = 1
                while len(listed) == _GITHUB_COMMIT_FILES * page and page < _GITHUB_COMMIT_PAGES:
                    page += 1
                    listed += self._object(repo.host, f"{endpoint}?page={page}").get("files") or ()
                files = [
                    (f.get("filename"), f.get("patch"), f.get("previous_filename")) for f in listed
                ]
            else:
                endpoint = f"projects/{quote(repo.path, safe='')}/repository/commits/{sha}"
                diffs = self._items(repo.host, f"{endpoint}/diff")
                files = [
                    (
                        d.get("new_path") or d.get("old_path"),
                        d.get("diff"),
                        d.get("old_path") if d.get("renamed_file") else None,
                    )
                    for d in diffs
                ]
                meta = self._object(repo.host, endpoint)
                full, parents = meta.get("id") or sha, list(meta["parent_ids"])
            commit = Commit(
                sha=full,
                parents=tuple(parents),
                files=tuple(
                    CommitFile(filename=name, patch=patch or "", previous_filename=previous)
                    for name, patch, previous in files
                    if name
                ),
            )
        except (ValueError, TypeError, AttributeError, KeyError) as exc:
            raise SourceError("malformed forge response", ComparisonStatus.ERROR) from exc
        return self._result(commit, repo)

    def quota(self, repo: HttpsRepoUrl) -> Result[Quota]:
        if self._kind(repo) != "github":
            return self._result(Quota(remaining=None), repo)
        try:
            answer = self._api.get(repo.host, "rate_limit")
            remaining = int(answer["resources"]["core"]["remaining"])
        except (ServiceError, ValueError, TypeError, KeyError):
            remaining = None
        return self._result(Quota(remaining=remaining), repo)
