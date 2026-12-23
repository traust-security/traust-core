"""Deterministic resolution and verification of component PURL targets against pinned checkouts.

Owns `deterministic-rules-placement`: neither CLI glue nor skills guess module paths or release
associations. Every resolution is verified from build/workspace metadata and git pin evidence.
"""

from __future__ import annotations

import functools
import re
import string
import threading
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

import pydantic
import regex

from traust_core.v1.errors import UnresolvedTargetError, ValidationError
from traust_core.v1.models.base import Model
from traust_core.v1.models.component_target import (
    ComponentTarget,
    ComponentTargetProvenance,
    ComponentTargetRequest,
    ComponentTargetStrategy,
    ComponentTargetVerification,
    PackageManifestCandidate,
    UnresolvedTargetReason,
    canonical_component_purl,
    normalize_component_commit,
    normalize_module_path,
    parse_component_purl,
)
from traust_core.v1.models.purl import Purl, package_name
from traust_core.v1.models.vocabulary import Ecosystem, RefKind
from traust_core.v1.providers.checkout import GitCheckout
from traust_core.v1.providers.package_manifests import PackageManifestScanner
from traust_core.v1.providers.provenance import DsseProvenanceVerifier

_PKG_TAG_SEPARATORS = ("==", "@", "-v", "-", "/v", "/")
_VERSION_PREFIXES = ("", "v", "V", "r", "R")
_REF_VERSION_SEPARATORS = ("-", "_")
_PREFIX_START = frozenset(string.ascii_letters + string.digits)
_PREFIX_CHARS = _PREFIX_START | frozenset("._-")


def _is_valid_prefix_segment(segment: str) -> bool:
    return (
        bool(segment)
        and segment[0] in _PREFIX_START
        and all(ch in _PREFIX_CHARS for ch in segment)
        and ".." not in segment
        and not segment.endswith(".lock")
    )


# The match bound for the deployment-configured suffix regex, applied per call. An opted-in
# deployment may configure a pattern that backtracks catastrophically; the candidate version
# is repository-controlled, so a static pattern check is not enough. When the bound is hit the
# engine raises `TimeoutError`, which the match site turns into a failed match (fail closed).
_REBUILD_MATCH_TIMEOUT_SECONDS = 0.1


@functools.lru_cache(maxsize=64)
def _compile_rebuild_suffix(pattern: str) -> regex.Pattern[str]:
    return regex.compile(pattern)


class ReleaseRefPrefixConfig(Model):
    """One deployment-configured slash-prefixed release tag namespace."""

    prefix: str = pydantic.Field(min_length=1, max_length=128)
    allow_rebuild_suffix: bool = False

    @pydantic.field_validator("prefix")
    @classmethod
    def _valid_prefix(cls, value: str) -> str:
        if not all(_is_valid_prefix_segment(part) for part in value.split("/")):
            raise ValueError(f"invalid release_ref prefix: {value!r}")
        return value


class ComponentTargetConfig(Model):
    """Deployment policy (`component_target:` in traust.yaml) for release-tag namespace
    priority and downstream rebuild manifest-version matching."""

    release_ref_prefixes: tuple[ReleaseRefPrefixConfig, ...] = ()
    rebuild_version_suffix: str | None = pydantic.Field(default=None, min_length=1, max_length=256)

    @pydantic.model_validator(mode="after")
    def _validate_policy(self) -> ComponentTargetConfig:
        seen: set[str] = set()
        for entry in self.release_ref_prefixes:
            if entry.prefix in seen:
                raise ValueError(f"duplicate release_ref_prefixes entry: {entry.prefix!r}")
            seen.add(entry.prefix)
        any_rebuild = any(entry.allow_rebuild_suffix for entry in self.release_ref_prefixes)
        if any_rebuild and self.rebuild_version_suffix is None:
            raise ValueError(
                "allow_rebuild_suffix requires rebuild_version_suffix to be configured"
            )
        if self.rebuild_version_suffix is not None:
            if not any_rebuild:
                raise ValueError(
                    "rebuild_version_suffix requires at least one release_ref_prefixes entry "
                    "with allow_rebuild_suffix: true"
                )
            try:
                compiled = _compile_rebuild_suffix(self.rebuild_version_suffix)
            except regex.error:
                raise ValueError("invalid rebuild_version_suffix regex") from None
            try:
                if compiled.fullmatch("", timeout=_REBUILD_MATCH_TIMEOUT_SECONDS) is not None:
                    raise ValueError("rebuild_version_suffix must not match an empty string")
            except TimeoutError:
                raise ValueError("rebuild_version_suffix match timed out") from None
        return self

    def compiled_rebuild_suffix(self) -> regex.Pattern[str] | None:
        return (
            _compile_rebuild_suffix(self.rebuild_version_suffix)
            if self.rebuild_version_suffix is not None
            else None
        )


_DEFAULT_CONFIG = ComponentTargetConfig()


def _version_tokens(version: str) -> tuple[str, ...]:
    return tuple(f"{prefix}{version}" for prefix in _VERSION_PREFIXES)


def _version_ref_tokens(version: str) -> tuple[str, ...]:
    tokens = _version_tokens(version)
    if "." in version:
        tokens = (*tokens, *_version_tokens(version.replace(".", "_")))
    return tokens


_HEX_DIGEST = re.compile(r"[0-9a-fA-F]{40}([0-9a-fA-F]{24})?")


def _own_tag_names(purl: Purl) -> frozenset[str]:
    """The requester's own package names spelled under its own ecosystem's rules."""
    names = (*_package_tag_names(purl), purl.package_id)
    return frozenset(package_name(purl.ecosystem, n) for n in names)


def _sibling_prefix(
    prefix_parts: Sequence[str],
    siblings: Sequence[tuple[Ecosystem, tuple[str, ...]]],
    purl: Purl,
) -> bool:
    """Whether any part or scoped slice of the ref prefix names one of the sibling packages.

    The tag carries no ecosystem, so both sides are spelled under the sibling's rules and
    under the requester's. A part or multi-segment slice that spells the requester's own
    package name under the requester's ecosystem rules stays eligible before applying a
    foreign sibling's coarser normalization (e.g. npm `foo_bar` vs PyPI `foo-bar`, or Maven
    `App` vs npm/PyPI `app`), while any sibling segment elsewhere in the prefix still rejects
    the tag."""
    parts = tuple(seg for part in prefix_parts for seg in part.split("/") if seg)
    if not parts or not siblings:
        return False

    own_tuples = frozenset(tuple(name.split("/")) for name in _own_tag_names(purl))
    own_parts = tuple(package_name(purl.ecosystem, part) for part in parts)
    n_parts = len(parts)
    own_covered: set[int] = set()
    for span in {len(own_tuple) for own_tuple in own_tuples}:
        if span > n_parts:
            continue
        for start in range(n_parts - span + 1):
            end = start + span
            if own_parts[start:end] in own_tuples:
                own_covered.update(range(start, end))

    spelled_by_eco: dict[Ecosystem, tuple[str, ...]] = {purl.ecosystem: own_parts}
    for sibling_ecosystem, names in siblings:
        ecosystems = tuple(dict.fromkeys((sibling_ecosystem, purl.ecosystem)))
        for ecosystem in ecosystems:
            if ecosystem not in spelled_by_eco:
                spelled_by_eco[ecosystem] = tuple(package_name(ecosystem, part) for part in parts)
        for name in names:
            if "/" not in name:
                for ecosystem in ecosystems:
                    spelled = package_name(ecosystem, name)
                    spelled_parts = spelled_by_eco[ecosystem]
                    for idx, spelled_part in enumerate(spelled_parts):
                        if idx in own_covered:
                            continue
                        if spelled_part == spelled:
                            return True
                continue
            # scoped/grouped: compare contiguous slices of the prefix against the sibling's
            # segments under either ecosystem's spelling, skipping slices that spell the
            # requester's own scoped/grouped identity under its own ecosystem.
            name_parts = name.split("/")
            span = len(name_parts)
            if span > n_parts:
                continue
            for ecosystem in ecosystems:
                scoped = tuple(package_name(ecosystem, part) for part in name_parts)
                spelled_parts = spelled_by_eco[ecosystem]
                for start in range(n_parts - span + 1):
                    end = start + span
                    if own_parts[start:end] in own_tuples:
                        continue
                    if spelled_parts[start:end] == scoped:
                        return True
    return False


def _match_release_ref(ref: str, version: str) -> tuple[list[str], str, tuple[str, ...]] | None:
    """Split `ref` at the part naming `version`. Returns `(prefix, trailing_kind, trailing)`:

    - `none`: the version part ends the tag (`builds/4.1.13.Final`, `LANG_2_6`).
    - `digest`: exactly one hex commit id follows as its own segment
      (`channel/4.1.13.Final/<40-hex>`); the repository the release was built from, not part
      of the version at all.
    - `tail`: the version part ends a `-` or `_`-separated last segment (`pkg-2.6`,
      `LANG_2_6`); `prefix` is the name part before the version, and the trailing is the
      sibling/commit-id guard's concern.
    - `slash`: segments follow the version segment; `trailing` carries them.

    `prefix` is the path before the version part, spelled as the tag spells it."""
    segments = ref.split("/")
    tokens = _version_ref_tokens(version)
    for index, segment in enumerate(segments):
        if segment in tokens:
            rest = tuple(segments[index + 1 :])
            if not rest:
                return segments[:index], "none", ()
            if len(rest) == 1 and _HEX_DIGEST.fullmatch(rest[0]):
                return segments[:index], "digest", ()
            return segments[:index], "slash", rest
    last = segments[-1]
    for sep in _REF_VERSION_SEPARATORS:
        for token in tokens:
            marker = f"{sep}{token}"
            if last.endswith(marker) and len(last) > len(marker):
                name = last[: len(last) - len(marker)].rstrip("-_")
                return ([*segments[:-1], name] if name else segments[:-1]), "tail", ()
    return None


def _trailing_ok(
    trailing_kind: str,
    trailing: Sequence[str],
    version: str,
    candidate_version: str | None,
    rebuild_pattern: regex.Pattern[str] | None,
) -> bool:
    """True when the ref's trailing is release evidence for a manifest bound to `version`.

    A trailing segment names one of exactly three things: the candidate's own manifest version
    (possibly a rebuild of `version`, which only an opted-in prefix may accept), a single hex
    digest, or — for `slash` — exactly one trailing segment that itself matches the rebuild
    qualifier rule. Everything else fails closed: `builds/1.0.0/pkg-b-2.0.0` names nothing the
    candidate declared, and `.../3.2.2.vendor-00002` is a different build than the manifest
    `3.2.2.vendor-00001`."""
    if trailing_kind in ("none", "digest", "tail"):
        # `none`: the version part ends the tag; `digest`: one hex commit id names the built
        # repository; `tail`: the version ends a compound segment (`LANG_2_6`, `pkg-2.6`) whose
        # leading name part is the sibling check's concern, not the version's
        return True
    if len(trailing) != 1:
        return False
    tail = trailing[0]
    if candidate_version is not None:
        # the manifest being classified binds the trailing: equality or an opted-in rebuild of
        # its own version
        if tail == candidate_version:
            if candidate_version == version:
                return True
            return rebuild_pattern is not None and _matches_manifest_version(
                candidate_version, version, rebuild_pattern
            )
        if candidate_version != version:
            # the candidate is itself a rebuild; the trailing must name the same rebuild
            return False
        return rebuild_pattern is not None and _matches_manifest_version(
            tail, version, rebuild_pattern
        )
    # selection only (no candidate yet): the trailing must be a valid rebuild of the version
    return _matches_manifest_version(tail, version, rebuild_pattern)


# what follows a package-tag separator when the tag names a release: a digit-led version
# (`1.0.0`, `v2`, `1.0.0-rc.2`) or a bare label-and-number one (`RC1`, `M2`). A hyphenated
# word before the digits names another package (`pkg-extra-2.0.0`), and so does any further
# name or separator (`client-v2@1.0.0` releases `client-v2`).
_VERSION_TOKEN = re.compile(r"v?\d[0-9A-Za-z.+_-]*|[A-Za-z]+\d+[0-9A-Za-z.+_]*")
# a pre-release label after the version: the RC commit promoted to the final release keeps
# both tags (`foo-1.0.0-rc.2` and `foo-1.0.0`), which is one release, not a conflict
_PRERELEASE = re.compile(
    r"[-.+_]?(?:rc|alpha|beta|pre|preview|dev|milestone|m|cr|a|b)[.-]?\d*", re.IGNORECASE
)
_PROJECT_TAG_SEPARATORS = ("-", "_", "/")


def _repo_slug(repository: str) -> str | None:
    cleaned = repository.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    path = urlsplit(cleaned).path if "://" in cleaned else cleaned
    slug = path.rsplit("/", 1)[-1].strip()
    return slug or None


def _candidate_tag_names(candidate: PackageManifestCandidate) -> tuple[str, ...]:
    """The names a sibling package's release tags carry (its own name, and its scoped or
    grouped form)."""
    package_id = candidate.package_id
    name = package_id.rsplit(":", 1)[-1].rsplit("/", 1)[-1]
    return tuple(dict.fromkeys((package_id, name, package_id.replace(":", "/"))))


def _sibling_tag_names(
    purl: Purl, candidates: Sequence[PackageManifestCandidate]
) -> tuple[tuple[Ecosystem, tuple[str, ...]], ...]:
    """Names sibling packages' release tags carry, one `(ecosystem, names)` pair per sibling.

    `_sibling_prefix` compares the ref prefix against each sibling's names spelled under the
    sibling's own ecosystem rules and under the requesting purl's: a tag carries no ecosystem
    marker, so either may appear in a ref. A same-ecosystem workspace root names the shared
    project rather than a sibling package; a foreign-ecosystem root names another ecosystem's
    package and stays a sibling. Names that spell the requester's own identity under the
    requesting ecosystem's rules are excluded so a shared name never blocks the requester's
    own tags."""
    own_spelled = _own_tag_names(purl)
    found: list[tuple[Ecosystem, tuple[str, ...]]] = []
    for candidate in candidates:
        if candidate.is_workspace_root and candidate.ecosystem == purl.ecosystem:
            continue
        if candidate.package_id == purl.package_id and candidate.ecosystem == purl.ecosystem:
            continue
        names = [
            n
            for n in _candidate_tag_names(candidate)
            if package_name(purl.ecosystem, n) not in own_spelled
        ]
        if not names:
            continue
        sibling_names = tuple(
            dict.fromkeys(
                package_name(ecosystem, n)
                for n in names
                for ecosystem in dict.fromkeys((candidate.ecosystem, purl.ecosystem))
            )
        )
        if sibling_names:
            found.append((candidate.ecosystem, sibling_names))
    return tuple(dict.fromkeys(found))


def _project_prefixes(
    repository: str,
    candidates: Sequence[PackageManifestCandidate],
    purl: Purl,
    sibling_names: Sequence[tuple[Ecosystem, tuple[str, ...]]],
) -> tuple[str, ...]:
    names: list[str] = []
    if (slug := _repo_slug(repository)) and not _sibling_prefix((slug,), sibling_names, purl):
        names.append(slug)
    for cand in candidates:
        if cand.ecosystem != purl.ecosystem:
            continue
        if cand.project_name and not _sibling_prefix((cand.project_name,), sibling_names, purl):
            names.append(cand.project_name)
    return tuple(dict.fromkeys(n for n in names if n))


def _is_shared_release_tag(tag: str, version: str, project_names: Sequence[str] = ()) -> bool:
    if tag in (version, f"v{version}", f"release-{version}", f"rel/{version}"):
        return True
    for proj in project_names:
        for sep in _PROJECT_TAG_SEPARATORS:
            if tag in (f"{proj}{sep}{version}", f"{proj}{sep}v{version}"):
                return True
    return False


def _package_tag_names(purl: Purl) -> tuple[str, ...]:
    names = [purl.name]
    if purl.type == "pypi":
        names.extend([purl.package_id, purl.name.replace("_", "-"), purl.name.replace("-", "_")])
    elif purl.namespace:
        names.append(f"{purl.namespace}/{purl.name}")
    return tuple(dict.fromkeys(names))


def _is_package_release_tag(tag: str, purl: Purl) -> bool:
    for pkg in _package_tag_names(purl):
        for sep in _PKG_TAG_SEPARATORS:
            if tag == f"{pkg}{sep}{purl.version}":
                return True
    return False


def _released_version(tag: str, names: Sequence[str]) -> str | None:
    """The version `tag` releases for one of `names`, or None when it names no such release."""
    for pkg in names:
        for sep in _PKG_TAG_SEPARATORS:
            prefix = f"{pkg}{sep}"
            if tag.startswith(prefix):
                rest = tag[len(prefix) :]
                if _VERSION_TOKEN.fullmatch(rest):
                    return rest.removeprefix("v") if sep in ("-", "/") else rest
    return None


def _matches_manifest_version(
    candidate_version: str,
    purl_version: str,
    rebuild_pattern: regex.Pattern[str] | None,
) -> bool:
    """True when `candidate_version` equals `purl_version`, or (when opted in via config)
    appends `.` or `-` followed by a match for `rebuild_pattern`. An opted-in deployment's
    pattern that would backtrack past the match bound is not a match — fail closed, never
    stall resolution."""
    if candidate_version == purl_version:
        return True
    if (
        rebuild_pattern is None
        or not purl_version
        or not candidate_version.startswith(purl_version)
    ):
        return False
    tail = candidate_version[len(purl_version) :]
    if len(tail) < 2 or tail[0] not in (".", "-"):
        return False
    try:
        return (
            rebuild_pattern.fullmatch(tail[1:], timeout=_REBUILD_MATCH_TIMEOUT_SECONDS) is not None
        )
    except TimeoutError:
        return False


def _conflicting_package_tag(
    tags: Sequence[str],
    purl: Purl,
    siblings: Sequence[PackageManifestCandidate] = (),
    *,
    allowed_versions: frozenset[str] = frozenset(),
) -> str | None:
    """A tag at the pinned commit that releases this package at another version, under any
    separator `_is_package_release_tag` accepts. Not a conflict: a release tag of this
    version, a pre-release of it (an RC commit promoted to the final release), an opted-in
    exact rebuilt manifest version, or a tag that releases a sibling package whose name
    extends this one's (`foo-3d-1.0.0`)."""
    names = _package_tag_names(purl)
    sibling_names = tuple(
        dict.fromkeys(
            n
            for c in siblings
            if c.package_id != purl.package_id
            for n in _candidate_tag_names(c)
            if n not in names
        )
    )
    for tag in tags:
        if _is_package_release_tag(tag, purl):
            continue
        version = _released_version(tag, names)
        if version is None or version == purl.version or version in allowed_versions:
            continue
        if purl.version and version.startswith(purl.version):
            label = version[len(purl.version) :]
            if _PRERELEASE.fullmatch(label):
                continue
        if _released_version(tag, sibling_names) is not None:
            continue
        return tag
    return None


def _release_ref_names_version(
    ref: str | None,
    purl: Purl,
    sibling_names: Sequence[tuple[Ecosystem, tuple[str, ...]]],
    candidate_version: str | None,
    rebuild_pattern: regex.Pattern[str] | None,
) -> bool:
    """`ref` was verified to point at the pinned commit; it is release evidence when it names
    the PURL version as a delimited segment, not under a sibling package's name, and only with
    a trailing that matches the candidate's manifest."""
    if not ref:
        return False
    version = purl.version
    if not version:
        return False
    match = _match_release_ref(ref, version)
    if match is None:
        return False
    prefix_parts, trailing_kind, trailing = match
    if not _trailing_ok(trailing_kind, trailing, version, candidate_version, rebuild_pattern):
        return False
    return not _sibling_prefix(prefix_parts, sibling_names, purl)


def _match_configured_prefix(
    tag: str,
    rule: ReleaseRefPrefixConfig,
    purl: Purl,
    sibling_names: Sequence[tuple[Ecosystem, tuple[str, ...]]],
    candidate_version: str | None,
    rebuild_pattern: regex.Pattern[str] | None,
) -> bool:
    prefix_head = f"{rule.prefix}/"
    if not tag.startswith(prefix_head):
        return False
    remainder = tag[len(prefix_head) :]
    if not remainder or not purl.version:
        return False
    match = _match_release_ref(remainder, purl.version)
    if match is None:
        return False
    prefix_parts, trailing_kind, trailing = match
    if not _trailing_ok(
        trailing_kind,
        trailing,
        purl.version,
        candidate_version,
        rebuild_pattern if rule.allow_rebuild_suffix else None,
    ):
        return False
    return not _sibling_prefix(prefix_parts, sibling_names, purl)


def _configured_prefix_match(
    tags: Sequence[str],
    requested_release_ref: str | None,
    purl: Purl,
    sibling_names: Sequence[tuple[Ecosystem, tuple[str, ...]]],
    prefixes: Sequence[ReleaseRefPrefixConfig],
    *,
    candidate_version: str | None = None,
    rebuild_pattern: regex.Pattern[str] | None = None,
) -> tuple[str, ReleaseRefPrefixConfig] | None:
    """Highest-priority `(tag, rule)` matching `prefixes`.

    An explicit `requested_release_ref` is checked against `prefixes` only — never escalated
    by another co-located tag at HEAD. When `requested_release_ref` is omitted, `tags` at
    HEAD are searched in `prefixes` priority order (highest priority first). The trailing after
    the version is bound by the candidate's manifest when one is identified: a candidate
    declaring the upstream version verifies only the bare or digest-qualified trailing, and a
    rebuilt manifest declaring `<version>-<suffix>` additionally verifies the trailing that
    names it. Anything else fails closed. With no candidate in hand (selection only), a valid
    rebuild qualifier is enough to admit the rule so the caller can decide."""
    if not prefixes:
        return None
    if requested_release_ref:
        for rule in prefixes:
            pattern = rebuild_pattern if rule.allow_rebuild_suffix else None
            if _match_configured_prefix(
                requested_release_ref,
                rule,
                purl,
                sibling_names,
                candidate_version,
                pattern,
            ):
                return requested_release_ref, rule
        return None
    for rule in prefixes:
        pattern = rebuild_pattern if rule.allow_rebuild_suffix else None
        matches = [
            tag
            for tag in tags
            if _match_configured_prefix(
                tag,
                rule,
                purl,
                sibling_names,
                candidate_version,
                pattern,
            )
        ]
        if matches:
            if candidate_version is not None:
                for tag in matches:
                    if candidate_version in tag.split("/"):
                        return tag, rule
            return matches[0], rule
    return None


def _allow_unconfigured_ref_fallback(
    requested_release_ref: str | None,
    purl: Purl,
    sibling_names: Sequence[tuple[Ecosystem, tuple[str, ...]]],
    has_configured_prefixes: bool,
    candidate_version: str | None,
    rebuild_pattern: regex.Pattern[str] | None,
) -> bool:
    if not requested_release_ref:
        return False
    if has_configured_prefixes and "/" in requested_release_ref:
        return False
    return _release_ref_names_version(
        requested_release_ref, purl, sibling_names, candidate_version, rebuild_pattern
    )


def _classify_candidate(
    candidate: PackageManifestCandidate,
    purl: Purl,
    tags: Sequence[str],
    requested_release_ref: str | None,
    project_names: Sequence[str] = (),
    sibling_names: Sequence[tuple[Ecosystem, tuple[str, ...]]] = (),
    *,
    config: ComponentTargetConfig = _DEFAULT_CONFIG,
    configured_match: tuple[str, ReleaseRefPrefixConfig] | None = None,
    rebuild_pattern: regex.Pattern[str] | None = None,
) -> tuple[ComponentTargetStrategy, str | None] | None:
    """Determine which verified release strategy applies, or None when evidence is insufficient."""
    if candidate.is_private:
        return None

    has_configured_prefixes = bool(config.release_ref_prefixes)
    if (
        has_configured_prefixes
        and requested_release_ref is not None
        and "/" in requested_release_ref
        and configured_match is None
        and not _is_package_release_tag(requested_release_ref, purl)
        and not _is_shared_release_tag(requested_release_ref, purl.version, project_names)
    ):
        return None

    workspace_eligible = (
        candidate.is_workspace_root
        or candidate.is_workspace_member
        or candidate.inherits_root_version
    )
    workspace_strategy = (
        ComponentTargetStrategy.WORKSPACE_PACKAGE
        if (
            candidate.is_workspace_member
            and not candidate.inherits_root_version
            and candidate.ecosystem == "npm"
        )
        else ComponentTargetStrategy.SHARED_RELEASE
    )

    if candidate.is_dynamic_version and candidate.version is None:
        if configured_match is not None and (
            candidate.is_workspace_root or candidate.is_workspace_member
        ):
            return ComponentTargetStrategy.SHARED_RELEASE, configured_match[0]
        pkg_tag = next((t for t in tags if _is_package_release_tag(t, purl)), None)
        if pkg_tag is not None:
            return ComponentTargetStrategy.PACKAGE_RELEASE, requested_release_ref or pkg_tag
        shared_tag = next(
            (t for t in tags if _is_shared_release_tag(t, purl.version, project_names)), None
        )
        if shared_tag is None and _allow_unconfigured_ref_fallback(
            requested_release_ref,
            purl,
            sibling_names,
            has_configured_prefixes,
            None,
            None,
        ):
            shared_tag = requested_release_ref
        if shared_tag is not None and (
            candidate.is_workspace_root or candidate.is_workspace_member
        ):
            return ComponentTargetStrategy.SHARED_RELEASE, requested_release_ref or shared_tag
        return None

    if candidate.version is None:
        return None

    if candidate.version != purl.version:
        if (
            configured_match is not None
            and configured_match[1].allow_rebuild_suffix
            and _matches_manifest_version(candidate.version, purl.version, rebuild_pattern)
            and workspace_eligible
        ):
            return workspace_strategy, configured_match[0]
        return None

    if configured_match is not None and workspace_eligible:
        return workspace_strategy, configured_match[0]

    pkg_tag = next((t for t in tags if _is_package_release_tag(t, purl)), None)
    if pkg_tag is not None:
        return ComponentTargetStrategy.PACKAGE_RELEASE, requested_release_ref or pkg_tag

    shared_tag = next(
        (t for t in tags if _is_shared_release_tag(t, purl.version, project_names)), None
    )
    if shared_tag is None and _allow_unconfigured_ref_fallback(
        requested_release_ref,
        purl,
        sibling_names,
        has_configured_prefixes,
        candidate.version,
        rebuild_pattern,
    ):
        shared_tag = requested_release_ref
    if shared_tag is None or not workspace_eligible:
        return None
    return workspace_strategy, requested_release_ref or shared_tag


class ComponentTargetResolver:
    """Verifies that a versioned PURL maps deterministically to one module in a pinned tree."""

    def __init__(
        self,
        git: GitCheckout,
        scanner: PackageManifestScanner | None = None,
        provenance_verifier: DsseProvenanceVerifier | None = None,
        *,
        trust_policy: Path | None = None,
        config: ComponentTargetConfig | None = None,
    ) -> None:
        """`trust_policy` is read once, on the first order that carries provenance: a missing
        or broken policy fails those orders only, never every request."""
        self._git = git
        self._scanner = scanner or PackageManifestScanner()
        self._provenance_verifier = provenance_verifier
        self._trust_policy = trust_policy
        self._config = config or _DEFAULT_CONFIG
        self._verifier_lock = threading.Lock()

    def _verifier(self) -> DsseProvenanceVerifier | None:
        if self._provenance_verifier is None and self._trust_policy is not None:
            with self._verifier_lock:
                if self._provenance_verifier is None:
                    self._provenance_verifier = DsseProvenanceVerifier.from_file(self._trust_policy)
        return self._provenance_verifier

    def resolve(self, request: ComponentTargetRequest, checkout: Path) -> ComponentTarget:
        purl = parse_component_purl(request.purl)

        if request.ref_kind in (RefKind.DEFAULT, RefKind.BRANCH) and not request.commit:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.DEFAULT_BRANCH_DISALLOWED,
                f"mutable ref kind {request.ref_kind!r} without an immutable commit pin",
            )

        commit: str | None = None
        if request.commit:
            try:
                commit = normalize_component_commit(request.commit)
            except ValidationError as exc:
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.MISSING_PIN,
                    f"commit must be a 40- or 64-char SHA, got {request.commit!r}",
                ) from exc
        release_ref = request.release_ref.strip() if request.release_ref else None
        if release_ref:
            tag_sha = self._git.resolve_tag(checkout, release_ref)
            if tag_sha is None:
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.TAG_COMMIT_MISMATCH,
                    f"release tag {release_ref!r} not found in pinned checkout",
                )
            if commit is not None and commit != tag_sha:
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.TAG_COMMIT_MISMATCH,
                    f"release tag {release_ref!r} points to {tag_sha}, not {commit}",
                )
            commit = tag_sha

        if commit is None:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.MISSING_PIN,
                "an immutable 40- or 64-char commit SHA or verified release tag is required",
            )

        head = self._git.head(checkout).lower()
        if head != commit:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.TAG_COMMIT_MISMATCH,
                f"checkout HEAD {head} does not match pinned commit {commit}",
            )

        supplied_path: str | None = None
        if request.module_path is not None:
            supplied_path = normalize_module_path(request.module_path)
        elif purl.subpath is not None:
            supplied_path = purl.subpath

        candidates = self._scanner.scan(checkout)
        same_eco = [c for c in candidates if c.ecosystem == purl.ecosystem]
        matched_name = [c for c in same_eco if c.package_id == purl.package_id]

        if not matched_name:
            private_root_version_match = [
                c
                for c in same_eco
                if c.is_workspace_root and c.is_private and c.version == purl.version
            ]
            if private_root_version_match:
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.PRIVATE_ROOT_ONLY,
                    f"only private workspace root matches version {purl.version} for {purl.raw}",
                )
            raise UnresolvedTargetError(
                UnresolvedTargetReason.NO_MANIFEST_MATCH,
                f"no manifest declares {purl.package_id!r} ({purl.type}) at {commit}",
            )

        if all(c.is_private for c in matched_name):
            raise UnresolvedTargetError(
                UnresolvedTargetReason.PRIVATE_ROOT_ONLY,
                f"{purl.raw} matches only a private manifest",
            )

        if request.provenance_record is not None:
            return self._resolve_external_provenance(
                request=request,
                purl=purl,
                commit=commit,
                release_ref=release_ref,
                supplied_path=supplied_path,
                matched_name=matched_name,
            )

        tags = self._git.tags_at(checkout, commit)
        sibling_names = _sibling_tag_names(purl, candidates)
        project_names = _project_prefixes(request.repository, candidates, purl, sibling_names)
        configured_pattern = self._config.compiled_rebuild_suffix()
        base_configured = _configured_prefix_match(
            tags,
            release_ref,
            purl,
            sibling_names,
            self._config.release_ref_prefixes,
            rebuild_pattern=configured_pattern,
        )
        allow_rebuild = base_configured is not None and base_configured[1].allow_rebuild_suffix
        rebuild_pattern = configured_pattern if allow_rebuild else None

        if not allow_rebuild and (conflict_tag := _conflicting_package_tag(tags, purl, same_eco)):
            raise UnresolvedTargetError(
                UnresolvedTargetReason.VERSION_MISMATCH,
                f"commit {commit} carries conflicting tag {conflict_tag!r} for {purl.raw}",
            )

        verified: list[tuple[PackageManifestCandidate, ComponentTargetStrategy, str | None]] = []
        version_mismatch = False
        for cand in matched_name:
            if cand.is_private:
                continue
            if cand.version is not None and not _matches_manifest_version(
                cand.version, purl.version, rebuild_pattern
            ):
                version_mismatch = True
                continue
            if cand.version is None and not cand.is_dynamic_version:
                version_mismatch = True
                continue
            cand_configured = (
                _configured_prefix_match(
                    tags,
                    release_ref,
                    purl,
                    sibling_names,
                    self._config.release_ref_prefixes,
                    candidate_version=cand.version,
                    rebuild_pattern=rebuild_pattern if cand.version is not None else None,
                )
                if base_configured is not None
                else base_configured
            )
            if cand.version is None and cand_configured is not None:
                match = _match_release_ref(cand_configured[0], purl.version)
                if match is not None and match[1] == "slash" and len(match[2]) == 1:
                    # dynamic manifest: a trailing qualifier after the version on the *tag*
                    # names nothing the manifest declared; only the bare, compound-segment, or
                    # digest forms are evidence for a dynamic member
                    cand_configured = None
            classified = _classify_candidate(
                cand,
                purl,
                tags,
                release_ref,
                project_names,
                sibling_names,
                config=self._config,
                configured_match=cand_configured,
                rebuild_pattern=rebuild_pattern,
            )
            if classified is not None:
                if allow_rebuild:
                    cand_allowed = (
                        frozenset({cand.version})
                        if cand.version is not None and cand.version != purl.version
                        else frozenset()
                    )
                    if conflict_tag := _conflicting_package_tag(
                        tags, purl, same_eco, allowed_versions=cand_allowed
                    ):
                        raise UnresolvedTargetError(
                            UnresolvedTargetReason.VERSION_MISMATCH,
                            f"commit {commit} carries conflicting tag {conflict_tag!r} "
                            f"for {purl.raw}",
                        )
                verified.append((cand, classified[0], classified[1]))

        if not verified:
            if allow_rebuild and (conflict_tag := _conflicting_package_tag(tags, purl, same_eco)):
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.VERSION_MISMATCH,
                    f"commit {commit} carries conflicting tag {conflict_tag!r} for {purl.raw}",
                )
            if version_mismatch:
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.VERSION_MISMATCH,
                    f"manifest version for {purl.package_id!r} != {purl.version!r} at {commit}",
                )
            raise UnresolvedTargetError(
                UnresolvedTargetReason.NO_MANIFEST_MATCH,
                f"release/build metadata at {commit} does not verify {purl.raw}",
            )

        if supplied_path is not None:
            narrowed = [item for item in verified if item[0].module_path == supplied_path]
            if not narrowed:
                found_paths = ", ".join(sorted(item[0].module_path for item in verified))
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.SUPPLIED_PATH_CONFLICT,
                    f"supplied module_path {supplied_path!r} conflicts with {found_paths}",
                )
            verified = narrowed

        if len(verified) > 1:
            found_paths = ", ".join(sorted(item[0].module_path for item in verified))
            raise UnresolvedTargetError(
                UnresolvedTargetReason.AMBIGUOUS_MODULE_MATCH,
                f"{purl.raw} matched multiple modules at {commit}: {found_paths}",
            )

        cand, strategy, matched_ref = verified[0]
        return ComponentTarget(
            purl=purl.canonical,
            repository=request.repository,
            commit=commit,
            module_path=cand.module_path,
            release_ref=matched_ref,
            verification=ComponentTargetVerification(
                strategy=strategy,
                manifest_paths=cand.manifest_paths,
            ),
        )

    def _resolve_external_provenance(
        self,
        *,
        request: ComponentTargetRequest,
        purl: Purl,
        commit: str,
        release_ref: str | None,
        supplied_path: str | None,
        matched_name: Sequence[PackageManifestCandidate],
    ) -> ComponentTarget:
        assert request.provenance_record is not None
        verifier = self._verifier()
        if verifier is None:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.PROVENANCE_UNVERIFIED,
                "no provenance verifier or trust policy configured",
            )
        claim = verifier.verify(request.provenance_record)
        try:
            claim_purl = canonical_component_purl(claim.purl)
            claim_commit = normalize_component_commit(claim.commit)
        except (UnresolvedTargetError, ValidationError) as exc:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.PROVENANCE_MISMATCH,
                f"verified provenance carries invalid purl or commit: {exc}",
            ) from exc
        if claim_purl != purl.canonical:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.PROVENANCE_MISMATCH,
                f"provenance PURL {claim_purl!r} does not match requested {purl.canonical!r}",
            )
        if claim.repository.strip().rstrip("/") != request.repository.strip().rstrip("/"):
            raise UnresolvedTargetError(
                UnresolvedTargetReason.PROVENANCE_MISMATCH,
                f"provenance repository {claim.repository!r} does not match {request.repository!r}",
            )
        if claim_commit != commit:
            raise UnresolvedTargetError(
                UnresolvedTargetReason.PROVENANCE_MISMATCH,
                f"provenance commit {claim_commit} does not match pinned commit {commit}",
            )
        if release_ref is not None and claim.ref != release_ref:
            # the stored provenance and the verified tag must describe the same release
            raise UnresolvedTargetError(
                UnresolvedTargetReason.PROVENANCE_MISMATCH,
                f"provenance ref {claim.ref!r} does not match release tag {release_ref!r}",
            )

        non_private = [c for c in matched_name if not c.is_private]
        if supplied_path is not None:
            narrowed = [c for c in non_private if c.module_path == supplied_path]
            if not narrowed:
                found_paths = ", ".join(sorted(c.module_path for c in non_private))
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.SUPPLIED_PATH_CONFLICT,
                    f"supplied module_path {supplied_path!r} conflicts with {found_paths}",
                )
            non_private = narrowed
        if len(non_private) > 1:
            found_paths = ", ".join(sorted(c.module_path for c in non_private))
            raise UnresolvedTargetError(
                UnresolvedTargetReason.AMBIGUOUS_MODULE_MATCH,
                f"{purl.raw} matched multiple modules at {commit}: {found_paths}",
            )
        cand = non_private[0]
        if cand.version == purl.version:
            if claim.manifest_version is not None and claim.manifest_version != cand.version:
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.PROVENANCE_MISMATCH,
                    f"provenance manifest_version {claim.manifest_version!r} != {cand.version!r}",
                )
        else:
            if cand.version is None or claim.manifest_version != cand.version:
                raise UnresolvedTargetError(
                    UnresolvedTargetReason.PROVENANCE_MISMATCH,
                    f"manifest declares {cand.version!r} (!= {purl.version!r}), requiring "
                    f"matching provenance manifest_version (got {claim.manifest_version!r})",
                )
        return ComponentTarget(
            purl=purl.canonical,
            repository=request.repository,
            commit=commit,
            module_path=cand.module_path,
            release_ref=release_ref,
            verification=ComponentTargetVerification(
                strategy=ComponentTargetStrategy.EXTERNAL_PROVENANCE,
                manifest_paths=cand.manifest_paths,
                provenance=ComponentTargetProvenance(
                    source=claim.source,
                    ref=claim.ref,
                    digest=claim.digest,
                    manifest_version=claim.manifest_version,
                ),
            ),
        )
