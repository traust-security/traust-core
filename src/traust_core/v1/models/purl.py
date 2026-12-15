"""Canonical Package URL (PURL) parsing backed by `packageurl-python`.

One module owns the `packageurl` dependency and the PURL-type -> `Ecosystem` mapping; callers
validate extra constraints (such as mandatory `@version` on component audit targets) on top.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from packageurl import PackageURL

from traust_core.v1.models.vocabulary import Ecosystem

PURL_ECOSYSTEMS: dict[str, Ecosystem] = {
    "golang": Ecosystem.GO,
    "npm": Ecosystem.NPM,
    "pypi": Ecosystem.PYPI,
    "maven": Ecosystem.MAVEN,
    "cargo": Ecosystem.CARGO,
    "gem": Ecosystem.RUBY,
    "nuget": Ecosystem.NUGET,
    "github": Ecosystem.ACTIONS,
    "githubactions": Ecosystem.ACTIONS,
    "docker": Ecosystem.DOCKER,
    "oci": Ecosystem.DOCKER,
    "helm": Ecosystem.HELM,
    "rpm": Ecosystem.RPM,
    "deb": Ecosystem.DEB,
    "apk": Ecosystem.APK,
}
# The PURL spec's informational qualifiers: where a package was found or fetched, never which
# package it is. Every other qualifier (maven's classifier / type, a distro's arch) is part of
# the identity, so `?classifier=sources` is a different target from the plain artifact.
_INFORMATIONAL_QUALIFIERS = frozenset(
    {"repository_url", "download_url", "vcs_url", "file_name", "checksum"}
)
# Distro PURLs carry the vendor as namespace (`pkg:deb/debian/openssl`); the package is `name`.
_VENDOR_NAMESPACE = frozenset({Ecosystem.RPM, Ecosystem.DEB, Ecosystem.APK})
_PYPI_SEPARATORS = re.compile(r"[-_.]+")
# The types whose names compare case-insensitively: packageurl spells these in lower case,
# GitHub's owner and repository names ignore case, and NuGet resolves ids without regard to
# case. Every other type (maven) keeps its case.
_CASE_INSENSITIVE = frozenset({"github", "githubactions", "npm", "pypi", "oci", "apk", "nuget"})


def package_key(purl_type: str, name: str) -> str:
    """A package name as names of its purl type compare: casefolded only for a type that is
    case-insensitive."""
    return name.casefold() if purl_type.lower() in _CASE_INSENSITIVE else name


def package_name(ecosystem: Ecosystem, name: str) -> str:
    """The name a package is stored under: PyPI names compare normalised (PEP 503), npm lower."""
    if ecosystem == Ecosystem.PYPI:
        return _PYPI_SEPARATORS.sub("-", name).lower()
    return name.lower() if ecosystem == Ecosystem.NPM else name


def canonical_package_id(purl_type: str, namespace: str | None, name: str) -> str:
    """Canonical package identity normalized via `package_name`."""
    kind = purl_type.lower()
    ecosystem = PURL_ECOSYSTEMS.get(kind)
    if kind == "maven":
        raw = f"{namespace.replace('/', '.')}:{name}" if namespace else name
    elif ecosystem in _VENDOR_NAMESPACE:
        raw = name
    else:
        raw = f"{namespace}/{name}" if namespace else name
    return package_name(ecosystem, raw) if ecosystem is not None else raw


@dataclass(frozen=True, slots=True)
class Purl:
    """A parsed Package URL: the one value type for PURLs. `Purl.parse` is its only parser."""

    raw: str
    type: str
    namespace: str | None
    name: str
    version: str | None
    subpath: str | None
    canonical: str  # every identity part, identity qualifiers included
    qualifiers: tuple[tuple[str, str], ...] = ()

    @property
    def ecosystem(self) -> Ecosystem | None:
        return PURL_ECOSYSTEMS.get(self.type)

    @property
    def package_id(self) -> str:
        return canonical_package_id(self.type, self.namespace, self.name)

    def names(self, name: str) -> bool:
        """Whether `name`, a package's canonical name, is this purl's package."""
        return package_key(self.type, self.package_id) == package_key(self.type, name)

    @property
    def distribution(self) -> str | None:
        """The distribution a distro package URL names, its namespace (`pkg:rpm/vendor-a/x`),
        which the package's name leaves out; None for every other type, whose namespace is part
        of the name (a Maven group, an npm scope). Lower case: the PURL spec makes the rpm, deb
        and apk vendor namespace case-insensitive."""
        if self.ecosystem not in _VENDOR_NAMESPACE or self.namespace is None:
            return None
        return self.namespace.lower()

    @property
    def versionless(self) -> str:
        """`canonical` without the version: the package across every version of it."""
        return replace(self, version=None).spelled

    @property
    def spelled(self) -> str:
        """The package URL these parts spell, identity qualifiers included."""
        return PackageURL(
            type=self.type,
            namespace=self.namespace,
            name=self.name,
            version=self.version,
            qualifiers=dict(self.qualifiers) or None,
            subpath=self.subpath,
        ).to_string()

    @classmethod
    def parse(cls, raw: str) -> Purl:
        """Parse a PURL string via `packageurl-python`; raises `ValueError` on invalid input."""
        text = raw.strip()
        parsed = PackageURL.from_string(text)
        stated = parsed.qualifiers if isinstance(parsed.qualifiers, dict) else {}
        qualifiers = {k: v for k, v in stated.items() if k not in _INFORMATIONAL_QUALIFIERS}
        canonical = PackageURL(
            type=parsed.type,
            namespace=parsed.namespace,
            name=parsed.name,
            version=parsed.version,
            qualifiers=qualifiers or None,
            subpath=parsed.subpath,
        ).to_string()
        return cls(
            raw=text,
            type=parsed.type,
            namespace=parsed.namespace or None,
            name=parsed.name,
            version=parsed.version or None,
            subpath=parsed.subpath or None,
            canonical=canonical,
            qualifiers=tuple(sorted(qualifiers.items())),
        )

    @classmethod
    def try_parse(cls, raw: str) -> Purl | None:
        """`Purl.parse`, returning `None` for empty or malformed PURLs."""
        if not raw or not raw.strip():
            return None
        try:
            return cls.parse(raw)
        except ValueError:
            return None


def stated_purl(purl: object, module: str, ecosystem: str | None) -> Purl | None:
    """A stated package URL when it parses and names `module` in `ecosystem` (in its own when
    None): the one rule every reader of a dependency's or a scanner's purl applies (its
    distribution, its ecosystem, whether it is carried); None for anything else."""
    parsed = Purl.try_parse(purl) if isinstance(purl, str) else None
    if parsed is None or (found := parsed.ecosystem) is None:
        return None
    if ecosystem is not None and found.value != ecosystem:
        return None
    return parsed if parsed.names(package_name(found, module)) else None
