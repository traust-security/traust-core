"""2 · Dependencies - third-party code and known vulnerabilities.

Table models mirror the traust contracts DDL; ranges, symbols and impact
detail live in artifacts (scanner output, impact analysis), not columns.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any, Literal, NamedTuple, NewType, Self
from uuid import UUID

from pydantic import Field, JsonValue, computed_field

from traust_core.v1.errors import NotFoundError, ValidationError
from traust_core.v1.models.artifacts import ImpactAnalysisArtifact
from traust_core.v1.models.base import AppendOnly, Entity, Model
from traust_core.v1.models.common import RepoPath
from traust_core.v1.models.cvss import (
    AuthorityCvss,
    CsafFlagLabel,
    CvssPublisher,
    CvssSource,
    VexStatus,
    cvss_base_score,
)
from traust_core.v1.models.findings import (
    AdvisoryMatch,
    FindingDependency,
    SkillInput,
    SortDirection,
)
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.inventory import ProductMembership
from traust_core.v1.models.operations import MAX_ORDER_QUERY_IDS, AssetName, OrderState
from traust_core.v1.models.vocabulary import (
    DependencyEvidenceLevel,
    Ecosystem,
    ImpactBinaryLinkedLibrary,
    ImpactBinaryStringScan,
    ImpactBinarySymbolScan,
    ImpactClassification,
    ImpactGovulncheck,
    ImpactManifestScan,
    ImpactSbomScan,
    ImpactSourceImportScan,
    ImpactSymbolUsageScan,
    ImpactTier,
    ManifestCoverageReason,
    ScannerSeverity,
    Severity,
)

AdvisoryIdentifier = NewType("AdvisoryIdentifier", str)
Version = NewType("Version", str)
FeedName = NewType("FeedName", str)

# The impact-analysis schema's pattern: a known prefix, no slashes, dots or spaces.
_ADVISORY_ID = re.compile(r"(?:CVE|GHSA|MAL|PYSEC|GO|RUSTSEC|OSV)-[A-Za-z0-9][A-Za-z0-9-]{0,63}")
_SEMVER = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
_LEADING_NUMERIC = re.compile(r"\d+(?:\.\d+)*")
_SEMVER_PRERELEASE = re.compile(r"-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)(?:\+.*)?")
_NUMERIC_ID = re.compile(r"[0-9]+")
# PEP 440's pre, post and dev segments, in their spellings and separators.
_PEP440_SUFFIX = re.compile(
    r"(?:[-_.]?(?P<pre>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>[0-9]+)?)?"
    r"(?:-(?P<post_implicit>[0-9]+)|[-_.]?(?P<post>post|rev|r)[-_.]?(?P<post_n>[0-9]+)?)?"
    r"(?:[-_.]?(?P<dev>dev)[-_.]?(?P<dev_n>[0-9]+)?)?"
    r"(?:\+[a-z0-9.]*)?"
)
_PEP440_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1}
_SEMVER_ECOSYSTEMS = frozenset({Ecosystem.GO, Ecosystem.NPM, Ecosystem.CARGO, Ecosystem.NUGET})


_DECLARED_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "moderate": "medium",
    "medium": "medium",
    "low": "low",
}


def is_advisory_identifier(raw: str) -> bool:
    return _ADVISORY_ID.fullmatch(raw) is not None


def parse_advisory_identifier(raw: str) -> AdvisoryIdentifier:
    if not is_advisory_identifier(raw):
        raise ValidationError(f"not an advisory id: {raw!r}")
    return AdvisoryIdentifier(raw)


class VersionKey(NamedTuple):
    """A version's release numbers, then where it sits among that release's pre- and
    post-releases (`stage`); compares as a tuple, and `()` sorts below every key."""

    release: tuple[int, ...]
    stage: tuple[int | tuple[int, int | str], ...] = (0,)


def _semver_stage(rest: str, fold: bool) -> tuple[int | tuple[int, int | str], ...] | None:
    """SemVer 2 precedence: a pre-release sorts below its release, identifiers compare
    numerically when numeric, else lexically (case-insensitively when `fold`: NuGet), numeric
    first; build metadata is ignored. None when a numeric identifier is past int()'s digit
    limit: such a version reads unorderable, never a crash."""
    m = _SEMVER_PRERELEASE.fullmatch(rest)
    if not m:
        return (0,)
    ids = (m.group(1).lower() if fold else m.group(1)).split(".")
    staged: list[tuple[int, int | str]] = []
    for i in ids:
        if not _NUMERIC_ID.fullmatch(i):
            staged.append((1, i))
            continue
        try:
            staged.append((0, int(i)))
        except ValueError:
            return None
    return (-1, *staged)


def _pep440_stage(rest: str) -> tuple[int, ...] | None:
    """PEP 440 order within one release: dev < pre (a < b < rc) < final < post, and a
    pre-release's own post and dev segments order within it (2.0rc1 < 2.0rc1.post1.dev1
    < 2.0rc1.post1). None when a segment's number is past int()'s digit limit."""
    m = _PEP440_SUFFIX.fullmatch(rest.lower())
    if not m:
        return (0,)
    numbers: dict[str, int] = {}
    for key in ("pre_n", "post_implicit", "post_n", "dev_n"):
        raw = m[key]
        try:
            numbers[key] = int(raw) if raw else 0
        except ValueError:
            return None
    dev = (0,) if m["dev"] is None else (-1, numbers["dev_n"])
    post = (
        (0,)
        if not (m["post_implicit"] or m["post"])
        else (1, numbers["post_implicit"] or numbers["post_n"])
    )
    if m["pre"]:
        return (-1, _PEP440_PRE_RANK.get(m["pre"], 2), numbers["pre_n"], *post, *dev)
    if m["post_implicit"] or m["post"]:
        return (1, numbers["post_implicit"] or numbers["post_n"], *dev)
    return (-2, numbers["dev_n"]) if m["dev"] else (0,)


def _release_numbers(values: Iterable[str]) -> tuple[int, ...] | None:
    """The numeric components, or None when one is past int()'s digit limit (Python refuses
    >4300-digit strings): such a version reads unorderable, never a crash."""
    try:
        return tuple(int(x) for x in values)
    except ValueError:
        return None


def version_key(version: str, ecosystem: Ecosystem) -> VersionKey | None:
    """A comparable key, or None when the version can't be ordered (never guessed). Pre- and
    post-releases order per SemVer (Go, npm, Cargo, NuGet) and PEP 440 (PyPI); other
    ecosystems order by their leading release numbers only."""
    v = version.strip()
    if ecosystem == Ecosystem.GO:
        m = _SEMVER.match(v)
        parts = _release_numbers(m.groups()) if m else None
    else:
        if ecosystem == Ecosystem.PYPI:
            v = v.split("!", 1)[-1]
        if ecosystem in (Ecosystem.NPM, Ecosystem.CARGO, Ecosystem.PYPI):
            v = v.removeprefix("v").removeprefix("V")
        m = _LEADING_NUMERIC.match(v)
        parts = _release_numbers(m.group().split(".")) if m else None
        if parts and ecosystem in (Ecosystem.NPM, Ecosystem.CARGO):
            parts = parts[:3]
    if not m or not parts:
        return None
    while len(parts) > 1 and parts[-1] == 0:
        parts = parts[:-1]
    rest = v[m.end() :]
    if ecosystem in _SEMVER_ECOSYSTEMS:
        stage = _semver_stage(rest, ecosystem == Ecosystem.NUGET)
        return None if stage is None else VersionKey(parts, stage)
    if ecosystem == Ecosystem.PYPI:
        stage = _pep440_stage(rest)
        return None if stage is None else VersionKey(parts, stage)
    return VersionKey(parts)


_EVR_PART = re.compile(r"[A-Za-z0-9._+~^]+")
_RPM_SKIPPED = re.compile(r"^[^A-Za-z0-9~^]+")
_RPM_DIGITS = re.compile(r"[0-9]+")
_RPM_LETTERS = re.compile(r"[A-Za-z]+")
_PEP440_LOCAL = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*")
# ecosystems `version_key` orders whole (SemVer, PEP 440); the others by leading numbers only
_FULLY_ORDERED = _SEMVER_ECOSYSTEMS | {Ecosystem.PYPI}


@dataclass(frozen=True, slots=True)
class Evr:
    """An RPM epoch, version and release, compared as rpm does; `epoch` None: not stated."""

    epoch: int | None
    version: str
    release: str | None

    @classmethod
    def parse(cls, text: str, epoch: str | None = None) -> Evr | None:
        """`[epoch:]version[-release]`, the epoch maybe apart (a purl's qualifier); None when it
        isn't one, or two epochs disagree."""
        stated, _, rest = text.strip().rpartition(":")
        version, dash, release = rest.partition("-")
        epochs = {e for e in (stated, epoch) if e}
        if (
            len(epochs) > 1
            or not all(e.isascii() and e.isdigit() for e in epochs)
            or not _EVR_PART.fullmatch(version)
            or (dash and not _EVR_PART.fullmatch(release))
        ):
            return None
        try:
            stated_epoch = int(epochs.pop()) if epochs else None
        except ValueError:  # past int()'s digit limit: unorderable, never a crash
            return None
        return cls(stated_epoch, version, release or None)

    def compare(self, other: Evr) -> int | None:
        """-1, 0 or 1 as rpm orders them; None when a missing epoch or release could decide it
        (rpm would call them equal: never guessed)."""
        if (self.epoch is None) != (other.epoch is None) and (self.epoch or other.epoch):
            return None
        if order := (self.epoch or 0) - (other.epoch or 0):
            return 1 if order > 0 else -1
        if order := rpmvercmp(self.version, other.version):
            return order
        if self.release is None or other.release is None:
            return 0 if self.release == other.release else None
        return rpmvercmp(self.release, other.release)


def rpmvercmp(a: str, b: str) -> int:
    """rpm's `rpmvercmp`: alphanumeric segments, numbers newer than letters, `~` lowest, `^` after
    the base version."""
    if a == b:
        return 0
    one, two = a, b
    while one or two:
        one, two = _RPM_SKIPPED.sub("", one, count=1), _RPM_SKIPPED.sub("", two, count=1)
        if one[:1] == "~" or two[:1] == "~":
            if one[:1] != "~":
                return 1
            if two[:1] != "~":
                return -1
            one, two = one[1:], two[1:]
            continue
        if one[:1] == "^" or two[:1] == "^":
            if not one:
                return -1
            if not two:
                return 1
            if one[:1] != "^":
                return 1
            if two[:1] != "^":
                return -1
            one, two = one[1:], two[1:]
            continue
        if not (one and two):
            break
        numeric = one[0].isdigit()
        segment = _RPM_DIGITS if numeric else _RPM_LETTERS
        mine, theirs = segment.match(one), segment.match(two)
        assert mine is not None  # `one` starts with a letter or a digit here
        if theirs is None:
            return 1 if numeric else -1  # a number is newer than letters
        x, y = mine.group(), theirs.group()
        one, two = one[len(x) :], two[len(y) :]
        if numeric:
            x, y = x.lstrip("0"), y.lstrip("0")
            if len(x) != len(y):
                return 1 if len(x) > len(y) else -1
        if x != y:
            return 1 if x > y else -1
    if not one and not two:
        return 0
    return -1 if not one else 1


def installed_is_fixed(installed: str, fixed: str, ecosystem: Ecosystem) -> bool | None:
    """Whether `installed` is at or after a vendor's fix, for eliminations only (ranges keep
    `version_key`); None when they can't be ordered (README: Vendor statuses)."""
    if ecosystem is Ecosystem.RPM:
        have, fix = Evr.parse(installed), Evr.parse(fixed)
        order = None if have is None or fix is None else have.compare(fix)
        return None if order is None else order >= 0
    if ecosystem in (Ecosystem.DEB, Ecosystem.APK):
        return None
    if ecosystem is Ecosystem.PYPI and _pep440_epoch(installed) != _pep440_epoch(fixed):
        return None  # `version_key` drops the epoch
    have_key, fix_key = version_key(installed, ecosystem), version_key(fixed, ecosystem)
    if have_key is None or fix_key is None:
        return None
    if have_key == fix_key and ecosystem not in _FULLY_ORDERED:
        return True if installed.strip() == fixed.strip() else None
    if ecosystem is Ecosystem.PYPI:
        locals_ = (_pep440_local(installed), _pep440_local(fixed))
        if None in locals_ or (have_key == fix_key and locals_[0] != locals_[1]):
            return (
                None  # `version_key` drops a PEP 440 local version (`+foo`), even a malformed one
            )
    return have_key >= fix_key


def _pep440_local(version: str) -> tuple[str, ...] | None:
    """A PEP 440 local version's segments as PEP 440 compares them: case and separators folded,
    a numeric segment's leading zeros dropped; None when its `+` names no valid local version."""
    _, plus, local = version.strip().lower().partition("+")
    if not plus:
        return ()
    if not _PEP440_LOCAL.fullmatch(local):
        return None
    return tuple((s.lstrip("0") or "0") if s.isdigit() else s for s in re.split(r"[-_.]", local))


def _pep440_epoch(version: str) -> str:
    epoch, bang, _ = version.strip().partition("!")
    return (epoch.lstrip("0") or "0") if bang else "0"


class Package(Entity):
    source_repository_id: UUID | None = None
    sbom_id: UUID | None = None
    ecosystem: str
    name: str


class Sbom(AppendOnly):
    digest: str
    artifact_id: UUID | None = None


class Dependency(AppendOnly):
    sbom_id: UUID
    package_id: UUID
    version: str
    direct: bool
    # the package a manifest's replace builds in this pin's place (a fork); never cleared on
    # the declared version (contracts 0015)
    replacement_package_id: UUID | None = None


class RefDependency(Model):
    """A package at one version in an SBOM: a commit's manifest or an image's."""

    dependency: Dependency
    package: Package


class NoManifestSbomError(NotFoundError):
    """The commit has no manifest SBOM ingested: its dependencies are unknown, not none."""

    def __init__(self, repository_ref_id: UUID) -> None:
        super().__init__(
            f"ref {repository_ref_id}: no manifest SBOM ingested (scan the checkout with syft, "
            "then ExposureService.ingest_sbom)"
        )
        self.repository_ref_id = repository_ref_id


class NoImageSbomError(NotFoundError):
    """The image digest has no SBOM ingested: its packages are unknown, not none."""

    def __init__(self, digest: str) -> None:
        super().__init__(
            f"image {digest}: no SBOM ingested (scan the image with syft, then "
            "ExposureService.ingest_image_sbom)"
        )
        self.digest = digest


class Image(AppendOnly):
    digest: str
    platform: str | None = None
    repository_ref_id: UUID | None = None
    sbom_id: UUID | None = None


class Advisory(Entity):
    alias_of_id: UUID | None = None
    identifier: str
    published_at: datetime | None = None


class AdvisoryNames(Model):
    """One vulnerability's names: its canonical advisory, then every alias. The canonical one
    is whichever name core saw first, so it can be a GHSA or GO id with the CVE an alias."""

    advisory_id: UUID  # the canonical advisory
    identifiers: tuple[str, ...]

    @property
    def display(self) -> str:
        return display_name(self.identifiers[0], self.identifiers[1:])

    @property
    def display_first(self) -> tuple[str, ...]:
        display = self.display
        return (display, *(i for i in self.identifiers if i != display))

    @property
    def cves(self) -> tuple[str, ...]:
        return cve_names(self.identifiers)

    @property
    def ghsas(self) -> tuple[str, ...]:
        return ghsa_names(self.identifiers)

    @property
    def osv_ids(self) -> tuple[str, ...]:
        return osv_names(self.identifiers)


def cve_names(names: Iterable[str]) -> tuple[str, ...]:
    """The CVE ids among the names, upper-cased, once each."""
    return tuple(dict.fromkeys(i.upper() for i in names if _CVE_NAME.fullmatch(i)))


def ghsa_names(names: Iterable[str]) -> tuple[str, ...]:
    """The GitHub advisory ids among the names, in GitHub's spelling (OSV's key), once each."""
    return tuple(dict.fromkeys(f"GHSA-{i[5:].lower()}" for i in names if _GHSA_NAME.fullmatch(i)))


def osv_names(names: Iterable[str]) -> tuple[str, ...]:
    """The ids only OSV keeps a record under (RUSTSEC-, GO-, PYSEC-, MAL-, OSV-), once each."""
    return tuple(dict.fromkeys(i for i in names if _OSV_NAME.fullmatch(i)))


def display_name(canonical: str, aliases: Sequence[str]) -> str:
    """D13: the CVE alias when there is one, else the source's id (MAL-/GHSA- have no CVE)."""
    return next((a for a in aliases if a.startswith("CVE-")), canonical)


_CVE_NAME = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_GHSA_NAME = re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE)
_OSV_NAME = re.compile(r"(?:MAL|PYSEC|GO|RUSTSEC|OSV)-[A-Za-z0-9][A-Za-z0-9-]{0,63}")


class AdvisoryPackage(Entity):
    advisory_id: UUID
    package_id: UUID


class SbomEntry(Model):
    ecosystem: Ecosystem
    name: str
    version: Version
    direct: bool
    replaced_by: str | None = None  # the module a manifest's replace builds instead (a fork)


class SbomContents(Model):
    """The packages an SBOM document lists; `skipped` counts components with no modeled
    ecosystem or no version, which can't be stored."""

    entries: tuple[SbomEntry, ...]
    skipped: int = 0

    @property
    def digest(self) -> str:
        """Of the normalized package list, not the document, whose bytes change every run."""
        lines = sorted(
            {
                f"{e.ecosystem}\t{e.name}\t{e.version}\t{e.direct}"
                + (f"\t{e.replaced_by}" if e.replaced_by else "")
                for e in self.entries
            }
        )
        return sha256_hex("\n".join(lines).encode())


class AffectedSpan(Model):
    """One affected span of an advisory; introduced "0" means every earlier version."""

    introduced: Version
    fixed: Version | None = None
    last_affected: Version | None = None

    def contains(self, key: VersionKey, ecosystem: Ecosystem) -> bool | None:
        low = () if self.introduced == "0" else version_key(self.introduced, ecosystem)
        if low is None:
            return None
        if key < low:
            return False
        for bound, inclusive in ((self.fixed, False), (self.last_affected, True)):
            if bound is not None:
                high = version_key(bound, ecosystem)
                return None if high is None else (key <= high if inclusive else key < high)
        return True

    def __str__(self) -> str:
        low = [] if self.introduced == "0" else [f">={self.introduced}"]
        high = (
            [f"<{self.fixed}"]
            if self.fixed
            else [f"<={self.last_affected}"]
            if self.last_affected
            else []
        )
        return " ".join(low + high) or "*"


class AffectedPackage(Model):
    """What an advisory says about one package: its affected spans and listed versions."""

    ecosystem: Ecosystem
    name: str
    spans: tuple[AffectedSpan, ...] = ()
    versions: tuple[Version, ...] = ()
    imports: tuple[str, ...] = ()
    symbols: tuple[str, ...] = ()
    # The alias record that published each symbol, when it came from one; in-process only, so
    # documents carrying an advisory's packages keep their contract shape.
    symbol_sources: dict[str, str] = Field(default_factory=dict, exclude=True)

    def affects(self, version: Version) -> bool | None:
        """None when the version (or a bound it meets) can't be ordered: undecided, not safe."""
        if version in self.versions:
            return True
        key = version_key(version, self.ecosystem)
        if key is None:
            return None
        verdicts = {span.contains(key, self.ecosystem) for span in self.spans}
        return True if True in verdicts else None if None in verdicts else False

    def fixed_in(self, installed: Version | None) -> Version | None:
        """The fix for `installed`: the lowest fix of its own span, else the lowest above it,
        skipping fixes a span marks affected again. Unorderable: the first fix stated."""
        fixes = [s.fixed for s in self.spans if s.fixed]
        if not fixes:
            return None
        have = version_key(installed, self.ecosystem) if installed else None
        keyed = [(version_key(f, self.ecosystem), f) for f in fixes]
        if have is None or all(k is None for k, _ in keyed):
            return fixes[0]

        def above(
            pairs: list[tuple[VersionKey | None, Version]],
        ) -> list[tuple[VersionKey, Version]]:
            return sorted((k, f) for k, f in pairs if k is not None and k > have)

        own = above(
            [
                (version_key(s.fixed, self.ecosystem), s.fixed)
                for s in self.spans
                if s.fixed and s.contains(have, self.ecosystem)
            ]
        )
        for pool in (own, above(keyed)):
            clean = [
                f for k, f in pool if not any(s.contains(k, self.ecosystem) for s in self.spans)
            ]
            if clean:
                return clean[0]
        return own[0][1] if own else None

    @property
    def vulnerable_range(self) -> str:
        return " || ".join(str(s) for s in self.spans)


def malicious_id(identifier: str) -> bool:
    """An OSV malicious-packages id (MAL-): malware by its identifier alone."""
    return identifier.startswith("MAL-")


class AdvisoryRecord(Model):
    """An advisory as its source states it; ranges live here and in the impact artifact,
    never in columns. `advisory_id` is set once the record is stored."""

    advisory_id: UUID | None = None
    identifier: AdvisoryIdentifier
    aliases: tuple[AdvisoryIdentifier, ...] = ()
    upstream: tuple[AdvisoryIdentifier, ...] = ()
    published_at: datetime | None = None
    summary: str = ""
    details: str = ""
    withdrawn: bool = False
    cvss_vectors: tuple[str, ...] = ()
    declared_severity: str | None = None
    malicious: bool = False
    affected: tuple[AffectedPackage, ...] = ()
    unmodeled_ecosystems: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    fix_references: tuple[str, ...] = ()
    fixed_commits: tuple[str, ...] = ()  # commit URLs of GIT ranges' `fixed` events
    introduced_commits: tuple[str, ...] = ()  # and of their `introduced` events (never "0")
    source: str
    package_sources: tuple[str, ...] = ()  # source records contributing affected packages

    @property
    def severity(self) -> ScannerSeverity:
        """As the source declares it (GHSA's word), `unrated` when absent. A malicious package is
        critical: malware carries no CVSS, and its fix is removal."""
        if self.malicious:
            return ScannerSeverity.CRITICAL
        word = (self.declared_severity or "").lower()
        return ScannerSeverity(_DECLARED_SEVERITY.get(word, "unrated"))

    @property
    def cvss_score(self) -> float | None:
        """The highest v3 base score among its vectors; None when none scores."""
        scores = [s for v in self.cvss_vectors if (s := cvss_base_score(v)) is not None]
        return max(scores, default=None)

    @property
    def display_id(self) -> AdvisoryIdentifier:
        return AdvisoryIdentifier(display_name(self.identifier, self.aliases))

    def package(self, ecosystem: Ecosystem, name: str) -> AffectedPackage | None:
        return next((p for p in self.affected if (p.ecosystem, p.name) == (ecosystem, name)), None)


class ExploitSignal(Model):
    """What EPSS and CISA KEV say about one advisory; None where a feed doesn't list it."""

    identifier: AdvisoryIdentifier
    epss: float | None = None
    epss_percentile: float | None = None
    kev_added: date | None = None
    kev_ransomware: bool | None = None


class ItemSignals(Model):
    """One artifact item naming CVEs (by its id, fingerprint or OSV id) and what EPSS and KEV
    say about each."""

    item: str | None
    signals: tuple[ExploitSignal, ...]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def max_epss(self) -> float | None:
        return max((s.epss for s in self.signals if s.epss is not None), default=None)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def kev_any(self) -> bool:
        return any(s.kev_ransomware is not None for s in self.signals)


class ArtifactSignals(Model):
    """The CVE-bearing items of one artifact's `findings` or `candidates` list (None: neither)."""

    source: str
    list_key: str | None
    items_scanned: int
    items: tuple[ItemSignals, ...]


class RepositoryReach(Model):
    """Products shipping the repository and its owning teams; deployed only when a workload
    inventory was given (None: unknown, never guessed)."""

    repository: str
    registered: bool
    products: tuple[str, ...] = ()
    owner_teams: tuple[str, ...] = ()
    deployed: bool | None = None


class VexStatement(Model):
    """A vendor product's CSAF status naming the finding's package (D33), and whether it clears
    the installed version on that product (None: undecided); `version`: its URL's, if any."""

    document: str
    publisher: CvssPublisher
    product_id: str
    purl: str
    status: VexStatus
    flags: tuple[CsafFlagLabel, ...] = ()
    version: str | None = None
    clears: bool | None
    acquired_at: datetime | None = None


class VexReading(Model):
    """`ExposureService.vex_status`'s answer; `unreadable`: kept documents (`source:CVE`) whose
    statuses couldn't be read, so what they state is unknown, never none."""

    statements: tuple[VexStatement, ...] = ()
    unreadable: tuple[str, ...] = ()


def vendor_clears(
    status: VexStatus, version: str | None, installed: str, ecosystem: Ecosystem
) -> bool | None:
    """Not affected clears (a versioned product only its own version), a fix only at or
    before the installed version; affected and under investigation never do."""
    if status is VexStatus.NOT_AFFECTED:
        return True if version is None else _same_version(installed, version, ecosystem)
    if status is not VexStatus.FIXED:
        return False
    return None if version is None else installed_is_fixed(installed, version, ecosystem)


def _same_version(installed: str, stated: str, ecosystem: Ecosystem) -> bool | None:
    """True for the same version; None otherwise, as a statement about another says nothing."""
    later, earlier = installed_is_fixed(installed, stated, ecosystem), None
    if later:
        earlier = installed_is_fixed(stated, installed, ecosystem)
    return True if later and earlier else None


_L = DependencyEvidenceLevel
# The evidence ladder each observed field speaks at. An analyzer's grade is the highest field it
# actually observed (an explicit negative counts), never just its declared level; a plug-in may
# emit only fields at or below its declared level. The L1, SBOM and grade fields are core's own.
EVIDENCE_FIELD_LEVEL: Mapping[str, DependencyEvidenceLevel] = {
    "govulncheck": _L.SYMBOL,
    "govulncheck_trace": _L.SYMBOL,
    "feature_pattern_matches": _L.SYMBOL,  # a positive match alone says affected
    "symbol_usage_scan": _L.SYMBOL_USAGE,
    "l4_package_imported": _L.SYMBOL_USAGE,
    "l4_packages_found": _L.SYMBOL_USAGE,
    "binary_string_scan": _L.BINARY,
    "binary_linked_library": _L.BINARY,
    "binary_symbol_scan": _L.BINARY,
    "source_import_scan": _L.SYMBOL_USAGE,  # an import is a first-party code reference
    "manifest_scan": _L.MANIFEST,
    "notes": _L.NONE,
    "needs_manual_trace": _L.NONE,
}
CORE_EVIDENCE_FIELDS = frozenset(
    {
        "l1_depends_on",
        "l1_version_in_range",
        "manifest_version",
        "sbom_scan",
        "sbom_shipped_version",
        "evidence_level",
        "replaced_by",
    }
)
_LADDER = (_L.NONE, _L.MANIFEST, _L.BINARY, _L.SYMBOL_USAGE, _L.SYMBOL)


def evidence_rank(level: DependencyEvidenceLevel) -> int:
    """A level's place on the ladder: symbol > symbol-usage > binary > manifest > none."""
    return _LADDER.index(level)


class ImpactEvidence(Model):
    """What each tier observed for one commit, unobserved is None; the impact-analysis
    schema's evidence block."""

    l1_depends_on: bool | None = None
    l1_version_in_range: bool | None = None
    l4_package_imported: bool | None = None
    l4_packages_found: tuple[str, ...] | None = None
    govulncheck: ImpactGovulncheck | None = None
    govulncheck_trace: tuple[str, ...] | None = None
    feature_pattern_matches: int | None = None
    binary_string_scan: ImpactBinaryStringScan | None = None
    needs_manual_trace: bool | None = None
    notes: str | None = None
    manifest_scan: ImpactManifestScan | None = None
    manifest_version: Version | None = None
    source_import_scan: ImpactSourceImportScan | None = None
    binary_linked_library: ImpactBinaryLinkedLibrary | None = None
    evidence_level: DependencyEvidenceLevel | None = None
    symbol_usage_scan: ImpactSymbolUsageScan | None = None
    binary_symbol_scan: ImpactBinarySymbolScan | None = None
    sbom_scan: ImpactSbomScan | None = None
    sbom_shipped_version: Version | None = None
    replaced_by: str | None = None  # the go.mod replace target when it's another module: a fork

    def observed(self) -> dict[str, Any]:
        """The analysis fields this document states (None is unobserved), core's own excluded."""
        return {
            k: v
            for k, v in self.model_dump(exclude_none=True).items()
            if k not in CORE_EVIDENCE_FIELDS
        }

    def observed_level(self) -> DependencyEvidenceLevel | None:
        """The highest ladder level a stated field speaks at; None when nothing is observed
        (notes alone measure nothing)."""
        levels = [EVIDENCE_FIELD_LEVEL[k] for k in self.observed()]
        graded = [lv for lv in levels if lv is not _L.NONE]
        return max(graded, key=evidence_rank) if graded else None

    def classification(self, ecosystem: Ecosystem = Ecosystem.GO) -> ImpactClassification:
        """The rubric's verdict. A fork (`replaced_by`) is never eliminated: its declared
        version and dependency graph are the upstream's, not the copy's that ships, so a verdict
        that would clear it reads `inconclusive` and files probable (contracts' fork rules)."""
        verdict = self._rubric(ecosystem)
        if self.replaced_by is not None and verdict in (
            ImpactClassification.VERSION_NOT_IN_RANGE,
            ImpactClassification.NOT_IMPORTED,
        ):
            return ImpactClassification.INCONCLUSIVE
        return verdict

    def _rubric(self, ecosystem: Ecosystem) -> ImpactClassification:
        """The rubric: reachability (govulncheck) decides `affected`; manifest, import and
        binary evidence never rise above `likely_affected`; SBOM evidence alone decides nothing."""
        c, g = ImpactClassification, ImpactGovulncheck
        # L4 import absence means absence only in Go; elsewhere other libraries load it
        go = ecosystem == Ecosystem.GO
        if self.l1_depends_on is False:
            return c.NOT_IMPORTED
        if self.l1_version_in_range is False:
            return c.VERSION_NOT_IN_RANGE
        if self.govulncheck == g.SYMBOL_REACHABLE:
            return c.AFFECTED
        negative = self.govulncheck in (
            g.PACKAGE_IMPORTED_NOT_OBSERVED,
            g.MODULE_REQUIRED_NOT_OBSERVED,
        )
        if (self.feature_pattern_matches or 0) > 0:
            return c.LIKELY_AFFECTED if negative else c.AFFECTED
        if negative or self.binary_string_scan == ImpactBinaryStringScan.PACKAGE_PATH_ABSENT:
            return c.NOT_OBSERVED
        if go and self.l4_package_imported is False:
            return c.NOT_OBSERVED
        if self.binary_string_scan == ImpactBinaryStringScan.PACKAGE_PATH_PRESENT:
            return c.LIKELY_AFFECTED
        if go and self.l4_package_imported is True:
            return (
                c.LIKELY_AFFECTED
                if self.govulncheck is None and self.feature_pattern_matches is None
                else c.NOT_OBSERVED
            )
        if self.symbol_usage_scan == ImpactSymbolUsageScan.SYMBOLS_USED:
            return c.LIKELY_AFFECTED
        if self.manifest_scan == ImpactManifestScan.MODULE_PINNED_OUT_OF_RANGE:
            return c.VERSION_NOT_IN_RANGE
        if (
            self.manifest_scan == ImpactManifestScan.MODULE_PINNED_IN_RANGE
            or self.binary_linked_library == ImpactBinaryLinkedLibrary.LINKED
        ):
            return c.LIKELY_AFFECTED
        imported = self.source_import_scan == ImpactSourceImportScan.IMPORTS_FOUND or (
            not go and self.l4_package_imported is True
        )
        if imported:
            return c.LIKELY_AFFECTED
        if self.manifest_scan == ImpactManifestScan.MODULE_NOT_IN_MANIFESTS or (
            self.binary_linked_library == ImpactBinaryLinkedLibrary.NOT_LINKED
        ):
            return c.NOT_OBSERVED
        return c.INCONCLUSIVE


class UnresolvedManifest(Model):
    """A dependency manifest the SBOM tool saw but could not resolve: its packages are missing
    from the SBOM, so they are unknown, never absent."""

    ecosystem: Ecosystem
    path: RepoPath
    reason: ManifestCoverageReason


class DependencyIngest(Model):
    """A commit's manifest SBOM, read from its checkout by a standard tool and ingested, and
    the manifests the tool could not resolve."""

    repository_ref_id: UUID
    sbom: Sbom
    tool: str
    tool_version: str | None = None
    unresolved: tuple[UnresolvedManifest, ...] = ()


class PackageVersion(Model):
    package: Package
    version: Version

    def __str__(self) -> str:
        return f"{self.package.ecosystem}/{self.package.name}@{self.version}"


class AdvisoryHits(Model):
    """Advisory ids for each queried package version, aligned with the query. None: not
    answered (counted in `issues` by status), never read as no advisories."""

    ids: tuple[tuple[str, ...] | None, ...]
    issues: dict[str, int] = Field(default_factory=dict)


class PackageAdvisories(Model):
    """The advisories the source lists for one package version, as it states them now; ids
    outside the advisory vocabulary and records it lists but won't serve are counted, not hidden."""

    package: str  # "<ecosystem>/<name>@<version>"
    advisories: tuple[AdvisoryRecord, ...] = ()
    rejected: tuple[str, ...] = ()
    details_missing: int = 0


class SweepStatus(StrEnum):
    COMPLETE = "complete"
    DEGRADED = "degraded"  # some package versions unanswered, or some advisories not fetched
    FAILED = "failed"  # nothing answered, or no SBOMs to sweep


class SweptAdvisory(Model):
    """One advisory touching the recorded SBOMs; `scan` when its commits are few enough to
    deep-scan (else SBOM evidence only, the rest left to operator staging)."""

    advisory_id: UUID
    identifier: AdvisoryIdentifier
    display_id: AdvisoryIdentifier
    malicious: bool
    severity: ScannerSeverity
    summary: str
    fix_available: bool | None  # None when a touched package has no source detail
    packages: tuple[str, ...]
    commits: int
    scan: bool


class AdvisorySweep(Model):
    """Which known advisories touch the recorded SBOMs at all: malicious first, then severity,
    then reach. Routes and inventories only; affectedness is `prepare`'s."""

    status: SweepStatus
    package_versions: int
    skipped: int = 0  # held in ecosystems the source can't answer by name (docker, helm)
    unanswered: tuple[str, ...] = ()  # "<ecosystem>/<name>@<version>", re-run, never clean
    issues: dict[str, int] = Field(default_factory=dict)
    details_missing: int = 0
    rejected: tuple[str, ...] = ()
    advisories: tuple[SweptAdvisory, ...] = ()
    detail: str = ""


class ProvenanceMatch(Model):
    """A published advisory whose title matches a finding, published after its first report."""

    identifier: AdvisoryIdentifier
    title: str
    published: date
    lead_days: int
    score: float
    match: AdvisoryMatch
    severity: str | None = None


class ProvenanceCheck(Model):
    """Which published advisory a finding became, best match first. `recorded` is the advisory
    the finding names; `linked` when this check recorded it; `conflict` when the finding names
    an advisory the best match isn't (reported, never overwritten)."""

    finding_id: UUID
    recorded: AdvisoryIdentifier | None = None
    linked: bool = False
    conflict: bool = False
    matches: tuple[ProvenanceMatch, ...] = ()


class FixUptakeState(StrEnum):
    CONSUMED = "consumed"
    PENDING = "pending"
    MODULE_ABSENT = "module_absent"
    NOT_OBSERVED = "not_observed"


class ConsumedVersion(Model):
    """One version of the package a commit carries; `image_id` None is its manifest."""

    image_id: UUID | None = None
    version: Version
    consumed: bool | None


class FixUptake(Model):
    """Whether a commit consumes a fix released elsewhere. `module_absent` is not `consumed`:
    removal usually fixes, but a verifier judges (it may be vendored under another name)."""

    state: FixUptakeState
    checked: tuple[ConsumedVersion, ...] = ()


class AffectedDependency(Model):
    """A commit or image whose SBOM reaches one of an advisory's packages. `vulnerable`: the
    advisory names the package itself, else it leads to one (an internal library, a base image).
    No `repository_ref_id`: an image with no declared provenance."""

    repository_ref_id: UUID | None
    image_id: UUID | None = None
    dependency: Dependency
    vulnerable: bool


class ImpactFilter(Model):
    """Recorded impact analyses, narrowed to one advisory (any alias), commit or verdict."""

    advisory_id: UUID | None = None
    repository_ref_id: UUID | None = None
    classification: ImpactClassification | None = None


class ExposureFilter(Model):
    """The latest impact analysis per commit and advisory as of `as_of` (else now), narrowed to
    one advisory or ecosystem, or to the caller's repositories."""

    advisory_id: UUID | None = None
    ecosystem: Ecosystem | None = None
    as_of: datetime | None = None
    repository_ids: tuple[UUID, ...] | None = Field(default=None, max_length=MAX_ORDER_QUERY_IDS)


class ExposureDimension(StrEnum):
    ADVISORY = "advisory"
    PACKAGE = "package"
    ECOSYSTEM = "ecosystem"
    REPOSITORY = "repository"
    PRODUCT = "product"
    CLASSIFICATION = "classification"


# The filing rule (CVSS D8/D8a), the one owner for every door: a recorded verdict files the
# match as a finding with this advisory_match (confirmed = verified, probable = unverified),
# or None - eliminated, a `not_affected` entry. `record` applies it as stated; `adjudicate`
# applies it after its guards, which only ever keep a match filed.
FILING_RULE: Mapping[ImpactClassification, AdvisoryMatch | None] = {
    ImpactClassification.AFFECTED: AdvisoryMatch.CONFIRMED,
    ImpactClassification.LIKELY_AFFECTED: AdvisoryMatch.PROBABLE,
    ImpactClassification.NOT_OBSERVED: AdvisoryMatch.PROBABLE,
    ImpactClassification.INCONCLUSIVE: AdvisoryMatch.PROBABLE,
    ImpactClassification.VERSION_NOT_IN_RANGE: None,
    ImpactClassification.NOT_IMPORTED: None,
}

# The verdicts that file a finding (FILING_RULE): open, verified or not (D8/D8a), never safe.
EXPOSED = frozenset(c for c, match in FILING_RULE.items() if match is not None)


class ExposureCounts(Model):
    commits: int
    exposed: int
    affected: int
    by_classification: Mapping[ImpactClassification, int]

    @classmethod
    def of(cls, found: Sequence[ImpactClassification], **fields: Any) -> Self:
        """The counts of the latest verdicts `found`, one per commit and advisory."""
        return cls.tallied(Counter(found), **fields)

    @classmethod
    def tallied(cls, tally: Mapping[ImpactClassification, int], **fields: Any) -> Self:
        return cls(
            commits=sum(tally.values()),
            exposed=sum(n for c, n in tally.items() if c in EXPOSED),
            affected=tally.get(ImpactClassification.AFFECTED, 0),
            by_classification={c: n for c, n in tally.items() if n},
            **fields,
        )


class ExposureRollup(ExposureCounts):
    """The commits analysed in one group; key is None for commits without that dimension.
    An advisory row's key is its display name, `names` every name it goes by (D13), and its
    CVSS the one a reader is shown (`effective`), None where no authority scored it."""

    key: str | None = None
    names: tuple[str, ...] = ()
    cvss_score: Decimal | None = None
    cvss_band: Severity | None = None
    cvss_source: CvssSource | None = None
    cvss_conflict: bool = False

    @classmethod
    def scored(cls, cvss: AuthorityCvss | None, **fields: Any) -> dict[str, Any]:
        """The CVSS columns of an advisory row from its authority CVSS (the selected one)."""
        selected = cvss.selected if cvss is not None else None
        return {
            "cvss_score": selected.score if selected is not None else None,
            "cvss_band": selected.band if selected is not None else None,
            "cvss_source": selected.source if selected is not None else None,
            "cvss_conflict": cvss.conflict if cvss is not None else False,
            **fields,
        }


class ExposureSort(StrEnum):
    KEY = "key"
    CVSS = "cvss"
    COMMITS = "commits"
    EXPOSED = "exposed"
    AFFECTED = "affected"
    LIKELY_AFFECTED = "likely_affected"
    INCONCLUSIVE = "inconclusive"
    NOT_OBSERVED = "not_observed"


class ExposurePage(Model):
    items: tuple[ExposureRollup, ...]
    total: int  # the rows matching the window's search, across every page


class ExposureWindow(Model):
    """One page of a summary: the rows whose key or any name contains `q`, ordered by
    `sort`; ties keep the summary's own order (largest first)."""

    q: str = Field(default="", max_length=200)
    sort: ExposureSort = ExposureSort.COMMITS
    direction: SortDirection = SortDirection.DESC
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)

    def page(self, rollups: Sequence[ExposureRollup]) -> ExposurePage:
        needle = self.q.strip().casefold()
        found = [
            r
            for r in rollups
            if not needle or any(needle in n.casefold() for n in (r.key or "", *r.names))
        ]
        unscored = [r for r in found if self.sort is ExposureSort.CVSS and r.cvss_score is None]
        scored = [r for r in found if r not in unscored]
        scored.sort(key=self._value, reverse=self.direction is SortDirection.DESC)
        ordered = scored + unscored  # an unscored advisory is unknown, last either way
        return ExposurePage(
            items=tuple(ordered[self.offset : self.offset + self.limit]), total=len(found)
        )

    def _value(self, rollup: ExposureRollup) -> tuple[Decimal, str]:
        if self.sort is ExposureSort.KEY:
            return (Decimal(0), (rollup.key or "").casefold())
        if self.sort is ExposureSort.CVSS:
            return (rollup.cvss_score or Decimal(0), "")
        counts = {
            ExposureSort.COMMITS: rollup.commits,
            ExposureSort.EXPOSED: rollup.exposed,
            ExposureSort.AFFECTED: rollup.affected,
        }
        if self.sort in counts:
            return (Decimal(counts[self.sort]), "")
        bucket = ImpactClassification(self.sort.value)
        return (Decimal(rollup.by_classification.get(bucket, 0)), "")


class ExposureSeriesPoint(ExposureCounts):
    """The counts standing at the bucket's end; `analysed` happened within it."""

    bucket: datetime
    analysed: int


class SymbolSource(StrEnum):
    PUBLISHED = "published"
    FIX_COMMIT = "fix_commit"
    JUDGED = "judged"  # read off the fix diff by the skill when nothing was published or mined


class SymbolConfidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"  # inferred where no grammar parsed the code (the C/C++ brace fallback)


class SourceLanguage(StrEnum):
    GO = "go"
    JAVA = "java"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    PYTHON = "python"
    RUBY = "ruby"
    RUST = "rust"
    C = "c"
    CPP = "cpp"


class DiffSide(StrEnum):
    OLD = "old"  # the file before the fix: where removed lines sit
    NEW = "new"  # the file after it: where a pure addition sits


class VulnerableSymbol(Model):
    """A function the advisory's fix touched, with where it was read: a wrong symbol is worse
    than none, so callers gate on `confidence` and `source`."""

    symbol: str
    source: SymbolSource
    confidence: SymbolConfidence
    reference: str
    file: str | None = None
    language: SourceLanguage | None = None
    side: DiffSide | None = None
    ecosystem: Ecosystem | None = None
    package: str | None = None


class ModuleChange(Model):
    """Changed code outside any function (a registration, an import, a class body) in `scope`:
    a fact about the fix, never a function."""

    scope: str
    language: SourceLanguage
    file: str
    side: DiffSide
    reference: str


class SymbolStatus(StrEnum):
    RESOLVED = "resolved"
    NO_FIX_COMMIT = "no_fix_commit"
    NO_SYMBOLS_IN_DIFF = "no_symbols_in_diff"
    DEGRADED = "degraded"


class SymbolResolution(Model):
    """An empty result means unresolved, never "no vulnerable symbol": a data-shaped fix
    (deny-list, validation table, dependency bump) changes no function."""

    status: SymbolStatus
    symbols: tuple[VulnerableSymbol, ...] = ()
    module_changes: tuple[ModuleChange, ...] = ()
    fix_commits: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()
    note: str | None = None


class ImpactQuery(Model):
    """What an analyzer looks for in a checkout: the advisory's package, the installed version
    this preparation is for, and the symbols. A commit holding several versions of the package
    is prepared once per version, so each query names exactly one; None when the commit's SBOMs
    hold no version of it (its coverage unknown)."""

    advisory: AdvisoryRecord
    package: AffectedPackage
    version: Version | None = None
    symbols: tuple[str, ...] = ()


class ImpactAnalysis(Model):
    """An impact assessment of one commit for one advisory, and the finding it filed."""

    assessment_id: UUID
    artifact_id: UUID
    repository_ref_id: UUID
    advisory_id: UUID
    classification: ImpactClassification
    finding_id: UUID | None = None


class ImpactExportRepo(ImpactAnalysis):
    """One retained commit/package verdict, with its complete native document."""

    repo: str
    repository_url: str
    sha: str
    ecosystem: Ecosystem | None
    module: str
    version: Version | None
    evidence: ImpactEvidence
    document: dict[str, JsonValue]


class ImpactExport(Model):
    """An advisory's latest analysis per commit and affected package version, with its native
    evidence."""

    advisory_id: UUID
    advisory: AdvisoryIdentifier
    generated_at: datetime
    commits: int
    analyses: int
    classifications: dict[ImpactClassification, int]
    repos: tuple[ImpactExportRepo, ...]


class ImpactState(StrEnum):
    """One tracked ref's outcome for an advisory. The judged states reuse the contracts
    impact-classification values (affected through not_imported) plus not_a_dependency; every
    other state is a gap that says why it can't be judged (never read as "not affected")."""

    AFFECTED = "affected"
    LIKELY_AFFECTED = "likely_affected"
    NOT_OBSERVED = "not_observed"
    VERSION_NOT_IN_RANGE = "version_not_in_range"
    NOT_IMPORTED = "not_imported"
    NOT_A_DEPENDENCY = "not_a_dependency"  # the branch's dependencies hold no advisory package
    UNDETERMINED = "undetermined"
    UNRESOLVED_MANIFEST = "unresolved_manifest"
    STALE = "stale"
    NO_SBOM = "no_sbom"
    COVERAGE_UNKNOWN = "coverage_unknown"


class DependencyVia(StrEnum):
    """How a ref comes to depend on one of the advisory's packages."""

    DIRECT = "direct"
    # reached through a base image or an internal library, not a direct pin
    TRANSITIVE = "transitive"


class AdvisoryDependency(Model):
    """One of the advisory's packages a commit depends on, at its installed version."""

    ecosystem: Ecosystem
    name: str
    version: Version
    vulnerable: bool | None  # None: the version can't be ordered against the advisory's spans
    via: DependencyVia = DependencyVia.DIRECT


class ImpactGap(StrEnum):
    """Why a branch can't be judged yet, named by what closes it: a scan (`repo_state` +
    `manifest_sbom`), an analysis (`impact_evidence` at the head), the analysis tooling
    itself (no coverage rule, an unorderable version), or the repository (a manifest it
    must resolve, e.g. a missing lockfile)."""

    SCAN = "scan"
    ANALYSIS = "analysis"
    TOOL = "tool"
    REPOSITORY = "repository"


class ImpactVerdict(StrEnum):
    """The answer's headline, VEX-aligned: affected when any branch holds the advisory's
    package in range; not affected only when every tracked branch is judged safe; partial
    when every remaining gap is one a scan or an analysis can't close (tool, repository);
    under investigation otherwise — never "not affected" while a gap stands."""

    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    PARTIAL = "partial"
    UNDER_INVESTIGATION = "under_investigation"


class RefImpact(Model):
    """One tracked ref's answer for one advisory: its state, why if it can't be judged (and
    what closes that gap), what it depends on of the advisory's packages, and the products
    shipping the commit. A reason also names what a degraded analysis could not observe, so
    a missing reachability tier is never silent."""

    repository_ref_id: UUID
    repository_id: UUID
    branch: str | None
    sha: str
    state: ImpactState
    reason: str | None = None
    gap: ImpactGap | None = None  # set exactly when the state can't be judged yet
    evidence: DependencyEvidenceLevel | None = None  # the grade the state rests on
    dependencies: tuple[AdvisoryDependency, ...] = ()
    repository_url: str | None = None  # the repository's URL, its display identity
    product_slugs: tuple[str, ...] = ()


class ImpactGroupBy(StrEnum):
    """The rollup an impact answer is grouped by: the engineer's repository view, or the
    prod-sec product view (products, releases, repositories, branches)."""

    REPOSITORY = "repository"
    PRODUCT = "product"


class PendingWork(Model):
    """An open order that may change a repository's answer, whoever queued it."""

    asset: AssetName
    state: OrderState
    queued_at: datetime | None


class SuggestedProduct(Model):
    """A product the product-definitions registry's repo-url tier names for a repository no
    recorded release ships: a read-only hint on the unmapped row, never an assignment."""

    slug: str
    name: str


class RepositoryImpactGroup(Model):
    """One repository's part of an impact answer: its worst state, its counts, the product
    releases shipping its commits, and the branch rows that produced them."""

    repository_id: UUID
    url: str | None = None
    upstream_id: UUID | None = None  # the repository this one forks, when the forge says so
    status: ImpactState
    branch_count: int
    affected_count: int  # affected or likely_affected branches
    products: tuple[ProductMembership, ...] = ()
    suggested_products: tuple[SuggestedProduct, ...] = ()
    branches: tuple[RefImpact, ...] = ()
    pending: tuple[PendingWork, ...] = ()


class ReleaseImpactGroup(Model):
    """One release's slice: repositories by id reference (no nested copies), with rollups.
    `answered_count` of `branch_count` lines carry a judged answer, so a row reads
    answered x/y without deriving it client-side."""

    release_id: UUID
    version: str
    status: ImpactState
    branch_count: int
    answered_count: int
    affected_count: int  # affected or likely_affected branches
    repository_ids: tuple[UUID, ...] = ()
    repository_ref_ids: tuple[UUID, ...] = ()  # the refs it ships, rows in `repositories`
    # a shipped commit recorded on a repository's default line: the release may pin what the
    # default branch held at import rather than its release branch — an assignment to check
    pins_default_branch: bool = False


class ProductImpactGroup(Model):
    """One product, by release (newest first); counts roll up distinct lines once."""

    slug: str
    name: str
    status: ImpactState
    branch_count: int
    affected_count: int  # affected or likely_affected distinct branches
    releases: tuple[ReleaseImpactGroup, ...] = ()


class UnassignedImpact(Model):
    """Repositories no product release ships, by id reference — never silently dropped from
    the product view. `upstream_ids` are those a tracked repository forks: an upstream needs
    no product (its fork is what ships), so it is a link to show, not an assignment gap;
    `repository_ids` are the rest, an integrity signal (the assignment may be missing)."""

    repository_ids: tuple[UUID, ...] = ()
    upstream_ids: tuple[UUID, ...] = ()


class AnalyzerStatus(Model):
    """One analysis tool claiming the advisory's ecosystems: what `impact_evidence` runs for
    them. Whether it ran for a branch is that branch's evidence grade, recorded where it ran
    (the workers) — never the readiness of the process serving the answer."""

    name: str
    ecosystems: tuple[Ecosystem, ...]


class PackageFix(Model):
    ecosystem: Ecosystem
    name: str
    fixed: tuple[str, ...] = ()  # every release a span names as its fix; empty: no fix yet


class AdvisoryFacts(Model):
    """How bad the advisory is: every authority's CVSS from the stored build and the one a
    reader is shown, the source's own word, its links, and what the exploit feeds say."""

    summary: str = ""
    cvss: AuthorityCvss | None = None  # None until a build scores it
    declared_severity: ScannerSeverity  # the source's word; `unrated` when it gives none
    published_at: datetime | None = None
    references: tuple[str, ...] = ()
    fixes: tuple[PackageFix, ...] = ()
    exploit: ExploitSignal | None = None  # None when neither exploit feed was ever fetched

    @classmethod
    def of(
        cls, record: AdvisoryRecord, cvss: AuthorityCvss | None, exploit: ExploitSignal | None
    ) -> AdvisoryFacts:
        return cls(
            summary=record.summary,
            cvss=cvss,
            declared_severity=record.severity,
            published_at=record.published_at,
            references=record.references,
            fixes=tuple(
                PackageFix(
                    ecosystem=p.ecosystem,
                    name=p.name,
                    fixed=tuple(dict.fromkeys(str(s.fixed) for s in p.spans if s.fixed)),
                )
                for p in record.affected
            ),
            exploit=exploit,
        )


class ImpactAnswer(Model):
    """The whole-fleet answer for one advisory, carrying every rollup of the same branches
    (repositories, products, unassigned) so the client derives its views; `group_by` is
    reserved and no longer selects."""

    advisory_id: UUID | None
    identifier: AdvisoryIdentifier
    aliases: tuple[AdvisoryIdentifier, ...] = ()
    ecosystems: tuple[Ecosystem, ...] = ()
    unmodeled_ecosystems: tuple[str, ...] = ()
    branches: tuple[RefImpact, ...] = ()
    counts: dict[ImpactState, int] = Field(default_factory=dict)
    gaps: dict[ImpactGap, int] = Field(default_factory=dict)  # gap branches by what closes them
    verdict: ImpactVerdict = ImpactVerdict.UNDER_INVESTIGATION
    caveats: tuple[str, ...] = ()
    analyzers: tuple[AnalyzerStatus, ...] = ()  # the tools claiming the advisory's ecosystems
    complete: bool = True
    fixable: int = 0
    # Investigation batches people started for this advisory: what automation still misses
    manual_investigations: int | None = None
    advisory: AdvisoryFacts | None = None
    # the oldest time a tracked line's head was last confirmed (named at import or observation)
    as_of: datetime | None = None
    repositories: tuple[RepositoryImpactGroup, ...] = ()
    products: tuple[ProductImpactGroup, ...] = ()
    unassigned: UnassignedImpact | None = None


class ImpactScopeMember(Model):
    ecosystem: Ecosystem
    module: str = Field(min_length=1)
    version: Version | None


class ImpactPreparationScope(Model):
    """The complete package/version set prepared together from one dependency snapshot."""

    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    members: tuple[ImpactScopeMember, ...] = Field(min_length=1)


class ImpactInput(SkillInput):
    """One commit against one advisory: what its SBOMs hold of the advisory's packages, and
    the evidence so far."""

    advisory: AdvisoryRecord
    package: AffectedPackage
    dependencies: tuple[AffectedDependency, ...]
    evidence: ImpactEvidence
    products: tuple[str, ...] = ()
    tiers: tuple[ImpactTier, ...] = (ImpactTier.L1,)
    symbols: SymbolResolution | None = None
    preparation_scope: ImpactPreparationScope | None = None

    @property
    def installed_version(self) -> Version | None:
        held = [d.dependency for d in self.dependencies if d.vulnerable]
        manifest = [d.dependency for d in self.dependencies if d.vulnerable and not d.image_id]
        installed = manifest or held
        return Version(installed[0].version) if installed else None

    @property
    def scope_member(self) -> ImpactScopeMember:
        return ImpactScopeMember(
            ecosystem=self.package.ecosystem,
            module=self.package.name,
            version=self.installed_version,
        )

    def document(
        self, harness_version: str, feature_description: str | None = None
    ) -> ImpactAnalysisArtifact:
        """The impact-analysis artifact for this commit, ready for `record`; the feature
        description (what capability must be in use) is the skill's judgement, kept as given."""
        classification = self.evidence.classification(self.package.ecosystem)
        manifest = [d.dependency for d in self.dependencies if d.vulnerable and not d.image_id]
        version = self.installed_version
        fixed = self.package.fixed_in(Version(version) if version else None)
        counted = {c.value: int(c == classification) for c in ImpactClassification}
        found = self.symbols or SymbolResolution(status=SymbolStatus.NO_FIX_COMMIT)
        return ImpactAnalysisArtifact.from_document(
            {
                "metadata": {
                    "cve": self.advisory.identifier,
                    "module": self.package.name,
                    "ecosystem": self.package.ecosystem.value,
                    "vulnerable_range": self.package.vulnerable_range,
                    "fixed_version": fixed,
                    "vulnerable_symbols": list(dict.fromkeys(s.symbol for s in found.symbols)),
                    "vulnerable_packages": list(self.package.imports),
                    "feature_description": feature_description,
                    "advisory_sources": [
                        self.advisory.source,
                        *self.advisory.package_sources,
                        *found.fix_commits,
                    ],
                    "portfolio_graph_db": None,
                    "portfolio_graph_version": None,
                    "harness_version": harness_version,
                    "generated_at": self.prepared_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "tiers_executed": [t.value for t in self.tiers],
                    "options": {
                        "govulncheck": ImpactTier.GOVULNCHECK in self.tiers,
                        "binary_scan": ImpactTier.BINARY_SCAN in self.tiers,
                        "sweep": False,
                    },
                    **(
                        {"preparation_scope": self.preparation_scope.model_dump(mode="json")}
                        if self.preparation_scope is not None
                        else {}
                    ),
                },
                "summary": {
                    "repos_in_blast_radius": 1,
                    "version_in_range": int(
                        classification
                        not in (
                            ImpactClassification.VERSION_NOT_IN_RANGE,
                            ImpactClassification.NOT_IMPORTED,
                        )
                    ),
                    **counted,
                    "product_surfaces": list(self.products),
                },
                "repos": [
                    {
                        "repo": repo_label(self.subject.repository_url),
                        "products": list(self.products),
                        "classification": classification.value,
                        "version": version,
                        "direct": manifest[0].direct if manifest else None,
                        "evidence": self.evidence.model_dump(mode="json", exclude_none=True),
                    }
                ],
            }
        )


def repo_label(url: str) -> str:
    """The impact-analysis schema's repository identifier: `repo:<host>/<path>`."""
    return "repo:" + url.removeprefix("https://").removeprefix("http://")


class FailureReason(StrEnum):
    """Why a scanner run didn't scan: `providers.http.failure_status`'s words, or D11's
    `coverage_unknown` (nothing it could look up). `unknown` reads any other text."""

    ERROR = "error"
    QUOTA_DEFERRED = "quota-deferred"
    UNREACHABLE = "unreachable"
    COVERAGE_UNKNOWN = ImpactState.COVERAGE_UNKNOWN.value
    UNKNOWN = "unknown"


class RunFailure(Model):
    """A failed scanner run's `failure` block: why, and fixed text saying what to do."""

    status: FailureReason
    detail: str


class MatchScanner(StrEnum):
    """The deterministic scanners whose advisory matches the adjudication joins (plan step 3):
    the OSV pre-scan, grype over a syft SBOM (a checkout's or an image's), and govulncheck."""

    OSV = "osv-scanner"
    GRYPE = "sbom-grype"
    GOVULNCHECK = "govulncheck"


class ScannerMatch(Model):
    """One scanner's match: an advisory against an installed package version, copied from the
    tool's output and never typed (D7). `purl`, `fork` and `locations` are what the tool states,
    None or empty when it states none: a package URL is never made up from an advisory id."""

    advisory: AdvisoryIdentifier
    ecosystem: Ecosystem
    module: str
    installed_version: Version
    scanner: MatchScanner
    purl: str | None = None
    fork: bool | None = None
    locations: tuple[str, ...] = ()

    @property
    def distribution(self) -> str | None:
        """The distro package's distribution its stated package URL names (D33)."""
        from traust_core.v1.models.purl import Purl  # models.purl imports this module

        parsed = Purl.try_parse(self.purl) if self.purl else None
        return parsed.distribution if parsed is not None else None


class LeadReason(StrEnum):
    """Why a scanner's candidate is a `dependency_audit` lead rather than a match."""

    NO_INSTALLED_VERSION = "no_installed_version"  # a declared range, a deps.dev resolution
    ADVISORY_ID_UNMODELLED = "advisory_id_unmodelled"  # missing, or a form Core doesn't model
    ECOSYSTEM_UNMODELLED = "ecosystem_unmodelled"
    PACKAGE_UNIDENTIFIED = "package_unidentified"  # no readable name, purl or version


class MatchLead(Model):
    """A scanner's candidate that isn't a match yet: a `dependency_audit` lead with a coverage
    gap, never dropped (D7) and never a match until a lockfile, SBOM or build establishes the
    installed version and the advisory and package are readable (plan step 3). `advisory`,
    `module` and `version_basis` are the tool's own text, None when it gave none."""

    advisory: str | None
    ecosystem: Ecosystem | None
    module: str | None
    declared_version: str | None
    version_basis: str | None
    reason: LeadReason
    scanner: MatchScanner


def scanner_candidate(
    scanner: MatchScanner,
    advisory: str | None,
    ecosystem: Ecosystem | None,
    module: str | None,
    version: str | None,
    *,
    installed: bool = True,
    identified: bool = True,
    basis: str | None = None,
    purl: str | None = None,
    fork: bool | None = None,
    locations: Sequence[str] = (),
) -> ScannerMatch | MatchLead:
    """One scanner candidate as a match when its advisory id, package and installed version are
    readable (`installed`: the tool read the version off a lockfile or SBOM), else a lead
    naming the first thing missing."""
    found = AdvisoryIdentifier(advisory) if advisory and is_advisory_identifier(advisory) else None
    reason = (
        LeadReason.ADVISORY_ID_UNMODELLED
        if found is None
        else LeadReason.PACKAGE_UNIDENTIFIED
        if module is None or not identified
        else LeadReason.ECOSYSTEM_UNMODELLED
        if ecosystem is None
        else LeadReason.NO_INSTALLED_VERSION
        if version is None or not installed
        else None
    )
    if reason is None:
        assert found is not None and ecosystem is not None and module and version
        from traust_core.v1.models.purl import stated_purl  # models.purl imports this module

        return ScannerMatch(
            advisory=found,
            ecosystem=ecosystem,
            module=module,
            installed_version=Version(version),
            scanner=scanner,
            # carried only as the matched package's own: report intake refuses any other
            purl=purl if stated_purl(purl, module, ecosystem.value) is not None else None,
            fork=fork,
            locations=tuple(sorted(set(locations))),
        )
    return MatchLead(
        advisory=advisory,
        ecosystem=ecosystem,
        module=module,
        declared_version=version,
        version_basis=basis,
        reason=reason,
        scanner=scanner,
    )


class ScannerGap(Model):
    """A scanner input whose run didn't scan (its document says `failed`): what it would have
    matched is unknown, never none (D7). `gap` is D11's name, never a verdict; `failure` the
    run's own reason."""

    scanner: MatchScanner
    gap: Literal[ImpactState.COVERAGE_UNKNOWN] = ImpactState.COVERAGE_UNKNOWN
    failure: FailureReason


def split_candidates(
    found: Sequence[ScannerMatch | MatchLead],
) -> tuple[list[ScannerMatch], list[MatchLead]]:
    return (
        [c for c in found if isinstance(c, ScannerMatch)],
        [c for c in found if isinstance(c, MatchLead)],
    )


class MatchOutcome(StrEnum):
    """What the D8 table files a match as: a finding at the published score, or a `not_affected`
    report entry. Severity never changes here (D5)."""

    FINDING = "finding"
    NOT_AFFECTED = "not_affected"


class MatchDependency(FindingDependency):
    """The report's `finding.dependency` block for the match, filled from the impact row."""

    advisory: AdvisoryIdentifier
    ecosystem: Ecosystem
    installed_version: Version
    fixed_version: Version | None = None


class RangeStatement(Model):
    """One source's affected range for the match's package, and whether it holds the installed
    version (None: the version can't be ordered against it)."""

    source: str
    advisory: AdvisoryIdentifier
    vulnerable_range: str
    in_range: bool | None


class MatchAdjudication(Model):
    """One correlated match (same advisory or alias, ecosystem, module, distribution, fork
    marker and installed version, every scanner and location cited) joined to its impact row,
    filed by the D8 table. `unverified` is every
    finding but an `affected` one; `gap` names why no row decides it (D11 gap names)."""

    dependency: MatchDependency
    aliases: tuple[AdvisoryIdentifier, ...] = ()
    scanners: tuple[MatchScanner, ...]
    locations: tuple[str, ...] = ()
    outcome: MatchOutcome
    unverified: bool
    gap: ImpactState | None = None
    range_conflict: tuple[RangeStatement, ...] = ()
    govulncheck: ImpactGovulncheck | None = None
    govulncheck_trace: tuple[str, ...] = ()
    finding_id: UUID | None = None
    rationale: str


class MatchAdjudications(Model):
    """A commit's scanner matches adjudicated against its impact rows, plus the leads that are
    not matches yet and the scanner inputs that didn't scan (`coverage_gaps`)."""

    repository_ref_id: UUID
    results: tuple[MatchAdjudication, ...]
    leads: tuple[MatchLead, ...] = ()
    coverage_gaps: tuple[ScannerGap, ...] = ()
