from __future__ import annotations

import difflib
import gzip
import json
import logging
import re
import threading
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar
from uuid import UUID

from pydantic import JsonValue, TypeAdapter, computed_field
from pydantic import ValidationError as ModelValidationError

from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    IntegrityError,
    NotFoundError,
    RepositoryError,
    ServiceError,
    ValidationError,
)
from traust_core.v1.models.artifacts import (
    ArtifactDocument,
    ImpactAnalysisArtifact,
    ManifestCoverageArtifact,
)
from traust_core.v1.models.assessment import (
    ASSESSMENT_COMPLETED,
    ASSESSMENT_DEGRADED,
    Artifact,
    Assessment,
    AssessmentKind,
)
from traust_core.v1.models.base import Model
from traust_core.v1.models.below_range import advisory_ids
from traust_core.v1.models.common import Page, PageRequest, Provenance, TimeBucket
from traust_core.v1.models.cvss import (
    LEGACY_VENDOR_SOURCE,
    AdvisoryCvss,
    CvssPublisher,
    CvssScore,
    CvssSource,
    cve_list_scores,
    nvd_scores,
    osv_scores,
    record_ids,
    rh_cve_scores,
    score_of,
)
from traust_core.v1.models.dependencies import (
    Advisory,
    AdvisoryDependency,
    AdvisoryIdentifier,
    AdvisoryMatch,
    AdvisoryNames,
    AdvisoryPackage,
    AdvisoryRecord,
    AdvisorySweep,
    AffectedDependency,
    AffectedPackage,
    AnalyzerStatus,
    ArtifactSignals,
    ConsumedVersion,
    Dependency,
    DependencyIngest,
    DependencyVia,
    ExploitSignal,
    ExposureDimension,
    ExposureFilter,
    ExposureRollup,
    ExposureSeriesPoint,
    FeedName,
    FixUptake,
    FixUptakeState,
    Image,
    ImpactAnalysis,
    ImpactAnswer,
    ImpactEvidence,
    ImpactExport,
    ImpactExportRepo,
    ImpactFilter,
    ImpactGap,
    ImpactGroupBy,
    ImpactInput,
    ImpactPreparationScope,
    ImpactQuery,
    ImpactScopeMember,
    ImpactState,
    ImpactVerdict,
    ItemSignals,
    MatchAdjudication,
    MatchAdjudications,
    MatchDependency,
    MatchLead,
    MatchOutcome,
    MatchScanner,
    NoImageSbomError,
    NoManifestSbomError,
    Package,
    PackageAdvisories,
    PackageVersion,
    PendingWork,
    ProductImpactGroup,
    ProductMembership,
    ProvenanceCheck,
    ProvenanceMatch,
    RangeStatement,
    RefDependency,
    RefImpact,
    ReleaseImpactGroup,
    RepositoryImpactGroup,
    RepositoryReach,
    Sbom,
    SbomContents,
    SbomEntry,
    ScannerGap,
    ScannerMatch,
    SweepStatus,
    SweptAdvisory,
    SymbolConfidence,
    SymbolResolution,
    SymbolSource,
    SymbolStatus,
    UnassignedImpact,
    UnresolvedManifest,
    Version,
    VexStatus,
    VulnerableSymbol,
    evidence_rank,
    is_advisory_identifier,
    parse_advisory_identifier,
    repo_label,
    version_key,
)
from traust_core.v1.models.feed_documents import (
    AdvisoryCvssNotBuilt,
    AdvisoryDocumentsRefresh,
    DocumentFailure,
    DocumentRefresh,
    FeedDocument,
    FeedDocumentManifest,
    StoredDocument,
)
from traust_core.v1.models.findings import (
    Category,
    DependencyGap,
    FindingCandidate,
    FindingContext,
    Label,
)
from traust_core.v1.models.fix_commits import changed_functions, fix_commits
from traust_core.v1.models.identity import Principal
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.inventory import DEFAULT_FORGE_HOSTS, Repository, RepositoryRef
from traust_core.v1.models.operations import (
    IMPACT_INVESTIGATE,
    MAX_ORDER_QUERY_IDS,
    AssetName,
    FeedSnapshot,
    InvestigateAction,
    InvestigateReason,
    InvestigationPlan,
    OrderRequest,
    OrderState,
    PreflightRequest,
    RepositoryPlan,
    RunBatch,
    RunOrder,
    WorkerId,
)
from traust_core.v1.models.purl import package_name
from traust_core.v1.models.sbom_formats import parse_sbom
from traust_core.v1.models.values import CveId, GitSha, HttpsRepoUrl
from traust_core.v1.models.vocabulary import (
    DependencyEvidenceLevel,
    Ecosystem,
    ImpactClassification,
    ImpactManifestScan,
    ImpactSbomScan,
    ImpactSourceImportScan,
    ImpactTier,
    ScannerSeverity,
)
from traust_core.v1.providers import CONTROL_BYTES
from traust_core.v1.providers.analysis import AnalysisRequest, Step, analyze
from traust_core.v1.providers.base import ProviderRegistry
from traust_core.v1.providers.clock import Clock, SystemClock
from traust_core.v1.providers.feeds import (
    AdvisoryLookup,
    FeedProvider,
    FeedSource,
    FeedStatus,
    PublishedCve,
    epss_scores,
    kev_entries,
    rh_cve_records,
    validate_payload,
)
from traust_core.v1.providers.package_source import (
    cargo_requires,
    go_direct_requires,
    go_replaced_pins,
    requirements_names,
)
from traust_core.v1.providers.sources import CheckoutRequest, SourceError, SourceProvider
from traust_core.v1.providers.syft import MANIFESTS, PROTECTED_ECOSYSTEMS, unresolved_manifests
from traust_core.v1.providers.tools import ToolProvider, ToolRequest
from traust_core.v1.providers.tools import govulncheck as govulncheck_tool
from traust_core.v1.providers.tools import grype as grype_tool
from traust_core.v1.providers.tools import osv as osv_tool
from traust_core.v1.providers.tools.adapter import ScanOutput
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectKey, ObjectStore
from traust_core.v1.services.artifact_publishing import (
    AssessmentLog,
    record_artifact,
    stored_bytes,
)
from traust_core.v1.services.findings.cvss import effective
from traust_core.v1.services.findings.exposures import exposure_key, stored_name
from traust_core.v1.services.findings.intake import FindingIntake
from traust_core.v1.services.findings.records import FindingRecords
from traust_core.v1.services.operations import OpsService, PolicyDenied
from traust_core.v1.services.order_binding import order_binding
from traust_core.v1.services.portfolio import Inventory, PortfolioService, release_key
from traust_core.v1.services.repo_checkout import RepoCheckoutService

if TYPE_CHECKING:
    from traust_core.v1.services.findings.service import FindingService
    from traust_core.v1.services.operations import OpsService

FEED_ARTIFACT_KIND = "feed"
# the per-identifier sources an advisory's names are kept from, and which names each takes
_ADVISORY_DOCUMENT_SOURCES = {"cve-list": "cve", "nvd": "cve", "rh-cve": "cve", "ghsa": "ghsa"}
_SCORES_OF: dict[str, Callable[..., tuple[CvssScore, ...]]] = {
    "cve-list": cve_list_scores,
    "nvd": nvd_scores,
    "ghsa": osv_scores,
}
# a vendor's own documents: each statement is named by the publisher its feed declares
# (`feeds.yaml` `publisher`); another source's declared publisher names nothing
_VENDOR_SCORES_OF: dict[str, Callable[..., tuple[CvssScore, ...]]] = {
    "rh-cve": rh_cve_scores,
}
# the record name each source's parser gives its scores' `document` (`osv:` for GHSA records)
_DOCUMENT_PREFIX = {"cve-list": "cve-list", "nvd": "nvd", "rh-cve": "rh-cve", "ghsa": "osv"}
_REFRESH_DOCUMENTS = "refresh the advisory documents (refresh_advisory_documents)"
# the daily ranked build of every authority's scores the views read (`refresh_advisory_cvss`)
ADVISORY_CVSS_FEED = "advisory-cvss"
EPSS, KEV, RH_CVE = FeedName("epss"), FeedName("kev"), FeedName("rh-cve")
# identifiers a source matches case-insensitively, kept in one spelling (`_canonical`)
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_RH_ADVISORY_ID = re.compile(r"RH[SBE]A-\d{4}[:_]\d{4,}", re.IGNORECASE)
_USERINFO = re.compile(r"(\b[a-z][a-z0-9+.-]*://)[^/@\s]*@", re.IGNORECASE)
# a URL's query: up to its fragment, or an optional `:` before whitespace ("<url>: HTTP 404")
_QUERY = re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s?#]+)\?[^\s#]*?(?=#|:?(?:\s|$))", re.IGNORECASE)
# Title likeness that stamps a CVE on a finding: 53 hand-adjudicated matches at >= 0.55 held no
# false one. A shared CWE promotes probable to confirmed; it never blocks (sibling CWEs are common).
AUTO_CONFIRM, AUTO_PROBABLE = 0.75, 0.55
_TITLE_STOP = frozenset(
    re.findall(
        r"\w+",
        "the a an of to in on for and or with without via is are not no by from at as it its cve",
    )
)
SBOM_ARTIFACT_KIND = "sbom"
_MANIFEST_PROBE = "traust-manifest-coverage"
_MANIFEST_PROBE_VERSION = "4"
# What an older probe's coverage can't speak for: the rules it lacked. Version 2 predates the
# setup.py / setup.cfg rules, so its PyPI word is unknown (never clean); a pre-probe tool scan
# also predates the containerfile rule. A rescan by the current probe restores them.
# what each older probe never checked: "3" predates the Go rule, "2" the PyPI rules too
_PROBE_UNCOVERED: dict[str, frozenset[Ecosystem]] = {
    "2": frozenset({Ecosystem.PYPI, Ecosystem.GO}),
    "3": frozenset({Ecosystem.GO}),
}
_LEGACY_UNCOVERED = frozenset({Ecosystem.DOCKER, Ecosystem.PYPI, Ecosystem.GO})
IMPACT_ASSESSOR = "impact-analysis"
SUPPLY_CHAIN = "supply-chain"
DEEP_SCAN_CAP = 100  # more commits than this: SBOM evidence now, deep scans staged by an operator
# Sweep order and the --min-severity floor; unrated (no declared severity) ranks below low.
SEVERITY_RANK = {
    ScannerSeverity.CRITICAL: 4,
    ScannerSeverity.HIGH: 3,
    ScannerSeverity.MEDIUM: 2,
    ScannerSeverity.LOW: 1,
    ScannerSeverity.INFORMATIONAL: 0,
    ScannerSeverity.UNRATED: 0,
}
_IMPACT_RANK = {
    ImpactClassification.AFFECTED: 5,
    ImpactClassification.LIKELY_AFFECTED: 4,
    ImpactClassification.INCONCLUSIVE: 3,
    ImpactClassification.NOT_OBSERVED: 2,
    ImpactClassification.VERSION_NOT_IN_RANGE: 1,
    ImpactClassification.NOT_IMPORTED: 0,
}
MAX_FIX_COMMITS = 4  # backports repeat the same change; more commits only add API calls
# The security pack's priorities (traust/packs/security/assets.yaml); a person's ask keeps
# them. impact_evidence orders carry no advisory: core says what each head needs.
_INVESTIGATE_ASSETS = {
    InvestigateAction.SCAN: ((AssetName("repo_state"), 20), (AssetName("manifest_sbom"), 25)),
    InvestigateAction.ANALYSIS: ((AssetName("impact_evidence"), 30),),
}
_INVESTIGATE_ASSET_NAMES = frozenset(a for work in _INVESTIGATE_ASSETS.values() for a, _ in work)
REACHED_THROUGH = "reached through a base image or an internal library; not listed itself"
SURFACE = "{} surface: manifest-level, no reachability"
UNRESOLVED = "not in the SBOM, but these manifests could not be resolved: {}"
SHARED_FIX = "fix commits not mined: the advisory names several packages they can't tell apart"
UNKNOWN_COVERAGE = "not in the SBOM, whose coverage is unknown for this ecosystem"
_UNORDERABLE = "a held version can't be ordered against the advisory's spans"
_ABSENCE_UNPROVEN = "absence unproven: no manifest coverage rule for "
# The skill's ceiling contract: manifest evidence caps at likely_affected; only a reachability
# tier (govulncheck, joern) recorded at this head says affected.
_CAVEAT_SURFACES = (
    "evidence is manifest SBOMs and recorded image SBOMs: vendored copies, shaded jars, "
    "static binaries and images without a recorded SBOM are not covered"
)
_RECORDED_STATE = {
    ImpactClassification.AFFECTED: ImpactState.AFFECTED,
    ImpactClassification.LIKELY_AFFECTED: ImpactState.LIKELY_AFFECTED,
    ImpactClassification.NOT_OBSERVED: ImpactState.NOT_OBSERVED,
    ImpactClassification.VERSION_NOT_IN_RANGE: ImpactState.VERSION_NOT_IN_RANGE,
}
# The judged states: an answer about the advisory. Every other state is a counted gap.
# A repository group's worst state: the judged states keep _IMPACT_RANK's order; a gap
# (anything unjudged) outranks every proven-safe state and ranks below likely_affected —
# unknown is never read as safe, the answer's trust rule. Ties among gaps keep the first.
_STATE_RANK = {
    ImpactState.AFFECTED: 7,
    ImpactState.LIKELY_AFFECTED: 6,
    ImpactState.UNDETERMINED: 5,
    ImpactState.UNRESOLVED_MANIFEST: 5,
    ImpactState.STALE: 5,
    ImpactState.NO_SBOM: 5,
    ImpactState.COVERAGE_UNKNOWN: 5,
    ImpactState.NOT_IN_ECOSYSTEM: 3,
    ImpactState.NOT_OBSERVED: 2,
    ImpactState.VERSION_NOT_IN_RANGE: 1,
    ImpactState.NOT_IMPORTED: 0,
}


_JUDGED = frozenset(
    {
        ImpactState.AFFECTED,
        ImpactState.LIKELY_AFFECTED,
        ImpactState.NOT_OBSERVED,
        ImpactState.VERSION_NOT_IN_RANGE,
        ImpactState.NOT_IMPORTED,
        ImpactState.NOT_IN_ECOSYSTEM,
    }
)
# The safe answers: each holds only once every other advisory ecosystem's absence is covered.
_SAFE = frozenset(
    {ImpactState.VERSION_NOT_IN_RANGE, ImpactState.NOT_OBSERVED, ImpactState.NOT_IMPORTED}
)
# A row classification that would make the match not affected, were the evidence settled.
_ELIMINATING = frozenset(
    {ImpactClassification.VERSION_NOT_IN_RANGE, ImpactClassification.NOT_IMPORTED}
)
# A row is its worst pin: the most exposed answer wins, safe ones only when every pin is safe.
_ROW_RANK = {
    ImpactState.VERSION_NOT_IN_RANGE: 0,
    ImpactState.NOT_OBSERVED: 1,
    ImpactState.UNDETERMINED: 2,
    ImpactState.LIKELY_AFFECTED: 3,
    ImpactState.AFFECTED: 4,
}
# The commit-level gaps about coverage, not one pin's verdict: they speak for every match.
_COVERAGE_GAPS = frozenset(
    {
        ImpactState.NO_SBOM,
        ImpactState.STALE,
        ImpactState.COVERAGE_UNKNOWN,
        ImpactState.UNRESOLVED_MANIFEST,
    }
)
_EMPTY_SCOPE = "no repositories in scope: nothing here is judged"
_UNCHECKED = "coverage unknown: the manifest scan predates a rule for this ecosystem"
_DOCUMENT = "coverage unknown: the SBOM was given as a document, and no scan replaces one"
_TICK = timedelta(microseconds=1)
_SURFACES = frozenset({Ecosystem.ACTIONS, Ecosystem.DOCKER, Ecosystem.HELM})
# Ecosystems whose evidence stops at the pin (no reachability tool): the SBOM is the manifest tier.
_MANIFEST_TIER = _SURFACES | {
    Ecosystem.NPM,
    Ecosystem.PYPI,
    Ecosystem.CARGO,
    Ecosystem.MAVEN,
    Ecosystem.RUBY,
    Ecosystem.NUGET,
}

# EPSS asks for attribution when its scores are passed on; KEV is CC0.
EXPLOIT_ATTRIBUTION = "EPSS at https://www.first.org/epss; KEV is CC0-1.0"
_ITEM_LISTS = ("findings", "candidates")
_ITEM_KEYS = ("id", "fingerprint", "osv_id")

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ManifestScanCoverage:
    """Gaps on a scan and whether its probe can assess Docker coverage."""

    gaps: tuple[UnresolvedManifest, ...] | None
    current_probe: bool
    uncovered: frozenset[Ecosystem] = frozenset()  # what this scan's rules never checked

    def for_ecosystem(self, ecosystem: Ecosystem) -> tuple[UnresolvedManifest, ...] | None:
        """The ecosystem's gaps; None (unknown) when the scan holds none or its probe never
        checked that ecosystem's manifests."""
        if self.gaps is None or ecosystem in self.uncovered:
            return None
        return tuple(m for m in self.gaps if m.ecosystem == ecosystem)


class ExploitContext(Model):
    """An enrichment tagger's join: EPSS and KEV on every CVE-bearing item, the repository's
    product reach, and the feed snapshots read. Routes attention; never a severity or a verdict."""

    artifacts: tuple[ArtifactSignals, ...]
    reach: RepositoryReach | None
    feeds: tuple[FeedStatus, ...]
    attribution: str = EXPLOIT_ATTRIBUTION

    @computed_field  # type: ignore[prop-decorator]
    @property
    def items_with_cves(self) -> int:
        return sum(len(a.items) for a in self.artifacts)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def kev_hits(self) -> int:
        return sum(i.kev_any for a in self.artifacts for i in a.items)


class ExposureService:
    def __init__(
        self,
        uow: TraustUnitOfWork,
        intake: FindingIntake,
        *,
        feeds: ProviderRegistry[FeedProvider],
        objects: ObjectStore,
        feed_sources: ProviderRegistry[FeedSource] | None = None,
        advisories: AdvisoryLookup | None = None,
        portfolio: PortfolioService | None = None,
        clock: Clock | None = None,
        analyzers: Sequence[Step] = (),
        sources: SourceProvider | None = None,
        hosts: Mapping[str, str] = DEFAULT_FORGE_HOSTS,
        sbom_tool: ToolProvider[bytes] | None = None,
        findings: FindingService | None = None,
        checkout: RepoCheckoutService | None = None,
        advisory_cvss: AdvisoryCvssCache | None = None,
        ops: OpsService | None = None,
    ) -> None:
        self._uow = uow
        self._ops = ops
        self._inventory = Inventory(uow, hosts)
        self._log = AssessmentLog(uow)
        self._findings = FindingRecords(uow)
        self._intake = intake
        self._feeds = feeds
        self._feed_sources = feed_sources or ProviderRegistry[FeedSource]("feed-source")
        self._objects = objects
        self._advisories = advisories
        self._portfolio = portfolio
        self._clock = clock or SystemClock()
        for analyzer in analyzers:
            # its ceiling grades what it observes and its cost orders it; a step without
            # either would fail mid-preparation
            if not isinstance(getattr(analyzer, "level", None), DependencyEvidenceLevel):
                raise ConfigError(
                    f"impact analyzer {getattr(analyzer, 'name', analyzer)!r} declares no "
                    "evidence level"
                )
            cost = getattr(analyzer, "cost", None)
            if isinstance(cost, bool) or not isinstance(cost, int):
                raise ConfigError(
                    f"impact analyzer {getattr(analyzer, 'name', analyzer)!r} declares no cost"
                )
        self._analyzers = tuple(analyzers)
        self._sources = sources
        self._hosts = hosts
        self._sbom_tool = sbom_tool
        self._checkout = checkout
        self._ops = ops
        self._finding_service = findings
        # an embedder's own cache reads an older build by the publishers its registry declares
        self._advisory_cvss = AdvisoryCvssReader(
            objects,
            advisory_cvss or AdvisoryCvssCache(lambda: vendor_publishers(self._feed_sources)),
        )

    def refresh_feeds(
        self, feeds: Sequence[FeedName] | None = None, run_order_id: UUID | None = None
    ) -> list[FeedStatus]:
        """Refresh the named feeds (default: every registered one); one that fails keeps its last
        snapshot and says why in ``last_error``, so the others still refresh."""
        statuses = []
        for feed in feeds if feeds is not None else map(FeedName, self._feeds.names()):
            try:
                statuses.append(self.refresh_feed(feed, run_order_id))
            except (ServiceError, ValidationError) as e:
                log.warning(
                    "feed %s not refreshed; using last snapshot error_type=%s",
                    feed,
                    type(e).__name__,
                )
                statuses.append(self.feed_status(feed).model_copy(update={"last_error": str(e)}))
            except (NotFoundError, IntegrityError, RepositoryError) as e:
                # The last snapshot an incremental feed builds on is unreadable: a person acts.
                log.error("feed %s snapshot unreadable error_type=%s", feed, type(e).__name__)
                statuses.append(self.feed_status(feed).model_copy(update={"last_error": str(e)}))
        return statuses

    def refresh_feed(self, feed: FeedName, run_order_id: UUID | None = None) -> FeedStatus:
        """Fetch, validate and snapshot one feed; a failed fetch raises and writes nothing."""
        provider = self._feeds.get(feed)
        result = provider.fetch(lambda: self.feed_payload(feed))
        validate_payload(result.data, provider.filename)
        key = ObjectKey.parse(f"feeds/{feed}/{sha256_hex(result.data)}/{provider.filename}")
        ref = self._objects.put(key, result.data)
        with self._uow as uow:
            artifact = record_artifact(
                uow, Artifact(digest=ref.sha256, kind=FEED_ARTIFACT_KIND, uri=str(ref.key))
            )
            latest = uow.feed_snapshots.latest(feed)
            retried = (
                run_order_id is not None
                and latest is not None
                and latest.artifact_id == artifact.id
                and latest.run_order_id == run_order_id
            )
            if not retried:
                assert artifact.id is not None
                uow.feed_snapshots.add(
                    FeedSnapshot(
                        run_order_id=run_order_id,
                        artifact_id=artifact.id,
                        feed=feed,
                        retrieved_at=result.acquisition.acquired_at,
                    )
                )
            uow.commit()
        return self.feed_status(feed)

    def ingest_sbom(self, raw: bytes, repository_ref_id: UUID) -> Sbom:
        """A commit's manifest SBOM given as a document (CycloneDX / SPDX JSON from standard
        tools). The same package list again, in either format, is the same SBOM; only its first
        document is kept. No scan stands behind it, so the commit's coverage becomes unknown."""
        portfolio = self._require_portfolio()
        contents = parse_sbom(raw)
        with self._uow as uow:
            sbom = uow.sboms.find_by_digest(contents.digest) or self._add_sbom(uow, raw, contents)
            uow.commit()
        assert sbom.id is not None
        portfolio.record_manifest_sbom(repository_ref_id, sbom.id)
        return sbom

    def ingest_image_sbom(
        self,
        raw: bytes,
        digest: str,
        platform: str | None = None,
        repository_ref_id: UUID | None = None,
    ) -> Image:
        """An image's SBOM, stored as `ingest_sbom` stores a manifest's, on the image's row.
        Image rows are append-only: the same digest again must name the same SBOM, platform and
        commit (`repository_ref_id` only from declared provenance, never inferred)."""
        contents = parse_sbom(raw)
        with self._uow as uow:
            sbom = uow.sboms.find_by_digest(contents.digest) or self._add_sbom(uow, raw, contents)
            wanted = Image(
                digest=digest,
                platform=platform,
                repository_ref_id=repository_ref_id,
                sbom_id=sbom.id,
            )
            image, created = uow.images.get_or_add_with_status(wanted)
            held = (image.sbom_id, image.platform, image.repository_ref_id)
            if held != (sbom.id, platform, repository_ref_id):
                raise ConflictError(
                    f"image {digest} already recorded with sbom {image.sbom_id}, platform "
                    f"{image.platform}, ref {image.repository_ref_id}; image rows are append-only"
                )
            uow.commit()
        if created:
            self._uow.after_commit(
                lambda: log.info(
                    "sbom %s for image %s: %d packages, %d components without a modeled package",
                    sbom.id,
                    image.id,
                    len(contents.entries),
                    contents.skipped,
                )
            )
        return image

    def _add_sbom(self, uow: TraustUnitOfWork, raw: bytes, contents: SbomContents) -> Sbom:
        stored = self._objects.put(
            ObjectKey.parse(f"sboms/{sha256_hex(raw)}.json.gz"), gzip.compress(raw, mtime=0)
        )
        artifact = record_artifact(
            uow, Artifact(digest=stored.sha256, kind=SBOM_ARTIFACT_KIND, uri=str(stored.key))
        )
        sbom = uow.sboms.get_or_add(Sbom(digest=contents.digest, artifact_id=artifact.id))
        assert sbom.id is not None
        packages = uow.packages.get_or_add_many(
            [Package(ecosystem=e.ecosystem, name=e.name) for e in contents.entries]
        )
        uow.dependencies.add_many(
            [
                Dependency(sbom_id=sbom.id, package_id=p.id, version=e.version, direct=e.direct)
                for e, p in zip(contents.entries, packages, strict=True)
                if p.id is not None
            ]
        )
        return sbom

    def record_manifest_sbom(
        self,
        repository_ref_id: UUID,
        *,
        run_order_id: UUID | None = None,
        worker: WorkerId | None = None,
        lease_generation: int | None = None,
    ) -> Sbom:
        """Reuse a document import or a current scan; refresh an old probe even at the same SHA."""
        ref, repository = self._inventory.resolve(repository_ref_id)
        guard = order_binding(
            self._ops,
            self._uow,
            run_order_id,
            ref.repository_id,
            worker,
            lease_generation,
            lock_at_commit=True,
        )
        if run_order_id is not None and self._require_portfolio()._uow is not self._uow:
            raise ConfigError("order-bound manifest scans need a shared inventory transaction")
        if ref.manifest_sbom_id is not None and (
            ref.manifest_sbom_assessment_id is None
            or self._probe_coverages([ref], requeue=True)[repository_ref_id].current_probe
        ):
            with guard, self._uow as uow:
                return uow.sboms.get(ref.manifest_sbom_id)
        if self._checkout is None:
            raise ConfigError("record_manifest_sbom needs a checkout provider (Context wires one)")
        self._require_sbom_tool()
        fetched = self._checkout.checkout(
            CheckoutRequest(repo=repository.url, ref=GitSha.parse(ref.sha), keep=MANIFESTS)
        ).data
        try:
            self._ingest_dependencies(repository_ref_id, fetched.path, guard, run_order_id)
        finally:
            self._checkout.release(fetched)
        # a scan that read the tree before the current one records but doesn't become current
        current = self._inventory.get_ref(repository_ref_id).manifest_sbom_id
        assert current is not None
        with self._uow as uow:
            return uow.sboms.get(current)

    def _require_sbom_tool(self) -> ToolProvider[bytes]:
        if self._sbom_tool is None:
            raise ConfigError("ingest_dependencies needs the SBOM tool (Context wires syft)")
        if not (ready := self._sbom_tool.check()).ready:
            raise ConfigError(f"{self._sbom_tool.name}: {ready.detail}")
        return self._sbom_tool

    def ingest_dependencies(self, repository_ref_id: UUID, checkout: Path) -> DependencyIngest:
        """The commit's manifest SBOM, read from its checkout by the SBOM tool (syft), recorded in
        one transaction with this scan's `manifest_sbom` assessment, its `manifest-coverage`
        record bound to both, and the commit's pointer to the scan: coverage is never read off
        another scan."""
        return self._ingest_dependencies(repository_ref_id, checkout, nullcontext(), None)

    def _ingest_dependencies(
        self,
        repository_ref_id: UUID,
        checkout: Path,
        guard: AbstractContextManager[object],
        run_order_id: UUID | None,
    ) -> DependencyIngest:
        sbom_tool = self._require_sbom_tool()
        portfolio = self._require_portfolio()
        unresolved = unresolved_manifests(checkout)
        # When the tool reads the tree, at the precision every store keeps (SQLite: milliseconds).
        now = self._clock.now()
        read_at = now.replace(microsecond=now.microsecond // 1000 * 1000)
        scanned = sbom_tool.acquire(ToolRequest(workspace=checkout))
        tool, version = scanned.acquisition.provider, scanned.acquisition.version
        if version is None:
            raise ServiceError(f"{tool} reported no version; its coverage can't be attributed")
        # syft's manifest scan emits no dependency edges for Go (go.mod), Rust
        # (Cargo.lock) or a requirements file's Python (verified: each tree's
        # dependencies graph is empty), so every such package would key indirect. The
        # manifests the archive keeps are the direct truth: go.mod requires (pinned),
        # Cargo.toml's [dependencies] crates and requirements files' packages (named,
        # matched at any version — the manifest states constraints, not pins).
        declared = {
            (Ecosystem.GO, module, version) for module, version in go_direct_requires(checkout)
        }
        declared |= {
            (Ecosystem.CARGO, crate, version) for crate, version in cargo_requires(checkout)
        }
        declared |= {
            (Ecosystem.PYPI, package_name(Ecosystem.PYPI, name), None)
            for name in requirements_names(checkout)
        }
        contents = parse_sbom(scanned.data, frozenset(declared))
        # syft follows a go.mod replace, so a module replaced by other code reads absent from
        # its scan: the declared pin is held — the declared identity never reads absent
        contents = _hold_replaced(contents, go_replaced_pins(checkout))
        with guard, self._uow as uow:
            sbom = uow.sboms.find_by_digest(contents.digest) or self._add_sbom(
                uow, scanned.data, contents
            )
            # One scan of a commit is made current at a time, and an older scan finishing late
            # never displaces a newer one: scans are ordered by when the tool read the tree.
            ref = self._inventory.lock_ref(repository_ref_id)
            assert ref.id is not None and sbom.id is not None
            current = (
                self._log.list_by_ids([ref.manifest_sbom_assessment_id])
                if ref.manifest_sbom_assessment_id
                else []
            )
            scan = self._log.open(
                Assessment(
                    repository_ref_id=ref.id,
                    run_order_id=run_order_id,
                    kind=AssessmentKind.MANIFEST_SBOM,
                    status=ASSESSMENT_COMPLETED,
                    assessor=_MANIFEST_PROBE,
                    assessor_version=_MANIFEST_PROBE_VERSION,
                    occurred_at=read_at,
                )
            )
            assert scan.id is not None
            coverage = ManifestCoverageArtifact.from_document(
                {
                    "artifact": "manifest-coverage",
                    "tool": {"name": tool, "version": version},
                    "sbom_id": str(sbom.id),
                    "assessment_id": str(scan.id),
                    "unresolved": _coverage(unresolved),
                }
            )
            self._attach_document(uow, scan, coverage)
            if all(c.occurred_at <= read_at for c in current):
                portfolio.record_manifest_sbom(repository_ref_id, sbom.id, scan.id)
            uow.commit()
        return DependencyIngest(
            repository_ref_id=repository_ref_id,
            sbom=sbom,
            tool=tool,
            tool_version=version,
            unresolved=unresolved,
        )

    def unresolved_manifests(
        self, repository_ref_id: UUID
    ) -> tuple[UnresolvedManifest, ...] | None:
        """All measured gaps on the current scan, or None if coverage is incomplete."""
        ref = self._inventory.get_ref(repository_ref_id)
        return self.manifest_coverage([ref])[repository_ref_id]

    def _manifest_coverage(self, ref: RepositoryRef) -> ManifestScanCoverage:
        assert ref.id is not None
        return self._probe_coverages([ref])[ref.id]

    def manifest_coverage(
        self, refs: Collection[RepositoryRef]
    ) -> dict[UUID, tuple[UnresolvedManifest, ...] | None]:
        """Scan-bound coverage for the same ref snapshots used to read package rows: the
        gaps of a current scan, else None. An older scan's gaps stay unknown here on purpose:
        a flat gap list can't say which ecosystems its rules never checked, and listing the
        rest would read those as clean. Per-ecosystem readers use `manifest_scan_coverage`."""
        return {
            ref_id: scan.gaps if scan.current_probe else None
            for ref_id, scan in self._probe_coverages(refs).items()
        }

    def manifest_scan_coverage(
        self, refs: Collection[RepositoryRef]
    ) -> dict[UUID, ManifestScanCoverage]:
        """Scan-bound gaps and probe currency, including legacy non-Docker coverage."""
        return self._probe_coverages(refs)

    def manifest_scan_due(self, refs: Collection[RepositoryRef]) -> set[UUID]:
        """The refs a manifest scan would improve: no SBOM yet, or one an older probe recorded
        (its coverage misses a rule since added). An SBOM given as a document is never replaced
        by a scan, so it is never due."""
        scanned = [r for r in refs if r.manifest_sbom_id and r.manifest_sbom_assessment_id]
        coverage = self._probe_coverages(scanned) if scanned else {}
        return {
            r.id
            for r in refs
            if r.id is not None
            and (
                r.manifest_sbom_id is None
                or (r.manifest_sbom_assessment_id is not None and not coverage[r.id].current_probe)
            )
        }

    def _probe_coverages(
        self, refs: Collection[RepositoryRef], *, requeue: bool = False
    ) -> dict[UUID, ManifestScanCoverage]:
        scan_ids = {
            ref.manifest_sbom_assessment_id for ref in refs if ref.manifest_sbom_assessment_id
        }
        scans = self._log.list_by_ids(scan_ids) if scan_ids else []
        scans_by_id = {scan.id: scan for scan in scans}
        held: defaultdict[UUID | None, list[tuple[Assessment, Artifact]]] = defaultdict(list)
        for scan, artifact in self._log.documents(scans, [ManifestCoverageArtifact.schema]):
            held[scan.id].append((scan, artifact))
        coverage: dict[UUID, ManifestScanCoverage] = {}
        for ref in refs:
            assert ref.id is not None
            scan_id = ref.manifest_sbom_assessment_id
            if scan_id is None:
                coverage[ref.id] = ManifestScanCoverage(None, False)
                continue
            documents = held[scan_id]
            if requeue and len(documents) != 1:
                scan = scans_by_id.get(scan_id)
                if (
                    scan is not None
                    and scan.repository_ref_id == ref.id
                    and scan.kind == AssessmentKind.MANIFEST_SBOM
                    and scan.status == ASSESSMENT_COMPLETED
                ):
                    # Only repair missing/duplicate documents of this ref's completed scan.
                    # Validate every duplicate first: a bad binding or corrupt artifact is
                    # unrelated corruption, not permission to silently replace the pointer.
                    for held_scan, artifact in documents:
                        self._scan_coverage(ref, held_scan, artifact)
                    log.warning(
                        "requeueing manifest scan %s of ref %s with %s coverage documents",
                        scan_id,
                        ref.id,
                        len(documents),
                    )
                    coverage[ref.id] = ManifestScanCoverage(None, False)
                    continue
            if not documents:
                raise IntegrityError(f"manifest scan {scan_id} of ref {ref.id} holds no coverage")
            if len(documents) != 1:
                raise IntegrityError(
                    f"manifest scan {scan_id} of ref {ref.id} has duplicate coverage"
                )
            [(scan, artifact)] = documents
            coverage[ref.id] = self._scan_coverage(ref, scan, artifact)
        return coverage

    def _scan_coverage(
        self, ref: RepositoryRef, scan: Assessment, artifact: Artifact
    ) -> ManifestScanCoverage:
        doc = json.loads(
            ManifestCoverageArtifact.parse(stored_bytes(self._objects, artifact)).payload
        )
        bound = (doc["sbom_id"], doc["assessment_id"])
        if (
            scan.repository_ref_id != ref.id
            or scan.kind != AssessmentKind.MANIFEST_SBOM
            or scan.status != ASSESSMENT_COMPLETED
            or bound != (str(ref.manifest_sbom_id), str(scan.id))
        ):
            raise IntegrityError(
                f"manifest coverage on ref {ref.id} is bound to sbom {bound[0]} and scan "
                f"{bound[1]} of ref {scan.repository_ref_id}, not its current "
                f"{ref.manifest_sbom_id} and {scan.id}"
            )
        gaps = tuple(
            UnresolvedManifest.model_validate({"ecosystem": ecosystem, "path": path, "reason": why})
            for ecosystem, paths in doc["unresolved"].items()
            for path, why in paths.items()
        )
        identity = scan.assessor, scan.assessor_version
        if identity == (_MANIFEST_PROBE, _MANIFEST_PROBE_VERSION):
            return ManifestScanCoverage(gaps, True)
        if scan.assessor == _MANIFEST_PROBE and scan.assessor_version in _PROBE_UNCOVERED:
            return ManifestScanCoverage(gaps, False, _PROBE_UNCOVERED[scan.assessor_version])
        legacy = identity == (doc["tool"]["name"], doc["tool"]["version"])
        return ManifestScanCoverage(gaps if legacy else None, False, _LEGACY_UNCOVERED)

    def resolve_symbols(self, advisory_id: UUID) -> SymbolResolution:
        """The functions the advisory's fix touched: what its source publishes (Go's OSV
        imports), else the changed declarations of the fix commits on it and its aliases."""
        advisory = self.get_advisory(advisory_id)
        record = self.find_advisory(AdvisoryIdentifier(advisory.identifier))
        if record is None:
            raise NotFoundError(f"advisory {advisory.identifier}: unknown to its source")
        return _published(record) or self._mined(record)

    def _mined(self, record: AdvisoryRecord) -> SymbolResolution:
        assert self._advisories is not None
        records, unreadable = [record], 0
        for name in dict.fromkeys((*record.aliases, *record.upstream)):
            try:
                alias = self._advisories.record(name).data
            except ServiceError:
                unreadable += 1
                continue
            records += [alias] if alias else []
        commits, pulls = fix_commits(url for r in records for url in r.references)
        if not commits:
            if unreadable:
                note = f"{unreadable} alias record(s) unreadable; the fix may be on one of them"
                return SymbolResolution(status=SymbolStatus.DEGRADED, note=note)
            note = f"{len(pulls)} pull request reference(s), not followed" if pulls else None
            return SymbolResolution(status=SymbolStatus.NO_FIX_COMMIT, note=note)
        sources = self._require_sources()
        found: dict[str, VulnerableSymbol] = {}
        unread: list[str] = []
        for commit in commits[:MAX_FIX_COMMITS]:
            try:
                repo = HttpsRepoUrl.parse(f"https://{commit.host}/{commit.repo}", self._hosts)
                files = sources.commit(repo, commit.sha).data.files
            except (ValidationError, SourceError):
                unread.append(commit.url)
                continue
            for symbol in changed_functions(commit.url, [(f.filename, f.patch) for f in files]):
                known = found.get(symbol.symbol)
                if known is None or symbol.confidence == SymbolConfidence.HIGH:
                    found[symbol.symbol] = symbol
        symbols = tuple(sorted(found.values(), key=lambda s: s.symbol))
        return SymbolResolution(
            status=SymbolStatus.RESOLVED
            if symbols
            else SymbolStatus.DEGRADED
            if unread
            else SymbolStatus.NO_SYMBOLS_IN_DIFF,
            symbols=symbols,
            fix_commits=tuple(c.url for c in commits[:MAX_FIX_COMMITS]),
            note=f"unreadable: {', '.join(unread)}"
            if unread
            else None
            if symbols
            else "no changed function: likely a data fix (deny-list, table, version bump)",
        )

    def _require_sources(self) -> SourceProvider:
        if self._sources is None:
            raise ConfigError("fix-commit symbols need a source provider (Context wires the forge)")
        return self._sources

    def prepare(
        self,
        advisory_id: UUID,
        repository_ref_id: UUID,
        checkout: Path | None = None,
        judged: Sequence[str] = (),
    ) -> tuple[ImpactInput, ...]:
        """One commit against one advisory, one input per package and installed version the
        commit holds (each with its own range and fix; every package when it holds none): the
        advisory as its source states it now, what the commit's manifest and the images built
        from it hold, and the evidence that gives. Given the commit's checkout, the analysis tiers
        for each package's ecosystem run too, unless its SBOMs already rule it out. All share one
        preparation scope: the complete set prepared from this snapshot. A commit with no manifest
        SBOM raises: unknown is never read as not imported."""
        prepared_at = self._clock.now()
        advisory = self.get_advisory(advisory_id)
        record = self.find_advisory(AdvisoryIdentifier(advisory.identifier))
        if record is None or not record.affected:
            raise NotFoundError(f"advisory {advisory.identifier}: its source names no package")
        with self._uow as uow:
            ref = self._inventory.get_ref(repository_ref_id)
            if ref.manifest_sbom_id is None:
                raise NoManifestSbomError(repository_ref_id)
            images = uow.images.list_built_from(repository_ref_id)
            kept = [(p, uow.packages.find(p.ecosystem, p.name)) for p in record.affected]
        candidates = [
            (
                package,
                [
                    AffectedDependency(
                        repository_ref_id=ref_id,
                        image_id=image_id,
                        dependency=dependency,
                        vulnerable=dependency.package_id == found.id,
                    )
                    for dependency, ref_id, image_id in self._reach({found.id})
                    if ref_id == repository_ref_id
                ]
                if found is not None and found.id is not None
                else [],
            )
            for package, found in kept
        ]
        coverage = self._manifest_coverage(ref)
        with self._uow as uow:
            current = self._inventory.get_ref(repository_ref_id)
            current_images = uow.images.list_built_from(repository_ref_id)
        if (
            current.manifest_sbom_id != ref.manifest_sbom_id
            or current.manifest_sbom_assessment_id != ref.manifest_sbom_assessment_id
            or {i.id for i in current_images} != {i.id for i in images}
        ):
            # the walks above read one package each; a scan landing between them mixes snapshots
            raise ConflictError(
                f"ref {repository_ref_id}: its SBOMs changed while it was prepared; prepare again"
            )
        gaps = {p.ecosystem: coverage.for_ecosystem(p.ecosystem) for p, _ in candidates}
        held = [
            (package, rows) for package, rows in candidates if rows or gaps[package.ecosystem] != ()
        ]
        prepared = []
        for package, rows in held if any(rows for _, rows in held) else candidates:
            manifest = {r.dependency.version for r in rows if r.vulnerable and r.image_id is None}
            versions = sorted(manifest or {r.dependency.version for r in rows if r.vulnerable})
            for version in versions or [None]:
                selected = [
                    r
                    for r in rows
                    if not r.vulnerable
                    or (bool(manifest) and r.image_id is not None)
                    or r.dependency.version == version
                ]
                prepared.append(
                    self._prepare(
                        record,
                        package,
                        repository_ref_id,
                        selected,
                        checkout,
                        judged,
                        prepared_at,
                        gaps[package.ecosystem],
                        ref.sha,
                    )
                )
        members = tuple(item.scope_member for item in prepared)
        snapshot = {
            "prepared_at": prepared_at.isoformat(),
            "advisory": record.model_dump(mode="json", exclude={"advisory_id"}),
            "manifest_sbom_id": str(ref.manifest_sbom_id),
            "manifest_sbom_assessment_id": str(ref.manifest_sbom_assessment_id),
            "images": sorted((str(image.id), str(image.sbom_id)) for image in images),
            "members": [member.model_dump(mode="json") for member in members],
        }
        scope = ImpactPreparationScope(
            digest=sha256_hex(json.dumps(snapshot, sort_keys=True).encode()), members=members
        )
        return tuple(item.model_copy(update={"preparation_scope": scope}) for item in prepared)

    def _prepare(
        self,
        record: AdvisoryRecord,
        package: AffectedPackage,
        repository_ref_id: UUID,
        rows: list[AffectedDependency],
        checkout: Path | None,
        judged: Sequence[str],
        prepared_at: datetime,
        gaps: tuple[UnresolvedManifest, ...] | None,
        sha: str | None = None,
    ) -> ImpactInput:
        portfolio = self._require_portfolio()
        with self._uow as uow:
            subject = self._inventory.subject(repository_ref_id)
            scanned = any(i.sbom_id for i in uow.images.list_built_from(repository_ref_id))
        named = {r.dependency.package_id: package for r in rows if r.vulnerable}
        unread = [m.path for m in gaps or ()] if not rows else []
        listed = any(r.image_id is None for r in rows)
        in_manifest = [r.dependency for r in rows if r.vulnerable and r.image_id is None]
        in_images = [r.dependency for r in rows if r.vulnerable and r.image_id is not None]
        in_range, shipped = _in_range(in_manifest, named), _in_range(in_images, named)
        pinned = in_manifest and package.ecosystem in _MANIFEST_TIER
        evidence = ImpactEvidence(
            l1_depends_on=True if listed else None if rows or unread or gaps is None else False,
            l1_version_in_range=in_range,
            manifest_version=in_manifest[0].version if in_manifest else None,
            manifest_scan=None
            if not pinned or in_range is None
            # an undecided range is unobserved, not in range — the tier never asserts
            # a pin it could not check (classification reads IN_RANGE as likely_affected)
            else ImpactManifestScan.MODULE_PINNED_OUT_OF_RANGE
            if in_range is False
            else ImpactManifestScan.MODULE_PINNED_IN_RANGE,
            sbom_scan=None
            if not scanned
            else ImpactSbomScan.MODULE_NOT_IN_SBOM
            if not in_images
            else ImpactSbomScan.SHIPPED_OUT_OF_RANGE
            if shipped is False
            else ImpactSbomScan.SHIPPED_IN_RANGE,
            sbom_shipped_version=in_images[0].version if in_images else None,
            notes="; ".join(
                n
                for n in (
                    REACHED_THROUGH if listed and not in_manifest else None,
                    SURFACE.format(package.ecosystem) if package.ecosystem in _SURFACES else None,
                    UNRESOLVED.format(", ".join(unread)) if unread else None,
                    UNKNOWN_COVERAGE if not rows and gaps is None else None,
                )
                if n
            )
            or None,
        )
        tiers = [ImpactTier.L1]
        tiers += [ImpactTier.SBOM_CROSS_CHECK] if scanned else []
        tiers += [ImpactTier.MANIFEST_SCAN] if pinned else []
        undecided = (ImpactClassification.INCONCLUSIVE, ImpactClassification.LIKELY_AFFECTED)
        symbols = _with_judged(None, judged)
        if checkout is not None and evidence.classification(package.ecosystem) in undecided:
            # This package's symbols only; govulncheck carries its own: Go never mines commits.
            # Fix commits are the advisory's, so they speak for a package only when it is the
            # advisory's one package.
            scoped = record.model_copy(update={"affected": (package,)})
            found = _published(scoped) or (
                None
                if package.ecosystem == Ecosystem.GO
                else self._mined(record)
                if len(record.affected) == 1
                else SymbolResolution(status=SymbolStatus.DEGRADED, note=SHARED_FIX)
            )
            symbols = _with_judged(found, judged)
            installed = in_manifest or in_images
            query = ImpactQuery(
                advisory=scoped,
                package=package,
                version=Version(installed[0].version) if installed else None,
                symbols=tuple(s.symbol for s in symbols.symbols) if symbols else (),
            )
            evidence, ran = self._analyze(query, checkout, evidence, sha)
            tiers += ran
        return ImpactInput(
            subject=subject,
            findings=FindingContext(),
            prepared_at=prepared_at,
            advisory=record,
            package=package,
            dependencies=tuple(rows),
            evidence=evidence,
            products=tuple(p.slug for p in portfolio.list_products_shipping(repository_ref_id)),
            tiers=tuple(tiers),
            symbols=symbols,
        )

    def _analyze(
        self,
        query: ImpactQuery,
        checkout: Path,
        evidence: ImpactEvidence,
        sha: str | None = None,
    ) -> tuple[ImpactEvidence, list[ImpactTier]]:
        """The pipeline runs its cheapest ready steps for the ecosystem and reports what they
        observed; one that can't run says so in the notes, never as a finding of nothing."""
        outcome = analyze(AnalysisRequest(query, checkout, sha), self._analyzers)
        observed = outcome.evidence.model_dump(exclude_none=True, exclude={"notes"})
        merged = evidence.model_copy(update=observed)
        levels = list(outcome.levels)
        # Evidence carried in (the L1 read's manifest fields) floors the grade.
        if merged.manifest_scan or merged.source_import_scan == (
            ImpactSourceImportScan.IMPORTS_FOUND
        ):
            levels.append(DependencyEvidenceLevel.MANIFEST)
        level = max(
            levels or [DependencyEvidenceLevel.NONE],
            key=evidence_rank,
        )
        joined = "; ".join(n for n in (evidence.notes, *outcome.notes) if n) or None
        return merged.model_copy(update={"evidence_level": level, "notes": joined}), list(
            outcome.tiers
        )

    def record(
        self,
        repository_ref_id: UUID,
        doc: ImpactAnalysisArtifact,
        provenance: Provenance,
        *,
        run_order_id: UUID | None = None,
        worker: WorkerId | None = None,
        lease_generation: int | None = None,
    ) -> ImpactAnalysis:
        """One commit's impact analysis as an `impact` assessment with its document; an
        `affected` commit also gets its dependency finding, owned and on the SLA clock from now.
        Recording the same document again changes nothing. An order-bound record (a worker's
        `impact_evidence` lease) is refused once the lease is lost, like a manifest scan."""
        doc = ImpactAnalysisArtifact.parse(doc.payload)
        if len(doc.repos) != 1:
            raise ValidationError(f"impact analysis covers {len(doc.repos)} commits, not one")
        [entry] = doc.repos
        classification = ImpactClassification(entry.classification)
        ecosystem = getattr(doc.metadata, "ecosystem", None)
        raw_scope = getattr(doc.metadata, "preparation_scope", None)
        if raw_scope is not None:
            if ecosystem is None:
                raise ValidationError("scoped impact analysis requires an ecosystem")
            scope = ImpactPreparationScope.model_validate(raw_scope, from_attributes=True)
            member = ImpactScopeMember(
                ecosystem=Ecosystem(ecosystem),
                module=doc.metadata.module,
                version=Version(entry.version) if entry.version is not None else None,
            )
            if member not in scope.members:
                raise ValidationError(f"impact analysis {member}: not in its preparation scope")
        stated = ImpactEvidence.model_validate(entry.evidence, from_attributes=True)
        eco = Ecosystem(ecosystem) if ecosystem else Ecosystem.GO
        expected = stated.classification(eco)
        if classification != expected:
            raise ValidationError(
                f"impact analysis of {entry.repo}: classification {classification} "
                f"contradicts evidence ({expected})"
            )
        record = self.find_advisory(AdvisoryIdentifier(doc.metadata.cve))
        if record is None or record.advisory_id is None:
            raise NotFoundError(f"advisory {doc.metadata.cve}: unknown to its source")
        ref, repository = self._inventory.resolve(repository_ref_id)
        guard = order_binding(
            self._ops,
            self._uow,
            run_order_id,
            ref.repository_id,
            worker,
            lease_generation,
            lock_at_commit=True,
        )
        if run_order_id is not None and self._intake._uow is not self._uow:
            raise ConfigError("order-bound impact records need a shared findings transaction")
        with guard, self._uow as uow:
            if entry.repo != repo_label(repository.url):
                raise ValidationError(f"impact analysis of {entry.repo}, not {repository.url}")
            analysis, created = self._record_impact_member(
                uow, ref, repository, doc, record, provenance.occurred_at
            )
            uow.commit()
        if created:
            self._uow.after_commit(
                lambda: log.info(
                    "impact of advisory %s on ref %s: %s",
                    analysis.advisory_id,
                    repository_ref_id,
                    analysis.classification,
                )
            )
        return analysis

    def record_scope(
        self,
        repository_ref_id: UUID,
        prepared: Sequence[ImpactInput],
        docs: Sequence[ImpactAnalysisArtifact],
        *,
        run_order_id: UUID | None = None,
        worker: WorkerId | None = None,
        lease_generation: int | None = None,
    ) -> list[ImpactAnalysis]:
        """One preparation scope's documents as `impact` assessments in one transaction:
        every declared member, once, stamped with the scope's preparation time — a run's
        identity, shared by its rows. A scope lands whole or not at all, so a fleet read
        never parses a document to know a run or its coverage; a restatement changes nothing.
        Order-bound like `record`, refused once the lease is lost."""
        if len(prepared) != len(docs):
            raise ValidationError(
                f"a scope records its members: {len(prepared)} prepared, {len(docs)} documents"
            )
        if not prepared:
            return []
        items = [
            (item, ImpactAnalysisArtifact.parse(doc.payload))
            for item, doc in zip(prepared, docs, strict=True)
        ]
        prepared_at = items[0][0].prepared_at
        raw_scope = getattr(items[0][1].metadata, "preparation_scope", None)
        if raw_scope is None:
            raise ValidationError("impact analyses record their preparation scope")
        scope = ImpactPreparationScope.model_validate(raw_scope, from_attributes=True)
        if any(item.prepared_at != prepared_at for item, _ in items):
            raise ValidationError("a scope records one preparation: members disagree on its time")
        members = [item.scope_member for item, _ in items]
        if len(set(members)) != len(members):
            raise ValidationError("a scope records each member once")
        if set(members) != set(scope.members):
            raise ValidationError("a scope records whole: every declared member, once")
        identifiers = {doc.metadata.cve for _, doc in items}
        if len(identifiers) != 1:
            raise ValidationError(f"a scope records one advisory, not {sorted(identifiers)}")
        for _, doc in items:
            [entry] = doc.repos
            stated = ImpactEvidence.model_validate(entry.evidence, from_attributes=True)
            eco = Ecosystem(doc.metadata.ecosystem) if doc.metadata.ecosystem else Ecosystem.GO
            expected = stated.classification(eco)
            classification = ImpactClassification(entry.classification)
            if classification != expected:
                raise ValidationError(
                    f"impact analysis of {entry.repo}: classification {classification} "
                    f"contradicts evidence ({expected})"
                )
        [identifier] = identifiers
        record = self.find_advisory(AdvisoryIdentifier(identifier))
        if record is None or record.advisory_id is None:
            raise NotFoundError(f"advisory {identifier}: unknown to its source")
        ref, repository = self._inventory.resolve(repository_ref_id)
        guard = order_binding(
            self._ops,
            self._uow,
            run_order_id,
            ref.repository_id,
            worker,
            lease_generation,
            lock_at_commit=True,
        )
        if run_order_id is not None and self._intake._uow is not self._uow:
            raise ConfigError("order-bound impact records need a shared findings transaction")
        analyses: list[ImpactAnalysis] = []
        with guard, self._uow as uow:
            for _, doc in items:
                if doc.repos[0].repo != repo_label(repository.url):
                    raise ValidationError(
                        f"impact analysis of {doc.repos[0].repo}, not {repository.url}"
                    )
                analyses.append(
                    self._record_impact_member(uow, ref, repository, doc, record, prepared_at)[0]
                )
            uow.commit()
        return analyses

    def _record_impact_member(
        self,
        uow: TraustUnitOfWork,
        ref: RepositoryRef,
        repository: Repository,
        doc: ImpactAnalysisArtifact,
        record: AdvisoryRecord,
        occurred_at: datetime,
    ) -> tuple[ImpactAnalysis, bool]:
        """One member's document as its `impact` assessment, inside the caller's
        transaction: the positive tiers also get their dependency finding, and the same
        bytes again are the member already recorded. `occurred_at` is the run's stamp —
        a scope's preparation time, never the moment each member happened to be saved."""
        entry = doc.repos[0]
        classification = ImpactClassification(entry.classification)
        stated = ImpactEvidence.model_validate(entry.evidence, from_attributes=True)
        eco = Ecosystem(doc.metadata.ecosystem) if doc.metadata.ecosystem else Ecosystem.GO
        canonical = uow.advisories.get(record.advisory_id)
        assert canonical.id is not None
        assessment, artifact, created = self._record_document(
            uow,
            ref,
            doc,
            AssessmentKind.IMPACT,
            IMPACT_ASSESSOR,
            str(doc.metadata.harness_version),
            occurred_at,
            _impact_status(eco, stated, classification),
            advisory_id=record.advisory_id,
        )
        assert assessment.id is not None and artifact.id is not None
        finding_id = None
        if classification in _POSITIVE_TIERS:
            candidate = _exposure_candidate(repository.id, doc, record, canonical)
            candidate = candidate.model_copy(
                update={
                    # a verdict resting on the manifest tier names the advisory
                    # probably: the finding carries the exposure either way, so the
                    # summary counts it from findings, never from a doc parse
                    "advisory_match": AdvisoryMatch.CONFIRMED
                    if classification == ImpactClassification.AFFECTED
                    else AdvisoryMatch.PROBABLE
                }
            )
            finding_id = self._intake.accept(assessment.id, [candidate]).findings[candidate.label]
        return (
            ImpactAnalysis(
                assessment_id=assessment.id,
                artifact_id=artifact.id,
                repository_ref_id=ref.id,
                advisory_id=canonical.id,
                classification=classification,
                finding_id=finding_id,
            ),
            created,
        )

    def _record_document(
        self,
        uow: TraustUnitOfWork,
        ref: RepositoryRef,
        doc: ArtifactDocument,
        kind: AssessmentKind,
        assessor: str,
        assessor_version: str,
        occurred_at: datetime,
        status: str = ASSESSMENT_COMPLETED,
        *,
        advisory_id: UUID | None = None,
    ) -> tuple[Assessment, Artifact, bool]:
        """`doc` as the artifact of a `kind` assessment on the commit; the same bytes again are
        the assessment already recorded."""
        assert ref.id is not None
        digest = sha256_hex(doc.payload)
        if recorded := self._log.find_recorded([ref.id], kind, doc.schema, digest):
            assessment, artifact = recorded[0]
            return assessment, artifact, False
        assessment = self._log.open(
            Assessment(
                repository_ref_id=ref.id,
                kind=kind,
                status=status,
                assessor=assessor,
                assessor_version=assessor_version,
                occurred_at=occurred_at,
                advisory_id=advisory_id,
            )
        )
        return assessment, self._attach_document(uow, assessment, doc), True

    def _attach_document(
        self, uow: TraustUnitOfWork, assessment: Assessment, doc: ArtifactDocument
    ) -> Artifact:
        stored = self._objects.put(
            ObjectKey.parse(f"artifacts/{doc.schema}/{sha256_hex(doc.payload)}.json"), doc.payload
        )
        return record_artifact(
            uow,
            Artifact(
                assessment_id=assessment.id,
                digest=stored.sha256,
                kind=doc.schema,
                uri=str(stored.key),
            ),
        )

    def packages_affected(self, advisory_id: UUID) -> list[AdvisoryPackage]:
        with self._uow as uow:
            return uow.advisory_packages.list_for_advisory(advisory_id)

    def sweep(
        self,
        min_severity: ScannerSeverity = ScannerSeverity.CRITICAL,
        scan_cap: int = DEEP_SCAN_CAP,
        ecosystems: Collection[Ecosystem] = (),
    ) -> AdvisorySweep:
        """Which known advisories touch the recorded SBOMs at all: every package version they
        hold, asked of the advisory source, each advisory kept with its packages. Unanswered
        versions make the sweep degraded, never clean; nothing answered makes it failed."""
        lookup = self._require_lookup()
        if not (ready := lookup.check()).ready:
            return AdvisorySweep(status=SweepStatus.FAILED, package_versions=0, detail=ready.detail)
        covered = set(ecosystems or lookup.ecosystems) & lookup.ecosystems
        with self._uow as uow:
            versions = uow.dependencies.list_versions()
            packages = {p.id: p for p in uow.packages.list_by_ids({pid for pid, _ in versions})}
        held = [PackageVersion(package=packages[pid], version=Version(v)) for pid, v in versions]
        queries = [q for q in held if q.package.ecosystem in covered]
        skipped = len(held) - len(queries)
        if skipped:
            log.info("sweep: %d package versions in ecosystems not swept", skipped)
        if not queries:
            return AdvisorySweep(
                status=SweepStatus.FAILED,
                package_versions=0,
                skipped=skipped,
                detail="no recorded SBOM holds a package the advisory source covers",
            )
        hits = lookup.affecting(queries).data
        unanswered = tuple(
            str(q) for q, found in zip(queries, hits.ids, strict=True) if found is None
        )
        if len(unanswered) == len(queries):
            return AdvisorySweep(
                status=SweepStatus.FAILED,
                package_versions=len(queries),
                skipped=skipped,
                unanswered=unanswered,
                issues=hits.issues,
                detail="the advisory source answered no package version",
            )
        hit: dict[str, set[PackageVersion]] = defaultdict(set)
        for query, found in zip(queries, hits.ids, strict=True):
            for raw in found or ():
                hit[raw].add(query)
        records, missing, rejected = self._sweep_records(lookup, sorted(hit))
        best: dict[UUID, tuple[AdvisoryRecord, set[PackageVersion]]] = {}
        for record in records:
            assert record.advisory_id is not None
            names = (record.identifier, *record.aliases)
            # A fetched advisory can name aliases the package query never returned as hits.
            touched = set().union(*(hit[name] for name in names if name in hit))
            kept = best.get(record.advisory_id)
            if kept is None:
                best[record.advisory_id] = (record, touched)
            else:
                top = max(kept[0], record, key=lambda r: SEVERITY_RANK[r.severity])
                best[record.advisory_id] = (top, kept[1] | touched)
        rows = [
            self._swept(record, touched, scan_cap)
            for record, touched in best.values()
            if SEVERITY_RANK[record.severity] >= SEVERITY_RANK[min_severity]
        ]
        rows.sort(key=lambda r: (not r.malicious, -SEVERITY_RANK[r.severity], -r.commits))
        degraded = unanswered or missing
        return AdvisorySweep(
            status=SweepStatus.DEGRADED if degraded else SweepStatus.COMPLETE,
            package_versions=len(queries),
            skipped=skipped,
            unanswered=unanswered,
            issues=hits.issues,
            details_missing=missing,
            rejected=tuple(rejected),
            advisories=tuple(rows),
        )

    def package_advisories(
        self, ecosystem: Ecosystem, name: str, version: Version
    ) -> PackageAdvisories:
        """The advisories affecting one package version, from the advisory source (OSV by
        package and version); an unanswered query raises, never reads as no advisories."""
        lookup = self._require_lookup()
        if ecosystem not in lookup.ecosystems:
            raise ValidationError(f"{lookup.name} can't answer {ecosystem} packages by name")
        query = PackageVersion(
            package=Package(ecosystem=ecosystem, name=package_name(ecosystem, name)),
            version=version,
        )
        hits = lookup.affecting([query]).data
        if (found := hits.ids[0]) is None:
            raise ServiceError(f"{lookup.name} did not answer {query}: {hits.issues}")
        records, missing, rejected = self._sweep_records(lookup, sorted(set(found)))
        return PackageAdvisories(
            package=str(query),
            advisories=tuple(records),
            rejected=tuple(rejected),
            details_missing=missing,
        )

    def _sweep_records(
        self, lookup: AdvisoryLookup, ids: Sequence[str]
    ) -> tuple[list[AdvisoryRecord], int, list[str]]:
        records, missing, rejected = [], 0, []
        for raw in ids:
            try:
                identifier = parse_advisory_identifier(raw)
            except ValidationError:
                rejected.append(raw)
                continue
            try:
                record = lookup.record(identifier).data
            except (ServiceError, ValidationError) as e:
                log.warning("advisory %s not fetched error_type=%s", identifier, type(e).__name__)
                record = None
            if record is None:
                missing += 1
                continue
            with self._uow as uow:
                advisory = self._keep_advisory(uow, record)
                uow.commit()
            records.append(record.model_copy(update={"advisory_id": advisory.id}))
        expanded = []
        for record in records:
            try:
                combined = record if record.withdrawn else self._with_alias_packages(record)
            except (ServiceError, ValidationError) as e:
                log.warning(
                    "advisory %s aliases not fetched error_type=%s",
                    record.identifier,
                    type(e).__name__,
                )
                missing += 1
                continue
            with self._uow as uow:
                advisory = self._keep_advisory(uow, combined)
                uow.commit()
            expanded.append(combined.model_copy(update={"advisory_id": advisory.id}))
        return expanded, missing, rejected

    def _swept(
        self, record: AdvisoryRecord, held: set[PackageVersion], scan_cap: int
    ) -> SweptAdvisory:
        assert record.advisory_id is not None
        versions = {(q.package.id, q.version) for q in held}
        commits = {  # the commits pinning a version the source named: what a deep scan clones
            a.repository_ref_id
            for a in self.affected(record.advisory_id)
            if a.repository_ref_id is not None
            and (a.dependency.package_id, a.dependency.version) in versions
        }
        return SweptAdvisory(
            advisory_id=record.advisory_id,
            identifier=record.identifier,
            display_id=record.display_id,
            malicious=record.malicious,
            severity=record.severity,
            summary=record.summary,
            fix_available=_fix_stated(record, held),
            packages=tuple(sorted({f"{q.package.ecosystem}/{q.package.name}" for q in held})),
            commits=len(commits),
            scan=len(commits) <= scan_cap,
        )

    def _require_lookup(self) -> AdvisoryLookup:
        if self._advisories is None:
            raise ConfigError("advisory reads need an advisory lookup (the feeds registry's osv)")
        return self._advisories

    def reconcile_provenance(self, finding_id: UUID) -> ProvenanceCheck:
        """Which published CVE the finding became (rh-cve feed): its repository's component,
        published after the finding's first report, a like title. A finding naming no advisory
        gets the best match; one naming an advisory no match is comes back a conflict."""
        findings = self._require_findings()
        reported = findings.occurrences(finding_ids=[finding_id])
        if not reported:
            raise NotFoundError(f"finding {finding_id}: never reported, so no first report")
        view = findings.get(finding_id)
        runs = self._log.list_by_ids({o.assessment_id for o in reported})
        first = min(a.occurred_at for a in runs).astimezone(UTC).date()
        url = self._inventory.get_repository(view.finding.repository_id).url
        component = url.rstrip("/").rsplit("/", 1)[-1].lower()
        matches = sorted(
            (
                found
                for cve in rh_cve_records(self._required_payload(RH_CVE))
                if (found := _provenance(cve, component, first, view.finding.title, view.cwes))
            ),
            key=lambda m: (m.match != AdvisoryMatch.CONFIRMED, -m.score, m.identifier),
        )
        named = [a.identifier for a in self.advisories_for(finding_id)]
        check = ProvenanceCheck(
            finding_id=finding_id,
            recorded=AdvisoryIdentifier(named[0]) if named else None,
            matches=tuple(matches),
        )
        if not matches:
            return check
        if named:
            conflict = not set(named) & {m.identifier for m in matches}
            if conflict:
                log.warning("finding %s names an unmatched advisory identifier", finding_id)
            return check.model_copy(update={"conflict": conflict})
        best = matches[0]
        with self._uow as uow:
            advisory = uow.advisories.find_by_identifier(best.identifier) or uow.advisories.add(
                Advisory(
                    identifier=best.identifier,
                    published_at=datetime.combine(best.published, time(), UTC),
                )
            )
            assert advisory.id is not None
            self._findings.link_advisory(finding_id, advisory.id, best.match)
            uow.commit()
        self._uow.after_commit(
            lambda: log.info(
                "finding %s linked to advisory %s (%s)", finding_id, advisory.id, best.match
            )
        )
        return check.model_copy(update={"recorded": best.identifier, "linked": True})

    def get_advisory(self, advisory_id: UUID) -> Advisory:
        with self._uow as uow:
            return uow.advisories.get(advisory_id)

    def require_commit_advisories(self) -> None:
        if not self._require_lookup().supports_commit_queries:
            raise ConfigError("the advisory source does not support commit queries")

    def advisories_for_commit(self, commit: GitSha) -> tuple[AdvisoryRecord, ...]:
        """The advisory source's complete commit answer; failures never become a clean result."""
        self.require_commit_advisories()
        records = self._require_lookup().for_commit(commit).data
        with self._uow as uow:
            kept = tuple(
                record.model_copy(update={"advisory_id": self._keep_advisory(uow, record).id})
                for record in records
            )
            uow.commit()
        return kept

    def find_advisory(self, identifier: AdvisoryIdentifier) -> AdvisoryRecord | None:
        """The advisory as its source states it now (ranges are never taken from memory);
        its identity, aliases and affected packages are kept on the way through."""
        record = self._require_lookup().record(parse_advisory_identifier(identifier)).data
        if record is None:
            return None
        if not record.withdrawn:
            record = self._with_alias_packages(record)
        with self._uow as uow:
            advisory = self._keep_advisory(uow, record)
            uow.commit()
        return record.model_copy(update={"advisory_id": advisory.id})

    def _known_advisory(self, identifier: AdvisoryIdentifier) -> AdvisoryRecord | None:
        """`find_advisory` without keeping anything: the advisory as its source states it, with
        the id of the stored advisory it already is (by any of its names), else None."""
        record = self._require_lookup().record(parse_advisory_identifier(identifier)).data
        if record is None:
            return None
        if not record.withdrawn:
            record = self._with_alias_packages(record)
        with self._uow as uow:
            known = next(
                (
                    found
                    for name in (record.identifier, *record.aliases)
                    if (found := uow.advisories.find_by_identifier(name)) is not None
                ),
                None,
            )
        stored = None if known is None else known.alias_of_id or known.id
        return record.model_copy(update={"advisory_id": stored})

    def _source_records(self, record: AdvisoryRecord) -> list[AdvisoryRecord]:
        """The record and every source record of the advisory (those its source relates, and
        its stored alias group's), each as its source states it; two differing copies of one
        record raise."""
        lookup = self._require_lookup()
        records = [record, *lookup.related(record).data]
        with self._uow as uow:
            known = [
                found
                for name in (record.identifier, *record.aliases)
                if (found := uow.advisories.find_by_identifier(name)) is not None
            ]
            canonical_ids = {found.alias_of_id or found.id for found in known}
            identifiers = {
                alias.identifier
                for advisory_id in canonical_ids
                if advisory_id is not None
                for alias in (
                    uow.advisories.get(advisory_id),
                    *uow.advisories.list_aliases(advisory_id),
                )
            }
        seen: dict[AdvisoryIdentifier, AdvisoryRecord] = {}
        for candidate in records:
            _merge_record(seen, candidate)
        queried = {name for r in records for name in (r.identifier, *r.aliases)}
        for identifier in sorted(identifiers - queried):
            if not is_advisory_identifier(identifier):
                continue
            found = lookup.record(AdvisoryIdentifier(identifier)).data
            if found is None:
                continue
            for candidate in (found, *lookup.related(found).data):
                if _merge_record(seen, candidate):
                    records.append(candidate)
        return records

    def _with_alias_packages(self, record: AdvisoryRecord) -> AdvisoryRecord:
        records = self._source_records(record)
        named = [r for r in records if r.affected and not r.withdrawn]
        return record.model_copy(
            update={
                "aliases": tuple(
                    dict.fromkeys(
                        name
                        for alias in records
                        for name in (alias.identifier, *alias.aliases)
                        if name != record.identifier
                    )
                ),
                "affected": _joined_packages(record, named),
                "package_sources": tuple(
                    dict.fromkeys(alias.source for alias in named if alias != record)
                ),
            }
        )

    def _keep_advisory(self, uow: TraustUnitOfWork, record: AdvisoryRecord) -> Advisory:
        # Aliases join the first one already known, so one vulnerability keeps one canonical row.
        names = [record.identifier, *record.aliases]
        known = [a for a in map(uow.advisories.find_by_identifier, names) if a is not None]
        if known:
            first = known[0]
            canonical = uow.advisories.get(first.alias_of_id) if first.alias_of_id else first
        else:
            canonical = uow.advisories.get_or_add(
                Advisory(identifier=record.identifier, published_at=record.published_at)
            )
        assert canonical.id is not None
        for name in {n for n in names if n != canonical.identifier} - {a.identifier for a in known}:
            published = record.published_at if name == record.identifier else None
            uow.advisories.get_or_add(
                Advisory(alias_of_id=canonical.id, identifier=name, published_at=published)
            )
        for affected in record.affected:
            package = uow.packages.get_or_add(
                Package(ecosystem=affected.ecosystem, name=affected.name)
            )
            assert package.id is not None
            uow.advisory_packages.get_or_add(
                AdvisoryPackage(advisory_id=canonical.id, package_id=package.id)
            )
        return canonical

    def advisory_names(self, finding_ids: Collection[UUID]) -> dict[UUID, AdvisoryNames]:
        """Each finding's advisory names, canonical first, then every alias, in batched reads:
        the one door every advisory join goes through (a canonical id can be a GHSA or GO id with
        the CVE an alias). A finding that names no advisory is absent."""
        named = {
            f.id: f.advisory_id
            for f in self._findings.list_by_ids(finding_ids)
            if f.id is not None and f.advisory_id is not None
        }
        names = self._names_of(set(named.values()))
        return {finding_id: names[advisory_id] for finding_id, advisory_id in named.items()}

    def _names_of(self, advisory_ids: Collection[UUID]) -> dict[UUID, AdvisoryNames]:
        """Each advisory's names, keyed by the id asked for (canonical or alias)."""
        with self._uow as uow:
            asked = {a.id: a for a in uow.advisories.list_by_ids(advisory_ids) if a.id}
            canonical_of = {i: a.alias_of_id or i for i, a in asked.items()}
            known = {i: a for i, a in asked.items() if a.alias_of_id is None}
            missing = set(canonical_of.values()) - set(known)
            known |= {a.id: a for a in uow.advisories.list_by_ids(missing) if a.id}
            aliases = uow.advisories.list_aliases_of(list(known))
        by_canonical: dict[UUID, list[str]] = {i: [] for i in known}
        for alias in sorted(aliases, key=lambda a: a.identifier):
            if alias.alias_of_id in by_canonical:
                by_canonical[alias.alias_of_id].append(alias.identifier)
        names = {
            i: AdvisoryNames(advisory_id=i, identifiers=(a.identifier, *by_canonical[i]))
            for i, a in known.items()
        }
        return {i: names[c] for i, c in canonical_of.items()}

    def refresh_advisory_documents(
        self, run_order_id: UUID | None = None
    ) -> list[AdvisoryDocumentsRefresh]:
        """Keep the documents for every advisory a finding names, from each registered source:
        CVE ids to the CVE List, NVD and Red Hat, GHSA ids to `ghsa`. A failed source keeps its
        last manifest and says why (`ok` false); when every source asked fails, it raises."""
        linked = self._names_of(self._findings.linked_advisory_ids())
        names = list(linked.values())
        cves = sorted({c for n in names for c in n.cves})
        ghsas = sorted({g for n in names for g in n.ghsas})
        outcomes = []
        for source, kind in _ADVISORY_DOCUMENT_SOURCES.items():
            if source not in self._feed_sources.names():
                continue  # not registered, or `access: disabled`
            identifiers = cves if kind == "cve" else ghsas
            if not identifiers:
                outcomes.append(AdvisoryDocumentsRefresh(source=source, requested=0))
                continue
            try:
                refresh = self.refresh_documents(source, identifiers, run_order_id)
            except (ServiceError, ValidationError) as e:
                error = _redacted(str(e))
                log.warning("%s documents not refreshed; keeping the last: %s", source, error)
                outcomes.append(
                    AdvisoryDocumentsRefresh(source=source, requested=len(identifiers), error=error)
                )
                continue
            except (NotFoundError, IntegrityError, RepositoryError) as e:
                # its last manifest, or the store it writes to, is unreadable: a person acts
                cause = type(e.__cause__).__name__ if e.__cause__ is not None else None
                operation = getattr(e, "operation", None)
                log.error(
                    "%s documents not refreshed error_type=%s cause=%s operation=%s",
                    source, type(e).__name__, cause, operation,
                )  # fmt: skip
                parts = (("cause", cause), ("in", operation))
                detail = ", ".join(f"{k} {v}" for k, v in parts if v)
                error = f"{type(e).__name__}: {_redacted(str(e))}"
                error += f" ({detail})" if detail else ""
                outcomes.append(
                    AdvisoryDocumentsRefresh(source=source, requested=len(identifiers), error=error)
                )
                continue
            outcomes.append(
                AdvisoryDocumentsRefresh(source=source, requested=len(identifiers), refresh=refresh)
            )
        attempted = [o for o in outcomes if o.requested]
        if attempted and not any(o.ok for o in attempted):
            # nothing refreshed anywhere: an outage, never a result a caller could take as done
            reasons = "; ".join(f"{o.source}: {o.error}" for o in attempted)
            raise ServiceError(f"no advisory documents refreshed ({reasons})")
        if outcomes:  # some source is registered: rank what the documents now say
            self._build_after(outcomes, linked, run_order_id)
        return outcomes

    def _build_after(
        self,
        outcomes: Sequence[AdvisoryDocumentsRefresh],
        linked: Mapping[UUID, AdvisoryNames],
        run_order_id: UUID | None,
    ) -> None:
        """Build the CVSS ranking; a store failure raises `AdvisoryCvssNotBuilt` carrying the
        finished document refresh's outcomes (its documents kept, the last build served)."""
        try:
            self._record_advisory_cvss(linked, run_order_id)
        except (RepositoryError, NotFoundError, IntegrityError) as e:
            cause = type(e.__cause__).__name__ if e.__cause__ is not None else None
            log.error(
                "%s not built; documents kept error_type=%s cause=%s operation=%s",
                ADVISORY_CVSS_FEED, type(e).__name__, cause, getattr(e, "operation", None),
            )  # fmt: skip
            raise AdvisoryCvssNotBuilt(
                f"{ADVISORY_CVSS_FEED} not built ({type(e).__name__}: {_redacted(str(e))}); "
                "the documents were kept",
                outcomes,
            ) from e

    def refresh_advisory_cvss(self, run_order_id: UUID | None = None) -> AdvisoryCvss:
        """Rank every authority's scores for each linked advisory from the kept documents and
        store the build (`advisory-cvss`): the views read it, never the documents."""
        if not self._document_sources():
            raise ConfigError(f"{ADVISORY_CVSS_FEED}: no advisory document source is registered")
        return self._record_advisory_cvss(
            self._names_of(self._findings.linked_advisory_ids()), run_order_id
        )

    def advisory_cvss(self, advisory_ids: Collection[UUID]) -> AdvisoryCvssRead:
        """Authority scores by advisory id from the latest build, which keys each canonical
        advisory and every id a finding names; an advisory no authority scored is absent."""
        with self._uow as uow:
            return self._advisory_cvss.read(uow, advisory_ids)

    def _document_sources(self) -> list[str]:
        return [s for s in _ADVISORY_DOCUMENT_SOURCES if s in self._feed_sources.names()]

    def _record_advisory_cvss(
        self, linked: Mapping[UUID, AdvisoryNames], run_order_id: UUID | None
    ) -> AdvisoryCvss:
        """A store failure (`RepositoryError`) stops the build, so the last one stays served
        rather than a partial one; an unreadable document or manifest only scores nothing."""
        advisories = list({n.advisory_id: n for n in linked.values()}.values())
        manifests: dict[str, FeedDocumentManifest] = {}
        unreadable: list[str] = []
        for source in self._document_sources():
            try:
                manifest = self.document_manifest(source)
            except (ValidationError, NotFoundError, IntegrityError) as e:
                log.warning("%s unreadable; it scores nothing: %s", _documents_feed(source), e)
                unreadable.append(_documents_feed(source))
                continue
            if source in _VENDOR_SCORES_OF and self._feed_sources.get(source).publisher is None:
                # a vendor's statements need the publisher its feed declares: with none, the
                # whole source scores nothing, a gap the build's freshness names
                log.warning("%s: its feed declares no publisher; it scores nothing", source)
                unreadable.append(_documents_feed(source))
                continue
            if manifest is not None:
                manifests[source] = manifest
            elif any(_names_for(source, a) for a in advisories):
                # it has names to score but has kept nothing yet: a gap, never a silent absence
                log.warning("%s: none kept yet; it scores nothing", _documents_feed(source))
                unreadable.append(_documents_feed(source))
        parsed: dict[tuple[str, str], tuple[CvssScore, ...]] = {}

        def stated(source: str, identifier: str) -> tuple[CvssScore, ...]:
            key = (source, identifier)
            entry = manifests[source].documents.get(identifier)
            if key not in parsed and entry is not None:
                try:
                    parsed[key] = self._document_scores(source, identifier, entry)
                except (ValidationError, NotFoundError, IntegrityError) as e:
                    log.warning("%s:%s unreadable; it scores nothing: %s", source, identifier, e)
                    unreadable.append(f"{source}:{identifier}")
                    parsed[key] = ()
            return parsed.get(key, ())

        by_advisory: dict[UUID, tuple[CvssScore, ...]] = {}
        for advisory in advisories:
            found = [
                score
                for source in manifests
                for identifier in _names_for(source, advisory)
                for score in stated(source, identifier)
            ]
            if found:
                by_advisory[advisory.advisory_id] = effective(found).scores
        # keyed by every id a finding names too, so a view reads it with no advisory lookup
        aliased = {
            i: by_advisory[n.advisory_id] for i, n in linked.items() if n.advisory_id in by_advisory
        }
        build = AdvisoryCvss(scores=aliased | by_advisory, unreadable=tuple(sorted(unreadable)))
        raw = build.to_bytes()
        key = ObjectKey.parse(f"feeds/{ADVISORY_CVSS_FEED}/{sha256_hex(raw)}.json")
        self._snapshot(ADVISORY_CVSS_FEED, key, raw, run_order_id)
        self._intake.restamp_advisories(list(linked))  # their severity moved with the build
        return build

    def _document_scores(
        self, source: str, identifier: str, entry: FeedDocument
    ) -> tuple[CvssScore, ...]:
        """The scores a kept document states: its bytes checked against the manifest's digest,
        every score from the record asked for (a source can answer with another one)."""
        raw = self._objects.read(_document_object(source, entry.digest), entry.digest)
        named = record_ids(_DOCUMENT_PREFIX[source], raw)
        if not named:  # an NVD reply with no vulnerability: the record asked for isn't in it
            raise ValidationError(f"{source}: {identifier}: the document names no record")
        if any(i.casefold() != identifier.casefold() for i in named):
            raise ValidationError(f"{source}: {identifier}: the document is {', '.join(named)}'s")
        if source not in _VENDOR_SCORES_OF:
            return _SCORES_OF[source](raw, acquired_at=entry.acquired_at)
        publisher = self._feed_sources.get(source).publisher
        return _VENDOR_SCORES_OF[source](raw, acquired_at=entry.acquired_at, publisher=publisher)

    def advisories_for(self, finding_id: UUID) -> list[Advisory]:
        """The advisory a finding is about, canonical first, then every alias (CVE, GHSA, OSV
        ids of the one vulnerability); none when the finding names no advisory."""
        with self._uow as uow:
            finding = self._findings.get(finding_id)
            if finding.advisory_id is None:
                return []
            named = uow.advisories.get(finding.advisory_id)
            canonical = uow.advisories.get(named.alias_of_id) if named.alias_of_id else named
            assert canonical.id is not None
            return [canonical, *uow.advisories.list_aliases(canonical.id)]

    def consumes_fix(
        self, repository_ref_id: UUID, ecosystem: Ecosystem, name: str, fixed: Version
    ) -> FixUptake:
        """The package's versions in the commit's manifest SBOM and the images built from it,
        each at or above `fixed`; a version that can't be ordered decides nothing. A vulnerable
        version anywhere is `pending`; `consumed` and `module_absent` also need the manifest SBOM
        to list the package or to be a complete read for its ecosystem, else `not_observed`."""
        with self._uow as uow:
            ref = self._inventory.get_ref(repository_ref_id)
            held = [(None, ref.manifest_sbom_id)] if ref.manifest_sbom_id else []
            held += [(i.id, i.sbom_id) for i in uow.images.list_built_from(repository_ref_id)]
            package = uow.packages.find(ecosystem, package_name(ecosystem, name))
            rows = [
                (image_id, d)
                for image_id, sbom_id in held
                if sbom_id and package
                for d in uow.dependencies.list_for_sbom(sbom_id)
                if d.package_id == package.id
            ]
        if not any(sbom_id for _, sbom_id in held):
            return FixUptake(state=FixUptakeState.NOT_OBSERVED)
        fix = version_key(fixed, ecosystem)
        checked = tuple(
            ConsumedVersion(
                image_id=image_id,
                version=Version(d.version),
                consumed=None if fix is None or have is None else have >= fix,
            )
            for image_id, d in rows
            for have in [version_key(d.version, ecosystem)]
        )
        verdicts = {c.consumed for c in checked} - {None}
        state = (
            FixUptakeState.MODULE_ABSENT
            if not checked
            else FixUptakeState.CONSUMED
            if verdicts == {True}
            else FixUptakeState.PENDING
        )
        if state != FixUptakeState.PENDING and not any(i is None for i, _ in rows):
            gaps = self._manifest_coverage(ref).for_ecosystem(ecosystem)
            if gaps != ():
                return FixUptake(state=FixUptakeState.NOT_OBSERVED, checked=checked)
        return FixUptake(state=state, checked=checked)

    def affected(self, advisory_id: UUID) -> list[AffectedDependency]:
        """Observed SBOM paths to the advisory's packages (including through images and libraries).
        Missing rows do not prove absence in a manifest with unknown coverage."""
        self._require_portfolio()
        with self._uow as uow:
            advisory = uow.advisories.get(advisory_id)
            links = uow.advisory_packages.list_for_advisory(advisory.alias_of_id or advisory_id)
        vulnerable = {link.package_id for link in links}
        return [
            AffectedDependency(
                repository_ref_id=ref_id,
                image_id=image_id,
                dependency=d,
                vulnerable=d.package_id in vulnerable,
            )
            for d, ref_id, image_id in self._reach(vulnerable)
        ]

    def impact(
        self,
        advisory: AdvisoryIdentifier | UUID,
        group_by: ImpactGroupBy = ImpactGroupBy.REPOSITORY,
        repository_ids: Collection[UUID] | None = None,
    ) -> ImpactAnswer:
        """Every tracked ref's outcome for one advisory, with what makes the answer incomplete.
        Branch rows carry the refs whose SBOMs use the advisory's ecosystems; the proven rest
        and every gap are counts by state, never silently missing. Every rollup of the same
        branches is always present — repositories (canonical), products, unassigned — so the
        client derives its views; `group_by` is reserved. `repository_ids` limits the read to
        those repositories (the caller's scope, served by the authority). Branches sort by
        branch name, repositories by URL, releases newest first."""
        record = self._impact_record(advisory)
        answer = self._answer(record, repository_ids)
        # the count is fleet-wide: a scoped caller learns nothing beyond its repositories
        manual = None
        if self._ops is not None and repository_ids is None:
            manual = self._ops.batches_by_people(IMPACT_INVESTIGATE, str(record.advisory_id))
        return answer.model_copy(
            update={
                "repositories": self._with_pending(answer.repositories),
                "manual_investigations": manual,
            }
        )

    def _answer(
        self, record: AdvisoryRecord, repository_ids: Collection[UUID] | None
    ) -> ImpactAnswer:
        """The answer without the order reads (open work, manual investigations) a planner has
        no use for."""
        portfolio = self._require_portfolio()
        ecosystems = tuple(dict.fromkeys(p.ecosystem for p in record.affected))
        tracked = portfolio.tracked_refs()
        if repository_ids is not None:
            wanted = set(repository_ids)
            tracked = tuple(t for t in tracked if t.repository_id in wanted)
        if not ecosystems or not tracked:
            # a scope holding no tracked repository judges nothing: never "complete"
            empty_scope = repository_ids is not None and not tracked
            return ImpactAnswer(
                advisory_id=record.advisory_id,
                identifier=record.identifier,
                aliases=record.aliases,
                ecosystems=ecosystems,
                unmodeled_ecosystems=record.unmodeled_ecosystems,
                complete=not empty_scope,
                caveats=(_EMPTY_SCOPE,) if empty_scope else (),
            )

        answers, _ = self._answers(record, ecosystems, tracked)
        counted: defaultdict[ImpactState, int] = defaultdict(int)
        rows: list[RefImpact] = []
        for answer in answers:
            counted[answer.state] += 1
            if answer.row is not None:
                rows.append(answer.row)
        unprotected = set(ecosystems) - PROTECTED_ECOSYSTEMS
        # membership and urls cover every tracked ref, not only the detail rows: a gap
        # branch ships where its repository ships, and a gap-only repository still has a URL
        ref_ids = {r.id for r in tracked if r.id is not None}
        membership = portfolio.product_membership_by_ref(ref_ids)
        repository_ids = {r.repository_id for r in tracked}
        with self._uow as uow:
            repositories = [r for r in uow.repositories.list_by_ids(repository_ids) if r.id]
        urls = {r.id: r.url for r in repositories}
        upstream_of = {r.id: r.upstream_id for r in repositories if r.upstream_id}
        rows = [
            r.model_copy(
                update={
                    "product_slugs": tuple(
                        sorted({m.slug for m in membership.get(r.repository_ref_id, ())})
                    ),
                    "repository_url": urls.get(r.repository_id),
                }
            )
            for r in rows
        ]
        rows.sort(key=lambda r: (r.product_slugs, r.repository_id, r.branch or "", r.sha))
        caveats = [_CAVEAT_SURFACES]
        if unprotected:
            named_unprotected = ", ".join(sorted(str(e) for e in unprotected))
            caveats.append(
                f"absence is unproven for {named_unprotected}: no manifest coverage rule "
                "(a ref using the ecosystem shows undetermined, never not_imported)"
            )
        gaps = [s for s in counted if s not in _JUDGED]
        gap_counts: defaultdict[ImpactGap, int] = defaultdict(int)
        for answer in answers:
            if (gap := answer.gap) is not None:
                gap_counts[gap] += 1
        analyzers = self._analyzer_statuses(ecosystems)
        claimed = {e for a in analyzers for e in a.ecosystems}
        if unclaimed := sorted(str(e) for e in ecosystems if e not in claimed):
            caveats.append(
                f"no analysis tool covers {', '.join(unclaimed)}: rows there rest on manifest "
                "evidence (a held version in range reads likely_affected, never affected)"
            )
        tracked_by_id = {r.id: r for r in tracked if r.id is not None}
        groups = self._fold_repositories(answers, tracked_by_id, membership, urls, upstream_of)
        products, unassigned = self._fold_products(answers, tracked_by_id, membership, urls)
        unassigned = self._split_upstreams(unassigned)
        groups = self._with_suggestions(groups, unassigned.repository_ids, urls)
        return ImpactAnswer(
            advisory_id=record.advisory_id,
            identifier=record.identifier,
            aliases=record.aliases,
            ecosystems=ecosystems,
            unmodeled_ecosystems=record.unmodeled_ecosystems,
            branches=tuple(rows),
            counts=dict(counted),
            gaps=dict(gap_counts),
            verdict=_verdict(answers),
            caveats=tuple(caveats),
            analyzers=analyzers,
            complete=not gaps,
            fixable=len(self.manifest_scan_due(tracked)),
            as_of=min(
                (r.default_named_at or r.created_at for r in tracked),
                default=None,
            ),
            repositories=groups,
            products=products,
            unassigned=unassigned,
        )

    def _with_pending(
        self, groups: tuple[RepositoryImpactGroup, ...]
    ) -> tuple[RepositoryImpactGroup, ...]:
        """Each group with the open orders that may change it, whoever queued them."""
        if self._ops is None:
            return groups
        pending: defaultdict[UUID | None, list[PendingWork]] = defaultdict(list)
        repository_ids = [g.repository_id for g in groups]
        for o in self._ops.open_work(repository_ids, _INVESTIGATE_ASSET_NAMES):
            pending[o.repository_id].append(
                PendingWork(asset=AssetName(o.asset), state=o.state, queued_at=o.created_at)
            )
        return tuple(
            g.model_copy(update={"pending": tuple(pending[g.repository_id])}) for g in groups
        )

    @classmethod
    def _fold_repositories(
        cls,
        answers: Sequence[_Answer],
        tracked: Mapping[UUID, RepositoryRef],
        membership: Mapping[UUID, tuple[ProductMembership, ...]],
        urls: Mapping[UUID, str],
        upstream_of: Mapping[UUID, UUID] | None = None,
    ) -> tuple[RepositoryImpactGroup, ...]:
        """The engineer's rollup: one group per repository, every tracked line of it — gaps
        included, a branch with no detail row yet carrying its state alone (the answer's rows
        never silently drop what its counts say). The group's worst state ranks a gap above
        every proven-safe branch: unknown is never read as safe, the trust rule.

        An empty answer set folds to no groups; the answers are the refs in scope (the whole
        fleet, or one product release's slice of it)."""
        by_repo: defaultdict[UUID, list[_Answer]] = defaultdict(list)
        for answer in answers:
            by_repo[tracked[answer.ref_id].repository_id].append(answer)
        groups = []
        for repository_id, repo_answers in sorted(
            by_repo.items(), key=lambda kv: urls.get(kv[0]) or str(kv[0])
        ):
            branches = []
            for answer in sorted(
                repo_answers,
                key=lambda a: (tracked[a.ref_id].name, tracked[a.ref_id].sha),
            ):
                if answer.row is not None:
                    update: dict[str, object] = {}
                    if answer.row.repository_url is None and repository_id in urls:
                        update["repository_url"] = urls[repository_id]
                    if not answer.row.product_slugs:
                        update["product_slugs"] = tuple(
                            sorted({m.slug for m in membership.get(answer.ref_id, ())})
                        )
                    branches.append(answer.row.model_copy(update=update) if update else answer.row)
                else:  # a gap: no detail row, but never a missing branch
                    branches.append(
                        RefImpact(
                            repository_ref_id=answer.ref_id,
                            repository_id=repository_id,
                            branch=tracked[answer.ref_id].name,
                            sha=tracked[answer.ref_id].sha,
                            state=answer.state,
                            reason=answer.reason,
                            gap=answer.gap,
                            repository_url=urls.get(repository_id),
                            product_slugs=tuple(
                                sorted({m.slug for m in membership.get(answer.ref_id, ())})
                            ),
                        )
                    )
            url = urls.get(repository_id)
            groups.append(
                RepositoryImpactGroup(
                    repository_id=repository_id,
                    url=url,
                    upstream_id=(upstream_of or {}).get(repository_id),
                    status=max((b.state for b in branches), key=lambda s: _STATE_RANK[s]),
                    branch_count=len(branches),
                    affected_count=sum(
                        b.state in (ImpactState.AFFECTED, ImpactState.LIKELY_AFFECTED)
                        for b in branches
                    ),
                    products=cls._merge_membership(branches, membership),
                    branches=branches,
                )
            )
        return tuple(groups)

    @classmethod
    def _fold_products(
        cls,
        answers: Sequence[_Answer],
        tracked: Mapping[UUID, RepositoryRef],
        membership: Mapping[UUID, tuple[ProductMembership, ...]],
        urls: Mapping[UUID, str],
    ) -> tuple[tuple[ProductImpactGroup, ...], UnassignedImpact]:
        """Prod-sec's rollup: products by release, repositories referenced by id (no nested
        copies). Product counts roll up distinct lines once; release counts their own. A
        repository no release ships any commit of lands in `unassigned` by id; one whose tip
        has moved past what its releases ship is still shipped, never unassigned."""
        seen_repos: set[UUID] = set()
        shipping_repos: set[UUID] = set()
        products: defaultdict[tuple[str, str], defaultdict[tuple[UUID, str], list[_Answer]]] = (
            defaultdict(lambda: defaultdict(list))
        )
        for answer in answers:
            repository_id = tracked[answer.ref_id].repository_id
            seen_repos.add(repository_id)
            members = membership.get(answer.ref_id, ())
            if members:
                shipping_repos.add(repository_id)
            for m in members:
                products[(m.slug, m.name)][(m.release_id, m.version)].append(answer)
        unassigned_ids = seen_repos - shipping_repos
        folded: list[ProductImpactGroup] = []
        for (slug, name), releases in sorted(products.items()):
            release_groups = [
                cls._release_group(rid, version, release_answers, tracked, urls)
                for (rid, version), release_answers in releases.items()
            ]
            release_groups.sort(key=lambda r: (release_key(r.version), r.release_id), reverse=True)
            seen: set[UUID] = set()
            affected = 0
            for version_answers in releases.values():
                for answer in version_answers:
                    if answer.ref_id in seen:
                        continue
                    seen.add(answer.ref_id)
                    affected += answer.state in (
                        ImpactState.AFFECTED,
                        ImpactState.LIKELY_AFFECTED,
                    )
            worst = max((r.status for r in release_groups), key=lambda s: _STATE_RANK[s])
            folded.append(
                ProductImpactGroup(
                    slug=slug,
                    name=name,
                    status=worst,
                    branch_count=len(seen),
                    affected_count=affected,
                    releases=tuple(release_groups),
                )
            )
        unassigned_order = sorted(unassigned_ids, key=lambda rid: urls.get(rid) or str(rid))
        return tuple(folded), UnassignedImpact(repository_ids=tuple(unassigned_order))

    @classmethod
    def _release_group(
        cls,
        release_id: UUID,
        version: str,
        answers: Sequence[_Answer],
        tracked: Mapping[UUID, RepositoryRef],
        urls: Mapping[UUID, str],
    ) -> ReleaseImpactGroup:
        ids = sorted(
            {tracked[a.ref_id].repository_id for a in answers},
            key=lambda rid: urls.get(rid) or str(rid),
        )
        return ReleaseImpactGroup(
            release_id=release_id,
            version=version,
            status=max((a.state for a in answers), key=lambda s: _STATE_RANK[s]),
            branch_count=len(answers),
            answered_count=sum(a.state in _JUDGED for a in answers),
            affected_count=sum(
                a.state in (ImpactState.AFFECTED, ImpactState.LIKELY_AFFECTED) for a in answers
            ),
            repository_ids=tuple(ids),
            pins_default_branch=any(tracked[a.ref_id].is_default for a in answers),
        )

    def _with_suggestions(
        self,
        groups: tuple[RepositoryImpactGroup, ...],
        unassigned: Collection[UUID],
        urls: Mapping[UUID, str],
    ) -> tuple[RepositoryImpactGroup, ...]:
        """Each repository in the assignment gap carries the product the registry's repo-url
        tier names for it, as a read-only hint."""
        wanted = {
            g.repository_id: urls[g.repository_id] for g in groups if g.repository_id in unassigned
        }
        suggested = self._require_portfolio().suggested_products(wanted) if wanted else {}
        return tuple(
            g.model_copy(update={"suggested_products": suggested.get(g.repository_id, ())})
            for g in groups
        )

    def _split_upstreams(self, unassigned: UnassignedImpact) -> UnassignedImpact:
        """An unassigned repository some inventory repository forks is an upstream: it needs
        no product (its fork ships), so it leaves the assignment gap for the upstream lane."""
        with self._uow as uow:
            upstreams = {
                row.upstream_id
                for row in uow.repositories.list_by_upstreams(set(unassigned.repository_ids))
            } - {None}
        return UnassignedImpact(
            repository_ids=tuple(r for r in unassigned.repository_ids if r not in upstreams),
            upstream_ids=tuple(r for r in unassigned.repository_ids if r in upstreams),
        )

    def _analyzer_statuses(self, ecosystems: Sequence[Ecosystem]) -> tuple[AnalyzerStatus, ...]:
        """The analysis tools claiming any of the advisory's ecosystems: what `impact_evidence`
        runs for them. Readiness is the workers' (where the tools run), so it is not asked
        here; a branch's evidence grade says what actually ran for it."""
        wanted = set(ecosystems)
        statuses = []
        for analyzer in self._analyzers:
            claimed = sorted(set(analyzer.ecosystems) & wanted, key=str)
            if claimed:
                statuses.append(AnalyzerStatus(name=analyzer.name, ecosystems=tuple(claimed)))
        return tuple(statuses)

    @staticmethod
    def _merge_membership(
        branches: Sequence[RefImpact], membership: Mapping[UUID, tuple[ProductMembership, ...]]
    ) -> tuple[ProductMembership, ...]:
        """The product releases shipping any of the group's branches, (slug, version) once
        each, sorted."""
        merged: dict[tuple[str, str], ProductMembership] = {}
        for branch in branches:
            for m in membership.get(branch.repository_ref_id, ()):
                merged[(m.slug, m.version)] = m
        return tuple(sorted(merged.values(), key=lambda m: (m.slug, m.version)))

    @staticmethod
    def scanner_matches(
        osv: ScanOutput | None = None,
        grype: ScanOutput | None = None,
        govulncheck: ScanOutput | None = None,
    ) -> tuple[list[ScannerMatch], list[MatchLead]]:
        """The scanners' advisory matches and the leads that aren't matches yet, each read by
        the module that already reads that output: the OSV pre-scan's candidates
        (`osv.candidate_matches`), grype's JSON (`grype.scanner_matches`) and
        govulncheck's candidates (`govulncheck.candidate_matches`). An OSV run that didn't scan
        is refused; `scanner_inputs` reads it as a gap beside the others' matches instead."""
        matches: list[ScannerMatch] = []
        leads: list[MatchLead] = []
        readers = (
            (osv, osv_tool.candidate_matches),
            (grype, grype_tool.scanner_matches),
            (govulncheck, govulncheck_tool.candidate_matches),
        )
        for doc, reader in readers:
            if doc is not None:
                found, held = reader(doc)
                matches += found
                leads += held
        return matches, leads

    @staticmethod
    def scanner_inputs(
        osv: ScanOutput | None = None,
        grype: ScanOutput | None = None,
        govulncheck: ScanOutput | None = None,
    ) -> tuple[list[ScannerMatch], list[MatchLead], list[ScannerGap]]:
        """`scanner_matches`, with an OSV run that didn't scan read as a `coverage_unknown` gap
        beside the other scanners' matches, never zero matches. The input to `adjudicate`."""
        gaps: list[ScannerGap] = []
        if osv is not None and (failure := osv_tool.scan_failure(osv)) is not None:
            gaps.append(ScannerGap(scanner=MatchScanner.OSV, failure=failure))
            osv = None
        matches, leads = ExposureService.scanner_matches(osv, grype, govulncheck)
        return matches, leads, gaps

    def adjudicate(
        self,
        repository_ref_id: UUID,
        matches: Sequence[ScannerMatch],
        leads: Sequence[MatchLead] = (),
        unanalysed: Collection[AdvisoryIdentifier] = (),
        *,
        gaps: Collection[ScannerGap] = (),
        read_only: bool = False,
    ) -> MatchAdjudications:
        """A commit's scanner matches joined to its impact rows and filed by the CVSS plan's D8
        table, deterministically: what the audit used to join by hand. Matches with the same
        advisory (or alias), ecosystem, module and installed version are one result citing every
        scanner. The commit's answer comes from the same rules as the fleet read (`impact`): its
        gaps, held pins and the verdict recorded for exactly that package and version. A match
        is `not_affected` only on a recorded impact analysis that says so (version_not_in_range,
        or not_imported) for a commit whose coverage holds, with no source's range disagreeing;
        everything else is a finding at the published score, unverified unless the recorded
        verdict is `affected`. `read_only` writes nothing: an advisory is looked up, never kept,
        and one Core doesn't keep has no recorded analysis to read. An `unanalysed` advisory
        (its analysis failed this run) is never eliminated: what it recorded may be partial.
        Severity is never set here (D5), and no reachability is judged beyond what the recorded
        analysis states (D8a). A scanner input that didn't scan (`gaps`) is carried as a coverage
        gap: its matches are unknown, the other scanners' are still filed."""
        ref = self._inventory.get_ref(repository_ref_id)
        records: dict[str, AdvisoryRecord | None] = {}
        groups: list[tuple[AdvisoryRecord | None, list[ScannerMatch]]] = []
        # one bucket per package pin (ecosystem, name, distribution, fork, installed version: the
        # plan's correlation key); within it, a match joins the group sharing an advisory name
        buckets: dict[tuple[Ecosystem, str, str | None, bool, str], list[tuple[set[str], int]]] = {}
        # canonical order: the same matches give the same bytes whatever order the scanners
        # emitted them in (a re-recorded run must be byte-identical: `recorded_order`)
        for match in sorted(matches, key=_match_key):
            if match.advisory not in records:
                records[match.advisory] = (
                    self._known_advisory(match.advisory)
                    if read_only
                    else self.find_advisory(match.advisory)
                )
            record = records[match.advisory]
            names = _names(record, match.advisory)
            key = (
                match.ecosystem,
                package_name(match.ecosystem, match.module),
                match.distribution,
                match.fork is True,
                _version_token(match.installed_version, match.ecosystem),
            )
            bucket = buckets.setdefault(key, [])
            joined = next((index for seen, index in bucket if seen & names), None)
            if joined is None:
                bucket.append((names, len(groups)))
                groups.append((record, [match]))
            else:
                groups[joined][1].append(match)
        answered: dict[str, tuple[_Answer, dict[_Member, _Recorded]]] = {}
        results = []
        # a failed advisory goes by every name its matches' records give it, as they correlate;
        # never looked up again (that lookup may be what failed)
        failed: set[str] = set()
        for advisory in unanalysed:
            failed |= _names(records.get(advisory), advisory)
        for record, members in groups:
            result = self._adjudicated(ref, record, members, answered)
            # every contributing tool's location, cited
            cited = tuple(sorted({where for m in members for where in m.locations}))
            result = result.model_copy(update={"locations": cited})
            names = set().union(*(_names(record, m.advisory) for m in members))
            if result.outcome is MatchOutcome.NOT_AFFECTED and failed & names:
                result = result.model_copy(
                    update={
                        "outcome": MatchOutcome.FINDING,
                        # filed though its row eliminates: the block says why it stands
                        "dependency": result.dependency.model_copy(
                            update={"gap": DependencyGap.UNDETERMINED}
                        ),
                        "unverified": True,
                        "gap": ImpactState.UNDETERMINED,
                        "rationale": "its impact analysis failed this run, so what it recorded "
                        f"may be partial: never an elimination ({result.rationale})",
                    }
                )
            results.append(result)
        return MatchAdjudications(
            repository_ref_id=repository_ref_id,
            results=tuple(sorted(results, key=_result_key)),
            leads=tuple(sorted(leads, key=_lead_key)),
            coverage_gaps=tuple(sorted(set(gaps), key=lambda g: (g.scanner, g.failure))),
        )

    def _adjudicated(
        self,
        ref: RepositoryRef,
        record: AdvisoryRecord | None,
        members: Sequence[ScannerMatch],
        answered: dict[str, tuple[_Answer, dict[_Member, _Recorded]]],
    ) -> MatchAdjudication:
        first = members[0]
        eco = first.ecosystem
        name = package_name(eco, first.module)
        version = first.installed_version
        # in the enum's order, whatever order the scanners' outputs arrived in
        scanners = tuple(s for s in MatchScanner if any(m.scanner is s for m in members))
        cited = ", ".join(str(s) for s in scanners)
        statement = _statements(record).get((eco, name)) if record is not None else None
        dependency = MatchDependency(
            advisory=record.display_id if record is not None else first.advisory,
            module=first.module,
            ecosystem=eco,
            installed_version=version,
            # what a tool stated, never made up: the report's identity of the package (D33)
            purl=next((m.purl for m in members if m.purl), None),
            # a fork's group is the fork; else an explicit "not a fork" any tool stated is kept
            fork=True
            if first.fork is True
            else (False if any(m.fork is False for m in members) else None),
            vulnerable_range=(statement.vulnerable_range or None) if statement else None,
            fixed_version=statement.fixed_in(version) if statement else None,
        )
        aliases = (
            tuple(sorted({*record.aliases, record.identifier} - {dependency.advisory}))
            if record is not None
            else ()
        )

        disagreeing: list[tuple[RangeStatement, ...]] = [()]

        def finding(
            rationale: str,
            *,
            gap: ImpactState | None = None,
            found: _Recorded | None = None,
            classification: ImpactClassification | None = None,
            evidence: DependencyEvidenceLevel | None = None,
            unverified: bool = True,
            conflict: tuple[RangeStatement, ...] | None = None,
        ) -> MatchAdjudication:
            observed = _observed(found)
            if conflict is None:
                conflict = disagreeing[0]
            # filed though its row would eliminate it: the contract's marker says why it stands
            standing = classification in _ELIMINATING and found is not None
            return MatchAdjudication(
                dependency=dependency.model_copy(
                    update={
                        "classification": classification,
                        "evidence_level": evidence,
                        "impact_artifact": str(found.analysis.artifact_id) if found else None,
                        "gap": DependencyGap.UNDETERMINED if standing else None,
                    }
                ),
                aliases=aliases,
                scanners=scanners,
                outcome=MatchOutcome.FINDING,
                unverified=unverified,
                gap=gap,
                range_conflict=conflict,
                govulncheck=observed.govulncheck if observed else None,
                govulncheck_trace=tuple(observed.govulncheck_trace or ()) if observed else (),
                finding_id=found.analysis.finding_id if found else None,
                rationale=rationale,
            )

        if record is None:
            return finding(
                f"{first.advisory}: its source has no record of it; no impact analysis can "
                f"decide the match {cited} reported",
                gap=ImpactState.UNDETERMINED,
            )
        ecosystems = tuple(dict.fromkeys(p.ecosystem for p in record.affected))
        if eco not in ecosystems:
            return finding(
                f"{record.identifier} names no {eco} package the impact analysis models; "
                f"{cited} matched {first.module} {version}",
                gap=ImpactState.UNDETERMINED,
            )
        if first.fork is True or first.distribution is not None:
            # an impact analysis reads the imported package of no distribution: it neither
            # eliminates nor verifies a fork's match or one distribution's build, and its
            # finding and evidence are the import's (D28, D33, D7)
            whose = "fork" if first.fork is True else f"distribution {first.distribution}"
            return finding(
                f"an impact analysis reads the imported {first.module}, never this {whose}'s: "
                f"the match {cited} reported is undecided",
                gap=ImpactState.UNDETERMINED,
            )
        if record.identifier not in answered:
            answers, recorded = self._answers(record, ecosystems, [ref])
            assert ref.id is not None
            [answer] = answers
            answered[record.identifier] = (answer, recorded.get(ref.id, {}))
        answer, recorded = answered[record.identifier]
        found = next(
            (
                row
                for (r_eco, r_name, r_version), row in recorded.items()
                if (r_eco, r_name) == (str(eco), name)
                and r_version is not None
                and _same_version(Version(r_version), version, eco)
            ),
            None,
        )
        held = [
            h
            for h in (answer.row.dependencies if answer.row is not None else ())
            if (h.ecosystem, h.name) == (eco, name)
        ]
        # The commit's answer is its worst pin (the fleet read's rule). A coverage gap speaks
        # for every match; a pin's own undecided verdict speaks only for that pin, judged below.
        if answer.state in _COVERAGE_GAPS or (answer.state not in _JUDGED and not held):
            reason = answer.row.reason if answer.row is not None else None
            return finding(
                f"the commit's impact answer is {answer.state.value}"
                + (f" ({reason})" if reason else "")
                + f": the match {cited} reported is undecided",
                gap=answer.state,
                found=found,
            )
        pin = next((h for h in held if _same_version(h.version, version, eco)), None)
        # Another of the advisory's ecosystems without a coverage rule, and not held here: its
        # absence is unproven, so the commit's answer isn't safe and nothing here eliminates.
        held_ecosystems = {d.ecosystem for d in (answer.row.dependencies if answer.row else ())}
        unproven = _unproven(set(ecosystems) - PROTECTED_ECOSYSTEMS, held_ecosystems | {eco})
        if pin is None:
            if held:
                versions = ", ".join(sorted(str(h.version) for h in held))
                return finding(
                    f"the commit's manifest SBOM holds {first.module} at {versions}, not the "
                    f"{version} {cited} matched",
                    gap=ImpactState.COVERAGE_UNKNOWN,
                )
            absent = next(
                (
                    row
                    for (r_eco, r_name, _), row in recorded.items()
                    if (r_eco, r_name) == (str(eco), name)
                    and row.analysis.classification == ImpactClassification.NOT_IMPORTED
                ),
                None,
            )
            if absent is not None and answer.state == ImpactState.NOT_IMPORTED:
                return self._not_affected(
                    dependency,
                    aliases,
                    scanners,
                    absent,
                    ImpactClassification.NOT_IMPORTED,
                    f"impact analysis {absent.analysis.artifact_id}: {first.module} is not in "
                    f"the dependency graph of {ref.sha}",
                )
            return finding(
                f"the commit's manifest SBOM holds no {first.module} {version}, which {cited} "
                "matched; no recorded impact analysis places it outside the dependency graph",
                gap=ImpactState.COVERAGE_UNKNOWN,
            )
        statements = self._range_statements(record, eco, name, version)
        conflict = statements if {True, False} <= {s.in_range for s in statements} else ()
        disagreeing[0] = conflict
        # the pin's own answer, by the fleet read's rule; D8's gates are added on top of it
        state, _, evidence, _ = self._pin_outcome(eco, name, pin.version, pin.vulnerable, recorded)
        found = _pin_record(eco, name, pin.version, recorded)
        if pin.vulnerable is None:
            return finding(
                f"{version} can't be ordered against {record.identifier}'s ranges: undecided, "
                "never safe",
                gap=ImpactState.UNDETERMINED,
                found=found,
            )
        if state == ImpactState.VERSION_NOT_IN_RANGE:
            if (
                found is None
                or found.analysis.classification != ImpactClassification.VERSION_NOT_IN_RANGE
            ):
                return finding(
                    f"{version} is outside the stated range, but no impact analysis of this "
                    "commit records it; run `impact analyze` for the commit",
                    found=found,
                    classification=found.analysis.classification if found else None,
                    evidence=DependencyEvidenceLevel.MANIFEST if found else None,
                )
            if unproven:
                return finding(
                    f"{version} is outside the stated range, but the advisory's other "
                    f"ecosystems ({', '.join(unproven)}) have no coverage rule: absence unproven, "
                    "so nothing is eliminated",
                    gap=ImpactState.UNDETERMINED,
                    found=found,
                    classification=ImpactClassification.VERSION_NOT_IN_RANGE,
                    evidence=DependencyEvidenceLevel.MANIFEST,
                )
            if conflict:
                return finding(
                    f"the sources disagree on whether {version} is affected: a range conflict "
                    "is a finding, never an elimination (D7)",
                    found=found,
                    classification=ImpactClassification.VERSION_NOT_IN_RANGE,
                    evidence=DependencyEvidenceLevel.MANIFEST,
                    conflict=conflict,
                )
            return self._not_affected(
                dependency,
                aliases,
                scanners,
                found,
                ImpactClassification.VERSION_NOT_IN_RANGE,
                f"impact analysis {found.analysis.artifact_id}: {first.module} {version} is "
                f"outside {record.identifier}'s affected range"
                + (f" ({dependency.vulnerable_range})" if dependency.vulnerable_range else ""),
            )
        if found is None:
            # no row, no classification (traust report-structure.md): the rationale says why
            return finding(
                f"{version} is in the stated range and no impact analysis of this commit is "
                "recorded: run `impact analyze` for the commit",
            )
        classification = found.analysis.classification
        if classification == ImpactClassification.AFFECTED:
            return finding(
                "the recorded impact analysis reaches the vulnerable code",
                found=found,
                classification=classification,
                evidence=evidence,
                unverified=False,
            )
        if classification == ImpactClassification.INCONCLUSIVE:
            return finding(
                "the recorded impact analysis is inconclusive",
                found=found,
                classification=classification,
                evidence=_recorded_evidence(found, ImpactState.LIKELY_AFFECTED),
            )
        # a recorded safe verdict on an in-range pin is undecided (the fleet read accepts it)
        if state == ImpactState.UNDETERMINED or state in _SAFE - {ImpactState.NOT_OBSERVED}:
            return finding(
                f"the recorded impact analysis says {classification.value}, but the "
                f"manifest holds {version} in range: undecided",
                gap=ImpactState.UNDETERMINED,
                found=found,
                classification=classification,
            )
        return finding(
            f"the recorded impact analysis says {classification.value}"
            + (
                ": no call path is evidence for triage, never an elimination (D8a)"
                if classification == ImpactClassification.NOT_OBSERVED
                else ""
            ),
            found=found,
            classification=classification,
            evidence=evidence,
        )

    @staticmethod
    def _not_affected(
        dependency: MatchDependency,
        aliases: tuple[AdvisoryIdentifier, ...],
        scanners: tuple[MatchScanner, ...],
        found: _Recorded,
        classification: ImpactClassification,
        rationale: str,
    ) -> MatchAdjudication:
        return MatchAdjudication(
            dependency=dependency.model_copy(
                update={
                    "classification": classification,
                    "evidence_level": DependencyEvidenceLevel.MANIFEST,
                    "impact_artifact": str(found.analysis.artifact_id),
                }
            ),
            aliases=aliases,
            scanners=scanners,
            outcome=MatchOutcome.NOT_AFFECTED,
            unverified=False,
            rationale=rationale,
        )

    def _range_statements(
        self, record: AdvisoryRecord, ecosystem: Ecosystem, name: str, version: Version
    ) -> tuple[RangeStatement, ...]:
        """Each source record's range for the package and whether it holds the version: the
        advisory and every alias its source relates, read as each states it."""
        # `record` joins every alias's packages; each source is read as it states itself
        own = self._require_lookup().record(record.identifier).data or record
        statements = []
        for source in self._source_records(own):
            package = _statements(source).get((ecosystem, name))
            if package is not None:
                statements.append(
                    RangeStatement(
                        source=source.source,
                        advisory=source.identifier,
                        vulnerable_range=package.vulnerable_range,
                        in_range=package.affects(version),
                    )
                )
        return tuple(sorted(statements, key=lambda s: (s.advisory, s.source, s.vulnerable_range)))

    def _answers(
        self,
        record: AdvisoryRecord,
        ecosystems: Sequence[Ecosystem],
        refs: Sequence[RepositoryRef],
    ) -> tuple[list[_Answer], dict[UUID, dict[_Member, _Recorded]]]:
        """Each ref's answer for one advisory (a row when it holds something to show, else only
        its state), and the verdict recorded for each package and version at each ref. The
        fleet read asks it for every tracked ref; adjudicating a commit's scanner matches asks
        it for that commit alone, so both answer by the same rules."""
        portfolio = self._require_portfolio()
        with self._uow as uow:
            sbom_ids = {r.manifest_sbom_id for r in refs if r.manifest_sbom_id is not None}
            pairs = uow.dependencies.package_ids_for_sboms(sbom_ids)
            packages_by_id = {p.id: p for p in uow.packages.list_by_ids({pid for _, pid in pairs})}
            # What the advisory says, matched to the stored packages the tracked SBOMs hold
            # (a package nothing tracked holds has no row to classify).
            wanted = _statements(record)
            named: dict[UUID, AffectedPackage] = {
                pid: wanted[(row.ecosystem, row.name)]
                for pid, row in packages_by_id.items()
                if pid is not None and (row.ecosystem, row.name) in wanted
            }
            # A package only a carrier holds (a base image, an internal library) is in no
            # tracked SBOM; resolve it directly so the reach can start from it.
            matched = {(row.ecosystem, row.name) for row in packages_by_id.values()}
            for key, statement in wanted.items():
                if key in matched:
                    continue
                found = uow.packages.find(*key)
                if found is not None and found.id is not None:
                    named[found.id] = statement
                    packages_by_id[found.id] = found
            eco_sboms = {
                sbom_id for sbom_id, pid in pairs if packages_by_id[pid].ecosystem in ecosystems
            }
            holding: defaultdict[UUID, list[Dependency]] = defaultdict(list)
            for d in uow.dependencies.list_for_packages_in_sboms(named, sbom_ids):
                holding[d.sbom_id].append(d)
        # Carriers: what each tracked ref reaches through a base image or an internal library
        # (the blast-radius walk) is held too — never a silent `not_imported`.
        carried: defaultdict[UUID, list[Dependency]] = defaultdict(list)
        for dep, ref_id, _ in self._reach(set(named)):
            if ref_id is not None:
                carried[ref_id].append(dep)
        # Each verdict speaks for the one package and version it analysed at this exact ref;
        # keyed so, it is applied only to that held pin (never to another package's, nor to a
        # version a rescan has since replaced).
        recorded: defaultdict[UUID, dict[_Member, _Recorded]] = defaultdict(dict)
        # one commit's answer reads only that commit's recorded analyses, not the fleet's
        only = refs[0].id if len(refs) == 1 else None
        # an advisory Core doesn't keep has no recorded analysis (a None filter reads every one)
        wanted = ImpactFilter(advisory_id=record.advisory_id, repository_ref_id=only)
        analysed = [] if record.advisory_id is None else self._recorded(wanted)
        for row in _latest(_scoped(analysed), None):
            by_member = recorded[row.analysis.repository_ref_id]
            member = _verdict_member(row)
            if member not in by_member or row.at > by_member[member].at:
                by_member[member] = row
        unprotected = set(ecosystems) - PROTECTED_ECOSYSTEMS
        gap_repos = {r.repository_id for r in refs if r.manifest_sbom_id is None}
        scanned = set(portfolio.scanned_lines(gap_repos))
        heads = portfolio.line_heads(gap_repos)

        answers: list[_Answer] = []
        unclassified: dict[UUID, RepositoryRef] = {}
        unproven: dict[UUID, RefImpact] = {}
        for ref in refs:
            assert ref.id is not None
            if ref.manifest_sbom_id is None:
                # stale: a head its line's earlier scan no longer describes; a shipped commit
                # the line has moved past was never scanned, so it is a gap to fill
                line = (ref.repository_id, ref.name or "")
                stale = line in scanned and ref.id in heads
                state = ImpactState.STALE if stale else ImpactState.NO_SBOM
                answers.append(_Answer(ref.id, state, gap=ImpactGap.SCAN))
            elif ref.manifest_sbom_assessment_id is None:
                # an SBOM given as a document is never replaced by a scan: no order closes it
                answers.append(
                    _Answer(
                        ref.id, ImpactState.COVERAGE_UNKNOWN, reason=_DOCUMENT, gap=ImpactGap.TOOL
                    )
                )
            elif ref.manifest_sbom_id in eco_sboms or ref.id in carried:
                row = self._classified_row(
                    ref,
                    holding.get(ref.manifest_sbom_id, []),
                    carried.get(ref.id, []),
                    named,
                    packages_by_id,
                    recorded.get(ref.id, {}),
                    unprotected,
                )
                if row.state in _SAFE:
                    unproven[ref.id] = row  # proven only once its coverage resolves
                else:
                    answers.append(_Answer.of(row))
            else:
                unclassified[ref.id] = ref
        by_id = {r.id: r for r in refs if r.id is not None}
        to_check = unclassified | {ref_id: by_id[ref_id] for ref_id in unproven}
        for ref_id, manifests in self._unresolved_in_ecosystems(to_check, ecosystems).items():
            ref = to_check[ref_id]
            if manifests is None:
                # a covered ecosystem this scan's probe never checked: a missing package (or
                # the rest of a safe answer) proves nothing until a current probe rescans it
                base = unproven.get(ref_id)
                if base is None:
                    answers.append(
                        _Answer(
                            ref_id,
                            ImpactState.COVERAGE_UNKNOWN,
                            reason=_UNCHECKED,
                            gap=ImpactGap.SCAN,
                        )
                    )
                else:
                    answers.append(
                        _Answer.of(
                            base.model_copy(
                                update={
                                    "state": ImpactState.COVERAGE_UNKNOWN,
                                    "reason": _UNCHECKED,
                                    "evidence": None,
                                    "gap": ImpactGap.SCAN,
                                }
                            )
                        )
                    )
            elif manifests:
                reason = ", ".join(sorted({m.path for m in manifests}))
                base = unproven.get(ref_id)
                answers.append(
                    _Answer.of(
                        base.model_copy(
                            update={
                                "state": ImpactState.UNRESOLVED_MANIFEST,
                                "reason": reason,
                                "gap": ImpactGap.REPOSITORY,
                            }
                        )
                        if base is not None
                        else RefImpact(
                            repository_ref_id=ref_id,
                            repository_id=ref.repository_id,
                            branch=ref.name,
                            sha=ref.sha,
                            state=ImpactState.UNRESOLVED_MANIFEST,
                            reason=reason,
                            gap=ImpactGap.REPOSITORY,
                        )
                    )
                )
            elif ref_id in unproven:
                answers.append(_Answer.of(unproven[ref_id]))
            elif unprotected:
                # syft's silence proves nothing where no coverage rule protects the ecosystem.
                named = ", ".join(sorted(str(e) for e in unprotected))
                answers.append(
                    _Answer(
                        ref_id,
                        ImpactState.UNDETERMINED,
                        reason=_ABSENCE_UNPROVEN + named,
                        gap=ImpactGap.TOOL,
                    )
                )
            else:
                answers.append(_Answer(ref_id, ImpactState.NOT_IN_ECOSYSTEM))

        return answers, recorded

    def _impact_record(self, advisory: AdvisoryIdentifier | UUID) -> AdvisoryRecord:
        if isinstance(advisory, UUID):
            with self._uow as uow:
                advisory = AdvisoryIdentifier(uow.advisories.get(advisory).identifier)
        record = self.find_advisory(advisory)
        if record is None:
            raise NotFoundError(f"advisory {advisory}: its source doesn't know it")
        return record

    def investigate(
        self,
        advisory: AdvisoryIdentifier | UUID,
        principal: Principal,
        repository_ids: Collection[UUID] | None = None,
    ) -> InvestigationPlan:
        """Queue what closes this advisory's gaps, core picking per repository: a scan when one
        is due, else the analysis when evidence is due, else nothing (the plan says why).
        Without `repository_ids`, every repository in the answer with a gap or evidence due;
        ids outside the answer are ignored. Orders join the advisory's running batch, else a
        new one, started on the first order to submit; work already open anywhere is not
        queued again."""
        record = self._impact_record(advisory)
        assert record.advisory_id is not None
        ops = self._require_ops()
        answer = self._answer(record, repository_ids)
        groups = [
            g
            for g in answer.repositories
            if repository_ids is not None
            or any(b.gap or _deepens(b.state, b.evidence, b.gap) for b in g.branches)
        ]
        # a repository the caller may not ask about is absent from the plan, learning nothing
        plans = tuple(p for p in self._plans(groups) if _may_ask(ops, principal, p))
        return InvestigationPlan(
            batch=self._queue(record, plans, principal, ops), repositories=plans
        )

    def chain(self, order: RunOrder, batch: RunBatch) -> None:
        """The `impact_investigate` completion hook: a finished scan queues the analysis into
        its batch when the repository's SBOMs hold a package the stored advisory names. It
        reads only what core keeps (no source fetch, no write): any version qualifies, and
        the analysis' own evidence_due gate decides whether a head is checked out."""
        if (
            order.asset != "manifest_sbom"
            or order.repository_id is None
            or order.state not in (OrderState.SUCCEEDED, OrderState.DEGRADED)
        ):
            return
        refs = self._inventory.list_refs(order.repository_id)
        sboms = {r.manifest_sbom_id for r in refs if r.manifest_sbom_id is not None}
        # the series is the canonical advisory id resolve kept
        advisory_id = UUID(batch.period.partition("/")[0])
        with self._uow as uow:
            links = uow.advisory_packages.list_for_advisory(advisory_id)
            named = {link.package_id for link in links}
            held = {package_id for _, package_id in uow.dependencies.package_ids_for_sboms(sboms)}
        if named & held:
            [(asset, priority)] = _INVESTIGATE_ASSETS[InvestigateAction.ANALYSIS]
            self._require_ops().follow_up(order, asset, priority)

    def _plans(self, groups: Sequence[RepositoryImpactGroup]) -> tuple[RepositoryPlan, ...]:
        wanted = {g.repository_id for g in groups}
        tracked = [r for r in self._require_portfolio().tracked_refs() if r.repository_id in wanted]
        due = self.manifest_scan_due(tracked)
        scan_due = {r.repository_id for r in tracked if r.id in due}
        plans = []
        for group in groups:
            gaps = {b.gap for b in group.branches}
            if group.repository_id in scan_due:
                action, reason = InvestigateAction.SCAN, InvestigateReason.SCAN_DUE
            elif any(_deepens(b.state, b.evidence, b.gap) for b in group.branches):
                action, reason = InvestigateAction.ANALYSIS, InvestigateReason.EVIDENCE_DUE
            elif ImpactGap.TOOL in gaps:
                action, reason = InvestigateAction.NONE, InvestigateReason.TOOL_GAP
            elif ImpactGap.REPOSITORY in gaps:
                action, reason = InvestigateAction.NONE, InvestigateReason.REPOSITORY_GAP
            else:
                action, reason = InvestigateAction.NONE, InvestigateReason.UP_TO_DATE
            plans.append(
                RepositoryPlan(repository_id=group.repository_id, action=action, reason=reason)
            )
        return tuple(plans)

    def evidence_due(
        self,
        repository_ref_ids: Collection[UUID],
        *,
        run_order_id: UUID | None = None,
    ) -> dict[UUID, tuple[AdvisoryIdentifier, ...]]:
        """Per commit, the advisories it still needs a verdict for — what the `impact_evidence`
        asset deepens: a degraded or inconclusive verdict is never due again until the
        Investigate running the given order reopens it. However many commits the pass holds,
        the source is read once per advisory and the rows in chunks of MAX_ORDER_QUERY_IDS."""
        asked = list(dict.fromkeys(repository_ref_ids))
        force = False
        if run_order_id is not None:
            batch = self._require_ops().batch_of(run_order_id)
            force = batch is not None and batch.kind == IMPACT_INVESTIGATE
        lookup = self._require_lookup()
        records: dict[AdvisoryIdentifier, AdvisoryRecord | None] = {}
        relations: dict[AdvisoryIdentifier, tuple[AdvisoryRecord, ...]] = {}

        def source_record(identifier: AdvisoryIdentifier) -> AdvisoryRecord | None:
            if identifier not in records:
                records[identifier] = lookup.record(identifier).data
            return records[identifier]

        def relations_of(record: AdvisoryRecord) -> tuple[AdvisoryRecord, ...]:
            if record.identifier not in relations:
                relations[record.identifier] = lookup.related(record).data
            return relations[record.identifier]

        return {
            ref_id: found
            for start in range(0, len(asked), MAX_ORDER_QUERY_IDS)
            for ref_id, found in self._dues_of(
                asked[start : start + MAX_ORDER_QUERY_IDS],
                force=force,
                source_record=source_record,
                relations_of=relations_of,
            ).items()
        }

    def _dues_of(
        self,
        repository_ref_ids: Sequence[UUID],
        *,
        force: bool,
        source_record: Callable[[AdvisoryIdentifier], AdvisoryRecord | None],
        relations_of: Callable[[AdvisoryRecord], tuple[AdvisoryRecord, ...]],
    ) -> dict[UUID, tuple[AdvisoryIdentifier, ...]]:
        """One bounded chunk of the gate's pass, read in one batch whatever it holds."""
        refs = {
            ref.id: ref
            for ref in self._inventory.list_refs_by_ids(repository_ref_ids)
            if ref.id is not None
        }
        due: dict[UUID, tuple[AdvisoryIdentifier, ...]] = {ref_id: () for ref_id in refs}
        sboms = {ref.manifest_sbom_id for ref in refs.values() if ref.manifest_sbom_id is not None}
        if not sboms:
            return due  # a commit with no SBOM has nothing due (a scan comes first)
        with self._uow as uow:  # one batched read, so the pass pays once whatever it holds
            held_of: defaultdict[UUID, list[Dependency]] = defaultdict(list)
            for dep in uow.dependencies.list_for_sboms(sboms):
                held_of[dep.sbom_id].append(dep)
            held = [dep for deps in held_of.values() for dep in deps]
            packages = {p.id: p for p in uow.packages.list_by_ids({d.package_id for d in held})}
            linked = (
                [
                    a
                    for a in uow.advisories.list_by_ids(
                        {
                            link.advisory_id
                            for link in uow.advisory_packages.list_for_packages(set(packages))
                        }
                    )
                    if a.id is not None
                ]
                if held
                else []
            )
            links = (
                uow.advisory_packages.list_for_advisories({a.id for a in linked}) if linked else []
            )
            packages |= {
                p.id: p for p in uow.packages.list_by_ids({link.package_id for link in links})
            }
            by_name: dict[str, UUID] = {a.identifier: a.id for a in linked}
            aliases: defaultdict[UUID, list[Advisory]] = defaultdict(list)
            for row in uow.advisories.list_aliases_of({a.id for a in linked}) if linked else []:
                aliases[row.alias_of_id].append(row)
                by_name[row.identifier] = row.alias_of_id
            identifiers = {a.id: a.identifier for a in linked}
            named_ids: defaultdict[UUID, set[UUID]] = defaultdict(set)
            for link in links:
                named_ids[link.advisory_id].add(link.package_id)
            statements: dict[UUID, dict[tuple[Ecosystem, str], AffectedPackage]] = {}
            for advisory in sorted(linked, key=lambda a: a.identifier):
                if advisory.alias_of_id is not None:
                    continue  # an alias rides its canonical advisory's report
                record = source_record(parse_advisory_identifier(advisory.identifier))
                if record is None:
                    raise NotFoundError(
                        f"advisory {advisory.identifier}: its source doesn't know it"
                    )
                if record.withdrawn:
                    continue
                named = [
                    r
                    for r in self._gate_records(
                        record, aliases[advisory.id], source_record, relations_of
                    )
                    if r.affected
                ]
                wanted = _statements(
                    record.model_copy(update={"affected": _joined_packages(record, named)})
                )
                if wanted:
                    statements[advisory.id] = wanted
            # the retry gate reads the columns: an advisory-bearing assessment whose
            # newest run degraded settles the head until a new head or an Investigate
            # reopens it — never re-queued unchanged, whatever the pass's size
            last: defaultdict[UUID, dict[UUID, tuple[tuple[datetime, UUID], str]]] = defaultdict(
                dict
            )
            for assessment in uow.assessments.list_for_refs(
                list(refs), AssessmentKind.IMPACT.value
            ):
                if assessment.advisory_id is None or assessment.advisory_id not in named_ids:
                    continue
                assert assessment.id is not None
                at = (assessment.occurred_at, assessment.id)
                newest_row = last[assessment.repository_ref_id]
                held = newest_row.get(assessment.advisory_id)
                if held is None or at > held[0]:
                    newest_row[assessment.advisory_id] = (at, assessment.status)
            verdicts_at: defaultdict[UUID, dict[UUID, dict[_Member, _Recorded]]] = defaultdict(dict)
            for assessment, artifact in self._log.documents(
                self._log.list_of(AssessmentKind.IMPACT, list(refs)),
                [ImpactAnalysisArtifact.schema],
            ):
                document = ImpactAnalysisArtifact.parse(stored_bytes(self._objects, artifact))
                advisory_id = by_name.get(document.metadata.cve)
                if advisory_id is None or advisory_id not in named_ids:
                    continue  # an analysis of an advisory this commit holds nothing of
                classification = ImpactClassification(document.repos[0].classification)
                assert assessment.id is not None and artifact.id is not None
                row = _Recorded(
                    (assessment.occurred_at, assessment.id),
                    AdvisoryIdentifier(document.metadata.cve),
                    document,
                    ImpactAnalysis(
                        assessment_id=assessment.id,
                        artifact_id=artifact.id,
                        repository_ref_id=assessment.repository_ref_id,
                        advisory_id=advisory_id,
                        classification=classification,
                    ),
                    assessment.status,
                )
                by_member = verdicts_at[assessment.repository_ref_id].setdefault(advisory_id, {})
                member = _verdict_member(row)
                known = by_member.get(member)
                if known is None or row.at > known.at:
                    by_member[member] = row
                if classification is ImpactClassification.INCONCLUSIVE:
                    newest_row = last[assessment.repository_ref_id]
                    if advisory_id not in newest_row or row.at >= newest_row[advisory_id][0]:
                        newest_row[advisory_id] = (row.at, ASSESSMENT_DEGRADED)
        stated = {
            advisory_id: {
                pid: wanted[(package.ecosystem, package.name)]
                for pid, package in packages.items()
                if (package.ecosystem, package.name) in wanted
            }
            for advisory_id, wanted in statements.items()
        }
        carriers: defaultdict[UUID, list[Dependency]] = defaultdict(list)
        for dep, ref_id, _ in self._reach({pid for wanted in stated.values() for pid in wanted}):
            if ref_id is not None:
                carriers[ref_id].append(dep)
        for ref_id, ref in refs.items():
            if ref.manifest_sbom_id is None:
                continue
            pins = held_of.get(ref.manifest_sbom_id, [])
            newest = last[ref_id]
            still_due: list[AdvisoryIdentifier] = []
            for advisory_id, found in stated.items():
                if (
                    not force
                    and (gone := newest.get(advisory_id)) is not None
                    and gone[1] == ASSESSMENT_DEGRADED
                ):
                    # a degraded run, or one whose verdict judged nothing: the tools left
                    # this head undecidable and a retry changes nothing
                    continue
                direct = [d for d in pins if d.package_id in found]
                direct_pins = {(d.package_id, d.version) for d in direct}
                for dep in (
                    *direct,
                    *(
                        d
                        for d in carriers.get(ref_id, [])
                        if d.package_id in found and (d.package_id, d.version) not in direct_pins
                    ),
                ):
                    package = packages[dep.package_id]
                    state, _, evidence, gap = self._pin_outcome(
                        Ecosystem(package.ecosystem),
                        package.name,
                        dep.version,
                        found[dep.package_id].affects(Version(dep.version)),
                        verdicts_at[ref_id].get(advisory_id, {}),
                    )
                    if _deepens(state, evidence, gap):
                        still_due.append(identifiers[advisory_id])
                        break
            due[ref_id] = tuple(still_due)
        return due

    def _gate_records(
        self,
        record: AdvisoryRecord,
        aliases: Sequence[Advisory],
        source_record: Callable[[AdvisoryIdentifier], AdvisoryRecord | None],
        relations_of: Callable[[AdvisoryRecord], tuple[AdvisoryRecord, ...]],
    ) -> list[AdvisoryRecord]:
        """`_source_records` for the due gate: the record and every alias record its group
        names, each as its source states it, every read coming through the pass's memos —
        and two differing copies of one record still raise."""
        seen: dict[AdvisoryIdentifier, AdvisoryRecord] = {}
        for candidate in (record, *relations_of(record)):
            _merge_record(seen, candidate)
        for row in aliases:
            if not is_advisory_identifier(row.identifier):
                continue
            found = source_record(parse_advisory_identifier(row.identifier))
            if found is None:
                continue
            for candidate in (found, *relations_of(found)):
                _merge_record(seen, candidate)
        return list(seen.values())

    def _queue(
        self,
        record: AdvisoryRecord,
        plans: Sequence[RepositoryPlan],
        principal: Principal,
        ops: OpsService,
    ) -> RunBatch | None:
        work = {
            p.repository_id: _INVESTIGATE_ASSETS[p.action]
            for p in plans
            if p.action in _INVESTIGATE_ASSETS
        }
        if not work:
            return None
        series = str(record.advisory_id)
        batch = ops.running_batch(IMPACT_INVESTIGATE, series)
        for repository_id in sorted(work, key=str):
            for asset, priority in work[repository_id]:
                # an open order anywhere (another batch, the scheduler) already does this work
                if ops.find_open(asset, repository_id) is not None:
                    continue
                # started on the first order to submit
                batch = batch or ops.start_batch(IMPACT_INVESTIGATE, series)
                try:
                    ops.submit(
                        OrderRequest(
                            asset=asset,
                            priority=priority,
                            repository_id=repository_id,
                        ),
                        principal,
                        batch=batch,
                    )
                except PolicyDenied as e:
                    # a gate can move between preflight and submit; the rest still queue
                    log.warning(
                        "investigate of %s skips repository %s: %s",
                        record.identifier,
                        repository_id,
                        e,
                    )
                    break
        return batch

    def _require_ops(self) -> OpsService:
        if self._ops is None:
            raise ConfigError("investigate needs the ops service (Context wires one)")
        return self._ops

    def _classified_row(
        self,
        ref: RepositoryRef,
        direct: Sequence[Dependency],
        carried: Sequence[Dependency],
        named: Mapping[UUID, AffectedPackage],
        packages: Mapping[UUID, Package],
        recorded: Mapping[_Member, _Recorded],
        unprotected: Collection[Ecosystem],
    ) -> RefImpact:
        held = [(d, False) for d in direct if d.package_id in named]
        direct_pins = {(d.package_id, d.version) for d, _ in held}
        # The reach includes direct holders; a carrier row is what the direct pin doesn't
        # already hold (a base image or internal library may ship another version).
        held += [
            (d, True)
            for d in carried
            if d.package_id in named and (d.package_id, d.version) not in direct_pins
        ]
        verdicts = [named[d.package_id].affects(Version(d.version)) for d, _ in held]
        evidence: DependencyEvidenceLevel | None = None
        gap: ImpactGap | None = None
        if not held:
            if unprotected:
                state, reason, gap = (
                    ImpactState.UNDETERMINED,
                    _ABSENCE_UNPROVEN + ", ".join(sorted(str(e) for e in unprotected)),
                    ImpactGap.TOOL,
                )
            else:
                state, reason = ImpactState.NOT_IMPORTED, None
        else:
            # Every held pin answers for itself, and the row is the worst of them: a verdict
            # for one package never clears another, an unorderable version is never safe.
            outcomes = [
                self._pin_outcome(
                    Ecosystem(packages[d.package_id].ecosystem),
                    packages[d.package_id].name,
                    d.version,
                    in_range,
                    recorded,
                )
                for (d, _), in_range in zip(held, verdicts, strict=True)
            ]
            state, reason, evidence, pin_gap = max(outcomes, key=lambda o: _ROW_RANK[o[0]])
            # a pin the read can't judge (an unusable verdict, an unorderable version) is
            # decided by reading the code — or by the tooling itself when its run degraded
            gap = pin_gap if state is ImpactState.UNDETERMINED else None
            unheld = _unproven(
                unprotected, {Ecosystem(packages[d.package_id].ecosystem) for d, _ in held}
            )
            if state in _SAFE and unheld:
                # the held pins are safe, but another of the advisory's ecosystems has no
                # coverage rule: its absence is unproven, so the answer isn't safe either
                state, reason, evidence, gap = (
                    ImpactState.UNDETERMINED,
                    _ABSENCE_UNPROVEN + ", ".join(unheld),
                    None,
                    ImpactGap.TOOL,
                )
        return RefImpact(
            repository_ref_id=ref.id,
            repository_id=ref.repository_id,
            branch=ref.name,
            sha=ref.sha,
            state=state,
            reason=reason,
            gap=gap,
            evidence=evidence,
            dependencies=tuple(
                AdvisoryDependency(
                    ecosystem=Ecosystem(packages[d.package_id].ecosystem),
                    name=packages[d.package_id].name,
                    version=Version(d.version),
                    vulnerable=v,
                    via=DependencyVia.TRANSITIVE if via else DependencyVia.DIRECT,
                )
                for (d, via), v in zip(held, verdicts, strict=True)
            ),
        )

    @staticmethod
    def _pin_outcome(
        ecosystem: Ecosystem,
        name: str,
        version: str,
        in_range: bool | None,
        recorded: Mapping[_Member, _Recorded],
    ) -> tuple[ImpactState, str | None, DependencyEvidenceLevel | None, ImpactGap | None]:
        """One held pin's answer, and what closes the gap when it can't be judged: an
        in-range pin takes the verdict recorded for exactly this package and version at
        this ref (else the manifest's likely_affected ceiling) — a degraded verdict judged
        nothing, so the ceiling stands and its note names what the run could not observe;
        an unorderable version takes only a reachability verdict recorded for it (the tool
        read the code, not the version), else it is undetermined; an out-of-range one rests
        on the manifest."""
        if in_range is None:
            found = _pin_record(ecosystem, name, version, recorded)
            state = _RECORDED_STATE.get(found.analysis.classification) if found else None
            if found is not None and state is not None:
                level = _recorded_evidence(found, state)
                if level is DependencyEvidenceLevel.SYMBOL:
                    return state, None, level, None
            if (
                found is not None
                and found.status == ASSESSMENT_DEGRADED
                and _owes_reachability(ecosystem, found)
            ):
                # the reachability tier the pin waited on failed: the tooling's gap to close
                return (
                    ImpactState.UNDETERMINED,
                    _degraded_note(found) or _UNORDERABLE,
                    None,
                    ImpactGap.TOOL,
                )
            return ImpactState.UNDETERMINED, _UNORDERABLE, None, ImpactGap.ANALYSIS
        if in_range is False:
            return ImpactState.VERSION_NOT_IN_RANGE, None, DependencyEvidenceLevel.MANIFEST, None
        found = _pin_record(ecosystem, name, version, recorded)
        if found is None or (
            found.status == ASSESSMENT_DEGRADED and _owes_reachability(ecosystem, found)
            # a run that judged nothing while its tooling ran keeps its own shape:
            # undetermined with an analysis's gap, the reason from the document
        ):
            # a run that observed nothing never overrides the manifest's ceiling; the note
            # names the tier the answer rests without
            return (
                ImpactState.LIKELY_AFFECTED,
                _degraded_note(found) if found is not None else None,
                DependencyEvidenceLevel.MANIFEST,
                None,
            )
        state = _RECORDED_STATE.get(found.analysis.classification)
        if state is None:
            return (
                ImpactState.UNDETERMINED,
                f"recorded {found.analysis.classification.value}",
                None,
                _gap(found.status, owed=_owes_reachability(ecosystem, found)),
            )
        return state, None, _recorded_evidence(found, state), None

    def _unresolved_in_ecosystems(
        self, refs: Mapping[UUID, RepositoryRef], ecosystems: Sequence[Ecosystem]
    ) -> dict[UUID, tuple[UnresolvedManifest, ...] | None]:
        """Each ref's unresolved manifests in the advisory's covered ecosystems, from the
        coverage of the scan that recorded its current SBOM; None when that scan's probe never
        checked one of them (an older probe's rules), so its silence is unknown. A scan
        holding no coverage, or bound to another SBOM, raises."""
        covered = [e for e in ecosystems if e in PROTECTED_ECOSYSTEMS]
        found: dict[UUID, tuple[UnresolvedManifest, ...] | None] = {}
        for ref_id, scan in self._probe_coverages(list(refs.values())).items():
            if refs[ref_id].manifest_sbom_assessment_id is None:
                raise IntegrityError(f"ref {ref_id} names no manifest scan")
            per = [scan.for_ecosystem(e) for e in covered]
            found[ref_id] = (
                None if any(g is None for g in per) else tuple(m for g in per for m in g or ())
            )
        return found

    def _reach(
        self, start: set[UUID], version: str | None = None
    ) -> list[tuple[Dependency, UUID | None, UUID | None]]:
        """(dependency, ref, image) for every SBOM row holding the packages (at `version`, when
        given) or what carries them; one round per hop: a base image, or an internal library."""
        portfolio = self._require_portfolio()
        with self._uow as uow:
            reached: dict[UUID, Dependency] = {}
            refs: dict[UUID, RepositoryRef] = {}
            started: set[UUID] = set()
            while start:
                found = [
                    d
                    for d in uow.dependencies.list_for_packages(start)
                    if version is None or started or d.version == version
                ]
                started |= start
                reached |= {d.id: d for d in found if d.id is not None}
                sboms = {d.sbom_id for d in found}
                built = portfolio.list_refs_by_manifest(sboms)
                refs |= {r.id: r for r in built if r.id is not None}
                carriers = uow.packages.list_with_sboms(
                    sboms
                ) + uow.packages.list_from_repositories({r.repository_id for r in built})
                start = {p.id for p in carriers if p.id is not None} - started
            images = uow.images.list_with_sboms({d.sbom_id for d in reached.values()})
        holders: dict[UUID, list[tuple[UUID | None, UUID | None]]] = defaultdict(list)
        for ref in refs.values():
            assert ref.manifest_sbom_id is not None
            holders[ref.manifest_sbom_id].append((ref.id, None))
        for image in images:
            assert image.sbom_id is not None
            holders[image.sbom_id].append((image.repository_ref_id, image.id))
        return [
            (d, ref_id, image_id)
            for d in reached.values()
            for ref_id, image_id in holders[d.sbom_id]
        ]

    def dependencies(self, repository_ref_id: UUID) -> list[RefDependency]:
        """The packages in the commit's manifest SBOM, by ecosystem, name and version. A commit
        with none ingested raises: unknown is never read as no dependencies."""
        return self.manifest_dependencies(repository_ref_id)[1]

    def manifest_dependencies(
        self, repository_ref_id: UUID
    ) -> tuple[RepositoryRef, list[RefDependency]]:
        """Observed dependency rows with the ref snapshot that identifies their scan."""
        with self._uow as uow:
            ref = self._inventory.get_ref(repository_ref_id)
            if ref.manifest_sbom_id is None:
                raise NoManifestSbomError(repository_ref_id)
            return ref, _sbom_packages(uow, ref.manifest_sbom_id)

    def manifest_packages(self, refs: Collection[RepositoryRef]) -> dict[UUID, list[Package]]:
        """The distinct packages in each commit's manifest SBOM, by ref id, read in bounded
        batches. A commit with none ingested raises, as `dependencies` does."""
        sboms: dict[UUID, UUID] = {}
        for ref in refs:
            if ref.manifest_sbom_id is None:
                raise NoManifestSbomError(ref.id)  # type: ignore[arg-type]
            sboms[ref.id] = ref.manifest_sbom_id  # type: ignore[index]
        with self._uow as uow:
            pairs = uow.dependencies.package_ids_for_sboms(set(sboms.values()))
            packages = {p.id: p for p in uow.packages.list_by_ids({p for _, p in pairs})}
        held: defaultdict[UUID, list[Package]] = defaultdict(list)
        for sbom_id, package_id in pairs:
            held[sbom_id].append(packages[package_id])
        return {ref_id: held[sbom_id] for ref_id, sbom_id in sboms.items()}

    def image_dependencies(self, digest: str) -> list[RefDependency]:
        """The packages in the image's SBOM (OS packages included), ordered as `dependencies`.
        An image unknown or without an SBOM raises: unknown is never read as no packages."""
        with self._uow as uow:
            image = uow.images.find_by_digest(digest)
            if image is None or image.sbom_id is None:
                raise NoImageSbomError(digest)
            return _sbom_packages(uow, image.sbom_id)

    def find_package(self, ecosystem: Ecosystem, name: str) -> Package | None:
        """The package stored under the name (compared as the ecosystem normalises it)."""
        with self._uow as uow:
            return uow.packages.find(ecosystem, package_name(ecosystem, name))

    def dependents(self, package_id: UUID, version: str | None = None) -> list[UUID]:
        """Commits observed holding the package (optionally at `version`), directly or through
        images or libraries. Commits whose manifest coverage is `coverage_unknown` can be
        missing."""
        with self._uow as uow:
            uow.packages.get(package_id)
        reached = self._reach({package_id}, version)
        return sorted({ref_id for _, ref_id, _ in reached if ref_id is not None})

    def image_dependents(
        self, package_id: UUID, version: str | None = None
    ) -> list[AffectedDependency]:
        """The images whose SBOMs ship the package (at `version`, when given), each with the row
        that reaches it: the package itself, or a base image or internal library carrying it."""
        with self._uow as uow:
            uow.packages.get(package_id)
        return [
            AffectedDependency(
                repository_ref_id=ref_id,
                image_id=image_id,
                dependency=d,
                vulnerable=d.package_id == package_id,
            )
            for d, ref_id, image_id in self._reach({package_id}, version)
            if image_id is not None
        ]

    def impacts(self, filter: ImpactFilter, page: PageRequest) -> Page[ImpactAnalysis]:
        """Recorded impact analyses, newest first; aliases of the advisory count as it."""
        after = page.position()
        rows = sorted(self._recorded(filter), key=lambda r: r.at, reverse=True)
        kept = [r for r in rows if after is None or r.at < after][: page.limit + 1]
        at = {r.analysis.assessment_id: r.at for r in kept}
        return Page.of([r.analysis for r in kept], page.limit, key=lambda a: at[a.assessment_id])

    def export_impacts(self, identifier: AdvisoryIdentifier | UUID) -> ImpactExport:
        """Export kept evidence for one advisory, without refreshing its source."""
        with self._uow as uow:
            known = (
                uow.advisories.get(identifier)
                if isinstance(identifier, UUID)
                else uow.advisories.find_by_identifier(parse_advisory_identifier(identifier))
            )
            if known is None:
                raise NotFoundError(f"advisory {identifier}: no recorded advisory")
            canonical = uow.advisories.get(known.alias_of_id) if known.alias_of_id else known
        assert canonical.id is not None
        rows = sorted(
            _latest(_scoped(self._recorded(ImpactFilter(advisory_id=canonical.id))), None),
            key=lambda row: row.at,
            reverse=True,
        )
        exported = []
        documents = TypeAdapter(dict[str, JsonValue])
        repo_documents = TypeAdapter(list[dict[str, JsonValue]])
        for row in rows:
            [entry] = row.doc.repos
            metadata = row.doc.metadata
            document = documents.validate_json(row.doc.payload)
            [native] = repo_documents.validate_python(document["repos"])
            ref, repository = self._inventory.resolve(row.analysis.repository_ref_id)
            exported.append(
                ImpactExportRepo(
                    **row.analysis.model_dump(),
                    repo=entry.repo,
                    repository_url=repository.url,
                    sha=ref.sha,
                    ecosystem=Ecosystem(metadata.ecosystem) if metadata.ecosystem else None,
                    module=metadata.module,
                    version=entry.version,
                    evidence=ImpactEvidence.model_validate(native["evidence"]),
                    document=document,
                )
            )
        return ImpactExport(
            advisory_id=canonical.id,
            advisory=AdvisoryIdentifier(canonical.identifier),
            generated_at=self._clock.now(),
            commits=len({row.repository_ref_id for row in exported}),
            analyses=len(exported),
            classifications={
                verdict: sum(row.classification == verdict for row in exported)
                for verdict in ImpactClassification
            },
            repos=tuple(exported),
        )

    _SUMMARY_BUCKET: ClassVar[Mapping[ImpactClassification, ImpactClassification]] = {
        ImpactClassification.AFFECTED: ImpactClassification.AFFECTED,
        ImpactClassification.LIKELY_AFFECTED: ImpactClassification.LIKELY_AFFECTED,
        ImpactClassification.INCONCLUSIVE: ImpactClassification.INCONCLUSIVE,
        ImpactClassification.NOT_OBSERVED: ImpactClassification.NOT_OBSERVED,
        ImpactClassification.VERSION_NOT_IN_RANGE: ImpactClassification.NOT_OBSERVED,
        ImpactClassification.NOT_IMPORTED: ImpactClassification.NOT_OBSERVED,
    }

    def summary(self, filter: ExposureFilter, group_by: ExposureDimension) -> list[ExposureRollup]:
        """The latest complete preparation of each commit for each advisory (as of `as_of`),
        counted per group at its bucket, largest first: the three safe verdicts merge into
        `not_observed` (the four-bucket ruling — the drill-down answer keeps the full
        split); everything else keeps its own bucket. A commit counts in each product that
        ships it."""
        if group_by == ExposureDimension.ADVISORY and filter.ecosystem is None:
            # record_scope lands a run whole at its preparation time, so the advisory
            # rollup reads rows alone — one indexed query, never a document parse
            return self._summary_by_advisory(filter)
        every = _scoped(self._advisory_rows(filter))
        latest = [r for r in _latest(every, filter.as_of) if _of(r, filter)]
        groups: defaultdict[str | None, list[_Recorded]] = defaultdict(list)
        for row in _worst(latest) if group_by == ExposureDimension.CLASSIFICATION else latest:
            for key in self._exposure_keys(row, group_by):
                # a CLASSIFICATION group is a bucket: the worst verdict's own mapping
                groups[
                    self._SUMMARY_BUCKET[ImpactClassification(key)].value
                    if group_by == ExposureDimension.CLASSIFICATION
                    else key
                ].append(row)
        return sorted(
            (
                ExposureRollup.of(
                    [self._SUMMARY_BUCKET[r.analysis.classification] for r in _worst(found)],
                    key=key,
                )
                for key, found in groups.items()
            ),
            key=lambda r: (-r.commits, r.key is None, r.key or ""),
        )

    def _summary_by_advisory(self, filter: ExposureFilter) -> list[ExposureRollup]:
        """`summary`'s advisory rollup from the rows alone: the newest run per (advisory,
        commit) is the rows sharing its preparation time, its members' verdicts read from
        findings and status, and the clean remainder derives. The document path answers
        the ecosystem filter and every other grouping."""
        with self._uow as uow:
            advisory_id = None
            if filter.advisory_id is not None:
                named = uow.advisories.get(filter.advisory_id)
                advisory_id = named.alias_of_id or named.id
            rows = uow.assessments.impact_summary(
                advisory_id=advisory_id,
                repository_ids=filter.repository_ids,
                as_of=filter.as_of,
            )
        return sorted(
            (
                ExposureRollup(
                    key=row.identifier,
                    commits=row.commits,
                    exposed=row.affected + row.likely_affected + row.undetermined,
                    affected=row.affected,
                    by_classification={
                        classification: count
                        for classification, count in {
                            ImpactClassification.AFFECTED: row.affected,
                            ImpactClassification.LIKELY_AFFECTED: row.likely_affected,
                            ImpactClassification.INCONCLUSIVE: row.undetermined,
                            ImpactClassification.NOT_OBSERVED: row.not_affected,
                        }.items()
                        if count
                    },
                )
                for row in rows
            ),
            key=lambda r: (-r.commits, r.key is None, r.key or ""),
        )

    def timeline(self, filter: ExposureFilter, bucket: TimeBucket) -> list[ExposureSeriesPoint]:
        """`summary`'s counts standing at each bucket's end, from the first analysis to `as_of`
        (else the last analysis); `analysed` counts the analyses recorded within the bucket."""
        every = [r for r in self._advisory_rows(filter) if _by(r, filter.as_of)]
        rows = [r for r in every if _of(r, filter)]
        if not rows:
            return []
        end = filter.as_of or max(r.at[0] for r in every)
        points = []
        window = bucket.window_of(min(r.at[0] for r in rows))
        parsed = _scoped(every)  # once: each bucket re-reads which run stands, not the scopes
        while window.start <= end:
            standing = _worst(
                [r for r in _latest(parsed, min(window.end - _TICK, end)) if _of(r, filter)]
            )
            points.append(
                ExposureSeriesPoint.of(
                    [r.analysis.classification for r in standing],
                    bucket=window.start,
                    analysed=sum(window.start <= r.at[0] < window.end for r in rows),
                )
            )
            window = bucket.window_of(window.end)
        return points

    def _advisory_rows(self, filter: ExposureFilter) -> list[_Recorded]:
        # every ecosystem: a preparation scope is complete only with all its members
        rows = self._recorded(ImpactFilter(advisory_id=filter.advisory_id))
        if filter.repository_ids is None:
            return rows
        wanted = set(filter.repository_ids)
        distinct = {r.analysis.repository_ref_id for r in rows}
        with self._uow as uow:
            owners = {r.id: r.repository_id for r in uow.repository_refs.list_by_ids(distinct)}
        return [r for r in rows if owners.get(r.analysis.repository_ref_id) in wanted]

    def _exposure_keys(self, row: _Recorded, group_by: ExposureDimension) -> list[str | None]:
        meta = row.doc.metadata
        if group_by == ExposureDimension.PRODUCT:
            shipping = self._require_portfolio().list_products_shipping(
                row.analysis.repository_ref_id
            )
            return [p.slug for p in shipping] or [None]
        if group_by == ExposureDimension.REPOSITORY:
            return [self._inventory.resolve(row.analysis.repository_ref_id)[1].url]
        return [
            {
                ExposureDimension.ADVISORY: row.identifier,
                ExposureDimension.PACKAGE: f"{meta.ecosystem}/{meta.module}",
                ExposureDimension.ECOSYSTEM: meta.ecosystem,
                ExposureDimension.CLASSIFICATION: row.analysis.classification,
            }[group_by]
        ]

    def _recorded(self, filter: ImpactFilter) -> list[_Recorded]:
        refs = None if filter.repository_ref_id is None else [filter.repository_ref_id]
        held = [
            (
                assessment,
                artifact,
                ImpactAnalysisArtifact.parse(stored_bytes(self._objects, artifact)),
            )
            for assessment, artifact in self._log.documents(
                self._log.list_of(AssessmentKind.IMPACT, refs), [ImpactAnalysisArtifact.schema]
            )
        ]
        with self._uow as uow:
            named = None if filter.advisory_id is None else uow.advisories.get(filter.advisory_id)
            wanted = None if named is None else named.alias_of_id or named.id
            canonical = {}
            unkept = set()
            for cve in {doc.metadata.cve for _, _, doc in held}:
                known = uow.advisories.find_by_identifier(cve)
                if known is None:
                    # The partial-seed state: analyses name CVEs the registry has not
                    # kept yet. Skipping them (with the warning) keeps every other
                    # analysis readable instead of failing the whole section.
                    unkept.add(cve)
                    continue
                canonical[cve] = (
                    uow.advisories.get(known.alias_of_id) if known.alias_of_id else known
                )
        if unkept:
            log.warning(
                "impact analyses name %d advisories the registry never kept, skipped: %s",
                len(unkept),
                ", ".join(sorted(unkept)),
            )
        rows = []
        for assessment, artifact, doc in held:
            advisory = canonical.get(doc.metadata.cve)
            if advisory is None:
                continue
            classification = ImpactClassification(doc.repos[0].classification)
            if wanted not in (None, advisory.id) or filter.classification not in (
                None,
                classification,
            ):
                continue
            assert assessment.id is not None and artifact.id is not None
            assert assessment.repository_ref_id is not None and advisory.id is not None
            filed = (
                self._require_findings().occurrences(assessment_id=assessment.id)
                if classification == ImpactClassification.AFFECTED
                else []
            )
            analysis = ImpactAnalysis(
                assessment_id=assessment.id,
                artifact_id=artifact.id,
                repository_ref_id=assessment.repository_ref_id,
                advisory_id=advisory.id,
                classification=classification,
                finding_id=filed[0].finding_id if filed else None,
            )
            rows.append(
                _Recorded(
                    (assessment.occurred_at, assessment.id),
                    advisory.identifier,
                    doc,
                    analysis,
                    assessment.status,
                )
            )
        return rows

    def vex_status(self, advisory: AdvisoryIdentifier, product_id: UUID) -> VexStatus | None:
        """NEED(provider: per-advisory CSAF VEX documents; inventory: vendor product ids)."""
        raise ConfigError(
            "vex_status: NEED(provider: a per-advisory CSAF VEX document source; inventory: a "
            f"product's vendor product ids) - neither is modelled, so {advisory} for product "
            f"{product_id} can't be answered"
        )

    def _require_findings(self) -> FindingService:
        if self._finding_service is None:
            raise ConfigError("finding reads need the finding service (Context wires it)")
        return self._finding_service

    def _require_portfolio(self) -> PortfolioService:
        if self._portfolio is None:
            raise ConfigError("dependency reads and SBOM intake need the portfolio service")
        return self._portfolio

    def feed_status(self, feed: FeedName) -> FeedStatus:
        max_age = self._feeds.get(feed).max_age
        with self._uow as uow:
            latest = uow.feed_snapshots.latest(feed)
        fetched_at = latest.retrieved_at if latest is not None else None
        return FeedStatus(name=feed, fetched_at=fetched_at, max_age=max_age)

    def feed_statuses(self) -> list[FeedStatus]:
        """Every whole-file feed's age, then each advisory document source's kept manifest
        (`<source>-documents`) once it has one: a refresh that stops working goes stale."""
        feeds = [self.feed_status(FeedName(f)) for f in self._feeds.names()]
        return [*feeds, *self._document_feed_statuses()]

    def _document_feed_statuses(self) -> list[FeedStatus]:
        sources = [s for s in _ADVISORY_DOCUMENT_SOURCES if s in self._feed_sources.names()]
        with self._uow as uow:
            latest = {s: uow.feed_snapshots.latest(_documents_feed(s)) for s in sources}
            built = uow.feed_snapshots.latest(ADVISORY_CVSS_FEED) if sources else None
        ages = {s: self._feed_sources.get(s).max_age for s in sources}
        statuses = [
            FeedStatus(
                name=_documents_feed(source),
                fetched_at=snapshot.retrieved_at,
                max_age=ages[source],
                refresh=_REFRESH_DOCUMENTS,
            )
            for source, snapshot in latest.items()
            if snapshot is not None
        ]
        if built is not None:
            statuses.append(self._build_status(built, latest, min(ages.values())))
        return statuses

    def _build_status(
        self,
        built: FeedSnapshot,
        documents: Mapping[str, FeedSnapshot | None],
        max_age: timedelta,
    ) -> FeedStatus:
        """The build is as old as its oldest source's documents; an unreadable build, or one a
        source with names to score gave nothing, has no fresh time at all."""
        with self._uow as uow:
            build = self._advisory_cvss.parsed(uow, built)
        missing = [] if build is None else [u for u in build.unreadable if u.endswith("-documents")]
        error = (
            "the latest build is unreadable"
            if build is None
            else f"no readable documents from {', '.join(missing)}"
            if missing
            else None
        )
        times = [built.retrieved_at, *(s.retrieved_at for s in documents.values() if s is not None)]
        return FeedStatus(
            name=ADVISORY_CVSS_FEED,
            fetched_at=None if error else min(times),
            max_age=max_age,
            last_error=error,
            refresh=_REFRESH_DOCUMENTS,
        )

    def feed_payload(self, feed: FeedName) -> bytes | None:
        """The latest snapshot's bytes; None when the feed was never fetched."""
        with self._uow as uow:
            latest = uow.feed_snapshots.latest(feed)
            artifact = None if latest is None else self._log.get_artifact(latest.artifact_id)
        return None if artifact is None else stored_bytes(self._objects, artifact)

    def exploit_signals(self, identifiers: Sequence[AdvisoryIdentifier]) -> list[ExploitSignal]:
        """EPSS and KEV for each identifier, from the latest snapshot of each feed."""
        epss = epss_scores(self._required_payload(EPSS))
        kev = kev_entries(self._required_payload(KEV))
        signals = []
        for identifier in dict.fromkeys(identifiers):
            score, percentile = epss.get(identifier, (None, None))
            added, ransomware = kev.get(identifier, (None, None))
            signals.append(
                ExploitSignal(
                    identifier=identifier,
                    epss=score,
                    epss_percentile=percentile,
                    kev_added=added,
                    kev_ransomware=ransomware,
                )
            )
        return signals

    def exploit_context(
        self,
        artifacts: Mapping[str, bytes],
        repository: HttpsRepoUrl | None = None,
        deployed: Collection[HttpsRepoUrl] | None = None,
    ) -> ExploitContext:
        """EPSS and KEV for the CVEs each artifact's items name, and the repository's reach;
        `deployed` is a lab cluster's workload inventory, when one was taken."""
        found = {label: _cve_items(label, raw) for label, raw in artifacts.items()}
        cves = sorted({c for _, items in found.values() for _, cs in items for c in cs})
        signals = {s.identifier: s for s in self.exploit_signals(cves)}
        return ExploitContext(
            artifacts=tuple(
                ArtifactSignals(
                    source=label,
                    list_key=key,
                    items_scanned=len(items),
                    items=tuple(
                        ItemSignals(item=item, signals=tuple(signals[c] for c in cs))
                        for item, cs in items
                        if cs
                    ),
                )
                for label, (key, items) in found.items()
            ),
            reach=None if repository is None else self._repository_reach(repository, deployed),
            feeds=(self.feed_status(EPSS), self.feed_status(KEV)),
        )

    def _repository_reach(
        self, url: HttpsRepoUrl, deployed: Collection[HttpsRepoUrl] | None
    ) -> RepositoryReach:
        portfolio = self._require_portfolio()
        repo = portfolio.find_repository(url)
        reach = RepositoryReach(
            repository=str(url),
            registered=repo is not None,
            deployed=None if deployed is None else url in deployed,
        )
        if repo is None or repo.id is None:
            return reach
        return reach.model_copy(
            update={
                "products": tuple(sorted(p.name for p in portfolio.list_products_of(repo.id))),
                "owner_teams": tuple(sorted(t.name for t in portfolio.list_owners(repo.id))),
            }
        )

    def source_document(self, source: str, identifier: str) -> bytes:
        """A registered feed source's document for one identifier, as it serves it now; nothing
        is kept (`find_advisory` is the OSV record analysis works from)."""
        return self._feed_source(source).document(identifier).data

    def _feed_source(self, source: str) -> FeedSource:
        if source not in self._feed_sources.names():
            raise NotFoundError(
                f"feed source {source}: not registered "
                f"({', '.join(self._feed_sources.names()) or 'none registered'})"
            )
        return self._feed_sources.get(source)

    def refresh_documents(
        self, source: str, identifiers: Sequence[str], run_order_id: UUID | None = None
    ) -> DocumentRefresh:
        """Snapshot a manifest of exactly these identifiers' documents, a failed fetch keeping the
        last one; nothing fetched (or nothing asked) raises and writes nothing."""
        provider = self._feed_source(source)
        wanted = list(dict.fromkeys(map(_canonical, identifiers)))
        if not wanted:
            raise ValidationError(f"{source}: no identifiers to refresh documents for")
        previous = self.document_manifest(source)
        held = {} if previous is None else previous.documents
        documents: dict[str, FeedDocument] = {}
        fetched: list[str] = []
        failed: list[DocumentFailure] = []
        carried: list[str] = []
        for identifier in wanted:
            last = held.get(identifier)
            try:
                entry = self._fetch_document(source, provider, identifier)
            except (ServiceError, ValidationError) as e:
                error = _redacted(str(e))
                log.warning("%s: %s not fetched: %s", source, identifier, error)
                failed.append(DocumentFailure(identifier=identifier, error=error))
                if last is not None and self._still_held(source, last):
                    documents[identifier] = last
                    carried.append(identifier)
                continue
            # unchanged content keeps its first fetch time, so an unchanged refresh is the same
            # manifest bytes (one artifact, and a retry the snapshot check recognizes)
            unchanged = last is not None and last.digest == entry.digest
            documents[identifier] = last if unchanged and last is not None else entry
            fetched.append(identifier)
        if not fetched:
            raise ServiceError(
                f"{source}: no document fetched ({len(failed)} failed, each logged; "
                f"first: {failed[0].error})"
            )
        raw = FeedDocumentManifest(source=source, documents=documents).to_bytes()
        key = ObjectKey.parse(f"feeds/{source}/manifests/{sha256_hex(raw)}.json")
        self._snapshot(_documents_feed(source), key, raw, run_order_id)
        return DocumentRefresh(
            source=source, fetched=tuple(fetched), failed=tuple(failed), carried=tuple(carried)
        )

    def document_manifest(self, source: str) -> FeedDocumentManifest | None:
        """The source's latest document manifest; None before its first refresh."""
        with self._uow as uow:
            latest = uow.feed_snapshots.latest(_documents_feed(source))
        if latest is None:
            return None
        artifact = self._log.get_artifact(latest.artifact_id)
        manifest = FeedDocumentManifest.from_bytes(stored_bytes(self._objects, artifact))
        if manifest.source != source:
            feed = _documents_feed(source)
            raise ValidationError(f"{feed}: its manifest is {manifest.source}'s")
        return manifest

    def stored_document(self, source: str, identifier: str) -> StoredDocument | None:
        """The identifier's document as the source's latest refresh kept it, checked against its
        digest; None when that manifest doesn't name it. Never fetched."""
        key = _canonical(identifier)
        manifest = self.document_manifest(source)
        entry = None if manifest is None else manifest.documents.get(key)
        if entry is None:
            return None
        ref = self._objects.stat(_document_object(source, entry.digest))
        return StoredDocument(
            source=source,
            identifier=key,
            digest=entry.digest,
            acquired_at=entry.acquired_at,
            data=self._objects.get(replace(ref, sha256=entry.digest)),
        )

    def _still_held(self, source: str, entry: FeedDocument) -> bool:
        """Whether the store still holds the entry's exact bytes, so it may be carried forward."""
        try:
            ref = self._objects.stat(_document_object(source, entry.digest))
            self._objects.get(replace(ref, sha256=entry.digest))
        except (NotFoundError, IntegrityError):
            return False
        return True

    def _fetch_document(self, source: str, provider: FeedSource, identifier: str) -> FeedDocument:
        result = provider.document(identifier)
        try:
            body = json.loads(result.data)
        except ValueError as e:
            raise ValidationError(f"{source}: {identifier}: not a JSON document") from e
        if not isinstance(body, dict):
            raise ValidationError(f"{source}: {identifier}: not a JSON object")
        ref = self._objects.put(_document_object(source, sha256_hex(result.data)), result.data)
        return FeedDocument(digest=ref.sha256, acquired_at=result.acquisition.acquired_at)

    def _snapshot(self, feed: str, key: ObjectKey, raw: bytes, run_order_id: UUID | None) -> None:
        """Record the bytes and the feed's snapshot; the retry checks run after the artifact
        insert, which serializes writers of the kind, so concurrent refreshes see each other."""
        ref = self._objects.put(key, raw)
        with self._uow as uow:
            artifact = record_artifact(
                uow, Artifact(digest=ref.sha256, kind=FEED_ARTIFACT_KIND, uri=str(ref.key))
            )
            assert artifact.id is not None
            latest = uow.feed_snapshots.latest(feed)
            if run_order_id is not None and latest is not None:
                if latest.run_order_id == run_order_id and latest.artifact_id == artifact.id:
                    return  # a retry that kept the same bytes
                if latest.run_order_id != run_order_id and uow.feed_snapshots.for_run_order(
                    feed, run_order_id
                ):
                    return  # a late retry of an order a newer one has superseded
            now = self._clock.now()
            # strictly after the latest, so a clock that stepped back can't hide this manifest
            if latest is not None and now <= latest.retrieved_at:
                now = latest.retrieved_at + timedelta(milliseconds=1)  # SQLite keeps milliseconds
            uow.feed_snapshots.add(
                FeedSnapshot(
                    run_order_id=run_order_id, artifact_id=artifact.id, feed=feed, retrieved_at=now
                )
            )
            uow.commit()

    def _required_payload(self, feed: FeedName) -> bytes:
        payload = self.feed_payload(feed)
        if payload is None:
            raise NotFoundError(f"feed {feed}: never fetched; refresh it first")
        return payload


_Items = list[tuple[str | None, list[AdvisoryIdentifier]]]


def _cve_items(label: str, raw: bytes) -> tuple[str | None, _Items]:
    """The artifact's item list key and, per item, its id and the CVEs named anywhere in it."""
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise ValidationError(f"{label}: not a JSON document: {e}") from e
    if not isinstance(doc, dict):
        raise ValidationError(f"{label}: expected a JSON object")
    key = next((k for k in _ITEM_LISTS if isinstance(doc.get(k), list)), None)
    return key, [
        (
            next((str(i[k]) for k in _ITEM_KEYS if isinstance(i, dict) and i.get(k)), None),
            [AdvisoryIdentifier(str(c)) for c in CveId.find_all(json.dumps(i))],
        )
        for i in (doc[key] if key else [])
    ]


def _by(row: _Recorded, until: datetime | None) -> bool:
    return until is None or row.at[0] <= until


def _of(row: _Recorded, filter: ExposureFilter) -> bool:
    return filter.ecosystem in (None, row.doc.metadata.ecosystem)


_Member = tuple[str, str, str | None]


_RECORD_COMPARE_EXCLUDE = {"source", "advisory_id"}


def _merge_record(
    seen: dict[AdvisoryIdentifier, AdvisoryRecord], candidate: AdvisoryRecord
) -> bool:
    """One source's copy of a record: a differing copy of one already seen raises; True when
    it was new."""
    prior = seen.get(candidate.identifier)
    if prior is not None:
        if prior.model_dump(exclude=_RECORD_COMPARE_EXCLUDE) != candidate.model_dump(
            exclude=_RECORD_COMPARE_EXCLUDE
        ):
            raise ValidationError(
                f"{prior.source} and {candidate.source}: conflicting advisory records"
            )
        return False
    seen[candidate.identifier] = candidate
    return True


def _verdict_member(row: _Recorded) -> _Member:
    """The package and version a recorded verdict analysed, in the stored package spelling."""
    ecosystem = Ecosystem(row.doc.metadata.ecosystem or Ecosystem.GO.value)
    return (
        str(ecosystem),
        package_name(ecosystem, row.doc.metadata.module),
        row.doc.repos[0].version,
    )


@dataclass(frozen=True)
class _Answer:
    """One ref's answer for an advisory: its state, and the row when it has one to show."""

    ref_id: UUID
    state: ImpactState
    row: RefImpact | None = None
    reason: str | None = None  # why a gap with no detail row can't be judged
    gap: ImpactGap | None = None

    @classmethod
    def of(cls, row: RefImpact) -> _Answer:
        return cls(row.repository_ref_id, row.state, row, row.reason, row.gap)


def _may_ask(ops: OpsService, principal: Principal, plan: RepositoryPlan) -> bool:
    """Whether the caller may ask for the plan's work, or, with nothing planned, for any
    investigate work on its repository."""
    work = _INVESTIGATE_ASSETS.get(plan.action)
    options = [work] if work else _INVESTIGATE_ASSETS.values()
    return any(_may_queue(ops, principal, plan.repository_id, o) for o in options)


def _may_queue(
    ops: OpsService,
    principal: Principal,
    repository_id: UUID,
    work: Sequence[tuple[AssetName, int]],
) -> bool:
    try:
        return all(
            ops.preflight(PreflightRequest(asset=a, repository_id=repository_id), principal).allowed
            for a, _ in work
        )
    except PolicyDenied:
        return False


def _deepens(
    state: ImpactState, evidence: DependencyEvidenceLevel | None, gap: ImpactGap | None
) -> bool:
    """Whether an analysis at the head would deepen this branch's answer: it rests on the
    manifest alone (`likely_affected`), or on a recorded verdict the read can't use."""
    manifest_only = evidence in (None, DependencyEvidenceLevel.MANIFEST)
    return (state is ImpactState.LIKELY_AFFECTED and manifest_only) or gap is ImpactGap.ANALYSIS


def _verdict(answers: Sequence[_Answer]) -> ImpactVerdict:
    """The headline: affected outranks every gap (a shipped vulnerable version is actionable
    now); not affected needs every branch judged; nothing tracked is under investigation."""
    if any(a.state in (ImpactState.AFFECTED, ImpactState.LIKELY_AFFECTED) for a in answers):
        return ImpactVerdict.AFFECTED
    gaps = {a.gap for a in answers} - {None}
    if not answers or gaps & {ImpactGap.SCAN, ImpactGap.ANALYSIS}:
        return ImpactVerdict.UNDER_INVESTIGATION
    return ImpactVerdict.PARTIAL if gaps else ImpactVerdict.NOT_AFFECTED


@dataclass(frozen=True)
class _Scoped:
    """A recorded row with its package member and, for a scoped document, its run's digest,
    declared members and preparation time, read once per read."""

    row: _Recorded
    member: _Member
    digest: str | None = None
    declared: frozenset[_Member] = frozenset()
    prepared: str = ""


def _scoped(rows: Sequence[_Recorded]) -> list[_Scoped]:
    """Each row with its scope, oldest first. A document whose scope disagrees with the
    members first recorded under its digest is left out, with one warning, rather than failing
    every read of the advisory or displacing the run it claims."""
    first: dict[tuple[UUID, UUID, str], frozenset[_Member]] = {}
    kept = []
    for row in sorted(rows, key=lambda r: r.at):
        metadata = row.doc.metadata
        ecosystem = metadata.ecosystem or Ecosystem.GO.value
        member = (ecosystem, metadata.module, row.doc.repos[0].version)
        raw_scope = getattr(metadata, "preparation_scope", None)
        if raw_scope is None:
            kept.append(_Scoped(row, member))
            continue
        scope = ImpactPreparationScope.model_validate(raw_scope, from_attributes=True)
        stated = frozenset((m.ecosystem.value, m.module, m.version) for m in scope.members)
        key = (row.analysis.repository_ref_id, row.analysis.advisory_id, scope.digest)
        if first.setdefault(key, stated) != stated or member not in stated:
            log.warning(
                "impact analysis %s of ref %s: scope %s disagrees with its first members",
                row.analysis.assessment_id,
                key[0],
                scope.digest,
            )
            continue
        kept.append(_Scoped(row, member, scope.digest, stated, str(metadata.generated_at)))
    return kept


def _latest(rows: Sequence[_Scoped], until: datetime | None) -> list[_Recorded]:
    """What stands for each commit and advisory by `until`: its latest-prepared complete run
    (every package and version it declared), so a run finishing late or a newer partial run
    never displaces a newer complete one; else its latest-prepared partial run, so recorded
    verdicts (and the findings they filed) still show; else, for documents recorded before
    scopes, the latest of each package and version."""
    runs: dict[tuple[UUID, UUID, str], dict[_Member, _Scoped]] = {}
    legacy: dict[tuple[UUID, UUID], dict[_Member, _Recorded]] = {}
    for item in rows:
        row = item.row
        if not _by(row, until):
            continue
        commit = (row.analysis.repository_ref_id, row.analysis.advisory_id)
        if item.digest is None:
            legacy.setdefault(commit, {})[item.member] = row
        else:
            runs.setdefault((*commit, item.digest), {})[item.member] = item
    Rank = tuple[bool, str, tuple[datetime, UUID]]
    standing: dict[tuple[UUID, UUID], tuple[Rank, list[_Recorded]]] = {}
    for key, members in runs.items():
        some = next(iter(members.values()))
        rank = (
            frozenset(members) == some.declared,
            max(m.prepared for m in members.values()),
            max(m.row.at for m in members.values()),
        )
        commit = (key[0], key[1])
        if commit not in standing or standing[commit][0] < rank:
            standing[commit] = (rank, [m.row for m in members.values()])
    chosen = [r for _, found in standing.values() for r in found]
    return chosen + [
        r for commit, members in legacy.items() if commit not in standing for r in members.values()
    ]


def _worst(rows: Sequence[_Recorded]) -> list[_Recorded]:
    """One row per commit and advisory: its worst verdict, the latest among equals."""
    worst: dict[tuple[UUID, UUID], _Recorded] = {}
    for row in rows:
        key = (row.analysis.repository_ref_id, row.analysis.advisory_id)
        previous = worst.get(key)
        if previous is None or (_IMPACT_RANK[row.analysis.classification], row.at) > (
            _IMPACT_RANK[previous.analysis.classification],
            previous.at,
        ):
            worst[key] = row
    return list(worst.values())


# Both tiers a positive verdict files a finding for: confirmed | probable.
_POSITIVE_TIERS = (ImpactClassification.AFFECTED, ImpactClassification.LIKELY_AFFECTED)


@dataclass(frozen=True)
class _Recorded:
    at: tuple[datetime, UUID]
    identifier: str
    doc: ImpactAnalysisArtifact
    analysis: ImpactAnalysis
    status: str  # the assessment's: degraded names a run that observed nothing


def _provenance(
    cve: PublishedCve, component: str, first: date, title: str, cwes: Sequence[str]
) -> ProvenanceMatch | None:
    """The CVE as a first-discovery match of the finding, or None when it can't be one."""
    # Only a CVE published after our first report can be our find; earlier ones we read.
    if (cve.component or "").lower() != component or cve.published <= first:
        return None
    score = _title_score(cve.title, title)
    if score < AUTO_PROBABLE:
        return None
    confirmed = score >= AUTO_CONFIRM or bool(set(cve.cwes) & set(cwes))
    return ProvenanceMatch(
        identifier=cve.identifier,
        title=cve.title,
        published=cve.published,
        lead_days=(cve.published - first).days,
        score=round(score, 3),
        match=AdvisoryMatch.CONFIRMED if confirmed else AdvisoryMatch.PROBABLE,
        severity=cve.severity,
    )


def _title_score(a: str, b: str) -> float:
    """max(token Jaccard, sequence ratio): Jaccard survives reordering, the ratio rescues near
    identical strings that tokenize apart (`no_auth` / `noauth`)."""
    ta, tb = (
        {w for w in re.findall(r"[a-z0-9_]+", t.lower()) if len(w) > 2 and w not in _TITLE_STOP}
        for t in (a, b)
    )
    jaccard = len(ta & tb) / len(ta | tb) if ta and tb else 0.0
    return max(jaccard, difflib.SequenceMatcher(None, a.lower(), b.lower()).ratio())


def _fix_stated(record: AdvisoryRecord, held: set[PackageVersion]) -> bool | None:
    packages = [record.package(Ecosystem(q.package.ecosystem), q.package.name) for q in held]
    if any(span.fixed for package in packages if package is not None for span in package.spans):
        return True
    return None if any(package is None for package in packages) else False


def _sbom_packages(uow: TraustUnitOfWork, sbom_id: UUID) -> list[RefDependency]:
    rows = uow.dependencies.list_for_sbom(sbom_id)
    packages = {p.id: p for p in uow.packages.list_by_ids({d.package_id for d in rows})}
    listed = [RefDependency(dependency=d, package=packages[d.package_id]) for d in rows]
    return sorted(listed, key=lambda r: (r.package.ecosystem, r.package.name, r.dependency.version))


def _joined(a: AffectedPackage, b: AffectedPackage) -> AffectedPackage:
    """One package as two aliases state it: every span, listed version, import and symbol, each
    symbol citing the first alias that published it."""
    return a.model_copy(
        update={
            **{
                field: tuple(dict.fromkeys((*getattr(a, field), *getattr(b, field))))
                for field in ("spans", "versions", "imports", "symbols")
            },
            "symbol_sources": {
                **{
                    symbol: source
                    for symbol, source in b.symbol_sources.items()
                    if symbol not in a.symbols
                },
                **a.symbol_sources,
            },
        }
    )


def _names(record: AdvisoryRecord | None, advisory: AdvisoryIdentifier) -> set[str]:
    """Every name one match's advisory goes by: the record's identifier and aliases."""
    return {advisory} | (advisory_ids(record) if record is not None else set())


def _match_key(match: ScannerMatch) -> tuple[str, ...]:
    """A scanner match's place in the canonical order: package pin, then advisory and scanner."""
    eco = match.ecosystem
    name = package_name(eco, match.module)
    return (
        str(eco),
        name,
        match.distribution or "",
        str(match.fork is True),
        match.installed_version,
        match.advisory,
        match.module,
        match.scanner,
        match.purl or "",
    )


def _result_key(result: MatchAdjudication) -> tuple[str, ...]:
    """A result's place in the canonical order: ecosystem, package, installed version, advisory."""
    dep = result.dependency
    name = package_name(dep.ecosystem, dep.module)
    return (
        str(dep.ecosystem),
        name,
        dep.purl or "",
        str(dep.fork is True),
        dep.installed_version,
        dep.advisory,
    )


def _lead_key(lead: MatchLead) -> tuple[str, ...]:
    return (
        str(lead.ecosystem or ""),
        lead.module or "",
        lead.declared_version or "",
        lead.advisory or "",
        lead.scanner,
        lead.reason,
        lead.version_basis or "",
    )


def _version_token(version: str, ecosystem: Ecosystem) -> str:
    """An installed version as one release: its exact text, but for Go's optional `v` (the
    SBOM keeps it, OSV drops it). Never an ordering key: that drops an OS package's release
    suffix, which names a different build."""
    # the standard library's `go1.21.3` names release 1.21.3 too
    return version.removeprefix("v").removeprefix("go") if ecosystem == Ecosystem.GO else version


def _same_version(a: Version, b: Version, ecosystem: Ecosystem) -> bool:
    """The same installed release (Go's `v` either way)."""
    return _version_token(a, ecosystem) == _version_token(b, ecosystem)


def _joined_packages(
    record: AdvisoryRecord, named: Iterable[AdvisoryRecord]
) -> tuple[AffectedPackage, ...]:
    """What the named records say about each package, every statement of one joined; an
    alias's symbols cite the source that named them."""
    packages: dict[tuple[Ecosystem, str], AffectedPackage] = {}
    for alias in named:
        for p in alias.affected:
            cited = (
                p
                if alias == record
                else p.model_copy(update={"symbol_sources": dict.fromkeys(p.symbols, alias.source)})
            )
            kept = packages.get((p.ecosystem, p.name))
            packages[(p.ecosystem, p.name)] = cited if kept is None else _joined(kept, cited)
    return tuple(packages.values())


def _statements(record: AdvisoryRecord) -> dict[tuple[Ecosystem, str], AffectedPackage]:
    """What the record says about each package it names, every statement of one joined."""
    wanted: dict[tuple[Ecosystem, str], AffectedPackage] = {}
    for p in record.affected:
        key = (p.ecosystem, package_name(p.ecosystem, p.name))
        wanted[key] = p if key not in wanted else _joined(wanted[key], p)
    return wanted


def _pin_record(
    ecosystem: Ecosystem, name: str, version: str, recorded: Mapping[_Member, _Recorded]
) -> _Recorded | None:
    """The verdict recorded for this package and version at the ref: the exact text, else the
    same release spelled otherwise (Go's optional `v`)."""
    key = (str(ecosystem), package_name(ecosystem, name))
    exact = recorded.get((*key, version))
    if exact is not None or ecosystem != Ecosystem.GO:
        return exact
    return next(
        (
            row
            for (r_eco, r_name, r_version), row in recorded.items()
            if (r_eco, r_name) == key
            and r_version is not None
            and _same_version(Version(r_version), Version(version), ecosystem)
        ),
        None,
    )


def _unproven(ecosystems: Collection[Ecosystem], held: Collection[Ecosystem]) -> list[str]:
    """The advisory's ecosystems without a coverage rule (`ecosystems`) that the ref doesn't
    hold: their absence is unproven, so no safe answer stands."""
    return sorted(str(e) for e in set(ecosystems) - set(held))


def _observed(found: _Recorded | None) -> ImpactEvidence | None:
    if found is None:
        return None
    try:
        evidence = found.doc.repos[0].evidence
    except (IndexError, AttributeError):
        return None
    return ImpactEvidence.model_validate(evidence, from_attributes=True)


def _owes_reachability(ecosystem: Ecosystem, found: _Recorded | None) -> bool:
    """Whether the pin's recorded run degraded over reachability it owed — the tier failed
    or never ran, so a retry of the same head can change the answer. Typed evidence only:
    a run with no document never owes."""
    observed = _observed(found)
    return observed is not None and _reachability_owed(ecosystem, observed)


def _gap(status: str, *, owed: bool = False) -> ImpactGap:
    """What closes an undetermined pin backed by a recorded analysis: the tooling itself
    when the run degraded over reachability it owed (the tier failed or never ran, so the
    same head retried changes nothing), an analysis when a completed one could not
    conclude — including one recorded degraded because it judged nothing while its
    tooling ran. Typed signals only, never the note's text."""
    if status == ASSESSMENT_DEGRADED and owed:
        return ImpactGap.TOOL
    return ImpactGap.ANALYSIS


def _degraded_note(found: _Recorded) -> str | None:
    """What a degraded analysis could not observe, as its document states it — stripped
    here again, whatever wrote it."""
    if found.status != ASSESSMENT_DEGRADED:
        return None
    observed = _observed(found)
    if observed is None or observed.notes is None:
        return None
    return CONTROL_BYTES.sub(" ", observed.notes)


def _impact_status(
    ecosystem: Ecosystem, stated: ImpactEvidence, classification: ImpactClassification
) -> str:
    """What an impact run observed and concluded, for the readers that never parse its
    document. Degraded means "retrying this head unchanged can change the answer": the
    run could not conclude, or its positive rests on a reachability tier that never ran,
    or nothing but that missing tier can ever order the held version — the dues gate
    settles degraded heads, so they are never re-queued unchanged. A clean verdict a
    comparable version could challenge only in reachability terms is proven, and
    records completed: the answer honours it instead of the manifest's ceiling."""
    if classification is ImpactClassification.INCONCLUSIVE:
        return ASSESSMENT_DEGRADED
    if not _reachability_owed(ecosystem, stated):
        return ASSESSMENT_COMPLETED
    if classification in _POSITIVE_TIERS or stated.l1_version_in_range is None:
        return ASSESSMENT_DEGRADED
    return ASSESSMENT_COMPLETED


def _reachability_owed(ecosystem: Ecosystem, evidence: ImpactEvidence) -> bool:
    """Whether a Go analysis owes a reachability observation it does not state: the pin is
    in range or its version unorderable — only govulncheck can still decide it — yet no
    typed observation was recorded, so the tier failed or never ran."""
    if ecosystem != Ecosystem.GO or evidence.govulncheck is not None:
        return False
    if evidence.l1_version_in_range is True:
        return True
    return evidence.l1_version_in_range is None and evidence.manifest_version is not None


def _recorded_evidence(recorded: _Recorded, state: ImpactState) -> DependencyEvidenceLevel | None:
    """The grade the recorded verdict rests on: the document's own level, else the manifest
    level a range match implies. A reachability verdict whose document states no level stays
    ungraded (None): a symbol grade is never guessed, and even a stated one is evidence for
    triage, never an elimination on its own (CVSS plan D8a)."""
    observed = _observed(recorded)
    if observed is not None and observed.evidence_level is not None:
        return observed.evidence_level
    if state in (ImpactState.AFFECTED, ImpactState.NOT_OBSERVED):
        return None
    return DependencyEvidenceLevel.MANIFEST


def _hold_replaced(
    contents: SbomContents, pins: Sequence[tuple[str, Version, str, bool]]
) -> SbomContents:
    """The declared pins a go.mod or go.work replace points at other code, held at the
    version the manifest declares when the scan dropped them: the declared identity never
    reads absent, so the in-range check runs on the declared pin."""
    scanned = {(e.ecosystem, e.name, e.version) for e in contents.entries}
    go_scanned = [e for e in contents.entries if e.ecosystem is Ecosystem.GO]
    held: list[SbomEntry] = []
    for module, version, target, direct in pins:
        if (Ecosystem.GO, module, version) in scanned:
            continue
        # Go's v is optional: a scanned row at the same release is the same dependency
        if any(
            e.name == module and _same_version(e.version, version, Ecosystem.GO) for e in go_scanned
        ):
            continue
        scanned.add((Ecosystem.GO, module, version))
        held.append(SbomEntry(ecosystem=Ecosystem.GO, name=module, version=version, direct=direct))
        log.info(
            "manifest scan holds %s@%s: go.mod or go.work replaces it with %s",
            module,
            version,
            target,
        )
    if not held:
        return contents
    return contents.model_copy(update={"entries": (*contents.entries, *held)})


def _coverage(unresolved: Sequence[UnresolvedManifest]) -> dict[str, dict[str, str]]:
    """The contract's shape, ecosystem → manifest path → reason; one path stated twice is
    refused rather than one reason dropped."""
    shaped: dict[str, dict[str, str]] = {}
    for m in unresolved:
        paths = shaped.setdefault(m.ecosystem.value, {})
        if m.path in paths:
            raise ValidationError(f"manifest {m.path} ({m.ecosystem}) stated twice")
        paths[m.path] = m.reason.value
    return shaped


def _in_range(
    dependencies: list[Dependency], named: Mapping[UUID, AffectedPackage | None]
) -> bool | None:
    """True when any listed version is affected; None when none is, but one can't be decided."""
    verdicts = {
        package.affects(Version(d.version)) if (package := named.get(d.package_id)) else None
        for d in dependencies
    }
    return True if True in verdicts else None if None in verdicts or not verdicts else False


class StoredAdvisories:
    """What core keeps about an advisory: a read, never a fetch. Report intake and the settling
    of held moves use it to identify a report's dependency finding the way an impact analysis
    identifies its own (`with_exposures`)."""

    def __init__(self, uow: TraustUnitOfWork) -> None:
        self._uow = uow

    def canonical(self, identifier: str) -> Advisory | None:
        """The canonical advisory a stored identifier or alias names."""
        with self._uow as uow:
            found = uow.advisories.find_by_identifier(identifier)
            if found is None or found.alias_of_id is None:
                return found
            return uow.advisories.get(found.alias_of_id)

    def ecosystem_of(self, advisory_id: UUID, module: str) -> str | None:
        """The one ecosystem in which the stored advisory names `module`; None when it names
        the module in none or in more than one, so an ecosystem is never guessed."""
        ecosystems = self.ecosystems_of(advisory_id, module)
        return next(iter(ecosystems)) if len(ecosystems) == 1 else None

    def ecosystems_of(self, advisory_id: UUID, module: str) -> frozenset[str]:
        """Every ecosystem in which the stored advisory names `module`."""
        with self._uow as uow:
            packages = (
                uow.packages.get(link.package_id)
                for link in uow.advisory_packages.list_for_advisory(advisory_id)
            )
            ecosystems = {
                p.ecosystem
                for p in packages
                if p is not None
                and stored_name(p.ecosystem, p.name) == stored_name(p.ecosystem, module)
            }
        return frozenset(ecosystems)


def _exposure_candidate(
    repository_id: UUID, doc: ImpactAnalysisArtifact, record: AdvisoryRecord, canonical: Advisory
) -> FindingCandidate:
    """The dependency finding an affected commit gets: severity as the advisory declares it."""
    meta, [entry] = doc.metadata, doc.repos
    observed = ((k, getattr(entry.evidence, k)) for k in dir(entry.evidence))
    evidence = "\n".join(f"- {k}: {v}" for k, v in observed if v not in (None, ()))
    return FindingCandidate(
        label=Label(f"{canonical.identifier}:{meta.ecosystem}:{meta.module}"),
        repository_id=repository_id,
        title=f"{canonical.identifier} in {meta.module}"
        + (f": {record.summary}" if record.summary else ""),
        description=(
            f"{meta.module} {entry.version or ''} is in {meta.vulnerable_range}, fixed in "
            f"{meta.fixed_version or 'no release yet'}.\n\nEvidence:\n{evidence}"
        ),
        category=Category(SUPPLY_CHAIN),
        reported_severity=record.severity,
        exposure=exposure_key(canonical, meta.ecosystem, meta.module),
    )


def _published(record: AdvisoryRecord) -> SymbolResolution | None:
    symbols = tuple(
        VulnerableSymbol(
            symbol=symbol,
            source=SymbolSource.PUBLISHED,
            confidence=SymbolConfidence.HIGH,
            reference=package.symbol_sources.get(symbol, record.source),
        )
        for package in record.affected
        for symbol in package.symbols
    )
    return SymbolResolution(status=SymbolStatus.RESOLVED, symbols=symbols) if symbols else None


def _with_judged(found: SymbolResolution | None, judged: Sequence[str]) -> SymbolResolution | None:
    # Judged symbols join what was published or mined; they never replace it.
    known = {s.symbol for s in found.symbols} if found else set()
    extra = tuple(
        VulnerableSymbol(
            symbol=name,
            source=SymbolSource.JUDGED,
            confidence=SymbolConfidence.MEDIUM,
            reference="judged from the fix diff",
        )
        for name in dict.fromkeys(judged)
        if name and name not in known
    )
    if not extra:
        return found
    if found is None:
        return SymbolResolution(status=SymbolStatus.RESOLVED, symbols=extra)
    return found.model_copy(
        update={"status": SymbolStatus.RESOLVED, "symbols": (*found.symbols, *extra)}
    )


class AdvisoryCvssRead(Model):
    """Authority scores by asked advisory id and when their build was made (None: none yet);
    `unreadable`: the latest build can't be read, so nothing is scored until the next one."""

    scores: Mapping[UUID, tuple[CvssScore, ...]]
    built_at: datetime | None
    unreadable: bool = False


def document_publishers(declared: Mapping[str, CvssPublisher | None]) -> dict[str, CvssPublisher]:
    """The publisher each vendor source declares (`declared`, by feed name), by its scores'
    document kind: what names a vendor statement a build stored before the `vendor` source was.
    A publisher declared on any other source names nothing."""
    return {
        _DOCUMENT_PREFIX[name]: publisher
        for name, publisher in declared.items()
        if name in _VENDOR_SCORES_OF and publisher is not None
    }


def vendor_publishers(sources: ProviderRegistry[FeedSource]) -> dict[str, CvssPublisher]:
    """The publisher each registered vendor source declares, by document kind: only the vendor
    sources are built, so another feed's provider never stands between a read and its build."""
    vendors = [name for name in sources.names() if name in _VENDOR_SCORES_OF]
    return document_publishers({name: sources.get(name).publisher for name in vendors})


def stored_build(raw: bytes, publishers: Mapping[str, CvssPublisher]) -> AdvisoryCvss:
    """A stored `advisory-cvss` build. One from before the vendor source was named `vendor`
    reads its old value as it, named by the publisher its document source declares
    (`publishers`, by document kind). A statement no declared publisher names is left out, and
    its source's documents are listed unreadable, so the build reads stale until it is rebuilt."""
    try:
        body = json.loads(raw)
    except ValueError as e:
        raise ValidationError("not an advisory CVSS build (not JSON)") from e
    unreadable = body.get("unreadable", []) if isinstance(body, dict) else None
    if (
        isinstance(body, dict)
        and isinstance(body.get("scores"), dict)
        and isinstance(unreadable, list)
        and all(isinstance(u, str) for u in unreadable)
    ):
        body = _renamed_vendor(body, publishers)
    return AdvisoryCvss.from_body(body)


# stands in for a declared publisher while a stored vendor statement's own fields are checked
_UNNAMED = {"name": "unnamed", "namespace": "urn:traust:unnamed-publisher"}


def _check_legacy(entry: dict[str, object]) -> None:
    """A stored `red-hat` statement must be a whole, trustworthy score, named or not: its fields
    of their types, and its vector one `score_of` scores to the stated score. One that isn't
    makes the build malformed, never quietly left out or served."""
    try:
        stored = CvssScore.model_validate(
            entry | {"source": CvssSource.VENDOR.value, "publisher": _UNNAMED}
        )
    except ModelValidationError as e:
        raise ValidationError(
            f"not an advisory CVSS build ({e.error_count()} problem(s) in a vendor statement)"
        ) from e
    again = score_of(
        stored.source,
        stored.vector,
        document=stored.document,
        version=stored.version,
        stated=stored.score,
        scored_by=stored.scored_by,
        acquired_at=stored.acquired_at,
        publisher=stored.publisher,
    )
    # `score_of` always computes a score, so a stored statement always carried one
    if again is None or again.score != stored.score:
        raise ValidationError(
            "not an advisory CVSS build (a vendor statement's vector, version and score disagree)"
        )


def _renamed_vendor(
    body: dict[str, object], publishers: Mapping[str, CvssPublisher]
) -> dict[str, object]:
    scores, unreadable = body["scores"], list(body.get("unreadable") or ())
    assert isinstance(scores, dict) and isinstance(unreadable, list)
    kept: dict[str, object] = {}
    for advisory, stated in scores.items():
        if not isinstance(stated, list):
            kept[advisory] = stated  # not a build's shape: validation refuses it as stored
            continue
        renamed: list[object] = []
        for entry in stated:
            if not isinstance(entry, dict) or entry.get("source") != LEGACY_VENDOR_SOURCE:
                renamed.append(entry)
                continue
            _check_legacy(entry)  # malformed, it refuses the build whether or not it is renamed
            kind = str(entry.get("document", "")).split(":", 1)[0]
            publisher = publishers.get(kind)
            if publisher is None:
                if (feed := f"{kind}-documents") not in unreadable:
                    unreadable.append(feed)
                continue
            vendor = CvssSource.VENDOR.value
            named = {"source": vendor, "publisher": publisher.model_dump(mode="json")}
            renamed.append(entry | named)
        kept[advisory] = renamed
    return body | {"scores": kept, "unreadable": sorted(unreadable)}


class AdvisoryCvssCache:
    """The latest advisory CVSS build, parsed once per publication (its snapshot): the Context
    owns it, so it outlives per-request services. An unreadable one is kept until the next.
    `publishers`: the declared vendor publishers an older build's vendor statements take."""

    def __init__(self, publishers: Callable[[], Mapping[str, CvssPublisher]] = dict) -> None:
        self._lock = threading.Lock()
        self._by_publication: tuple[tuple[object, ...], AdvisoryCvss | None] | None = None
        self._publishers = publishers

    def parse(self, publication_id: UUID, read: Callable[[], bytes]) -> AdvisoryCvss | None:
        """A store failure (`RepositoryError`) reads as no build and is never kept: the next
        read retries. The read runs outside the lock, so a slow store blocks no other reader.
        Parsed once per publication and declared publishers: a feed registered later reads
        an older build's vendor statements again."""
        publishers = dict(self._publishers())
        key = (
            publication_id,
            tuple(sorted((k, v.namespace, v.name) for k, v in publishers.items())),
        )
        with self._lock:
            if self._by_publication is not None and self._by_publication[0] == key:
                return self._by_publication[1]
        try:
            raw = read()
        except RepositoryError as e:
            log.warning(
                "advisory CVSS build %s not read (%s); no authority scores this read",
                publication_id,
                type(e).__name__,
            )
            return None
        except (NotFoundError, IntegrityError) as e:
            raw, lost = None, e
        with self._lock:
            if self._by_publication is not None and self._by_publication[0] == key:
                return self._by_publication[1]  # another reader parsed it meanwhile
            try:
                if raw is None:
                    raise lost
                parsed: AdvisoryCvss | None = stored_build(raw, publishers)
            except (ValidationError, NotFoundError, IntegrityError) as e:
                log.error(
                    "advisory CVSS build %s is unreadable (%s); no authority scores until the next",
                    publication_id,
                    type(e).__name__,
                )
                parsed = None
            self._by_publication = (key, parsed)
            return parsed


class StoredPackages:
    """The packages findings are filed against, in the caller's transaction: the findings
    domain's one door onto the packages table (D28)."""

    def file(self, uow: TraustUnitOfWork, ecosystem: str, name: str) -> Package:
        return uow.packages.get_or_add(Package(ecosystem=ecosystem, name=name))

    def get(self, uow: TraustUnitOfWork, package_id: UUID) -> Package:
        """The package a finding is filed against."""
        return uow.packages.get(package_id)


class AdvisoryCvssReader:
    """The latest `advisory-cvss` build, read in the caller's transaction: the door every
    view's authority scores come through; inside `pinned`, which build is read once.
    `packages`: the door intake files a finding's package through."""

    def __init__(self, objects: ObjectStore, cache: AdvisoryCvssCache) -> None:
        self._objects = objects
        self._cache = cache
        self.packages = StoredPackages()
        self._pinned = 0
        self._latest: tuple[FeedSnapshot | None] | None = None

    @contextmanager
    def pinned(self) -> Iterator[None]:
        """A composed build's many facts loads count at one build; nothing outlives the block."""
        self._pinned += 1
        try:
            yield
        finally:
            self._pinned -= 1
            if not self._pinned:
                self._latest = None

    def read(self, uow: TraustUnitOfWork, advisory_ids: Collection[UUID]) -> AdvisoryCvssRead:
        if self._latest is None or not self._pinned:
            self._latest = (uow.feed_snapshots.latest(ADVISORY_CVSS_FEED),)
        (latest,) = self._latest
        if latest is None:
            return AdvisoryCvssRead(scores={}, built_at=None)
        build = self.parsed(uow, latest)
        if build is None:
            return AdvisoryCvssRead(scores={}, built_at=latest.retrieved_at, unreadable=True)
        scores = {i: found for i in advisory_ids if (found := build.scores.get(i))}
        return AdvisoryCvssRead(scores=scores, built_at=latest.retrieved_at)

    def parsed(self, uow: TraustUnitOfWork, snapshot: FeedSnapshot) -> AdvisoryCvss | None:
        def read() -> bytes:  # a lost artifact row reads as an unreadable build, like lost bytes
            artifact = AssessmentLog(uow).get_artifact(snapshot.artifact_id)
            return stored_bytes(self._objects, artifact)

        assert snapshot.id is not None
        # by publication, not artifact: an unchanged rebuild after a failed read reads again
        return self._cache.parse(snapshot.id, read)


def _names_for(source: str, advisory: AdvisoryNames) -> tuple[str, ...]:
    """The advisory's names a document source is asked for: its CVEs, or its GHSAs."""
    return advisory.cves if _ADVISORY_DOCUMENT_SOURCES[source] == "cve" else advisory.ghsas


def _documents_feed(source: str) -> str:
    """The `feed_snapshot.feed` a source's document manifests are recorded under."""
    return f"{source}-documents"


def _document_object(source: str, digest: str) -> ObjectKey:
    return ObjectKey.parse(f"feeds/{source}/documents/{digest}.json")


def _redacted(text: str) -> str:
    """An error's text with any URL's credentials and query removed: either can carry a secret
    (`https://user:pass@host`, `?token=…`)."""
    return _QUERY.sub(r"\1?…", _USERINFO.sub(r"\1", text))


def _canonical(identifier: str) -> str:
    """A CVE or Red Hat advisory id in upper case (an advisory's `_` as `:`); others as given."""
    if _CVE_ID.fullmatch(identifier):
        return identifier.upper()
    if _RH_ADVISORY_ID.fullmatch(identifier):
        return identifier.upper().replace("_", ":")
    return identifier
