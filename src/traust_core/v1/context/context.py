from __future__ import annotations

import csv
import hashlib
import logging
import shutil
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from functools import cached_property, partial
from pathlib import Path
from typing import Any, TypeVar
from uuid import UUID

import pydantic
import yaml
from sqlalchemy.engine import Engine

from traust_core.v1 import contracts, data_migrations
from traust_core.v1.context.attack import load_atlas_catalog, load_attack_catalog
from traust_core.v1.context.config import (
    SHIPPED_EXTERNAL_TOOLS,
    SHIPPED_FEEDS,
    SHIPPED_SAFE_EXEC_PROFILES,
    Config,
)
from traust_core.v1.context.documents import yaml_documents, yaml_text
from traust_core.v1.context.feeds import (
    DEPS_DEV,
    DEPS_DEV_CACHE,
    ObjectCache,
    check_api_key_sources,
    declared_publishers,
    load_advisory_lookup,
    load_feed_sources,
    load_feeds,
    load_package_sources,
)
from traust_core.v1.context.logging import configure_logging as install_logging
from traust_core.v1.context.observation import command_source, comment_sources
from traust_core.v1.context.preflight import preflight as preflight_requirements
from traust_core.v1.context.redaction import load_yaml_config
from traust_core.v1.context.tools import (
    checkov_tool,
    compliance_sources,
    git_fleet_fix,
    load_detection_quality,
    load_rule_pack_supplements,
    load_safe_exec,
    load_toolchain,
    scanner_tools,
    tool_allowlist,
)
from traust_core.v1.contracts import MigrationError
from traust_core.v1.errors import (
    ConfigError,
    DocumentError,
    NotFoundError,
    StoreRefused,
    ValidationError,
)
from traust_core.v1.models.analysis_results import ResultKind
from traust_core.v1.models.artifacts import (
    AdrRegistryArtifact,
    BelowRangePacketsArtifact,
    BelowRangeVerdictsArtifact,
    BenchmarkTargetArtifact,
    CloudConfigAuditArtifact,
    CodeFactsArtifact,
    ComplianceAssessmentArtifact,
    ComplianceMappingArtifact,
    ComplianceScopeArtifact,
    CorpusRegistryArtifact,
    CveReplayArtifact,
    DocVarianceArtifact,
    FindingIntakeArtifact,
    FleetFixArtifact,
    FuzzReportArtifact,
    InsightBuildsArtifact,
    IsolationReviewArtifact,
    OrgParametersArtifact,
    PqcFactsArtifact,
    PqcReadinessArtifact,
    PqcVendorClaimsArtifact,
    PrivProfileArtifact,
    ProductDefinitionsMapArtifact,
    RemediationArtifact,
    RenderFormat,
    RepoLivenessArtifact,
    ReportArtifact,
    RepoStateArtifact,
    RunManifestArtifact,
    SecurityAuditArtifact,
    SlaPolicyArtifact,
    ThreatModelArtifact,
    TriageArtifact,
    ValidationAuthorizationArtifact,
    ValidationPlanArtifact,
    VerificationArtifact,
    VulnFindingsArtifact,
)
from traust_core.v1.models.assessment import AtlasCatalog, AttackCatalog
from traust_core.v1.models.below_range import GapReason
from traust_core.v1.models.cloud_config import CHECKOV
from traust_core.v1.models.compliance import DocsTarget
from traust_core.v1.models.cvss import CvssPublisher
from traust_core.v1.models.insight import SlaPolicy, ViewName
from traust_core.v1.models.operations import IMPACT_INVESTIGATE, Invoice, Requirement
from traust_core.v1.providers.analysis import Step
from traust_core.v1.providers.base import ProviderRegistry
from traust_core.v1.providers.changed_functions import ChangedFunctions
from traust_core.v1.providers.checkout import GitCheckout
from traust_core.v1.providers.clock import Clock, SystemClock
from traust_core.v1.providers.collaboration import AdrSource, DocSource
from traust_core.v1.providers.config_matrix import ConfigMatrix
from traust_core.v1.providers.crypto import CryptoProbe
from traust_core.v1.providers.crypto_cluster import ClusterCryptoProbe
from traust_core.v1.providers.crypto_image import ImageCryptoProbe
from traust_core.v1.providers.depsdev import DepsDevResolver
from traust_core.v1.providers.detection_quality import (
    CanaryMaterializer,
    RulePackSource,
    RuleSweeper,
)
from traust_core.v1.providers.feeds import AdvisoryLookup, FeedProvider, FeedSource
from traust_core.v1.providers.fleet_fix import FleetFixApplier, GoldenRunner
from traust_core.v1.providers.forge_api import ForgeApi
from traust_core.v1.providers.forge_archive import ArchiveCheckout
from traust_core.v1.providers.fork_lag import ForkDetector
from traust_core.v1.providers.go_cache import GoCache
from traust_core.v1.providers.grpc_guards import GrpcGuardMatrix
from traust_core.v1.providers.http import HttpFetcher, RetryPolicy
from traust_core.v1.providers.identity import (
    CommandDirectory,
    CredentialStore,
    LocalIssuer,
    OidcLogin,
    TokenIdentityProvider,
)
from traust_core.v1.providers.impact import pipeline
from traust_core.v1.providers.llm_app import LlmAppDetector
from traust_core.v1.providers.local import LocalCheckout
from traust_core.v1.providers.mirror import (
    FETCH_TIMEOUT_SECONDS,
    LOCAL_SHARED_DIR,
    MirrorCheckout,
)
from traust_core.v1.providers.model_catalog import ModelCatalog, RegistryModelCatalog
from traust_core.v1.providers.osv import ExportedAdvisoryLookup
from traust_core.v1.providers.package_manifests import PackageManifestScanner
from traust_core.v1.providers.package_source import PackageSources
from traust_core.v1.providers.pqc import PqcScanner, PqcScanTool
from traust_core.v1.providers.priv_profile import PrivProfiler
from traust_core.v1.providers.process import ProcessRunner
from traust_core.v1.providers.product_definitions import ProductDefinitionsCache
from traust_core.v1.providers.provenance import DsseProvenanceVerifier
from traust_core.v1.providers.report_files import ReportFiles
from traust_core.v1.providers.route_guards import RouteGuardMatrix
from traust_core.v1.providers.rule_drafts import RuleDraftDirectory
from traust_core.v1.providers.sanitizers import SanitizerDiscovery
from traust_core.v1.providers.scratch import ProcessScratch
from traust_core.v1.providers.sources import SourceProvider
from traust_core.v1.providers.syft import SyftSbom
from traust_core.v1.providers.symbols import SymbolIndex
from traust_core.v1.providers.tools import ToolInspector, ToolProvider
from traust_core.v1.providers.tools.adapter import AdapterTool
from traust_core.v1.providers.tools.detection_quality import OpengrepRuleSweep
from traust_core.v1.providers.tools.opengrep import SupplementalPack
from traust_core.v1.providers.tools.safe_exec import SafeExec
from traust_core.v1.providers.tools.toolchain import Toolchain
from traust_core.v1.providers.transcripts import SessionTranscripts
from traust_core.v1.repositories import (
    LocalObjectStore,
    ObjectStore,
    UnitOfWork,
    apply_schema,
    create_database_engine,
)
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.sql import Dialect, on_driver_connection
from traust_core.v1.repositories.tables import TableFactory
from traust_core.v1.repositories.traust.assessments import AssessmentsUnitOfWork
from traust_core.v1.services.artifact_publishing import (
    ArtifactPublisher,
    AssessmentLog,
    Companion,
    PublishSpec,
    PublishSpecs,
    RedactionPolicy,
)
from traust_core.v1.services.assessment import AUDIT_LINT, AssessmentService
from traust_core.v1.services.attestation import AttestationService, StatementPolicy
from traust_core.v1.services.below_range import BelowRangeService
from traust_core.v1.services.code_facts import CodeFactsService
from traust_core.v1.services.compliance import GATE, ComplianceService
from traust_core.v1.services.component_target import ComponentTargetResolver
from traust_core.v1.services.dashboards import DashboardService
from traust_core.v1.services.detection_quality import DetectionQualityService
from traust_core.v1.services.exposure import (
    AdvisoryCvssCache,
    AdvisoryCvssReader,
    ExposureService,
    StoredAdvisories,
    document_publishers,
    vendor_publishers,
)
from traust_core.v1.services.findings import (
    FindingDecisions,
    FindingIntake,
    FindingPrecedents,
    FindingReview,
    FindingService,
    FindingViewQuery,
    IdentityPolicy,
    RatingPolicy,
    ReviewPolicy,
    TaxonomyPolicy,
)
from traust_core.v1.services.findings.citations import VerdictCitations
from traust_core.v1.services.findings.records import FindingRecords
from traust_core.v1.services.findings.restatement import RestatementPolicy
from traust_core.v1.services.findings.windows import WindowMemo
from traust_core.v1.services.identity import IdentityService
from traust_core.v1.services.insight import (
    AttackCoverageView,
    BenchmarkScorecardsView,
    CensusView,
    ComplianceDashboardView,
    CompliancePrecisionView,
    ContainerFindingsView,
    CoverageView,
    CriticalMissesView,
    DependencyReachView,
    ExecutiveSummaryView,
    ExposureView,
    FindingsRollupView,
    FindingsTrendView,
    InsecurePatternsView,
    InsightService,
    InventoryExportView,
    LocView,
    OscalExport,
    ParsedBuilds,
    PqcPortfolioView,
    PqcVendorsView,
    PqcView,
    PqcWorklistView,
    PrivilegesView,
    ProgramView,
    RemediationIndexView,
    ReviewCardView,
    SarifView,
    ScoreboardView,
    SlaView,
    ThreatRegisterView,
    TriageView,
    ValidationFuzzView,
)
from traust_core.v1.services.insight_freshness import FreshnessView
from traust_core.v1.services.insight_spend import SpendView
from traust_core.v1.services.ledger import LedgerService
from traust_core.v1.services.lint import Lint
from traust_core.v1.services.onboarding import OnboardingService
from traust_core.v1.services.operations import (
    FeedQuery,
    FreshnessQuery,
    Materializer,
    OpsService,
    SpendService,
    SpendViews,
)
from traust_core.v1.services.portfolio import (
    Inventory,
    PortfolioPolicy,
    PortfolioService,
    PortfolioSync,
    ProductLookup,
    RepoStateQuery,
)
from traust_core.v1.services.pqc import PqcService
from traust_core.v1.services.pqc.service import READINESS_LINT
from traust_core.v1.services.provider_catalog import ProviderCatalog
from traust_core.v1.services.remediation import (
    ForkPolicy,
    RemediationService,
    VerificationService,
)
from traust_core.v1.services.remediation_scheduling import RemediationSchedulingService
from traust_core.v1.services.repo_checkout import RepoCheckoutService
from traust_core.v1.services.reporting import ReportingService
from traust_core.v1.services.reports import ReportService
from traust_core.v1.services.retention import ArtifactRetention, OrphanedObjects
from traust_core.v1.services.validation import ValidationRecords, ValidationService

log = logging.getLogger(__name__)

U = TypeVar("U", bound=UnitOfWork)
# A liveness probe asks once, briefly: a slow or unreachable host only delays every readiness read.
PROBE_POLICY = RetryPolicy(max_attempts=1, timeout_seconds=5.0)
# crates.io asks automated clients to identify themselves with contact details.
PACKAGE_SOURCE_AGENT = "traust-core (+https://github.com/traust-security/traust-core)"


# NEED(direction): the REST API is a thin adapter over Services, and the SDK becomes a
# framework (prepare -> run skill -> record) on top of that REST API, not thin wrappers.


class StoreState(StrEnum):
    """A store's standing against the db contract, read without the open gate."""

    EMPTY = "empty"  # no store yet: an open (local) or a deployment bootstraps it
    PRE_CHANNEL = "pre_channel"  # from before the channel: the first apply
    # verifies what it carries, stamps it, and runs the rest
    BEHIND = "behind"  # stamped, with pending upgrades
    CURRENT = "current"  # stamped, up to date


@dataclass(frozen=True, slots=True)
class StoreStatus:
    """What an operator or doctor asks before a pin bump reaches the store."""

    state: StoreState
    pending: tuple[contracts.Upgrade, ...] = ()  # the plan, when behind


@dataclass(frozen=True)
class Services:
    assessment: AssessmentService
    artifacts: ArtifactPublisher
    portfolio: PortfolioService
    findings: FindingService
    attestation: AttestationService
    exposure: ExposureService
    below_range: BelowRangeService
    ops: OpsService
    spend: SpendService
    catalog: ProviderCatalog
    freshness: FreshnessQuery
    feed: FeedQuery
    ledger: LedgerService | None
    identity: IdentityService | None
    code_facts: CodeFactsService
    validation: ValidationService
    sync: PortfolioSync
    onboarding: OnboardingService
    compliance: ComplianceService
    detection_quality: DetectionQualityService
    remediation: RemediationService
    insight: InsightService
    reports: ReportService
    dashboards: DashboardService
    pqc: PqcService
    remediation_scheduling: RemediationSchedulingService
    verification: VerificationService
    redaction: RedactionPolicy
    reporting: ReportingService
    checkouts: RepoCheckoutService
    component_targets: ComponentTargetResolver


@dataclass(frozen=True)
class _Observation:
    """What the observation door yields: the write path and the composite read."""

    service: PortfolioService
    query: RepoStateQuery


class Context:
    def __init__(
        self,
        config: Config,
        *,
        clock: Clock | None = None,
        object_store: ObjectStore | None = None,
        process: ProcessRunner | None = None,
        provenance_verifier: DsseProvenanceVerifier | None = None,
    ) -> None:
        self.config = config
        self.clock: Clock = clock or SystemClock()
        self._object_store = object_store
        self._process = process
        self._provenance_verifier = provenance_verifier
        self.tools: ProviderRegistry[ToolProvider[Any]] = ProviderRegistry("tool")
        self.sources: ProviderRegistry[SourceProvider] = ProviderRegistry("source")
        self.feeds: ProviderRegistry[FeedProvider] = ProviderRegistry("feed")
        self.feed_sources: ProviderRegistry[FeedSource] = ProviderRegistry("feed-source")
        # the vendor publishers the feeds registry declares, as last registered (None: the
        # shipped registry's, read on first use): a snapshot, never the file read again
        self._declared_publishers: dict[str, CvssPublisher | None] | None = None
        self.advisories: AdvisoryLookup | None = None
        self.package_sources: PackageSources | None = None
        self.pqc_scanner: PqcScanner | None = None
        # The register_* doors set these; the doors that read them raise without.
        self.fleet_fix_applier: FleetFixApplier | None = None
        self.fleet_fix_goldens: GoldenRunner | None = None
        self.adr_source: AdrSource | None = None
        self.doc_source: DocSource | None = None
        self.rule_packs: RulePackSource | None = None
        self.canaries: CanaryMaterializer | None = None
        self.rule_sweeper: RuleSweeper | None = None
        self.rule_drafts: RuleDraftDirectory | None = None
        self.assets: ProviderRegistry[Materializer] = ProviderRegistry("asset")
        # Deprecated: for tool providers that don't report their own version and database (E1)
        self.tool_inspector: ToolInspector | None = None
        self.tool_floors: dict[str, str] = {}  # pack policy: minimum tool versions
        self._toolchain_files: tuple[Path, Path] | None = None
        self._rule_pack_files: tuple[Path, Path | None] | None = None
        self.model_catalog: ModelCatalog | None = None  # the spend view raises without one
        self.invoices: tuple[Invoice, ...] = ()  # the spend view reconciles against these
        # The SLA view is built only with one: this run's policy, or the default a recorded one
        # replaces.
        self.sla_policy: SlaPolicy | None = None
        self._default_sla_policy_path: Path | None = None
        # The ATT&CK coverage view raises without its catalog; threat-model lint requires both
        self.attack_catalog: AttackCatalog | None = None
        self.atlas_catalog: AtlasCatalog | None = None
        self._opening = threading.Lock()

    def preflight(self, requirements: Iterable[Requirement]) -> None:
        """Refuse before any work when an enabled asset's requirement is unmet, listing every
        gap with its fix (the engine's start gate and `traust doctor` call the same door)."""
        preflight_requirements(self, requirements)

    @classmethod
    def from_file(cls, path: Path) -> Context:
        return cls(Config.from_file(path))

    def configure_logging(self, *logger_roots: str) -> None:
        install_logging(self.config.logging, self.config.home, ("traust_ledger", *logger_roots))

    @cached_property
    def object_store(self) -> ObjectStore:
        if self._object_store is not None:
            return self._object_store
        if (s3 := self.config.artifacts.s3) is None:
            return LocalObjectStore(self.config.artifacts_path())
        try:
            from traust_core.v1.repositories.objects.s3 import S3ObjectStore

            access_key, secret_key = s3.credentials()
            return S3ObjectStore.from_settings(
                s3.bucket,
                prefix=s3.prefix,
                endpoint_url=s3.endpoint_url,
                region=s3.region,
                access_key=access_key,
                secret_key=secret_key,
            )
        except ModuleNotFoundError as e:
            if e.name not in {"boto3", "botocore"}:
                raise
            raise ConfigError("artifacts.s3 requires traust-core[s3]") from e

    @cached_property
    def process_allowlist(self) -> frozenset[str]:
        """The runners' shared allowlist: the shipped tool declaration plus this deployment's
        extras, derived once per Context."""
        return tool_allowlist(self.config.process.allowed_binaries)

    @cached_property
    def process(self) -> ProcessRunner:
        if self._process is not None:
            return self._process
        cfg = self.config.process
        return ProcessRunner(
            self.process_allowlist,
            keep_env=cfg.keep_env,
            timeout_seconds=cfg.timeout_seconds,
            go_cache=GoCache(),
        )

    @cached_property
    def git(self) -> GitCheckout:
        return GitCheckout(self.process)

    @cached_property
    def checkouts(self) -> RepoCheckoutService:
        """The one door for a commit's files: every consumer that needs a tree asks it, so the
        mirror cache is shared and wired once."""
        # fetches and worktrees run under the process policy (allowlist, env, timeout); the
        # fetch cap only tightens the configured timeout, never loosens it
        scratch = ProcessScratch()
        return RepoCheckoutService(
            ArchiveCheckout(
                self.http,
                self.clock,
                self.config.forge_hosts,
                self.config.forge_token_values(),
                scratch=scratch,
            ),
            MirrorCheckout(
                ProcessRunner(
                    self.process_allowlist,
                    keep_env=self.config.process.keep_env,
                    timeout_seconds=min(FETCH_TIMEOUT_SECONDS, self.config.process.timeout_seconds),
                ),
                self.clock,
                self.config.locations.mirror_cache_dir(self.config.home),
                self.forge_api,
                scratch=scratch,
            ),
            LocalCheckout(
                self.process,
                self.clock,
                self.config.locations.mirror_cache_dir(self.config.home) / LOCAL_SHARED_DIR,
                scratch=scratch,
            ),
        )

    @cached_property
    def component_targets(self) -> ComponentTargetResolver:
        """One resolver per Context: the trust policy is read once, on the first order that
        carries provenance, not on every request's wiring."""
        return ComponentTargetResolver(
            self.git,
            PackageManifestScanner(yaml_documents),
            provenance_verifier=self._provenance_verifier,
            trust_policy=self.config.locations.provenance_trust_path(),
        )

    @cached_property
    def symbols(self) -> SymbolIndex:
        return SymbolIndex(self.process, self.clock)

    @cached_property
    def session_transcripts(self) -> SessionTranscripts:
        return SessionTranscripts()

    @cached_property
    def http(self) -> HttpFetcher:
        return HttpFetcher("traust-core", self._http_policy, clock=self.clock)

    @cached_property
    def forge_api(self) -> ForgeApi:
        """REST reads from each forge in `forge_hosts`, with its `forge_tokens` token."""
        return ForgeApi(self.http, self.config.forge_hosts, self.config.forge_token_values())

    @property
    def _http_policy(self) -> RetryPolicy:
        return RetryPolicy(**self.config.http.model_dump())

    @cached_property
    def identity(self) -> IdentityService | None:
        """Caller verification from the `identity:` section; the local issuer is always known."""
        cfg = self.config.identity
        if cfg is None:
            return None
        provider = TokenIdentityProvider(
            cfg.issuers,
            local_jwks=self.local_jwks,
            trust_local=cfg.trust_local,
            identity_claim=cfg.identity_claim,
            machine_claim=cfg.machine_claim,
        )
        directory = None
        if command := cfg.directory_command:
            if not (shutil.which(command[0]) or Path(command[0]).is_file()):
                raise ConfigError(f"identity.directory_command: program not found: {command[0]}")
            runner = ProcessRunner(
                [Path(command[0]).name], timeout_seconds=cfg.directory_timeout_seconds
            )
            directory = CommandDirectory(command, runner)
        return IdentityService(provider, directory, cfg.admins)

    @property
    def local_jwks(self) -> Path:
        return self.local_issuer.jwks

    @cached_property
    def local_issuer(self) -> LocalIssuer:
        return LocalIssuer(self.config.home, self.clock)

    @cached_property
    def credentials(self) -> CredentialStore:
        return CredentialStore(self.config.home)

    @cached_property
    def login(self) -> OidcLogin | None:
        """Getting a token from the deployment's identity provider (`identity.login`)."""
        cfg = self.config.identity.login if self.config.identity else None
        if cfg is None:
            return None
        return OidcLogin(cfg.issuer, cfg.client_id, self.http, self.clock, scope=cfg.scope)

    def register_feeds(self, registry: Path = SHIPPED_FEEDS) -> None:
        """Register a provider for each cached feed, each per-identifier or probed source, and
        the advisory lookup, from the feeds registry traust-core ships (tests pass fixtures)."""
        # load and check everything (the deployment's API keys, every source) before touching
        # the registries, so a config error leaves this context as it was and a retry after
        # fixing it starts clean
        # the names first, so no error about a variable can echo an unregistered name
        check_api_key_sources(registry, self.config.feeds.api_keys)
        api_keys = self.config.feeds.api_key_values()
        unset = self.config.feeds.unset_api_keys()
        feeds = load_feeds(registry, http=self.http, clock=self.clock)
        # the publishers come from the same read as the providers, never a later one
        declared: dict[str, CvssPublisher | None] = {}
        sources = load_feed_sources(
            registry,
            http=self.http,
            probe_http=HttpFetcher("traust-core", PROBE_POLICY, clock=self.clock),
            clock=self.clock,
            api_keys=api_keys,
            api_key_variables=self.config.feeds.api_keys,
            unset_api_keys=unset,
            declared=declared,
        )
        package_sources = load_package_sources(
            registry, http=HttpFetcher(PACKAGE_SOURCE_AGENT, self._http_policy, clock=self.clock)
        )
        advisories = load_advisory_lookup(
            registry,
            http=self.http,
            clock=self.clock,
            packages=package_sources,
            air_gapped=self.config.air_gapped,
        )
        for feed in feeds:
            self.feeds.register(feed.name, lambda feed=feed: feed)
        for source in sources:
            self.feed_sources.register(source.name, lambda source=source: source)
        self.package_sources = package_sources
        self.advisories = advisories
        self._declared_publishers = declared
        # only once the feeds registered: a failed load runs nothing, keyless or not
        for source, variable in unset.items():
            log.error(
                "feeds.api_keys.%s names %s, which is unset or empty: %s runs keyless at its "
                "lower rate limit",
                source,
                variable,
                source,
                extra={"operation": "feeds.api_key", "outcome": "keyless", "source": source},
            )

    def use_exported_advisories(self, paths: Sequence[Path]) -> None:
        """Air-gapped runs: advisory reads answer from these exported OSV records only."""
        self.advisories = ExportedAdvisoryLookup(paths, clock=self.clock)

    @property
    def deps_dev(self) -> DepsDevResolver:
        """deps.dev resolution through the registry's `deps_dev` source, cached in the object
        store; raises when the registry has no enabled `deps_dev` (the pack declares the
        feed required)."""
        if DEPS_DEV not in self.feed_sources.names():
            raise ConfigError(
                f"no {DEPS_DEV} feed source: enable it in the feeds registry "
                "(Context.register_feeds)"
            )
        return DepsDevResolver(
            self.feed_sources.get(DEPS_DEV),
            self.clock,
            cache=ObjectCache(self.object_store, DEPS_DEV_CACHE),
        )

    def register_sla_policy(self, path: Path) -> None:
        """Build the SLA view on the policy at `path` (contracts `sla-policy`) for this run, over
        any recorded one."""
        self.sla_policy = _sla_policy(path)

    def register_default_sla_policy(self, path: Path) -> None:
        """Register the pack's default; read and validate it only when the SLA view needs it."""
        self._default_sla_policy_path = path
        self.__dict__.pop("default_sla_policy", None)

    @cached_property
    def default_sla_policy(self) -> SlaPolicy | None:
        if self._default_sla_policy_path is None:
            return None
        return _sla_policy(self._default_sla_policy_path)

    def register_model_catalog(self, path: Path) -> None:
        """Price spend and build the spend view on the model registry at `path` (contracts
        `model-registry`; traust's config/model-registry.yaml)."""
        text, document = load_yaml_config(path, "model-registry", label=f"model registry {path}")
        raw = text.encode()  # the file's exact bytes: the loader decodes them without translation
        self.model_catalog = RegistryModelCatalog.of(
            document, text, hashlib.sha256(raw).hexdigest()[:12]
        )
        self.__dict__.pop("spend_views", None)  # one built earlier priced without it

    @cached_property
    def spend_views(self) -> SpendViews:
        """Usage over a spend source a caller holds, at list prices; never opens the store."""
        return SpendViews(self.model_catalog)

    @cached_property
    def parsed_builds(self) -> ParsedBuilds:
        """The stored census builds' parse, shared by every wired InsightService: services are
        built per request, the parse is once per publication."""
        return ParsedBuilds()

    @cached_property
    def advisory_cvss_cache(self) -> AdvisoryCvssCache:
        """The advisory CVSS build's parse, shared by every wired ExposureService: services are
        built per request, the parse is once per publication."""
        return AdvisoryCvssCache(self._vendor_publishers)

    def _vendor_publishers(self) -> dict[str, CvssPublisher]:
        """The publishers an older build's vendor statements take: every one the feeds registry
        declares, a disabled feed's or one not yet registered included (in-process reads
        register none), with each registered feed's own on top."""
        if self._declared_publishers is None:
            self._declared_publishers = declared_publishers(SHIPPED_FEEDS)
        return document_publishers(self._declared_publishers) | vendor_publishers(self.feed_sources)

    @cached_property
    def window_memo(self) -> WindowMemo:
        """The worklist windows' folded views, shared by every wired FindingService: services
        are built per request, the memo outlives them, so concurrent readers of one scope
        fold it once instead of once each (the 20-user stampede's fix)."""
        return WindowMemo()

    def register_invoices(self, path: Path) -> None:
        """Reconcile the spend view against the billed amounts in the CSV at `path`
        (`period,amount_usd[,note]`, period YYYY-MM)."""
        try:
            with path.open(newline="") as f:
                rows = list(csv.DictReader(f))
            invoices = tuple(
                Invoice.model_validate({k: v for k, v in r.items() if v is not None}) for r in rows
            )
        except (OSError, csv.Error, pydantic.ValidationError) as e:
            raise ConfigError(f"invoices {path}: {e}") from e
        periods = [i.period for i in invoices]
        if len(set(periods)) != len(periods):
            raise ConfigError(f"invoices {path}: more than one row per period")
        self.invoices = invoices

    def product_definitions(self, cache_dir: Path | None = None) -> ProductDefinitionsCache:
        """The product-definitions cache in `cache_dir`, else in `locations.feeds_cache`."""
        return ProductDefinitionsCache(
            cache_dir or self.config.locations.feeds_cache_dir(), self.clock
        )

    @cached_property
    def product_lookup(self) -> ProductLookup:
        """Ownership candidates from a product-definitions snapshot; never opens the store."""
        return ProductLookup(self.clock)

    def register_toolchain(
        self,
        external_tools: Path = SHIPPED_EXTERNAL_TOOLS,
        safe_exec_profiles: Path = SHIPPED_SAFE_EXEC_PROFILES,
    ) -> None:
        """Read the tool pins (contracts `external-tools`) and the safe-exec profiles traust-core
        ships on first use (tests pass fixtures), and register core's scanner tools by name, each
        one's floor the pin of its binary."""
        if self._toolchain_files is not None:
            raise ConfigError("toolchain registered twice")
        self._toolchain_files = (external_tools, safe_exec_profiles)
        scanners = scanner_tools(self)
        for tool in scanners:
            self.tools.register(tool.name, lambda tool=tool: self._floored(tool, scanners))
        self.tools.register(CHECKOV, lambda: checkov_tool(self))

    @cached_property
    def toolchain(self) -> Toolchain:
        return load_toolchain(self._registered_toolchain()[0])

    @cached_property
    def safe_exec(self) -> SafeExec:
        return load_safe_exec(self._registered_toolchain()[1])

    def _registered_toolchain(self) -> tuple[Path, Path]:
        if self._toolchain_files is None:
            raise ConfigError("no toolchain config: Context.register_toolchain()")
        return self._toolchain_files

    def _floored(
        self, tool: AdapterTool[Any], scanners: tuple[AdapterTool[Any], ...]
    ) -> AdapterTool[Any]:
        self.tool_floors.update(self.toolchain.floors({t.name: t.binary for t in scanners}))
        return tool

    def register_pqc_scanner(
        self, binary: Path, rules: Path, *, adapter_version: str, scan_commit: str
    ) -> None:
        """Register the pinned scanner and rules pack used by PQC prescans."""
        self.pqc_scanner = PqcScanTool(
            self.process,
            self.clock,
            binary,
            rules,
            adapter_version=adapter_version,
            scan_commit=scan_commit,
            load_yaml=yaml_documents,
        )

    def register_fleet_fix(self) -> None:
        """Apply fleet fixes and run their ast-grep golden tests over a writable checkout from
        the checkout service."""
        self.fleet_fix_applier = self.fleet_fix_goldens = git_fleet_fix(
            self.config.process.keep_env, self.clock, self.checkouts
        )

    def register_compliance_sources(self, targets: Mapping[UUID, DocsTarget] | None = None) -> None:
        """Read ADR registers and official docs, for traust.yaml's `compliance.docs_targets` or
        explicit product targets, each checked against the registered products."""
        targets = self.config.compliance.docs_targets if targets is None else targets
        if targets:
            portfolio = PortfolioService(
                SqlTraustUnitOfWork(self.database), PortfolioPolicy(), clock=self.clock
            )
            for product_id, target in targets.items():
                try:
                    target.validate()
                    portfolio.get_product(product_id)
                except (NotFoundError, ValidationError) as e:
                    raise ConfigError(f"docs target for product {product_id}: {e}") from e
        self.adr_source, self.doc_source = compliance_sources(
            self.config.process.keep_env, self.forge_api, self.http, self.clock, targets
        )

    def register_rule_pack(self, pack: Path, allowlist: Path | None = None) -> None:
        """The opengrep rule pack and the allowlist (contracts `rule-pack-allowlist`) enabling
        its supplemental packs per rule; the allowlist is read on first use."""
        if self._rule_pack_files is not None:
            raise ConfigError("rule pack registered twice")
        self._rule_pack_files = (pack, allowlist)

    @property
    def rule_pack(self) -> Path:
        return self._registered_rule_pack()[0]

    @cached_property
    def rule_pack_supplements(self) -> tuple[SupplementalPack, ...]:
        allowlist = self._registered_rule_pack()[1]
        return load_rule_pack_supplements(allowlist) if allowlist else ()

    def _registered_rule_pack(self) -> tuple[Path, Path | None]:
        if self._rule_pack_files is None:
            raise ConfigError("no opengrep rule pack: Context.register_rule_pack(pack, allowlist)")
        return self._rule_pack_files

    def register_detection_quality(
        self, pack_version: str, canary_sources: Path, canary_repos: Path
    ) -> None:
        """Score detection quality against the registered rule pack (`register_rule_pack` first)
        and its supplements, and canaries built from `canary_sources`."""
        self.rule_packs, self.canaries = load_detection_quality(
            self.config.process.keep_env,
            yaml_documents,
            pack=self.rule_pack,
            pack_version=pack_version,
            supplements=lambda: self.rule_pack_supplements,
            canary_sources=canary_sources,
            canary_repos=canary_repos,
            checkouts=self.checkouts,
        )
        self.rule_sweeper = OpengrepRuleSweep(
            self.rule_pack,
            self.config.process.keep_env,
            self.checkouts,
            load=yaml_documents,
            offline=self.config.air_gapped,
        )

    def register_rule_drafts(self, root: Path) -> None:
        """Stage rule drafts in the adopter's `root` (`locations.rule_drafts`), resolving rule
        specs against it and the registered rule pack (`register_rule_pack` first)."""
        self.rule_drafts = RuleDraftDirectory(root, self.rule_pack, yaml_documents, yaml_text)

    def register_attack_catalog(self, techniques: Path, mapping: Path) -> None:
        """Build the ATT&CK coverage view on the pack's pinned technique table and mapping."""
        self.attack_catalog = load_attack_catalog(techniques, mapping)
        self.__dict__.pop("reporting", None)  # one built earlier holds the previous catalog

    def register_atlas_catalog(self, techniques: Path) -> None:
        """Check threat models' ATLAS IDs against the pack's pinned ATLAS technique table."""
        self.atlas_catalog = load_atlas_catalog(techniques)
        self.__dict__.pop("reporting", None)

    @cached_property
    def reporting(self) -> ReportingService:
        """The reporting doors over documents a caller holds; they never open the record store."""
        return ReportingService(
            (Lint({TriageArtifact: [VerdictCitations()]}), AUDIT_LINT, GATE, READINESS_LINT),
            self.config.locations.sarif_tool_uri,
            files=ReportFiles(),
            redaction=RedactionPolicy(),
            clock=self.clock,
            attack_catalog=self.attack_catalog,
            atlas_catalog=self.atlas_catalog,
        )

    def _security_audit_markdown(self, doc: SecurityAuditArtifact) -> bytes:
        return self.reporting.render(doc, RenderFormat.MARKDOWN).encode()

    @cached_property
    def _store_engine(self) -> Engine:
        """The configured store's engine - one pool per Context, shared by the
        open gate (``database``) and the operator's channel calls alike."""
        if self.config.database.url is None:
            self.config.home.mkdir(parents=True, exist_ok=True)
        return create_database_engine(self.config.record_store_url())

    def _advisory_cvss(self) -> AdvisoryCvssReader:
        return AdvisoryCvssReader(self.object_store, self.advisory_cvss_cache)

    @cached_property
    def database(self) -> Engine:
        # cached_property no longer serializes its first call (3.12): threadpool routes race it
        with self._opening:
            engine: Engine | None = self.__dict__.get("database")
            if engine is None:
                engine = self.__dict__["database"] = self._open_store()
            return engine

    def _open_store(self) -> Engine:
        engine = self._store_engine
        local = self.config.database.url is None
        populated = data_migrations.store_populated(engine)
        if local and not populated:
            dialect = Dialect.of(engine)
            apply_schema(engine, contracts.database_ddl(dialect))
            data_migrations.run_channel(engine, local=True)
            data_migrations.run(engine, cvss=self._advisory_cvss(), objects=self.object_store)
            log.info(
                "store bootstrap fresh dialect=%s: baseline schema and the whole channel applied",
                dialect,
                extra={"operation": "store.bootstrap", "outcome": "fresh"},
            )
        elif populated:
            # A store from before the channel starts on it: the verified
            # prefix it carries is stamped, the rest is applied by the runner.
            # A local store is brought on by the open (opening the new version
            # is the consent); a configured database's is its deployment's,
            # never an open's.
            if data_migrations.channel_stamped(engine):
                data_migrations.run_channel(engine, local=local)
                data_migrations.run_data_channel(
                    engine, local=local, cvss=self._advisory_cvss(), objects=self.object_store
                )
            elif local:
                # the verified prefix it carries is stamped, the remainder runs
                # through the runner (opening is the consent), then the data
                # channel applies on the same open
                data_migrations.bring_store_on_channel(engine)
                data_migrations.run_channel(engine, local=True)
                data_migrations.run_data_channel(
                    engine, local=True, cvss=self._advisory_cvss(), objects=self.object_store
                )
            else:
                log.warning(
                    "configured database refused: not on the upgrade channel - its "
                    "deployment brings it on, not this open",
                    extra={"operation": "store.bootstrap", "outcome": "refused_off_channel"},
                )
                raise StoreRefused(
                    "the database predates the upgrade channel: bring it on with "
                    "`traust-server db upgrade --apply` (it is verified and brought "
                    "on - what it carries stamped, the rest applied), or "
                    "Context.apply_db_upgrades()"
                )
        # else: a configured empty database is its deployment's, never bootstrapped
        return engine

    def pending_data_migrations(self) -> list[data_migrations.DataMigration]:
        """The data-channel entries this store has not run, read without touching the
        schema: what its deployment applies before an open accepts it."""
        return data_migrations.pending(self._planable_store_engine())

    def channel_plan(self) -> tuple[list[contracts.Upgrade], list[contracts.Upgrade]]:
        """What bringing this store onto the channel would do, read-only:
        (the scripts it verifiably carries, the ones the runner would apply).
        The plan for a pre-channel store; a store already on the channel answers
        ([], pending-upgrades). Touches no schema, not even the stamp table."""
        engine = self._planable_store_engine()
        if data_migrations.channel_stamped(engine):
            try:
                pending = on_driver_connection(
                    engine, lambda dbapi: contracts.pending_db_upgrades(dbapi, Dialect.of(engine))
                )
            except MigrationError as error:
                raise ConfigError(
                    f"the db contract's upgrade channel refused this store: {error}"
                ) from error
            return [], pending
        plan = data_migrations.plan_channel(engine)
        return list(plan.verified), list(plan.remainder)

    def pending_db_upgrades(self) -> list[contracts.Upgrade]:
        """The db-contract upgrades this store has not run, planned not applied:
        names, hashes and declared destructive reasons. Touches no schema -
        not even the stamp table - so an operator looks before committing.
        A store from before the channel answers what its first ``apply`` runs:
        the scripts it verifiably carries are stamped then, never pending."""
        engine = self._planable_store_engine()
        if not data_migrations.channel_stamped(engine):
            return list(data_migrations.plan_channel(engine).remainder)
        try:
            return on_driver_connection(
                engine, lambda dbapi: contracts.pending_db_upgrades(dbapi, Dialect.of(engine))
            )
        except MigrationError as error:
            raise ConfigError(
                f"the db contract's upgrade channel refused this store: {error}"
            ) from error

    def apply_db_upgrades(self, *, allow_destructive: bool = False) -> list[contracts.Upgrade]:
        """Apply the db-contract upgrade channel deliberately - the operator's
        call, never an open's. A store from before the channel is brought on
        first: the scripts whose objects it verifiably carries are stamped as
        applied, the rest run through the data_migrations. A script that declares a
        destructive reason runs only when the
        caller acknowledges it: the plan is read first, and a destructive
        pending script without ``allow_destructive`` is a refusal naming what
        would run and why. Each script runs whole with its stamp in one
        transaction; the channel is idempotent and refuses drift either way."""
        engine = self._planable_store_engine()
        try:
            stamped: list[contracts.Upgrade] = []
            if not data_migrations.channel_stamped(engine):
                # a store from before the channel: plan first. A destructive script
                # in the remainder is a refusal that writes nothing, exactly as it
                # refuses for an enrolled store; opening the new version (or
                # --apply with the acknowledgement) carries it.
                plan = data_migrations.plan_channel(engine)
                destructive = [upgrade for upgrade in plan.remainder if upgrade.destructive]
                if destructive and not allow_destructive:
                    raise ConfigError(
                        f"bringing this store onto the channel would apply "
                        f"{len(destructive)} script(s) declaring destructive work "
                        f"({data_migrations.upgrade_plan(destructive)}): read the reasons, then "
                        "acknowledge with apply_db_upgrades(allow_destructive=True) (the "
                        "CLI's --allow-destructive flag)"
                    )
                stamped = data_migrations.bring_store_on_channel(engine)
            pending = on_driver_connection(
                engine, lambda dbapi: contracts.pending_db_upgrades(dbapi, Dialect.of(engine))
            )
            destructive = [upgrade for upgrade in pending if upgrade.destructive]
            if destructive and not allow_destructive:
                raise ConfigError(
                    f"{len(destructive)} pending upgrade(s) declare destructive work "
                    f"({data_migrations.upgrade_plan(destructive)}): read the reasons, "
                    "then acknowledge with apply_db_upgrades(allow_destructive=True) (the CLI's "
                    "--allow-destructive flag)"
                )
            ran = on_driver_connection(
                engine, lambda dbapi: contracts.run_db_upgrades(dbapi, Dialect.of(engine))
            )
        except MigrationError as error:
            raise ConfigError(
                f"the db contract's upgrade channel refused this store: {error}"
            ) from error
        return stamped + ran

    def apply_data_migrations(self) -> list[data_migrations.DataMigration]:
        """Apply the data channel's pending entries after the db contract's upgrades - the
        operator's call, never an open's."""
        if not data_migrations.channel_stamped(self._planable_store_engine()):
            raise ConfigError(
                "the store is not on the db contract's channel: bring it on with "
                "apply_db_upgrades() first (the data channel applies after it)"
            )
        if pending := self.pending_db_upgrades():
            raise ConfigError(
                f"the store is behind the db contract ({data_migrations.upgrade_plan(pending)}): "
                "the data channel applies after its upgrades"
            )
        return data_migrations.run(
            self._planable_store_engine(), cvss=self._advisory_cvss(), objects=self.object_store
        )

    def store_status(self) -> StoreStatus:
        """The store's standing against the db contract, read without opening
        through the gate: for doctor and operators, before a refusal surprises
        them at startup. Behind carries the plan; the other states carry their
        own remedy in their docstring."""
        engine = self._store_engine
        if not data_migrations.store_populated(engine):
            return StoreStatus(StoreState.EMPTY)
        if not data_migrations.channel_stamped(engine):
            return StoreStatus(StoreState.PRE_CHANNEL)  # the first apply verifies and brings it on
        try:
            pending = on_driver_connection(
                engine, lambda dbapi: contracts.pending_db_upgrades(dbapi, Dialect.of(engine))
            )
        except MigrationError as error:
            raise ConfigError(
                f"the db contract's upgrade channel refused this store: {error}"
            ) from error
        if pending:
            return StoreStatus(StoreState.BEHIND, tuple(pending))
        return StoreStatus(StoreState.CURRENT)

    def _planable_store_engine(self) -> Engine:
        """The store engine for the operator's channel calls. An empty store
        refuses (bootstrap is an open's, or its deployment's); anything else
        plans - a store from before the channel starts on it verified."""
        engine = self._store_engine
        if not data_migrations.store_populated(engine):
            raise ConfigError(
                "the store is empty: it is bootstrapped by an open (a local store) or by its "
                "deployment - there is nothing to plan or apply"
            )
        return engine

    @cached_property
    def dialect(self) -> Dialect:
        return Dialect.of(self.database)

    @cached_property
    def tables(self) -> TableFactory:
        """Contract tables for the configured database: schemas on Postgres, prefixes on SQLite."""
        return TableFactory.for_dialect(self.dialect)

    def unit_of_work(self, factory: Callable[[Engine], U]) -> U:
        """e.g. unit_of_work(SqlTraustUnitOfWork): every repository, one transaction."""
        return factory(self.database)

    def artifact_publisher(self, specs: PublishSpecs) -> ArtifactPublisher:
        return ArtifactPublisher(specs, self.object_store, SqlTraustUnitOfWork(self.database))

    def retention(self, uow: AssessmentsUnitOfWork) -> ArtifactRetention | None:
        """The configured artifact retention; None when traust.yaml sets no window."""
        if not (windows := self.config.retention.artifacts):
            return None
        return ArtifactRetention(self.object_store, uow, self.clock, windows)

    def orphans(self, uow: AssessmentsUnitOfWork) -> OrphanedObjects:
        """The pass over staged artifact bytes no row names."""
        return OrphanedObjects(self.object_store, uow, self.clock)

    def services(self) -> Services:
        return self._wire(SqlTraustUnitOfWork(self.database), PortfolioPolicy())

    def _impact_analyzers(self) -> tuple[Step, ...]:
        """Every registered analysis step, cheapest first; each declares its ecosystems,
        ceiling and cost in code and its readiness (a binary on PATH) decides whether it
        runs — a missing tool is a note on the row, never an empty finding. Which tools
        exist is the project's choice, not a deployment's: `traust.yaml`'s `impact` section
        is ignored."""
        return pipeline(self.process, self.clock)

    def _wire(self, uow: SqlTraustUnitOfWork, policy: PortfolioPolicy) -> Services:
        hosts = self.config.forge_hosts
        sources = command_source(hosts, clock=self.clock, api=self.forge_api)
        rating = RatingPolicy(self.config.rating)
        cvss = self._advisory_cvss()
        ledger = None if self.config.ledger is None else LedgerService(uow, self.config.ledger)
        intake = FindingIntake(
            uow,
            IdentityPolicy(),
            TaxonomyPolicy(),
            objects=self.object_store,
            rating=rating,
            cvss=cvss,
            ledger=None
            if self.config.ledger is None
            else partial(LedgerService, config=self.config.ledger),
            packages=cvss.packages,
        )
        identity = self.config.identity
        spend = SpendService(
            uow,
            self.clock,
            self.config.budgets,
            self.model_catalog,
            inventory=Inventory(uow, hosts),
        )
        component_targets = self.component_targets
        ops = OpsService(
            uow,
            self.clock,
            ArtifactPublisher(
                PublishSpecs(PublishSpec(RunManifestArtifact)), self.object_store, uow
            ),
            degraded_keys=lambda: (
                *self.feeds.names(),
                *(v.value for v in ViewName),
                *(g.value for g in GapReason),
            ),
            spend=spend,
            recording_assets={
                **self.config.recording.model_dump(exclude={"start"}),
                # NEED(contracts: remediation recording section): contracts' traust config
                # has no remediation key yet; the door shares the triage allowlist until
                # one lands, then reads its own section here.
                "remediation": self.config.recording.triage,
            },
            recording_starts=self.config.recording.start,
            inventory=Inventory(uow, hosts),
            assessments=AssessmentLog(uow),
            checkouts=self.checkouts,
            component_targets=component_targets,
            hosts=hosts,
        )
        validation_records = ValidationRecords(uow, self.object_store, findings=FindingRecords(uow))
        precedents = FindingPrecedents(uow, validation=validation_records)
        review = ReviewPolicy(self.config.valve_salt(), self.config.review.countersign)
        triage_lint = Lint({TriageArtifact: [VerdictCitations()]})
        decisions = FindingDecisions(
            uow,
            ledger,
            triage_lint,
            precedents,
            clock=self.clock,
            objects=self.object_store,
            review=review,
            rating=rating,
            restatement=RestatementPolicy(identity.restatement_approvers if identity else 0),
            validation_records=validation_records,
            source=sources,
            hosts=hosts,
            recording=ops,
            cvss=cvss,
            intake=intake,
            advisories=StoredAdvisories(uow),
            products=Inventory(uow, hosts),
        )
        views = FindingViewQuery(rating, self.object_store, cvss)
        findings = FindingService(
            uow,
            intake,
            decisions,
            FindingReview(uow, review, decisions, views),
            precedents,
            rating,
            self.object_store,
            windows=self.window_memo,
            advisory_cvss=cvss,
            advisories=StoredAdvisories(uow),
        )
        assessment = AssessmentService(
            uow,
            intake,
            clock=self.clock,
            hosts=hosts,
            tools=self.tools,
            decisions=decisions,
            publisher=ArtifactPublisher(
                PublishSpecs(
                    PublishSpec(CloudConfigAuditArtifact),
                    PublishSpec(ReportArtifact),
                    PublishSpec(
                        SecurityAuditArtifact,
                        companions=(
                            Companion(ResultKind.SECURITY_AUDIT_MD, self._security_audit_markdown),
                        ),
                    ),
                    PublishSpec(VulnFindingsArtifact),
                    PublishSpec(ThreatModelArtifact),
                    PublishSpec(IsolationReviewArtifact),
                    PublishSpec(PrivProfileArtifact),
                    PublishSpec(CodeFactsArtifact),
                    PublishSpec(FuzzReportArtifact),
                    PublishSpec(FindingIntakeArtifact),
                ),
                self.object_store,
                uow,
            ),
            findings=findings,
            git=self.git,
            symbols=self.symbols,
            rating=rating,
            recording=ops,
            advisories=StoredAdvisories(uow),
            reporting=self.reporting,
        )
        portfolio = PortfolioService(
            uow,
            policy,
            assessment=assessment,
            sources=sources,
            clock=self.clock,
            hosts=hosts,
            tools=self.tools,
            ops=ops,
            product_definitions=self.product_definitions(),
            publisher=ArtifactPublisher(
                PublishSpecs(
                    PublishSpec(CorpusRegistryArtifact),
                    PublishSpec(ProductDefinitionsMapArtifact),
                    PublishSpec(RepoStateArtifact),
                    PublishSpec(RepoLivenessArtifact),
                ),
                self.object_store,
                uow,
            ),
        )
        exposure = ExposureService(
            uow,
            intake,
            feeds=self.feeds,
            feed_sources=self.feed_sources,
            objects=self.object_store,
            advisories=self.advisories,
            portfolio=portfolio,
            clock=self.clock,
            analyzers=self._impact_analyzers(),
            changed_functions=ChangedFunctions(
                command_source(hosts, clock=self.clock, api=self.forge_api)
            ),
            hosts=hosts,
            sbom_tool=SyftSbom(self.process, self.clock),
            findings=findings,
            advisory_cvss=self.advisory_cvss_cache,
            checkout=self.checkouts,
            ops=ops,
        )
        ops.on_complete(IMPACT_INVESTIGATE, exposure.chain)
        sync = PortfolioSync(portfolio, sources, clock=self.clock, hosts=hosts)
        catalog = ProviderCatalog(
            self.tools,
            self.feeds,
            sources=self.feed_sources,
            inspector=self.tool_inspector,
            models=self.model_catalog,
            floors=lambda: self.tool_floors,
        )
        compliance = ComplianceService(
            uow,
            portfolio=portfolio,
            findings=findings,
            publisher=ArtifactPublisher(
                PublishSpecs(
                    PublishSpec(ComplianceScopeArtifact),
                    PublishSpec(ComplianceMappingArtifact),
                    PublishSpec(ComplianceAssessmentArtifact),
                    PublishSpec(AdrRegistryArtifact),
                    PublishSpec(DocVarianceArtifact),
                    PublishSpec(OrgParametersArtifact),
                ),
                self.object_store,
                uow,
            ),
            objects=self.object_store,
            clock=self.clock,
            hosts=hosts,
            adr_source=self.adr_source,
            docs=self.doc_source,
        )
        code_facts = CodeFactsService(
            assessment,
            ArtifactPublisher(PublishSpecs(PublishSpec(CodeFactsArtifact)), self.object_store, uow),
            (
                CryptoProbe(self.clock),
                self.symbols,
                RouteGuardMatrix(self.clock),
                GrpcGuardMatrix(self.clock),
                LlmAppDetector(self.clock),
                ConfigMatrix(self.clock, yaml_documents),
                SanitizerDiscovery(self.clock),
                ForkDetector(self.clock),
                PrivProfiler(self.clock, yaml_documents),
            ),
            exposure,
            image=ImageCryptoProbe(self.process, self.clock),
            cluster=ClusterCryptoProbe(self.process, self.clock),
            clock=self.clock,
        )
        pqc = PqcService(
            uow,
            code_facts,
            portfolio,
            ArtifactPublisher(
                PublishSpecs(
                    PublishSpec(PqcFactsArtifact),
                    PublishSpec(PqcReadinessArtifact),
                    PublishSpec(PqcVendorClaimsArtifact),
                ),
                self.object_store,
                uow,
            ),
            scanner=self.pqc_scanner,
            clock=self.clock,
            findings=findings,
        )
        validation = ValidationService(
            uow,
            decisions,
            findings=findings,
            assessment=assessment,
            clock=self.clock,
            publisher=ArtifactPublisher(
                PublishSpecs(
                    PublishSpec(ValidationPlanArtifact),
                    PublishSpec(ValidationAuthorizationArtifact),
                ),
                self.object_store,
                uow,
            ),
        )
        remediation = RemediationService(
            uow,
            findings,
            assessment=assessment,
            clock=self.clock,
            forks=ForkPolicy(self.config.remediation, hosts),
            publisher=ArtifactPublisher(
                PublishSpecs(PublishSpec(RemediationArtifact), PublishSpec(FleetFixArtifact)),
                self.object_store,
                uow,
            ),
            portfolio=portfolio,
            exposure=exposure,
            ops=ops,
            git=self.git,
            validation=validation,
            applier=self.fleet_fix_applier,
            goldens=self.fleet_fix_goldens,
            recording=ops,
        )
        detection_quality = DetectionQualityService(
            uow,
            findings,
            ArtifactPublisher(
                PublishSpecs(
                    PublishSpec(BenchmarkTargetArtifact),
                    PublishSpec(ReportArtifact),
                    PublishSpec(ComplianceAssessmentArtifact),
                    PublishSpec(CveReplayArtifact),
                ),
                self.object_store,
                uow,
            ),
            clock=self.clock,
            rule_packs=self.rule_packs,
            canaries=self.canaries,
            code_facts=code_facts,
            objects=self.object_store,
            rule_drafts=self.rule_drafts,
            sweeper=self.rule_sweeper,
            git=self.git,
            checkouts=self.checkouts,
            exposure=exposure,
        )
        freshness = FreshnessQuery(catalog, exposure, self.clock)
        trend = FindingsTrendView(findings, portfolio, self.clock)
        threats = ThreatRegisterView(assessment, compliance, portfolio, rating, self.clock)
        attack = AttackCoverageView(
            assessment, findings, portfolio, self.attack_catalog, self.clock
        )
        pqc_portfolio = PqcPortfolioView(pqc, code_facts, portfolio)
        census = CensusView(findings, assessment, portfolio, self.clock)
        executive = ExecutiveSummaryView(
            findings,
            portfolio,
            assessment,
            code_facts,
            exposure,
            attack=attack,
            pqc=pqc_portfolio,
            threats=threats,
            census=census,
        )
        sla_policies = ArtifactPublisher(
            PublishSpecs(PublishSpec(SlaPolicyArtifact)), self.object_store, uow
        )
        verification = VerificationService(
            uow,
            findings,
            remediation,
            exposure,
            assessment=assessment,
            portfolio=portfolio,
            clock=self.clock,
            recording=ops,
            publisher=ArtifactPublisher(
                PublishSpecs(PublishSpec(VerificationArtifact)), self.object_store, uow
            ),
        )
        insight = InsightService(
            (
                FindingsRollupView(findings, portfolio, assessment),
                ContainerFindingsView(findings, portfolio, assessment, rating),
                InsecurePatternsView(findings, portfolio),
                InventoryExportView(portfolio),
                CriticalMissesView(detection_quality),
                BenchmarkScorecardsView(detection_quality),
                CompliancePrecisionView(detection_quality),
                trend,
                ProgramView(spend, ops, self.assets.names),
                CoverageView(assessment, portfolio, self.clock),
                ExposureView(exposure, self.clock),
                DependencyReachView(exposure, portfolio),
                PqcView(pqc),
                PqcWorklistView(pqc),
                pqc_portfolio,
                PqcVendorsView(pqc, exposure, portfolio),
                ComplianceDashboardView(compliance),
                OscalExport(compliance),
                SarifView(findings, portfolio, self.clock),
                threats,
                LocView(code_facts, portfolio, findings, clock=self.clock),
                RemediationIndexView(remediation, portfolio),
                FreshnessView(freshness, catalog, assessment, portfolio, self.clock),
                executive,
                ScoreboardView(executive, trend, threats, findings, self.clock),
                PrivilegesView(assessment, portfolio),
                ValidationFuzzView(assessment, portfolio, validation),
                census,
                ReviewCardView(findings, portfolio),
                TriageView(
                    ArtifactPublisher(
                        PublishSpecs(PublishSpec(TriageArtifact)), self.object_store, uow
                    )
                ),
                SlaView(
                    findings,
                    portfolio,
                    lambda: self.sla_policy or self.default_sla_policy,
                    self.clock,
                    recorded=None if self.sla_policy else sla_policies,
                ),
                # Always in the set: each raises naming its file when its catalog is missing
                # (the SlaView pattern), never silently absent.
                SpendView(
                    spend,
                    portfolio,
                    FindingsRollupView(findings, portfolio, assessment),
                    self.model_catalog,
                    self.invoices,
                ),
                attack,
            ),
            self.clock,
            sla_policies=sla_policies,
            builds=ArtifactPublisher(
                PublishSpecs(PublishSpec(InsightBuildsArtifact)), self.object_store, uow
            ),
            decisions=findings.decisions,
            parsed=self.parsed_builds,
        )
        return Services(
            artifacts=ArtifactPublisher(PublishSpecs(), self.object_store, uow),
            redaction=RedactionPolicy(),
            reporting=self.reporting,
            compliance=compliance,
            assessment=assessment,
            portfolio=portfolio,
            findings=findings,
            validation=validation,
            attestation=AttestationService(
                uow,
                findings.decisions,
                findings.review,
                comment_sources(self.forge_api, clock=self.clock),
                StatementPolicy(),
                settle_move=findings.settle_move,
            ),
            exposure=exposure,
            checkouts=self.checkouts,
            component_targets=component_targets,
            below_range=BelowRangeService(
                exposure,
                advisories=self.advisories,
                sources=self.package_sources,
                feed_sources=self.feed_sources,
                inventory=Inventory(uow, hosts),
                portfolio=portfolio,
                log=AssessmentLog(uow),
                intake=intake,
                publisher=ArtifactPublisher(
                    PublishSpecs(
                        PublishSpec(BelowRangePacketsArtifact),
                        PublishSpec(BelowRangeVerdictsArtifact),
                    ),
                    self.object_store,
                    uow,
                ),
                clock=self.clock,
            ),
            ops=ops,
            spend=spend,
            catalog=catalog,
            freshness=freshness,
            feed=FeedQuery(ops, assessment, portfolio),
            ledger=ledger,
            identity=self.identity,
            code_facts=code_facts,
            sync=sync,
            onboarding=OnboardingService(portfolio, sync, ops, clock=self.clock),
            detection_quality=detection_quality,
            pqc=pqc,
            remediation=remediation,
            verification=verification,
            remediation_scheduling=RemediationSchedulingService(
                uow, findings, remediation, verification, ops, portfolio
            ),
            insight=insight,
            reports=ReportService(uow, self.object_store, insight, ops, AssessmentLog(uow)),
            dashboards=DashboardService(uow, portfolio),
        )

    @contextmanager
    def repository_observation(
        self,
    ) -> Iterator[_Observation]:
        """Observe repositories: forge facts in, derived routing state out.

        Each observation commits as its own transaction; forge facts are kept as repo-state
        assessments and on the repository row.
        """
        policy = PortfolioPolicy()
        services = self._wire(SqlTraustUnitOfWork(self.database), policy)
        yield _Observation(
            service=services.portfolio,
            query=RepoStateQuery(
                services.portfolio,
                services.assessment,
                services.findings,
                policy,
                clock=self.clock,
                hosts=self.config.forge_hosts,
            ),
        )


def _sla_policy(path: Path) -> SlaPolicy:
    try:
        document = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as e:
        raise ConfigError(f"cannot read SLA policy {path}: {e}") from e
    try:
        contracts.validate("sla-policy", document)
    except DocumentError as e:
        raise ConfigError(f"SLA policy {path}: {e}") from e
    try:
        return SlaPolicy.model_validate(document)
    except ValueError as e:
        raise ConfigError(f"SLA policy {path}: {e}") from e
