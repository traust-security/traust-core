from __future__ import annotations

import os
import re
from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

import pydantic
import sqlalchemy as sa
import yaml

from traust_core.v1 import contracts
from traust_core.v1.context.redaction import load_yaml_config, locate
from traust_core.v1.errors import ConfigError
from traust_core.v1.models.artifacts import ARTIFACT_TYPES
from traust_core.v1.models.compliance import DocsTarget
from traust_core.v1.models.inventory import DEFAULT_FORGE_HOSTS
from traust_core.v1.models.operations import (
    REMEDIATE_FINDING,
    Budget,
    RecordingStartScope,
    RecordKind,
)
from traust_core.v1.models.vocabulary import DependencyEvidenceLevel, Ecosystem, ImpactTier
from traust_core.v1.providers.analysis import IMPACT_ARSENAL
from traust_core.v1.services.findings.rating import RatingConfig
from traust_core.v1.services.findings.review import ReviewConfig
from traust_core.v1.services.identity import IdentityConfig
from traust_core.v1.services.ledger import LedgerConfig
from traust_core.v1.services.remediation import RemediationConfig


class _Model(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(extra="forbid", frozen=True)


def _read_env(name: str | None, field: str) -> str | None:
    if name is None:
        return None
    if (value := os.environ.get(name)) is None:
        raise ConfigError(f"{field} names unset variable {name}")
    if value == "":
        raise ConfigError(f"{field} names variable {name} that is set but empty")
    return value


class DatabaseConfig(_Model):
    url: str | None = None
    password_env: str | None = None

    def password(self) -> str | None:
        return _read_env(self.password_env, "database.password_env")

    def engine_url(self) -> sa.URL:
        if self.url is None:
            raise ConfigError("database.url is not set")
        try:
            url = sa.make_url(self.url)
        except sa.exc.ArgumentError as e:
            raise ConfigError("database.url is invalid") from e
        return url.set(password=pw) if (pw := self.password()) else url


class S3ArtifactsConfig(_Model):
    bucket: str = pydantic.Field(min_length=1)
    prefix: str = ""
    endpoint_url: str | None = pydantic.Field(
        default=None,
        pattern=(
            r"^https?://(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
            r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|"
            r"\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?/?$"
        ),
    )
    region: str | None = pydantic.Field(default=None, min_length=1)
    access_key_env: str | None = pydantic.Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    secret_key_env: str | None = pydantic.Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")

    @pydantic.model_validator(mode="after")
    def _paired_credentials(self) -> S3ArtifactsConfig:
        if (self.access_key_env is None) != (self.secret_key_env is None):
            raise ValueError("artifacts.s3 credentials must name both environment variables")
        return self

    @pydantic.model_validator(mode="after")
    def _secure_endpoint(self) -> S3ArtifactsConfig:
        if self.endpoint_url is not None and self.endpoint_url.startswith("http://"):
            host = urlsplit(self.endpoint_url).hostname
            try:
                loopback = ip_address(host or "").is_loopback
            except ValueError:
                loopback = host == "localhost"
            if not loopback:
                raise ValueError("artifacts.s3.endpoint_url requires HTTPS outside loopback")
        return self

    def credentials(self) -> tuple[str | None, str | None]:
        return (
            _read_env(self.access_key_env, "artifacts.s3.access_key_env"),
            _read_env(self.secret_key_env, "artifacts.s3.secret_key_env"),
        )


class ArtifactsConfig(_Model):
    path: Path = Path("artifacts")
    s3: S3ArtifactsConfig | None = None

    @pydantic.model_validator(mode="after")
    def _one_store(self) -> ArtifactsConfig:
        if self.s3 is not None and "path" in self.model_fields_set:
            raise ValueError("artifacts.path and artifacts.s3 cannot both be set")
        return self


class ProcessConfig(_Model):
    allowed_binaries: tuple[str, ...] = ()
    keep_env: tuple[str, ...] = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
    timeout_seconds: float = 600.0


class HttpConfig(_Model):
    """Retry policy for outbound provider HTTP (RetryPolicy fields)."""

    max_attempts: int = 4
    timeout_seconds: float = 120.0
    backoff_base_seconds: float = 1.0
    max_wait_seconds: float = 60.0
    jitter_seconds: float = 0.5


FIRST_PARTY_LOGGERS = (
    "traust",
    "traust_core",
    "traust_engine",
    "traust_ledger",
    "traust_contracts",
)


class LoggingConfig(_Model):
    outputs: tuple[Literal["stderr", "file"], ...] = ("stderr", "file")
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    levels: dict[str, Literal["DEBUG", "INFO", "WARNING", "ERROR"]] = pydantic.Field(
        default_factory=lambda: {"traust_core.rest.access": "INFO"}
    )
    format: Literal["json", "text"] = "json"
    file: Path = Path("logs/traust.log")
    max_bytes: int = pydantic.Field(default=10_000_000, ge=1024)
    backups: int = pydantic.Field(default=5, ge=1)

    @pydantic.field_validator("outputs")
    @classmethod
    def _at_least_one_unique_output(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("logging outputs must not be empty")
        if len(value) != len(set(value)):
            raise ValueError("logging outputs must be unique")
        return value

    @pydantic.field_validator("levels")
    @classmethod
    def _project_loggers_only(cls, value: dict[str, str]) -> dict[str, str]:
        if any(
            not any(name == root or name.startswith(f"{root}.") for root in FIRST_PARTY_LOGGERS)
            for name in value
        ):
            raise ValueError("logger level overrides must name first-party traust loggers")
        return value


def _local_path(value: str | None) -> Path | None:
    if not value or ("://" in value and not value.startswith("file://")):
        return None
    return Path(value.removeprefix("file://"))


class Locations(_Model):
    """`locations:` in traust.yaml: where the harness reads and writes runtime data."""

    workspace: str | None = None
    analysis_results: str | None = None
    portfolio_graph: str | None = None
    progress_tracker: str | None = None
    rule_drafts: str | None = None
    feeds_cache: str | None = None
    gitleaks_config: str | None = None
    opengrep_rules: str | None = None
    opengrep_adopter_rules: str | None = None
    product_definitions: str | None = None
    sarif_tool_uri: str | None = None
    inputs: str | None = None
    mirror_cache: str | None = None

    provenance_trust: str | None = None

    @pydantic.field_validator("opengrep_adopter_rules")
    @classmethod
    def _local_adopter_rules(cls, value: str | None) -> str | None:
        if value is not None and (not value.strip() or "://" in value or value.startswith("git@")):
            raise ValueError("opengrep_adopter_rules must be a non-empty local path")
        return value

    def _absolute(self, home: Path) -> dict[str, str]:
        # Same rule as traust-contracts' loader: URIs stay as written; `inputs` follows traust's.
        out = {}
        for field in _PATH_FIELDS:
            value = getattr(self, field)
            if value and "://" not in value and not Path(value).is_absolute():
                out[field] = str((home / value).resolve())
        if (inputs := _local_path(self.inputs)) and not inputs.is_absolute():
            out["inputs"] = str((home / inputs).resolve())
        return out

    @staticmethod
    def require(value: Path | None, name: str) -> Path:
        """`value`, or a ConfigError naming the location that is unset (or remote-only)."""
        if value is None:
            raise ConfigError(
                f"{name} not configured: set `locations.{name}` in traust.yaml "
                "(or it is a remote URI with no local form)"
            )
        return value

    def analysis_results_dir(self) -> Path | None:
        return _local_path(self.analysis_results)

    def workspace_dir(self) -> Path:
        return self.require(_local_path(self.workspace), "workspace")

    def inputs_dir(self) -> Path:
        """`inputs` when set, else `<workspace>/inputs`."""
        if not self.inputs:
            return self.workspace_dir() / "inputs"
        return self.require(_local_path(self.inputs), "inputs")

    def progress_tracker_dir(self) -> Path | None:
        return _local_path(self.progress_tracker)

    def feeds_cache_dir(self) -> Path | None:
        return _local_path(self.feeds_cache)

    def gitleaks_config_path(self) -> Path | None:
        return _local_path(self.gitleaks_config)

    def rule_drafts_dir(self) -> Path | None:
        """`rule_drafts` when set, else `<progress_tracker>/metrics/rule-mining/rule-drafts`."""
        if self.rule_drafts:
            return _local_path(self.rule_drafts)
        root = self.progress_tracker_dir()
        return root / "metrics" / "rule-mining" / "rule-drafts" if root else None

    def portfolio_graph_db(self) -> Path | None:
        """`portfolio_graph` when set, else `<analysis_results>/graph/portfolio-graph.db`."""
        if self.portfolio_graph:
            return _local_path(self.portfolio_graph)
        root = self.analysis_results_dir()
        return root / "graph" / "portfolio-graph.db" if root else None

    def findings_db(self) -> Path | None:
        root = self.analysis_results_dir()
        return root / "graph" / "findings.db" if root else None

    def mirror_cache_dir(self, home: Path) -> Path:
        """The git mirror cache root: `mirror_cache` when set, else `<home>/mirrors`. Unlike the
        locations above it has a default, so checkouts work with no configuration."""
        if self.mirror_cache is None:
            return home / "mirrors"
        if (local := _local_path(self.mirror_cache)) is None:
            raise ConfigError("locations.mirror_cache must be a local path")
        return local if local.is_absolute() else home / local

    def provenance_trust_path(self) -> Path | None:
        return _local_path(self.provenance_trust)


class FeedsConfig(_Model):
    osv_access: Literal["api", "air-gapped"] = "api"  # air-gapped: exported OSV records only
    # source -> the environment variable holding its API key (`nvd: NVD_API_KEY`). Optional:
    # a source not named here, or named with an unset or empty variable, goes keyless.
    api_keys: dict[
        Annotated[str, pydantic.StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]*$")],
        Annotated[str, pydantic.StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")],
    ] = pydantic.Field(default_factory=dict)

    def api_key_values(self) -> dict[str, str]:
        """Each named source's API key that its variable holds. Whether the value can travel in
        a header is ApiKey's check, made when the feeds load and before any registers."""
        return self._resolved()[0]

    def unset_api_keys(self) -> dict[str, str]:
        """The named sources whose variable is unset or empty (source -> variable): they run
        keyless at the source's lower rate limit rather than failing the feeds."""
        return self._resolved()[1]

    def _resolved(self) -> tuple[dict[str, str], dict[str, str]]:
        """Every named variable read through the shared secret resolver: set ones as keys, the
        unset or empty ones (which `_read_env` refuses) apart."""
        keys: dict[str, str] = {}
        unset: dict[str, str] = {}
        for source, name in self.api_keys.items():
            try:
                value = _read_env(name, f"feeds.api_keys.{source}")
            except ConfigError:
                unset[source] = name
                continue
            assert value is not None  # _read_env returns None only for no variable name
            keys[source] = value
        return keys, unset


class ComplianceConfig(_Model):
    # Official docs coordinates by product id; the contract's schema checks their shapes.
    docs_targets: dict[UUID, DocsTarget] = pydantic.Field(default_factory=dict)


class ExecutionConfig(_Model):
    sandbox: Literal["none", "podman"] = "none"  # how a target's own build and test code runs


class CampaignConfig(_Model):
    tracking_reference: str | None = None  # the issue-tracker key reports cite
    display_name: str | None = None


class ImpactPluginConfig(_Model):
    """A deployment-declared analysis plug-in: a command that prints one impact-evidence
    document for one query (ecosystem, package, version, checkout path as its trailing
    arguments), capped at its declared level."""

    name: str
    ecosystem: Ecosystem
    level: DependencyEvidenceLevel
    tier: ImpactTier  # the evidence kind it performs, from the contracts vocabulary
    run: tuple[str, ...] = pydantic.Field(min_length=1)


class ImpactConfig(_Model):
    """Which analysis tools deepen impact reads. `analyzers` names tools from the registered
    arsenal (an unknown name refuses startup); absent or empty means L1 only — the SBOM read
    stays complete without analyzers by construction. `plugins` declare command plug-ins."""

    analyzers: tuple[str, ...] = ()
    plugins: tuple[ImpactPluginConfig, ...] = ()

    @pydantic.field_validator("analyzers")
    @classmethod
    def _arsenal_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if unknown := sorted(set(value) - IMPACT_ARSENAL):
            raise ValueError(f"impact.analyzers names no arsenal tool: {unknown}")
        return value


class OverridesConfig(_Model):
    """What an adopter may point at its own file for. Tool pins, safe-exec profiles and the
    feeds registry are the project's opinions: they ship with traust-core (`SHIPPED`)."""

    rule_pack_allowlist: Path | None = None  # absent: no supplemental rule packs


_SHIPPED_DIR = Path(__file__).parent / "shipped"
SHIPPED_EXTERNAL_TOOLS = _SHIPPED_DIR / "external-tools.yaml"
SHIPPED_SAFE_EXEC_PROFILES = _SHIPPED_DIR / "safe-exec-profiles.yaml"
SHIPPED_FEEDS = _SHIPPED_DIR / "feeds.yaml"


class RecordingConfig(_Model):
    """Server-owned asset capabilities; absent bindings grant no report-recording access."""

    assessment: tuple[str, ...] = ()
    triage: tuple[str, ...] = ()
    validation: tuple[str, ...] = ()
    verification: tuple[str, ...] = ()
    start: tuple[RecordingStartScope, ...] = ()

    @pydantic.model_validator(mode="after")
    def _one_stage_per_asset(self) -> RecordingConfig:
        """An asset on two report kinds' allowlists is ambiguous: submit and preflight
        resolve a stage from the asset alone, so the config refuses such a binding rather
        than let the service guess (a service wired outside RecordingConfig gets a
        ConfigError at the gate for the same reason). REMEDIATE_FINDING is the one
        deliberate alias (remediation rides the triage allowlist until contracts grows a
        recording.remediation section) and is legal on triage only — anywhere else it is
        a misbinding whose remediation prerequisite nothing wires."""
        # errors name list positions, never the asset: a value pasted into a list stays out.
        # A repeat within one kind's list is harmless (each allowlist is a set downstream);
        # only the same asset on two kinds is ambiguous.
        names: dict[str, tuple[RecordKind, str]] = {}
        for kind in (
            RecordKind.TRIAGE,
            RecordKind.ASSESSMENT,
            RecordKind.VALIDATION,
            RecordKind.VERIFICATION,
        ):
            for index, asset in enumerate(getattr(self, kind.value)):
                at = f"recording.{kind.value}[{index}]"
                if asset == REMEDIATE_FINDING:
                    if kind is not RecordKind.TRIAGE:
                        raise ValueError(
                            f"{at} is the remediation alias {REMEDIATE_FINDING}, which belongs "
                            "to the triage allowlist"
                        )
                    continue
                first_kind, first_at = names.setdefault(asset, (kind, at))
                if first_kind is not kind:
                    raise ValueError(
                        f"{first_at} and {at} list the same asset: a recording asset belongs "
                        "to one report kind"
                    )
        return self


_WINDOW = re.compile(r"^([1-9][0-9]*)([mhd])$")
_WINDOW_UNITS = {"m": "minutes", "h": "hours", "d": "days"}
_MAX_WINDOW = timedelta(days=36_500)  # a century: past any deployment, inside datetime's range


def _window(value: object) -> object:
    """`7d`/`24h`/`30m` as a timedelta: traust.yaml's duration vocabulary (the pack's)."""
    if not (isinstance(value, str) and (matched := _WINDOW.fullmatch(value))):
        return value
    try:
        window = timedelta(**{_WINDOW_UNITS[matched[2]]: int(matched[1])})
    except OverflowError:  # digits past timedelta's own range
        raise ValueError("retention.artifacts window is out of range") from None
    if window > _MAX_WINDOW:  # a cutoff it cannot subtract would fail the sweep, not the file
        raise ValueError("retention.artifacts window is out of range")
    return window


RetentionWindow = Annotated[timedelta, pydantic.BeforeValidator(_window)]


class RetentionConfig(_Model):
    """How long each artifact kind's bytes are kept; a kind absent here is kept forever."""

    artifacts: dict[str, RetentionWindow] = pydantic.Field(default_factory=dict)

    @pydantic.field_validator("artifacts")
    @classmethod
    def _known_kinds(cls, value: dict[str, timedelta]) -> dict[str, timedelta]:
        # Never the key itself: a value pasted into the file as a key stays out of the error.
        unknown = len(set(value) - {artifact.schema for artifact in ARTIFACT_TYPES})
        if unknown:
            raise ValueError(f"retention.artifacts names {unknown} kind(s) no artifact type has")
        return value


_PATH_FIELDS = (
    "workspace",
    "analysis_results",
    "portfolio_graph",
    "progress_tracker",
    "rule_drafts",
    "feeds_cache",
    "gitleaks_config",
    "opengrep_rules",
    "opengrep_adopter_rules",
    "mirror_cache",
    "provenance_trust",
)


CONFIG_FILE = "traust.yaml"


class Config(_Model):
    """traust.yaml (contracts `traust`): everything an adopter sets; env only for secrets."""

    home: Path = pydantic.Field(default_factory=lambda: Path.home() / ".traust")
    database: DatabaseConfig = DatabaseConfig()
    artifacts: ArtifactsConfig = ArtifactsConfig()
    retention: RetentionConfig = RetentionConfig()
    process: ProcessConfig = ProcessConfig()
    http: HttpConfig = HttpConfig()
    logging: LoggingConfig = LoggingConfig()
    rating: RatingConfig = RatingConfig()
    review: ReviewConfig = ReviewConfig()
    ledger: LedgerConfig | None = None  # optional for standalone use, not decision-writing orders
    identity: IdentityConfig | None = None  # absent: no caller can be verified
    recording: RecordingConfig = RecordingConfig()
    allowed_repo_hosts: tuple[str, ...] = ()
    forge_hosts: dict[str, str] = pydantic.Field(default_factory=lambda: dict(DEFAULT_FORGE_HOSTS))
    forge_tokens: dict[str, str] = {}  # host -> env var holding its API token; absent: anonymous
    budgets: tuple[Budget, ...] = ()  # monthly spend per lane; absent lanes are never bound
    remediation: RemediationConfig = RemediationConfig()
    compliance: ComplianceConfig = ComplianceConfig()
    locations: Locations = Locations()  # relative paths resolve against traust.yaml's directory
    feeds: FeedsConfig = FeedsConfig()
    execution: ExecutionConfig = ExecutionConfig()
    campaign: CampaignConfig = CampaignConfig()
    overrides: OverridesConfig = OverridesConfig()
    impact: ImpactConfig = ImpactConfig()
    # The top-level keys the traust.yaml file set (the file's own keys, never defaults); the
    # zero-config defaults and hand-built configs set none. Private: the contracts schema owns
    # the public field set. Preflight checks requirements against it.
    _provided: frozenset[str] = pydantic.PrivateAttr(default=frozenset())
    # The home this config was loaded from (None for the zero-config defaults); preflight's
    # completeness audit examines it, not whatever $TRAUST_CONFIG_HOME points at. Private for
    # the same reason as _provided.
    _config_home: Path | None = pydantic.PrivateAttr(default=None)

    @property
    def provided(self) -> frozenset[str]:
        """The top-level keys the traust.yaml file set; preflight checks config requirements
        against it."""
        return self._provided

    @property
    def config_home(self) -> Path | None:
        """The directory this config was loaded from; None when nothing was loaded."""
        return self._config_home

    @property
    def air_gapped(self) -> bool:
        """Whether air-gapped mode is active (currently driven by `feeds.osv_access`)."""
        return self.feeds.osv_access == "air-gapped"

    @pydantic.field_validator("home")
    @classmethod
    def _expand_home(cls, value: Path) -> Path:
        return value.expanduser()

    @pydantic.field_validator("forge_hosts", "forge_tokens")
    @classmethod
    def _lowercase_hosts(cls, value: dict[str, str]) -> dict[str, str]:
        # URL parsing lowercases hostnames, so a lookup by a mixed-case key would never match
        return {host.strip().lower(): kind for host, kind in value.items()}

    def forge_token_values(self) -> dict[str, str]:
        return {
            host: value
            for host, name in self.forge_tokens.items()
            if (value := _read_env(name, f"forge_tokens.{host}"))
        }

    def valve_salt(self) -> str | None:
        return _read_env(self.review.valve_salt_env, "review.valve_salt_env")

    def artifacts_path(self) -> Path:
        """Where local artifact bytes live; relative paths are under home, never the cwd."""
        if self.artifacts.s3 is not None:
            raise ConfigError("artifacts.path is unavailable when artifacts.s3 is configured")
        path = self.artifacts.path.expanduser()
        return path if path.is_absolute() else self.home / path

    def record_store_url(self) -> sa.URL:
        if self.database.url is not None:
            return self.database.engine_url()
        return sa.URL.create("sqlite", database=str(self.home / "traust.db"))

    @classmethod
    def from_home(cls, home: Path | None) -> Config:
        """`<home>/traust.yaml`; no home or no file keeps the zero-config defaults."""
        path = home / CONFIG_FILE if home is not None else None
        return cls.from_file(path) if path is not None and path.is_file() else cls()

    @classmethod
    def from_file(cls, path: Path) -> Config:
        """A traust.yaml, schema-checked; relative locations and overrides resolve beside it."""
        # traust.yaml names the deployment's secrets: its errors are located by line and worded
        # by the schema, never echoing what the file holds
        text, data = load_yaml_config(path, "traust", empty={})
        provided = frozenset(data)
        try:
            locations = Locations.model_validate(
                {k: v for k, v in data.pop("locations", {}).items() if k in Locations.model_fields}
            )
        except pydantic.ValidationError as e:
            error, cause = _redacted(path, text, e, under=("locations",))
            raise error from cause  # the cause is rebuilt without the input, never `e`
        try:
            config = cls.model_validate(data)
        except pydantic.ValidationError as e:
            error, cause = _redacted(path, text, e)
            raise error from cause
        home = path.parent
        overrides = {k: (home / v).resolve() for k, v in config.overrides if v is not None}
        loaded = config.model_copy(
            update={
                "locations": locations.model_copy(update=locations._absolute(home)),
                "overrides": config.overrides.model_copy(update=overrides),
            }
        )
        loaded._provided = provided
        loaded._config_home = home
        return loaded


def _redacted(
    path: Path, text: str, e: pydantic.ValidationError, *, under: tuple[str, ...] = ()
) -> tuple[ConfigError, pydantic.ValidationError]:
    """A traust.yaml model error that never echoes the file: located by line, through the
    schema's own names, with the validators' own messages (code-authored, they say which rule
    failed). Its cause is rebuilt the same way, with inputs hidden."""
    names = contracts.config_property_names("traust")
    root = yaml.compose(text)
    issues, line_errors = [], []
    for err in e.errors(include_input=False, include_url=False):
        line, where = locate(root, (*under, *err["loc"]), names)
        at = f"line {line}: " if line else ""
        issues.append(f"{at}{where}: {err['msg']}")
        detail = {"type": err["type"], "loc": tuple(where.split("/")), "input": None}
        if "ctx" in err:
            ctx = dict(err["ctx"])
            if err["type"] == "value_error":
                ctx["error"] = ValueError(str(ctx.get("error", "")))
            detail["ctx"] = ctx
        line_errors.append(detail)
    cause = pydantic.ValidationError.from_exception_data(e.title, line_errors, hide_input=True)
    return ConfigError(f"{path}: {'; '.join(issues)}"), cause
