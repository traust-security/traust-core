from __future__ import annotations

import os
import shutil
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

import pydantic
import yaml

from traust_core.v1.context.config import SHIPPED_EXTERNAL_TOOLS, Locations
from traust_core.v1.context.documents import yaml_documents
from traust_core.v1.context.redaction import load_yaml_config
from traust_core.v1.errors import ConfigError, ValidationError
from traust_core.v1.models.artifacts import AdapterResultArtifact
from traust_core.v1.models.common import ToolTarget
from traust_core.v1.models.compliance import DocsTarget
from traust_core.v1.providers.clock import Clock
from traust_core.v1.providers.config_matrix import YamlLoader
from traust_core.v1.providers.forge_api import ForgeApi
from traust_core.v1.providers.http import HttpFetcher
from traust_core.v1.providers.osv import OsvAdvisoryLookup
from traust_core.v1.providers.process import ProcessRunner
from traust_core.v1.providers.sources import Checkouts
from traust_core.v1.providers.tools import govulncheck, grype, joern, opengrep, osv, osv_sbom
from traust_core.v1.providers.tools.adapter import AdapterTool, resolves
from traust_core.v1.providers.tools.cloud_config import (
    BICEP_VERSION,
    CHECKOV_TIMEOUT,
    PROBE_TIMEOUT,
    CheckovProvider,
)
from traust_core.v1.providers.tools.compliance_sources import (
    CURL_TIMEOUT,
    GithubAdrSource,
    RedHatDocSource,
)
from traust_core.v1.providers.tools.detection_quality import (
    GIT_TIMEOUT,
    GitCanaryMaterializer,
    OpengrepRulePacks,
)
from traust_core.v1.providers.tools.fleet_fix import (
    AST_GREP_TIMEOUT,
    GitFleetFixApplier,
)
from traust_core.v1.providers.tools.gitleaks import GITLEAKS_TIMEOUT, Gitleaks
from traust_core.v1.providers.tools.safe_exec import RECURSION_ENV, SafeExec, profiles_of
from traust_core.v1.providers.tools.toolchain import (
    POPULATE_SECONDS,
    PROBE_ENV,
    Toolchain,
    ToolPin,
)
from traust_core.v1.providers.tools.yara import YARA_TIMEOUT, Yara
from traust_core.v1.services.provider_catalog import core_version

if TYPE_CHECKING:
    from traust_core.v1.context.context import Context

# binaries the checkout and analysis seams run that no tool declaration names
_BASE_BINARIES = frozenset({"git", "go"})


def scanner_tools(ctx: Context) -> tuple[AdapterTool[Any], ...]:
    """Core's scanner adapters, registered by name by `Context.register_toolchain`."""
    keep = ctx.config.process.keep_env
    gitleaks = Gitleaks(
        ProcessRunner(["gitleaks", "git"], keep_env=keep, timeout_seconds=GITLEAKS_TIMEOUT),
        ctx.clock,
    )
    yara = yara_engine(
        ctx, ProcessRunner(["yara", "git"], keep_env=keep, timeout_seconds=YARA_TIMEOUT)
    )

    def rules() -> Path:
        return gitleaks_config(ctx.config.locations)

    def tool(
        name: str,
        binaries: tuple[str, ...],
        scan: Callable[[Path], AdapterResultArtifact],
        **kw: Any,
    ) -> AdapterTool[Any]:
        return AdapterTool(name, binaries, scan, ctx.clock, lambda: ctx.toolchain, **kw)

    def runner(binaries: tuple[str, ...], timeout_seconds: float) -> ProcessRunner:
        return ProcessRunner(
            binaries, keep_env=ctx.config.process.keep_env, timeout_seconds=timeout_seconds
        )

    def opengrep_scan(workspace: Path) -> Any:
        return opengrep.scan(
            workspace,
            ctx.rule_pack,
            runner=runner(("opengrep", "git"), opengrep.SCAN_TIMEOUT),
            clock=ctx.clock,
            checkouts=ctx.checkouts,
            load=yaml_documents,
            supplements=ctx.rule_pack_supplements,
            additive=(
                (ctx.config.locations.opengrep_adopter_rules,)
                if ctx.config.locations.opengrep_adopter_rules is not None
                else ()
            ),
            offline=ctx.config.air_gapped,
        )

    java_opts = os.environ.get("JOERN_JAVA_OPTS", joern.DEFAULT_JAVA_OPTS)
    grype_runner = ProcessRunner(("grype",), keep_env=PROBE_ENV, timeout_seconds=grype.SCAN_SECONDS)
    return (
        AdapterTool(
            "govulncheck",
            ("govulncheck", "go"),
            lambda w: govulncheck.scan(w, safe_exec=ctx.safe_exec, clock=ctx.clock),
            ctx.clock,
            lambda: ctx.toolchain,
            argv=lambda _: govulncheck.command(),
        ),
        AdapterTool(
            "joern",
            ("joern", "joern-parse"),
            lambda q: joern.scan(
                q.workspace,
                runner=runner(("joern", "joern-parse"), joern.SCAN_TIMEOUT),
                clock=ctx.clock,
                symbols=q.names,
                java_opts=java_opts,
            ),
            ctx.clock,
            lambda: ctx.toolchain,
            target=ToolTarget.SYMBOLS,
        ),
        AdapterTool(
            "opengrep",
            ("opengrep",),
            opengrep_scan,
            ctx.clock,
            lambda: ctx.toolchain,
            precondition=lambda: resolves(
                "opengrep", lambda: opengrep.resolve_rule_pack_dir(ctx.rule_pack)
            ),
        ),
        tool(
            "gitleaks",
            ("gitleaks",),
            lambda w: gitleaks.scan(w, rules(), mode="dir"),
            precondition=lambda: resolves("gitleaks", rules),
        ),
        tool(
            "gitleaks-history",
            ("gitleaks", "git"),
            lambda w: gitleaks.scan(w, rules(), mode="history"),
            precondition=lambda: resolves("gitleaks", rules),
        ),
        tool("yara", ("yara", "git"), lambda w: yara.scan(w)),
        AdapterTool(  # database frozen by default
            "grype",
            ("grype",),
            lambda w: grype.scan(
                w, grype_runner, ctx.clock, scanner_version=ctx.toolchain.version("grype") or ""
            ),
            ctx.clock,
            lambda: ctx.toolchain,
            argv=lambda w: grype.command(str(w)),
        ),
        AdapterTool(
            "osv",
            (),
            lambda w: osv.scan(w, osv_lookup(ctx), ctx.clock),
            ctx.clock,
            lambda: ctx.toolchain,
            precondition=lambda: resolves("osv", lambda: osv_lookup(ctx)),
        ),
        AdapterTool(
            "osv_sbom",
            (),
            lambda p: osv_sbom.scan(p, osv_lookup(ctx), ctx.clock),
            ctx.clock,
            lambda: ctx.toolchain,
            precondition=lambda: resolves("osv_sbom", lambda: osv_lookup(ctx)),
            target=ToolTarget.SBOM,
        ),
    )


def yara_engine(ctx: Context, process: ProcessRunner) -> Yara:
    """YARA on `process`, its pinned rule packs checked out through the checkout service."""
    return Yara(
        process,
        ctx.clock,
        checkouts=ctx.checkouts,
        harness_version=core_version(),
    )


def checkov_tool(ctx: Context) -> CheckovProvider:
    """Checkov on runners with its own time budgets; it needs none of the toolchain config."""
    bicep = bicep_candidates()
    keep = ctx.config.process.keep_env
    return CheckovProvider(
        ProcessRunner(["checkov"], keep_env=keep, timeout_seconds=CHECKOV_TIMEOUT),
        ProcessRunner(
            ["checkov", "git", "bicep", *(p.name for p in bicep)],
            keep_env=keep,
            timeout_seconds=PROBE_TIMEOUT,
        ),
        ctx.clock,
        bicep,
    )


def bicep_candidates() -> list[Path]:
    """Where the pinned bicep may be: `$CCA_BICEP`, PATH, then the per-user pinned install dir."""
    found = (os.environ.get("CCA_BICEP"), shutil.which("bicep"))
    home = Path.home() / ".cache" / "cca-tools" / f"bicep-{BICEP_VERSION}" / "bicep"
    return [*(Path(p) for p in found if p), home]


def gitleaks_config(locations: Locations) -> Path:
    """The gitleaks rules `locations.gitleaks_config` names; ValueError when it names none."""
    # PENDING(pack: gitleaks rules): the engine fell back to its bundled gitleaks-default.toml;
    # rule content stays pack config, so the pack sets locations.gitleaks_config to its copy.
    raw = locations.gitleaks_config
    if not raw:
        raise ValueError("gitleaks config required (locations.gitleaks_config)")
    path = locations.gitleaks_config_path()
    if path is None:
        raise ValueError(
            f"locations.gitleaks_config={raw!r} has no local path form "
            "(remote URIs are not supported for gitleaks config)"
        )
    if not path.is_file():
        raise ValueError(f"gitleaks config required (locations.gitleaks_config): no file {path}")
    return path


def load_rule_pack_supplements(path: Path) -> tuple[opengrep.SupplementalPack, ...]:
    """The supplemental packs `rule-pack-allowlist.yaml` enables."""
    return tuple(
        opengrep.supplemental_packs(_config(path, "rule-pack-allowlist")["packs"], base=path.parent)
    )


def osv_lookup(ctx: Context) -> OsvAdvisoryLookup:
    """The registry's live OSV lookup; ValueError when `register_feeds` gave none."""
    if not isinstance(ctx.advisories, OsvAdvisoryLookup):
        raise ValueError(
            "no OSV API lookup: the feeds registry has no live osv source, or it is air-gapped"
        )
    return ctx.advisories


def _tool_pins(path: Path) -> list[ToolPin]:
    """external-tools.yaml's rows, parsed once for every consumer of the declaration."""
    try:
        return [ToolPin.model_validate(t) for t in _config(path, "external-tools")["tools"]]
    except pydantic.ValidationError as e:
        raise ConfigError(f"{path}: {e}") from e


def tool_allowlist(
    extra: Iterable[str] = (), *, path: Path = SHIPPED_EXTERNAL_TOOLS
) -> frozenset[str]:
    """The process allowlist: external-tools.yaml's declared binaries, the base binaries
    (git, go), and a deployment's own additions."""
    # owner: analysis-tool-door -- the one door every tool invocation goes through
    return frozenset({p.name for p in _tool_pins(path)} | _BASE_BINARIES | set(extra))


def load_toolchain(path: Path) -> Toolchain:
    """`external-tools.yaml`'s pins, probed through a runner allowing only the pinned binaries."""
    pins = {pin.name: pin for pin in _tool_pins(path)}
    allowed = {p.name for p in pins.values()} | {
        Path(p.version_cmd[0]).name for p in pins.values() if p.version_cmd
    }
    default_db = Path.home() / ".cache" / "grype" / "db"
    return Toolchain(
        pins,
        ProcessRunner(allowed, keep_env=PROBE_ENV, timeout_seconds=POPULATE_SECONDS),
        grype_db_dir=Path(os.environ.get("GRYPE_DB_CACHE_DIR", default_db)),
    )


def load_safe_exec(path: Path) -> SafeExec:
    """`safe-exec-profiles.yaml`, at the safe-exec depth this process runs in."""
    return SafeExec(
        profiles_of(_config(path, "safe-exec-profiles")),
        depth=int(os.environ.get(RECURSION_ENV, "0")),
    )


def git_fleet_fix(
    keep_env: Sequence[str], clock: Clock, checkouts: Checkouts
) -> GitFleetFixApplier:
    """The fleet-fix applier over a writable checkout from the checkout service; it is also the
    ast-grep golden runner."""
    return GitFleetFixApplier(
        ProcessRunner(["git"], keep_env=keep_env, timeout_seconds=GIT_TIMEOUT),
        ProcessRunner(["ast-grep"], keep_env=keep_env, timeout_seconds=AST_GREP_TIMEOUT),
        clock,
        checkouts,
    )


def compliance_sources(
    keep_env: Sequence[str],
    api: ForgeApi,
    http: HttpFetcher,
    clock: Clock,
    targets: Mapping[UUID, DocsTarget],
) -> tuple[GithubAdrSource, RedHatDocSource]:
    """ADR registers read over the forge's REST API and raw GitHub files; product docs fetched
    with curl."""
    curl = ProcessRunner(["curl"], keep_env=keep_env, timeout_seconds=CURL_TIMEOUT)
    return GithubAdrSource(api, http, clock), RedHatDocSource(curl, clock, targets)


def load_detection_quality(
    keep_env: Sequence[str],
    load: YamlLoader,
    *,
    pack: Path,
    pack_version: str,
    supplements: Callable[[], Sequence[opengrep.SupplementalPack]],
    canary_sources: Path,
    canary_repos: Path,
    checkouts: Checkouts,
) -> tuple[OpengrepRulePacks, GitCanaryMaterializer]:
    """The rule-pack source over `pack` and its supplements (each read through the checkout
    service), and the canary materialiser committing `canary_sources` under `canary_repos`."""
    git = ProcessRunner(["git"], keep_env=keep_env, timeout_seconds=GIT_TIMEOUT)
    return (
        OpengrepRulePacks(pack, pack_version, supplements, checkouts, load),
        GitCanaryMaterializer(canary_sources, canary_repos, git, load),
    )


def _config(path: Path, schema: str) -> Any:
    """A rule-pack or tool config: its errors are located by line, never echoing the file."""
    return load_yaml_config(path, schema)[1]


def load_rule_allowlist(spec: str | None) -> opengrep.RuleAllowlist | None:
    """`--rule-allow`: a comma list or `@path` to a YAML or newline list of bare rule ids; None
    for no filter. An empty or missing one fails closed."""
    if not spec:
        return None
    ids: set[str] = set()
    if spec.startswith("@"):
        path = Path(spec[1:]).expanduser()
        if not path.is_file():
            raise ValidationError(f"--rule-allow: no such file {path}")
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise ValidationError(f"--rule-allow: {path} unreadable: {e}") from e
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("packs"), dict):
            # naming the file means "use these ids": each pack's `enabled` switch doesn't apply
            for cfg in doc["packs"].values():
                if isinstance(cfg, dict):
                    ids.update(str(r) for r in (cfg.get("rules") or []) if r)
        elif isinstance(doc, list):
            ids.update(str(r) for r in doc if r)
        else:
            # skip `key: value` lines so a config file never contributes its scalars as ids
            for raw in text.splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line.startswith("-") and ":" in line:
                    continue
                line = line.lstrip("-").strip().strip("'\"")
                if line and not line.endswith(":") and ":" not in line:
                    ids.add(line)
        source = str(path)
    else:
        ids = {s.strip() for s in spec.split(",") if s.strip()}
        source = "inline"
    if not ids:
        raise ValidationError(
            f"--rule-allow: {source} yielded no rule ids; refusing "
            "to run with an empty allowlist (fail-closed)"
        )
    return opengrep.RuleAllowlist(frozenset(ids), source)
