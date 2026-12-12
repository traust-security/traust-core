from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.v1.providers.tools.opengrep_fixtures import write_rule
from traust_core.v1.context import Config, Context
from traust_core.v1.context import context as context_module
from traust_core.v1.context import tools as context_tools
from traust_core.v1.context.config import Locations, ProcessConfig
from traust_core.v1.context.tools import (
    gitleaks_config,
    load_rule_allowlist,
    load_safe_exec,
    load_toolchain,
    scanner_tools,
    tool_allowlist,
)
from traust_core.v1.errors import (
    ConfigError,
    ScannerError,
    ScannerFailure,
    ServiceError,
    ValidationError,
)
from traust_core.v1.models.artifacts import AdapterResultArtifact
from traust_core.v1.models.assessment import ToolName
from traust_core.v1.models.common import SymbolQuery, ToolRequest
from traust_core.v1.providers.base import Readiness, argv_digest
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.process import ProcessResult
from traust_core.v1.providers.tools import (
    DatabaseStatus,
    ToolProvider,
    govulncheck,
    grype,
    joern,
    opengrep,
    osv,
    osv_sbom,
)
from traust_core.v1.providers.tools import adapter as adapter_module
from traust_core.v1.providers.tools.adapter import AdapterTool, adapter_result
from traust_core.v1.providers.tools.cloud_config import CheckovProvider
from traust_core.v1.providers.tools.gitleaks import Gitleaks
from traust_core.v1.providers.tools.opengrep import RuleAllowlist, SupplementalPack
from traust_core.v1.providers.tools.safe_exec import RECURSION_ENV
from traust_core.v1.providers.tools.toolchain import GRYPE_DB_MAX_AGE, Toolchain, ToolPin
from traust_core.v1.providers.tools.yara import Yara
from traust_core.v1.services.provider_catalog import Capability, CapabilityKind

FIXTURES = Path(__file__).parents[2] / "fixtures" / "tools"
EXTERNAL_TOOLS = FIXTURES / "external-tools.yaml"
SAFE_EXEC = FIXTURES / "safe-exec-profiles.yaml"
GITLEAKS_RULES = FIXTURES / "gitleaks-rules.toml"
NOW = datetime(2026, 10, 24, 12, tzinfo=UTC)
SCANNERS = {"gitleaks": ("gitleaks",), "grype": ("grype",), "osv": ()}


@pytest.fixture
def home(tmp_path: Path) -> Path:
    config = tmp_path / "config"
    shutil.copytree(FIXTURES, config)
    return config


def _ctx(tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch, **scans: Any) -> Context:
    ctx = Context(Config(home=tmp_path / "store"), clock=FixedClock(NOW))

    def scanners(c: Context) -> tuple[AdapterTool[Any], ...]:
        return tuple(
            AdapterTool(
                name,
                binaries,
                scans.get(name, lambda w: {"scanned": w}),
                c.clock,
                lambda: c.toolchain,
                precondition=lambda: Readiness(ready=True),
            )
            for name, binaries in SCANNERS.items()
        )

    monkeypatch.setattr(context_module, "scanner_tools", scanners)
    ctx.register_toolchain(home / "external-tools.yaml", home / "safe-exec-profiles.yaml")
    return ctx


def test_core_registers_its_scanners_with_their_pins_floors(tmp_path: Path) -> None:
    ctx = Context(Config(home=tmp_path))
    scanners = [
        "govulncheck",
        "joern",
        "opengrep",
        "gitleaks",
        "gitleaks-history",
        "yara",
        "grype",
        "osv",
        "osv_sbom",
    ]
    assert [t.name for t in scanner_tools(ctx)] == scanners
    ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)
    assert ctx.tools.names() == sorted(["checkov", *scanners])
    assert isinstance(ctx.tools.get("checkov"), CheckovProvider)
    assert ctx.tool_floors == {}  # Checkov's pin is in core, not external-tools.yaml
    assert all(isinstance(ctx.tools.get(n), ToolProvider) for n in ctx.tools.names())
    assert ctx.tool_floors == {
        "govulncheck": "1.6.0",
        "joern": "4.0.600",
        "opengrep": "1.25.0",
        "gitleaks": "8.30.1",
        "gitleaks-history": "8.30.1",
        "yara": "4.5.8",
        "grype": "0.115.0",
    }


def _scanning(tmp_path: Path, **locations: str) -> Context:
    ctx = Context(
        Config(home=tmp_path / "store", locations=Locations(**locations)), clock=FixedClock(NOW)
    )
    ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)
    return ctx


def _found(tool: str, target: Path) -> AdapterResultArtifact:
    finding = {"id": f"{tool}/x", "title": "x", "severity": "high", "locations": [{"path": "a"}]}
    return adapter_result(str(target), tool, [finding], scanned_at=NOW, scanner_version="8.30.1")


@pytest.mark.parametrize(
    ("tool", "scanner", "expect"),
    [
        ("gitleaks", Gitleaks, ((GITLEAKS_RULES,), {"mode": "dir"})),
        ("gitleaks-history", Gitleaks, ((GITLEAKS_RULES,), {"mode": "history"})),
        ("yara", Yara, ((), {})),
    ],
)
def test_run_tools_calls_each_scanners_own_scan_with_its_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool: str, scanner: type, expect: Any
) -> None:
    seen: list[tuple[Path, Any]] = []

    def scan(self: object, target: Path, *args: Any, **kw: Any) -> AdapterResultArtifact:
        seen.append((target, (args, kw)))
        return _found(tool, target)

    monkeypatch.setattr(scanner, "scan", scan)
    monkeypatch.setattr(AdapterTool, "check", lambda self: Readiness(ready=True))
    ctx = _scanning(tmp_path, gitleaks_config=str(GITLEAKS_RULES))
    run = ctx.services().assessment.run_tools(tmp_path, [ToolName(tool)])
    assert run.data(tool, AdapterResultArtifact).findings[0].id == f"{tool}/x"
    acquisition = run.results[tool].acquisition
    assert (acquisition.version, acquisition.acquired_at) == ("8.30.1", NOW)
    assert (acquisition.argv_sha256, acquisition.db_built_at) == (None, None)
    assert seen == [(tmp_path, expect)]


@pytest.mark.parametrize(
    ("locations", "detail"),
    [
        ({}, "gitleaks: gitleaks config required (locations.gitleaks_config)"),
        ({"gitleaks_config": "s3://bucket/rules.toml"}, "has no local path form"),
        ({"gitleaks_config": "/absent.toml"}, "required (locations.gitleaks_config): no file"),
    ],
)
def test_gitleaks_is_not_ready_without_the_rules_the_pack_configures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, locations: dict[str, str], detail: str
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    ctx = _scanning(tmp_path, **locations)
    for name in ("gitleaks", "gitleaks-history"):
        readiness = ctx.tools.get(name).check()
        assert not readiness.ready and detail in readiness.detail
    ready = _scanning(tmp_path / "ok", gitleaks_config=str(GITLEAKS_RULES))
    assert ready.tools.get("gitleaks").check() == Readiness(ready=True)


def test_the_gitleaks_rules_are_the_local_file_locations_names(tmp_path: Path) -> None:
    assert gitleaks_config(Locations(gitleaks_config=f"file://{GITLEAKS_RULES}")) == GITLEAKS_RULES


def test_the_allowlist_derives_from_the_tool_declaration_and_can_only_gain_extras() -> None:
    allowed = tool_allowlist(("deploy-only",), path=EXTERNAL_TOOLS)
    # a representative declared pair, not a hand-synced copy of the fixture
    assert allowed >= {"syft", "govulncheck", "git", "go", "deploy-only"}
    assert "whoami" not in allowed


def test_process_allowed_binaries_refuses_anything_but_a_bare_name() -> None:
    # the allowlist matches on the bare name: a path never widens, so refuse it at load
    with pytest.raises(ConfigError, match="bare name"):
        ProcessConfig(allowed_binaries=("/usr/bin/syft",))
    with pytest.raises(ConfigError, match="bare name"):
        ProcessConfig(allowed_binaries=("sy ft",))
    with pytest.raises(ConfigError, match="bare name"):
        ProcessConfig(allowed_binaries=("",))
    assert ProcessConfig(allowed_binaries=["syft"]).allowed_binaries == ("syft",)


def test_the_process_door_allows_declared_tools_with_an_empty_config(tmp_path: Path) -> None:
    ctx = Context(Config(home=tmp_path))
    assert ctx.process.allows("syft") and ctx.process.allows("govulncheck")
    assert ctx.process.allows("git") and ctx.process.allows("go")
    assert not ctx.process.allows("whoami")


def test_process_allowed_binaries_is_an_optional_extra_that_can_only_add(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / "traust.yaml").write_text(
        f"home: {tmp_path / 'store'}\nprocess:\n  allowed_binaries: [whoami]\n"
    )
    ctx = Context(Config.from_home(home))
    assert ctx.process.allows("whoami")
    assert ctx.process.allows("syft")
    assert not ctx.process.allows("nc")


def test_the_toolchain_reads_every_pin_and_allows_only_pinned_binaries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(tmp_path / "grype"))
    toolchain = load_toolchain(EXTERNAL_TOOLS)
    assert list(toolchain.pins)[:4] == ["opengrep", "gitleaks", "syft", "grype"]
    assert toolchain.pins["govulncheck"] == ToolPin(
        name="govulncheck",
        expected="1.6.0",
        version_cmd=("govulncheck", "-version"),
        version_regex=r"govulncheck@v(\d+)\.(\d+)\.(\d+)",
        consumers=("secure-code-audit", "secure-rpm-audit", "triage"),
    )
    assert toolchain.db_cache_dirs() == {"grype": tmp_path / "grype"}
    toolchain.version("joern")
    for unpinned in ("curl", "bash"):
        with pytest.raises(ValidationError, match=r"never allowed|not allowed"):
            toolchain.version(unpinned)


def test_grypes_cache_defaults_under_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRYPE_DB_CACHE_DIR", raising=False)
    cache = load_toolchain(EXTERNAL_TOOLS).db_cache_dirs()["grype"]
    assert cache == Path.home() / ".cache" / "grype" / "db"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (None, "No such file"),
        ("tools: [unclosed\n", "invalid YAML at line"),
        ("tools: []\n", "external-tools"),
        ("tools:\n  - {name: x, expected: '1', version_regex: 5}\n", "version_regex"),
    ],
)
def test_a_bad_pins_file_is_a_config_error_naming_it(
    tmp_path: Path, text: str | None, message: str
) -> None:
    path = tmp_path / "external-tools.yaml"
    if text is not None:
        path.write_text(text)
    with pytest.raises(ConfigError, match=str(path)) as raised:
        load_toolchain(path)
    assert message in str(raised.value)


def test_safe_exec_reads_the_profiles_and_its_depth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(RECURSION_ENV, "3")
    safe_exec = load_safe_exec(SAFE_EXEC)
    assert "govulncheck" in safe_exec.profile("go-scan").allow
    assert (
        "recursion"
        in safe_exec.validate_argv(["echo"], safe_exec.profile("validation-step")).reason
    )
    monkeypatch.delenv(RECURSION_ENV)
    assert (
        load_safe_exec(SAFE_EXEC).validate_argv(["echo"], safe_exec.profile("validation-step")).ok
    )


def test_a_bad_profiles_file_is_a_config_error_naming_it(tmp_path: Path) -> None:
    path = tmp_path / "safe-exec-profiles.yaml"
    path.write_text("version: 1\nprofiles: {evil: {allow: [sudo]}}\n")
    with pytest.raises(ConfigError, match="hard denies are never grantable"):
        load_safe_exec(path)
    path.write_text("profiles: {}\n")
    with pytest.raises(ConfigError, match=str(path)):
        load_safe_exec(path)


def test_the_context_serves_the_registered_toolchain_and_profiles(tmp_path: Path) -> None:
    ctx = Context(Config(home=tmp_path))
    ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)
    assert isinstance(ctx.toolchain, Toolchain) and ctx.toolchain is ctx.toolchain
    assert "govulncheck" in ctx.safe_exec.profile("go-scan").allow


def test_without_a_registered_toolchain_its_doors_say_how_to_get_one(tmp_path: Path) -> None:
    ctx = Context(Config(home=tmp_path))
    with pytest.raises(ConfigError, match=r"Context\.register_toolchain"):
        ctx.toolchain  # noqa: B018
    with pytest.raises(ConfigError, match=r"Context\.register_toolchain"):
        ctx.safe_exec  # noqa: B018


def test_a_second_registration_is_refused(tmp_path: Path) -> None:
    ctx = Context(Config(home=tmp_path))
    ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)
    with pytest.raises(ConfigError, match="registered twice"):
        ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)


def test_the_config_is_read_on_first_use_so_a_home_without_it_runs_everything_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bare = tmp_path / "bare"
    bare.mkdir()
    ctx = _ctx(tmp_path, bare, monkeypatch)
    assert ctx.tools.names() == sorted([*SCANNERS, "checkov"])
    ctx.services()
    assert ctx.tools.get("checkov").name == "checkov"
    with pytest.raises(ConfigError, match=r"external-tools\.yaml"):
        ctx.tools.get("grype")
    with pytest.raises(ConfigError, match=r"safe-exec-profiles\.yaml"):
        ctx.safe_exec  # noqa: B018


def test_every_scanner_is_registered_reporting_itself_with_its_pins_floor(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, home, monkeypatch)
    assert ctx.tool_floors == {}
    assert all(isinstance(ctx.tools.get(n), ToolProvider) for n in ctx.tools.names())
    assert ctx.tool_inspector is None
    assert ctx.tool_floors == {"gitleaks": "8.30.1", "grype": "0.115.0"}


def test_run_tools_calls_the_scan_through_the_services(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Path] = []
    monkeypatch.setattr(AdapterTool, "check", lambda self: Readiness(ready=True))
    ctx = _ctx(tmp_path, home, monkeypatch, gitleaks=lambda w: seen.append(w) or "found")
    run = ctx.services().assessment.run_tools(tmp_path, [ToolName("gitleaks")])
    assert run.data("gitleaks", str) == "found" and seen == [tmp_path]
    assert run.results["gitleaks"].acquisition.acquired_at == NOW


def test_unready_tools_stop_run_tools_before_any_scan(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, home, monkeypatch, grype=lambda _: pytest.fail("scanned"))
    monkeypatch.setattr(
        AdapterTool, "check", lambda self: Readiness(ready=False, detail="grype not on PATH")
    )
    with pytest.raises(ConfigError, match="grype: grype not on PATH"):
        ctx.services().assessment.run_tools(tmp_path, [ToolName("grype")])


class Probes:
    """The toolchain's runner: each binary's version, grype's status, and the updates run."""

    def __init__(self, versions: dict[str, str]) -> None:
        self.versions = versions
        self.updated: list[str] = []

    def run(self, argv: Any, **_: Any) -> ProcessResult:
        args = tuple(argv)
        if args == ("grype", "db", "update"):
            self.updated.append("grype")
        out = (
            "Schema: v6.0.2\nBuilt: 2026-10-23T01:31:46Z\n"
            if args[1:] == ("db", "status")
            else self.versions.get(args[0], "")
        )
        return ProcessResult(args, 0, out.encode(), b"", 0.1)


def _probed(monkeypatch: pytest.MonkeyPatch, probes: Probes) -> None:
    def load(path: Path) -> Toolchain:
        pins = load_toolchain(path).pins
        return Toolchain(pins, probes, grype_db_dir=path.parent / "grype")  # type: ignore[arg-type]

    monkeypatch.setattr(context_module, "load_toolchain", load)


def test_the_catalog_stamps_versions_and_grypes_database(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, home, monkeypatch)
    _probed(monkeypatch, Probes({"grype": "grype 0.115.0", "gitleaks": "8.30.1"}))
    catalog = ctx.services().catalog
    stamp = {s.tool: s for s in catalog.stamp().tools}
    assert stamp["grype"].render() == "grype 0.115.0 (db built 2026-10-23, schema v6.0.2)"
    assert stamp["gitleaks"].render() == "gitleaks 8.30.1"
    assert stamp["osv"].version is None
    [db] = catalog.databases()
    assert db == DatabaseStatus(
        tool="grype",
        exists=True,
        built_at=datetime(2026, 10, 23, 1, 31, 46, tzinfo=UTC),
        schema_version="v6.0.2",
        max_age=GRYPE_DB_MAX_AGE,
        path=str(home / "grype"),
    )
    assert not db.stale(NOW)


def test_readiness_holds_a_tool_below_its_floor(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(AdapterTool, "check", lambda self: Readiness(ready=True))
    ctx = _ctx(tmp_path, home, monkeypatch)
    _probed(monkeypatch, Probes({"gitleaks": "8.0.0"}))
    catalog = ctx.services().catalog
    [binding] = catalog.readiness(Capability(kind=CapabilityKind.TOOL, name="gitleaks"))
    assert binding.readiness == Readiness(
        ready=False, detail="version 8.0.0 is below the floor 8.30.1"
    )


def test_fetch_databases_updates_only_grype(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path, home, monkeypatch)
    probes = Probes({})
    _probed(monkeypatch, probes)
    [db] = ctx.services().catalog.fetch_databases()
    assert probes.updated == ["grype"] and db.tool == "grype"


FEEDS = (
    "version: 1\nsources:\n  osv:\n    tier: live\n    url_template: https://osv.test/v1/{ident}\n"
)


def _core(tmp_path: Path, *, feeds: bool = True) -> Context:
    ctx = Context(Config(home=tmp_path / "store"), clock=FixedClock(NOW))
    if feeds:
        registry = tmp_path / "feeds.yaml"
        registry.write_text(FEEDS)
        ctx.register_feeds(registry)
    ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)
    return ctx


ALLOWLIST = """\
packs:
  argus:
    enabled: true
    source: https://example.com/argus@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    rules: [go-tls-bypass, java-tls-bypass]
    held_back:
      - {rule: go-crypto-tls-version, readmit_when: precision holds}
  fork:
    enabled: false
    source: https://example.com/fork@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    rules: [r1]
"""


def test_the_rule_pack_and_its_allowlist_are_read_on_first_use(tmp_path: Path) -> None:
    allowlist = tmp_path / "rule-pack-allowlist.yaml"
    ctx = Context(Config(home=tmp_path))
    ctx.register_rule_pack(tmp_path / "pack", allowlist)
    allowlist.write_text(ALLOWLIST)
    assert ctx.rule_pack == tmp_path / "pack"
    assert ctx.rule_pack_supplements == (
        SupplementalPack(
            "argus", f"https://example.com/argus@{'a' * 40}", ("go-tls-bypass", "java-tls-bypass")
        ),
    )


def test_a_rule_pack_without_an_allowlist_enables_no_supplement(tmp_path: Path) -> None:
    ctx = Context(Config(home=tmp_path))
    ctx.register_rule_pack(tmp_path)
    assert ctx.rule_pack_supplements == ()


def test_without_a_rule_pack_its_doors_say_how_to_register_one(tmp_path: Path) -> None:
    ctx = Context(Config(home=tmp_path))
    for door in ("rule_pack", "rule_pack_supplements"):
        with pytest.raises(ConfigError, match=r"Context\.register_rule_pack"):
            getattr(ctx, door)
    ctx.register_rule_pack(tmp_path)
    with pytest.raises(ConfigError, match="rule pack registered twice"):
        ctx.register_rule_pack(tmp_path)


@pytest.mark.parametrize(
    ("text", "message"),
    [(None, "No such file"), ("packs: [oh no\n  : :\n", "invalid YAML at line"), ("{}\n", "packs")],
)
def test_a_bad_allowlist_is_a_config_error_naming_it(
    tmp_path: Path, text: str | None, message: str
) -> None:
    path = tmp_path / "rule-pack-allowlist.yaml"
    if text is not None:
        path.write_text(text)
    ctx = Context(Config(home=tmp_path))
    ctx.register_rule_pack(tmp_path, path)
    with pytest.raises(ConfigError, match=str(path)) as raised:
        ctx.rule_pack_supplements  # noqa: B018
    assert message in str(raised.value)


def _code_ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Context:
    monkeypatch.setattr(AdapterTool, "check", lambda self: Readiness(ready=True))
    ctx = Context(Config(home=tmp_path / "store"), clock=FixedClock(NOW))
    ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)
    return ctx


def test_the_deps_scanners_report_themselves_and_only_grype_has_a_floor(tmp_path: Path) -> None:
    ctx = _core(tmp_path)
    assert all(isinstance(ctx.tools.get(n), ToolProvider) for n in ctx.tools.names())
    assert ctx.tool_floors["grype"] == "0.115.0"
    assert "osv" not in ctx.tool_floors and "osv_sbom" not in ctx.tool_floors
    assert ctx.tools.get("osv").version() is None
    assert ctx.tools.get("osv_sbom").database() is None


def test_osv_scans_the_checkout_through_the_registrys_osv_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[Path, Any, Any]] = []
    monkeypatch.setattr(osv, "scan", lambda w, a, c: seen.append((w, a, c)) or "found")
    ctx = _core(tmp_path)
    result = ctx.tools.get("osv").acquire(ToolRequest(workspace=tmp_path))
    assert result.data == "found" and result.acquisition.provider == "osv"
    [(where, advisories, clock)] = seen
    assert where == tmp_path and advisories is ctx.advisories and clock is ctx.clock
    assert ctx.tools.get("osv").check() == Readiness(ready=True)


@pytest.mark.parametrize("tool", ["osv", "osv_sbom"])
def test_osv_is_not_ready_without_a_live_osv_source(tmp_path: Path, tool: str) -> None:
    ctx = _core(tmp_path, feeds=False)
    readiness = ctx.tools.get(tool).check()
    assert not readiness.ready
    assert readiness.detail == (
        f"{tool}: no OSV API lookup: the feeds registry has no live osv source, or it is air-gapped"
    )


def test_osv_sbom_runs_over_the_sbom_and_a_failed_lookup_is_a_service_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sbom = tmp_path / "image.syft.json"
    sbom.write_text("{}", encoding="utf-8")
    doc = {"provenance": {"status": "complete"}, "candidates": []}
    seen: list[tuple[Path, Any]] = []
    monkeypatch.setattr(osv_sbom, "scan_sbom", lambda p, a, c: seen.append((p, a)) or doc)
    ctx = _core(tmp_path)
    tool = ctx.tools.get("osv_sbom")
    result = tool.acquire(ToolRequest(sbom=sbom))
    assert result.data == doc and seen == [(sbom, ctx.advisories)]
    assert result.acquisition.version is None
    failed = {"status": "failed", "base_url": "https://osv.invalid", "failure": {"detail": "503"}}
    monkeypatch.setattr(osv_sbom, "scan_sbom", lambda p, a, c: {"provenance": failed})
    with pytest.raises(ServiceError, match=r"OSV API unavailable at https://osv.invalid: 503"):
        tool.acquire(ToolRequest(sbom=sbom))


def test_osv_sbom_over_an_sbom_whose_packages_all_lack_a_version_is_a_service_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sbom = tmp_path / "image.syft.json"
    sbom.write_text(
        json.dumps(
            {
                "source": {"name": "img"},
                "artifacts": [
                    {"id": "a1", "type": "python", "purl": "pkg:pypi/examplepkg@UNKNOWN"}
                ],
                "artifactRelationships": [],
            }
        ),
        encoding="utf-8",
    )
    nothing_asked = SimpleNamespace(
        base_url="https://osv.example.test",
        affecting=lambda queries: SimpleNamespace(data=SimpleNamespace(ids=[], issues={})),
    )
    monkeypatch.setattr(context_tools, "osv_lookup", lambda c: nothing_asked)
    tool = _core(tmp_path).tools.get("osv_sbom")
    with pytest.raises(ServiceError, match=r"looked nothing up: 1 language package\(s\)"):
        tool.acquire(ToolRequest(sbom=sbom))


def test_a_malformed_sbom_is_a_validation_error(tmp_path: Path) -> None:
    sbom = tmp_path / "image.cdx.json"
    sbom.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
    with pytest.raises(ValidationError, match="not a syft JSON SBOM"):
        _core(tmp_path).tools.get("osv_sbom").acquire(ToolRequest(sbom=sbom))


@pytest.mark.parametrize(
    ("tool", "request_for", "message"),
    [
        ("grype", lambda p: {"sbom": p / "x.json"}, "grype runs over a checkout, not a sbom"),
        ("osv_sbom", lambda p: {"workspace": p}, "osv_sbom runs over a sbom, not a checkout"),
        ("osv_sbom", lambda p: {"sbom": p / "absent.json"}, "SBOM is not a file"),
        ("osv", lambda p: {"workspace": p / "absent"}, "workspace is not a directory"),
    ],
)
def test_a_request_for_another_or_a_missing_target_never_reaches_the_scanner(
    tmp_path: Path, tool: str, request_for: Any, message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        _core(tmp_path).tools.get(tool).acquire(ToolRequest(**request_for(tmp_path)))


def test_grype_scans_with_its_own_runner_and_the_toolchains_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[dict[str, Any]] = []

    def scan(target: Path, runner: Any, clock: Any, **kw: Any) -> str:
        seen.append({"target": target, "runner": runner, **kw})
        return "matched"

    monkeypatch.setattr(grype, "scan", scan)
    _probed(monkeypatch, Probes({"grype": "Application: grype\nVersion: 0.115.0"}))
    ctx = _core(tmp_path)
    result = ctx.tools.get("grype").acquire(ToolRequest(workspace=tmp_path))
    [call] = seen
    assert call["target"] == tmp_path and call["scanner_version"] == "0.115.0"
    assert call["runner"].allows("grype") and not call["runner"].allows("syft")
    assert result.acquisition.argv_sha256 == argv_digest(grype.command(str(tmp_path)))


def test_opengrep_is_ready_only_with_its_pack_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "on_path", lambda *b, missing="": Readiness(ready=True))
    ctx = Context(Config(home=tmp_path))
    ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)
    ctx.register_rule_pack(tmp_path / "absent")
    readiness = ctx.tools.get("opengrep").check()
    assert not readiness.ready and "opengrep rule pack is not a directory" in str(readiness.detail)
    ctx._rule_pack_files = (tmp_path, None)
    assert ctx.tools.get("opengrep").check().ready


def test_opengrep_scans_with_the_registered_pack_and_supplements(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    def scan(workspace: Path, pack: Path, **kw: Any) -> str:
        seen.update(kw, workspace=workspace, pack=pack)
        return "scanned"

    monkeypatch.setattr(opengrep, "scan", scan)
    allowlist = tmp_path / "rule-pack-allowlist.yaml"
    allowlist.write_text(ALLOWLIST)
    ctx = _code_ctx(tmp_path, monkeypatch)
    ctx.register_rule_pack(tmp_path / "pack", allowlist)
    found = ctx.tools.get("opengrep").acquire(ToolRequest(workspace=tmp_path))
    assert found.data == "scanned" and found.acquisition.acquired_at == NOW
    assert (seen["workspace"], seen["pack"]) == (tmp_path, tmp_path / "pack")
    assert seen["supplements"] == ctx.rule_pack_supplements and seen["clock"] is ctx.clock
    assert seen["runner"].allows("opengrep") and seen["runner"].allows("git")
    assert not seen["runner"].allows("curl")


@pytest.mark.skipif(not shutil.which("opengrep"), reason="real Opengrep integration")
@pytest.mark.parametrize("custom_state", ["valid", "malformed", "wrong-behavior", "inapplicable"])
def test_registered_opengrep_requires_complete_configured_adopter_coverage(
    tmp_path: Path, custom_state: str
) -> None:
    baseline = write_rule(tmp_path / "baseline", "baseline-rule")
    custom = write_rule(tmp_path / "custom", "acme.security.rule")
    supplement = write_rule(tmp_path / "supplement", "supplement-rule")
    if custom_state == "malformed":
        custom.write_text("rules: [PRIVATE_NATIVE_SENTINEL")
    elif custom_state == "wrong-behavior":
        fixture = custom.with_suffix(".py")
        fixture.write_text(fixture.read_text().replace("safe(value)", "dangerous(value)"))
    elif custom_state == "inapplicable":
        custom.write_text(custom.read_text().replace("- python", "- ruby"))
    allowlist = tmp_path / "allowlist.yaml"
    allowlist.write_text(
        f"packs:\n  extra:\n    enabled: true\n    source: {supplement.parent}\n"
        "    rules: [supplement-rule]\n"
    )
    target = tmp_path / "checkout"
    target.mkdir()
    (target / "app.py").write_text("dangerous(value)\nsafe(value)\n")
    ctx = Context(
        Config(
            home=tmp_path / "store",
            locations=Locations(opengrep_adopter_rules=str(custom.parent)),
        ),
        clock=FixedClock(NOW),
    )
    ctx.register_toolchain(EXTERNAL_TOOLS, SAFE_EXEC)
    ctx.register_rule_pack(baseline.parent, allowlist)
    provider = ctx.tools.get("opengrep")
    assert isinstance(provider, ToolProvider)
    request = ToolRequest(workspace=target)
    if custom_state in {"malformed", "wrong-behavior"}:
        with pytest.raises(ScannerError, match="incomplete rule coverage") as caught:
            provider.acquire(request)
        assert caught.value.reason == ScannerFailure.OUTPUT
        assert "PRIVATE_NATIVE_SENTINEL" not in str(caught.value)
    else:
        result = provider.acquire(request)
        assert isinstance(result.data, AdapterResultArtifact)
        expected = {"opengrep/baseline-rule", "opengrep/supplement-rule"}
        if custom_state == "valid":
            expected.add("opengrep/acme.security.rule")
        assert {finding.id for finding in result.data.findings} == expected
        assert result.data.scanned_at == "2026-10-24T12:00:00Z"
        assert result.acquisition.acquired_at == NOW


def test_govulncheck_scans_under_safe_exec_and_records_its_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(govulncheck, "scan", lambda w, **kw: seen.update(kw, workspace=w))
    ctx = _code_ctx(tmp_path, monkeypatch)
    found = ctx.tools.get("govulncheck").acquire(ToolRequest(workspace=tmp_path))
    assert seen == {"workspace": tmp_path, "safe_exec": ctx.safe_exec, "clock": ctx.clock}
    assert found.acquisition.argv_sha256 == argv_digest(["govulncheck", "-json", "./..."])


def test_joern_scans_the_querys_symbols_with_the_java_opts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(joern, "scan", lambda w, **kw: seen.update(kw, workspace=w))
    monkeypatch.setenv("JOERN_JAVA_OPTS", "-Xmx2g")
    ctx = _code_ctx(tmp_path, monkeypatch)
    query = SymbolQuery(workspace=tmp_path, names=("com.foo.Bar#parse",))
    ctx.tools.get("joern").acquire(ToolRequest(symbols=query))
    assert (seen["workspace"], seen["symbols"]) == (tmp_path, ("com.foo.Bar#parse",))
    assert seen["java_opts"] == "-Xmx2g" and seen["runner"].allows("joern-parse")


def test_joern_defaults_to_an_8g_heap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(joern, "scan", lambda w, **kw: seen.update(kw))
    monkeypatch.delenv("JOERN_JAVA_OPTS", raising=False)
    ctx = _code_ctx(tmp_path, monkeypatch)
    query = SymbolQuery(workspace=tmp_path, names=("f",))
    ctx.tools.get("joern").acquire(ToolRequest(symbols=query))
    assert seen["java_opts"] == "-Xmx8g"


def test_rule_allowlist_inline_list() -> None:
    assert load_rule_allowlist("a-rule, b-rule") == RuleAllowlist(
        frozenset({"a-rule", "b-rule"}), "inline"
    )


def test_no_rule_allowlist_means_no_filtering() -> None:
    assert load_rule_allowlist(None) is None and load_rule_allowlist("") is None


@pytest.mark.parametrize(
    ("text", "rules"),
    [
        (
            "pack-name:\n  - go-tls-bypass   # 42 repos\n  - java-tls-bypass\n# a comment line\n",
            {"go-tls-bypass", "java-tls-bypass"},
        ),
        ("- a\n- b\n", {"a", "b"}),
        (ALLOWLIST, {"go-tls-bypass", "java-tls-bypass", "r1"}),
        ("a\nkey: value\nb:\n", {"a"}),
    ],
)
def test_rule_allowlist_reads_a_file(tmp_path: Path, text: str, rules: set[str]) -> None:
    path = tmp_path / "a.yaml"
    path.write_text(text)
    assert load_rule_allowlist(f"@{path}") == RuleAllowlist(frozenset(rules), str(path))


def test_an_unparseable_allowlist_file_reads_as_lines(tmp_path: Path) -> None:
    path = tmp_path / "a.txt"
    path.write_text("- a\n- [b\n")
    assert load_rule_allowlist(f"@{path}") == RuleAllowlist(frozenset({"a", "[b"}), str(path))


def test_an_empty_or_missing_rule_allowlist_fails_closed(tmp_path: Path) -> None:
    empty = tmp_path / "empty.yaml"
    empty.write_text("# nothing here\n")
    with pytest.raises(ValidationError, match="fail-closed"):
        load_rule_allowlist(f"@{empty}")
    with pytest.raises(ValidationError, match="fail-closed"):
        load_rule_allowlist(",  ,")
    with pytest.raises(ValidationError, match="no such file"):
        load_rule_allowlist(f"@{tmp_path / 'nope.yaml'}")


def test_a_pasted_key_in_the_allowlist_is_located_never_echoed(tmp_path: Path) -> None:
    pasted = "nvd-7f3a91c2b4d8e6f0"
    path = tmp_path / "rule-pack-allowlist.yaml"
    path.write_text(f"packs:\n  {pasted}: 5\n")  # a pack name the file chose; not a mapping
    ctx = Context(Config(home=tmp_path))
    ctx.register_rule_pack(tmp_path, path)
    with pytest.raises(ConfigError, match=r"<key at line 2>") as raised:
        ctx.rule_pack_supplements  # noqa: B018
    assert pasted not in str(raised.value)
