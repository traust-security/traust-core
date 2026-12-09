from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.v1.conftest import commit_all, git
from tests.v1.models.test_elf_formats import elf
from tests.v1.providers.tools.opengrep_fixtures import write_rule
from traust_core.v1.context import Config, Context
from traust_core.v1.context import tool_reports as reports
from traust_core.v1.context.config import FeedsConfig, Locations, ProcessConfig
from traust_core.v1.errors import ConfigError, ValidationError
from traust_core.v1.models.rule_mining import RuleFile, SweepRepo
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.tools import osv, osv_sbom
from traust_core.v1.providers.tools.toolchain import ToolCheck
from traust_core.v1.providers.tools.yara import Yara

FIXTURES = Path(__file__).parents[2] / "fixtures" / "tools"
NOW = datetime(2026, 10, 27, 9, 30, tzinfo=UTC)


@pytest.fixture
def bindir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "bin"
    path.mkdir()
    monkeypatch.setenv("PATH", f"{path}{os.pathsep}{os.environ['PATH']}")
    return path


def fake(bindir: Path, name: str, body: str) -> Path:
    """An executable `name` on PATH running `body` (Python, with `json`, `sys` and `args`)."""
    path = bindir / name
    path.write_text(f"#!{sys.executable}\nimport json, sys, time\nargs = sys.argv[1:]\n{body}\n")
    path.chmod(0o755)
    return path


def context(tmp_path: Path, **locations: str) -> Context:
    ctx = Context(
        Config(home=tmp_path / "store", locations=Locations(**locations)), clock=FixedClock(NOW)
    )
    ctx.register_toolchain(FIXTURES / "external-tools.yaml", FIXTURES / "safe-exec-profiles.yaml")
    return ctx


def checkout(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    return repo


def git_repo(tmp_path: Path, files: dict[str, str]) -> tuple[Path, str]:
    repo = checkout(tmp_path, files)
    git(repo, "init", "-q")
    return repo, commit_all(repo, "c")


OPENGREP = (
    f"sys.path.insert(0, {str(Path(__file__).parents[3])!r})\n"
    "from tests.v1.providers.tools.opengrep_fixtures import native_output\n"
    "quality = native_output(('opengrep', *args))\n"
    "if quality is not None:\n"
    "    print(quality.decode()); sys.exit(0)\n"
    + """
if args == ["--version"]:
    print("opengrep 1.25.0")
else:
    target = args[-1]
    print(json.dumps({
        "results": [
            {"check_id": "pack.go.weak-hash", "path": f"{target}/main.go",
             "start": {"line": 3}, "end": {"line": 3},
             "extra": {"severity": "ERROR", "message": "md5", "lines": "md5.Sum(b)",
                       "metadata": {"cwe": ["CWE-328"]}}},
        ],
        "errors": [{"level": "warn", "type": "Syntax", "message": "skipped", "path": "x.go"}],
        "paths": {"scanned": ["main.go"]},
        "skipped_rules": [],
    }))
"""
)


def pack(tmp_path: Path) -> Path:
    root = tmp_path / "pack"
    (root / "go").mkdir(parents=True)
    (root / "go" / "weak-hash.yaml").write_text(
        "rules:\n  - id: weak-hash\n    languages: [go]\n    severity: ERROR\n"
        "    message: weak hash\n    pattern: md5.Sum(...)\n"
    )
    (root / "go" / "weak-hash.go").write_text(
        "package fixture\nfunc sample(b []byte) {\n// ruleid: weak-hash\n"
        "md5.Sum(b)\n// ok: weak-hash\nsha256.Sum256(b)\n}\n"
    )
    return root


def test_opengrep_reports_the_facts_on_the_registered_pack_with_the_binary_given(
    tmp_path: Path, bindir: Path
) -> None:
    fake(bindir, "my-opengrep", OPENGREP)
    ctx = context(tmp_path)
    ctx.register_rule_pack(pack(tmp_path))
    repo = checkout(tmp_path, {"main.go": "package main\n"})

    report = reports.opengrep_report(ctx, repo, [], binary="my-opengrep", timeout=60)

    assert report["opengrep_version"] == "opengrep 1.25.0"
    assert [r["source"] for r in report["rules"]] == ["traust rule pack"]
    assert report["rules"][0]["config_paths"] == [str(tmp_path / "pack" / "go")]
    [fact] = report["facts"]
    assert (fact["rule_id"], fact["file"], fact["severity_hint"]) == (
        "weak-hash",
        "main.go",
        "high",
    )
    assert report["stats"] == {
        "facts": 1,
        "files_scanned": 1,
        "errors": 1,
        "skipped_rules": 0,
        "suppressed_by_allowlist": 0,
    }
    assert report["rule_allowlist"] is None
    assert report["supplemental_packs"] == {"applied": []}


def test_opengrep_default_facts_scan_applies_configured_and_requested_additions(
    tmp_path: Path, bindir: Path
) -> None:
    fake(bindir, "opengrep", OPENGREP)
    adopter, explicit = tmp_path / "unavailable-adopter", tmp_path / "unavailable-explicit"
    ctx = context(tmp_path, opengrep_adopter_rules=str(adopter))
    baseline = pack(tmp_path)
    ctx.register_rule_pack(baseline)
    repo = checkout(tmp_path, {"main.go": "package main\n"})

    report = reports.opengrep_report(ctx, repo, [], add_rules=[str(explicit)])
    assert report["outcome"] == "degraded"
    assert report["facts"][0]["origin"] == "traust"
    assert report["additive_rules"]["degraded"] == {str(adopter): 1, str(explicit): 1}

    replacement = reports.opengrep_report(ctx, repo, [str(baseline)])
    assert replacement["additive_rules"]["degraded"] == {}


def test_intake_opengrep_rules_publishes_only_checked_inputs_without_activation(
    tmp_path: Path, bindir: Path
) -> None:
    fake(bindir, "my-opengrep", OPENGREP)
    ctx = context(tmp_path, opengrep_adopter_rules=str(tmp_path / "active"))
    baseline = pack(tmp_path)
    ctx.register_rule_pack(baseline)
    source = write_rule(tmp_path / "proposed", "proposed-rule")
    destination = tmp_path / "accepted"

    report = reports.intake_opengrep_rules(
        ctx, [str(source)], destination, binary="my-opengrep", timeout=60
    )

    assert report["admitted"] is True
    assert report["destination"] == str(destination)
    assert (destination / source.name).read_bytes() == source.read_bytes()
    assert [check["name"] for check in report["quality_checks"]] == ["validate", "test"]
    assert all(check["passed"] for check in report["quality_checks"])
    assert ctx.config.locations.opengrep_adopter_rules == str(tmp_path / "active")
    assert ctx.rule_pack == baseline
    assert not (tmp_path / "active").exists()


def test_opengrep_keeps_only_the_allowed_rules_and_takes_a_pack_override(
    tmp_path: Path, bindir: Path
) -> None:
    fake(bindir, "opengrep", OPENGREP)
    ctx = context(tmp_path)
    ctx.register_rule_pack(tmp_path / "missing")
    repo = checkout(tmp_path, {"main.go": "package main\n"})

    report = reports.opengrep_report(ctx, repo, [], pack=pack(tmp_path), rule_allow="other")

    assert report["facts"] == []
    assert report["rule_allowlist"] == {
        "source": "inline",
        "rules": ["other"],
        "suppressed_facts": 1,
    }


def test_opengrep_refuses_a_pack_that_is_not_a_directory(tmp_path: Path) -> None:
    ctx = context(tmp_path)
    ctx.register_rule_pack(tmp_path / "missing")
    with pytest.raises(ConfigError, match="rule pack is not a directory"):
        reports.opengrep_report(ctx, tmp_path, [])


@pytest.mark.parametrize(
    ("sources", "rule_allow", "message"),
    [(["auto"], None, "refusing '--rules auto'"), ([], "@/nonexistent", "no such file")],
)
def test_opengrep_refusals_are_validation_errors(
    tmp_path: Path, sources: list[str], rule_allow: str | None, message: str
) -> None:
    ctx = context(tmp_path)
    ctx.register_rule_pack(pack(tmp_path))
    with pytest.raises(ValidationError, match=message):
        reports.opengrep_report(ctx, tmp_path, sources, rule_allow=rule_allow)


GOVULNCHECK = """
for rec in [
    {"config": {"scanner_name": "govulncheck", "scanner_version": "v1.1.4"}},
    {"osv": {"id": "GO-1", "aliases": ["CVE-1"], "summary": "bad"}},
    {"finding": {"osv": "GO-1", "fixed_version": "v1.2.0", "trace": [
        {"module": "m", "version": "v1.0.0", "package": "m/p", "function": "F"}]}},
]:
    print(json.dumps(rec))
"""


def test_govulncheck_reports_candidates_with_the_reach_summary(
    tmp_path: Path, bindir: Path
) -> None:
    fake(bindir, "govulncheck", GOVULNCHECK)
    repo, head = git_repo(tmp_path, {"go.mod": "module m\n"})

    doc = reports.govulncheck_report(
        context(tmp_path), repo, timeout=60, binary="govulncheck", harness_version="1.2.3"
    )

    meta = doc["metadata"]
    assert meta["artifact"] == "govulncheck-reachability-candidates"
    assert (meta["harness_version"], meta["commit"], meta["repository"]) == (
        "1.2.3",
        head,
        str(repo),
    )
    assert meta["generated_at"] == "2026-10-27T09:30:00Z"
    assert meta["invocation"] == "govulncheck -json ./..."
    assert meta["tool"]["version"] == "v1.1.4"
    assert doc["summary"] == {
        "osv_total": 1,
        "module_required_not_observed": 0,
        "package_imported_not_observed": 0,
        "symbol_reachable": 1,
    }
    assert [c["osv_id"] for c in doc["candidates"]] == ["GO-1"]


def test_govulncheck_without_a_config_record_is_a_runtime_error_and_a_plain_dir_has_no_commit(
    tmp_path: Path, bindir: Path
) -> None:
    fake(bindir, "govulncheck", "print('boom', file=sys.stderr); sys.exit(3)")
    with pytest.raises(RuntimeError, match=r"no scan output \(exit 3\):\nboom"):
        reports.govulncheck_report(
            context(tmp_path), tmp_path, timeout=60, binary="govulncheck", harness_version="x"
        )
    assert reports._head(context(tmp_path), tmp_path) is None


def test_govulncheck_that_printed_its_config_then_failed_is_an_error_not_zero_advisories(
    tmp_path: Path, bindir: Path
) -> None:
    fake(
        bindir,
        "govulncheck",
        "print(json.dumps({'config': {'scanner_name': 'govulncheck',"
        " 'scanner_version': 'v1.7.0'}}))\n"
        "print('govulncheck: Loading packages failed', file=sys.stderr); sys.exit(1)",
    )
    repo, _head = git_repo(tmp_path, {"go.mod": "module m\n"})
    with pytest.raises(RuntimeError, match=r"did not finish \(exit 1\).*Loading packages failed"):
        reports.govulncheck_report(
            context(tmp_path), repo, timeout=60, binary="govulncheck", harness_version="x"
        )


GITLEAKS = """
if args == ["version"]:
    print("8.30.1")
else:
    report = args[args.index("--report-path") + 1]
    repo = args[1]
    json.dump([{"RuleID": "aws-access-token", "Description": "AWS", "File": f"{repo}/k.env",
                "StartLine": 1, "EndLine": 1, "Entropy": 4.2, "Fingerprint": "c:k.env:aws:1",
                "Commit": "abc", "Date": "2026-01-01", "Email": "a@example.test"}],
              open(report, "w"))
"""


@pytest.mark.parametrize("mode", ["dir", "history"])
def test_gitleaks_reports_secret_free_candidates(tmp_path: Path, bindir: Path, mode: str) -> None:
    fake(bindir, "gitleaks", GITLEAKS)
    repo, head = git_repo(tmp_path, {"k.env": "KEY=x\n"})
    ctx = context(tmp_path, gitleaks_config=str(FIXTURES / "gitleaks-rules.toml"))

    doc = reports.gitleaks_report(ctx, repo, mode=mode, config=None, timeout=60, binary="gitleaks")

    assert doc["metadata"] == {
        "artifact": "gitleaks-secret-candidates",
        "mode": mode,
        "repository": str(repo),
        "head": head,
        "gitleaks_version": "8.30.1",
    }
    [cand] = doc["candidates"]
    assert (cand["rule_id"], cand["path"], cand["liveness_class"]) == (
        "aws-access-token",
        "k.env",
        "aws",
    )
    assert ("commit" in cand) == (mode == "history")


def test_gitleaks_needs_rules_and_its_binary(tmp_path: Path, bindir: Path) -> None:
    with pytest.raises(ConfigError, match="gitleaks config required"):
        reports.gitleaks_report(
            context(tmp_path), tmp_path, mode="dir", config=None, timeout=60, binary="gitleaks"
        )
    with pytest.raises(ConfigError, match="not a file"):
        reports.gitleaks_report(
            context(tmp_path),
            tmp_path,
            mode="dir",
            config=tmp_path / "none.toml",
            timeout=60,
            binary="gitleaks",
        )
    with pytest.raises(FileNotFoundError, match=r"gitleaks not found on PATH \(no-gitleaks\)"):
        reports.gitleaks_report(
            context(tmp_path),
            tmp_path,
            mode="dir",
            config=FIXTURES / "gitleaks-rules.toml",
            timeout=60,
            binary="no-gitleaks",
        )


def test_gitleaks_failing_or_timing_out_is_named(tmp_path: Path, bindir: Path) -> None:
    rules = FIXTURES / "gitleaks-rules.toml"
    fake(bindir, "gitleaks", "print('bad', file=sys.stderr); sys.exit(2)")
    with pytest.raises(RuntimeError, match=r"gitleaks failed \(exit 2\): bad"):
        reports.gitleaks_report(
            context(tmp_path), tmp_path, mode="dir", config=rules, timeout=60, binary="gitleaks"
        )
    fake(bindir, "gitleaks", "time.sleep(5)")
    with pytest.raises(TimeoutError, match="gitleaks timed out after 1s"):
        reports.gitleaks_report(
            context(tmp_path), tmp_path, mode="dir", config=rules, timeout=1, binary="gitleaks"
        )


YARA = """
if args == ["--version"]:
    print("4.5.8")
else:
    target = args[-1]
    print(f"Family_Trojan {target}/payload.bin")
"""


def rules_dir(tmp_path: Path) -> Path:
    root = tmp_path / "rules" / "malware"
    root.mkdir(parents=True)
    (root / "Win32.Trojan.Family.yara").write_text("rule Family_Trojan { condition: true }\n")
    return tmp_path / "rules"


def test_yara_reports_facts_from_the_local_rules(tmp_path: Path, bindir: Path) -> None:
    fake(bindir, "yara-4", YARA)
    target = checkout(tmp_path, {"payload.bin": "x"})

    report = reports.yara_report(
        context(tmp_path),
        target,
        [str(rules_dir(tmp_path))],
        timeout=60,
        binary="yara-4",
        max_file_mb=1,
    )

    assert report["yara_version"] == "4.5.8"
    assert report["stats"]["facts"] == report["stats"]["rules_compiled"] == 1
    assert [(f["rule_id"], f["file"]) for f in report["facts"]] == [
        ("Family_Trojan", "payload.bin")
    ]


def test_yara_refusals_missing_binary_and_timeout(
    tmp_path: Path, bindir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(bindir))  # a yara installed on the machine must not answer
    with pytest.raises(FileNotFoundError, match="yara not found on PATH"):
        reports.yara_report(
            context(tmp_path), tmp_path, [], timeout=60, binary="yara", max_file_mb=1
        )
    fake(bindir, "yara", YARA)
    with pytest.raises(ValidationError, match="40-hex"):
        reports.yara_report(
            context(tmp_path),
            tmp_path,
            ["https://example.test/rules@main"],
            timeout=60,
            binary="yara",
            max_file_mb=1,
        )
    with pytest.raises(RuntimeError, match=r"no \.yar/\.yara rule files"):
        empty = tmp_path / "empty"
        empty.mkdir()
        reports.yara_report(
            context(tmp_path), tmp_path, [str(empty)], timeout=60, binary="yara", max_file_mb=1
        )
    fake(bindir, "yara", "time.sleep(5) if args != ['--version'] else print('4.5.8')")
    with pytest.raises(TimeoutError, match="yara timed out after 1s"):
        reports.yara_report(
            context(tmp_path),
            tmp_path,
            [str(rules_dir(tmp_path))],
            timeout=1,
            binary="yara",
            max_file_mb=1,
        )
    monkeypatch.setattr(
        Yara, "execute", lambda *a, **k: (_ for _ in ()).throw(ValidationError("x"))
    )
    with pytest.raises(ValidationError, match="x"):
        reports.yara_report(
            context(tmp_path), tmp_path, [], timeout=60, binary="yara", max_file_mb=1
        )


def test_k8s_hardening_reports_the_khs_checks(tmp_path: Path) -> None:
    repo = checkout(
        tmp_path,
        {
            "deploy.yaml": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n"
                "  - name: c\n    image: i\n    securityContext:\n      privileged: true\n"
            )
        },
    )
    report = reports.k8s_hardening_report(repo)
    assert report["tool"] == "scan_k8s_hardening"
    assert report["target"] == str(repo)
    assert any(r["check"] == "KHS-W01" and r["file"] == "deploy.yaml" for r in report["results"])
    assert report["summary"]["KHS-W01"] == 1


def test_joern_states_its_soundness_even_when_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    doc = reports.joern_report(
        context(tmp_path),
        tmp_path,
        symbols=["a.B#c"],
        language="java",
        packages="",
        module="",
        timeout=60,
        max_sites=10,
    )
    assert doc["status"] == "skipped: joern not on PATH"
    assert list(doc)[-1] == "soundness"
    assert doc["soundness"]["absent_path"].startswith("NEVER proof of safety")


def test_joern_runs_the_symbols_with_the_java_opts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    def run_scan(repo: Path, **kw: Any) -> dict[str, Any]:
        seen.update(kw, repo=repo)
        return {"tool": "joern", "status": "ran", "targets": []}

    monkeypatch.setattr(reports.joern, "run_scan", run_scan)
    monkeypatch.setenv("JOERN_JAVA_OPTS", "-Xmx2g")
    doc = reports.joern_report(
        context(tmp_path),
        tmp_path,
        symbols=["f"],
        language="c",
        packages="p",
        module="m",
        timeout=30,
        max_sites=5,
    )
    assert doc["status"] == "ran" and "soundness" in doc
    assert seen["runner"].allows("joern-parse") and not seen["runner"].allows("git")
    assert {k: seen[k] for k in ("symbols", "language", "packages", "module", "timeout")} == {
        "symbols": ("f",),
        "language": "c",
        "packages": "p",
        "module": "m",
        "timeout": 30,
    }
    assert (seen["max_sites"], seen["java_opts"]) == (5, "-Xmx2g")


def test_osv_api_runs_through_the_registry_lookup_and_deps_dev(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = context(tmp_path)
    registry = tmp_path / "feeds.yaml"
    registry.write_text(
        "version: 1\nsources:\n"
        "  deps_dev:\n    tier: live\n    url_template: https://dd.test/v3/systems/{ident}\n"
    )
    ctx.register_feeds(registry)
    seen: dict[str, Any] = {}
    lookup = object()
    monkeypatch.setattr(reports, "osv_lookup", lambda c: lookup)

    def scan_api(repo: Path, advisories: object, clock: object, resolver: object) -> dict[str, Any]:
        seen.update(repo=repo, advisories=advisories, resolver=resolver)
        return {"provenance": {"status": "complete"}, "candidates": []}

    monkeypatch.setattr(osv, "scan_api", scan_api)
    assert reports.osv_report(ctx, tmp_path, timeout=60)["provenance"]["status"] == "complete"
    assert seen["repo"] == tmp_path and seen["advisories"] is lookup
    assert seen["resolver"] is not None and seen["resolver"].base_url == "https://dd.test/v3"


def test_osv_api_without_deps_dev_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(reports, "osv_lookup", lambda c: object())
    with pytest.raises(ConfigError, match="no deps_dev feed source"):
        reports.osv_report(context(tmp_path), tmp_path, timeout=60)


def test_osv_without_a_live_osv_source_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no OSV API lookup"):
        reports.osv_report(context(tmp_path), tmp_path, timeout=60)


OSV_SCANNER = """
if args == ["--version"]:
    print("osv-scanner version: 2.7.0")
    sys.exit(0)
target = args[-1]
print(json.dumps({"results": [{"source": {"path": f"{target}/go.mod"}, "packages": [
    {"package": {"name": "golang.org/x/net", "ecosystem": "Go", "version": "0.1.0"},
     "groups": [{"ids": ["GO-2"], "max_severity": "7.5"}],
     "vulnerabilities": [{"id": "GO-2", "aliases": ["CVE-2"], "summary": "s",
                          "affected": [{"package": {"name": "golang.org/x/net", "ecosystem": "Go"},
                                        "ranges": [{"events": [{"fixed": "0.2.0"}]}]}]}]}]}]}))
sys.exit(1)
"""


def test_osv_scanner_offline_reads_its_candidates_and_version(tmp_path: Path, bindir: Path) -> None:
    fake(bindir, "osv-scanner", OSV_SCANNER)
    repo = checkout(tmp_path, {"go.mod": "module m\n"})

    body = reports.osv_report(context(tmp_path), repo, scanner="osv-scanner", timeout=60)

    prov = body["provenance"]
    assert prov["status"] == "complete"
    assert prov["tool_version"] == "osv-scanner version: 2.7.0"
    assert prov["invocation"].endswith(f"--format json --offline {repo}")
    [cand] = body["candidates"]
    assert (cand["osv_id"], cand["package"], cand["fixed_version"]) == (
        "GO-2",
        "golang.org/x/net",
        "0.2.0",
    )
    assert cand["sources"] == ["go.mod"]


def test_osv_scanner_offline_forwards_local_db_cache_env(
    tmp_path: Path, bindir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_dir = str(tmp_path / "osv-db")
    cache_dir = str(tmp_path / "xdg-cache")
    monkeypatch.setenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", db_dir)
    monkeypatch.setenv("XDG_CACHE_HOME", cache_dir)
    fake(
        bindir,
        "osv-scanner",
        "import os\n"
        "if args == ['--version']:\n"
        "    print('osv-scanner version: 2.7.0'); sys.exit(0)\n"
        f"if os.environ.get('OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY') != {db_dir!r}:\n"
        "    print('Error: unable to load db', file=sys.stderr); sys.exit(127)\n"
        f"if os.environ.get('XDG_CACHE_HOME') != {cache_dir!r}:\n"
        "    print('Error: missing XDG_CACHE_HOME', file=sys.stderr); sys.exit(127)\n"
        "print(json.dumps({'results': []}))\n",
    )
    body = reports.osv_report(context(tmp_path), tmp_path, scanner="osv-scanner", timeout=60)
    assert body["provenance"]["status"] == "complete"
    assert body["candidates"] == []


@pytest.mark.parametrize("stdout", ["", '{"results": []}'])
def test_a_lockfile_less_checkout_with_no_package_source_is_not_covered_never_clean(
    tmp_path: Path, bindir: Path, stdout: str
) -> None:
    checkout = tmp_path / "pkg"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text(
        '[project]\nname = "pkg"\nversion = "0.1"\ndependencies = ["requests>=2"]\n'
    )
    fake(
        bindir,
        "osv-scanner",
        "if args == ['--version']:\n"
        "    print('osv-scanner version: 2.7.0'); sys.exit(0)\n"
        "if args[:2] != ['scan', 'source']:\n"
        "    print('unexpected v1 fallback', file=sys.stderr); sys.exit(2)\n"
        f"print({stdout!r})\n"
        "print('Scanning dir /private/checkout-path-marker', file=sys.stderr)\n"
        "print('No package sources found, --help for usage information.', file=sys.stderr)\n"
        "sys.exit(128)\n",
    )
    body = reports.osv_report(context(tmp_path), checkout, scanner="osv-scanner", timeout=60)
    prov = body["provenance"]
    assert prov["status"] == "failed" and body["candidates"] == []
    assert prov["failure"]["status"] == "coverage_unknown"
    assert "no package source it can scan (exit 128)" in prov["failure"]["detail"]
    assert "checkout-path-marker" not in json.dumps(body)
    assert reports.OSV_AIR_GAPPED_HELP not in prov["failure"]["detail"]
    assert prov["tool_version"] == "osv-scanner version: 2.7.0"
    assert prov["invocation"].split()[:3] == ["osv-scanner", "scan", "source"]


@pytest.mark.parametrize(
    ("stdout", "exit_code"),
    [("", 128), ('{"results": []}', 0)],
)
def test_a_scanner_version_that_cannot_be_read_is_recorded_as_unknown_never_blank(
    tmp_path: Path, bindir: Path, stdout: str, exit_code: int
) -> None:
    fake(
        bindir,
        "osv-scanner",
        f"if args == ['--version']:\n    sys.exit(0)\nprint({stdout!r})\nsys.exit({exit_code})\n",
    )
    body = reports.osv_report(context(tmp_path), tmp_path, scanner="osv-scanner", timeout=60)
    assert body["provenance"]["status"] == ("failed" if exit_code == 128 else "complete")
    assert body["provenance"]["tool_version"] is None


@pytest.mark.parametrize(
    "body",
    [
        "print('no db', file=sys.stderr); sys.exit(127)",
        "print('{}'); print('Error: unable to load db', file=sys.stderr); sys.exit(127)",
        "time.sleep(5)",
    ],
)
def test_a_failing_osv_scanner_is_a_failed_body_naming_the_air_gapped_setup(
    tmp_path: Path, bindir: Path, body: str
) -> None:
    fake(bindir, "osv-scanner", body)
    out = reports.osv_report(
        context(tmp_path), tmp_path, scanner="osv-scanner", timeout=1, freeze=False
    )
    failure = out["provenance"]["failure"]
    assert out["provenance"]["status"] == "failed" and out["candidates"] == []
    assert failure["detail"].endswith(f" — {reports.OSV_AIR_GAPPED_HELP}")


def test_a_missing_osv_scanner_is_a_failed_body(tmp_path: Path) -> None:
    out = reports.osv_report(context(tmp_path), tmp_path, scanner="no-osv-scanner", timeout=60)
    assert out["provenance"]["failure"]["detail"] == (
        f"osv-scanner not found (no-osv-scanner): {reports.OSV_AIR_GAPPED_HELP}"
    )


def test_an_explicit_keep_env_that_lists_the_osv_cache_env_forwards_it(
    tmp_path: Path, bindir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "osv-db"
    monkeypatch.setenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", str(db))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg-cache"))
    fake(
        bindir,
        "osv-scanner",
        "import os\n"
        "if args == ['--version']:\n"
        "    print('osv-scanner version: 2.7.0'); sys.exit(0)\n"
        f"if os.environ.get('OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY') != {str(db)!r}:\n"
        "    print('Error: unable to load db', file=sys.stderr); sys.exit(127)\n"
        "if 'XDG_CACHE_HOME' in os.environ:\n"
        "    print('Error: forwarded an unlisted variable', file=sys.stderr); sys.exit(127)\n"
        "print(json.dumps({'results': []}))\n",
    )
    listed = ("PATH", "HOME", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
    ctx = Context(
        Config(home=tmp_path / "store", process=ProcessConfig(keep_env=listed)),
        clock=FixedClock(NOW),
    )
    ctx.register_toolchain(FIXTURES / "external-tools.yaml", FIXTURES / "safe-exec-profiles.yaml")
    body = reports.osv_report(ctx, tmp_path, scanner="osv-scanner", timeout=60)
    assert body["provenance"]["status"] == "complete"
    sbom = reports.osv_sbom_report(ctx, syft(tmp_path), scanner="osv-scanner", timeout=60)
    assert sbom["provenance"]["status"] == "complete"


def syft(tmp_path: Path) -> Path:
    path = tmp_path / "img.syft.json"
    path.write_text(
        json.dumps(
            {
                "source": {"name": "img", "metadata": {"userInput": "registry.example.test/img"}},
                "artifacts": [
                    {
                        "id": "a1",
                        "type": "go-module",
                        "name": "golang.org/x/net",
                        "version": "0.1.0",
                        "purl": "pkg:golang/golang.org/x/net@0.1.0",
                        "locations": [{"path": "/app/bin"}],
                    }
                ],
                "artifactRelationships": [],
            }
        )
    )
    return path


SBOM_SCANNER = """
print(json.dumps({"results": [{"packages": [
    {"package": {"name": "golang.org/x/net", "ecosystem": "Go", "version": "0.1.0"},
     "vulnerabilities": [{"id": "GO-2", "aliases": ["CVE-2"]}]}]}]}))
sys.exit(1)
"""
GRYPE = {
    "matches": [
        {
            "artifact": {"purl": "pkg:golang/golang.org/x/net@0.1.0", "type": "go-module"},
            "vulnerability": {"id": "CVE-2"},
        }
    ]
}


def test_osv_sbom_offline_counts_the_sbom_and_marks_grype_duplicates(
    tmp_path: Path, bindir: Path
) -> None:
    fake(bindir, "osv-scanner", SBOM_SCANNER)
    body = reports.osv_sbom_report(
        context(tmp_path), syft(tmp_path), scanner="osv-scanner", timeout=60, grype=GRYPE
    )
    prov = body["provenance"]
    assert prov["status"] == "complete" and prov["image"] == "registry.example.test/img"
    assert prov["language_packages"] == 1
    assert prov["grype_dedupe"] == {"also_in_grype": 1, "osv_only": 0}
    assert prov["grype_os_installed_matches"] == 0 and body["grype_os_installed"] == []
    assert [c["also_in_grype"] for c in body["candidates"]] == [True]


def test_osv_sbom_offline_forwards_local_db_cache_env(
    tmp_path: Path, bindir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_dir = str(tmp_path / "osv-db")
    monkeypatch.setenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", db_dir)
    fake(
        bindir,
        "osv-scanner",
        "import os\n"
        f"if os.environ.get('OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY') != {db_dir!r}:\n"
        "    print('Error: unable to load db', file=sys.stderr); sys.exit(127)\n"
        "print(json.dumps({'results': []}))\n",
    )
    body = reports.osv_sbom_report(
        context(tmp_path), syft(tmp_path), scanner="osv-scanner", timeout=60
    )
    assert body["provenance"]["status"] == "complete"
    assert body["candidates"] == []


# (host variables set, keep_env, the dropped variables the failure names)
DROPPED_CACHE = [
    (
        {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "db"},
        ("PATH", "HOME", "TMPDIR"),
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
    ),
    # a dropped TMPDIR doesn't matter while the override places the database: never named
    (
        {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "db", "TMPDIR": "tmp"},
        ("PATH", "HOME"),
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
    ),
    ({"HOME": "home"}, ("PATH", "TMPDIR"), "HOME"),
    ({"TMPDIR": "tmp"}, ("PATH",), "TMPDIR"),  # no user cache: os.TempDir
    # a relative XDG_CACHE_HOME is an os.UserCacheDir error, so os.TempDir again
    ({"XDG_CACHE_HOME": "rel/cache", "TMPDIR": "tmp"}, ("PATH", "XDG_CACHE_HOME"), "TMPDIR"),
]


def cache_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, host: dict[str, str]
) -> dict[str, str]:
    for name in reports.OSV_CACHE_ENV:
        monkeypatch.delenv(name, raising=False)
    # "/x" is a directory under tmp_path; a bare word is a private one, kept verbatim for XDG
    values = {
        name: str(tmp_path / value[1:])
        if value.startswith("/")
        else value
        if name == "XDG_CACHE_HOME"
        else str(tmp_path / f"private-{value}-marker")
        for name, value in host.items()
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return values


def keep_env_context(tmp_path: Path, keep: tuple[str, ...]) -> Context:
    ctx = Context(
        Config(home=tmp_path / "store", process=ProcessConfig(keep_env=keep)),
        clock=FixedClock(NOW),
    )
    ctx.register_toolchain(FIXTURES / "external-tools.yaml", FIXTURES / "safe-exec-profiles.yaml")
    return ctx


def launch_marking_fake(bindir: Path, launched: Path) -> None:
    # launched, osv-scanner answers from whatever database it resolved: clean-looking
    fake(
        bindir,
        "osv-scanner",
        f"open({str(launched)!r}, 'w').close()\n" + "print(json.dumps({'results': []}))\n",
    )


@pytest.mark.parametrize(("host", "keep", "named"), DROPPED_CACHE)
def test_an_explicit_keep_env_that_moves_the_offline_database_never_scans_another_one(
    tmp_path: Path,
    bindir: Path,
    monkeypatch: pytest.MonkeyPatch,
    host: dict[str, str],
    keep: tuple[str, ...],
    named: str,
) -> None:
    values = cache_env(monkeypatch, tmp_path, host)
    launched = tmp_path / "launched"
    launch_marking_fake(bindir, launched)
    ctx = keep_env_context(tmp_path, keep)
    for body in (
        reports.osv_report(ctx, tmp_path, scanner="osv-scanner", timeout=60),
        reports.osv_sbom_report(ctx, syft(tmp_path), scanner="osv-scanner", timeout=60),
    ):
        prov = body["provenance"]
        assert prov["status"] == "failed" and body["candidates"] == []
        assert prov["failure"]["status"] == "error"
        assert prov["failure"]["detail"].startswith(f"process.keep_env leaves out {named}, which")
        assert not any(value in json.dumps(body) for value in values.values() if "/" in value)
    assert not launched.exists()
    online = reports.osv_report(ctx, tmp_path, scanner="osv-scanner", timeout=60, freeze=False)
    assert online["provenance"]["status"] == "complete" and launched.exists()


@pytest.mark.parametrize(
    ("host", "keep", "scans"),
    [
        ({"HOME": "home", "TMPDIR": "tmp"}, ("PATH", "HOME", "TMPDIR"), True),
        # the user cache is kept, but osv-scanner's fallback would be another TMPDIR's
        ({"HOME": "home", "TMPDIR": "tmp"}, ("PATH", "HOME"), False),
        # the same root as user cache and fallback: the child's fallback is still /tmp
        pytest.param(
            {"XDG_CACHE_HOME": "/shared-root", "TMPDIR": "/shared-root"},
            ("PATH", "XDG_CACHE_HOME"),
            False,
            marks=pytest.mark.skipif(sys.platform == "darwin", reason="macOS ignores XDG"),
        ),
    ],
)
def test_a_dropped_tmpdir_is_refused_while_the_cache_is_implicit_whatever_it_holds(
    tmp_path: Path,
    bindir: Path,
    monkeypatch: pytest.MonkeyPatch,
    host: dict[str, str],
    keep: tuple[str, ...],
    scans: bool,
) -> None:
    values = cache_env(monkeypatch, tmp_path, host)
    primary = reports.osv_cache_dirs(values).primary
    assert primary is not None
    for layout in ("osv-scanner", "osv-scalibr"):  # a populated cache, either series' layout
        (Path(primary) / layout).mkdir(parents=True, exist_ok=True)
    launched = tmp_path / "launched"
    launch_marking_fake(bindir, launched)
    ctx = keep_env_context(tmp_path, keep)
    for body in (
        reports.osv_report(ctx, tmp_path, scanner="osv-scanner", timeout=60),
        reports.osv_sbom_report(ctx, syft(tmp_path), scanner="osv-scanner", timeout=60),
    ):
        prov = body["provenance"]
        assert prov["status"] == ("complete" if scans else "failed")
        if not scans:
            assert prov["failure"]["detail"].startswith("process.keep_env leaves out TMPDIR, which")
            assert all(value not in json.dumps(body) for value in values.values())
    assert launched.exists() is scans


@pytest.mark.parametrize(
    ("env", "platform", "dirs"),
    [
        ({"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/db", "HOME": "/h"}, "linux", ("/db", None)),
        (
            {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "", "HOME": "/h"},
            "linux",
            ("/h/.cache", "/tmp"),
        ),
        ({"XDG_CACHE_HOME": "/x", "HOME": "/h", "TMPDIR": "/t"}, "linux", ("/x", "/t")),
        ({"XDG_CACHE_HOME": "/x", "TMPDIR": "/x"}, "linux", ("/x", "/x")),
        ({"XDG_CACHE_HOME": "rel", "HOME": "/h", "TMPDIR": "/t"}, "linux", (None, "/t")),
        ({"XDG_CACHE_HOME": "/x", "HOME": "/h"}, "darwin", ("/h/Library/Caches", "/tmp")),
        ({"TMPDIR": "/t"}, "darwin", (None, "/t")),
        ({}, "linux", (None, "/tmp")),
        ({"HOME": "/h/", "TMPDIR": "/tmp/"}, "linux", ("/h/.cache", "/tmp")),
        ({"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/db/"}, "linux", ("/db", None)),
        ({"XDG_CACHE_HOME": "/x//", "TMPDIR": "/"}, "linux", ("/x", "/")),
    ],
)
def test_the_cache_dirs_follow_osv_scanners_own_resolution(
    env: dict[str, str], platform: str, dirs: tuple[str | None, str | None]
) -> None:
    assert reports.osv_cache_dirs(env, platform) == reports.CacheDirs(*dirs)


@pytest.mark.parametrize(
    ("host", "keep", "platform", "needed"),
    [
        # macOS ignores XDG_CACHE_HOME: restoring HOME alone restores the database
        ({"XDG_CACHE_HOME": "/x", "HOME": "/h"}, ("PATH",), "darwin", ("HOME",)),
        ({"XDG_CACHE_HOME": "rel", "TMPDIR": "/t"}, ("PATH",), "linux", ("TMPDIR",)),
        (
            {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/db", "HOME": "/h"},
            ("PATH", "HOME"),
            "linux",
            ("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",),
        ),
        ({"HOME": "/h"}, ("PATH", "HOME"), "linux", ()),
        # one root as user cache and fallback: the child's fallback still needs TMPDIR
        (
            {"XDG_CACHE_HOME": "/x", "TMPDIR": "/x"},
            ("PATH", "XDG_CACHE_HOME"),
            "linux",
            ("TMPDIR",),
        ),
        ({"HOME": "/h", "TMPDIR": "/t"}, ("PATH", "HOME"), "darwin", ("TMPDIR",)),
        # TMPDIR=/tmp/ is the default /tmp: dropping it moves nothing
        ({"HOME": "/h", "TMPDIR": "/tmp/"}, ("PATH", "HOME"), "linux", ()),
        ({"HOME": "/h", "TMPDIR": "/tmp/"}, ("PATH", "HOME"), "darwin", ()),
    ],
)
def test_the_refusal_names_the_fewest_variables_that_restore_the_database(
    host: dict[str, str], keep: tuple[str, ...], platform: str, needed: tuple[str, ...]
) -> None:
    assert reports.osv_cache_variables_needed(host, keep, platform) == needed


@pytest.mark.parametrize(
    "artifacts",
    [
        [],
        [{"id": "o1", "type": "rpm", "name": "bash", "purl": "pkg:rpm/redhat/bash@5.1-1"}],
    ],
)
def test_an_sbom_with_nothing_to_look_up_completes_whatever_keep_env_drops(
    tmp_path: Path, bindir: Path, monkeypatch: pytest.MonkeyPatch, artifacts: list
) -> None:
    monkeypatch.setenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", str(tmp_path / "osv-db"))
    fake(bindir, "osv-scanner", "sys.exit(128)")
    sbom = tmp_path / "nothing.syft.json"
    sbom.write_text(
        json.dumps({"source": {"name": "img"}, "artifacts": artifacts, "artifactRelationships": []})
    )
    ctx = Context(
        Config(home=tmp_path / "store", process=ProcessConfig(keep_env=("PATH",))),
        clock=FixedClock(NOW),
    )
    ctx.register_toolchain(FIXTURES / "external-tools.yaml", FIXTURES / "safe-exec-profiles.yaml")
    body = reports.osv_sbom_report(ctx, sbom, scanner="osv-scanner", timeout=60, grype=GRYPE)
    prov = body["provenance"]
    assert prov["status"] == "complete" and body["candidates"] == []
    assert prov["grype_dedupe"] == {"also_in_grype": 0, "osv_only": 0}


@pytest.mark.parametrize("scanner", ["osv-scanner", None])
def test_an_sbom_whose_language_packages_all_lack_a_version_is_not_covered(
    tmp_path: Path, bindir: Path, monkeypatch: pytest.MonkeyPatch, scanner: str | None
) -> None:
    fake(
        bindir,
        "osv-scanner",
        "print('No package sources found, --help for usage information.', file=sys.stderr)\n"
        "sys.exit(128)\n",
    )
    nothing_asked = SimpleNamespace(
        base_url="https://osv.example.test",
        affecting=lambda queries: SimpleNamespace(data=SimpleNamespace(ids=[], issues={})),
    )
    monkeypatch.setattr(reports, "osv_lookup", lambda c: nothing_asked)
    unversioned = tmp_path / "unversioned.syft.json"
    unversioned.write_text(
        json.dumps(
            {
                "source": {"name": "img", "metadata": {"userInput": "registry.example.test/img"}},
                "artifacts": [
                    {
                        "id": "a1",
                        "type": "python",
                        "name": "examplepkg",
                        "purl": "pkg:pypi/examplepkg@UNKNOWN",
                    }
                ],
                "artifactRelationships": [],
            }
        )
    )
    body = reports.osv_sbom_report(context(tmp_path), unversioned, scanner=scanner, timeout=60)
    prov = body["provenance"]
    assert prov["status"] == "failed" and body["candidates"] == []
    assert prov["failure"]["status"] == "coverage_unknown"
    assert prov["skipped_unversioned"] == 1


def unversioned_sbom(tmp_path: Path) -> Path:
    path = tmp_path / "unversioned.syft.json"
    path.write_text(
        json.dumps(
            {
                "source": {"name": "img"},
                "artifacts": [
                    {"id": "a1", "type": "python", "purl": "pkg:pypi/examplepkg@UNKNOWN"},
                    {"id": "a2", "type": "go-module", "purl": "pkg:golang/example.test/m@(devel)"},
                ],
                "artifactRelationships": [],
            }
        )
    )
    return path


@pytest.mark.parametrize("scanner", ["no-osv-scanner", "osv-scanner"])
def test_an_all_unversioned_sbom_names_the_missing_versions_without_running_the_scanner(
    tmp_path: Path, bindir: Path, scanner: str
) -> None:
    launched = tmp_path / "launched"
    fake(bindir, "osv-scanner", f"open({str(launched)!r}, 'w').close()\nsys.exit(2)")
    body = reports.osv_sbom_report(
        context(tmp_path), unversioned_sbom(tmp_path), scanner=scanner, timeout=60, grype=GRYPE
    )
    prov = body["provenance"]
    assert prov["status"] == "failed" and body["candidates"] == []
    assert prov["failure"]["status"] == "coverage_unknown"
    assert prov["failure"]["detail"].startswith("2 language package(s) in the SBOM carry no")
    assert reports.OSV_AIR_GAPPED_HELP not in prov["failure"]["detail"]
    assert prov["skipped_unversioned"] == 2 and prov["sbom_artifacts"] == 2
    assert "invocation" not in prov and not launched.exists()
    assert prov["grype_os_installed_matches"] == 0 and "grype_dedupe" not in prov


def test_osv_sbom_exit_128_fails_when_packages_were_supplied_and_completes_when_empty(
    tmp_path: Path, bindir: Path
) -> None:
    fake(
        bindir,
        "osv-scanner",
        "print('No package sources found, --help for usage information.', file=sys.stderr)\n"
        "sys.exit(128)\n",
    )
    nonempty = reports.osv_sbom_report(
        context(tmp_path), syft(tmp_path), scanner="osv-scanner", timeout=60
    )
    assert nonempty["provenance"]["status"] == "failed"
    assert nonempty["candidates"] == []

    empty_sbom = tmp_path / "empty.syft.json"
    empty_sbom.write_text(
        json.dumps(
            {
                "source": {"name": "img", "metadata": {"userInput": "registry.example.test/img"}},
                "artifacts": [],
                "artifactRelationships": [],
            }
        )
    )
    empty = reports.osv_sbom_report(
        context(tmp_path), empty_sbom, scanner="osv-scanner", timeout=60
    )
    assert empty["provenance"]["status"] == "complete"
    assert empty["candidates"] == []


def test_a_failed_sbom_scan_keeps_its_counts_and_lists_grypes_matches_undeduped(
    tmp_path: Path,
) -> None:
    body = reports.osv_sbom_report(
        context(tmp_path), syft(tmp_path), scanner="no-osv-scanner", timeout=60, grype=GRYPE
    )
    prov = body["provenance"]
    assert prov["status"] == "failed" and prov["sbom_artifacts"] == 1
    assert "grype_dedupe" not in prov and prov["grype_os_installed_matches"] == 0


def test_osv_sbom_api_runs_through_the_registry_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(reports, "osv_lookup", lambda c: "lookup")
    monkeypatch.setattr(
        osv_sbom,
        "scan_sbom",
        lambda doc, advisories, clock: {
            "provenance": {"status": "complete", "advisories": advisories},
            "candidates": [],
        },
    )
    body = reports.osv_sbom_report(context(tmp_path), syft(tmp_path), timeout=60)
    assert body == {"provenance": {"status": "complete", "advisories": "lookup"}, "candidates": []}


def test_a_malformed_sbom_is_a_validation_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"bomFormat": "CycloneDX"}')
    with pytest.raises(ValidationError):
        reports.osv_sbom_report(context(tmp_path), bad, timeout=60)


def test_elf_reports_header_libraries_and_symbol_matches(tmp_path: Path) -> None:
    binary = tmp_path / "bin"
    binary.write_bytes(elf())
    report = reports.elf_report(binary, ["libssl"], max_scan=1_000_000)
    assert report is not None
    assert report["metadata"] == {"arch": "x86_64", "elf_class": 64, "endian": "little"}
    assert report["linked_libraries"] == ["libssl.so.3", "libc.so.6"]
    assert [m["matched"] for m in report["string_matches"]] == ["libssl"]
    assert "string_matches" not in (reports.elf_report(binary, [], max_scan=10) or {})


def test_elf_report_is_none_for_anything_else(tmp_path: Path) -> None:
    text = tmp_path / "t"
    text.write_text("#!/bin/sh\n")
    assert reports.elf_report(text, [], max_scan=10) is None


def test_the_toolchain_doctors_doors() -> None:
    missing = ToolCheck(name="gitleaks", installed=False)
    ready = ToolCheck(name="opengrep", installed=True, version="1.25.0", version_ok=True)
    assert reports.populatable_tools() == {"grype"}
    assert reports.toolchain_failures([missing, ready]) == ["gitleaks: not found on PATH"]
    assert reports.tool_stamp(ready) == "opengrep 1.25.0"


def test_air_gapped_config_validates_opengrep_rules_offline(tmp_path: Path, bindir: Path) -> None:
    fake(
        bindir,
        "opengrep",
        "if args and args[0] == 'validate':\n"
        "    sys.stderr.write('offline: semgrep.dev unreachable\\n')\n"
        "    sys.exit(2)\n"
        + OPENGREP.replace(
            '[{"level": "warn", "type": "Syntax", "message": "skipped", "path": "x.go"}]',
            "[]",
        ),
    )
    ctx = Context(
        Config(
            home=tmp_path / "store",
            feeds=FeedsConfig(osv_access="air-gapped"),
        ),
        clock=FixedClock(NOW),
    )
    ctx.register_toolchain(FIXTURES / "external-tools.yaml", FIXTURES / "safe-exec-profiles.yaml")
    baseline = pack(tmp_path)
    ctx.register_rule_pack(baseline)
    canaries = tmp_path / "canaries"
    canaries.mkdir()
    ctx.register_detection_quality("1.0", canaries, tmp_path / "canary-repos")
    repo = checkout(tmp_path, {"main.go": "package main\n"})

    quality_report = reports.opengrep_quality_report(ctx, [baseline])
    assert quality_report.passed

    scan_report = reports.opengrep_report(ctx, repo, [])
    assert scan_report["outcome"] == "succeeded"

    source = write_rule(tmp_path / "proposed", "proposed-rule")
    intake = reports.intake_opengrep_rules(ctx, [str(source)], tmp_path / "accepted")
    assert intake["admitted"] is True

    adapter_artifact = ctx.tools.get("opengrep").scan(repo)
    assert len(adapter_artifact.findings) == 1

    assert ctx.rule_sweeper is not None
    swept = ctx.rule_sweeper.scan(
        SweepRepo(slug="demo", url=f"dir:{repo}"),
        RuleFile(path=baseline / "go" / "weak-hash.yaml", ids=("weak-hash",), unauthored=False),
        "opengrep",
        30,
    )
    assert swept.error is None


def test_dropping_a_tmpdir_spelled_as_the_default_launches_both_offline_scans(
    tmp_path: Path, bindir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache_env(monkeypatch, tmp_path, {"HOME": "home"})
    monkeypatch.setenv("TMPDIR", "/tmp/")
    launched = tmp_path / "launched"
    launch_marking_fake(bindir, launched)
    ctx = keep_env_context(tmp_path, ("PATH", "HOME"))
    for body in (
        reports.osv_report(ctx, tmp_path, scanner="osv-scanner", timeout=60),
        reports.osv_sbom_report(ctx, syft(tmp_path), scanner="osv-scanner", timeout=60),
    ):
        assert body["provenance"]["status"] == "complete"
    assert launched.exists()
