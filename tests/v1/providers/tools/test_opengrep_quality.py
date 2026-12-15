from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.v1.conftest import NoCheckouts
from tests.v1.providers.tools.opengrep_fixtures import native_output, write_rule
from traust_core.v1.context.documents import yaml_documents
from traust_core.v1.errors import ScannerError, ScannerFailure, ServiceError, ValidationError
from traust_core.v1.models.rule_mining import RuleFile, SweepRepo
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.process import (
    ProcessError,
    ProcessResult,
    ProcessRunner,
    ProcessTimeout,
)
from traust_core.v1.providers.tools import detection_quality as sweep_provider
from traust_core.v1.providers.tools import opengrep_additions as additions
from traust_core.v1.providers.tools import opengrep_quality as quality
from traust_core.v1.providers.tools.opengrep import SupplementalPack, execute_scan, intake_rules
from traust_core.v1.providers.tools.opengrep_quality import (
    NativeBudget,
    RuleQualityError,
    SourceBudgetError,
    SourceLimits,
    checked_rules,
)

FIXED_CLOCK = FixedClock(datetime(2026, 1, 1, tzinfo=UTC))


class NativeRunner:
    def __init__(self, failure: str = "") -> None:
        self.failure = failure
        self.scanned = False
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
        args = tuple(argv)
        self.calls.append(args)
        output = native_output(args)
        code = 0
        if args[1] == "validate":
            if self.failure == "validate-exit":
                code = 123
            elif self.failure == "validate-skipped":
                output = b"0 fatal errors, 1 skippable error(s)"
        elif args[1] == "test":
            if self.failure == "test-exit":
                code = 123
            data = json.loads(output)
            checks = next(iter(data["results"].values()))["checks"]
            check = next(iter(checks.values()))
            if self.failure == "test-empty":
                data["results"] = {}
            elif self.failure == "test-no-assertions":
                for match in check["matches"].values():
                    match["expected_lines"] = []
                    match["reported_lines"] = []
            elif self.failure == "test-unexpected":
                next(iter(check["matches"].values()))["reported_lines"].append(99)
            elif self.failure == "test-errors":
                check["errors"] = ["partial parse"]
            elif self.failure == "test-missing-fixture":
                data["config_missing_tests"] = ["rules.yaml"]
            elif self.failure == "test-wrong-type":
                check["passed"] = "true"
            output = json.dumps(data).encode()
        elif args[1] == "scan" and "--strict" in args:
            if self.failure == "offline-scan-exit":
                code = 7
                output = b"PRIVATE_NATIVE_SENTINEL"
            elif self.failure == "offline-scan-errors":
                output = (
                    b'{"results":[],"errors":[{"type":"InvalidRuleSchemaError"}],'
                    b'"skipped_rules":[]}'
                )
            elif self.failure == "offline-scan-skipped":
                output = b'{"results":[],"errors":[],"skipped_rules":[{"rule_id":"example-rule"}]}'
            elif self.failure == "offline-scan-invalid-json":
                output = b"PRIVATE_NATIVE_SENTINEL"
            elif self.failure == "offline-scan-bad-schema":
                output = b'{"results":[],"errors":"PRIVATE_NATIVE_SENTINEL"}'
            elif self.failure == "offline-scan-no-results":
                output = b'{"errors":[]}'
        elif args[1] == "scan":
            self.scanned = True
            output = b'{"results":[],"errors":[],"paths":{"scanned":["app.py"]}}'
            if self.failure == "scan-exit":
                code = 7
            elif self.failure == "scan-malformed":
                output = b"PRIVATE_NATIVE_SENTINEL"
            elif self.failure == "scan-shape":
                output = b'{"results":"PRIVATE_NATIVE_SENTINEL"}'
            elif self.failure == "scan-timeout":
                raise ProcessTimeout(
                    args, subprocess.TimeoutExpired(args, 30, output=b"PRIVATE_NATIVE_SENTINEL")
                )
        elif args[1] == "--version":
            output = b"1.25.0"
        return ProcessResult(args, code, output or b"", b"", 0.01)


@pytest.mark.parametrize(
    "failure",
    [
        "validate-exit",
        "validate-skipped",
        "test-exit",
        "test-empty",
        "test-no-assertions",
        "test-unexpected",
        "test-errors",
        "test-missing-fixture",
        "test-wrong-type",
    ],
)
def test_failed_native_quality_never_scans_the_checkout(tmp_path: Path, failure: str) -> None:
    config = write_rule(tmp_path / "pack")
    target = tmp_path / "checkout"
    target.mkdir()
    (target / "app.py").write_text("dangerous(value)\n")
    runner = NativeRunner(failure)
    with pytest.raises(RuleQualityError):
        execute_scan(
            target,
            [],
            pack=config.parent,
            runner=runner,
            checkouts=NoCheckouts(),
            load=yaml_documents,
            clock=FIXED_CLOCK,
        )
    assert not runner.scanned


@pytest.mark.parametrize(
    "example",
    ["# ruleid: example-rule\ndangerous(value)\n", "# ok: example-rule\nsafe(value)\n"],
)
def test_native_success_without_both_behavior_directions_is_refused(
    tmp_path: Path, example: str
) -> None:
    config = write_rule(tmp_path / "pack")
    config.with_suffix(".py").write_text(example)
    with checked_rules([config.parent], NativeRunner(), load=yaml_documents) as checked:
        assert not checked.report.passed
        assert "both ruleid: and ok:" in checked.report.checks[-1].detail


@pytest.mark.skipif(not shutil.which("opengrep"), reason="real Opengrep integration")
@pytest.mark.parametrize("negative_in_matching_fixture", [False, True])
def test_only_native_matching_fixtures_provide_negative_coverage(
    tmp_path: Path, negative_in_matching_fixture: bool
) -> None:
    config = write_rule(tmp_path / "pack", name="policy")
    negative = "# ok: example-rule\nsafe(value)\n"
    config.with_suffix(".py").write_text(
        "# ruleid: example-rule\ndangerous(value)\n"
        + (negative if negative_in_matching_fixture else "")
    )
    config.with_name("policy.fixed.py").write_text(negative)
    with checked_rules(
        [config.parent], ProcessRunner(("opengrep",)), load=yaml_documents
    ) as checked:
        assert checked.report.checks[0].passed
        assert checked.report.passed is negative_in_matching_fixture
        if not negative_in_matching_fixture:
            assert "native matching fixtures" in checked.report.checks[-1].detail


def test_duplicate_rule_ids_are_not_an_ambiguous_pack(tmp_path: Path) -> None:
    write_rule(tmp_path, name="first")
    write_rule(tmp_path, name="second")
    with checked_rules([tmp_path], NativeRunner(), load=yaml_documents) as checked:
        assert not checked.report.passed
        assert "duplicate rule id" in checked.report.checks[0].detail


def test_a_fixture_cannot_read_outside_the_pack(tmp_path: Path) -> None:
    config = write_rule(tmp_path / "pack")
    config.with_suffix(".py").unlink()
    outside = tmp_path / "outside.py"
    outside.write_text("private = 1\n")
    config.with_suffix(".py").symlink_to(outside)
    with (
        pytest.raises(ValidationError, match="link or special file"),
        checked_rules([config.parent], NativeRunner(), load=yaml_documents),
    ):
        pass


def test_an_abnormal_scan_exit_is_not_accepted_because_json_exists(tmp_path: Path) -> None:
    config = write_rule(tmp_path / "pack")
    with pytest.raises(ScannerError, match="exited 7") as caught:
        execute_scan(
            tmp_path,
            [],
            pack=config.parent,
            runner=NativeRunner("scan-exit"),
            checkouts=NoCheckouts(),
            load=yaml_documents,
            clock=FIXED_CLOCK,
        )
    assert caught.value.reason is ScannerFailure.EXIT
    assert caught.value.exit_code == 7


@pytest.mark.skipif(not shutil.which("opengrep"), reason="real Opengrep integration")
def test_real_native_gate_enables_a_namespaced_local_adopter_rule(tmp_path: Path) -> None:
    builtin = write_rule(tmp_path / "builtin", "builtin-rule")
    custom = write_rule(tmp_path / "custom", "acme.security.rule")
    custom.write_text("# Adopted rule — UTF-8 source\n" + custom.read_text(), encoding="utf-8")
    target = tmp_path / "checkout"
    target.mkdir()
    (target / "app.py").write_text("dangerous(value)\nsafe(value)\n")
    result = execute_scan(
        target,
        [],
        pack=builtin.parent,
        runner=ProcessRunner(("opengrep",), keep_env=("PATH", "HOME")),
        checkouts=NoCheckouts(),
        load=yaml_documents,
        supplements=(SupplementalPack("acme", str(custom.parent), ("acme.security.rule",)),),
        clock=FIXED_CLOCK,
    )
    assert {fact["rule_id"] for fact in result["facts"]} == {"builtin-rule", "acme.security.rule"}
    assert result["supplemental_packs"]["applied"] == ["acme"]
    assert all(check["passed"] for check in result["quality_checks"])


@pytest.mark.skipif(not shutil.which("opengrep"), reason="real Opengrep integration")
def test_invalid_adopter_behavior_does_not_fall_back_to_builtin_rules(tmp_path: Path) -> None:
    builtin = write_rule(tmp_path / "builtin", "builtin-rule")
    custom = write_rule(tmp_path / "custom", "acme-rule")
    fixture = custom.with_suffix(".py")
    fixture.write_text(fixture.read_text().replace("safe(value)", "dangerous(value)"))
    target = tmp_path / "checkout"
    target.mkdir()
    (target / "app.py").write_text("dangerous(value)\n")
    with pytest.raises(RuleQualityError):
        execute_scan(
            target,
            [],
            pack=builtin.parent,
            runner=ProcessRunner(("opengrep",)),
            checkouts=NoCheckouts(),
            load=yaml_documents,
            supplements=(SupplementalPack("acme", str(custom.parent), ("acme-rule",)),),
            clock=FIXED_CLOCK,
        )


@pytest.mark.parametrize("phase", ["validate", "test", "test-schema", "validate-process"])
def test_native_quality_diagnostics_never_disclose_process_contents(
    tmp_path: Path, phase: str
) -> None:
    sentinel = "PRIVATE_NATIVE_SENTINEL"

    class SensitiveRunner(NativeRunner):
        def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
            result = super().run(argv, **kwargs)
            if argv[1] != phase.split("-")[0]:
                return result
            sensitive = ProcessResult(tuple(argv), 7, sentinel.encode(), sentinel.encode(), 0.01)
            if phase.endswith("-process"):
                raise ProcessError(sensitive)
            if phase.endswith("-schema"):
                return ProcessResult(
                    tuple(argv), 0, json.dumps({"results": sentinel}).encode(), b"", 0.01
                )
            return sensitive

    config = write_rule(tmp_path)
    with checked_rules([config], SensitiveRunner(), load=yaml_documents) as checked:
        assert not checked.report.passed
        assert sentinel not in checked.report.model_dump_json()
        assert sentinel not in str(RuleQualityError(checked.report))


def test_yaml_parser_diagnostics_never_disclose_rule_contents(tmp_path: Path) -> None:
    config = tmp_path / "rule.yaml"
    config.write_text("rules: [PRIVATE_NATIVE_SENTINEL\n")
    with checked_rules([config], NativeRunner(), load=yaml_documents) as checked:
        assert not checked.report.passed
        assert "PRIVATE_NATIVE_SENTINEL" not in checked.report.model_dump_json()


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        ("scan-exit", ScannerFailure.EXIT),
        ("scan-malformed", ScannerFailure.OUTPUT),
        ("scan-shape", ScannerFailure.OUTPUT),
        ("scan-timeout", ScannerFailure.TIMEOUT),
    ],
)
def test_scan_failures_preserve_real_quality_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str, reason: ScannerFailure
) -> None:
    config = write_rule(tmp_path / "pack")
    runner = NativeRunner(failure)
    monkeypatch.setattr(sweep_provider, "ProcessRunner", lambda *args, **kwargs: runner)
    sweeper = sweep_provider.OpengrepRuleSweep(
        config.parent, (), NoCheckouts(), load=yaml_documents
    )
    found = sweeper.scan(
        SweepRepo(slug="repo", url=f"dir:{tmp_path}"),
        RuleFile(path=config, ids=("example-rule",), unauthored=False),
        "opengrep",
        30,
    )
    assert found.error == reason
    assert {check.name for check in found.quality_checks} == {"validate", "test"}
    assert all(check.passed for check in found.quality_checks)
    assert "PRIVATE_NATIVE_SENTINEL" not in found.model_dump_json()
    assert runner.scanned


def test_bad_rule_quality_raises_before_any_remote_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = write_rule(tmp_path / "pack")
    config.with_suffix(".py").write_text("# ruleid: example-rule\ndangerous(value)\n")
    runner = NativeRunner()
    monkeypatch.setattr(sweep_provider, "ProcessRunner", lambda *args, **kwargs: runner)
    sweeper = sweep_provider.OpengrepRuleSweep(
        config.parent, (), NoCheckouts(), load=yaml_documents
    )
    with pytest.raises(RuleQualityError):
        sweeper.scan(
            SweepRepo(slug="remote", url="https://github.com/example/repo", sha="a" * 40),
            RuleFile(path=config, ids=("example-rule",), unauthored=False),
            "opengrep",
            30,
        )
    assert not runner.scanned


def test_a_batch_uses_only_its_checked_snapshot_and_rechecks_changed_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = write_rule(tmp_path / "pack")
    runner = NativeRunner()
    monkeypatch.setattr(sweep_provider, "ProcessRunner", lambda *args, **kwargs: runner)
    sweeper = sweep_provider.OpengrepRuleSweep(
        config.parent, (), NoCheckouts(), load=yaml_documents
    )
    rule = RuleFile(path=config, ids=("example-rule",), unauthored=False)
    original = config.read_text()
    with sweeper.batch(rule, "opengrep", 30) as batch:
        digest = batch.rule_digest
        config.write_text("rules: [PRIVATE_NATIVE_SENTINEL\n")
        for slug in ("first", "second"):
            assert batch.scan(SweepRepo(slug=slug, url=f"dir:{tmp_path}")).error is None
        scanned_configs = [
            Path(call[call.index("--config") + 1]) for call in runner.calls if call[1] == "scan"
        ]
        assert len(scanned_configs) == 2
        assert all(path.read_text() == original for path in scanned_configs)
        assert all(path != config for path in scanned_configs)
    assert [call[1] for call in runner.calls] == ["validate", "test", "scan", "scan"]
    with pytest.raises(RuleQualityError), sweeper.batch(rule, "opengrep", 30):
        pytest.fail("changed invalid input cannot reuse a prior native receipt")
    config.write_text(original)
    fixture = config.with_suffix(".py")
    fixture.write_text(fixture.read_text() + "\n# a changed but valid fixture\n")
    with sweeper.batch(rule, "opengrep", 30) as changed:
        assert changed.rule_digest != digest


def test_snapshot_digest_is_independent_of_temporary_directory_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = write_rule(tmp_path / "pack")
    temporary_root = tmp_path / "temporary"
    temporary_root.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(temporary_root, target_is_directory=True)
    monkeypatch.setattr(tempfile, "tempdir", str(alias))
    with checked_rules([config], NativeRunner(), load=yaml_documents) as aliased:
        assert aliased.report.passed
        digest = aliased.digest
    monkeypatch.setattr(tempfile, "tempdir", str(temporary_root))
    with checked_rules([config], NativeRunner(), load=yaml_documents) as direct:
        assert direct.report.passed
        assert direct.digest == digest


def test_unrelated_runtime_errors_are_not_reported_as_scanner_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class BuggyRunner(NativeRunner):
        def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
            if argv[1] == "scan":
                raise RuntimeError("unrelated application defect")
            return super().run(argv, **kwargs)

    config = write_rule(tmp_path)
    monkeypatch.setattr(sweep_provider, "ProcessRunner", lambda *args, **kwargs: BuggyRunner())
    sweeper = sweep_provider.OpengrepRuleSweep(tmp_path, (), NoCheckouts(), load=yaml_documents)
    with pytest.raises(RuntimeError, match="unrelated application defect"):
        sweeper.scan(
            SweepRepo(slug="repo", url=f"dir:{tmp_path}"),
            RuleFile(path=config, ids=("example-rule",), unauthored=False),
            "opengrep",
            30,
        )


@pytest.mark.skipif(not shutil.which("opengrep"), reason="real Opengrep integration")
@pytest.mark.parametrize("failure", ["validate", "test"])
def test_real_native_rule_failures_never_serialize_private_fixture_text(
    tmp_path: Path, failure: str
) -> None:
    sentinel = "PRIVATE_NATIVE_SENTINEL"
    config = write_rule(tmp_path)
    if failure == "validate":
        config.write_text(config.read_text().replace("dangerous($X)", f"{sentinel}("))
    else:
        config.with_suffix(".py").write_text(
            f"# ruleid: example-rule\n{sentinel}(value)\n# ok: example-rule\nsafe(value)\n"
        )
    with checked_rules([config], ProcessRunner(["opengrep"]), load=yaml_documents) as checked:
        assert not checked.report.passed
        assert sentinel not in checked.report.model_dump_json()


def test_version_output_cannot_serialize_private_native_text(tmp_path: Path) -> None:
    class SensitiveVersion(NativeRunner):
        def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
            if argv[1] == "--version":
                return ProcessResult(tuple(argv), 0, b"PRIVATE_NATIVE_SENTINEL", b"", 0.01)
            return super().run(argv, **kwargs)

    config = write_rule(tmp_path / "pack")
    with pytest.raises(ScannerError) as caught:
        execute_scan(
            tmp_path,
            [],
            pack=config.parent,
            runner=SensitiveVersion(),
            checkouts=NoCheckouts(),
            load=yaml_documents,
            clock=FIXED_CLOCK,
        )
    assert caught.value.reason is ScannerFailure.OUTPUT
    assert "PRIVATE_NATIVE_SENTINEL" not in str(caught.value)


@pytest.mark.parametrize(
    "limit",
    ["files", "bytes", "rules", "fixtures", "entries", "staged_files", "staged_bytes"],
)
def test_shared_native_discovery_refuses_actual_source_breaches_before_native(
    tmp_path: Path, limit: str
) -> None:
    config = write_rule(tmp_path / "source")
    write_rule(config.parent, "second-rule", name="second")
    runner = NativeRunner()
    limits = replace(SourceLimits(), **{limit: 1})

    with (
        pytest.raises(SourceBudgetError, match=f"{limit} budget"),
        checked_rules([config.parent], runner, load=yaml_documents, limits=limits),
    ):
        pytest.fail("source budgets cannot silently omit rule inputs")

    assert not runner.calls


@pytest.mark.parametrize("limit", ["files", "bytes", "entries"])
def test_discovery_budget_is_enforced_before_parsing(tmp_path: Path, limit: str) -> None:
    config = write_rule(tmp_path / "source")
    limits = replace(SourceLimits(), **{limit: 0})

    def no_parsing(text: str) -> list[Any]:
        pytest.fail("an over-budget source must not reach YAML parsing")

    with (
        pytest.raises(SourceBudgetError, match=f"{limit} budget"),
        checked_rules([config.parent], NativeRunner(), load=no_parsing, limits=limits),
    ):
        pass


def test_optional_source_budget_failure_preserves_the_baseline_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline = write_rule(tmp_path / "baseline", "baseline-rule").parent
    source = write_rule(tmp_path / "source", "optional-one").parent
    write_rule(source, "optional-two", name="second")
    target = tmp_path / "checkout"
    target.mkdir()
    (target / "app.py").write_text("dangerous(value)\n")
    limits = replace(SourceLimits(), files=2)
    monkeypatch.setattr(quality, "SourceLimits", lambda: limits)
    runner = NativeRunner()

    result = execute_scan(
        target,
        (),
        pack=baseline,
        runner=runner,
        checkouts=NoCheckouts(),
        load=yaml_documents,
        additive=[str(source)],
        clock=FIXED_CLOCK,
    )

    assert result["quality_checks"]
    assert all(check["passed"] for check in result["quality_checks"])
    assert result["additive_rules"]["applied"] == []
    assert {receipt["check"] for receipt in result["additive_rules"]["refused"]} == {"source"}
    assert [call[1] for call in runner.calls].count("validate") == 1
    assert runner.scanned


class SelectiveNativeRunner(NativeRunner):
    def __init__(self) -> None:
        super().__init__()
        self.validated: list[tuple[str, ...]] = []

    def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
        result = super().run(argv, **kwargs)
        if argv[1] == "validate":
            names = tuple(
                rule["id"]
                for path in sorted(Path(argv[-1]).rglob("*.yaml"))
                for rule in yaml_documents(path.read_text())[0]["rules"]
            )
            self.validated.append(names)
            if "rule-7" in names:
                return replace(result, returncode=1)
        return result


def test_native_bisection_keeps_valid_sibling_snapshots_alive(tmp_path: Path) -> None:
    source = tmp_path / "source"
    for index in range(8):
        write_rule(source, f"rule-{index}", name=f"rule-{index}")
    runner = SelectiveNativeRunner()

    with additions.vet_rules(
        "optional",
        [source],
        runner,
        load=yaml_documents,
        binary="opengrep",
        timeout=30,
        protected={},
        languages=None,
        budget=NativeBudget(FixedClock(datetime(2026, 1, 1, tzinfo=UTC))),
    ) as batch:
        assert {receipt.rule_id for receipt in batch.applied} == {
            f"rule-{index}" for index in range(7)
        }
        assert [(receipt.rule_id, receipt.check) for receipt in batch.refused] == [
            ("rule-7", "validate")
        ]
        assert "native validate exited 1" in batch.refused[0].reason
        snapshots = batch.configs
        assert all(path.is_file() and not path.is_relative_to(source) for path in snapshots)
        assert len(snapshots) == 7
        assert [len(group) for group in runner.validated] == [8, 4, 4, 2, 2, 1, 1]
        assert [call[1] for call in runner.calls].count("test") == 3
        shutil.rmtree(source)
        assert all(path.is_file() for path in snapshots)

    assert all(not path.exists() for path in snapshots)


def test_native_bisection_work_budget_keeps_checked_siblings_and_refuses_the_rest(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    for index in range(8):
        write_rule(source, f"rule-{index}", name=f"rule-{index}")
    runner = SelectiveNativeRunner()
    budget = NativeBudget(FixedClock(datetime(2026, 1, 1, tzinfo=UTC)), calls=4)

    with additions.vet_rules(
        "optional",
        [source],
        runner,
        load=yaml_documents,
        binary="opengrep",
        timeout=30,
        protected={},
        languages=None,
        budget=budget,
    ) as batch:
        assert {receipt.rule_id for receipt in batch.applied} == {
            f"rule-{index}" for index in range(4)
        }
        assert {receipt.rule_id for receipt in batch.refused} == {
            f"rule-{index}" for index in range(4, 8)
        }
        assert all(receipt.check is additions.AdditionCheck.BUDGET for receipt in batch.refused)
        assert len(runner.calls) == 4
        assert all(path.is_file() for path in batch.configs)


def test_optional_native_deadline_caps_process_timeout_and_stops_bisection(tmp_path: Path) -> None:
    source = write_rule(tmp_path / "source", "rule-7").parent
    write_rule(source, "valid-rule", name="valid")

    class AdvancingClock:
        at = datetime(2026, 1, 1, tzinfo=UTC)

        def now(self) -> datetime:
            return self.at

    clock = AdvancingClock()

    class SlowNative(SelectiveNativeRunner):
        def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
            assert kwargs["timeout_seconds"] == 2
            result = super().run(argv, **kwargs)
            clock.at += timedelta(seconds=2)
            return result

    runner = SlowNative()
    budget = NativeBudget(clock, seconds=2)
    with additions.vet_rules(
        "optional",
        [source],
        runner,
        load=yaml_documents,
        binary="opengrep",
        timeout=30,
        protected={},
        languages=None,
        budget=budget,
    ) as batch:
        assert not batch.applied
        assert len(batch.refused) == 2
        assert all(receipt.check is additions.AdditionCheck.BUDGET for receipt in batch.refused)
        assert len(runner.calls) == 1


def test_rule_fixture_fanout_is_bounded_before_any_native_run(tmp_path: Path) -> None:
    config = write_rule(tmp_path / "source")
    document = yaml_documents(config.read_text())[0]
    document["rules"].append({**document["rules"][0], "id": "second-rule"})
    config.write_text(json.dumps(document))
    fixture = config.with_suffix(".py")
    original = fixture.read_text() + "# " + "x" * 10_000 + "\n"
    fixture.write_text(original)
    runner = NativeRunner()
    limits = replace(SourceLimits(), staged_bytes=12_000)

    with additions.vet_rules(
        "optional",
        [config.parent],
        runner,
        load=yaml_documents,
        binary="opengrep",
        timeout=30,
        protected={},
        languages=None,
        budget=NativeBudget(FixedClock(datetime(2026, 1, 1, tzinfo=UTC))),
        limits=limits,
    ) as batch:
        assert not batch.applied
        assert not batch.configs
        assert len(batch.refused) == 1
        assert batch.refused[0].check is additions.AdditionCheck.SOURCE
        assert "staged_bytes budget" in batch.refused[0].reason
        assert not runner.calls
        assert fixture.read_text() == original


def test_input_growth_is_reaccounted_before_the_file_is_read(tmp_path: Path) -> None:
    source = tmp_path / "fixture.py"
    source.write_bytes(b"first\n")
    budget = quality.SourceBudget(replace(SourceLimits(), bytes=32))
    budget.file(source, source.stat().st_size)
    source.write_bytes(b"x" * 64)

    with pytest.raises(SourceBudgetError, match="bytes budget"):
        quality.read_rule_text(source, tmp_path, budget=budget)


def test_capture_directory_depth_has_a_typed_bound(tmp_path: Path) -> None:
    source = tmp_path / "source"
    write_rule(source / "nested" / "deeper")
    destination = tmp_path / "accepted"

    with (
        pytest.raises(SourceBudgetError, match="depth budget"),
        additions.capture_rules([source], destination, limits=replace(SourceLimits(), depth=1)),
    ):
        pytest.fail("deep directory inputs cannot overflow recursive capture")

    assert not destination.exists()
    assert not list(tmp_path.glob(".opengrep-intake-*"))


@pytest.mark.parametrize(("ordinary_count", "fixture_count"), [(129, 2), (1, 130)])
def test_large_mixed_packs_plan_single_target_native_work(
    tmp_path: Path, ordinary_count: int, fixture_count: int
) -> None:
    source = tmp_path / "source"
    for index in range(ordinary_count):
        write_rule(source, f"ordinary-{index}", name=f"ordinary-{index}")
    directory = write_rule(source, "directory-rule", name="directory")
    original = directory.with_suffix(".py").read_text()
    directory.with_suffix(".py").unlink()
    cases = directory.with_suffix("") / "nested"
    cases.mkdir(parents=True)
    for index in range(fixture_count):
        (cases / f"case-{index}.py").write_text(original)

    class DirectoryRunner(NativeRunner):
        def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
            if "--config" not in argv:
                if argv[1] == "test":
                    assert len(argv) == 5
                return super().run(argv, **kwargs)
            assert len(argv) == 7
            self.calls.append(tuple(argv))
            config, fixture = Path(argv[-2]), Path(argv[-1])
            rule_id = yaml_documents(config.read_text())[0]["rules"][0]["id"]
            fire, _ = quality.example_lines(rule_id, fixture.read_text())
            check = {
                "passed": True,
                "errors": [],
                "matches": {
                    str(fixture): {
                        "expected_lines": sorted(fire),
                        "reported_lines": sorted(fire),
                    }
                },
            }
            data = {
                "results": {str(config): {"checks": {rule_id: check}}},
                "config_missing_tests": [],
                "config_missing_fixtests": [],
                "config_with_errors": [],
                "fixtest_results": {},
            }
            return ProcessResult(tuple(argv), 0, json.dumps(data).encode(), b"", 0.01)

    budget = NativeBudget(FixedClock(datetime(2026, 1, 1, tzinfo=UTC)))
    for _ in range(2):
        runner = DirectoryRunner()
        with additions.vet_rules(
            "optional",
            [source],
            runner,
            load=yaml_documents,
            binary="opengrep",
            timeout=30,
            protected={},
            languages=None,
            budget=budget,
        ) as batch:
            assert not batch.refused
            assert len(batch.applied) == ordinary_count + 1
            assert len(batch.configs) == ordinary_count + 1
            assert all(config.is_file() for config in batch.configs)
            assert len(runner.calls) == 2 + fixture_count
            assert sum(call[1] == "test" and "--config" not in call for call in runner.calls) == 1
            assert sum("--config" in call for call in runner.calls) == fixture_count


@pytest.mark.parametrize(
    ("failure", "expected_detail"),
    [
        ("offline-scan-exit", "offline strict scan exited 7"),
        ("offline-scan-errors", "offline strict scan reported errors"),
        ("offline-scan-skipped", "offline strict scan skipped rules"),
        ("offline-scan-invalid-json", "offline strict scan returned invalid output"),
        ("offline-scan-bad-schema", "offline strict scan returned invalid output"),
        ("offline-scan-no-results", "offline strict scan returned invalid output"),
    ],
)
def test_offline_validation_fails_closed_without_scanning_or_leaking(
    tmp_path: Path, failure: str, expected_detail: str
) -> None:
    config = write_rule(tmp_path / "pack")
    target = tmp_path / "checkout"
    target.mkdir()
    (target / "app.py").write_text("dangerous(value)\n")
    runner = NativeRunner(failure)
    with pytest.raises(RuleQualityError) as caught:
        execute_scan(
            target,
            [],
            pack=config.parent,
            runner=runner,
            checkouts=NoCheckouts(),
            load=yaml_documents,
            clock=FIXED_CLOCK,
            offline=True,
        )
    assert not runner.scanned
    assert all(call[1] != "validate" for call in runner.calls)
    assert expected_detail in caught.value.report.checks[0].detail
    assert "exited 0" not in caught.value.report.checks[0].detail
    assert "PRIVATE_NATIVE_SENTINEL" not in str(caught.value)
    assert "PRIVATE_NATIVE_SENTINEL" not in caught.value.report.model_dump_json()


def test_offline_validation_threads_through_scan_additions_intake_and_sweep(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline = write_rule(tmp_path / "pack", "baseline-rule")
    extra = write_rule(tmp_path / "extra", "extra-rule")
    target = tmp_path / "checkout"
    target.mkdir()
    (target / "app.py").write_text("dangerous(value)\n")

    scan_runner = NativeRunner()
    report = execute_scan(
        target,
        [],
        pack=baseline.parent,
        runner=scan_runner,
        checkouts=NoCheckouts(),
        load=yaml_documents,
        additive=(str(extra),),
        clock=FIXED_CLOCK,
        offline=True,
    )
    assert report["outcome"] == "succeeded"
    assert all(call[1] != "validate" for call in scan_runner.calls)
    offline_scans = [call for call in scan_runner.calls if call[1] == "scan" and "--strict" in call]
    assert len(offline_scans) == 2
    for call in offline_scans:
        assert call[:7] == (
            "opengrep",
            "scan",
            "--strict",
            "--no-git-ignore",
            "--json",
            "--quiet",
            "--config",
        )
        assert call[-2] == "--"
        assert Path(call[-1]).name == "empty"
    assert report["quality_checks"][0]["detail"] == (
        "offline validation (strict scan of an empty directory + local rule lints)"
    )
    intake_runner = NativeRunner()
    intake = intake_rules(
        [str(extra)],
        tmp_path / "accepted",
        pack=baseline.parent,
        supplements=(),
        runner=intake_runner,
        clock=FIXED_CLOCK,
        checkouts=NoCheckouts(),
        load=yaml_documents,
        timeout=30,
        binary="opengrep",
        offline=True,
    )
    assert intake["admitted"] is True
    assert all(call[1] != "validate" for call in intake_runner.calls)
    assert sum(call[1] == "scan" and "--strict" in call for call in intake_runner.calls) == 1
    assert intake["quality_checks"][0]["detail"] == quality.OFFLINE_VALIDATE_DETAIL
    sweep_runner = NativeRunner()
    monkeypatch.setattr(sweep_provider, "ProcessRunner", lambda *a, **kw: sweep_runner)
    sweeper = sweep_provider.OpengrepRuleSweep(
        baseline.parent, (), NoCheckouts(), load=yaml_documents, offline=True
    )
    swept = sweeper.scan(
        SweepRepo(slug="demo", url=f"dir:{target}"),
        RuleFile(path=baseline, ids=("baseline-rule",), unauthored=False),
        "opengrep",
        30,
    )
    assert swept.error is None
    assert all(call[1] != "validate" for call in sweep_runner.calls)
    assert sum(call[1] == "scan" and "--strict" in call for call in sweep_runner.calls) == 1
    assert swept.quality_checks[0].detail == quality.OFFLINE_VALIDATE_DETAIL
    empty_dir = tmp_path / "empty-pack"
    empty_dir.mkdir()
    empty_runner = NativeRunner()
    with checked_rules([empty_dir], empty_runner, load=yaml_documents, offline=True) as checked:
        assert not checked.report.passed
        assert "no authored rules found" in checked.report.checks[0].detail
    assert empty_runner.calls == []


@pytest.mark.skipif(not shutil.which("opengrep"), reason="real Opengrep integration")
def test_real_offline_validation_handles_directory_fixture_yaml_and_bad_patterns(
    tmp_path: Path,
) -> None:
    rule_dir = tmp_path / "pack"
    rule_dir.mkdir()
    rule = rule_dir / "policy.yaml"
    rule.write_text(
        "rules:\n"
        "  - id: yaml-policy\n"
        "    languages: [yaml]\n"
        "    severity: WARNING\n"
        "    message: privileged\n"
        '    pattern: "privileged: true"\n',
        encoding="utf-8",
    )
    fixtures = rule_dir / "policy"
    fixtures.mkdir()
    (fixtures / "k8s.yaml").write_text(
        "# ruleid: yaml-policy\nprivileged: true\n# ok: yaml-policy\nprivileged: false\n",
        encoding="utf-8",
    )
    with checked_rules(
        [rule], ProcessRunner(["opengrep"]), load=yaml_documents, offline=True
    ) as checked:
        assert checked.report.passed
        assert checked.report.checks[0].detail == quality.OFFLINE_VALIDATE_DETAIL

    sentinel = "PRIVATE_NATIVE_SENTINEL"
    bad = write_rule(tmp_path / "bad")
    bad.write_text(bad.read_text().replace("dangerous($X)", f"{sentinel}("))
    with checked_rules(
        [bad], ProcessRunner(["opengrep"]), load=yaml_documents, offline=True
    ) as checked:
        assert not checked.report.passed
        assert sentinel not in checked.report.model_dump_json()


def test_offline_validation_batches_ordinary_dir_and_chunks_directory_fixtures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack = tmp_path / "pack"
    for i in range(4):
        write_rule(pack, f"ordinary-{i}", name=f"ordinary-{i}")
    for i in range(3):
        rule = write_rule(pack, f"dir-{i}", name=f"dir-{i}")
        rule.with_suffix(".py").unlink()
        fixture_dir = rule.with_suffix("")
        fixture_dir.mkdir()
        (fixture_dir / "sample.py").write_text(
            f"# ruleid: dir-{i}\ndangerous(value)\n# ok: dir-{i}\nsafe(value)\n"
        )
    monkeypatch.setattr(quality, "_VALIDATE_CONFIG_CHUNK", 2)

    class BatchRunner(NativeRunner):
        def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
            if argv[1] == "test" and "--config" in argv:
                config = Path(argv[argv.index("--config") + 1])
                fixture = Path(argv[-1])
                rule_id = config.parent.name.removesuffix(".yaml.rules")
                data = {
                    "results": {
                        str(config): {
                            "checks": {
                                rule_id: {
                                    "passed": True,
                                    "errors": [],
                                    "matches": {
                                        str(fixture): {
                                            "expected_lines": [2],
                                            "reported_lines": [2],
                                        }
                                    },
                                }
                            }
                        }
                    },
                    "config_missing_tests": [],
                    "config_missing_fixtests": [],
                    "config_with_errors": [],
                    "fixtest_results": {},
                }
                return ProcessResult(tuple(argv), 0, json.dumps(data).encode(), b"", 0.01)
            return super().run(argv, **kwargs)

    runner = BatchRunner()
    budget = NativeBudget(FIXED_CLOCK)
    with checked_rules([pack], runner, load=yaml_documents, budget=budget, offline=True) as checked:
        assert checked.report.passed
        assert checked.report.checks[0].detail == quality.OFFLINE_VALIDATE_DETAIL
    offline_scans = [call for call in runner.calls if call[1] == "scan" and "--strict" in call]
    # 1 ordinary dir + 3 directory-fixture configs = 4 targets → 2 chunks of 2
    assert len(offline_scans) == 2
    first_configs = [
        offline_scans[0][i + 1] for i, arg in enumerate(offline_scans[0]) if arg == "--config"
    ]
    assert any(Path(c).name == "ordinary" for c in first_configs)
    assert all(sum(1 for arg in call if arg == "--config") <= 2 for call in offline_scans)


@pytest.mark.parametrize(
    ("rule_body", "expected_issue"),
    [
        (
            {
                "id": "empty-msg-rule",
                "languages": ["python"],
                "severity": "ERROR",
                "message": "   ",
                "metadata": {"cwe": ["CWE-78"]},
                "pattern": "dangerous($X)",
            },
            "empty message",
        ),
        (
            {
                "id": "dup-either-rule",
                "languages": ["python"],
                "severity": "ERROR",
                "message": "Unsafe call",
                "metadata": {"cwe": ["CWE-78"]},
                "pattern-either": [{"pattern": "dangerous($X)"}, {"pattern": "dangerous($X)"}],
            },
            "duplicate pattern clauses",
        ),
        (
            {
                "id": "dup-patterns-rule",
                "languages": ["python"],
                "severity": "ERROR",
                "message": "Unsafe call",
                "metadata": {"cwe": ["CWE-78"]},
                "patterns": [{"pattern": "dangerous($X)"}, {"pattern": "dangerous($X)"}],
            },
            "duplicate pattern clauses",
        ),
        (
            {
                "id": "contradictory-rule",
                "languages": ["python"],
                "severity": "ERROR",
                "message": "Unsafe call",
                "metadata": {"cwe": ["CWE-78"]},
                "patterns": [{"pattern": "dangerous($X)"}, {"pattern-not": "dangerous($X)"}],
            },
            "contradictory pattern clauses",
        ),
        (
            {
                "id": "nested-dup-rule",
                "languages": ["python"],
                "severity": "ERROR",
                "message": "Unsafe call",
                "metadata": {"cwe": ["CWE-78"]},
                "patterns": [
                    {
                        "pattern-either": [
                            {"pattern": "PRIVATE_NATIVE_SENTINEL($X)"},
                            {"pattern": "PRIVATE_NATIVE_SENTINEL($X)"},
                        ]
                    }
                ],
            },
            "duplicate pattern clauses",
        ),
    ],
)
def test_offline_validation_rejects_local_rule_lint_violations(
    tmp_path: Path, rule_body: dict[str, Any], expected_issue: str
) -> None:
    baseline = write_rule(tmp_path / "baseline", "baseline-rule")
    source = tmp_path / "proposed"
    source.mkdir()
    rule_path = source / "linted.yaml"
    rule_path.write_text(yaml.safe_dump({"rules": [rule_body]}, sort_keys=False), encoding="utf-8")
    rule_id = rule_body["id"]
    rule_path.with_suffix(".py").write_text(
        f"# ruleid: {rule_id}\ndangerous(value)\n# ok: {rule_id}\nsafe(value)\n",
        encoding="utf-8",
    )

    direct_runner = NativeRunner()
    with checked_rules([rule_path], direct_runner, load=yaml_documents, offline=True) as checked:
        assert not checked.report.passed
        assert expected_issue in checked.report.checks[0].detail
        assert "PRIVATE_NATIVE_SENTINEL" not in checked.report.model_dump_json()
    assert direct_runner.calls == []

    intake_runner = NativeRunner()
    report = intake_rules(
        [str(rule_path)],
        tmp_path / "accepted",
        pack=baseline.parent,
        supplements=(),
        runner=intake_runner,
        clock=FIXED_CLOCK,
        checkouts=NoCheckouts(),
        load=yaml_documents,
        timeout=30,
        binary="opengrep",
        offline=True,
    )
    assert report["admitted"] is False
    assert "PRIVATE_NATIVE_SENTINEL" not in json.dumps(report)
    assert not any(call[1] == "test" for call in intake_runner.calls)
    if report["quality_checks"]:
        assert expected_issue in report["quality_checks"][0]["detail"]


@pytest.mark.skipif(not shutil.which("opengrep"), reason="real Opengrep integration")
def test_real_offline_validation_rejects_syntactically_valid_rule_with_duplicate_pattern(
    tmp_path: Path,
) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    rule = source / "dup.yaml"
    rule.write_text(
        "rules:\n"
        "  - id: dup-pattern-rule\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        "    message: Unsafe call\n"
        "    pattern-either:\n"
        "      - pattern: dangerous($X)\n"
        "      - pattern: dangerous($X)\n",
        encoding="utf-8",
    )
    rule.with_suffix(".py").write_text(
        "# ruleid: dup-pattern-rule\ndangerous(value)\n# ok: dup-pattern-rule\nsafe(value)\n",
        encoding="utf-8",
    )
    with checked_rules(
        [rule], ProcessRunner(["opengrep"]), load=yaml_documents, offline=True
    ) as checked:
        assert not checked.report.passed
        assert "duplicate pattern clauses" in checked.report.checks[0].detail
        assert not checked.report.checks[1].passed


def test_offline_validation_rejects_cyclic_yaml_alias_without_hanging(tmp_path: Path) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    rule = source / "cyclic.yaml"
    rule.write_text(
        "rules:\n"
        "  - id: cyclic-rule\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        "    message: Unsafe call\n"
        "    metadata: &loop\n"
        "      - *loop\n"
        "    pattern: dangerous($X)\n",
        encoding="utf-8",
    )
    rule.with_suffix(".py").write_text(
        "# ruleid: cyclic-rule\ndangerous(value)\n# ok: cyclic-rule\nsafe(value)\n",
        encoding="utf-8",
    )
    runner = NativeRunner()
    with checked_rules([rule], runner, load=yaml_documents, offline=True) as checked:
        assert not checked.report.passed
        assert "cyclic rule structure" in checked.report.checks[0].detail
        assert not checked.report.checks[1].passed
    assert runner.calls == []


def test_offline_validation_preserves_regex_whitespace_and_ignores_metadata_patterns(
    tmp_path: Path,
) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    regex_rule = source / "regex.yaml"
    regex_rule.write_text(
        "rules:\n"
        "  - id: regex-space-rule\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        "    message: Match exact token\n"
        "    patterns:\n"
        '      - pattern-regex: "^foo"\n'
        '      - pattern-not-regex: " ^foo"\n',
        encoding="utf-8",
    )
    regex_rule.with_suffix(".py").write_text(
        "# ruleid: regex-space-rule\nfoo = 1\n# ok: regex-space-rule\nbar = 1\n",
        encoding="utf-8",
    )

    meta_rule = source / "meta.yaml"
    meta_rule.write_text(
        "rules:\n"
        "  - id: meta-patterns-rule\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        "    message: Unsafe call\n"
        "    metadata:\n"
        "      patterns:\n"
        "        - pattern: foo($X)\n"
        "        - pattern-not: foo($X)\n"
        "        - pattern: foo($X)\n"
        "    pattern: dangerous($X)\n",
        encoding="utf-8",
    )
    meta_rule.with_suffix(".py").write_text(
        "# ruleid: meta-patterns-rule\ndangerous(value)\n# ok: meta-patterns-rule\nsafe(value)\n",
        encoding="utf-8",
    )

    runner = NativeRunner()
    with checked_rules(
        [regex_rule, meta_rule], runner, load=yaml_documents, offline=True
    ) as checked:
        assert checked.report.passed
        assert checked.report.checks[0].detail == quality.OFFLINE_VALIDATE_DETAIL


@pytest.mark.skipif(not shutil.which("opengrep"), reason="real Opengrep integration")
def test_real_offline_validation_accepts_regex_space_and_metadata_patterns(
    tmp_path: Path,
) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    regex_rule = source / "regex.yaml"
    regex_rule.write_text(
        "rules:\n"
        "  - id: regex-space-rule\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        "    message: Match token without leading space\n"
        "    patterns:\n"
        '      - pattern-regex: "^foo"\n'
        '      - pattern-not-regex: " ^foo"\n',
        encoding="utf-8",
    )
    regex_rule.with_suffix(".py").write_text(
        "# ruleid: regex-space-rule\nfoo = 1\n# ok: regex-space-rule\nbar = 1\n",
        encoding="utf-8",
    )

    meta_rule = source / "meta.yaml"
    meta_rule.write_text(
        "rules:\n"
        "  - id: meta-patterns-rule\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        "    message: Unsafe call\n"
        "    metadata:\n"
        "      patterns:\n"
        "        - pattern: foo($X)\n"
        "        - pattern-not: foo($X)\n"
        "    pattern: dangerous($X)\n",
        encoding="utf-8",
    )
    meta_rule.with_suffix(".py").write_text(
        "# ruleid: meta-patterns-rule\ndangerous(value)\n# ok: meta-patterns-rule\nsafe(value)\n",
        encoding="utf-8",
    )

    with checked_rules(
        [regex_rule, meta_rule], ProcessRunner(["opengrep"]), load=yaml_documents, offline=True
    ) as checked:
        assert checked.report.passed
        assert checked.report.checks[0].detail == quality.OFFLINE_VALIDATE_DETAIL


def _lint_rule_yaml(rule_id: str, clauses: str = "      - pattern: dangerous($X)\n") -> str:
    return (
        f"  - id: {rule_id}\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        "    message: Unsafe call\n"
        "    patterns:\n" + clauses
    )


def test_offline_lint_work_is_bounded_across_rules_sharing_aliased_lists(tmp_path: Path) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    shared = "".join(f"      - pattern: dangerous{i}($X)\n" for i in range(50))
    parents = "      - patterns: *shared\n" * 20
    rules = [
        "  - id: rule-0\n    languages: [python]\n    severity: ERROR\n"
        "    message: Unsafe call\n    metadata:\n      shared: &shared\n"
        + shared.replace("      - ", "        - ")
        + "    patterns:\n"
        + parents
    ]
    rules += [_lint_rule_yaml(f"rule-{i}", parents) for i in range(1, 40)]
    rule = source / "shared.yaml"
    rule.write_text("rules:\n" + "".join(rules), encoding="utf-8")
    runner = NativeRunner()
    limits = replace(SourceLimits(), lint_nodes=2_000)
    with (
        pytest.raises(SourceBudgetError, match="lint_nodes budget"),
        checked_rules([rule], runner, load=yaml_documents, limits=limits, offline=True),
    ):
        pytest.fail("an over-budget lint must refuse the snapshot")
    assert runner.calls == []
    with checked_rules(
        [rule], NativeRunner(), load=yaml_documents, limits=SourceLimits(), offline=True
    ) as checked:
        assert checked.report.checks[0].passed


def test_offline_lint_reads_a_shared_clause_list_once_per_rule(tmp_path: Path) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    duplicate = "        - pattern: dangerous($X)\n" * 2 + "".join(
        f"        - pattern: other{i}($X)\n" for i in range(98)
    )
    parents = "      - patterns: *dup\n" * 200
    rule = source / "dup.yaml"
    rule.write_text(
        "rules:\n  - id: dup-rule\n    languages: [python]\n    severity: ERROR\n"
        "    message: Unsafe call\n    metadata:\n      dup: &dup\n"
        + duplicate
        + "    patterns:\n"
        + parents,
        encoding="utf-8",
    )
    runner = NativeRunner()
    # Re-reading the 100-clause list under each of 200 parents would charge 20,000 more.
    limits = replace(SourceLimits(), lint_nodes=5_000)
    with checked_rules([rule], runner, load=yaml_documents, limits=limits, offline=True) as checked:
        detail = checked.report.checks[0].detail
    assert detail.count("dup-rule contains duplicate pattern clauses") == 1
    assert runner.calls == []


def test_offline_lint_refuses_a_repeatedly_aliased_rule_within_budget(tmp_path: Path) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    clauses = "".join(f"      - pattern: dangerous{i}($X)\n" for i in range(100))
    rule = source / "aliased.yaml"
    rule.write_text(
        "rules:\n  - &rule\n    "
        + _lint_rule_yaml("aliased-rule", clauses)[4:]
        + "".join("  - *rule\n" for _ in range(500)),
        encoding="utf-8",
    )
    runner = NativeRunner()
    limits = replace(SourceLimits(), lint_nodes=10_000)
    with (
        pytest.raises(SourceBudgetError, match="lint_nodes budget"),
        checked_rules([rule], runner, load=yaml_documents, limits=limits, offline=True),
    ):
        pytest.fail("repeated aliases must exhaust the pack-wide lint budget")
    assert runner.calls == []


def test_offline_validation_names_a_rule_with_an_empty_fixture_folder(tmp_path: Path) -> None:
    pack = tmp_path / "pack"
    write_rule(pack, "ordinary-rule", name="ordinary")
    empty = write_rule(pack, "empty-dir-rule", name="empty")
    empty.with_suffix(".py").unlink()
    empty.with_suffix("").mkdir()
    runner = NativeRunner()
    with checked_rules([pack], runner, load=yaml_documents, offline=True) as checked:
        staged = next(c for c in checked.configs if c.parent.name == "empty.yaml.rules")
        assert checked.report.checks[0].passed
        assert not checked.report.checks[1].passed
        ordinary = staged.parents[3] / "ordinary"
    offline_scans = [call for call in runner.calls if call[1] == "scan" and "--strict" in call]
    configs = [
        call[i + 1] for call in offline_scans for i, arg in enumerate(call) if arg == "--config"
    ]
    assert sorted(configs) == sorted([str(ordinary), str(staged)])


@pytest.mark.parametrize(("count", "length"), [(256, 1018), (600, 200), (3, 40)])
def test_offline_validate_batches_bound_argv_bytes_and_keep_every_config(
    tmp_path: Path, count: int, length: int
) -> None:
    configs = []
    for i in range(count):
        config = Path("/", f"{i:04d}-".ljust(length, "x"), "rule.yaml")
        configs.append(config)
    real_is_dir = Path.is_dir
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Path, "is_dir", lambda p: p.name == "rule" or real_is_dir(p))
        batches = quality._offline_validate_batches(tmp_path, configs)
    flat = [target for batch in batches for target in batch]
    assert flat == [str(c) for c in configs]
    for batch in batches:
        assert len(batch) <= quality._VALIDATE_CONFIG_CHUNK
        argv_bytes = sum(len(os.fsencode(t)) + len("--config") + 2 for t in batch)
        assert argv_bytes <= quality._VALIDATE_ARGV_BYTES - quality._VALIDATE_ARGV_RESERVE


@pytest.mark.parametrize("offline", [True, False])
def test_rule_ids_cannot_forge_diagnostic_lines(tmp_path: Path, offline: bool) -> None:
    config = write_rule(tmp_path / "pack")
    forged = "x\nvalidate: passed\x1b[2J" + "y" * 500
    document = yaml.safe_load(config.read_text())
    document["rules"][0]["message"] = " "
    document["rules"].append(dict(document["rules"][0]))
    for rule in document["rules"]:
        rule["id"] = forged
    config.write_text(yaml.safe_dump(document, sort_keys=False))
    target = tmp_path / "checkout"
    target.mkdir()
    with pytest.raises(RuleQualityError) as caught:
        execute_scan(
            target,
            [],
            pack=config.parent,
            runner=NativeRunner(),
            checkouts=NoCheckouts(),
            load=yaml_documents,
            clock=FIXED_CLOCK,
            offline=offline,
        )
    message = str(caught.value)
    assert "\n" not in message
    assert "\x1b" not in message
    assert "x\\u000avalidate: passed\\u001b[2J" in message
    assert "y" * 200 not in message
    if offline:
        assert "has an empty message" in message


def test_rule_label_escapes_only_the_bounded_head_of_a_long_id() -> None:
    class Tail(str):
        def __iter__(self) -> Any:
            pytest.fail("the label must not walk the whole id")

    assert quality._rule_label(Tail("a\x1b" + "\u4e00" * 1_000_000)) == (
        "a\\u001b" + "\u4e00" * (quality._RULE_LABEL_CHARS - 2) + "..."
    )
    assert quality._rule_label("short\nid") == "short\\u000aid"


def test_offline_budget_plans_batches_on_the_real_staging_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack = tmp_path / "pack"
    write_rule(pack, "ordinary-rule", name="ordinary")
    rule = write_rule(pack, "dir-rule", name="dir")
    rule.with_suffix(".py").unlink()
    rule.with_suffix("").mkdir()
    (rule.with_suffix("") / "sample.py").write_text(
        "# ruleid: dir-rule\ndangerous(value)\n# ok: dir-rule\nsafe(value)\n"
    )
    base = (tmp_path / "t").resolve()
    base.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(base))
    root_length = len(str(base)) + len("/opengrep-quality-") + 8
    ordinary_cost = root_length + len("/ordinary") + len("--config") + 2
    staged = "/directory-fixtures/source-0/dir.yaml.rules/rule.yaml"
    dir_cost = root_length + len(staged) + len("--config") + 2
    # Room for both targets only when ordinary/ is counted without its staging root.
    monkeypatch.setattr(
        quality,
        "_VALIDATE_ARGV_BYTES",
        quality._VALIDATE_ARGV_RESERVE + ordinary_cost + dir_cost - 1,
    )

    class DirRunner(NativeRunner):
        def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
            if argv[1] == "test" and "--config" in argv:
                fixture = str(Path(argv[-1]))
                match = {fixture: {"expected_lines": [2], "reported_lines": [2]}}
                check = {"passed": True, "errors": [], "matches": match}
                data = {
                    "results": {argv[argv.index("--config") + 1]: {"checks": {"dir-rule": check}}},
                    "config_missing_tests": [],
                    "config_missing_fixtests": [],
                    "config_with_errors": [],
                    "fixtest_results": {},
                }
                return ProcessResult(tuple(argv), 0, json.dumps(data).encode(), b"", 0.01)
            return super().run(argv, **kwargs)

    runner = DirRunner()
    budget = NativeBudget(FIXED_CLOCK)
    with checked_rules([pack], runner, load=yaml_documents, budget=budget, offline=True) as checked:
        assert checked.report.passed, checked.report.checks
    assert sum(call[1] == "scan" and "--strict" in call for call in runner.calls) == 2
    assert budget.calls == 0


def test_offline_scan_commands_fit_the_argv_cap_as_the_runner_sees_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack = tmp_path / "pack"
    for i in range(120):
        rule = write_rule(pack, f"dir-{i}", name=f"d{i:03d}")
        rule.with_suffix(".py").unlink()
        rule.with_suffix("").mkdir()
    long_base = tmp_path / ("t" * 200)
    long_base.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(long_base))
    cap = quality._VALIDATE_ARGV_RESERVE + 2_000
    monkeypatch.setattr(quality, "_VALIDATE_ARGV_BYTES", cap)
    runner = NativeRunner()
    with checked_rules([pack], runner, load=yaml_documents, offline=True) as checked:
        assert checked.report.checks[0].passed
    scans = [call for call in runner.calls if call[1] == "scan" and "--strict" in call]
    assert len(scans) > 1
    assert sum(call.count("--config") for call in scans) == 120
    for call in scans:
        assert sum(len(os.fsencode(arg)) + 1 for arg in call) <= cap


def test_a_staged_path_beyond_the_argv_budget_is_a_typed_refusal(tmp_path: Path) -> None:
    config = Path("/", "x" * (quality._VALIDATE_ARGV_BYTES), "rule.yaml")
    real_is_dir = Path.is_dir
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Path, "is_dir", lambda p: p.name == "rule" or real_is_dir(p))
        with pytest.raises(SourceBudgetError, match="argument budget"):
            quality._offline_validate_batches(tmp_path, [config])


def test_offline_lint_text_is_charged_for_scalars_shared_across_rules(tmp_path: Path) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    long = "dangerous(" + "x" * 10_000 + ")"
    rules = "".join(
        f"  - id: shared-{i}\n    languages: [python]\n    severity: ERROR\n"
        "    message: Unsafe call\n    patterns:\n"
        + ("      - pattern: &long " + long + "\n" if i == 0 else "      - pattern: *long\n")
        for i in range(40)
    )
    rule = source / "shared.yaml"
    rule.write_text("rules:\n" + rules, encoding="utf-8")
    runner = NativeRunner()
    limits = replace(SourceLimits(), lint_text=100_000)
    with (
        pytest.raises(SourceBudgetError, match="lint_text budget"),
        checked_rules([rule], runner, load=yaml_documents, limits=limits, offline=True),
    ):
        pytest.fail("a shared scalar must be charged each time it is normalized")
    assert runner.calls == []


def test_offline_lint_text_is_charged_for_a_shared_top_level_pattern(tmp_path: Path) -> None:
    source = tmp_path / "pack"
    source.mkdir()
    long = "dangerous(" + "x" * 10_000 + ")"
    rules = "".join(
        f"  - id: top-{i}\n    languages: [python]\n    severity: ERROR\n"
        "    message: Unsafe call\n"
        + ("    pattern: &long " + long + "\n" if i == 0 else "    pattern: *long\n")
        for i in range(40)
    )
    rule = source / "top.yaml"
    rule.write_text("rules:\n" + rules, encoding="utf-8")
    limits = replace(SourceLimits(), lint_text=100_000)
    single = tmp_path / "single" / "top.yaml"
    single.parent.mkdir()
    single.write_text("rules:\n" + rules.split("  - id: top-1\n")[0], encoding="utf-8")
    with checked_rules(
        [single], NativeRunner(), load=yaml_documents, limits=limits, offline=True
    ) as checked:
        assert checked.report.checks[0].passed
    runner = NativeRunner()
    with (
        pytest.raises(SourceBudgetError, match="lint_text budget"),
        checked_rules([rule], runner, load=yaml_documents, limits=limits, offline=True),
    ):
        pytest.fail("a shared top-level pattern must be charged each time it is checked")
    assert runner.calls == []


@pytest.mark.parametrize("offline", [True, False])
def test_the_skeleton_check_never_renders_a_non_string_pattern(
    tmp_path: Path, offline: bool
) -> None:
    class Unrenderable(list[Any]):
        def __repr__(self) -> str:
            pytest.fail("a structured pattern must not be rendered to text")

        __str__ = __repr__

    def load(text: str) -> list[Any]:
        documents = yaml_documents(text)
        documents[0]["rules"][0]["pattern"] = Unrenderable(["dangerous($X)"])
        return documents

    config = write_rule(tmp_path / "pack")
    with checked_rules([config], NativeRunner(), load=load, offline=offline) as checked:
        assert "unauthored skeleton" not in checked.report.checks[0].detail
    skeleton = write_rule(tmp_path / "skeleton")
    skeleton.write_text(skeleton.read_text().replace("dangerous($X)", "'  TODO: author'"))
    with checked_rules([skeleton], NativeRunner(), load=yaml_documents, offline=offline) as checked:
        assert "example-rule is an unauthored skeleton" in checked.report.checks[0].detail


class _NeverRuns:
    def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
        raise AssertionError("opengrep must not start without its temp dir")


class _Records:
    def __init__(self) -> None:
        self.env: dict[str, str] = {}

    def run(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
        self.env = kwargs["env"]
        return ProcessResult(tuple(argv), 0, b"", b"", 0.0)


def test_run_opengrep_without_a_temp_dir_is_a_service_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A full or unwritable temp dir fails like a process that could not start, so callers'
    ServiceError handling (scanner failures, optional-rule refusals) still applies."""
    real = tempfile.mkdtemp

    def mkdtemp(
        suffix: str | None = None, prefix: str | None = None, dir: str | None = None
    ) -> str:
        if prefix == "opengrep-run-":
            raise OSError(28, "No space left on device")
        return real(suffix, prefix, dir)

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp)
    with pytest.raises(ServiceError, match="no temp dir"):
        quality.run_opengrep(_NeverRuns(), ["opengrep", "scan"])  # type: ignore[arg-type]


def test_a_temp_dir_that_cannot_be_removed_is_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(shutil, "rmtree", lambda *a, **k: None)
    runner = _Records()
    with caplog.at_level("WARNING", logger=quality.__name__):
        quality.run_opengrep(runner, ["opengrep", "scan"], check=False)  # type: ignore[arg-type]
    left = Path(runner.env["TMPDIR"])
    assert left.parent == tmp_path and left.is_dir()
    assert f"opengrep temp dir could not be removed: {left}" in caplog.text
