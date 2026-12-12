"""The pipeline contract: cheapest first, one claim per ecosystem, a ceiling on each step's
grade, a stop at the first decisive step, and a note naming why something could not run."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    ImpactEvidence,
    ImpactQuery,
)
from traust_core.v1.models.vocabulary import (
    DependencyEvidenceLevel,
    Ecosystem,
    ImpactSymbolUsageScan,
    ImpactTier,
)
from traust_core.v1.providers.analysis import (
    IMPACT_ARSENAL,
    AnalysisRequest,
    StepResult,
    analyze,
)
from traust_core.v1.providers.base import Readiness
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.impact import PIPELINE, pipeline
from traust_core.v1.providers.process import ProcessRunner

AT = datetime(2026, 12, 11, tzinfo=UTC)
GO_QUERY = ImpactQuery(
    advisory=AdvisoryRecord(
        identifier=AdvisoryIdentifier("GHSA-m425-mq94-257g"),
        aliases=(AdvisoryIdentifier("GO-2023-2153"),),
        source="osv/GHSA-m425-mq94-257g",
    ),
    package=AffectedPackage(ecosystem=Ecosystem.GO, name="google.golang.org/grpc"),
)


def request() -> AnalysisRequest:
    return AnalysisRequest(query=GO_QUERY, checkout=Path("/analysis"))


class StepDouble:
    """One recorded step: declares name, cost, claim, ceiling and readiness, returns what it
    was given, and notes its own run in `order` when the test passes a shared one."""

    def __init__(
        self,
        name: str,
        *,
        cost: int = 0,
        ecosystems: frozenset[Ecosystem] = frozenset({Ecosystem.GO}),
        level: DependencyEvidenceLevel = DependencyEvidenceLevel.SYMBOL,
        result: StepResult | None = None,
        ready: bool = True,
        order: list[str] | None = None,
    ) -> None:
        self.name = name
        self.cost = cost
        self.tier = ImpactTier.SOURCE_SCAN
        self.ecosystems = ecosystems
        self.level = level
        self.result = result or StepResult(evidence=ImpactEvidence(), level=None, decided=False)
        self.available = ready
        self.order = order
        self.calls: list[tuple[AnalysisRequest, tuple[str, ...]]] = []

    def ready(self) -> Readiness:
        return Readiness(ready=self.available, detail="" if self.available else "not on PATH")

    def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult:
        self.calls.append((request, symbols))
        if self.order is not None:
            self.order.append(self.name)
        return self.result


def test_steps_run_cheapest_first_whatever_order_they_arrive_in() -> None:
    order: list[str] = []
    expensive = StepDouble("govulncheck", cost=1, order=order)
    cheap = StepDouble("source-scan", cost=0, order=order)
    outcome = analyze(request(), [expensive, cheap])
    assert cheap.calls and expensive.calls
    assert order == ["source-scan", "govulncheck"]
    assert outcome.notes == ()


def test_steps_of_equal_cost_run_in_name_order() -> None:
    order: list[str] = []
    a = StepDouble("beta", order=order)
    b = StepDouble("alpha", order=order)
    analyze(request(), [a, b])
    assert order == ["alpha", "beta"]


def test_a_step_claiming_another_ecosystem_never_runs() -> None:
    maven = StepDouble("source-scan", ecosystems=frozenset({Ecosystem.MAVEN}))
    outcome = analyze(request(), [maven])
    assert maven.calls == []
    assert outcome.notes == () and outcome.levels == () and outcome.tiers == ()


def test_a_not_ready_step_names_itself_and_decides_nothing() -> None:
    missing = StepDouble("govulncheck", ready=False)
    outcome = analyze(request(), [missing])
    assert missing.calls == []
    assert outcome.notes == ("govulncheck skipped: not on PATH",)
    assert outcome.levels == () and outcome.tiers == ()


def test_each_step_grades_at_most_at_its_own_ceiling() -> None:
    capped = StepDouble(
        "source-scan",
        level=DependencyEvidenceLevel.SYMBOL_USAGE,
        result=StepResult(
            evidence=ImpactEvidence(symbol_usage_scan=ImpactSymbolUsageScan.SYMBOLS_USED),
            level=DependencyEvidenceLevel.SYMBOL,
            decided=False,
        ),
    )
    graded = StepDouble(
        "govulncheck",
        cost=1,
        result=StepResult(
            evidence=ImpactEvidence(), level=DependencyEvidenceLevel.SYMBOL, decided=True
        ),
    )
    outcome = analyze(request(), [capped, graded])
    assert outcome.levels == (DependencyEvidenceLevel.SYMBOL_USAGE, DependencyEvidenceLevel.SYMBOL)


def test_a_tier_counts_only_when_its_step_stated_something() -> None:
    silent = StepDouble("alpha", result=StepResult(ImpactEvidence(), None, False))
    stated = StepDouble(
        "beta",
        result=StepResult(
            evidence=ImpactEvidence(symbol_usage_scan=ImpactSymbolUsageScan.SYMBOLS_USED),
            level=DependencyEvidenceLevel.SYMBOL_USAGE,
            decided=False,
        ),
    )
    outcome = analyze(request(), [silent, stated])
    assert outcome.tiers == (ImpactTier.SOURCE_SCAN,)


def test_the_first_decisive_step_stops_the_pipeline() -> None:
    order: list[str] = []
    decisive = StepDouble(
        "source-scan", result=StepResult(ImpactEvidence(), None, True), order=order
    )
    later = StepDouble("govulncheck", cost=1, order=order)
    analyze(request(), [decisive, later])
    assert later.calls == []
    assert order == ["source-scan"]


def test_a_step_that_records_a_note_decides_nothing() -> None:
    degraded = StepDouble(
        "govulncheck", result=StepResult(ImpactEvidence(), None, False, note="capped")
    )
    outcome = analyze(request(), [degraded])
    assert outcome.notes == ("capped",)
    assert outcome.levels == () and outcome.tiers == ()


def test_symbols_one_step_finds_the_next_step_searches() -> None:
    across = StepDouble(
        "reach",
        result=StepResult(
            evidence=ImpactEvidence(), level=None, decided=False, symbols=("grpc.NewServer",)
        ),
    )
    downstream = StepDouble("usage", cost=1)
    analyze(request(), [across, downstream])
    assert downstream.calls[0][1] == ("grpc.NewServer",)


def test_a_later_step_keeps_the_symbols_when_it_finds_none() -> None:
    across = StepDouble(
        "reach",
        result=StepResult(
            evidence=ImpactEvidence(), level=None, decided=False, symbols=("grpc.NewServer",)
        ),
    )
    downstream = StepDouble("usage", cost=1)
    analyze(request(), [across, downstream, downstream])
    assert downstream.calls[1][1] == ("grpc.NewServer",)


def test_the_registry_is_every_step_cheapest_first() -> None:
    steps = pipeline(ProcessRunner(["govulncheck"]), FixedClock(AT))
    assert {step.name for step in steps} == IMPACT_ARSENAL
    assert [step.cost for step in steps] == sorted(step.cost for step in steps)
    assert len(PIPELINE) == len(steps)
