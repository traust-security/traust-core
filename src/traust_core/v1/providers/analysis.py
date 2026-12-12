"""The analysis contracts: the steps (one analysis tier over a checkout), what one returns,
and the registry + runner the analysis dispatches through. Deterministic only — a later,
costlier step (an LLM reading the diff) would declare a higher cost; none exists yet."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from traust_core.v1.models.dependencies import (
    Dependency,
    DependencyEvidenceLevel,
    ImpactEvidence,
    ImpactQuery,
    evidence_rank,
)
from traust_core.v1.models.vocabulary import Ecosystem, ImpactTier
from traust_core.v1.providers.base import Readiness, Result
from traust_core.v1.providers.tools import ToolRequest

# The registered arsenal: every one runs, readiness deciding (Context._impact_analyzers).
IMPACT_ARSENAL = frozenset({"govulncheck", "source-scan"})


class DependencyExtractor(Protocol):
    name: str

    def check(self) -> Readiness: ...

    def extract(self, request: ToolRequest) -> Result[list[Dependency]]: ...


@dataclass(frozen=True)
class AnalysisRequest:
    """What the pipeline analyzes: the advisory's package question, over the commit's
    checkout; the commit's sha is the provenance a step records with its evidence."""

    query: ImpactQuery
    checkout: Path
    commit: str | None = None


@dataclass(frozen=True)
class StepResult:
    """One step's outcome: the evidence fields it observed, the level its observations read
    at, the symbols it hands downstream, and a note where it cannot judge — a step that
    states nothing measures nothing, so a capped or degraded run decides nothing. The note is
    the gap a record carries: the recorded evidence has no slot for a typed gap."""

    evidence: ImpactEvidence
    level: DependencyEvidenceLevel | None
    decided: bool
    symbols: tuple[str, ...] = ()
    note: str | None = None


class Step(Protocol):
    """One analysis tier over a checkout; it fills only the evidence fields it observes."""

    name: str
    tier: ImpactTier
    ecosystems: frozenset[Ecosystem]
    level: DependencyEvidenceLevel  # its ceiling: what it observes grades at most this
    cost: int  # the runner's ordering key; a step that reads files costs less than one that
    # spawns a tool, and a later costly step (an LLM) would run only after these

    def ready(self) -> Readiness: ...

    def run(self, request: AnalysisRequest, symbols: tuple[str, ...]) -> StepResult: ...


@dataclass(frozen=True)
class AnalysisOutcome:
    """What the pipeline concluded for one request: the runnable steps' merged observations,
    each earning a level capped at its step's ceiling, and the tiers that stated something.
    A step that can't run names itself in the notes — the gap the record carries."""

    evidence: ImpactEvidence
    levels: tuple[DependencyEvidenceLevel, ...]
    tiers: tuple[ImpactTier, ...]
    notes: tuple[str, ...]


def analyze(request: AnalysisRequest, steps: Sequence[Step]) -> AnalysisOutcome:
    """Dispatch cheapest first: every step claiming the request's ecosystem in cost order, a
    step that can't run a note naming it (never an empty finding), each observation capped at
    its step's ceiling, and the first step that decides stops the run; its note survives."""
    evidence, notes, levels, tiers = ImpactEvidence(), [], [], []
    carried: tuple[str, ...] = ()
    for step in sorted(steps, key=lambda s: (s.cost, s.name)):
        if request.query.package.ecosystem not in step.ecosystems:
            continue
        ready = step.ready()
        if not ready.ready:
            notes.append(f"{step.name} skipped: {ready.detail}")
            continue
        result = step.run(request, carried)
        carried = result.symbols or carried
        observed = result.evidence.model_dump(exclude_none=True, exclude={"notes"})
        evidence = evidence.model_copy(update=observed)
        # The ladder, not tool order: what a step observed grades at most at its ceiling;
        # notes alone measure nothing, so a capped or empty run contributes no tier.
        if observed:
            tiers.append(step.tier)
        if result.note:
            notes.append(result.note)
        if result.level is not None:
            levels.append(min(result.level, step.level, key=evidence_rank))
        if result.decided:
            break
    return AnalysisOutcome(evidence, tuple(levels), tuple(tiers), tuple(notes))
