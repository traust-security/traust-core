"""Parity T2 (foundry plan, impact analysis): the dispatch table. Which analysis tools each
ecosystem reaches is code (each analyzer claims its ecosystems); this pins the table so a
change to it is a reviewed change, never a silent one."""

from __future__ import annotations

from pathlib import Path

import pytest

from traust_core.v1.context import Config, Context
from traust_core.v1.models.vocabulary import DependencyEvidenceLevel, Ecosystem

# what each ecosystem's in-range rows can be deepened by; the ceiling is the highest level
TABLE: dict[Ecosystem, tuple[set[str], DependencyEvidenceLevel | None]] = {
    Ecosystem.GO: ({"govulncheck"}, DependencyEvidenceLevel.SYMBOL),
    Ecosystem.NPM: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    Ecosystem.PYPI: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    Ecosystem.MAVEN: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    Ecosystem.CARGO: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    Ecosystem.RUBY: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    Ecosystem.NUGET: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    Ecosystem.RPM: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    Ecosystem.DEB: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    Ecosystem.APK: ({"source-scan"}, DependencyEvidenceLevel.SYMBOL_USAGE),
    # manifest surfaces: no analyzer, the classification ceiling is likely_affected
    Ecosystem.DOCKER: (set(), None),
    Ecosystem.ACTIONS: (set(), None),
    Ecosystem.HELM: (set(), None),
}


@pytest.fixture
def analyzers(tmp_path: Path) -> tuple[object, ...]:
    return Context(Config(home=tmp_path))._impact_analyzers()


def test_the_table_covers_every_ecosystem() -> None:
    assert set(TABLE) == set(Ecosystem)


@pytest.mark.parametrize("ecosystem", list(TABLE), ids=lambda e: e.value)
def test_each_ecosystem_reaches_exactly_its_analyzers(
    analyzers: tuple[object, ...], ecosystem: Ecosystem
) -> None:
    claimed = [a for a in analyzers if ecosystem in a.ecosystems]  # type: ignore[attr-defined]
    names, ceiling = TABLE[ecosystem]
    assert {a.name for a in claimed} == names  # type: ignore[attr-defined]
    levels = [a.level for a in claimed]  # type: ignore[attr-defined]
    assert (max(levels, key=list(DependencyEvidenceLevel).index) if levels else None) == ceiling
