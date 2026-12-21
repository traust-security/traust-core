"""Grammar readiness: each shipped tree-sitter grammar loads, or names its coverage gap."""

from __future__ import annotations

from pathlib import Path

import pytest

from traust_core.v1.context import Config, Context
from traust_core.v1.providers import syntax


def test_every_shipped_grammar_loads() -> None:
    readiness = syntax.grammar_readiness()
    assert sorted(readiness) == ["C", "C++", "Go", "JS/TS", "Java", "Ruby", "Rust"]
    assert all(r.ready and r.detail == "" for r in readiness.values())


@pytest.mark.parametrize(
    ("loader", "language", "package"),
    [
        ("js_parsers", "JS/TS", "tree-sitter-javascript"),
        ("java_parser", "Java", "tree-sitter-java"),
        ("rust_parser", "Rust", "tree-sitter-rust"),
        ("ruby_parser", "Ruby", "tree-sitter-ruby"),
        ("go_parser", "Go", "tree-sitter-go"),
        ("c_parser", "C", "tree-sitter-c"),
        ("cpp_parser", "C++", "tree-sitter-cpp"),
    ],
)
def test_a_grammar_that_wont_load_names_its_gap(
    monkeypatch: pytest.MonkeyPatch, loader: str, language: str, package: str
) -> None:
    monkeypatch.setattr(syntax, loader, lambda: None)
    readiness = syntax.grammar_readiness()
    assert not readiness[language].ready
    assert readiness[language].detail == syntax.grammar_missing(language, package)
    assert all(r.ready for name, r in readiness.items() if name != language)


def test_the_code_facts_service_reports_grammar_readiness(tmp_path: Path) -> None:
    readiness = Context(Config(home=tmp_path)).services().code_facts.grammar_readiness()
    assert readiness == syntax.grammar_readiness()


@pytest.mark.parametrize(
    "loader", ["java_parser", "rust_parser", "ruby_parser", "go_parser", "c_parser", "cpp_parser"]
)
def test_every_grammar_yields_the_parser_and_nodes_the_extractor_types_against(
    loader: str,
) -> None:
    parser = getattr(syntax, loader)()
    assert isinstance(parser, syntax.Parser)
    root = parser.parse(b"x")
    assert isinstance(root.root_node, syntax.ParseNode)
    assert all(isinstance(n, syntax.ParseNode) for n in syntax.walk(root.root_node))
