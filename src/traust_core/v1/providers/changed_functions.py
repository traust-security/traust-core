"""The functions a fix commit changes, read through the forge: removed lines mapped onto the file
before the fix, pure additions onto the file after it, each to its innermost enclosing function.
Facts only: candidates for the vulnerable-symbol registry, never a verdict."""

from __future__ import annotations

import ast
import re
from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath

from traust_core.v1.errors import ServiceError, ValidationError
from traust_core.v1.models.dependencies import (
    DiffSide,
    ModuleChange,
    SourceLanguage,
    SymbolConfidence,
    SymbolSource,
    VulnerableSymbol,
)
from traust_core.v1.models.fix_commits import FixCommit, FixCommitRead
from traust_core.v1.models.values import GitSha, HttpsRepoUrl, RepoPath
from traust_core.v1.providers import syntax
from traust_core.v1.providers.sources import SourceProvider

MAX_FILES = 50
_KEPT = 256  # commits kept per reader

_L = SourceLanguage
_LANGUAGES = {
    ".go": _L.GO,
    ".java": _L.JAVA,
    ".js": _L.JAVASCRIPT,
    ".jsx": _L.JAVASCRIPT,
    ".mjs": _L.JAVASCRIPT,
    ".cjs": _L.JAVASCRIPT,
    ".ts": _L.TYPESCRIPT,
    ".mts": _L.TYPESCRIPT,
    ".cts": _L.TYPESCRIPT,
    ".tsx": _L.TYPESCRIPT,
    ".py": _L.PYTHON,
    ".rb": _L.RUBY,
    ".rs": _L.RUST,
    ".c": _L.C,
    ".h": _L.C,  # unless its code is C++ (`_CPP`)
    **dict.fromkeys((".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".inl", ".ipp"), _L.CPP),
    ".tcc": _L.CPP,
}
# Source with no parser in core: a named gap, never silently "no function changed".
_UNPARSED = frozenset(
    {".cs", ".kt", ".kts", ".scala", ".groovy", ".php", ".swift", ".m", ".mm", ".fs", ".vb", ".ex",
     ".exs", ".erl", ".clj", ".lua", ".pl"}
)  # fmt: skip
_TEST = re.compile(
    r"(?i:(^|/)(src/test|tests?|testdata|__tests__|spec|specs|benches|examples)(/|$))"
    r"|(?i:(_test\.go|_spec\.rb|_test\.rb|_test\.py|\.(test|spec)\.[cm]?[jt]sx?)$)"
    r"|Tests?\.java$"  # case-sensitive: `Contest.java` is not a test
    r"|(?i:(^|/)(test_[^/]*\.(py|rb)|conftest\.py|tests?\.rs)$)"
)
_HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_PY_ROOTS = frozenset({"src", "lib", "lib2", "lib3"})
_GRAMMARS = {
    _L.GO: "tree-sitter-go",
    _L.JAVA: "tree-sitter-java",
    _L.JAVASCRIPT: "tree-sitter-javascript",
    _L.TYPESCRIPT: "tree-sitter-typescript",
    _L.RUBY: "tree-sitter-ruby",
    _L.RUST: "tree-sitter-rust",
    _L.C: "tree-sitter-c",
    _L.CPP: "tree-sitter-cpp",
}
# Preprocessor-heavy C and C++ rarely parse whole: a changed line is a gap only when it sits in
# what the grammar could not parse.
_TOLERANT = frozenset({_L.C, _L.CPP})


class _Kind(StrEnum):
    FUNCTION = "function"
    SCOPE = "scope"  # a class, module or impl: code in it outside a function is module-level
    TEST = "test"
    UNPARSED = "unparsed"


@dataclass(frozen=True, slots=True)
class _Span:
    start: int
    end: int
    name: str | None  # None for test and unparsed regions, which name nothing
    kind: _Kind


class _Unparsed(Exception):
    pass


@dataclass(frozen=True, slots=True)
class _Tree:
    root: syntax.ParseNode
    data: bytes

    def text(self, node: syntax.ParseNode | None) -> str:
        return self.data[node.start_byte : node.end_byte].decode("utf-8", "replace") if node else ""


class ChangedFunctions:
    """Reads one fix commit through a source provider and maps its hunks to functions."""

    name = "changed-functions"

    def __init__(self, sources: SourceProvider) -> None:
        self._sources = sources
        self._parsers: dict[str, syntax.Parser | None] = {}
        self._reads: dict[tuple[str, str, str], FixCommitRead] = {}
        self._texts: dict[tuple[str, str, str], str | None] = {}

    def read(self, repo: HttpsRepoUrl, commit: FixCommit) -> FixCommitRead:
        """Each commit is read once per reader: an impact run asks again per package and ref."""
        key = (str(repo), commit.sha, commit.url)
        if key not in self._reads:
            if len(self._reads) >= _KEPT:
                self._reads.clear()
                self._texts.clear()
            self._reads[key] = self._read(repo, commit)
        return self._reads[key]

    def _read(self, repo: HttpsRepoUrl, commit: FixCommit) -> FixCommitRead:
        url = commit.url
        try:
            found = self._sources.commit(repo, commit.sha).data
        except (ServiceError, ValidationError) as e:
            return FixCommitRead(gaps=(f"{url}: commit unreadable ({e})",))
        gaps: list[str] = []
        sources, tests = [], 0
        for file in found.files:
            suffix = PurePosixPath(file.filename).suffix.lower()
            if _TEST.search(file.filename):
                tests += int(suffix in _LANGUAGES or suffix in _UNPARSED)
            elif suffix in _LANGUAGES:
                sources.append((file, _LANGUAGES[suffix]))
            elif suffix in _UNPARSED:
                gaps.append(f"{url}: {file.filename}: no parser for {suffix} files")
        if not sources and not gaps and tests:
            gaps.append(f"{url}: only test files changed ({tests}); the fix's code is elsewhere")
        if len(sources) > MAX_FILES:
            gaps.append(f"{url}: {len(sources) - MAX_FILES} source files past {MAX_FILES} unread")
        symbols: dict[tuple[str, str, DiffSide], VulnerableSymbol] = {}
        modules: dict[tuple[str, str, DiffSide], ModuleChange] = {}
        parent = found.parents[0] if found.parents else None
        for file, _ in sources[:MAX_FILES]:
            if not file.patch:
                gaps.append(
                    f"{url}: {file.filename}: no patch from the forge (binary or too large)"
                )
                continue
            old_lines, new_lines, replaced = changed_lines(file.patch)
            seen_old: set[str] = set()
            groups = (
                (DiffSide.OLD, old_lines),
                (DiffSide.NEW, new_lines),
                (DiffSide.NEW, replaced),
            )
            for group, (side, lines) in enumerate(groups):
                if not lines:
                    continue
                old = side is DiffSide.OLD
                path = (file.previous_filename if old else None) or file.filename
                sha = parent if old else found.sha
                suffix = PurePosixPath(path).suffix.lower()
                # a rename keeps each side in its own language; the old one may have none
                if (side_language := _LANGUAGES.get(suffix)) is None:
                    gaps.append(f"{url}: {path} ({side}): no parser for {suffix or 'its'} files")
                    continue
                try:
                    spans, module, language, fallback = self._spans(repo, path, sha, side_language)
                except _Unparsed as e:
                    gaps.append(f"{url}: {path} ({side}): {e}")
                    continue
                unparsed = []
                for line in sorted(lines):
                    kind, name = _enclosing(spans, line, module)
                    confidence = SymbolConfidence.MEDIUM
                    if kind is _Kind.UNPARSED and fallback:
                        found_kind, found_name = _enclosing(fallback, line, module)
                        if found_kind is _Kind.FUNCTION:
                            kind, name, confidence = found_kind, found_name, SymbolConfidence.LOW
                    if old and name is not None:
                        seen_old.add(name)
                    # a replacement's added lines speak only for what the removed lines didn't
                    elif group == 2 and name is not None and name in seen_old:
                        continue
                    if kind is _Kind.UNPARSED:
                        unparsed.append(line)
                    elif kind is _Kind.FUNCTION and name is not None:
                        symbols.setdefault(
                            (name, path, side),
                            VulnerableSymbol(
                                symbol=name,
                                source=SymbolSource.FIX_COMMIT,
                                confidence=confidence,
                                reference=url,
                                file=path,
                                language=language,
                                side=side,
                            ),
                        )
                    elif kind is _Kind.SCOPE and name is not None:
                        modules.setdefault(
                            (name, path, side),
                            ModuleChange(
                                scope=name, language=language, file=path, side=side, reference=url
                            ),
                        )
                if unparsed:
                    where = ", ".join(map(str, unparsed))
                    gaps.append(
                        f"{url}: {path} ({side}): line(s) {where} unparseable as {language}"
                    )
        return FixCommitRead(
            symbols=tuple(symbols.values()),
            module_changes=tuple(modules.values()),
            gaps=tuple(gaps),
        )

    def _spans(
        self, repo: HttpsRepoUrl, path: str, sha: str | None, lang: _L
    ) -> tuple[list[_Span], str, _L, list[_Span]]:
        if sha is None:
            raise _Unparsed("the commit names no parent")
        key = (str(repo), sha, path)
        if key not in self._texts:
            try:
                found = self._sources.file(repo, RepoPath.parse(path), GitSha.parse(sha)).data
            except (ServiceError, ValidationError) as e:
                raise _Unparsed(f"unreadable at {sha} ({e})") from e
            self._texts[key] = found
        text = self._texts[key]
        if text is None:
            raise _Unparsed(f"absent at {sha}")
        if lang is _L.PYTHON:
            return (*_python(text, path), lang, [])
        if lang is _L.C and path.lower().endswith(".h") and _CPP.search(_C_TOKENS.sub(" ", text)):
            lang = _L.CPP
        data = text.encode()
        root = self._parser(lang, path).parse(data).root_node
        if root.has_error and lang not in _TOLERANT:
            raise _Unparsed(f"unparseable as {lang}")
        spans, module = _TREE_SITTER[lang](_Tree(root, data), path)
        broken = [n for n in syntax.walk(root) if n.type == "ERROR" or n.is_missing]
        fallback = _braces(text, lang) if broken else []
        return [*spans, *(_span(n, None, _Kind.UNPARSED) for n in broken)], module, lang, fallback

    def _parser(self, lang: _L, path: str) -> syntax.Parser:
        key = "tsx" if path.lower().endswith(".tsx") else lang.value
        if key not in self._parsers:
            self._parsers[key] = _load(lang, key)
        found = self._parsers[key]
        if found is None:
            raise _Unparsed(syntax.grammar_missing(lang.value, _GRAMMARS[lang]))
        return found


def _load(lang: _L, key: str) -> syntax.Parser | None:
    if lang in (_L.JAVASCRIPT, _L.TYPESCRIPT):
        parsers = syntax.js_parsers()
        return None if parsers is None else parsers[key]
    return {
        _L.GO: syntax.go_parser,
        _L.JAVA: syntax.java_parser,
        _L.RUBY: syntax.ruby_parser,
        _L.RUST: syntax.rust_parser,
        _L.C: syntax.c_parser,
        _L.CPP: syntax.cpp_parser,
    }[lang]()


def changed_lines(patch: str) -> tuple[set[int], set[int], set[int]]:
    """(old, new, replaced) line numbers a unified diff changes, per run of changed lines: a run's
    removed lines on the old side; a run that only adds on the new side; and the added lines of a
    run that also removes, on the new side. Blank lines carry no code and are not counted."""
    old: set[int] = set()
    new: set[int] = set()
    replaced: set[int] = set()
    removed: list[int] = []
    added: list[int] = []
    o = n = 0
    in_hunk = False

    def flush() -> None:
        old.update(removed)
        (replaced if removed else new).update(added)
        removed.clear()
        added.clear()

    for line in patch.splitlines():
        if m := _HUNK.match(line):
            flush()
            in_hunk = True
            o, n = int(m[1]), int(m[2])
        elif not in_hunk or line.startswith("\\"):
            continue
        elif line.startswith("-"):
            removed.extend([o] if line[1:].strip() else [])
            o += 1
        elif line.startswith("+"):
            added.extend([n] if line[1:].strip() else [])
            n += 1
        else:
            flush()
            o, n = o + 1, n + 1
    flush()
    return old, new, replaced


def _enclosing(spans: list[_Span], line: int, module: str) -> tuple[_Kind | None, str | None]:
    """The innermost function holding the line; else its innermost scope (or the file's module):
    a module-level change. Test code is neither."""
    holding = [s for s in spans if s.start <= line <= s.end]
    if any(s.kind is _Kind.TEST for s in holding):
        return None, None
    if any(s.kind is _Kind.UNPARSED for s in holding):
        return _Kind.UNPARSED, None
    for kind in (_Kind.FUNCTION, _Kind.SCOPE):
        if inner := min(
            (s for s in holding if s.kind is kind),
            key=lambda s: (s.end - s.start, -s.start),
            default=None,
        ):
            return kind, inner.name
    return _Kind.SCOPE, module


def _python(text: str, path: str) -> tuple[list[_Span], str]:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    while len(parts) > 1 and parts[0] in _PY_ROOTS:
        parts.pop(0)
    module = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
        raise _Unparsed(f"unparseable as python ({type(e).__name__}: {e})") from e
    spans: list[_Span] = []
    stack: list[tuple[ast.AST, str]] = [(tree, module)]
    while stack:
        node, scope = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{scope}.{child.name}" if scope else child.name
                start = min([child.lineno, *(d.lineno for d in child.decorator_list)])
                kind = _Kind.SCOPE if isinstance(child, ast.ClassDef) else _Kind.FUNCTION
                spans.append(_Span(start, child.end_lineno or child.lineno, name, kind))
                stack.append((child, name))
            else:
                stack.append((child, scope))
    return spans, module


Node = syntax.ParseNode
_Visit = Callable[[Node, tuple[str, ...]], tuple[_Span | None, tuple[str, ...]]]


def _walk(root: Node, visit: _Visit) -> list[_Span]:
    spans: list[_Span] = []
    stack: list[tuple[Node, tuple[str, ...]]] = [(root, ())]
    while stack:
        node, scope = stack.pop()
        span, inner = visit(node, scope)
        if span is not None:
            spans.append(span)
        stack.extend((c, inner) for c in node.children)
    return spans


def _parent_type(node: Node) -> str:
    return node.parent.type if node.parent is not None else ""


def _span(node: Node, name: str | None, kind: _Kind) -> _Span:
    return _Span(node.start_point[0] + 1, node.end_point[0] + 1, name, kind)


def _go_receiver_type(receiver: Node | None) -> Node | None:
    """The receiver's type name, through `*` and type arguments (`*Map[K, V]` is `Map`)."""
    declared = receiver.named_children[0] if receiver and receiver.named_children else None
    found = declared.child_by_field_name("type") if declared else None
    while found is not None and found.type in ("pointer_type", "parenthesized_type"):
        found = found.named_children[0] if found.named_children else None
    if found is not None and found.type == "generic_type":
        found = found.child_by_field_name("type")
    return found


def _go(parsed: _Tree, path: str) -> tuple[list[_Span], str]:
    clause = next((c for c in parsed.root.children if c.type == "package_clause"), None)
    package = parsed.text(clause.named_children[0]) if clause and clause.named_children else ""
    prefix = f"{package}." if package else ""

    def visit(node: Node, scope: tuple[str, ...]) -> tuple[_Span | None, tuple[str, ...]]:
        name = parsed.text(node.child_by_field_name("name"))
        if node.type == "function_declaration":
            return _span(node, f"{prefix}{name}", _Kind.FUNCTION), scope
        if node.type == "method_declaration":
            owner = parsed.text(_go_receiver_type(node.child_by_field_name("receiver")))
            return _span(node, f"{prefix}{owner}.{name}", _Kind.FUNCTION), scope
        return None, scope

    return _walk(parsed.root, visit), package or str(PurePosixPath(path).parent)


_JAVA_TYPES = frozenset(
    {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration",
     "annotation_type_declaration"}
)  # fmt: skip
_ANONYMOUS = "<anonymous>"


def _java(parsed: _Tree, path: str) -> tuple[list[_Span], str]:
    declared = next((c for c in parsed.root.children if c.type == "package_declaration"), None)
    package = parsed.text(declared.named_children[0]) if declared else ""

    def owner(scope: tuple[str, ...]) -> str:
        return ".".join(p for p in (package, "$".join(scope)) if p)

    def visit(node: Node, scope: tuple[str, ...]) -> tuple[_Span | None, tuple[str, ...]]:
        if node.type in _JAVA_TYPES:
            inner = (*scope, parsed.text(node.child_by_field_name("name")))
            return _span(node, owner(inner), _Kind.SCOPE), inner
        if node.type == "class_body" and _parent_type(node) not in _JAVA_TYPES:
            return None, (*scope, _ANONYMOUS)
        if scope and scope[-1] == _ANONYMOUS:
            return None, scope
        method = {
            "method_declaration": parsed.text(node.child_by_field_name("name")),
            "constructor_declaration": "<init>",
            "compact_constructor_declaration": "<init>",
            "static_initializer": "<clinit>",
        }.get(node.type)
        if method is None:
            return None, scope
        return _span(node, f"{owner(scope)}#{method}", _Kind.FUNCTION), scope

    return _walk(parsed.root, visit), package or str(PurePosixPath(path).with_suffix(""))


_JS_FUNCTIONS = frozenset(
    {"function_declaration", "generator_function_declaration", "function_expression", "function",
     "generator_function", "arrow_function"}
)  # fmt: skip
_JS_CLASSES = frozenset({"class_declaration", "class", "abstract_class_declaration"})
_JS_FIELDS = frozenset({"field_definition", "public_field_definition"})


def _js(parsed: _Tree, path: str) -> tuple[list[_Span], str]:
    def own(node: Node, scope: tuple[str, ...], name: str) -> str:
        return f"{scope[-1]}.{name}" if scope and _parent_type(node) == "class_body" else name

    def named(node: Node, scope: tuple[str, ...]) -> str | None:
        """A function's name: its own, else what it is bound to; None for an anonymous one."""
        if own_name := node.child_by_field_name("name"):
            return parsed.text(own_name)
        parent = node.parent
        if parent is None:
            return None
        bound = {
            "variable_declarator": "name",
            "assignment_expression": "left",
            "pair": "key",
        }.get(parent.type)
        if bound and parent.child_by_field_name("value" if bound != "left" else "right") == node:
            return parsed.text(parent.child_by_field_name(bound)).strip("'\"")
        if parent.type in _JS_FIELDS:
            field = parent.child_by_field_name("property") or parent.child_by_field_name("name")
            return own(parent, scope, parsed.text(field))
        return None

    def visit(node: Node, scope: tuple[str, ...]) -> tuple[_Span | None, tuple[str, ...]]:
        if node.type in _JS_CLASSES:
            parent = node.parent
            label = node.child_by_field_name("name") or (
                parent.child_by_field_name("name")
                if parent is not None and parent.type == "variable_declarator"
                else None
            )
            inner = (*scope, parsed.text(label) if label else _ANONYMOUS)
            return _span(node, inner[-1], _Kind.SCOPE), inner
        if node.type == "method_definition":
            name = own(node, scope, parsed.text(node.child_by_field_name("name")))
            return _span(node, name, _Kind.FUNCTION), scope
        if node.type in _JS_FUNCTIONS and node.child_by_field_name("body") is not None:
            bound_name = named(node, scope)
            return (_span(node, bound_name, _Kind.FUNCTION) if bound_name else None), scope
        return None, scope

    return _walk(parsed.root, visit), str(PurePosixPath(path).with_suffix(""))


def _rust_module(path: str) -> list[str]:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if "src" in parts:
        parts = parts[len(parts) - parts[::-1].index("src") :]
    return [p for p in parts if p not in ("lib", "main", "mod")]


def _attributes(parsed: _Tree, node: Node) -> str:
    found = []
    sibling = node.prev_named_sibling
    while sibling is not None and sibling.type in (
        "attribute_item",
        "line_comment",
        "block_comment",
    ):
        found.append(parsed.text(sibling) if sibling.type == "attribute_item" else "")
        sibling = sibling.prev_named_sibling
    return " ".join(found)


_RUST_TEST = re.compile(r"#\[(cfg\(test\)|(\w+::)*test\b)")


def _rust(parsed: _Tree, path: str) -> tuple[list[_Span], str]:
    module = _rust_module(path)

    def visit(node: Node, scope: tuple[str, ...]) -> tuple[_Span | None, tuple[str, ...]]:
        if node.type not in ("mod_item", "impl_item", "trait_item", "function_item"):
            return None, scope
        if _RUST_TEST.search(_attributes(parsed, node)):
            return _span(node, None, _Kind.TEST), scope
        if node.type == "impl_item":
            target = parsed.text(node.child_by_field_name("type"))
            label = re.sub(r"<.*>", "", target, flags=re.S).split("::")[-1].strip("&* ")
        else:
            label = parsed.text(node.child_by_field_name("name"))
        name = "::".join([*module, *scope, label])
        if node.type == "function_item":
            return _span(node, name, _Kind.FUNCTION), scope
        if node.type == "mod_item" and label in ("test", "tests"):
            return _span(node, None, _Kind.TEST), scope
        return _span(node, name, _Kind.SCOPE), (*scope, label)

    return _walk(parsed.root, visit), "::".join(module) or "crate"


def _ruby(parsed: _Tree, path: str) -> tuple[list[_Span], str]:
    def visit(node: Node, scope: tuple[str, ...]) -> tuple[_Span | None, tuple[str, ...]]:
        owner = "::".join(s for s in scope if s != "<<self")
        if node.type in ("class", "module"):
            inner = (*scope, parsed.text(node.child_by_field_name("name")))
            return _span(node, "::".join(s for s in inner if s != "<<self"), _Kind.SCOPE), inner
        if node.type == "singleton_class":
            return None, (*scope, "<<self")
        if node.type in ("method", "singleton_method"):
            name = parsed.text(node.child_by_field_name("name"))
            singleton = node.type == "singleton_method" or scope[-1:] == ("<<self",)
            joiner = "." if singleton else "#"
            return _span(node, f"{owner}{joiner}{name}" if owner else name, _Kind.FUNCTION), scope
        return None, scope

    return _walk(parsed.root, visit), str(PurePosixPath(path).with_suffix(""))


def _declared(tree: _Tree, node: Node) -> str | None:
    """A function definition's declared name, through pointer and reference declarators."""
    declarator = node.child_by_field_name("declarator")
    while declarator is not None and declarator.type != "function_declarator":
        declarator = declarator.child_by_field_name("declarator")
    if declarator is None:
        return None
    return re.sub(r"\s+", "", tree.text(declarator.child_by_field_name("declarator"))) or None


def _c(tree: _Tree, path: str) -> tuple[list[_Span], str]:
    def visit(node: Node, scope: tuple[str, ...]) -> tuple[_Span | None, tuple[str, ...]]:
        if node.type == "function_definition" and (name := _declared(tree, node)):
            return _span(node, name, _Kind.FUNCTION), scope
        return None, scope

    return _walk(tree.root, visit), str(PurePosixPath(path).with_suffix(""))


_CPP_TYPES = frozenset({"class_specifier", "struct_specifier", "union_specifier"})
# Code, comments, strings and character literals, and preprocessor lines (with continuations).
_C_TOKENS = re.compile(
    r"(/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|^[ \t]*#(?:\\\n|[^\n])*)",
    re.S | re.M,
)
# The C grammar reads `namespace x {` as a function without complaint, so C++ is told by its code.
_CPP = re.compile(
    r"\bnamespace\b|\bclass\s+\w+\s*[:{]|\btemplate\s*<|::"
    r"|\b(?:struct|union)\s+\w+\s*(?::\s*(?:public|protected|private)\b"  # a base type
    r"|\{[^{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?(?:override\s*)?\{)"  # a member function body
)
_C_SIGNATURE = re.compile(
    r"(~?[A-Za-z_][\w:~]*)\s*\((?:[^()]|\([^()]*\))*\)[^(){};=]*?"
    r"(?::[^{};]*)?(?:[^(){};=]*;)*\s*$"
)
_C_SCOPE = re.compile(r"\b(namespace|class|struct|union)\s+([A-Za-z_][\w:]*)[^(){};=]*$")
_C_STATEMENTS = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "sizeof", "defined", "decltype"}
)
_HEADER_CHARS = 2000


def _declares(header: str, named: re.Match[str]) -> bool:
    """A call-shaped header declares a function only with a type before its name (`static int
    f(`) or a qualified name (`X::X(`): `LOCK(flag) {` is a macro block, not a definition."""
    name, before = named[1], header[: named.start(1)].rsplit(";", 1)[-1]
    if name in _C_STATEMENTS:
        return False
    return "::" in name or name.startswith("~") or bool(re.search(r"[A-Za-z_]\w*[\s*&]+$", before))


def _braces(text: str, lang: _L) -> list[_Span]:
    """Where the grammar gave up (K&R definitions, unexpanded macros): each outermost brace block
    whose header ends in a call-shaped signature is a function. Unbalanced braces: none."""
    code = _C_TOKENS.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), text)
    starts = [i + 1 for i, c in enumerate(code) if c == "\n"]
    stack: list[tuple[int, str | None, tuple[str, ...]]] = []
    spans: list[_Span] = []
    last = 0
    for i, c in enumerate(code):
        if c == "{":
            begin = max(last, i - _HEADER_CHARS)
            header, scope = code[begin:i], stack[-1][2] if stack else ()
            named = None if any(n for _, n, _ in stack) else _C_SIGNATURE.search(header)
            if named and _declares(header, named):
                stack.append((begin + named.start(1), "::".join((*scope, named[1])), scope))
            else:
                kind = None if lang is _L.C else _C_SCOPE.search(header)
                stack.append((i, None, (*scope, kind[2]) if kind else scope))
            last = i + 1
        elif c == "}":
            if not stack:
                return []
            begin, name, _ = stack.pop()
            if name is not None:
                lines = (bisect_right(starts, begin) + 1, bisect_right(starts, i) + 1)
                spans.append(_Span(*lines, name, _Kind.FUNCTION))
            last = i + 1
    return [] if stack else spans


def _cpp(tree: _Tree, path: str) -> tuple[list[_Span], str]:
    def visit(node: Node, scope: tuple[str, ...]) -> tuple[_Span | None, tuple[str, ...]]:
        if node.type == "namespace_definition" and (name := node.child_by_field_name("name")):
            inner = (*scope, tree.text(name))
            return _span(node, "::".join(inner), _Kind.SCOPE), inner
        if node.type in _CPP_TYPES and node.child_by_field_name("body") is not None:
            label = re.sub(r"<.*>", "", tree.text(node.child_by_field_name("name")), flags=re.S)
            inner = (*scope, label.strip() or _ANONYMOUS)
            return _span(node, "::".join(inner), _Kind.SCOPE), inner
        if node.type == "function_definition" and (declared := _declared(tree, node)):
            return _span(node, "::".join((*scope, declared)), _Kind.FUNCTION), scope
        return None, scope

    return _walk(tree.root, visit), str(PurePosixPath(path).with_suffix(""))


_TREE_SITTER: dict[_L, Callable[[_Tree, str], tuple[list[_Span], str]]] = {
    _L.GO: _go,
    _L.JAVA: _java,
    _L.JAVASCRIPT: _js,
    _L.TYPESCRIPT: _js,
    _L.RUBY: _ruby,
    _L.RUST: _rust,
    _L.C: _c,
    _L.CPP: _cpp,
}
