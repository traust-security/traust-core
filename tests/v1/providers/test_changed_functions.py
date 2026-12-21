"""The changed-function extractor over recorded public fix commits (no network) and synthetic
sources per language."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

import pytest

from traust_core.v1.models.fix_commits import FixCommit, FixCommitRead
from traust_core.v1.models.values import GitSha, HttpsRepoUrl, RepoPath
from traust_core.v1.providers import changed_functions
from traust_core.v1.providers.base import Acquisition, Result
from traust_core.v1.providers.changed_functions import ChangedFunctions, changed_lines
from traust_core.v1.providers.sources import Commit, CommitFile, ComparisonStatus, SourceError

FIXTURES = Path(__file__).parents[2] / "fixtures/dependencies/fix_commits"
AT = datetime(2026, 12, 18, tzinfo=UTC)
REPO = HttpsRepoUrl("github.com", "org/lib")
SHA, PARENT = "a" * 40, "b" * 40
URL = f"https://github.com/org/lib/commit/{SHA}"


class Recorded:
    """A source double serving one commit: its patches and parents, and file texts by
    `<sha>/<path>`; `broken` makes every file read fail."""

    def __init__(self, commit: Commit, contents: dict[str, str], broken: bool = False) -> None:
        self.commit_, self.contents, self.broken = commit, contents, broken

    def commit(self, repo: HttpsRepoUrl, sha: str) -> Result[Commit]:
        return Result(self.commit_, Acquisition(provider="forge", acquired_at=AT))

    def file(self, repo: HttpsRepoUrl, path: RepoPath, sha: GitSha) -> Result[str | None]:
        if self.broken:
            raise SourceError("HTTP 403", ComparisonStatus.ERROR)
        found = self.contents.get(f"{sha}/{path}")
        return Result(found, Acquisition(provider="forge", acquired_at=AT))


def recorded(name: str) -> FixCommitRead:
    doc = json.loads((FIXTURES / f"{name}.json").read_text())
    commit = Commit(
        sha=doc["sha"],
        parents=tuple(doc["parents"]),
        files=tuple(CommitFile(**f) for f in doc["files"]),
    )
    fix = FixCommit(host="github.com", repo="o/r", sha=doc["sha"], url=doc["url"])
    return ChangedFunctions(Recorded(commit, doc["contents"])).read(REPO, fix)


def synthetic(
    files: list[CommitFile], contents: dict[str, str], *, parents: tuple[str, ...] = (PARENT,)
) -> FixCommitRead:
    source = Recorded(Commit(sha=SHA, parents=parents, files=tuple(files)), contents)
    return ChangedFunctions(source).read(REPO, FixCommit(host="h", repo="r", sha=SHA, url=URL))


def functions(read: FixCommitRead) -> list[tuple[str, str | None, str | None, str | None]]:
    return [(s.symbol, s.language, s.side, s.file) for s in read.symbols]


@pytest.mark.parametrize(
    ("name", "found"),
    [
        (
            "smallvec-RUSTSEC-2021-0003",
            [
                ("SmallVec::insert_many", "rust", "old", "src/lib.rs"),
                ("SmallVec::insert_many", "rust", "new", "src/lib.rs"),
            ],
        ),
        (
            "requests-CVE-2023-32681",
            [
                (
                    "requests.sessions.SessionRedirectMixin.rebuild_proxies",
                    "python",
                    "old",
                    "requests/sessions.py",
                )
            ],
        ),
        (
            "zlib-CVE-2022-37434",
            [("inflate", "c", "old", "inflate.c"), ("inflate", "c", "new", "inflate.c")],
        ),
        (
            "exiv2-CVE-2021-29457",
            [("Exiv2::Jp2Image::doWriteMetadata", "cpp", "new", "src/jp2image.cpp")],
        ),
        (
            "minimist-CVE-2021-44906",
            [
                ("isConstructorOrProto", "javascript", "old", "index.js"),
                ("setKey", "javascript", "old", "index.js"),
            ],
        ),
    ],
)
def test_recorded_fix_commits_yield_the_functions_they_change(name: str, found: list) -> None:
    read = recorded(name)
    assert functions(read) == found
    fallback = name.startswith("zlib")  # K&R behind macros: the brace fallback names it
    confidence = "low" if fallback else "medium"
    assert {(s.source, s.confidence) for s in read.symbols} == {("fix_commit", confidence)}
    assert (read.module_changes, read.gaps) == ((), ())


def test_a_module_level_fix_is_module_level_never_a_function() -> None:
    read = recorded("pyyaml-CVE-2020-14343")
    assert read.symbols == ()
    assert [(m.scope, m.side, m.file, m.language) for m in read.module_changes] == [
        ("yaml.constructor", "old", "lib3/yaml/constructor.py", "python"),
        ("yaml.constructor", "new", "lib3/yaml/constructor.py", "python"),
    ]
    # the lib/ copy is Python 2 source: each side it was read on is a named gap
    assert [g.split(": ", 1)[1].split(" (SyntaxError")[0] for g in read.gaps] == [
        "lib/yaml/constructor.py (old): unparseable as python",
        "lib/yaml/constructor.py (new): unparseable as python",
    ]


def test_a_test_only_fix_commit_yields_nothing_and_a_named_gap() -> None:
    read = recorded("snakeyaml-CVE-2022-1471-tests-only")
    assert (read.symbols, read.module_changes) == ((), ())
    assert read.gaps == (
        "https://bitbucket.org/snakeyaml/snakeyaml/commits/5014df1a36f50aca54405bb8433bc99a8847f758"
        ": only test files changed (1); the fix's code is elsewhere",
    )


class Unreachable:
    def commit(self, repo: HttpsRepoUrl, sha: str) -> Result[Commit]:
        raise SourceError("HTTP 503", ComparisonStatus.UNREACHABLE)


def test_a_forge_failure_is_a_gap_never_an_empty_read() -> None:
    read = ChangedFunctions(Unreachable()).read(  # type: ignore[arg-type]
        REPO, FixCommit(host="h", repo="r", sha=SHA, url=URL)
    )
    assert read == FixCommitRead(gaps=(f"{URL}: commit unreadable (HTTP 503)",))


PY = "src/pkg/mod.py"
PY_TEXT = "def f():\n    return 1\n"
REMOVES_LINE_2 = "@@ -1,2 +1,1 @@\n def f():\n-    return 1"


@pytest.mark.parametrize(
    ("source", "parents", "gap"),
    [
        (Recorded(Commit(sha=SHA, files=()), {}, broken=True), (PARENT,), "unreadable at"),
        (Recorded(Commit(sha=SHA, files=()), {}), (PARENT,), f"absent at {PARENT}"),
        (Recorded(Commit(sha=SHA, files=()), {}), (), "the commit names no parent"),
    ],
)
def test_a_file_that_cannot_be_read_is_a_gap(source: Recorded, parents: tuple, gap: str) -> None:
    source.commit_ = Commit(
        sha=SHA, parents=parents, files=(CommitFile(filename=PY, patch=REMOVES_LINE_2),)
    )
    read = ChangedFunctions(source).read(REPO, FixCommit(host="h", repo="r", sha=SHA, url=URL))
    [found] = read.gaps
    assert read.symbols == () and found.startswith(f"{URL}: {PY} (old): {gap}")


def test_no_patch_unparsed_languages_and_unparseable_files_are_gaps() -> None:
    read = synthetic(
        [
            CommitFile(filename="big.py", patch=""),
            CommitFile(filename="src/Tls.kt", patch="@@ -1 +1 @@\n-a\n+b"),
            CommitFile(filename="src/bad.rs", patch="@@ -0,0 +1 @@\n+fn ("),
        ],
        {f"{SHA}/src/bad.rs": "fn (\n"},
    )
    assert read.symbols == ()
    assert read.gaps == (
        f"{URL}: src/Tls.kt: no parser for .kt files",
        f"{URL}: big.py: no patch from the forge (binary or too large)",
        f"{URL}: src/bad.rs (new): unparseable as rust",
    )


def test_a_data_fix_yields_nothing_and_no_gap() -> None:
    read = synthetic([CommitFile(filename="deny.json", patch="@@ -1 +1 @@\n-a\n+b")], {})
    assert read == FixCommitRead()


def test_tests_alongside_source_are_skipped_without_a_gap() -> None:
    read = synthetic(
        [
            CommitFile(filename=PY, patch=REMOVES_LINE_2),
            CommitFile(filename="pkg/mod_test.go", patch=REMOVES_LINE_2),
        ],
        {f"{PARENT}/{PY}": PY_TEXT},
    )
    assert (functions(read), read.gaps) == ([("pkg.mod.f", "python", "old", PY)], ())


def test_files_past_the_cap_are_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(changed_functions, "MAX_FILES", 1)
    read = synthetic(
        [CommitFile(filename=PY, patch=REMOVES_LINE_2), CommitFile(filename="b.py", patch="x")],
        {f"{PARENT}/{PY}": PY_TEXT},
    )
    assert functions(read) == [("pkg.mod.f", "python", "old", PY)]
    assert read.gaps == (f"{URL}: 1 source files past 1 unread",)


def test_a_missing_grammar_is_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(changed_functions.syntax, "rust_parser", lambda: None)
    read = synthetic(
        [CommitFile(filename="src/lib.rs", patch="@@ -0,0 +1 @@\n+fn f() {}")],
        {f"{SHA}/src/lib.rs": "fn f() {}\n"},
    )
    [gap] = read.gaps
    assert read.symbols == () and "tree-sitter-rust" in gap and "won't import" in gap


def test_a_renamed_file_is_read_under_its_old_name_on_the_old_side() -> None:
    read = synthetic(
        [CommitFile(filename="pkg/new.py", previous_filename="pkg/old.py", patch=REMOVES_LINE_2)],
        {f"{PARENT}/pkg/old.py": PY_TEXT},
    )
    assert functions(read) == [("pkg.old.f", "python", "old", "pkg/old.py")]


@pytest.mark.parametrize(
    ("patch", "old", "new", "replaced"),
    [
        ("@@ -10,3 +10,3 @@ def f():\n a\n-b\n+c\n d", {11}, set(), {11}),
        ("@@ -10,2 +10,4 @@\n a\n+b\n+\n+c\n d", set(), {11, 13}, set()),
        ("@@ -1 +1 @@\n-\n+x", set(), {1}, set()),
        ("@@ -1,2 +1,2 @@\n-a\n\\ No newline at end of file\n+a\n b", {1}, set(), {1}),
        ("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -5 +5 @@\n-x\n+y", {5}, set(), {5}),
        ("@@ -1,1 +1,2 @@\n a\n+b\n@@ -9,2 +10,1 @@\n-c\n d", {9}, {2}, set()),
        ("@@ -1,4 +1,5 @@\n a\n-b\n+B\n c\n+d\n e", {2}, {4}, {2}),
        ("", set(), set(), set()),
    ],
)
def test_changed_lines_split_each_run_into_removals_additions_and_replacements(
    patch: str, old: set[int], new: set[int], replaced: set[int]
) -> None:
    assert changed_lines(patch) == (old, new, replaced)


MIXED = """def a():
    return 1


def b():
    return 2
"""
MIXED_FIXED = """def a():
    return 10


def b():
    log()
    return 2
"""


def test_one_hunk_changing_two_functions_names_both() -> None:
    patch = (
        "@@ -1,6 +1,7 @@\n def a():\n-    return 1\n+    return 10\n \n \n def b():"
        "\n+    log()\n     return 2"
    )
    contents = {f"{PARENT}/{PY}": MIXED, f"{SHA}/{PY}": MIXED_FIXED}
    read = synthetic([CommitFile(filename=PY, patch=patch)], contents)
    assert functions(read) == [
        ("pkg.mod.a", "python", "old", PY),
        ("pkg.mod.b", "python", "new", PY),
    ]


def test_a_comment_replaced_by_a_function_names_the_new_function() -> None:
    patch = "@@ -1,2 +1,3 @@\n import os\n-# TODO: guard\n+def guard():\n+    return os"
    contents = {
        f"{PARENT}/{PY}": "import os\n# TODO: guard\n",
        f"{SHA}/{PY}": "import os\ndef guard():\n    return os\n",
    }
    read = synthetic([CommitFile(filename=PY, patch=patch)], contents)
    assert functions(read) == [("pkg.mod.guard", "python", "new", PY)]
    assert [(m.scope, m.side) for m in read.module_changes] == [("pkg.mod", "old")]


def added(path: str, text: str, line: int) -> FixCommitRead:
    """One line of `text` as a pure addition: it maps against the new file."""
    patch = f"@@ -{line - 1},0 +{line},1 @@\n+{text.splitlines()[line - 1]}"
    return synthetic([CommitFile(filename=path, patch=patch)], {f"{SHA}/{path}": text})


GO = """package server

import "fmt"

func (s *Server) Serve() {
\tf := func() { fmt.Println() }
\tf()
}

func New[T any](v T) *List[T] { return nil }

func (l *List[T]) Len() int { return 0 }
"""
JAVA = """package org.example;

public class Outer {
    private int x = 1;
    static { init(); }
    public Outer() {
        x = 2;
    }
    void run() {
        Runnable r = new Runnable() {
            public void run() { go(); }
        };
    }
    static class Inner {
        int size() { return 0; }
    }
}
"""
JS = """const lib = require('lib');
function setKey(obj, key) {
  return [1].map((x) => x + key);
}
class Box {
  constructor() { this.v = 1; }
  get(k) { return this.v; }
}
module.exports = function (args) {
  return args;
};
const parse = (s) => s.trim();
var api = { load: function () { return 1; } };
(function () {
  init();
})();
const Named = class { size() { return 0; } };
"""
TS = """export class Store<T> {
  private items: T[] = [];
  add(item: T): void { this.items.push(item); }
}
export function make(): Store<number> { return new Store(); }
"""
TSX = "export const App = () => <div>hi</div>;\n"
RUST = """use std::mem;
pub struct SmallVec<A> { a: A }
impl<A: Array> SmallVec<A> {
    pub fn insert_many(&mut self) {
        let f = |x| x + 1;
    }
    const N: usize = 1;
}
trait Grow { fn grow(&self) { } }
mod inner { pub fn helper() {} }
#[cfg(test)]
mod tests {
    fn t() {}
}
#[test]
fn standalone() {}
mod test { fn u() {} }
"""
RUBY = """require 'json'
module Rack
  class Utils
    LIMIT = 1
    def parse(q)
      q.each { |x| x }
    end
    def self.build(h)
      h
    end
    class << self
      def escape(s)
        s
      end
    end
  end
end
def top
  1
end
"""
PYTHON = """import os
class Session:
    timeout = 1
    @property
    def proxies(self):
        def inner():
            return os
        return inner
async def fetch():
    return 1
"""


C = """#include <openssl/ssl.h>
static int depth = 0;
int ssl_verify(SSL *s,
               int depth) {
    if (depth) {
        return 1;
    }
    return 0;
}
static const char *(*pick)(void) = 0;
char **names(void) { return 0; }
"""
CPP = """#include <vector>
namespace Exiv2 { namespace Internal {
class Reader : public Base {
  public:
    int size_ = 0;
    int read(int n) const { return n; }
    ~Reader();
};
Reader::~Reader() { }
template <typename T> T clamp(T v) { return v; }
int Reader::operator()(int x) { return x; }
}  // namespace Internal
namespace {
void hidden() { auto f = [](int y) { return y; }; }
}
}
"""
HEADER_CPP = """namespace ns {
class Box {
    int get() { return 1; }
};
}
"""
KR = """int ZEXPORT inflate(strm, flush)
z_streamp strm;
int flush;
{
    if (strm == Z_NULL) return 1;
    return 0;
}
local int FAR table[] = { 1, 2 };
"""


@pytest.mark.parametrize(
    ("path", "text", "probes"),
    [
        (
            "server/serve.go",
            GO,
            {
                3: ("module", "server"),
                6: "server.Server.Serve",
                10: "server.New",
                12: "server.List.Len",
            },
        ),
        (
            "src/main/java/org/example/Outer.java",
            JAVA,
            {
                1: ("module", "org.example"),
                4: ("module", "org.example.Outer"),
                5: "org.example.Outer#<clinit>",
                7: "org.example.Outer#<init>",
                11: "org.example.Outer#run",
                15: "org.example.Outer$Inner#size",
            },
        ),
        (
            "lib/index.js",
            JS,
            {
                1: ("module", "lib/index"),
                3: "setKey",
                6: "Box.constructor",
                7: "Box.get",
                10: "module.exports",
                12: "parse",
                13: "load",
                15: ("module", "lib/index"),
                17: "Named.size",
            },
        ),
        ("src/store.ts", TS, {2: ("module", "Store"), 3: "Store.add", 5: "make"}),
        ("src/app.tsx", TSX, {1: "App"}),
        (
            "src/vec/mod.rs",
            RUST,
            {
                1: ("module", "vec"),
                5: "vec::SmallVec::insert_many",
                7: ("module", "vec::SmallVec"),
                9: "vec::Grow::grow",
                10: "vec::inner::helper",
                13: None,
                16: None,
                17: None,
            },
        ),
        (
            "lib/rack/utils.rb",
            RUBY,
            {
                1: ("module", "lib/rack/utils"),
                4: ("module", "Rack::Utils"),
                6: "Rack::Utils#parse",
                9: "Rack::Utils.build",
                13: "Rack::Utils.escape",
                19: "top",
            },
        ),
        (
            "src/tls.c",
            C,
            {
                1: ("module", "src/tls"),
                3: "ssl_verify",
                6: "ssl_verify",
                10: ("module", "src/tls"),
                11: "names",
            },
        ),
        (
            "src/jp2image.CPP",
            CPP,
            {
                5: ("module", "Exiv2::Internal::Reader"),
                6: "Exiv2::Internal::Reader::read",
                9: "Exiv2::Internal::Reader::~Reader",
                10: "Exiv2::Internal::clamp",
                11: "Exiv2::Internal::Reader::operator()",
                14: "Exiv2::hidden",
            },
        ),
        ("include/box.h", HEADER_CPP, {3: "ns::Box::get"}),
        ("include/box.HPP", HEADER_CPP, {3: "ns::Box::get"}),
        ("src/inflate.c", KR, {1: "inflate", 5: "inflate"}),
        (
            "src/pkg/__init__.py",
            PYTHON,
            {
                1: ("module", "pkg"),
                3: ("module", "pkg.Session"),
                4: "pkg.Session.proxies",
                7: "pkg.Session.proxies.inner",
                10: "pkg.fetch",
            },
        ),
    ],
)
def test_each_line_maps_to_its_innermost_named_function_or_its_scope(
    path: str, text: str, probes: dict[int, object]
) -> None:
    for line, expected in probes.items():
        read = added(path, text, line)
        assert read.gaps == ()
        found = [s.symbol for s in read.symbols] + [
            ("module", m.scope) for m in read.module_changes
        ]
        assert found == ([] if expected is None else [expected]), line
        assert {s.side for s in read.symbols} | {m.side for m in read.module_changes} <= {"new"}


@pytest.mark.parametrize("suffix", [".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".tcc", ".HXX"])
def test_every_header_extension_is_read_as_c_or_cpp(suffix: str) -> None:
    [found] = added(f"include/box{suffix}", HEADER_CPP, 3).symbols
    assert (found.symbol, found.language) == ("ns::Box::get", "cpp")


def test_a_c_header_is_read_as_c() -> None:
    [found] = added("include/tls.h", C, 3).symbols
    assert (found.symbol, found.language) == ("ssl_verify", "c")


def test_c_the_grammar_and_the_brace_fallback_cannot_read_is_a_named_gap() -> None:
    broken = "int f(void) {\n    return 0;\n}\n#define X {\nint ) g (\n"
    read = added("src/bad.c", broken, 5)
    assert read.symbols == ()
    assert read.gaps == (f"{URL}: src/bad.c (new): line(s) 5 unparseable as c",)


def test_context_lines_and_a_c_declaration_change_as_the_regex_read_them() -> None:
    # ported from the regex extractor: a changed declaration names its function, context
    # lines name nothing
    text = "int ssl_verify(SSL *s,\n    int d) {\n    if (x) {\n        return f(x);\n    }\n}\n"
    patch = "@@ -1,2 +1,2 @@\n-int ssl_verify(SSL *s,\n+int ssl_verify(SSL *s,\n     int d) {"
    contents = {f"{PARENT}/a.c": text, f"{SHA}/a.c": text}
    read = synthetic([CommitFile(filename="a.c", patch=patch)], contents)
    assert functions(read) == [("ssl_verify", "c", "old", "a.c")]
    context = "@@ -3,2 +3,2 @@ if (x)\n     if (x) {\n         return f(x);"
    assert synthetic([CommitFile(filename="a.c", patch=context)], contents) == FixCommitRead()


def test_a_missing_c_grammar_is_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(changed_functions.syntax, "cpp_parser", lambda: None)
    [gap] = added("src/a.cpp", CPP, 6).gaps
    assert "tree-sitter-cpp" in gap and "won't import" in gap


@pytest.mark.parametrize("path", ["Tests/Unit/mod.py", "SPEC/helper.rb", "src/Test/java/A.java"])
def test_test_paths_are_skipped_whatever_their_case(path: str) -> None:
    read = synthetic([CommitFile(filename=path, patch=REMOVES_LINE_2)], {})
    assert read == FixCommitRead(
        gaps=(f"{URL}: only test files changed (1); the fix's code is elsewhere",)
    )


def test_a_java_class_ending_in_test_lowercase_is_source() -> None:
    text = "class Contest {\n    void f() {\n        g();\n    }\n}\n"
    assert [s.symbol for s in added("src/Contest.java", text, 3).symbols] == ["Contest#f"]


def test_an_uppercase_tsx_file_is_read_with_the_tsx_grammar() -> None:
    read = added("src/App.TSX", TSX, 1)
    assert ([s.symbol for s in read.symbols], read.gaps) == (["App"], ())


GO_GENERIC = """package store

func (m *Map[K, V]) Get(k K) V { return m.v }
func (*Map[K, List[V]]) Put() {}
func (s (Server)) Run() {}
"""


@pytest.mark.parametrize(
    ("line", "symbol"), [(3, "store.Map.Get"), (4, "store.Map.Put"), (5, "store.Server.Run")]
)
def test_a_go_method_is_named_by_its_receivers_type_without_type_arguments(
    line: int, symbol: str
) -> None:
    assert [s.symbol for s in added("store/map.go", GO_GENERIC, line).symbols] == [symbol]


STRUCT_CPP = "struct Box {\n    int get() const {\n        return 1;\n    }\n};\n"
STRUCT_C = "struct ops {\n    int (*get)(void);\n};\nint get(void) {\n    return 1;\n}\n"


@pytest.mark.parametrize(
    ("text", "line", "found"),
    [
        (STRUCT_CPP, 3, ("Box::get", "cpp")),
        ("struct Box : public Base {\n    int get();\n};\nint Box::get() {\n    return 1;\n}\n",
         5, ("Box::get", "cpp")),
        (STRUCT_C, 5, ("get", "c")),
    ],
)  # fmt: skip
def test_a_header_struct_with_member_functions_or_a_base_is_cpp(
    text: str, line: int, found: tuple[str, str]
) -> None:
    [symbol] = added("include/box.h", text, line).symbols
    assert (symbol.symbol, symbol.language) == found


def test_a_brace_fallback_name_is_low_confidence() -> None:
    found = {(s.symbol, s.confidence) for s in recorded("zlib-CVE-2022-37434").symbols}
    assert found == {("inflate", "low")}
    parsed = [s.confidence for s in recorded("exiv2-CVE-2021-29457").symbols]
    assert parsed == ["medium"]


@pytest.mark.parametrize("header", ["DEFINE_X(foo)", "LOCK(flag)"])
def test_a_macro_block_with_no_type_is_a_gap_not_a_function(header: str) -> None:
    text = f"{header} {{\n    int ) y;\n}}\n"
    read = added("src/m.c", text, 2)
    assert read.symbols == ()
    assert read.gaps == (f"{URL}: src/m.c (new): line(s) 2 unparseable as c",)


class Counting(Recorded):
    def __init__(self, commit: Commit, contents: dict[str, str]) -> None:
        super().__init__(commit, contents)
        self.commits, self.files = 0, []

    def commit(self, repo: HttpsRepoUrl, sha: str) -> Result[Commit]:
        self.commits += 1
        return super().commit(repo, sha)

    def file(self, repo: HttpsRepoUrl, path: RepoPath, sha: GitSha) -> Result[str | None]:
        self.files.append((str(sha), str(path)))
        return super().file(repo, path, sha)


def test_a_commit_and_each_file_text_are_read_once_per_reader() -> None:
    patch = (
        "@@ -1,6 +1,7 @@\n def a():\n-    return 1\n+    return 10\n \n \n def b():"
        "\n+    log()\n     return 2"
    )
    source = Counting(
        Commit(sha=SHA, parents=(PARENT,), files=(CommitFile(filename=PY, patch=patch),)),
        {f"{PARENT}/{PY}": MIXED, f"{SHA}/{PY}": MIXED_FIXED},
    )
    reader = ChangedFunctions(source)
    fix = FixCommit(host="h", repo="r", sha=SHA, url=URL)
    assert reader.read(REPO, fix) == reader.read(REPO, fix)
    assert (source.commits, sorted(source.files)) == (1, [(SHA, PY), (PARENT, PY)])


def test_a_rename_across_languages_reads_each_side_with_its_own_grammar() -> None:
    patch = "@@ -1,2 +1,2 @@\n-def parse(raw):\n-    return raw\n+def parse(raw)\n+  raw"
    read = synthetic(
        [CommitFile(filename="lib/parse.rb", previous_filename="lib/parse.py", patch=patch)],
        {
            f"{PARENT}/lib/parse.py": "def parse(raw):\n    return raw\n",
            f"{SHA}/lib/parse.rb": "def parse(raw)\n  raw\nend\n",
        },
    )
    assert functions(read) == [
        ("parse.parse", "python", "old", "lib/parse.py"),
        ("parse", "ruby", "new", "lib/parse.rb"),
    ]


def test_a_rename_from_an_unparsed_language_is_a_gap_on_the_old_side() -> None:
    patch = "@@ -1 +1 @@\n-fun parse() = 1\n+def parse(): return 1"
    read = synthetic(
        [CommitFile(filename="lib/parse.py", previous_filename="lib/Parse.kt", patch=patch)],
        {f"{SHA}/lib/parse.py": "def parse(): return 1\n"},
    )
    assert functions(read) == [("parse.parse", "python", "new", "lib/parse.py")]
    assert read.gaps == (f"{URL}: lib/Parse.kt (old): no parser for .kt files",)


def test_an_unparseable_replacement_is_a_gap_on_both_sides() -> None:
    broken = "int f(void) {{\n    return 0;\n}}\nint ) {} (\n"
    patch = "@@ -4 +4 @@\n-int ) g (\n+int ) h ("
    read = synthetic(
        [CommitFile(filename="src/bad.c", patch=patch)],
        {f"{PARENT}/src/bad.c": broken.format("g"), f"{SHA}/src/bad.c": broken.format("h")},
    )
    assert read.symbols == ()
    assert read.gaps == (
        f"{URL}: src/bad.c (old): line(s) 4 unparseable as c",
        f"{URL}: src/bad.c (new): line(s) 4 unparseable as c",
    )


def test_region_kinds_are_a_closed_string_set() -> None:
    assert issubclass(changed_functions._Kind, StrEnum)
    assert [k.value for k in changed_functions._Kind] == ["function", "scope", "test", "unparsed"]
