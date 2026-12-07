"""TDD tests for ast-context-slicer v0.6.0: C/C++/Shell spans, --with-deps, --manifest."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ast_context_slicer import (
    extract_symbols,
    resolve_python_deps,
    slice_from_diff,
    slice_path,
    slice_python_code,
)
from ast_context_slicer.cli import main

SAMPLE_C = """\
#include <stdio.h>
#include <stddef.h>

#define MAX_BUF 1024

typedef struct Header {
    int magic;
    size_t len;
} Header;

static inline size_t parse_header(const char *buf) {
    /* ignore fake brace { in block comment */
    if (buf == NULL) {
        return 0;
    }
    return 42;
}

int main(int argc, char **argv)
{
    for (int i = 0; i < argc; i++) {
        puts(argv[i]);
    }
    return (int)parse_header("ok");
}
"""

SAMPLE_CPP = """\
#include <string>

namespace engine {
template <typename T>
class Box {
public:
    T value;
};

std::string Box::describe(int code) const {
    if (code < 0) {
        return "err";
    }
    return "ok";
}
}
"""

SAMPLE_SH = """\
#!/usr/bin/env bash
source ./common.sh

setup_env() {
    export APP_ENV="prod"
    echo "ready"
}

function deploy_app {
    if [ -d dist ]; then
        echo "deploying"
    fi
    return 0
}
"""

SAMPLE_DEPS_PY = '''"""Dependency expansion fixture."""

BIG_TABLE: dict[str, str] = {
    "alpha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "beta": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "gamma": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
}

UNUSED_TABLE = {
    "u1": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "u2": "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy",
}


def leaf_helper(x: int) -> int:
    marker_leaf = x + 100
    return marker_leaf


def mid_helper(x: int) -> int:
    marker_mid = leaf_helper(x)
    return marker_mid + len(BIG_TABLE)


def untouched_fn() -> str:
    return "never_expand_me"


def shadowed_caller(leaf_helper) -> int:
    return leaf_helper(7)


def ping(n: int) -> int:
    return pong(n - 1) if n > 0 else 0


def pong(n: int) -> int:
    return ping(n - 1) if n > 0 else 1


class Worker:
    def _validate(self, v: int) -> bool:
        marker_val = v > 0
        return marker_val

    def _unused_method(self) -> int:
        marker_unused = 999
        return marker_unused

    def run(self, v: int) -> int:
        if not self._validate(v):
            return 0
        return mid_helper(v)
'''


def test_c_cpp_symbols_allman_braces_and_target_slice(tmp_path: Path) -> None:
    c_file = tmp_path / "parser.c"
    c_file.write_text(SAMPLE_C, encoding="utf-8")

    syms = extract_symbols(str(c_file))
    by_name = {s.name: s for s in syms}
    assert "Header" in by_name
    assert "parse_header" in by_name
    assert "main" in by_name
    # Control flow keywords must never be extracted as declarations.
    assert not ({"if", "for", "return"} & set(by_name))
    assert by_name["parse_header"].start_line == 11
    assert by_name["parse_header"].end_line == 17
    assert by_name["main"].start_line == 19
    assert by_name["main"].end_line == 25

    res = slice_path(str(c_file), target="parse_header", line_numbers=True)
    assert "return 42;" in res.content
    assert "puts(argv[i]);" not in res.content

    cpp_file = tmp_path / "box.cpp"
    cpp_file.write_text(SAMPLE_CPP, encoding="utf-8")
    cpp_names = {s.name for s in extract_symbols(str(cpp_file))}
    assert {"engine", "Box", "Box::describe"} <= cpp_names or {"engine", "Box", "describe"} <= cpp_names


def test_shell_functions_and_diff_slicing(tmp_path: Path) -> None:
    sh_file = tmp_path / "deploy.sh"
    sh_file.write_text(SAMPLE_SH, encoding="utf-8")

    syms = extract_symbols(str(sh_file))
    by_name = {s.name: s for s in syms}
    assert "setup_env" in by_name
    assert "deploy_app" in by_name
    assert by_name["setup_env"].start_line == 4
    assert by_name["setup_env"].end_line == 7
    assert by_name["deploy_app"].start_line == 9
    assert by_name["deploy_app"].end_line == 14

    diff = (
        "diff --git a/deploy.sh b/deploy.sh\n"
        "--- a/deploy.sh\n"
        "+++ b/deploy.sh\n"
        "@@ -11,1 +11,1 @@\n"
        "-        echo old\n"
        "+        echo \"deploying\"\n"
    )
    results = slice_from_diff(diff, root=tmp_path)
    assert len(results) == 1
    assert 'echo "deploying"' in results[0].content
    assert 'export APP_ENV="prod"' not in results[0].content


def test_python_with_deps_depth_shadowing_and_cycles() -> None:
    deps_d1 = resolve_python_deps(SAMPLE_DEPS_PY, ["Worker.run"], depth=1)
    assert "Worker.run" in deps_d1
    assert "Worker._validate" in deps_d1
    assert "mid_helper" in deps_d1
    assert "leaf_helper" not in deps_d1
    assert "Worker._unused_method" not in deps_d1

    deps_d2 = resolve_python_deps(SAMPLE_DEPS_PY, ["Worker.run"], depth=2)
    assert "leaf_helper" in deps_d2
    assert "BIG_TABLE" in deps_d2
    assert "UNUSED_TABLE" not in deps_d2
    assert "untouched_fn" not in deps_d2

    # Parameter shadowing must not pull in top-level leaf_helper.
    shadow = resolve_python_deps(SAMPLE_DEPS_PY, ["shadowed_caller"], depth=1)
    assert shadow == ("shadowed_caller",)

    # Mutual recursion must terminate cleanly.
    cyc = resolve_python_deps(SAMPLE_DEPS_PY, ["ping"], depth=5)
    assert set(cyc) == {"ping", "pong"}

    sliced_d1 = slice_python_code(SAMPLE_DEPS_PY, target="Worker.run", with_deps=True, deps_depth=1)
    assert "marker_val = v > 0" in sliced_d1
    assert "marker_mid = leaf_helper(x)" in sliced_d1
    assert "marker_leaf" not in sliced_d1
    assert "marker_unused" not in sliced_d1
    assert "never_expand_me" not in sliced_d1

    sliced_d2 = slice_python_code(SAMPLE_DEPS_PY, target="Worker.run", with_deps=True, deps_depth=2)
    assert "marker_leaf = x + 100" in sliced_d2
    assert "'alpha'" in sliced_d2
    assert "'u1'" not in sliced_d2


def test_cli_with_deps_manifest_and_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = tmp_path / "worker.py"
    mod.write_text(SAMPLE_DEPS_PY, encoding="utf-8")

    rc = main([str(mod), "-t", "Worker.run", "--with-deps", "--manifest"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["total_files"] == 1
    assert payload["total_estimated_tokens"] > 0
    entry = payload["files"][0]
    assert entry["estimated_tokens"] > 0
    assert entry["byte_length"] == len(entry["content"].encode("utf-8"))
    sym_names = {s["name"] for s in entry["symbols"]}
    assert {"Worker", "Worker.run", "mid_helper"} <= sym_names
    assert "marker_val = v > 0" in entry["content"]
    assert "marker_mid = leaf_helper(x)" in entry["content"]

    rc_bad = main([str(mod), "--deps-depth", "0"])
    assert rc_bad == 1
    assert "positive integer" in capsys.readouterr().err

    # Budgeted manifest + --deps-depth implies --with-deps
    rc_bud = main([str(mod), "-t", "run", "--deps-depth", "2", "--max-tokens", "500", "--manifest"])
    assert rc_bud == 0
    bud = json.loads(capsys.readouterr().out)
    assert bud["max_tokens"] == 500
    assert bud["budget_estimated_tokens"] <= 500

    # Direct class-attribute method call, *args/**kwargs shadowing, depth=0, and invalid syntax
    edge_src = (
        "def h(): return 1\n"
        "class C:\n"
        "    @staticmethod\n"
        "    def m(*h, **k): return len(h) + len(k)\n"
        "def caller(): return C.m()\n"
    )
    assert "C.m" in resolve_python_deps(edge_src, "caller", depth=1)
    assert "h" not in resolve_python_deps(edge_src, "C.m", depth=1)
    assert resolve_python_deps(edge_src, "caller", depth=0) == ("caller",)
    assert resolve_python_deps("def broken(:", "broken", depth=1) == ("broken",)
