"""Tests for ast-context-slicer v0.13.0: AST dead-code detector & Java/Kotlin/C++ profiles."""

from __future__ import annotations

import json
from pathlib import Path

from ast_context_slicer import (
    AstSlicerMcpServer,
    __version__,
    extract_symbols,
    find_dead_symbols,
    format_dead_code_text,
    slice_path,
)
from ast_context_slicer.cli import main as cli_main
from ast_context_slicer.lang_profiles import detect_lang


def _make_sample_project(root: Path) -> None:
    (root / "pyproject.toml").write_text(
        '[project]\nname = "demo"\n[project.scripts]\ndemo-cli = "pkg.app:run_cli"\n',
        encoding="utf-8",
    )
    pkg = root / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text('from .core import exported_via_init\n', encoding="utf-8")
    (pkg / "app.py").write_text(
        '''from __future__ import annotations
from .core import AliveClass, used_helper


def run_cli() -> int:
    obj = AliveClass()
    fn = getattr(obj, "dynamic_hook")
    return fn() + used_helper()


def main() -> int:
    return run_cli()
''',
        encoding="utf-8",
    )
    (pkg / "core.py").write_text(
        '''from __future__ import annotations
import ast

__all__ = ["exported_by_all"]
__all__ += ["exported_aug"]


def exported_by_all() -> int:
    return 1


def exported_aug() -> int:
    return 2


def exported_via_init() -> int:
    return 3


def used_helper(x: "ForwardOnlyModel | None" = None) -> int:
    return 42 if x is None else 1


class ForwardOnlyModel:
    pass


def _dead_private_helper(n: int) -> int:
    return n * 2


def orphan_public_fn() -> str:
    return "never called"


def self_recursive_orphan(n: int) -> int:
    return 0 if n <= 0 else self_recursive_orphan(n - 1)


class SelfOnlyClass:
    def clone(self) -> "SelfOnlyClass":
        return SelfOnlyClass()


class AliveClass:
    def __repr__(self) -> str:
        return "AliveClass()"

    def dynamic_hook(self) -> int:
        return self._alive_priv()

    def _alive_priv(self) -> int:
        return 7

    def _dead_priv_method(self) -> int:
        return 99

    def unused_public_method(self) -> int:
        return 123

    @property
    def label(self) -> str:
        return "ok"


class MyVisitor(ast.NodeVisitor):
    def visit_Name(self, node: ast.Name) -> None:
        self.generic_visit(node)


def route(path: str):
    return lambda fn: fn


@route("/health")
def health_endpoint() -> str:
    return "ok"
''',
        encoding="utf-8",
    )
    tests_dir = root / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_demo.py").write_text(
        '''from pkg.core import MyVisitor


def test_visitor_exists() -> None:
    assert MyVisitor is not None
''',
        encoding="utf-8",
    )


def test_dead_code_cross_file_precision_and_self_recursion(tmp_path: Path) -> None:
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (0, 13, 0)
    _make_sample_project(tmp_path)

    rep = find_dead_symbols([tmp_path], root=tmp_path)
    by_name = {s.name: s for s in rep.dead_symbols}

    assert "_dead_private_helper" in by_name
    assert by_name["_dead_private_helper"].confidence == "high"
    assert by_name["_dead_private_helper"].reason == "no_references"

    assert "orphan_public_fn" in by_name
    assert by_name["orphan_public_fn"].confidence == "medium"

    assert "self_recursive_orphan" in by_name
    assert by_name["self_recursive_orphan"].reason == "self_recursive_only"

    assert "SelfOnlyClass" in by_name
    assert by_name["SelfOnlyClass"].reason == "self_recursive_only"

    assert "AliveClass._dead_priv_method" in by_name
    assert by_name["AliveClass._dead_priv_method"].confidence == "high"

    # Zero false positives on alive, exported, entrypoint, decorated, protocol, or test symbols.
    must_be_alive = {
        "run_cli",
        "main",
        "exported_by_all",
        "exported_aug",
        "exported_via_init",
        "used_helper",
        "ForwardOnlyModel",
        "AliveClass",
        "AliveClass._alive_priv",
        "AliveClass.dynamic_hook",
        "AliveClass.label",
        "AliveClass.unused_public_method",
        "MyVisitor",
        "MyVisitor.visit_Name",
        "health_endpoint",
        "test_visitor_exists",
    }
    assert not (must_be_alive & set(by_name))
    assert rep.skipped_exported >= 3
    assert rep.reclaimable_lines > 0

    # include_methods=True catches unused public method; min_confidence="high" filters medium out.
    rep_methods = find_dead_symbols([tmp_path], root=tmp_path, include_methods=True)
    assert "AliveClass.unused_public_method" in {s.name for s in rep_methods.dead_symbols}

    rep_high = find_dead_symbols([tmp_path], root=tmp_path, min_confidence="high")
    assert all(s.confidence == "high" for s in rep_high.dead_symbols)
    assert "_dead_private_helper" in {s.name for s in rep_high.dead_symbols}
    assert "orphan_public_fn" not in {s.name for s in rep_high.dead_symbols}

    # include_exports=True exposes __all__ / entrypoint functions that have no internal callers.
    rep_exp = find_dead_symbols([tmp_path], root=tmp_path, include_exports=True)
    assert "exported_by_all" in {s.name for s in rep_exp.dead_symbols}

    text = format_dead_code_text(rep)
    assert "# Dead-Code Audit" in text
    assert "_dead_private_helper" in text


def test_dead_code_cli_sarif_and_fail_exit_code(tmp_path: Path, capsys) -> None:
    _make_sample_project(tmp_path)

    rc = cli_main(["--dead-code", "--sarif", "--fail-on-dead", "--root", str(tmp_path), str(tmp_path)])
    assert rc == 2
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "ast-context-slicer"
    assert driver["version"] == __version__
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert {"ACS-DEAD-001", "ACS-DEAD-002"} <= rule_ids

    clean_dir = tmp_path / "clean_pkg"
    clean_dir.mkdir()
    (clean_dir / "clean.py").write_text("def _hi() -> int:\n    return 1\n\ndef main() -> int:\n    return _hi()\n", encoding="utf-8")
    rc_clean = cli_main(["--dead-code", "--fail-on-dead", str(clean_dir)])
    assert rc_clean == 0
    assert "No unused symbols detected." in capsys.readouterr().out


def test_dead_code_mcp_tool_json_sarif_and_jail(tmp_path: Path) -> None:
    _make_sample_project(tmp_path)
    srv = AstSlicerMcpServer(root=tmp_path)

    tools = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    tool_names = {t["name"] for t in tools}
    assert len(tools) >= 13
    assert "find_dead_symbols" in tool_names

    res_json = srv.call_tool("find_dead_symbols", {"paths": ["."], "min_confidence": "high"})
    assert res_json["isError"] is False
    payload = json.loads(res_json["content"][0]["text"])
    assert payload["dead_count"] >= 2
    assert all(s["confidence"] == "high" for s in payload["dead_symbols"])

    res_sarif = srv.call_tool("find_dead_symbols", {"paths": ["."], "format": "sarif"})
    assert res_sarif["isError"] is False
    sarif = json.loads(res_sarif["content"][0]["text"])
    assert sarif["version"] == "2.1.0"

    res_escape = srv.call_tool("find_dead_symbols", {"paths": ["../../etc"]})
    assert res_escape["isError"] is True


def test_java_text_blocks_records_and_methods(tmp_path: Path) -> None:
    assert detect_lang(".java") == "java"
    java_src = '''package demo;

public sealed interface Job permits BatchJob {
    void run();
}

public record BatchJob(String id) implements Job {
    public String renderTemplate() {
        String block = """
            {
                "fake_brace": "}"
            }
            """;
        return block + id;
    }

    public void run() {
        System.out.println(renderTemplate());
    }
}
'''
    p = tmp_path / "BatchJob.java"
    p.write_text(java_src, encoding="utf-8")
    syms = {s.name: (s.kind, s.start_line, s.end_line) for s in extract_symbols(str(p))}
    assert syms["Job"][0] == "interface"
    assert syms["BatchJob"][0] == "record"
    assert syms["renderTemplate"][0] == "method"
    # Triple-quoted text block with fake `}` must NOT terminate renderTemplate prematurely.
    assert syms["renderTemplate"][2] == 15

    sliced = slice_path(str(p), max_lines=5, target="renderTemplate")
    assert "return block + id;" in sliced.content
    assert "System.out.println" not in sliced.content


def test_kotlin_raw_strings_extensions_and_companion(tmp_path: Path) -> None:
    assert detect_lang(".kt") == "kotlin"
    kt_src = '''package app.sync

sealed interface SyncState
data class SyncItem(val id: String)

class SyncEngine {
    companion object Factory {
        fun create(): SyncEngine = SyncEngine()
    }

    suspend fun runSync(item: SyncItem): String {
        val raw = """
            { "not_a_closing_brace": "}" }
        """.trimIndent()
        return raw + item.id
    }
}

fun String.toSlug(): String {
    return this.lowercase().replace(" ", "-")
}
'''
    p = tmp_path / "SyncEngine.kt"
    p.write_text(kt_src, encoding="utf-8")
    syms = {s.name: (s.kind, s.start_line, s.end_line) for s in extract_symbols(str(p))}
    assert "SyncState" in syms
    assert "SyncItem" in syms
    assert "Factory" in syms
    assert syms["runSync"][2] == 16
    assert "String.toSlug" in syms

    sliced = slice_path(str(p), max_lines=5, target="toSlug")
    assert 'this.lowercase().replace(" ", "-")' in sliced.content


def test_cpp_raw_strings_templates_destructors_and_struct_return(tmp_path: Path) -> None:
    assert detect_lang(".cpp") == "cpp"
    assert detect_lang(".h") == "cpp"
    cpp_src = '''#include <string>

inline namespace core::net {

enum class Mode { Fast, Safe };

template <typename T>
class Ring final {
public:
    Ring() {}
    ~Ring() noexcept {
        cleanup();
    }
    std::string schema() const {
        const char* js = R"json({
            "brace": "}"
        })json";
        return js;
    }
};

struct Header parse_raw(const char* buf) {
    return {};
}

}
'''
    p = tmp_path / "ring.cpp"
    p.write_text(cpp_src, encoding="utf-8")
    syms = {s.name: (s.kind, s.start_line, s.end_line) for s in extract_symbols(str(p))}
    assert "core::net" in syms
    assert "Mode" in syms
    assert "Ring" in syms
    assert "~Ring" in syms
    assert "schema" in syms
    # C++11 raw string `R"json(...)json"` containing `}` must NOT close schema() early.
    assert syms["schema"][2] == 19
    # `struct Header parse_raw(...)` must be extracted as function `parse_raw`, NOT `struct Header`.
    assert "parse_raw" in syms
    assert "Header" not in syms

    sliced = slice_path(str(p), max_lines=5, target="schema")
    assert "return js;" in sliced.content
