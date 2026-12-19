"""Tests for controlled unfolding, comment-preserving span splicing, and MCP unfold_symbol."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from ast_context_slicer import (
    AstSlicerMcpServer,
    slice_file,
    slice_python_code,
    slice_python_controlled,
    unfold_file_symbols,
    unfold_python_symbols,
)
from ast_context_slicer.cli import main

SAMPLE_PY = '''\
# SECURITY: module-level invariant comment
from __future__ import annotations

# NOTE: oversized lookup table should fold unless targeted
BIG_TABLE: dict[str, int] = {
    "alpha": 1,
    "beta": 2,
    "gamma": 3,
    "delta": 4,
    "epsilon": 5,
    "zeta": 6,
    "eta": 7,
    "theta": 8,
    "iota": 9,
    "kappa": 10,
}

SMALL_FLAG = True  # keep concise constants verbatim


def _validate(raw: str) -> str:
    # INTERNAL_SECRET_VALIDATE_COMMENT must not leak when folded
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("empty")
    return cleaned


def _scale(
    value: int,
    options: dict[str, int] = {"factor": 2},
) -> dict[str, int]:  # noqa: B006
    """Scale a value using options."""
    # INTERNAL_SECRET_SCALE_COMMENT must not leak when folded
    factor = options.get("factor", 1)
    return {"scaled": value * factor}


def one_liner(x: int) -> int: return x + 1  # INTERNAL_ONELINER_COMMENT


class Service:
    """Core service handler."""

    # --- Public entrypoints ---
    def run(self, raw: str) -> dict[str, int]:
        """Run pipeline."""
        # SECURITY: validate before scaling
        clean = _validate(raw)
        return self._finish(len(clean))

    async def _finish(self, count: int) -> dict[str, int]:
        # INTERNAL_FINISH_COMMENT must not leak when folded
        return _scale(count)
'''


def test_default_slicer_remains_compact_without_comments() -> None:
    out = slice_python_code(SAMPLE_PY)
    assert "# SECURITY:" not in out
    assert "def _validate" in out
    assert "def run" in out


def test_preserve_comments_keeps_outer_and_hides_folded_body_comments() -> None:
    out = slice_python_code(SAMPLE_PY, preserve_comments=True)
    ast.parse(out)  # Must remain valid Python syntax
    assert "# SECURITY: module-level invariant comment" in out
    assert "# NOTE: oversized lookup table" in out
    assert "# keep concise constants verbatim" in out
    assert "# --- Public entrypoints ---" in out
    assert "# noqa: B006" in out
    assert '"""Scale a value using options."""' in out
    # Folded body comments must NEVER leak out
    assert "INTERNAL_SECRET_VALIDATE_COMMENT" not in out
    assert "INTERNAL_SECRET_SCALE_COMMENT" not in out
    assert "INTERNAL_ONELINER_COMMENT" not in out
    assert "INTERNAL_FINISH_COMMENT" not in out
    assert "# SECURITY: validate before scaling" not in out
    # Oversized table folded unless targeted
    assert "BIG_TABLE: dict[str, int] = ..." in out
    assert '"kappa": 10' not in out


def test_unfold_target_method_preserves_body_comments_and_emits_hints() -> None:
    out = slice_python_code(
        SAMPLE_PY,
        target="Service.run",
        preserve_comments=True,
        unfold_hints=True,
        line_numbers=True,
    )
    ast.parse(out)
    # Target unfolded verbatim with internal comment
    assert "# SECURITY: validate before scaling" in out
    assert "clean = _validate(raw)" in out
    # Sibling method stays folded with unfold hint + calls
    assert "# unfold: Service._finish (" in out
    assert "calls: _scale" in out
    assert "INTERNAL_FINISH_COMMENT" not in out
    # Folded helper has unfold hint
    assert "# unfold: _validate (" in out
    assert "# unfold: _scale (" in out
    assert "# unfold: one_liner (" in out
    # Signature line with existing noqa comment keeps valid syntax and attaches [L..] cleanly
    assert "# noqa: B006 [L" in out
    # Footer suggests next unfold candidates directly referenced by Service.run
    assert "# [Next unfold candidates:" in out
    assert "_validate (L" in out
    assert "Service._finish (L" in out


def test_unfold_whole_class_keeps_all_methods_and_comments() -> None:
    out = slice_python_controlled(SAMPLE_PY, target="Service", unfold_hints=True)
    ast.parse(out)
    assert "# SECURITY: validate before scaling" in out
    assert "INTERNAL_FINISH_COMMENT" in out
    assert "# unfold: Service.run" not in out
    assert "# unfold: Service._finish" not in out
    assert "# unfold: _validate (" in out


def test_unfold_targeted_oversized_table() -> None:
    out = slice_python_controlled(SAMPLE_PY, target="BIG_TABLE", unfold_hints=True)
    ast.parse(out)
    assert '"kappa": 10' in out
    assert "BIG_TABLE: dict[str, int] = ..." not in out


def test_syntax_error_fallback_in_controlled_mode() -> None:
    bad = "def broken(:\n    pass\n"
    out = slice_python_code(bad, preserve_comments=True, unfold_hints=True)
    assert out.startswith("# [AST Slicer Error:")


def test_unfold_python_symbols_returns_verbatim_and_next_refs() -> None:
    items = unfold_python_symbols(SAMPLE_PY, ["Service.run", "BIG_TABLE"])
    assert [it.name for it in items] == ["BIG_TABLE", "Service.run"]
    table_item, run_item = items
    assert table_item.kind == "assign"
    assert '"kappa": 10' in table_item.source
    assert run_item.kind == "def"
    assert "# SECURITY: validate before scaling" in run_item.source
    assert "_validate" in run_item.referenced_symbols
    assert "Service._finish" in run_item.referenced_symbols


def test_unfold_file_symbols_supports_non_python_rust(tmp_path: Path) -> None:
    rs_file = tmp_path / "engine.rs"
    rs_file.write_text(
        "// safety note\npub fn compute(x: i32) -> i32 {\n    // inner comment\n    x * 2\n}\n\n"
        "fn helper() -> i32 {\n    1\n}\n",
        encoding="utf-8",
    )
    items = unfold_file_symbols(rs_file, ["compute"])
    assert len(items) == 1
    assert items[0].name == "compute"
    assert "// inner comment" in items[0].source
    assert "fn helper" not in items[0].source


def test_cli_preserve_comments_and_unfold_hints(tmp_path: Path, capsys: object) -> None:
    src = tmp_path / "svc.py"
    src.write_text(SAMPLE_PY, encoding="utf-8")
    rc = main([str(src), "-t", "Service.run", "--preserve-comments", "--unfold-hints", "-n"])
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "# SECURITY: validate before scaling" in captured.out
    assert "# unfold: _validate (" in captured.out
    assert "# [Next unfold candidates:" in captured.out

    # slice_file programmatic API
    rendered = slice_file(str(src), target="Service.run", preserve_comments=True, unfold_hints=True)
    assert "# unfold: _scale (" in rendered


def test_mcp_unfold_symbol_and_controlled_slice(tmp_path: Path) -> None:
    src = tmp_path / "svc.py"
    src.write_text(SAMPLE_PY, encoding="utf-8")
    server = AstSlicerMcpServer(root=tmp_path)

    # tools/list includes unfold_symbol
    resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert resp is not None
    names = [t["name"] for t in resp["result"]["tools"]]
    assert "unfold_symbol" in names

    # slice_context supports preserve_comments + unfold_hints
    sliced = server.call_tool(
        "slice_context",
        {
            "paths": ["svc.py"],
            "target": ["Service.run"],
            "preserve_comments": True,
            "unfold_hints": True,
        },
    )
    assert not sliced["isError"]
    text = sliced["content"][0]["text"]
    assert "# SECURITY: validate before scaling" in text
    assert "# unfold: Service._finish (" in text

    # unfold_symbol returns verbatim source + next candidates (text & json)
    unfolded_txt = server.call_tool(
        "unfold_symbol",
        {"file_path": "svc.py", "symbols": ["Service.run"]},
    )
    assert not unfolded_txt["isError"]
    utxt = unfolded_txt["content"][0]["text"]
    assert "# SECURITY: validate before scaling" in utxt
    assert "Service._finish" in utxt

    unfolded_json = server.call_tool(
        "unfold_symbol",
        {"file_path": "svc.py", "symbols": ["Service.run"], "format": "json"},
    )
    assert not unfolded_json["isError"]
    payload = json.loads(unfolded_json["content"][0]["text"])
    assert payload["count"] == 1
    assert payload["symbols"][0]["name"] == "Service.run"
    assert "_validate" in payload["symbols"][0]["referenced_symbols"]

    # Path traversal rejected fail-closed
    escaped = server.call_tool(
        "unfold_symbol",
        {"file_path": "../outside.py", "symbols": ["foo"]},
    )
    assert escaped["isError"]


def test_comment_between_def_and_docstring_does_not_leak() -> None:
    code = '''\
def guarded(x: int) -> int:
    # SECRET_BETWEEN_DEF_AND_DOCSTRING
    """Public contract."""
    # SECRET_AFTER_DOCSTRING
    return x * 2
'''
    out = slice_python_controlled(code, unfold_hints=True)
    ast.parse(out)
    assert '"""Public contract."""' in out
    assert "SECRET_BETWEEN_DEF_AND_DOCSTRING" not in out
    assert "SECRET_AFTER_DOCSTRING" not in out
    assert "# unfold: guarded (" in out


def test_decorated_multiline_and_diff_stdin_preserve_comments(tmp_path: Path, monkeypatch: object, capsys: object) -> None:
    import io

    src = tmp_path / "mod.py"
    src.write_text(
        "# MODULE HEADER\n"
        "def dec(fn):\n"
        "    return fn\n\n"
        "@dec  # KEEP_DECORATOR_COMMENT\n"
        "def alpha(\n"
        "    x: int,\n"
        ") -> int:\n"
        "    # ALPHA_INTERNAL\n"
        "    return x + 1\n\n"
        "def beta(y: int) -> int:\n"
        "    # BETA_INTERNAL\n"
        "    return alpha(y)\n",
        encoding="utf-8",
    )
    diff = "--- a/mod.py\n+++ b/mod.py\n@@ -12,3 +12,3 @@\n def beta(y: int) -> int:\n-    return alpha(y)\n+    return alpha(y) + 1\n"
    monkeypatch.setattr("sys.stdin", io.StringIO(diff))  # type: ignore[attr-defined]
    rc = main([str(tmp_path), "--diff-stdin", "--preserve-comments", "--unfold-hints", "-n"])
    assert rc == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "# KEEP_DECORATOR_COMMENT" in out
    assert "# BETA_INTERNAL" in out
    assert "ALPHA_INTERNAL" not in out
    assert "# unfold: alpha (" in out
    assert "# [Next unfold candidates: alpha (" in out


def test_cross_imports_forwards_preserve_comments_and_unfold_hints(tmp_path: Path) -> None:
    from ast_context_slicer import slice_with_cross_imports

    (tmp_path / "lib.py").write_text(
        "# LIB_TOP_COMMENT\n"
        "def used_fn() -> int:\n"
        "    # USED_BODY_COMMENT\n"
        "    return 42\n\n"
        "def unused_fn() -> int:\n"
        "    # UNUSED_SECRET_COMMENT\n"
        "    return 0\n",
        encoding="utf-8",
    )
    entry = tmp_path / "app.py"
    entry.write_text(
        "from lib import used_fn\n\n"
        "def run() -> int:\n"
        "    # APP_COMMENT\n"
        "    return used_fn()\n",
        encoding="utf-8",
    )
    results = slice_with_cross_imports(
        entry,
        target="run",
        root=tmp_path,
        preserve_comments=True,
        unfold_hints=True,
    )
    by_name = {Path(r.path).name: r.content for r in results}
    assert "# APP_COMMENT" in by_name["app.py"]
    assert "# LIB_TOP_COMMENT" in by_name["lib.py"]
    assert "# USED_BODY_COMMENT" in by_name["lib.py"]
    assert "UNUSED_SECRET_COMMENT" not in by_name["lib.py"]
    assert "# unfold: unused_fn (" in by_name["lib.py"]

