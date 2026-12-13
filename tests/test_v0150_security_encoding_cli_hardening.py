"""TDD tests for v0.15.0 security, BOM/binary encoding, git diff, fallback, MCP, and CLI hardening."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest

from ast_context_slicer.cli import main as cli_main
from ast_context_slicer.cross_deps import slice_with_cross_imports
from ast_context_slicer.diff_budget import parse_unified_diff, run_git_diff, slice_from_diff
from ast_context_slicer.discovery import iter_source_files
from ast_context_slicer.fallback import extract_fallback_symbols, slice_text_fallback
from ast_context_slicer.mcp_server import AstSlicerMcpServer, read_mcp_message
from ast_context_slicer.slicer import extract_symbols, slice_path, slice_python_code


# 1. UTF-8 BOM, embedded NUL, and extensionless binary files
def test_utf8_bom_python_file_slices_and_extracts_symbols_cleanly(tmp_path: Path) -> None:
    bom_py = tmp_path / "bom_mod.py"
    bom_py.write_bytes(b"\xef\xbb\xbfdef greet(name: str) -> str:\n    return f'hi {name}'\n")

    res = slice_path(str(bom_py))
    assert "AST Slicer Error" not in res.content
    assert "def greet(name: str) -> str:" in res.content

    syms = extract_symbols(str(bom_py))
    assert [s.name for s in syms] == ["greet"]

    direct = slice_python_code("\ufeffdef f():\n    return 1\n")
    assert "AST Slicer Error" not in direct
    assert "def f():" in direct


def test_python_nul_byte_does_not_crash_and_extensionless_binary_skipped(tmp_path: Path) -> None:
    # Direct NUL byte in string should not raise uncaught ValueError
    out = slice_python_code("def f():\n    x = 1\x00\n")
    assert "AST Slicer Error" in out

    # Extensionless ELF/binary file in directory must be skipped by iter_source_files
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (ws / "tool_bin").write_bytes(b"\x7fELF\x02\x01\x01\x00\x00\x00binary_payload")

    found = iter_source_files([ws])
    assert [p.name for p in found] == ["app.py"]


# 2. Git diff octal-UTF8 path decoding, NUL guard, config hardening & MCP ceiling jail
def test_parse_unified_diff_decodes_git_octal_utf8_paths_and_ignores_nul(tmp_path: Path) -> None:
    # "src/тест.py" in git octal escaping
    raw_octal = '--- "a/src/\\321\\202\\320\\265\\321\\201\\321\\202.py"\n+++ "b/src/\\321\\202\\320\\265\\321\\201\\321\\202.py"\n@@ -1,1 +1,1 @@\n+x = 1\n'
    parsed = parse_unified_diff(raw_octal)
    assert parsed == {"src/тест.py": [(1, 1)]}

    # NUL byte in diff path must not raise uncaught ValueError
    nul_diff = "--- a/bad\x00.py\n+++ b/bad\x00.py\n@@ -1,1 +1,1 @@\n+x = 1\n"
    assert slice_from_diff(nul_diff, root=tmp_path) == []


def test_run_git_diff_passes_noprefix_and_mcp_ceiling_blocks_parent_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    run_git_diff(root=tmp_path, ref="HEAD")
    diff_cmd = seen_cmds[-1]
    assert "diff.noprefix=false" in diff_cmd
    assert "diff.mnemonicPrefix=false" in diff_cmd
    assert "core.quotePath=false" in diff_cmd

    # Restore real subprocess for MCP jail ceiling test: parent has .git, child jail does NOT
    monkeypatch.undo()
    parent = tmp_path / "outer_repo"
    child = parent / "jailed_sub"
    child.mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=parent, check=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=parent, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=parent, check=True)
    (child / "a.py").write_text("def a():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=parent, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=parent, check=True)
    (child / "a.py").write_text("def a():\n    return 2\n", encoding="utf-8")

    srv = AstSlicerMcpServer(root=child)
    res = srv.call_tool("slice_git_diff", {"path": "."})
    assert res["isError"] is True


# 3. Cross-import explicit root confinement
def test_slice_with_cross_imports_rejects_entry_escaping_explicit_root(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("def leak():\n    return 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="escapes"):
        slice_with_cross_imports(outside, root=root)


# 4. Fallback multi-line block comments & non-positive max_lines guard
def test_fallback_multiline_block_comment_and_invalid_max_lines() -> None:
    c_code = (
        "/*\n"
        " * fake_comment_fn() {\n"
        " *   still inside comment\n"
        " */\n"
        "int real_fn(int x) {\n"
        "    return x + 1;\n"
        "}\n"
    )
    syms = extract_fallback_symbols(c_code)
    names = [name for _, name, _, _ in syms]
    assert names == ["real_fn"]

    sliced = slice_text_fallback(c_code, max_lines=50, target="real_fn")
    assert "int real_fn(int x)" in sliced
    assert "fake_comment_fn" not in sliced

    with pytest.raises(ValueError, match="positive"):
        slice_text_fallback("a\nb\nc\n", max_lines=0)
    with pytest.raises(ValueError, match="positive"):
        slice_text_fallback("a\nb\nc\n", max_lines=-5)


# 5. MCP strict bool/str/list validation & duplicate Content-Length / truncated body / notifications
def test_mcp_strict_arg_types_and_framing_hardening(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("def foo():\n    return 1\n", encoding="utf-8")
    srv = AstSlicerMcpServer(root=tmp_path)

    for bad_call in (
        ("slice_context", {"paths": ["a.py"], "with_deps": "false"}),
        ("slice_context", {"paths": ["a.py"], "line_numbers": "false"}),
        ("slice_context", {"paths": ["a.py"], "only_matching": "false"}),
        ("slice_context", {"paths": True}),
        ("slice_context", {"paths": [123]}),
        ("list_symbols", {"paths": ["a.py"], "query": ["foo"]}),
        ("find_callers", {"symbol": 123, "paths": ["a.py"]}),
    ):
        res = srv.call_tool(bad_call[0], bad_call[1])
        assert res["isError"] is True, f"Expected isError=True for {bad_call}"

    # JSON-RPC notification (no id) for unknown method must return None
    assert srv.handle_request({"jsonrpc": "2.0", "method": "notifications/unknown"}) is None
    assert srv.handle_request({"jsonrpc": "2.0", "method": "custom/notify"}) is None

    # Duplicate Content-Length header must fail
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
    dup = f"Content-Length: {len(body)}\r\nContent-Length: 99\r\n\r\n".encode("ascii") + body
    with pytest.raises(ValueError, match="Duplicate"):
        read_mcp_message(io.BytesIO(dup))

    # Truncated Content-Length body must raise ValueError (not silently parse/EOF)
    trunc = b"Content-Length: 50\r\n\r\n{\"jsonrpc"
    with pytest.raises(ValueError, match="Truncated"):
        read_mcp_message(io.BytesIO(trunc))


# 6. CLI graph-mode error catching & --max-lines / --impact-depth validation
def test_cli_catches_graph_errors_and_validates_max_lines_and_impact_depth(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = str(tmp_path / "does_not_exist.py")
    for flag in ("--callers", "--callees", "--subclasses", "--references", "--impact"):
        rc = cli_main([missing, flag, "foo"])
        assert rc == 1
        assert "Error:" in capsys.readouterr().err

    ok_file = tmp_path / "ok.py"
    ok_file.write_text("def foo():\n    return 1\n", encoding="utf-8")
    assert cli_main([str(ok_file), "--max-lines", "0"]) == 1
    assert "positive integer" in capsys.readouterr().err
    assert cli_main([str(ok_file), "--impact", "foo", "--impact-depth", "0"]) == 1
    assert "positive integer" in capsys.readouterr().err
