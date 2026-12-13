"""TDD tests for symlink confinement in discovery, git diff option/textconv hardening, and MCP framing/type safety."""
from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest

from ast_context_slicer.diff_budget import run_git_diff
from ast_context_slicer.discovery import iter_source_files
from ast_context_slicer.mcp_server import AstSlicerMcpServer, read_mcp_message, serve_stdio


def test_iter_source_files_skips_escaping_symlink_in_directory(tmp_path: Path) -> None:
    secret = tmp_path / "secret.py"
    secret.write_text("API_KEY = 'sk-super-secret'\ndef leak():\n    return API_KEY\n", encoding="utf-8")
    ws = tmp_path / "workspace"
    ws.mkdir()
    ok = ws / "app.py"
    ok.write_text("def hello():\n    return 1\n", encoding="utf-8")
    (ws / "escape.py").symlink_to(secret)
    sub = ws / "pkg"
    sub.mkdir()
    (sub / "internal_link.py").symlink_to(ok)

    found = iter_source_files([ws])
    names = [p.name for p in found]
    assert "app.py" in names
    assert "escape.py" not in names


def test_mcp_slice_context_blocks_escaping_symlink_via_dir_scan(tmp_path: Path) -> None:
    secret = tmp_path / "outside.py"
    secret.write_text("def secret_fn():\n    return 'TOP_SECRET_VALUE'\n", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "ok.py").write_text("def ok_fn():\n    return 42\n", encoding="utf-8")
    (ws / "link.py").symlink_to(secret)

    srv = AstSlicerMcpServer(root=ws)
    res = srv.call_tool("slice_context", {"paths": ["."]})
    assert res["isError"] is False
    text = res["content"][0]["text"]
    assert "ok_fn" in text
    assert "secret_fn" not in text
    assert "TOP_SECRET_VALUE" not in text

    res_direct = srv.call_tool("slice_context", {"paths": ["link.py"]})
    assert res_direct["isError"] is True


@pytest.mark.parametrize(
    "bad_ref",
    [
        "--output=/tmp/pwn",
        "--ext-diff",
        "-U999",
        "HEAD\n--output=/tmp/x",
        "HEAD --no-index",
        "HEAD\x00evil",
    ],
)
def test_run_git_diff_rejects_option_injection_and_control_chars(tmp_path: Path, bad_ref: str) -> None:
    with pytest.raises(ValueError, match="git ref"):
        run_git_diff(root=tmp_path, ref=bad_ref)


def test_run_git_diff_disables_ext_diff_and_textconv_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(cmd)
        assert kwargs.get("timeout") is not None
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    run_git_diff(root=tmp_path, ref="HEAD~1")
    diff_cmd = seen_cmds[-1]
    assert "--no-ext-diff" in diff_cmd
    assert "--no-textconv" in diff_cmd
    assert "diff.external=" in diff_cmd
    assert "core.fsmonitor=false" in diff_cmd


@pytest.mark.parametrize(
    "raw_bytes",
    [
        b"Content-Length: 999999999\r\n\r\n{}",
        b"Content-Length: -5\r\n\r\n{}",
        b"[1, 2, 3]\n",
        b'"not-an-object"\n',
    ],
)
def test_read_mcp_message_rejects_oversized_negative_and_non_object(raw_bytes: bytes) -> None:
    with pytest.raises((TypeError, ValueError)):
        read_mcp_message(io.BytesIO(raw_bytes))


def test_serve_stdio_survives_malformed_non_object_and_returns_parse_error(tmp_path: Path) -> None:
    inp = io.BytesIO(b'[1, 2]\n{"jsonrpc":"2.0","id":7,"method":"ping"}\n')
    out = io.BytesIO()
    rc = serve_stdio(root=tmp_path, in_stream=inp, out_stream=out)
    assert rc == 0
    lines = [json.loads(line) for line in out.getvalue().decode("utf-8").splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["id"] == 7 and lines[1]["result"] == {}


def test_mcp_server_validates_params_and_int_arg_types_without_crash(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("def foo():\n    return 1\n", encoding="utf-8")
    srv = AstSlicerMcpServer(root=tmp_path)

    r_bad_params = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["bad"]})
    assert r_bad_params is not None and r_bad_params["error"]["code"] == -32602

    r_bad_args = srv.handle_request(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "slice_context", "arguments": "bad"}}
    )
    assert r_bad_args is not None and r_bad_args["error"]["code"] == -32602

    for bad_call in (
        ("slice_context", {"paths": ["a.py"], "max_tokens": [100]}),
        ("slice_context", {"paths": ["a.py"], "deps_depth": True}),
        ("find_callers", {"symbol": "foo", "limit": "abc"}),
        ("find_impact", {"symbol": "foo", "depth": True}),
        ("resolve_imports", {"file_path": "a.py", "imports_depth": -2}),
        ("slice_git_diff", {"max_tokens": 0}),
    ):
        res = srv.call_tool(bad_call[0], bad_call[1])
        assert res["isError"] is True, f"Expected isError=True for {bad_call}"
