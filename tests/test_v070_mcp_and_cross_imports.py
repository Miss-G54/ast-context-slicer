"""TDD tests for ast-context-slicer v0.7.0: --exclude, --resolve-imports, and stdio MCP server."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest

from ast_context_slicer import (
    AstSlicerMcpServer,
    __version__,
    extract_symbols_from_paths,
    iter_source_files,
    serve_stdio,
    slice_paths,
    slice_with_cross_imports,
)
from ast_context_slicer.cli import main as cli_main
from ast_context_slicer.mcp_server import main as mcp_main


def _build_pkg_workspace(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    pkg = tmp_path / "src" / "demo"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "leaf.py").write_text(
        "def compute_leaf(x: int) -> int:\n"
        "    return x * 2 + 1\n\n"
        "def unused_leaf() -> int:\n"
        "    return 999\n",
        encoding="utf-8",
    )
    (pkg / "auth.py").write_text(
        "from .leaf import compute_leaf\n\n"
        "def verify_token(raw: str) -> int:\n"
        "    return compute_leaf(len(raw))\n\n"
        "def rotate_keys() -> None:\n"
        "    pass\n",
        encoding="utf-8",
    )
    (pkg / "util.py").write_text(
        "def format_user(name: str) -> str:\n"
        "    return name.strip().upper()\n\n"
        "def noisy_helper() -> str:\n"
        "    return 'noise'\n",
        encoding="utf-8",
    )
    (pkg / "app.py").write_text(
        "import json\n"
        "from .auth import verify_token as check_tok\n"
        "import demo.util as u\n\n"
        "def handle_request(user: str, token: str) -> str:\n"
        "    score = check_tok(token)\n"
        "    return json.dumps({'u': u.format_user(user), 's': score})\n\n"
        "def untouched_route() -> None:\n"
        "    pass\n",
        encoding="utf-8",
    )
    gen = tmp_path / "src" / "generated"
    gen.mkdir(parents=True)
    (gen / "schema_pb2.py").write_text("def gen_msg():\n    return 1\n", encoding="utf-8")
    return tmp_path


def test_version_is_semver() -> None:
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (0, 8, 0)


def test_exclude_globs_discovery_slice_symbols_and_cli(tmp_path: Path, capsys) -> None:
    root = _build_pkg_workspace(tmp_path)
    src = root / "src"

    found = iter_source_files([src], glob_pattern="*.py", exclude_patterns=["*_pb2.py", "leaf.py"])
    names = {p.name for p in found}
    assert "app.py" in names
    assert "schema_pb2.py" not in names
    assert "leaf.py" not in names

    # Directory-level exclude skips generated/
    found_dir = iter_source_files([src], exclude_patterns=["generated"])
    assert all("generated" not in p.parts for p in found_dir)

    syms = extract_symbols_from_paths([src], exclude_patterns=["*_pb2.py"])
    assert all(s.name != "gen_msg" for s in syms)

    results = slice_paths([src], exclude_patterns=["*_pb2.py"])
    assert all(not r.path.endswith("schema_pb2.py") for r in results)

    rc = cli_main([str(src), "-x", "*_pb2.py", "-x", "leaf.py", "--symbols", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert all(not item["path"].endswith("schema_pb2.py") for item in payload)
    assert all(item["name"] != "compute_leaf" for item in payload)


def test_cross_file_imports_depth1_and_depth2_and_cycles(tmp_path: Path, capsys) -> None:
    root = _build_pkg_workspace(tmp_path)
    app_py = root / "src" / "demo" / "app.py"

    # Depth 1: expands app.handle_request + auth.verify_token + util.format_user (keeps siblings collapsed!)
    res1 = slice_with_cross_imports(app_py, target="handle_request", root=root, imports_depth=1)
    paths1 = [Path(r.path).name for r in res1]
    assert paths1 == ["app.py", "auth.py", "util.py"]

    by_name1 = {Path(r.path).name: r.content for r in res1}
    assert "check_tok(token)" in by_name1["app.py"]
    assert "compute_leaf(len(raw))" in by_name1["auth.py"]
    assert "def rotate_keys() -> None:\n    ..." in by_name1["auth.py"]
    assert "name.strip().upper()" in by_name1["util.py"]
    assert "def noisy_helper() -> str:\n    ..." in by_name1["util.py"]

    # Depth 2: follows auth.verify_token -> leaf.compute_leaf while keeping leaf.unused_leaf collapsed
    res2 = slice_with_cross_imports(app_py, target="handle_request", root=root, imports_depth=2)
    paths2 = [Path(r.path).name for r in res2]
    assert paths2 == ["app.py", "auth.py", "util.py", "leaf.py"]
    by_name2 = {Path(r.path).name: r.content for r in res2}
    assert "return x * 2 + 1" in by_name2["leaf.py"]
    assert "def unused_leaf() -> int:\n    ..." in by_name2["leaf.py"]

    # Cyclic imports must terminate cleanly without infinite recursion
    cyc_a = root / "src" / "demo" / "cyc_a.py"
    cyc_b = root / "src" / "demo" / "cyc_b.py"
    cyc_a.write_text("from .cyc_b import b_fn\ndef a_fn():\n    return b_fn()\n", encoding="utf-8")
    cyc_b.write_text("from .cyc_a import a_fn\ndef b_fn():\n    return a_fn()\n", encoding="utf-8")
    cyc_res = slice_with_cross_imports(cyc_a, target="a_fn", root=root, imports_depth=4)
    assert [Path(r.path).name for r in cyc_res] == ["cyc_a.py", "cyc_b.py"]

    # CLI --resolve-imports + --imports-depth + --manifest
    rc = cli_main([str(app_py), "-t", "handle_request", "--imports-depth", "2", "--root", str(root), "--manifest"])
    assert rc == 0
    manifest = json.loads(capsys.readouterr().out)
    assert manifest["total_files"] == 4
    assert manifest["version"] == __version__

    # Invalid --imports-depth returns rc=1
    assert cli_main([str(app_py), "--imports-depth", "0"]) == 1
    assert "Error:" in capsys.readouterr().err


def test_mcp_server_tools_and_security_jail(tmp_path: Path) -> None:
    root = _build_pkg_workspace(tmp_path)
    srv = AstSlicerMcpServer(root=root)

    init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["version"] == __version__
    assert srv.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"] == {}

    tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert tool_names == {
        "slice_context",
        "list_symbols",
        "slice_git_diff",
        "resolve_imports",
        "find_callers",
        "find_callees",
        "find_subclasses",
        "find_references",
        "find_impact",
        "analyze_import_graph",
        "analyze_diff_impact",
        "find_dead_symbols",
        "unfold_symbol",
        "find_definition",
        "navigate_symbol",
        "audit_context_safety",
        "audit_agent_rules",
        "audit_git_metadata",
        "audit_pr_framing",
        "interrogate_target",
        "read_selected_spans",
    }

    # 1. slice_context with exclude & max_tokens
    res_slice = srv.call_tool(
        "slice_context",
        {"paths": ["src"], "exclude": ["*_pb2.py"], "line_numbers": True, "max_tokens": 2000},
    )
    assert res_slice["isError"] is False
    txt = res_slice["content"][0]["text"]
    assert "app.py" in txt and "schema_pb2.py" not in txt and "[Budget:" in txt

    # 2. list_symbols with substring and glob queries
    res_sym_sub = srv.call_tool("list_symbols", {"paths": ["src"], "query": "verify"})
    syms_sub = json.loads(res_sym_sub["content"][0]["text"])
    assert [s["name"] for s in syms_sub] == ["verify_token"]

    res_sym_glob = srv.call_tool("list_symbols", {"paths": ["src"], "query": "*_leaf"})
    syms_glob = json.loads(res_sym_glob["content"][0]["text"])
    assert {s["name"] for s in syms_glob} == {"compute_leaf", "unused_leaf"}

    # 3. resolve_imports
    res_imp = srv.call_tool(
        "resolve_imports",
        {"file_path": "src/demo/app.py", "target": ["handle_request"], "imports_depth": 2},
    )
    assert res_imp["isError"] is False
    imp_txt = res_imp["content"][0]["text"]
    assert "return x * 2 + 1" in imp_txt and "verify_token" in imp_txt

    # 4. Path traversal jail fails closed!
    esc1 = srv.call_tool("slice_context", {"paths": ["../../etc/passwd"]})
    assert esc1["isError"] is True
    assert "escapes workspace root" in esc1["content"][0]["text"]

    esc2 = srv.call_tool("resolve_imports", {"file_path": "/etc/passwd"})
    assert esc2["isError"] is True
    assert "escapes workspace root" in esc2["content"][0]["text"]

    # 5. git ref injection guard
    bad_ref = srv.call_tool("slice_git_diff", {"path": ".", "ref": "--output=/tmp/x"})
    assert bad_ref["isError"] is True
    assert "must not start with '-'" in bad_ref["content"][0]["text"]

    # 6. Unknown method / unknown tool
    unk = srv.handle_request({"jsonrpc": "2.0", "id": 9, "method": "nope/foo"})
    assert unk["error"]["code"] == -32601
    unk_tool = srv.call_tool("no_such_tool", {})
    assert unk_tool["isError"] is True


def test_mcp_stdio_ndjson_and_content_length_and_git_diff(tmp_path: Path, monkeypatch) -> None:
    root = _build_pkg_workspace(tmp_path)

    # Create real git repo to verify slice_git_diff MCP tool end-to-end
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=root, check=True)
    leaf = root / "src" / "demo" / "leaf.py"
    leaf.write_text(
        "def compute_leaf(x: int) -> int:\n"
        "    return x * 3 + 7\n\n"
        "def unused_leaf() -> int:\n"
        "    return 999\n",
        encoding="utf-8",
    )

    # NDJSON framing + parse error recovery
    req1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    req2 = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "slice_git_diff", "arguments": {"path": ".", "line_numbers": True}},
        }
    )
    in_buf = io.BytesIO(f"{req1}\n{{bad json\n{req2}\n".encode())
    out_buf = io.BytesIO()
    assert serve_stdio(root=root, in_stream=in_buf, out_stream=out_buf) == 0
    lines = [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
    assert lines[0]["id"] == 1
    assert lines[1]["error"]["code"] == -32700
    diff_txt = lines[2]["result"]["content"][0]["text"]
    assert "return x * 3 + 7" in diff_txt
    assert "def unused_leaf() -> int:  # L4-L5\n    ..." in diff_txt

    # Content-Length framing
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}}).encode("utf-8")
    cl_in = io.BytesIO(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    cl_out = io.BytesIO()
    assert serve_stdio(root=root, in_stream=cl_in, out_stream=cl_out) == 0
    raw_out = cl_out.getvalue()
    assert raw_out.startswith(b"Content-Length: ")
    hdr, payload = raw_out.split(b"\r\n\r\n", 1)
    assert int(hdr.split(b":")[1].strip()) == len(payload)
    assert json.loads(payload)["id"] == 7

    # Standalone mcp_main entrypoint delegates to serve_stdio cleanly
    called: list[str] = []
    monkeypatch.setattr("ast_context_slicer.mcp_server.serve_stdio", lambda root=".": (called.append(str(root)), 0)[1])
    assert mcp_main(["--root", str(root)]) == 0
    assert called == [str(root)]


@pytest.mark.parametrize("bad_depth", [0, -2])
def test_cross_imports_rejects_non_positive_depth(tmp_path: Path, bad_depth: int) -> None:
    f = tmp_path / "a.py"
    f.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="positive integer"):
        slice_with_cross_imports(f, imports_depth=bad_depth)


def test_cross_imports_nested_relative_class_method_and_diff_exclude(tmp_path: Path) -> None:
    root = _build_pkg_workspace(tmp_path)
    sub = root / "src" / "demo" / "sub"
    sub.mkdir()
    (sub / "__init__.py").write_text("from . import helper\n", encoding="utf-8")
    (sub / "helper.py").write_text("def sub_fn(v: int) -> int:\n    return v + 42\n", encoding="utf-8")
    (sub / "worker.py").write_text(
        "from .. import auth\n"
        "from . import helper\n\n"
        "class Runner:\n"
        "    def run(self, tok: str) -> int:\n"
        "        return helper.sub_fn(auth.verify_token(tok))\n"
        "    def idle(self) -> None:\n"
        "        pass\n",
        encoding="utf-8",
    )
    # Auto-discovers pyproject.toml root without explicit `root`
    res = slice_with_cross_imports(sub / "worker.py", target="Runner.run", imports_depth=1)
    names = [Path(r.path).name for r in res]
    assert names == ["worker.py", "auth.py", "helper.py"]
    by_name = {Path(r.path).name: r.content for r in res}
    assert "return v + 42" in by_name["helper.py"]
    assert "compute_leaf(len(raw))" in by_name["auth.py"]
    assert "def idle(self) -> None:\n        ..." in by_name["worker.py"]

    # Exclude filter inside slice_from_diff
    from ast_context_slicer import slice_from_diff

    fake_diff = (
        "--- a/src/demo/leaf.py\n+++ b/src/demo/leaf.py\n@@ -2,1 +2,1 @@\n-    return x * 2 + 1\n+    return x * 2 + 1\n"
        "--- a/src/generated/schema_pb2.py\n+++ b/src/generated/schema_pb2.py\n@@ -1,1 +1,1 @@\n-def gen_msg():\n+def gen_msg():\n"
    )
    diff_res = slice_from_diff(fake_diff, root=root, exclude_patterns=["*_pb2.py"])
    assert [Path(r.path).name for r in diff_res] == ["leaf.py"]
