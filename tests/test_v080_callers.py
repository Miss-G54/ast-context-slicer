"""Tests for v0.8.0: AST reverse call-graph / caller finder (`find_callers` API, CLI, MCP)."""

from __future__ import annotations

import json
from pathlib import Path

from ast_context_slicer import __version__, find_callers
from ast_context_slicer.cli import main
from ast_context_slicer.mcp_server import AstSlicerMcpServer


def _seed_project(tmp_path: Path) -> Path:
    (tmp_path / "core.py").write_text(
        """\
def compute(x: int) -> int:
    # compute(999) inside comment must be ignored
    msg = "compute(888) inside string must be ignored"
    return x * 2


class Worker:
    def compute(self, x: int) -> int:
        return compute(x) + 1

    def run(self) -> int:
        return self.compute(5)
""",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        """\
import core

def main() -> int:
    w = core.Worker()
    return core.compute(10) + w.compute(3)

TOP = core.compute(1)
""",
        encoding="utf-8",
    )
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / "ignored_dir" / "skip.py").write_text("compute(42)\n", encoding="utf-8")
    return tmp_path


def test_find_callers_ast_accuracy_and_exclusions(tmp_path: Path) -> None:
    root = _seed_project(tmp_path)
    hits = find_callers([root], "compute", root=root, exclude=["ignored_dir/**"])

    # Comment and string mentions in core.py must NOT be matched
    assert all("999" not in h.call_expr and "888" not in h.call_expr for h in hits)
    assert all("skip.py" not in h.file for h in hits)

    summary = {(h.file, h.enclosing_symbol, h.kind) for h in hits}
    assert ("core.py", "Worker.compute", "direct") in summary
    assert ("core.py", "Worker.run", "attribute") in summary
    assert ("app.py", "main", "attribute") in summary
    assert ("app.py", "<module>", "attribute") in summary
    assert len(hits) == 5


def test_find_callers_qualified_method_name(tmp_path: Path) -> None:
    root = _seed_project(tmp_path)
    hits = find_callers([root], "Worker.compute", root=root, exclude=["ignored_dir/**"])
    # Qualified Class.method matches attribute calls `.compute(...)`, not bare direct calls
    assert len(hits) == 4
    assert all(h.kind == "attribute" for h in hits)


def test_cli_callers_text_and_json(tmp_path: Path, capsys) -> None:
    root = _seed_project(tmp_path)
    rc = main([str(root), "--callers", "compute", "-x", "ignored_dir/**"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "core.py" in out
    assert "Worker.run" in out

    rc2 = main([str(root), "--callers", "compute", "-x", "ignored_dir/**", "--manifest"])
    assert rc2 == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["symbol"] == "compute"
    assert payload["count"] == 5


def test_mcp_find_callers_tool(tmp_path: Path) -> None:
    root = _seed_project(tmp_path)
    srv = AstSlicerMcpServer(root=root)

    tools = {t["name"] for t in srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
    assert "find_callers" in tools

    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "find_callers",
                "arguments": {"symbol": "compute", "paths": ["."], "exclude": ["ignored_dir/**"]},
            },
        }
    )
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["symbol"] == "compute"
    assert payload["count"] == 5
    assert any(c["enclosing_symbol"] == "Worker.run" for c in payload["callers"])


def test_version_at_least_080() -> None:
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (0, 8, 0)
