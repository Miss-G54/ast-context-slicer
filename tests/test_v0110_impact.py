"""TDD tests for AST blast-radius / impact analysis (`analyze_impact`, `--impact`, `find_impact` MCP)."""

from __future__ import annotations

import json
from pathlib import Path

from ast_context_slicer.cli import main as cli_main
from ast_context_slicer.mcp_server import AstSlicerMcpServer


def _seed_workspace(root: Path) -> None:
    (root / "core.py").write_text(
        "class BaseService:\n"
        "    pass\n\n"
        "def low_level_helper(x: int) -> int:\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    (root / "mid.py").write_text(
        "from core import BaseService, low_level_helper\n\n"
        "class ChildService(BaseService):\n"
        "    pass\n\n"
        "def process_item(v: int) -> int:\n"
        "    return low_level_helper(v)\n",
        encoding="utf-8",
    )
    (root / "api.py").write_text(
        "from mid import process_item\n\n"
        "def handle_request(v: int) -> int:\n"
        "    return process_item(v)\n",
        encoding="utf-8",
    )


def test_analyze_impact_direct_transitive_and_subclasses(tmp_path: Path) -> None:
    from ast_context_slicer.impact import analyze_impact

    _seed_workspace(tmp_path)
    report = analyze_impact([tmp_path], "low_level_helper", root=tmp_path, depth=2)
    assert report.symbol == "low_level_helper"
    assert [c.enclosing_symbol for c in report.direct_callers] == ["process_item"]
    assert any(
        tc.enclosing_symbol == "handle_request" and tc.via_symbol == "process_item" and tc.hop == 2
        for tc in report.transitive_callers
    )
    assert report.affected_files == ["api.py", "mid.py"]
    assert report.reference_counts_by_kind["import"] == 1
    assert report.reference_counts_by_kind["call"] == 1
    assert report.risk_level in ("medium", "high")

    cls_rep = analyze_impact([tmp_path], "BaseService", root=tmp_path, depth=1)
    assert len(cls_rep.subclasses) == 1
    assert cls_rep.subclasses[0].class_name == "ChildService"
    assert "mid.py" in cls_rep.affected_files

    none_rep = analyze_impact([tmp_path], "nonexistent_symbol", root=tmp_path, depth=2)
    assert none_rep.risk_level == "none"
    assert none_rep.affected_files == []


def test_cli_and_mcp_find_impact(tmp_path: Path, capsys) -> None:
    _seed_workspace(tmp_path)
    rc = cli_main(["--impact", "low_level_helper", "--impact-depth", "2", "--json", str(tmp_path)])
    assert rc == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["symbol"] == "low_level_helper"
    assert cli_payload["affected_file_count"] == 2
    assert "api.py" in cli_payload["affected_files"]

    srv = AstSlicerMcpServer(root=tmp_path)
    tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert "find_impact" in {t["name"] for t in tools_resp["result"]["tools"]}

    call_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "find_impact", "arguments": {"symbol": "low_level_helper", "depth": 2}},
        }
    )
    mcp_payload = json.loads(call_resp["result"]["content"][0]["text"])
    assert mcp_payload["affected_files"] == ["api.py", "mid.py"]
    assert mcp_payload["transitive_caller_count"] >= 1

    esc = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "find_impact", "arguments": {"symbol": "x", "paths": ["../outside"]}},
        }
    )
    assert esc["result"]["isError"] is True
