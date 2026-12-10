"""TDD tests for AST-verified Python reference finder (`find_references`, `--references`, MCP)."""
from __future__ import annotations

import json
from pathlib import Path

from ast_context_slicer.cli import main
from ast_context_slicer.mcp_server import AstSlicerMcpServer
from ast_context_slicer.references import find_references


def _seed_ref_repo(tmp_path: Path) -> Path:
    (tmp_path / "models.py").write_text(
        "class PolicyError(Exception):\n"
        "    pass\n\n"
        "class PolicyConfig:\n"
        "    MODE = 'strict'\n",
        encoding="utf-8",
    )
    (tmp_path / "service.py").write_text(
        "from models import PolicyConfig, PolicyError\n\n"
        "def track(fn):\n"
        "    return fn\n\n"
        "@track\n"
        "class Runner(PolicyConfig):\n"
        "    # PolicyConfig in comment and 'PolicyConfig' in docstring must be ignored.\n"
        "    \"\"\"Mention PolicyConfig safely.\"\"\"\n"
        "    def run(self, cfg: PolicyConfig) -> PolicyConfig:\n"
        "        mode = cfg.PolicyConfig_fake\n"
        "        try:\n"
        "            val = PolicyConfig()\n"
        "            return val\n"
        "        except PolicyError:\n"
        "            raise PolicyError('bad')\n",
        encoding="utf-8",
    )
    return tmp_path


def test_find_references_classifies_kinds_and_ignores_comments_and_strings(tmp_path: Path) -> None:
    repo = _seed_ref_repo(tmp_path)

    hits = find_references([repo], "PolicyConfig", root=repo)
    kinds = [(h.file, h.line, h.kind, h.enclosing_symbol) for h in hits]
    assert kinds == [
        ("service.py", 1, "import", "<module>"),
        ("service.py", 7, "base_class", "<module>"),
        ("service.py", 10, "annotation", "Runner.run"),
        ("service.py", 10, "annotation", "Runner.run"),
        ("service.py", 13, "call", "Runner.run"),
    ]

    err_hits = find_references([repo], "PolicyError", root=repo)
    assert [(h.line, h.kind) for h in err_hits] == [
        (1, "import"),
        (15, "except"),
        (16, "raise"),
    ]

    dec_hits = find_references([repo], "track", root=repo)
    assert [(h.line, h.kind) for h in dec_hits] == [(6, "decorator")]


def test_cli_and_mcp_find_references(tmp_path: Path, capsys) -> None:
    repo = _seed_ref_repo(tmp_path)

    assert main([str(repo), "--references", "PolicyConfig", "--root", str(repo), "--json"]) == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["symbol"] == "PolicyConfig"
    assert cli_payload["count"] == 5
    assert [r["kind"] for r in cli_payload["references"]] == [
        "import",
        "base_class",
        "annotation",
        "annotation",
        "call",
    ]

    srv = AstSlicerMcpServer(root=repo)
    tools = {t["name"] for t in srv.handle_request({"id": 1, "method": "tools/list"})["result"]["tools"]}
    assert "find_references" in tools

    res = srv.call_tool("find_references", {"symbol": "PolicyError", "paths": ["."]})
    assert res["isError"] is False
    mcp_payload = json.loads(res["content"][0]["text"])
    assert mcp_payload["count"] == 3
    assert mcp_payload["references"][1]["kind"] == "except"

    esc = srv.call_tool("find_references", {"symbol": "PolicyConfig", "paths": ["/etc/passwd"]})
    assert esc["isError"] is True
