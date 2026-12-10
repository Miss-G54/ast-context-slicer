"""TDD tests for v0.9.0: forward AST callees (`find_callees`) and class hierarchy (`find_subclasses`)."""
from __future__ import annotations

import json
from pathlib import Path

from ast_context_slicer.callees import find_callees, find_subclasses
from ast_context_slicer.cli import main
from ast_context_slicer.mcp_server import AstSlicerMcpServer


def _seed_repo(tmp_path: Path) -> Path:
    (tmp_path / "base.py").write_text(
        "class BaseHandler:\n"
        "    def execute(self) -> None:\n"
        "        pass\n",
        encoding="utf-8",
    )
    (tmp_path / "handlers.py").write_text(
        "import pkg\n"
        "from base import BaseHandler\n\n"
        "def normalize(val: str) -> str:\n"
        "    return val.strip()\n\n"
        "class JsonHandler(BaseHandler):\n"
        "    def execute(self, raw: str) -> str:\n"
        "        cleaned = normalize(raw)\n"
        "        return self.encode(cleaned)\n\n"
        "    def encode(self, text: str) -> str:\n"
        "        return text.upper()\n\n"
        "class StreamHandler(pkg.BaseHandler[str]):\n"
        "    pass\n",
        encoding="utf-8",
    )
    return tmp_path


def test_find_callees_and_find_subclasses_core(tmp_path: Path) -> None:
    repo = _seed_repo(tmp_path)

    callees = find_callees([repo], "JsonHandler.execute", root=repo)
    names = [c.callee for c in callees]
    assert names == ["normalize", "self.encode"]
    assert callees[0].kind == "direct"
    assert callees[1].kind == "attribute"
    assert callees[0].caller_symbol == "JsonHandler.execute"

    subs = find_subclasses([repo], "BaseHandler", root=repo)
    assert [s.class_name for s in subs] == ["JsonHandler", "StreamHandler"]
    assert all(s.file == "handlers.py" for s in subs)


def test_cli_callees_and_subclasses_json(tmp_path: Path, capsys) -> None:
    repo = _seed_repo(tmp_path)

    rc_cal = main([str(repo), "--callees", "JsonHandler.execute", "--root", str(repo), "--json"])
    assert rc_cal == 0
    payload_cal = json.loads(capsys.readouterr().out)
    assert payload_cal["count"] == 2
    assert [c["callee"] for c in payload_cal["callees"]] == ["normalize", "self.encode"]

    rc_sub = main([str(repo), "--subclasses", "BaseHandler", "--root", str(repo), "--json"])
    assert rc_sub == 0
    payload_sub = json.loads(capsys.readouterr().out)
    assert payload_sub["count"] == 2
    assert [s["class_name"] for s in payload_sub["subclasses"]] == ["JsonHandler", "StreamHandler"]


def test_mcp_callees_subclasses_and_root_jail(tmp_path: Path) -> None:
    repo = _seed_repo(tmp_path)
    srv = AstSlicerMcpServer(root=repo)

    tools = {t["name"] for t in srv.handle_request({"id": 1, "method": "tools/list"})["result"]["tools"]}
    assert {"find_callees", "find_subclasses"} <= tools

    r_cal = srv.call_tool("find_callees", {"symbol": "JsonHandler.execute", "paths": ["handlers.py"]})
    assert r_cal["isError"] is False
    data_cal = json.loads(r_cal["content"][0]["text"])
    assert data_cal["count"] == 2

    r_sub = srv.call_tool("find_subclasses", {"base_class": "BaseHandler", "paths": ["."]})
    assert r_sub["isError"] is False
    data_sub = json.loads(r_sub["content"][0]["text"])
    assert data_sub["count"] == 2

    r_esc = srv.call_tool("find_subclasses", {"base_class": "BaseHandler", "paths": ["/etc/passwd"]})
    assert r_esc["isError"] is True
