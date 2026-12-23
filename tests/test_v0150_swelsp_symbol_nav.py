"""TDD tests for v0.15.0 SWELSP multi-language go-to-definition & 1-shot symbol navigation."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ast_context_slicer import (
    AstSlicerMcpServer,
    SymbolDefinition,
    SymbolDossier,
    __version__,
    find_definitions,
    format_definitions_text,
    format_navigation_text,
    navigate_symbol,
)
from ast_context_slicer.cli import main as cli_main


def _build_polyglot_repo(root: Path) -> None:
    (root / "base.py").write_text(
        '''"""Base repository abstractions."""


class BaseStore:
    """Abstract key-value storage backend."""

    def get(self, key: str) -> str | None:
        """Return value for key if present."""
        return None


class MemoryStore(BaseStore):
    """In-memory dictionary store."""

    def get(self, key: str) -> str | None:
        """Lookup key directly in memory."""
        return _normalize_key(key)


def _normalize_key(raw: str) -> str:
    """Trim and lowercase cache keys."""
    return raw.strip().lower()


async def fetch_record(store: BaseStore, key: str) -> str:
    """Fetch a normalized record from store."""
    clean = _normalize_key(key)
    val = store.get(clean)
    return val or ""
''',
        encoding="utf-8",
    )
    (root / "service.py").write_text(
        '''"""High-level service calling base store."""
from base import BaseStore, MemoryStore, fetch_record


def run_lookup(key: str) -> str | None:
    """Execute lookup against MemoryStore."""
    store: BaseStore = MemoryStore()
    return store.get(key)


async def handle_request(key: str) -> str:
    store = MemoryStore()
    return await fetch_record(store, key)
''',
        encoding="utf-8",
    )
    (root / "engine.rs").write_text(
        '''/// Core token router configuration.
pub struct TokenRouter {
    pub limit: usize,
}

/// Route a prompt across lanes.
pub fn route_prompt(input: &str) -> usize {
    input.len()
}
''',
        encoding="utf-8",
    )
    (root / "router.ts").write_text(
        '''/** HTTP policy router class. */
export class PolicyRouter {
  match(path: string): boolean {
    return path.startsWith("/v1");
  }
}

/** Build a default router instance. */
export function buildRouter(prefix: string): PolicyRouter {
  return new PolicyRouter();
}
''',
        encoding="utf-8",
    )
    (root / "cache.go").write_text(
        '''package cache

// RingCache holds bounded entries.
type RingCache struct {
	Cap int
}

// NewRingCache creates a bounded cache.
func NewRingCache(cap int) *RingCache {
	return &RingCache{Cap: cap}
}
''',
        encoding="utf-8",
    )


def test_version_v0150() -> None:
    assert tuple(int(p) for p in __version__.split(".")[:2]) >= (0, 15)


def test_find_definitions_python_ranking_signatures_and_docstrings(tmp_path: Path) -> None:
    _build_polyglot_repo(tmp_path)

    exact = find_definitions([tmp_path], "MemoryStore.get", root=tmp_path)
    assert exact
    assert isinstance(exact[0], SymbolDefinition)
    assert exact[0].qualified_name == "MemoryStore.get"
    assert exact[0].kind == "method"
    assert exact[0].parent == "MemoryStore"
    assert exact[0].file == "base.py"
    assert exact[0].language == "python"
    assert "def get(self, key: str) -> str | None" in exact[0].signature
    assert "Lookup key directly in memory." in exact[0].docstring
    assert exact[0].match_score == 100

    async_defs = find_definitions([tmp_path], "fetch_record", root=tmp_path)
    assert async_defs and async_defs[0].kind == "async def"
    assert "async def fetch_record(" in async_defs[0].signature

    # Kind filtering narrows BaseStore/MemoryStore to classes only
    only_classes = find_definitions([tmp_path], "Store", root=tmp_path, kind="class")
    assert {d.name for d in only_classes} == {"BaseStore", "MemoryStore"}

    # Wildcard match works across files
    wild = find_definitions([tmp_path], "*Router", root=tmp_path)
    assert {d.name for d in wild} >= {"TokenRouter", "PolicyRouter"}


def test_find_definitions_polyglot_rust_ts_go(tmp_path: Path) -> None:
    _build_polyglot_repo(tmp_path)

    rs = find_definitions([tmp_path], "route_prompt", root=tmp_path)
    assert rs and rs[0].file == "engine.rs" and rs[0].language == "rust"
    assert "pub fn route_prompt" in rs[0].signature
    assert "Route a prompt across lanes." in rs[0].docstring

    ts = find_definitions([tmp_path], "buildRouter", root=tmp_path)
    assert ts and ts[0].file == "router.ts" and ts[0].language == "typescript"
    assert "export function buildRouter" in ts[0].signature
    assert "Build a default router instance." in ts[0].docstring

    go = find_definitions([tmp_path], "NewRingCache", root=tmp_path)
    assert go and go[0].file == "cache.go" and go[0].language == "go"
    assert "func NewRingCache" in go[0].signature
    assert "creates a bounded cache" in go[0].docstring


def test_navigate_symbol_one_shot_dossier_callers_callees_subclasses_body(tmp_path: Path) -> None:
    _build_polyglot_repo(tmp_path)

    dossier_cls = navigate_symbol([tmp_path], "BaseStore", root=tmp_path, include_body=True)
    assert isinstance(dossier_cls, SymbolDossier)
    assert dossier_cls.definitions and dossier_cls.definitions[0].name == "BaseStore"
    assert any(s["class_name"] == "MemoryStore" for s in dossier_cls.subclasses)
    assert dossier_cls.references
    assert "class BaseStore:" in dossier_cls.primary_body

    dossier_fn = navigate_symbol([tmp_path], "fetch_record", root=tmp_path, include_body=True)
    assert dossier_fn.definitions[0].qualified_name == "fetch_record"
    assert any(c["enclosing_symbol"] == "handle_request" for c in dossier_fn.callers)
    assert any(c["callee"] == "_normalize_key" for c in dossier_fn.callees)
    assert "_normalize_key" in dossier_fn.next_targets

    rendered_defs = format_definitions_text("BaseStore", dossier_cls.definitions)
    assert "base.py:" in rendered_defs and "class BaseStore" in rendered_defs
    rendered_nav = format_navigation_text(dossier_fn)
    assert "fetch_record" in rendered_nav and "Callers" in rendered_nav and "Callees" in rendered_nav


def test_cli_define_and_navigate_text_and_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _build_polyglot_repo(tmp_path)

    rc1 = cli_main([str(tmp_path), "--root", str(tmp_path), "--define", "TokenRouter", "--json"])
    assert rc1 == 0
    data1 = json.loads(capsys.readouterr().out)
    assert data1["count"] == 1
    assert data1["definitions"][0]["file"] == "engine.rs"

    rc2 = cli_main(
        [str(tmp_path), "--root", str(tmp_path), "--navigate", "fetch_record", "--show-body", "--json"]
    )
    assert rc2 == 0
    data2 = json.loads(capsys.readouterr().out)
    assert data2["definitions"][0]["qualified_name"] == "fetch_record"
    assert data2["callers"] and data2["callees"]
    assert "async def fetch_record" in data2["primary_body"]

    rc3 = cli_main([str(tmp_path), "--root", str(tmp_path), "--navigate", "BaseStore"])
    assert rc3 == 0
    txt = capsys.readouterr().out
    assert "BaseStore" in txt and "MemoryStore" in txt


def test_mcp_find_definition_and_navigate_symbol_with_jail(tmp_path: Path) -> None:
    _build_polyglot_repo(tmp_path)
    srv = AstSlicerMcpServer(root=tmp_path)

    tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert "find_definition" in tool_names
    assert "navigate_symbol" in tool_names
    assert len(tool_names) >= 15

    res_def = srv.call_tool("find_definition", {"symbol": "PolicyRouter", "paths": ["."]})
    assert res_def["isError"] is False
    parsed_def = json.loads(res_def["content"][0]["text"])
    assert parsed_def["definitions"][0]["file"] == "router.ts"

    res_nav = srv.call_tool(
        "navigate_symbol",
        {"symbol": "fetch_record", "paths": ["."], "include_body": True, "format": "json"},
    )
    assert res_nav["isError"] is False
    parsed_nav = json.loads(res_nav["content"][0]["text"])
    assert parsed_nav["definitions"][0]["name"] == "fetch_record"
    assert parsed_nav["callers"]

    # Path traversal outside workspace root must fail closed
    escaped = srv.call_tool("find_definition", {"symbol": "foo", "paths": ["../../etc"]})
    assert escaped["isError"] is True
