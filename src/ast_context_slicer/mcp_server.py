"""Zero-dependency read-only stdio MCP server for ``ast-context-slicer``.

Exposes token-efficient AST slicing, symbol search, diff-aware slicing, and
cross-file Python import resolution over JSON-RPC 2.0 stdio (auto-detecting both
``Content-Length`` framed LSP/MCP and newline-delimited NDJSON).
All file paths are strictly jailed to ``--root`` (fail-closed against traversal).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any, BinaryIO

from ._version import __version__
from .callees import find_callees, find_subclasses
from .callers import find_callers
from .context_guard import audit_context_paths, format_context_audit_text, sanitize_context_text
from .cross_deps import slice_with_cross_imports
from .dead_code import find_dead_symbols
from .diff_budget import pack_results_to_budget, run_git_diff, slice_from_diff
from .diff_impact import analyze_diff_impact
from .impact import analyze_impact
from .import_graph import analyze_import_graph
from .mcp_protocol import (
    MAX_MCP_BODY_BYTES,
    PROTOCOL_VERSION,
    parse_bool,
    parse_int,
    parse_str,
    parse_str_list,
    read_mcp_message,
    safe_resolve_path,
    write_mcp_message,
)
from .mcp_specs import TOOLS_SCHEMA
from .references import find_references
from .slicer import SliceResult, extract_symbols_from_paths, format_slice_header, slice_paths
from .symbol_nav import find_definitions, format_navigation_text, navigate_symbol
from .unfolding import format_unfolded_text, unfold_file_symbols

SERVER_INFO = {"name": "ast-context-slicer", "version": __version__}


def _render_results(results: Sequence[SliceResult], max_tokens: int | None) -> str:
    if not results:
        return "# [No matching source files found]"
    if max_tokens is not None:
        pack = pack_results_to_budget(results, max_tokens, include_header=True)
        chunks = [format_slice_header(r) + r.content for r in pack.included]
        footer = f"# [Budget: {pack.estimated_tokens}/{pack.max_tokens} est. tokens"
        if pack.omitted:
            omitted_names = ", ".join(Path(p).name for p in pack.omitted)
            footer += f" | omitted ({len(pack.omitted)}): {omitted_names}"
        footer += "]"
        chunks.append(footer)
        return "\n\n".join(chunks)
    return "\n\n".join(format_slice_header(r) + r.content for r in results)


class AstSlicerMcpServer:
    """Stateless read-only JSON-RPC 2.0 handler jailed to ``root``."""

    def __init__(self, root: str | Path = ".") -> None:
        self.root = Path(root).resolve()

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Dispatch an MCP ``tools/call`` invocation and return MCP content envelope."""
        try:
            text = self._dispatch_tool(name, args or {})
            return {"content": [{"type": "text", "text": text}], "isError": False}
        except (FileNotFoundError, OSError, TypeError, ValueError) as exc:
            return {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True}

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> str:
        if name == "slice_context":
            raw_paths = parse_str_list(args, "paths")
            if not raw_paths:
                raise ValueError("paths must be a non-empty list")
            jailed = [str(safe_resolve_path(p, self.root)) for p in raw_paths]
            max_tok = parse_int(args, "max_tokens", None, min_val=1, max_val=1_000_000)
            deps_depth = parse_int(args, "deps_depth", 1, min_val=1, max_val=16) or 1
            results = slice_paths(
                jailed,
                target=parse_str_list(args, "target") or None,
                line_numbers=parse_bool(args, "line_numbers", True),
                glob_pattern=parse_str(args, "glob") or None,
                exclude_patterns=parse_str_list(args, "exclude") or None,
                only_matching=parse_bool(args, "only_matching", False),
                with_deps=parse_bool(args, "with_deps", False),
                deps_depth=deps_depth,
                preserve_comments=parse_bool(args, "preserve_comments", False),
                unfold_hints=parse_bool(args, "unfold_hints", False),
            )
            if parse_bool(args, "sanitize_context", False):
                results = [
                    SliceResult(
                        path=r.path,
                        original_lines=r.original_lines,
                        sliced_lines=r.sliced_lines,
                        savings_percent=r.savings_percent,
                        content=sanitize_context_text(r.content, path=r.path)[0],
                    )
                    for r in results
                ]
            return _render_results(results, max_tok)

        if name == "list_symbols":
            raw_paths = parse_str_list(args, "paths") or ["."]
            jailed = [str(safe_resolve_path(p, self.root)) for p in raw_paths]
            syms = extract_symbols_from_paths(
                jailed,
                glob_pattern=parse_str(args, "glob") or None,
                exclude_patterns=parse_str_list(args, "exclude") or None,
            )
            query = parse_str(args, "query").strip().lower()
            if query:
                has_wild = any(ch in query for ch in "*?[")
                syms = [
                    s
                    for s in syms
                    if (fnmatch.fnmatch(s.name.lower(), query) if has_wild else query in s.name.lower())
                ]
            return json.dumps([asdict(s) for s in syms], ensure_ascii=False, indent=2)

        if name == "slice_git_diff":
            target_root = safe_resolve_path(parse_str(args, "path", ".") or ".", self.root)
            ref = parse_str(args, "ref").strip() or None
            if ref and ref.startswith("-"):
                raise ValueError("git ref must not start with '-'")
            max_tok = parse_int(args, "max_tokens", None, min_val=1, max_val=1_000_000)
            deps_depth = parse_int(args, "deps_depth", 1, min_val=1, max_val=16) or 1
            diff_text = run_git_diff(
                root=target_root,
                ref=ref,
                ceiling_dir=self.root.parent,
            )
            results = slice_from_diff(
                diff_text,
                root=target_root,
                line_numbers=parse_bool(args, "line_numbers", True),
                exclude_patterns=parse_str_list(args, "exclude") or None,
                with_deps=parse_bool(args, "with_deps", False),
                deps_depth=deps_depth,
                preserve_comments=parse_bool(args, "preserve_comments", False),
                unfold_hints=parse_bool(args, "unfold_hints", False),
            )
            return _render_results(results, max_tok)

        if name == "resolve_imports":
            raw_file = parse_str(args, "file_path").strip()
            if not raw_file:
                raise ValueError("file_path is required")
            jailed_file = safe_resolve_path(raw_file, self.root)
            max_tok = parse_int(args, "max_tokens", None, min_val=1, max_val=1_000_000)
            imports_depth = parse_int(args, "imports_depth", 1, min_val=1, max_val=8) or 1
            deps_depth = parse_int(args, "deps_depth", 1, min_val=1, max_val=16) or 1
            results = slice_with_cross_imports(
                jailed_file,
                target=parse_str_list(args, "target") or None,
                root=self.root,
                imports_depth=imports_depth,
                with_deps=parse_bool(args, "with_deps", False),
                deps_depth=deps_depth,
                line_numbers=parse_bool(args, "line_numbers", True),
                preserve_comments=parse_bool(args, "preserve_comments", False),
                unfold_hints=parse_bool(args, "unfold_hints", False),
            )
            return _render_results(results, max_tok)

        graph_queries = {
            "find_callers": ("symbol", find_callers, "callers"),
            "find_callees": ("symbol", find_callees, "callees"),
            "find_subclasses": ("base_class", find_subclasses, "subclasses"),
            "find_references": ("symbol", find_references, "references"),
        }
        if name in graph_queries:
            arg_key, finder, out_key = graph_queries[name]
            target_val = parse_str(args, arg_key).strip()
            if not target_val:
                raise ValueError(f"{arg_key} is required")
            raw_paths = parse_str_list(args, "paths") or ["."]
            jailed = [safe_resolve_path(p, self.root) for p in raw_paths]
            limit = parse_int(args, "limit", 200, min_val=1, max_val=1000) or 200
            hits = finder(
                jailed,
                target_val,
                root=self.root,
                exclude=parse_str_list(args, "exclude") or None,
                limit=limit,
            )
            return json.dumps(
                {arg_key: target_val, "count": len(hits), out_key: [h.to_dict() for h in hits]},
                ensure_ascii=False,
                indent=2,
            )

        if name == "find_impact":
            target_val = parse_str(args, "symbol").strip()
            if not target_val:
                raise ValueError("symbol is required")
            raw_paths = parse_str_list(args, "paths") or ["."]
            jailed = [safe_resolve_path(p, self.root) for p in raw_paths]
            depth = parse_int(args, "depth", 2, min_val=1, max_val=5) or 2
            limit = parse_int(args, "limit", 200, min_val=1, max_val=1000) or 200
            rep = analyze_impact(
                jailed,
                target_val,
                root=self.root,
                exclude=parse_str_list(args, "exclude") or None,
                depth=depth,
                limit=limit,
            )
            return json.dumps(rep.to_dict(), ensure_ascii=False, indent=2)

        if name == "analyze_import_graph":
            raw_paths = parse_str_list(args, "paths") or ["."]
            jailed = [safe_resolve_path(p, self.root) for p in raw_paths]
            cycles_only = parse_bool(args, "cycles_only", False)
            rep = analyze_import_graph(
                jailed,
                root=self.root,
                exclude=parse_str_list(args, "exclude") or None,
            )
            return json.dumps(rep.to_dict(cycles_only=cycles_only), ensure_ascii=False, indent=2)

        if name == "analyze_diff_impact":
            target_root = safe_resolve_path(parse_str(args, "path", ".") or ".", self.root)
            ref = parse_str(args, "ref").strip() or None
            if ref and ref.startswith("-"):
                raise ValueError("git ref must not start with '-'")
            depth = parse_int(args, "depth", 2, min_val=1, max_val=3) or 2
            limit = parse_int(args, "limit", 200, min_val=1, max_val=1000) or 200
            diff_text = run_git_diff(
                root=target_root,
                ref=ref,
                ceiling_dir=self.root.parent,
            )
            rep = analyze_diff_impact(
                diff_text,
                root=target_root,
                search_paths=[self.root],
                depth=depth,
                exclude=parse_str_list(args, "exclude") or None,
                limit=limit,
            )
            return json.dumps(rep.to_dict(), ensure_ascii=False, indent=2)

        if name == "find_dead_symbols":
            raw_paths = parse_str_list(args, "paths") or ["."]
            jailed = [safe_resolve_path(p, self.root) for p in raw_paths]
            min_conf = parse_str(args, "min_confidence", "medium").strip().lower() or "medium"
            out_fmt = parse_str(args, "format", "json").strip().lower() or "json"
            if out_fmt not in ("json", "sarif"):
                raise ValueError("format must be 'json' or 'sarif'")
            limit = parse_int(args, "limit", 200, min_val=1, max_val=1000) or 200
            rep = find_dead_symbols(
                jailed,
                root=self.root,
                exclude=parse_str_list(args, "exclude") or None,
                include_exports=parse_bool(args, "include_exports", False),
                include_methods=parse_bool(args, "include_methods", False),
                min_confidence=min_conf,
                limit=limit,
            )
            payload = rep.to_sarif() if out_fmt == "sarif" else rep.to_dict()
            return json.dumps(payload, ensure_ascii=False, indent=2)

        if name == "unfold_symbol":
            raw_file = parse_str(args, "file_path").strip()
            if not raw_file:
                raise ValueError("file_path is required")
            symbols = parse_str_list(args, "symbols")
            if not symbols:
                raise ValueError("symbols must be a non-empty list")
            jailed_file = safe_resolve_path(raw_file, self.root)
            out_fmt = parse_str(args, "format", "text").strip().lower() or "text"
            if out_fmt not in ("text", "json"):
                raise ValueError("format must be 'text' or 'json'")
            items = unfold_file_symbols(
                jailed_file,
                symbols,
                with_hints=parse_bool(args, "with_hints", True),
            )
            rel_label = str(jailed_file.relative_to(self.root))
            sanitize_flag = parse_bool(args, "sanitize_context", False)
            if out_fmt == "json":
                sym_dicts = []
                for item in items:
                    d = item.to_dict()
                    src_val = d.get("source")
                    if sanitize_flag and isinstance(src_val, str):
                        d["source"] = sanitize_context_text(src_val, path=rel_label)[0]
                    sym_dicts.append(d)
                return json.dumps(
                    {
                        "path": rel_label,
                        "count": len(sym_dicts),
                        "symbols": sym_dicts,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            rendered = format_unfolded_text(rel_label, items)
            return sanitize_context_text(rendered, path=rel_label)[0] if sanitize_flag else rendered

        if name == "find_definition":
            symbol = parse_str(args, "symbol").strip()
            if not symbol:
                raise ValueError("symbol must be a non-empty string")
            raw_paths = parse_str_list(args, "paths") or ["."]
            jailed = [str(safe_resolve_path(p, self.root)) for p in raw_paths]
            limit = parse_int(args, "limit", 20, min_val=1, max_val=200) or 20
            defs = find_definitions(
                jailed,
                symbol,
                root=self.root,
                glob_pattern=parse_str(args, "glob") or None,
                exclude=parse_str_list(args, "exclude") or None,
                kind=parse_str(args, "kind") or None,
                limit=limit,
            )
            return json.dumps(
                {"query": symbol, "count": len(defs), "definitions": [d.to_dict() for d in defs]},
                ensure_ascii=False,
                indent=2,
            )

        if name == "navigate_symbol":
            symbol = parse_str(args, "symbol").strip()
            if not symbol:
                raise ValueError("symbol must be a non-empty string")
            raw_paths = parse_str_list(args, "paths") or ["."]
            jailed = [str(safe_resolve_path(p, self.root)) for p in raw_paths]
            max_defs = parse_int(args, "max_defs", 5, min_val=1, max_val=50) or 5
            max_refs = parse_int(args, "max_refs", 15, min_val=1, max_val=200) or 15
            max_body_lines = parse_int(args, "max_body_lines", 80, min_val=1, max_val=400) or 80
            dossier = navigate_symbol(
                jailed,
                symbol,
                root=self.root,
                glob_pattern=parse_str(args, "glob") or None,
                exclude=parse_str_list(args, "exclude") or None,
                max_defs=max_defs,
                max_refs=max_refs,
                include_body=parse_bool(args, "include_body", False),
                max_body_lines=max_body_lines,
            )
            fmt = parse_str(args, "format", "text").strip().lower() or "text"
            if fmt == "json":
                return json.dumps(dossier.to_dict(), ensure_ascii=False, indent=2)
            return format_navigation_text(dossier)

        if name == "audit_context_safety":
            raw_paths = parse_str_list(args, "paths") or ["."]
            jailed = [str(safe_resolve_path(p, self.root)) for p in raw_paths]
            out_fmt = parse_str(args, "format", "json").strip().lower() or "json"
            if out_fmt not in ("json", "sarif", "text"):
                raise ValueError("format must be 'json', 'sarif', or 'text'")
            rep = audit_context_paths(
                jailed,
                root=self.root,
                glob_pattern=parse_str(args, "glob") or None,
                exclude=parse_str_list(args, "exclude") or None,
            )
            if out_fmt == "text":
                return format_context_audit_text(rep)
            payload = rep.to_sarif() if out_fmt == "sarif" else rep.to_dict()
            return json.dumps(payload, ensure_ascii=False, indent=2)

        raise ValueError(f"Unknown tool: {name}")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        if not isinstance(req, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: payload must be a JSON object"},
            }
        req_id = req.get("id")
        method = req.get("method", "")
        if not isinstance(method, str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: method must be a string"},
            }
        raw_params = req.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }

        if method == "notifications/initialized" or (method.startswith("notifications/") and req_id is None):
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            raw_args = params.get("arguments")
            if raw_args is None:
                tool_args: dict[str, Any] = {}
            elif isinstance(raw_args, dict):
                tool_args = raw_args
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid arguments: expected JSON object"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": self.call_tool(tool_name, tool_args)}
        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def serve_stdio(
    root: str | Path = ".",
    *,
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> int:
    """Run blocking stdio JSON-RPC loop until EOF."""
    server = AstSlicerMcpServer(root=root)
    inp = in_stream or sys.stdin.buffer
    out = out_stream or sys.stdout.buffer
    last_mode = "ndjson"
    while True:
        try:
            req, mode = read_mcp_message(inp)
            last_mode = mode
        except (TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            write_mcp_message(
                out,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                mode=last_mode,
            )
            continue
        if req is None:
            return 0
        resp = server.handle_request(req)
        if resp is not None:
            write_mcp_message(out, resp, mode=mode)


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint for ``ast-slice-mcp``."""
    parser = argparse.ArgumentParser(
        prog="ast-slice-mcp",
        description="Read-only stdio MCP server for ast-context-slicer.",
    )
    parser.add_argument("--root", default=".", help="Workspace root directory (default: current dir)")
    args = parser.parse_args(argv)
    return serve_stdio(root=args.root)


__all__ = [
    "MAX_MCP_BODY_BYTES",
    "PROTOCOL_VERSION",
    "SERVER_INFO",
    "TOOLS_SCHEMA",
    "AstSlicerMcpServer",
    "main",
    "read_mcp_message",
    "safe_resolve_path",
    "serve_stdio",
    "write_mcp_message",
]


if __name__ == "__main__":
    raise SystemExit(main())
