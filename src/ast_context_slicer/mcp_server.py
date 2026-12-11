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

from . import __version__
from .callees import find_callees, find_subclasses
from .callers import find_callers
from .cross_deps import slice_with_cross_imports
from .diff_budget import pack_results_to_budget, run_git_diff, slice_from_diff
from .impact import analyze_impact
from .references import find_references
from .slicer import SliceResult, extract_symbols_from_paths, format_slice_header, slice_paths

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "ast-context-slicer", "version": __version__}

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "slice_context",
        "description": (
            "Slice one or more source files/directories into AST outlines, optionally expanding "
            "requested symbols (and same-file helpers) within a deterministic token budget."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative or absolute paths within workspace root.",
                },
                "target": {"type": "array", "items": {"type": "string"}},
                "with_deps": {"type": "boolean", "default": False},
                "deps_depth": {"type": "integer", "default": 1},
                "glob": {"type": "string"},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "only_matching": {"type": "boolean", "default": False},
                "line_numbers": {"type": "boolean", "default": True},
                "max_tokens": {"type": "integer"},
            },
            "required": ["paths"],
        },
    },
    {
        "name": "list_symbols",
        "description": (
            "List extracted classes, functions, and methods with 1-based line spans across "
            "Python and non-Python files; optionally filter by symbol substring/glob query."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}},
                "glob": {"type": "string"},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "query": {"type": "string", "description": "Case-insensitive substring or glob filter."},
            },
            "required": ["paths"],
        },
    },
    {
        "name": "slice_git_diff",
        "description": (
            "Expand ONLY symbols touched by `git diff` relative to HEAD (or optional ref) "
            "while keeping untouched sibling functions/methods collapsed to `...`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "ref": {"type": "string"},
                "with_deps": {"type": "boolean", "default": False},
                "deps_depth": {"type": "integer", "default": 1},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "line_numbers": {"type": "boolean", "default": True},
                "max_tokens": {"type": "integer"},
            },
        },
    },
    {
        "name": "resolve_imports",
        "description": (
            "Slice a Python file together with locally imported project modules (relative or "
            "absolute within workspace root), expanding only imported/referenced symbols."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "target": {"type": "array", "items": {"type": "string"}},
                "imports_depth": {"type": "integer", "default": 1},
                "with_deps": {"type": "boolean", "default": False},
                "deps_depth": {"type": "integer", "default": 1},
                "line_numbers": {"type": "boolean", "default": True},
                "max_tokens": {"type": "integer"},
            },
            "required": ["file_path"],
        },
    },
    {
        "name": "find_callers",
        "description": (
            "Find AST-verified Python call sites (`foo(...)` and `obj.foo(...)`) for a symbol "
            "or `Class.method` across workspace paths, returning file, line, and enclosing symbol."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string", "description": "Function/method name or `Class.method`."},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "exclude": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 200},
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "find_callees",
        "description": "Find AST-verified Python calls emitted inside a target function, Class.method, or Class.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string", "description": "Target function, `Class.method`, or `Class`."},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "exclude": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 200},
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "find_subclasses",
        "description": "Find Python classes inheriting directly from a given base class name across workspace paths.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_class": {"type": "string", "description": "Base class name (e.g. `BaseHandler` or `pkg.Base`)."},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "exclude": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 200},
            },
            "required": ["base_class"],
        },
    },
    {
        "name": "find_references",
        "description": (
            "Find AST-verified Python references (imports, decorators, bases, annotations, "
            "calls, attributes, exceptions, and bare reads) for a symbol across workspace paths."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string", "description": "Symbol name or `obj.attr`."},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "exclude": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 200},
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "find_impact",
        "description": (
            "Compute AST blast-radius report for a symbol (direct & transitive callers, references, "
            "subclasses, affected files, and deterministic risk_level)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string", "description": "Target symbol or `Class.method`."},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "depth": {"type": "integer", "default": 2, "description": "Caller hop depth (1-3)."},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 200},
            },
            "required": ["symbol"],
        },
    },
]


def safe_resolve_path(raw: str, root: Path) -> Path:
    """Resolve ``raw`` relative to ``root`` and fail closed on any path escape."""
    base = root.resolve()
    cand = Path(raw)
    resolved = cand.resolve() if cand.is_absolute() else (base / cand).resolve()
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"Path escapes workspace root: {raw}") from exc
    return resolved


def _as_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val] if val.strip() else []
    if isinstance(val, Sequence):
        return [str(v) for v in val if str(v).strip()]
    return []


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
        except (FileNotFoundError, OSError, ValueError) as exc:
            return {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True}

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> str:
        if name == "slice_context":
            raw_paths = _as_str_list(args.get("paths"))
            if not raw_paths:
                raise ValueError("paths must be a non-empty list")
            jailed = [str(safe_resolve_path(p, self.root)) for p in raw_paths]
            max_tok = args.get("max_tokens")
            if max_tok is not None and int(max_tok) <= 0:
                raise ValueError("max_tokens must be a positive integer")
            deps_depth = int(args.get("deps_depth") or 1)
            if deps_depth <= 0:
                raise ValueError("deps_depth must be a positive integer")
            results = slice_paths(
                jailed,
                target=_as_str_list(args.get("target")) or None,
                line_numbers=bool(args.get("line_numbers", True)),
                glob_pattern=args.get("glob") or None,
                exclude_patterns=_as_str_list(args.get("exclude")) or None,
                only_matching=bool(args.get("only_matching", False)),
                with_deps=bool(args.get("with_deps", False)),
                deps_depth=deps_depth,
            )
            return _render_results(results, int(max_tok) if max_tok is not None else None)

        if name == "list_symbols":
            raw_paths = _as_str_list(args.get("paths")) or ["."]
            jailed = [str(safe_resolve_path(p, self.root)) for p in raw_paths]
            syms = extract_symbols_from_paths(
                jailed,
                glob_pattern=args.get("glob") or None,
                exclude_patterns=_as_str_list(args.get("exclude")) or None,
            )
            query = str(args.get("query") or "").strip().lower()
            if query:
                has_wild = any(ch in query for ch in "*?[")
                syms = [
                    s
                    for s in syms
                    if (fnmatch.fnmatch(s.name.lower(), query) if has_wild else query in s.name.lower())
                ]
            return json.dumps([asdict(s) for s in syms], ensure_ascii=False, indent=2)

        if name == "slice_git_diff":
            target_root = safe_resolve_path(str(args.get("path") or "."), self.root)
            ref = str(args.get("ref") or "").strip() or None
            if ref and ref.startswith("-"):
                raise ValueError("git ref must not start with '-'")
            diff_text = run_git_diff(root=target_root, ref=ref)
            max_tok = args.get("max_tokens")
            results = slice_from_diff(
                diff_text,
                root=target_root,
                line_numbers=bool(args.get("line_numbers", True)),
                exclude_patterns=_as_str_list(args.get("exclude")) or None,
                with_deps=bool(args.get("with_deps", False)),
                deps_depth=int(args.get("deps_depth") or 1),
            )
            return _render_results(results, int(max_tok) if max_tok is not None else None)

        if name == "resolve_imports":
            raw_file = str(args.get("file_path") or "").strip()
            if not raw_file:
                raise ValueError("file_path is required")
            jailed_file = safe_resolve_path(raw_file, self.root)
            max_tok = args.get("max_tokens")
            results = slice_with_cross_imports(
                jailed_file,
                target=_as_str_list(args.get("target")) or None,
                root=self.root,
                imports_depth=int(args.get("imports_depth") or 1),
                with_deps=bool(args.get("with_deps", False)),
                deps_depth=int(args.get("deps_depth") or 1),
                line_numbers=bool(args.get("line_numbers", True)),
            )
            return _render_results(results, int(max_tok) if max_tok is not None else None)

        graph_queries = {
            "find_callers": ("symbol", find_callers, "callers"),
            "find_callees": ("symbol", find_callees, "callees"),
            "find_subclasses": ("base_class", find_subclasses, "subclasses"),
            "find_references": ("symbol", find_references, "references"),
        }
        if name in graph_queries:
            arg_key, finder, out_key = graph_queries[name]
            target_val = str(args.get(arg_key) or "").strip()
            if not target_val:
                raise ValueError(f"{arg_key} is required")
            raw_paths = _as_str_list(args.get("paths")) or ["."]
            jailed = [safe_resolve_path(p, self.root) for p in raw_paths]
            hits = finder(
                jailed,
                target_val,
                root=self.root,
                exclude=_as_str_list(args.get("exclude")) or None,
                limit=int(args.get("limit") or 200),
            )
            return json.dumps(
                {arg_key: target_val, "count": len(hits), out_key: [h.to_dict() for h in hits]},
                ensure_ascii=False,
                indent=2,
            )

        if name == "find_impact":
            target_val = str(args.get("symbol") or "").strip()
            if not target_val:
                raise ValueError("symbol is required")
            raw_paths = _as_str_list(args.get("paths")) or ["."]
            jailed = [safe_resolve_path(p, self.root) for p in raw_paths]
            rep = analyze_impact(
                jailed,
                target_val,
                root=self.root,
                exclude=_as_str_list(args.get("exclude")) or None,
                depth=int(args.get("depth") or 2),
                limit=int(args.get("limit") or 200),
            )
            return json.dumps(rep.to_dict(), ensure_ascii=False, indent=2)

        raise ValueError(f"Unknown tool: {name}")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        req_id = req.get("id")
        method = str(req.get("method") or "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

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
            tool_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            return {"jsonrpc": "2.0", "id": req_id, "result": self.call_tool(tool_name, tool_args)}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def read_mcp_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message from ``stream``; returns ``(payload, framing_mode)``."""
    while True:
        line = stream.readline()
        if not line:
            return None, "ndjson"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{"):
            return json.loads(stripped.decode("utf-8")), "ndjson"
        headers: dict[str, str] = {}
        while stripped:
            if b":" in stripped:
                k, v = stripped.split(b":", 1)
                headers[k.decode("ascii", errors="ignore").strip().lower()] = v.decode("ascii", errors="ignore").strip()
            line = stream.readline()
            if not line:
                return None, "content-length"
            stripped = line.strip()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            continue
        body = stream.read(length)
        if not body:
            return None, "content-length"
        return json.loads(body.decode("utf-8")), "content-length"


def write_mcp_message(stream: BinaryIO, payload: dict[str, Any], mode: str = "ndjson") -> None:
    """Write one JSON-RPC response using matching framing mode (``ndjson`` or ``content-length``)."""
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if mode == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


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
    while True:
        try:
            req, mode = read_mcp_message(inp)
        except (ValueError, json.JSONDecodeError) as exc:
            write_mcp_message(
                out,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                mode="ndjson",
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


if __name__ == "__main__":
    raise SystemExit(main())
