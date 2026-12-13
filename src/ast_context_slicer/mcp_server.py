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
from .mcp_specs import TOOLS_SCHEMA
from .references import find_references
from .slicer import SliceResult, extract_symbols_from_paths, format_slice_header, slice_paths

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "ast-context-slicer", "version": __version__}
MAX_MCP_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB framing cap
_MAX_MCP_HEADERS = 32
_MAX_MCP_HEADER_LINE = 8192


def safe_resolve_path(raw: str, root: Path) -> Path:
    """Resolve ``raw`` relative to ``root`` and fail closed on any path escape."""
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid path: {raw!r}")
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


def _parse_int(
    args: dict[str, Any],
    key: str,
    default: int | None,
    *,
    min_val: int = 1,
    max_val: int = 1_000_000,
) -> int | None:
    raw = args.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise TypeError(f"{key} must be an integer, got {type(raw).__name__}")
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return default
        try:
            val = int(stripped)
        except ValueError as exc:
            raise ValueError(f"{key} must be an integer, got {raw!r}") from exc
    else:
        val = raw
    if val < min_val:
        raise ValueError(f"{key} must be >= {min_val}, got {val}")
    return min(val, max_val)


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
            raw_paths = _as_str_list(args.get("paths"))
            if not raw_paths:
                raise ValueError("paths must be a non-empty list")
            jailed = [str(safe_resolve_path(p, self.root)) for p in raw_paths]
            max_tok = _parse_int(args, "max_tokens", None, min_val=1, max_val=1_000_000)
            deps_depth = _parse_int(args, "deps_depth", 1, min_val=1, max_val=16) or 1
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
            return _render_results(results, max_tok)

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
            max_tok = _parse_int(args, "max_tokens", None, min_val=1, max_val=1_000_000)
            deps_depth = _parse_int(args, "deps_depth", 1, min_val=1, max_val=16) or 1
            diff_text = run_git_diff(root=target_root, ref=ref)
            results = slice_from_diff(
                diff_text,
                root=target_root,
                line_numbers=bool(args.get("line_numbers", True)),
                exclude_patterns=_as_str_list(args.get("exclude")) or None,
                with_deps=bool(args.get("with_deps", False)),
                deps_depth=deps_depth,
            )
            return _render_results(results, max_tok)

        if name == "resolve_imports":
            raw_file = str(args.get("file_path") or "").strip()
            if not raw_file:
                raise ValueError("file_path is required")
            jailed_file = safe_resolve_path(raw_file, self.root)
            max_tok = _parse_int(args, "max_tokens", None, min_val=1, max_val=1_000_000)
            imports_depth = _parse_int(args, "imports_depth", 1, min_val=1, max_val=8) or 1
            deps_depth = _parse_int(args, "deps_depth", 1, min_val=1, max_val=16) or 1
            results = slice_with_cross_imports(
                jailed_file,
                target=_as_str_list(args.get("target")) or None,
                root=self.root,
                imports_depth=imports_depth,
                with_deps=bool(args.get("with_deps", False)),
                deps_depth=deps_depth,
                line_numbers=bool(args.get("line_numbers", True)),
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
            target_val = str(args.get(arg_key) or "").strip()
            if not target_val:
                raise ValueError(f"{arg_key} is required")
            raw_paths = _as_str_list(args.get("paths")) or ["."]
            jailed = [safe_resolve_path(p, self.root) for p in raw_paths]
            limit = _parse_int(args, "limit", 200, min_val=1, max_val=1000) or 200
            hits = finder(
                jailed,
                target_val,
                root=self.root,
                exclude=_as_str_list(args.get("exclude")) or None,
                limit=limit,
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
            depth = _parse_int(args, "depth", 2, min_val=1, max_val=5) or 2
            limit = _parse_int(args, "limit", 200, min_val=1, max_val=1000) or 200
            rep = analyze_impact(
                jailed,
                target_val,
                root=self.root,
                exclude=_as_str_list(args.get("exclude")) or None,
                depth=depth,
                limit=limit,
            )
            return json.dumps(rep.to_dict(), ensure_ascii=False, indent=2)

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
        method = str(req.get("method") or "")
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
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _decode_json_object(raw: bytes) -> dict[str, Any]:
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise TypeError("JSON-RPC payload must be a JSON object")
    return parsed


def read_mcp_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message from ``stream``; returns ``(payload, framing_mode)``."""
    while True:
        line = stream.readline(_MAX_MCP_HEADER_LINE + 1)
        if not line:
            return None, "ndjson"
        if len(line) > _MAX_MCP_HEADER_LINE and not line.lower().startswith(b"content-length:"):
            rest = stream.readline(MAX_MCP_BODY_BYTES - len(line) + 1)
            line = line + rest
            if len(line) > MAX_MCP_BODY_BYTES:
                raise ValueError(f"NDJSON line exceeded {MAX_MCP_BODY_BYTES} bytes cap")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:") or (
            b":" in stripped and stripped[:1].isalpha() and not stripped.startswith(b"{")
        ):
            headers: dict[str, str] = {}
            hdr_count = 0
            while stripped:
                hdr_count += 1
                if hdr_count > _MAX_MCP_HEADERS or len(stripped) > _MAX_MCP_HEADER_LINE:
                    raise ValueError("Excessive MCP header count or size")
                if b":" in stripped:
                    k, v = stripped.split(b":", 1)
                    headers[k.decode("ascii", errors="ignore").strip().lower()] = v.decode(
                        "ascii", errors="ignore"
                    ).strip()
                line = stream.readline(_MAX_MCP_HEADER_LINE + 1)
                if not line:
                    return None, "content-length"
                stripped = line.strip()
            raw_len = headers.get("content-length", "")
            length = int(raw_len)
            if length <= 0 or length > MAX_MCP_BODY_BYTES:
                raise ValueError(f"Content-Length out of bounds (1..{MAX_MCP_BODY_BYTES}): {length}")
            body = stream.read(length)
            if not body:
                return None, "content-length"
            return _decode_json_object(body), "content-length"
        return _decode_json_object(stripped), "ndjson"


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
        except (TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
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
