"""Zero-dependency read-only stdio MCP server for ``ast-context-slicer``.

Exposes token-efficient AST slicing, symbol search, diff-aware slicing, and
cross-file Python import resolution over JSON-RPC 2.0 stdio (auto-detecting both
``Content-Length`` framed LSP/MCP and newline-delimited NDJSON).
All file paths are strictly jailed to ``--root`` (fail-closed against traversal).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from ._version import __version__
from .mcp_dispatch import _render_results, dispatch_mcp_tool
from .mcp_protocol import (
    MAX_MCP_BODY_BYTES,
    PROTOCOL_VERSION,
    read_mcp_message,
    safe_resolve_path,
    write_mcp_message,
)
from .mcp_specs import TOOLS_SCHEMA

SERVER_INFO = {"name": "ast-context-slicer", "version": __version__}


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
        return dispatch_mcp_tool(self.root, name, args)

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

        if method == "notifications/initialized" or (
            method.startswith("notifications/") and req_id is None
        ):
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
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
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
    parser.add_argument(
        "--root", default=".", help="Workspace root directory (default: current dir)"
    )
    args = parser.parse_args(argv)
    return serve_stdio(root=args.root)


__all__ = [
    "MAX_MCP_BODY_BYTES",
    "PROTOCOL_VERSION",
    "SERVER_INFO",
    "TOOLS_SCHEMA",
    "AstSlicerMcpServer",
    "_render_results",
    "main",
    "read_mcp_message",
    "safe_resolve_path",
    "serve_stdio",
    "write_mcp_message",
]


if __name__ == "__main__":
    raise SystemExit(main())
