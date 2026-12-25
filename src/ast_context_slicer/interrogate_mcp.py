"""MCP tool schemas and jailed dispatch helpers for ITR (Interrogate, Then Read)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .interrogate import (
    format_interrogation_text,
    format_selective_read_text,
    interrogate_paths,
    read_selected_spans,
)
from .mcp_protocol import (
    parse_bool,
    parse_int,
    parse_str,
    parse_str_list,
    safe_resolve_path,
)

ITR_TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "interrogate_target",
        "description": (
            "Phase 1 of ITR (Interrogate, Then Read): inspect file/directory structure, token "
            "costs, safety alerts, and selectable read handles (sym:, span:, json:, sec:) "
            "BEFORE reading raw content."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative file or directory paths within workspace root (default ['.']).",
                },
                "query": {
                    "type": "string",
                    "description": "Optional keyword focus to rank recommended_reads first.",
                },
                "glob": {"type": "string"},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "max_handles": {"type": "integer", "default": 25},
                "audit_safety": {"type": "boolean", "default": True},
                "format": {"type": "string", "enum": ["text", "json"], "default": "text"},
            },
        },
    },
    {
        "name": "read_selected_spans",
        "description": (
            "Phase 2 of ITR (Interrogate, Then Read): read only chosen handles (sym:<name>, "
            "span:Lstart-Lend, json:<key.path>, sec:<heading>) under an optional max_tokens "
            "budget and context sanitization filter."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Relative file path within workspace root.",
                },
                "handles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of ITR handles returned by interrogate_target.",
                },
                "max_tokens": {"type": "integer"},
                "sanitize_context": {"type": "boolean", "default": False},
                "line_numbers": {"type": "boolean", "default": True},
                "format": {"type": "string", "enum": ["text", "json"], "default": "text"},
            },
            "required": ["file_path", "handles"],
        },
    },
]


def dispatch_itr_mcp_tool(root: Path, name: str, args: dict[str, Any]) -> str | None:
    """Dispatch ITR MCP tools jailed to ``root``; return None when ``name`` is unrelated."""
    if name == "interrogate_target":
        raw_paths = parse_str_list(args, "paths") or ["."]
        jailed = [safe_resolve_path(p, root) for p in raw_paths]
        max_handles = parse_int(args, "max_handles", 25, min_val=1, max_val=200) or 25
        cards = interrogate_paths(
            jailed,
            root=root,
            glob_pattern=parse_str(args, "glob") or None,
            exclude=parse_str_list(args, "exclude") or None,
            max_handles=max_handles,
            query=parse_str(args, "query") or None,
            audit_safety=parse_bool(args, "audit_safety", True),
        )
        fmt = parse_str(args, "format", "text").strip().lower() or "text"
        if fmt == "json":
            return json.dumps([c.to_dict() for c in cards], ensure_ascii=False, indent=2)
        return format_interrogation_text(cards)

    if name == "read_selected_spans":
        file_arg = parse_str(args, "file_path").strip()
        if not file_arg:
            raise ValueError("file_path must be a non-empty string")
        jailed_file = safe_resolve_path(file_arg, root)
        if not jailed_file.is_file():
            raise FileNotFoundError(f"File not found: {file_arg}")
        handles = parse_str_list(args, "handles")
        if not handles:
            raise ValueError("handles must be a non-empty list")
        max_tok = parse_int(args, "max_tokens", None, min_val=1, max_val=1_000_000)
        res = read_selected_spans(
            jailed_file,
            handles,
            root=root,
            max_tokens=max_tok,
            sanitize_context=parse_bool(args, "sanitize_context", False),
            line_numbers=parse_bool(args, "line_numbers", True),
        )
        fmt = parse_str(args, "format", "text").strip().lower() or "text"
        if fmt == "json":
            return json.dumps(res.to_dict(), ensure_ascii=False, indent=2)
        return format_selective_read_text(res)

    return None


__all__ = ["ITR_TOOLS_SCHEMA", "dispatch_itr_mcp_tool"]
