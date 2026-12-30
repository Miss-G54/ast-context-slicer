"""JSON Schema tool definitions for the ``ast-context-slicer`` MCP server."""

from __future__ import annotations

from typing import Any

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
                "preserve_comments": {"type": "boolean", "default": False},
                "unfold_hints": {"type": "boolean", "default": False},
                "sanitize_context": {"type": "boolean", "default": False},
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
                "preserve_comments": {"type": "boolean", "default": False},
                "unfold_hints": {"type": "boolean", "default": False},
                "sanitize_context": {"type": "boolean", "default": False},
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
                "preserve_comments": {"type": "boolean", "default": False},
                "unfold_hints": {"type": "boolean", "default": False},
                "sanitize_context": {"type": "boolean", "default": False},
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
    {
        "name": "analyze_import_graph",
        "description": (
            "Build local Python module import graph, distinguishing runtime circular imports "
            "from TYPE_CHECKING/lazy guarded cycles, plus fan-in/fan-out coupling hubs and orphans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "exclude": {"type": "array", "items": {"type": "string"}},
                "cycles_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "Return compact cycle summary only (omitting full edges/modules).",
                },
            },
        },
    },
    {
        "name": "analyze_diff_impact",
        "description": (
            "Compute combined AST blast-radius for all Python symbols modified in `git diff`, "
            "listing untouched affected files, recommended tests, and overall risk_level."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "ref": {"type": "string", "description": "Optional git ref/range (e.g. 'main...HEAD')."},
                "depth": {"type": "integer", "default": 2, "description": "Caller hop depth (1-3)."},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 200},
            },
        },
    },
    {
        "name": "find_dead_symbols",
        "description": (
            "Detect unreferenced Python functions, classes, and private methods across workspace "
            "paths (respecting __all__, pyproject scripts, pytest tests, and framework decorators), "
            "returning JSON or SARIF 2.1.0."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "exclude": {"type": "array", "items": {"type": "string"}},
                "include_exports": {"type": "boolean", "default": False},
                "include_methods": {"type": "boolean", "default": False},
                "min_confidence": {
                    "type": "string",
                    "enum": ["medium", "high"],
                    "default": "medium",
                },
                "format": {"type": "string", "enum": ["json", "sarif"], "default": "json"},
                "limit": {"type": "integer", "default": 200},
            },
        },
    },
    {
        "name": "unfold_symbol",
        "description": (
            "Selectively unfold one or more symbols (`func`, `ClassName`, `ClassName.method`, or "
            "constant table) verbatim with comments, exact line spans, and next-hop local call hints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Relative or absolute source file path within workspace root.",
                },
                "symbols": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Symbol names to unfold verbatim (e.g. ['Service.run', '_validate']).",
                },
                "with_hints": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include local referenced symbols for incremental follow-up unfolding.",
                },
                "sanitize_context": {
                    "type": "boolean",
                    "default": False,
                    "description": "Neutralize invisible Trojan Source, Unicode Tag stego, ANSI, and covert HTML-comment injections.",
                },
                "format": {
                    "type": "string",
                    "enum": ["text", "json"],
                    "default": "text",
                },
            },
            "required": ["file_path", "symbols"],
        },
    },
    {
        "name": "find_definition",
        "description": (
            "Multi-language go-to-definition lookup (Python AST + Rust/Go/TS/JS/C#/Java/Kotlin/C++) "
            "returning ranked definitions with file, line span, signature, and docstring hover."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {
                    "type": "string",
                    "description": "Symbol name, Class.method, or glob pattern (e.g. '*Router').",
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "glob": {"type": "string"},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "kind": {"type": "string", "description": "Optional kind filter (class, method, def, fn, struct)."},
                "limit": {"type": "integer", "default": 20},
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "navigate_symbol",
        "description": (
            "One-shot SWELSP symbol navigation dossier combining ranked definitions, hover signatures, "
            "optional source body excerpt, direct callers, callees, references, subclasses, and next targets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {
                    "type": "string",
                    "description": "Symbol name or Class.method to navigate.",
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "glob": {"type": "string"},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "max_defs": {"type": "integer", "default": 5},
                "max_refs": {"type": "integer", "default": 15},
                "include_body": {"type": "boolean", "default": False},
                "max_body_lines": {"type": "integer", "default": 80},
                "format": {"type": "string", "enum": ["text", "json"], "default": "text"},
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "audit_context_safety",
        "description": (
            "Audit source/documentation files for invisible BiDi Trojan Source (ACS-SEC-001), "
            "Unicode Tag/Variation-Selector stego (ACS-SEC-002), ANSI/OSC 52 escapes (ACS-SEC-003), "
            "and covert HTML-comment prompt injections (ACS-SEC-004), returning JSON, SARIF 2.1.0, or text."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative paths within workspace root (default ['.']).",
                },
                "glob": {"type": "string"},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "format": {
                    "type": "string",
                    "enum": ["json", "sarif", "text"],
                    "default": "json",
                },
            },
        },
    },
]

from .agent_rules_guard import AGENT_RULES_TOOLS_SCHEMA
from .git_meta_guard import GIT_META_TOOLS_SCHEMA
from .interrogate_mcp import ITR_TOOLS_SCHEMA
from .pr_framing_guard import PR_FRAMING_TOOLS_SCHEMA

TOOLS_SCHEMA.extend(ITR_TOOLS_SCHEMA)
TOOLS_SCHEMA.extend(AGENT_RULES_TOOLS_SCHEMA)
TOOLS_SCHEMA.extend(PR_FRAMING_TOOLS_SCHEMA)
TOOLS_SCHEMA.extend(GIT_META_TOOLS_SCHEMA)
