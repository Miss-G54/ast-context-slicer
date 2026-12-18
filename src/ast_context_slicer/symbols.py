"""Symbol extraction and target matching helpers for Python and fallback languages."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .discovery import iter_source_files, read_source_text
from .fallback import extract_fallback_symbols

PYTHON_SUFFIXES = frozenset({".py", ".pyi", ".pyw"})
DEF_TYPES = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class SymbolInfo:
    """Extracted symbol location entry for ``--symbols`` and matching filters."""

    path: str
    kind: str
    name: str
    start_line: int
    end_line: int


def node_span(node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int] | None:
    """Return 1-based ``(start_line, end_line)`` including decorators for a Python definition."""
    lineno = getattr(node, "lineno", None)
    if not isinstance(lineno, int) or lineno <= 0:
        return None
    dec_lines = [getattr(d, "lineno", lineno) for d in node.decorator_list if getattr(d, "lineno", None)]
    start = min([lineno, *dec_lines])
    end = getattr(node, "end_lineno", None)
    end_line = end if isinstance(end, int) and end >= start else start
    return start, end_line


def _collect_python_symbols(
    body: Sequence[ast.stmt],
    path_str: str,
    prefix: tuple[str, ...] = (),
) -> list[SymbolInfo]:
    out: list[SymbolInfo] = []
    for node in body:
        if isinstance(node, DEF_TYPES):
            span = node_span(node)
            start_line, end_line = span if span else (1, 1)
            qname = ".".join([*prefix, node.name])
            kind = (
                "class"
                if isinstance(node, ast.ClassDef)
                else ("async def" if isinstance(node, ast.AsyncFunctionDef) else "def")
            )
            out.append(SymbolInfo(path_str, kind, qname, start_line, end_line))
            if isinstance(node, ast.ClassDef):
                out.extend(_collect_python_symbols(node.body, path_str, (*prefix, node.name)))
    return out


def extract_symbols(file_path: str) -> list[SymbolInfo]:
    """Extract classes, functions, and methods with line spans from a source file."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    content = read_source_text(path)
    if path.suffix.lower() in PYTHON_SUFFIXES:
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError):
            return []
        return _collect_python_symbols(tree.body, str(path))
    return [
        SymbolInfo(str(path), kind, name, start, end)
        for kind, name, start, end in extract_fallback_symbols(content, suffix=path.suffix.lower())
    ]


def extract_symbols_from_paths(
    paths: Sequence[str | Path],
    glob_pattern: str | None = None,
    exclude_patterns: Sequence[str] | None = None,
) -> list[SymbolInfo]:
    """Extract symbols recursively across one or more files or directories."""
    symbols: list[SymbolInfo] = []
    for src_file in iter_source_files(
        paths,
        glob_pattern=glob_pattern,
        exclude_patterns=exclude_patterns,
    ):
        symbols.extend(extract_symbols(str(src_file)))
    return symbols


def file_matches_any_target(file_path: Path, targets: tuple[str, ...]) -> bool:
    """Return True when ``file_path`` defines at least one symbol or module table in ``targets``."""
    if not targets:
        return True
    syms = extract_symbols(str(file_path))
    for sym in syms:
        leaf = sym.name.rsplit(".", 1)[-1]
        if any(t == sym.name or ("." not in t and t == leaf) for t in targets):
            return True
    if file_path.suffix.lower() in PYTHON_SUFFIXES:
        try:
            tree = ast.parse(read_source_text(file_path))
        except (OSError, SyntaxError, ValueError):
            return False
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id in targets for t in node.targets
            ):
                return True
            if (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id in targets
            ):
                return True
    return False
