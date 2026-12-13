"""Reverse AST call-graph / caller finder for Python codebases (stdlib only)."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .discovery import iter_source_files, read_source_text
from .references import module_matches


@dataclass(frozen=True)
class CallerHit:
    """Single AST-verified call site referencing a target symbol."""

    file: str
    line: int
    enclosing_symbol: str
    kind: str  # "direct" | "attribute"
    call_expr: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _CallSiteVisitor(ast.NodeVisitor):
    def __init__(
        self,
        *,
        rel_path: str,
        lines: list[str],
        qualifier: str,
        target_name: str,
        attribute_only: bool,
    ) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.qualifier = qualifier
        self.target_name = target_name
        self.attribute_only = attribute_only
        self._local_names: set[str] = set() if attribute_only else {target_name}
        self._scope: list[str] = []
        self.hits: list[CallerHit] = []

    def _enclosing(self) -> str:
        return ".".join(self._scope) if self._scope else "<module>"

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if not module_matches(node.module, self.qualifier):
            return
        for alias in node.names:
            leaf = alias.name.rsplit(".", 1)[-1]
            if leaf == self.target_name or (not self.attribute_only and alias.asname == self.target_name):
                local = alias.asname or leaf
                if local and local != "*":
                    self._local_names.add(local)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    def visit_Call(self, node: ast.Call) -> None:
        kind = ""
        func = node.func
        if isinstance(func, ast.Name) and func.id in self._local_names:
            kind = "direct"
        elif isinstance(func, ast.Attribute) and func.attr == self.target_name:
            kind = "attribute"

        if kind:
            ln = int(getattr(node, "lineno", 1))
            src_line = self.lines[ln - 1].strip() if 1 <= ln <= len(self.lines) else ""
            self.hits.append(
                CallerHit(
                    file=self.rel_path,
                    line=ln,
                    enclosing_symbol=self._enclosing(),
                    kind=kind,
                    call_expr=src_line[:200],
                )
            )
        self.generic_visit(node)


def find_callers(
    paths: Sequence[str | Path],
    symbol: str,
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = "*.py",
    exclude: Sequence[str] | None = None,
    limit: int = 200,
) -> list[CallerHit]:
    """Find AST-verified call sites for `symbol` (or `Class.method`) across Python files."""
    clean_sym = (symbol or "").strip()
    if not clean_sym:
        raise ValueError("symbol must be a non-empty string")

    attribute_only = "." in clean_sym
    qualifier, target_name = clean_sym.rsplit(".", 1) if attribute_only else ("", clean_sym)
    base_root = Path(root).resolve() if root is not None else None

    files = iter_source_files(paths, glob_pattern=glob_pattern, exclude_patterns=exclude)
    all_hits: list[CallerHit] = []
    cap = max(1, int(limit or 200))

    for fp in files:
        if fp.suffix.lower() != ".py":
            continue
        try:
            source = read_source_text(fp)
            tree = ast.parse(source, filename=str(fp))
        except (OSError, SyntaxError, ValueError):
            continue

        if base_root is not None:
            try:
                rel = fp.resolve().relative_to(base_root).as_posix()
            except ValueError:
                rel = fp.as_posix()
        else:
            rel = fp.as_posix()

        visitor = _CallSiteVisitor(
            rel_path=rel,
            lines=source.splitlines(),
            qualifier=qualifier,
            target_name=target_name,
            attribute_only=attribute_only,
        )
        visitor.visit(tree)
        all_hits.extend(visitor.hits)
        if len(all_hits) >= cap:
            return all_hits[:cap]

    return all_hits


def format_callers_text(symbol: str, hits: Sequence[CallerHit]) -> str:
    """Render caller hits as compact human/agent-readable lines."""
    if not hits:
        return f"No callers found for '{symbol}'."
    lines = [f"# Callers of `{symbol}` ({len(hits)} sites)"]
    for h in hits:
        lines.append(f"- {h.file}:{h.line} [{h.enclosing_symbol}] ({h.kind}) -> {h.call_expr}")
    return "\n".join(lines)
