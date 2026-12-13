"""Forward AST callee graph and class hierarchy finder for Python codebases (stdlib only)."""

from __future__ import annotations

import ast
from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .discovery import iter_source_files, read_source_text


@dataclass(frozen=True)
class CalleeHit:
    """Single AST-verified call emitted by a target function, method, or class."""

    file: str
    line: int
    caller_symbol: str
    callee: str
    kind: str  # "direct" | "attribute"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SubclassHit:
    """Class inheritance entry matching a target base class name."""

    file: str
    line: int
    class_name: str
    bases: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iter_python_trees(
    paths: Sequence[str | Path],
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = "*.py",
    exclude: Sequence[str] | None = None,
) -> Iterator[tuple[str, ast.Module]]:
    base_root = Path(root).resolve() if root is not None else None
    for fp in iter_source_files(paths, glob_pattern=glob_pattern, exclude_patterns=exclude):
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
        yield rel, tree


def _format_callee(func: ast.expr) -> tuple[str, str]:
    if isinstance(func, ast.Name):
        return func.id, "direct"
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur: ast.expr = func.value
        while isinstance(cur, ast.Attribute) and len(parts) < 16:
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        elif isinstance(cur, ast.Call):
            if isinstance(cur.func, ast.Name) and cur.func.id == "super":
                parts.append("super()")
            else:
                parts.append("<call>")
        return ".".join(reversed(parts)), "attribute"
    return "", ""


def _expr_name(node: ast.expr) -> str:
    base = node.value if isinstance(node, ast.Subscript) else node
    if isinstance(base, ast.Name):
        return base.id
    if isinstance(base, ast.Attribute):
        lhs = _expr_name(base.value)
        return f"{lhs}.{base.attr}" if lhs else base.attr
    return ast.unparse(node) if hasattr(ast, "unparse") else ""


class _CalleeVisitor(ast.NodeVisitor):
    def __init__(self, *, rel_path: str, target_symbol: str) -> None:
        self.rel_path = rel_path
        self.target = target_symbol
        self.has_dot = "." in target_symbol
        self._scope: list[str] = []
        self.hits: list[CalleeHit] = []

    def _matches_scope(self) -> bool:
        if not self._scope:
            return False
        if not self.has_dot:
            return self.target in self._scope
        qname = ".".join(self._scope)
        return (
            qname == self.target
            or qname.startswith(f"{self.target}.")
            or qname.endswith(f".{self.target}")
            or f".{self.target}." in qname
        )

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
        if self._matches_scope():
            callee, kind = _format_callee(node.func)
            if callee:
                self.hits.append(
                    CalleeHit(
                        file=self.rel_path,
                        line=int(getattr(node, "lineno", 1)),
                        caller_symbol=".".join(self._scope),
                        callee=callee,
                        kind=kind,
                    )
                )
        self.generic_visit(node)


def find_callees(
    paths: Sequence[str | Path],
    symbol: str,
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = "*.py",
    exclude: Sequence[str] | None = None,
    limit: int = 200,
) -> list[CalleeHit]:
    """Find AST-verified calls made inside ``symbol`` (function, ``Class.method``, or ``Class``)."""
    clean_sym = (symbol or "").strip()
    if not clean_sym:
        raise ValueError("symbol must be a non-empty string")
    cap = max(1, int(limit or 200))
    hits: list[CalleeHit] = []
    for rel, tree in _iter_python_trees(paths, root=root, glob_pattern=glob_pattern, exclude=exclude):
        visitor = _CalleeVisitor(rel_path=rel, target_symbol=clean_sym)
        visitor.visit(tree)
        hits.extend(visitor.hits)
        if len(hits) >= cap:
            return hits[:cap]
    return hits


def _collect_import_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                if local and alias.name:
                    aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                target = f"{mod}.{alias.name}" if mod else alias.name
                if local:
                    aliases[local] = target
    return aliases


def _resolve_base_name(name: str, aliases: dict[str, str]) -> str:
    if not name:
        return ""
    if "." in name:
        head, rest = name.split(".", 1)
        if head in aliases:
            return f"{aliases[head]}.{rest}"
        return name
    return aliases.get(name, name)


def _base_matches(raw_name: str, resolved_name: str, clean_base: str, leaf_target: str, has_dot: bool) -> bool:
    if has_dot:
        return raw_name == clean_base or resolved_name == clean_base or resolved_name.endswith(f".{clean_base}")
    return raw_name.rsplit(".", 1)[-1] == leaf_target or resolved_name.rsplit(".", 1)[-1] == leaf_target


def find_subclasses(
    paths: Sequence[str | Path],
    base_class: str,
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = "*.py",
    exclude: Sequence[str] | None = None,
    limit: int = 200,
) -> list[SubclassHit]:
    """Find Python classes inheriting directly from ``base_class`` across paths."""
    clean_base = (base_class or "").strip()
    if not clean_base:
        raise ValueError("base_class must be a non-empty string")
    leaf_target = clean_base.rsplit(".", 1)[-1]
    has_dot = "." in clean_base
    cap = max(1, int(limit or 200))
    hits: list[SubclassHit] = []

    for rel, tree in _iter_python_trees(paths, root=root, glob_pattern=glob_pattern, exclude=exclude):
        aliases = _collect_import_aliases(tree)
        class_nodes = sorted(
            (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.bases),
            key=lambda n: (int(getattr(n, "lineno", 1)), int(getattr(n, "col_offset", 0))),
        )
        for node in class_nodes:
            base_names = [_expr_name(b) for b in node.bases]
            matched = any(
                _base_matches(bn, _resolve_base_name(bn, aliases), clean_base, leaf_target, has_dot)
                for bn in base_names
                if bn
            )
            if matched:
                hits.append(
                    SubclassHit(
                        file=rel,
                        line=int(getattr(node, "lineno", 1)),
                        class_name=node.name,
                        bases=[b for b in base_names if b],
                    )
                )
                if len(hits) >= cap:
                    return hits[:cap]
    return hits


def format_callees_text(symbol: str, hits: Sequence[CalleeHit]) -> str:
    """Render callee hits as compact lines."""
    if not hits:
        return f"# [No callees found for {symbol}]"
    out = [f"# [Callees for {symbol}: {len(hits)} hit(s)]"]
    out.extend(f"{h.file}:{h.line}\t[{h.caller_symbol}]\t{h.callee} ({h.kind})" for h in hits)
    return "\n".join(out)


def format_subclasses_text(base_class: str, hits: Sequence[SubclassHit]) -> str:
    """Render subclass hits as compact lines."""
    if not hits:
        return f"# [No subclasses found for {base_class}]"
    out = [f"# [Subclasses of {base_class}: {len(hits)} hit(s)]"]
    out.extend(f"{h.file}:{h.line}\tclass {h.class_name}({', '.join(h.bases)})" for h in hits)
    return "\n".join(out)
