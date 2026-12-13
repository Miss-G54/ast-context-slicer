"""AST-verified Python cross-reference finder (calls, imports, types, bases, decorators)."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .discovery import iter_source_files, read_source_text


@dataclass(frozen=True)
class ReferenceHit:
    """Single AST-verified Python reference to a symbol."""

    file: str
    line: int
    enclosing_symbol: str
    kind: str  # import | decorator | base_class | annotation | raise | except | call | attribute | name
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def module_matches(mod_name: str | None, qualifier: str) -> bool:
    """Return True when an imported module matches a dotted symbol qualifier."""
    if not qualifier:
        return True
    if not mod_name:
        return False
    return mod_name == qualifier or mod_name.endswith(f".{qualifier}")


def _resolve_import_from_module(rel_path: str, module: str | None, level: int) -> str | None:
    """Resolve relative `from .pkg import x` targets against `rel_path`."""
    if level <= 0:
        return module
    pkg_parts = [p for p in rel_path.replace("\\", "/").split("/")[:-1] if p and p != "."]
    drop = level - 1
    if drop > len(pkg_parts):
        return module
    base = pkg_parts[: len(pkg_parts) - drop]
    if module:
        base.extend(module.split("."))
    return ".".join(base) if base else None


class _ReferenceVisitor(ast.NodeVisitor):
    def __init__(
        self,
        *,
        rel_path: str,
        lines: list[str],
        target_name: str,
        attribute_only: bool,
        qualifier: str = "",
    ) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.target_name = target_name
        self.attribute_only = attribute_only
        self.qualifier = qualifier
        self._local_names: set[str] = set() if attribute_only else {target_name}
        self._scope: list[str] = []
        self._role_stack: list[str] = []
        self._handled_nodes: set[int] = set()
        self.hits: list[ReferenceHit] = []

    def _module_matches(self, mod_name: str | None) -> bool:
        return module_matches(mod_name, self.qualifier)

    def _enclosing(self) -> str:
        return ".".join(self._scope) if self._scope else "<module>"

    def _active_role(self) -> str:
        return self._role_stack[-1] if self._role_stack else ""

    def _emit(self, node: ast.AST, kind: str) -> None:
        ln = int(getattr(node, "lineno", 1))
        src_line = self.lines[ln - 1].strip() if 1 <= ln <= len(self.lines) else ""
        self.hits.append(
            ReferenceHit(
                file=self.rel_path,
                line=ln,
                enclosing_symbol=self._enclosing(),
                kind=kind,
                snippet=src_line[:200],
            )
        )

    def _visit_with_role(self, nodes: ast.AST | Sequence[ast.AST] | None, role: str) -> None:
        if nodes is None:
            return
        self._role_stack.append(role)
        try:
            if isinstance(nodes, ast.AST):
                self.visit(nodes)
            else:
                for item in nodes:
                    if isinstance(item, ast.AST):
                        self.visit(item)
        finally:
            self._role_stack.pop()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            mod_part, _, leaf = alias.name.rpartition(".")
            if self.attribute_only:
                if leaf == self.target_name and self._module_matches(mod_part):
                    self._emit(alias, "import")
                    if alias.asname:
                        self._local_names.add(alias.asname)
            elif leaf == self.target_name or alias.asname == self.target_name:
                self._emit(alias, "import")
                if alias.asname:
                    self._local_names.add(alias.asname)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        resolved_mod = _resolve_import_from_module(
            self.rel_path, node.module, int(getattr(node, "level", 0) or 0)
        )
        if not self._module_matches(resolved_mod):
            return
        for alias in node.names:
            leaf = alias.name.rsplit(".", 1)[-1]
            if leaf == self.target_name or (not self.attribute_only and alias.asname == self.target_name):
                self._emit(alias, "import")
                local = alias.asname or leaf
                if local and local != "*":
                    self._local_names.add(local)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._visit_with_role(node.decorator_list, "decorator")
        self._visit_with_role(getattr(node, "type_params", ()), "annotation")
        self._visit_with_role(node.bases, "base_class")
        for kw in node.keywords:
            self._visit_with_role(kw.value, "base_class")
        self._scope.append(node.name)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scope.pop()

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._visit_with_role(node.decorator_list, "decorator")
        self._visit_with_role(getattr(node, "type_params", ()), "annotation")
        self._scope.append(node.name)
        try:
            all_args = [
                *node.args.posonlyargs,
                *node.args.args,
                node.args.vararg,
                *node.args.kwonlyargs,
                node.args.kwarg,
            ]
            for arg in all_args:
                if arg is not None and arg.annotation is not None:
                    self._visit_with_role(arg.annotation, "annotation")
            for default in [*node.args.defaults, *node.args.kw_defaults]:
                if default is not None:
                    self.visit(default)
            if node.returns is not None:
                self._visit_with_role(node.returns, "annotation")
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.target)
        self._visit_with_role(node.annotation, "annotation")
        if node.value is not None:
            self.visit(node.value)

    def visit_Raise(self, node: ast.Raise) -> None:
        self._visit_with_role(node.exc, "raise")
        if node.cause is not None:
            self.visit(node.cause)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self._visit_with_role(node.type, "except")
        for stmt in node.body:
            self.visit(stmt)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        role = self._active_role()
        matched_kind = role if role in ("decorator", "raise") else "call"
        if (
            isinstance(func, ast.Name) and func.id in self._local_names
        ) or (isinstance(func, ast.Attribute) and func.attr == self.target_name):
            self._emit(node, matched_kind)
            self._handled_nodes.add(id(func))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if id(node) not in self._handled_nodes and node.attr == self.target_name:
            self._emit(node, self._active_role() or "attribute")
            self._handled_nodes.add(id(node))
        self.visit(node.value)

    def visit_Name(self, node: ast.Name) -> None:
        if id(node) not in self._handled_nodes and node.id in self._local_names:
            self._emit(node, self._active_role() or "name")


def find_references(
    paths: Sequence[str | Path],
    symbol: str,
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = "*.py",
    exclude: Sequence[str] | None = None,
    limit: int = 200,
) -> list[ReferenceHit]:
    """Find AST-verified references to ``symbol`` across Python files."""
    clean_sym = (symbol or "").strip()
    if not clean_sym:
        raise ValueError("symbol must be a non-empty string")
    attribute_only = "." in clean_sym
    qualifier, target_name = clean_sym.rsplit(".", 1) if attribute_only else ("", clean_sym)
    base_root = Path(root).resolve() if root is not None else None
    cap = max(1, int(limit or 200))

    all_hits: list[ReferenceHit] = []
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
        visitor = _ReferenceVisitor(
            rel_path=rel,
            lines=source.splitlines(),
            target_name=target_name,
            attribute_only=attribute_only,
            qualifier=qualifier,
        )
        visitor.visit(tree)
        all_hits.extend(visitor.hits)
        if len(all_hits) >= cap:
            return all_hits[:cap]
    return all_hits


def format_references_text(symbol: str, hits: Sequence[ReferenceHit]) -> str:
    """Render reference hits as compact human/agent-readable lines."""
    if not hits:
        return f"No references found for '{symbol}'."
    lines = [f"# References to `{symbol}` ({len(hits)} sites)"]
    for h in hits:
        lines.append(f"- {h.file}:{h.line} [{h.enclosing_symbol}] ({h.kind}) -> {h.snippet}")
    return "\n".join(lines)
