"""Same-file Python AST dependency resolution for ``--with-deps`` target expansion."""

from __future__ import annotations

import ast
from collections import deque
from collections.abc import Sequence

_FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _param_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    args = node.args
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return names


def _index_module_symbols(
    tree: ast.Module,
) -> tuple[dict[str, ast.AST], dict[str, set[str]]]:
    """Map qualified symbol names to AST nodes and class names to their method sets."""
    nodes: dict[str, ast.AST] = {}
    class_methods: dict[str, set[str]] = {}
    for stmt in tree.body:
        if isinstance(stmt, _FUNC_TYPES):
            nodes[stmt.name] = stmt
        elif isinstance(stmt, ast.ClassDef):
            nodes[stmt.name] = stmt
            methods: set[str] = set()
            for item in stmt.body:
                if isinstance(item, _FUNC_TYPES):
                    nodes[f"{stmt.name}.{item.name}"] = item
                    methods.add(item.name)
            class_methods[stmt.name] = methods
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    nodes.setdefault(tgt.id, stmt)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            nodes.setdefault(stmt.target.id, stmt)
    return nodes, class_methods


def _direct_refs(
    qname: str,
    node: ast.AST,
    nodes: dict[str, ast.AST],
    class_methods: dict[str, set[str]],
) -> list[str]:
    """Return same-file symbol names directly referenced inside ``node``."""
    owner_cls = qname.split(".", 1)[0] if "." in qname else (
        qname if isinstance(node, ast.ClassDef) else ""
    )
    shadowed = _param_names(node) if isinstance(node, _FUNC_TYPES) else set()
    if isinstance(node, _FUNC_TYPES):
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                shadowed.add(child.id)

    found: list[str] = []
    seen: set[str] = set()

    def _add(sym: str) -> None:
        if sym != qname and sym in nodes and sym not in seen:
            seen.add(sym)
            found.append(sym)

    for child in ast.walk(node):
        if isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name):
            base = child.value.id
            if base in ("self", "cls") and owner_cls:
                if child.attr in class_methods.get(owner_cls, ()):
                    _add(f"{owner_cls}.{child.attr}")
            elif base in class_methods and child.attr in class_methods[base]:
                _add(f"{base}.{child.attr}")
        elif (
            isinstance(child, ast.Name)
            and isinstance(child.ctx, ast.Load)
            and child.id not in shadowed
            and child.id in nodes
        ):
            _add(child.id)
    return found


def resolve_python_target_deps(
    tree: ast.Module,
    targets: Sequence[str],
    *,
    depth: int = 1,
) -> tuple[str, ...]:
    """Expand ``targets`` with direct/transitive same-file dependencies up to ``depth`` hops."""
    clean = [t.strip() for t in targets if t and t.strip()]
    if not clean or depth <= 0:
        return tuple(dict.fromkeys(clean))

    nodes, class_methods = _index_module_symbols(tree)
    ordered: list[str] = list(dict.fromkeys(clean))
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque()

    for raw in ordered:
        if raw in nodes:
            visited.add(raw)
            queue.append((raw, 0))
        elif "." not in raw:
            for key in nodes:
                if key.endswith(f".{raw}") and key not in visited:
                    visited.add(key)
                    queue.append((key, 0))

    while queue:
        cur, dist = queue.popleft()
        if dist >= depth:
            continue
        for ref in _direct_refs(cur, nodes[cur], nodes, class_methods):
            if ref not in ordered:
                ordered.append(ref)
            if ref not in visited:
                visited.add(ref)
                queue.append((ref, dist + 1))

    return tuple(ordered)


def resolve_python_deps(
    source: str,
    target: str | Sequence[str],
    *,
    depth: int = 1,
) -> tuple[str, ...]:
    """Parse ``source`` and return ``target`` plus referenced local symbols up to ``depth`` hops."""
    targets = (target,) if isinstance(target, str) else tuple(target)
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return tuple(t.strip() for t in targets if t and t.strip())
    return resolve_python_target_deps(tree, targets, depth=depth)
