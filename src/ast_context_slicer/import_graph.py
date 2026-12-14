"""Local Python module import graph, circular-import detection, and coupling metrics (stdlib-only)."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .cross_deps import ImportBinding, _is_within_root, resolve_import_target
from .discovery import iter_source_files, read_source_text
from .symbols import PYTHON_SUFFIXES

_KIND_PRIORITY = {"type_checking": 1, "lazy": 2, "runtime": 3}
_MAX_CYCLES = 100


@dataclass(frozen=True)
class ImportEdge:
    """Directed local import dependency between two Python files."""

    source: str
    target: str
    line: int
    kind: str  # "runtime" | "lazy" | "type_checking"
    statement: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ModuleMetrics:
    """Coupling metrics for a single Python module in the local graph."""

    file: str
    fan_in: int
    fan_out: int
    runtime_fan_out: int
    instability: float
    imports: list[str]
    imported_by: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ImportGraphReport:
    """Full local Python import graph, circular import analysis, and coupling summary."""

    root: str
    module_count: int
    edge_count: int
    runtime_cycles: list[list[str]]
    all_cycles: list[list[str]]
    orphans: list[str]
    top_hubs: list[ModuleMetrics]
    edges: list[ImportEdge]
    modules: list[ModuleMetrics]

    def to_dict(self, *, cycles_only: bool = False) -> dict[str, Any]:
        base: dict[str, Any] = {
            "root": self.root,
            "module_count": self.module_count,
            "edge_count": self.edge_count,
            "runtime_cycle_count": len(self.runtime_cycles),
            "all_cycle_count": len(self.all_cycles),
            "runtime_cycles": self.runtime_cycles,
            "all_cycles": self.all_cycles,
        }
        if cycles_only:
            return base
        return {
            **base,
            "orphans": self.orphans,
            "top_hubs": [h.to_dict() for h in self.top_hubs],
            "edges": [e.to_dict() for e in self.edges],
            "modules": [m.to_dict() for m in self.modules],
        }


def _is_type_checking_expr(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Name) and expr.id == "TYPE_CHECKING":
        return True
    if isinstance(expr, ast.Attribute) and expr.attr == "TYPE_CHECKING":
        return True
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        return any(_is_type_checking_expr(v) for v in expr.values)
    return False


def _is_not_type_checking_expr(expr: ast.expr) -> bool:
    return isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not) and _is_type_checking_expr(expr.operand)


def _has_main_guard(tree: ast.Module) -> bool:
    for stmt in tree.body:
        if not isinstance(stmt, ast.If) or not isinstance(stmt.test, ast.Compare):
            continue
        if len(stmt.test.ops) != 1 or not isinstance(stmt.test.ops[0], ast.Eq):
            continue
        left = stmt.test.left
        right = stmt.test.comparators[0]
        pair = (left, right)
        has_name = any(isinstance(n, ast.Name) and n.id == "__name__" for n in pair)
        has_main = any(isinstance(n, ast.Constant) and n.value == "__main__" for n in pair)
        if has_name and has_main:
            return True
    return False


def _is_entrypoint_or_test(rel_posix: str) -> bool:
    parts = Path(rel_posix).parts
    name = parts[-1] if parts else rel_posix
    if name in {"__init__.py", "__main__.py", "conftest.py", "setup.py"}:
        return True
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    return any(p in {"tests", "test"} for p in parts[:-1])


class _ScopedImportCollector(ast.NodeVisitor):
    """Collect import bindings tagged with execution scope (`runtime`, `lazy`, `type_checking`)."""

    def __init__(self) -> None:
        self.items: list[tuple[ImportBinding, int, str, str]] = []
        self._in_type_checking = False
        self._func_depth = 0

    def _current_kind(self) -> str:
        if self._in_type_checking:
            return "type_checking"
        if self._func_depth > 0:
            return "lazy"
        return "runtime"

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_depth += 1
        self.generic_visit(node)
        self._func_depth -= 1

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._func_depth += 1
        self.generic_visit(node)
        self._func_depth -= 1

    def visit_If(self, node: ast.If) -> None:
        prev_tc = self._in_type_checking
        if _is_type_checking_expr(node.test):
            self._in_type_checking = True
            for stmt in node.body:
                self.visit(stmt)
            self._in_type_checking = prev_tc
            for stmt in node.orelse:
                self.visit(stmt)
            return
        if _is_not_type_checking_expr(node.test):
            for stmt in node.body:
                self.visit(stmt)
            self._in_type_checking = True
            for stmt in node.orelse:
                self.visit(stmt)
            self._in_type_checking = prev_tc
            return
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        kind = self._current_kind()
        line = getattr(node, "lineno", 1)
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            stmt = f"import {alias.name}" + (f" as {alias.asname}" if alias.asname else "")
            self.items.append(
                (ImportBinding(local_name=local, module=alias.name, level=0, imported_symbol=None), line, kind, stmt)
            )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        kind = self._current_kind()
        line = getattr(node, "lineno", 1)
        prefix = "." * node.level + (node.module or "")
        for alias in node.names:
            if alias.name == "*":
                stmt = f"from {prefix} import *"
                self.items.append(
                    (ImportBinding(local_name="*", module=node.module, level=node.level, imported_symbol=None), line, kind, stmt)
                )
                continue
            local = alias.asname or alias.name
            stmt = f"from {prefix} import {alias.name}" + (f" as {alias.asname}" if alias.asname else "")
            self.items.append(
                (ImportBinding(local_name=local, module=node.module, level=node.level, imported_symbol=alias.name), line, kind, stmt)
            )


def _tarjan_sccs(nodes: list[str], adj: dict[str, list[str]]) -> list[list[str]]:
    """Iterative Tarjan strongly connected components algorithm (no recursion-depth limits)."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tarjan_stack: list[str] = []
    sccs: list[list[str]] = []

    for start in nodes:
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, nb_idx = call_stack[-1]
            neighbors = adj.get(v, [])
            if nb_idx < len(neighbors):
                call_stack[-1] = (v, nb_idx + 1)
                w = neighbors[nb_idx]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack and indices[w] < lowlink[v]:
                    lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(sorted(comp))
    return sccs


def _find_canonical_cycles(
    nodes: list[str],
    adj: dict[str, list[str]],
    *,
    max_cycles: int = _MAX_CYCLES,
) -> list[list[str]]:
    """Enumerate canonical elementary cycles in sorted order (bounded for dense graphs)."""
    cycles: list[list[str]] = []
    sccs = [c for c in _tarjan_sccs(nodes, adj) if len(c) >= 2]
    sccs.sort()

    for comp in sccs:
        if len(cycles) >= max_cycles:
            break
        comp_set = set(comp)
        sub_adj = {u: [v for v in adj.get(u, []) if v in comp_set] for u in comp}
        for start in comp:
            if len(cycles) >= max_cycles:
                break
            stack: list[tuple[str, list[str], set[str], int]] = [(start, [start], {start}, 0)]
            while stack and len(cycles) < max_cycles:
                curr, path, in_path, idx = stack[-1]
                nbs = sub_adj.get(curr, [])
                if idx >= len(nbs):
                    stack.pop()
                    continue
                stack[-1] = (curr, path, in_path, idx + 1)
                nxt = nbs[idx]
                if nxt < start:
                    continue
                if nxt == start:
                    cycles.append([*path, start])
                    continue
                if nxt not in in_path:
                    stack.append((nxt, [*path, nxt], in_path | {nxt}, 0))
    cycles.sort()
    return cycles


def _collect_import_roots(root_path: Path, py_files: Sequence[Path]) -> list[Path]:
    candidates: list[Path] = []
    for base in (root_path, root_path / "src"):
        if base.is_dir() and _is_within_root(base, root_path):
            rb = base.resolve()
            if rb not in candidates:
                candidates.append(rb)
    for fp in py_files:
        cur = fp.resolve().parent
        while (cur / "__init__.py").is_file() and cur != root_path and _is_within_root(cur.parent, root_path):
            cur = cur.parent
        if _is_within_root(cur, root_path) and cur not in candidates:
            candidates.append(cur)
    return candidates


def analyze_import_graph(
    paths: Sequence[str | Path],
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = "*.py",
    exclude: Sequence[str] | None = None,
    max_cycles: int = _MAX_CYCLES,
) -> ImportGraphReport:
    """Build local Python module import graph, circular import list, and coupling metrics."""
    raw_paths = list(paths) if paths else ["."]
    if root is not None:
        root_path = Path(root).resolve()
    elif len(raw_paths) == 1 and Path(raw_paths[0]).is_dir():
        root_path = Path(raw_paths[0]).resolve()
    else:
        root_path = Path.cwd().resolve()

    discovered = [
        p.resolve()
        for p in iter_source_files(raw_paths, glob_pattern=glob_pattern, exclude_patterns=exclude)
        if p.suffix.lower() in PYTHON_SUFFIXES and _is_within_root(p, root_path)
    ]
    discovered.sort()

    def _rel(p: Path) -> str:
        try:
            return p.relative_to(root_path).as_posix()
        except ValueError:
            return p.as_posix()

    known_files = set(discovered)
    import_roots = _collect_import_roots(root_path, discovered)
    rel_map = {p: _rel(p) for p in discovered}
    main_guard_files: set[str] = set()
    edge_best: dict[tuple[str, str], ImportEdge] = {}

    for fp in discovered:
        src_rel = rel_map[fp]
        try:
            tree = ast.parse(read_source_text(fp))
        except (OSError, SyntaxError, ValueError):
            continue
        if _has_main_guard(tree):
            main_guard_files.add(src_rel)
        collector = _ScopedImportCollector()
        collector.visit(tree)
        for binding, line, kind, stmt in collector.items:
            resolved = resolve_import_target(fp, binding, root_path, import_roots)
            if resolved is None:
                continue
            target_file = resolved[0].resolve()
            if target_file == fp or target_file not in known_files:
                continue
            tgt_rel = rel_map[target_file]
            key = (src_rel, tgt_rel)
            prev = edge_best.get(key)
            if prev is None or _KIND_PRIORITY[kind] > _KIND_PRIORITY[prev.kind]:
                edge_best[key] = ImportEdge(
                    source=src_rel, target=tgt_rel, line=line, kind=kind, statement=stmt
                )

    all_nodes = sorted(rel_map.values())
    edges = sorted(edge_best.values(), key=lambda e: (e.source, e.target, e.line))

    all_adj: dict[str, list[str]] = {n: [] for n in all_nodes}
    rt_adj: dict[str, list[str]] = {n: [] for n in all_nodes}
    incoming: dict[str, list[str]] = {n: [] for n in all_nodes}
    for edge in edges:
        all_adj[edge.source].append(edge.target)
        incoming[edge.target].append(edge.source)
        if edge.kind == "runtime":
            rt_adj[edge.source].append(edge.target)
    for n in all_nodes:
        all_adj[n].sort()
        rt_adj[n].sort()
        incoming[n].sort()

    runtime_cycles = _find_canonical_cycles(all_nodes, rt_adj, max_cycles=max_cycles)
    all_cycles = _find_canonical_cycles(all_nodes, all_adj, max_cycles=max_cycles)

    modules: list[ModuleMetrics] = []
    orphans: list[str] = []
    for n in all_nodes:
        fan_in = len(incoming[n])
        fan_out = len(all_adj[n])
        rt_out = len(rt_adj[n])
        denom = fan_in + fan_out
        instability = round(fan_out / denom, 3) if denom else 0.0
        modules.append(
            ModuleMetrics(
                file=n,
                fan_in=fan_in,
                fan_out=fan_out,
                runtime_fan_out=rt_out,
                instability=instability,
                imports=all_adj[n],
                imported_by=incoming[n],
            )
        )
        if fan_in == 0 and n not in main_guard_files and not _is_entrypoint_or_test(n):
            orphans.append(n)

    top_hubs = sorted(
        (m for m in modules if m.fan_in > 0),
        key=lambda m: (-m.fan_in, -m.fan_out, m.file),
    )[:10]

    return ImportGraphReport(
        root=root_path.as_posix(),
        module_count=len(all_nodes),
        edge_count=len(edges),
        runtime_cycles=runtime_cycles,
        all_cycles=all_cycles,
        orphans=sorted(orphans),
        top_hubs=top_hubs,
        edges=edges,
        modules=modules,
    )


def format_import_graph_text(report: ImportGraphReport, *, cycles_only: bool = False) -> str:
    """Format an ImportGraphReport into concise agent-readable text."""
    lines = [
        (
            f"# Import Graph: modules={report.module_count} | edges={report.edge_count} | "
            f"runtime_cycles={len(report.runtime_cycles)} | all_cycles={len(report.all_cycles)}"
        )
    ]
    if report.runtime_cycles:
        lines.append(f"Runtime cycles ({len(report.runtime_cycles)}):")
        for cyc in report.runtime_cycles:
            lines.append("  [RUNTIME CYCLE] " + " -> ".join(cyc))
    else:
        lines.append("Runtime cycles (0): none")

    non_runtime = [c for c in report.all_cycles if c not in report.runtime_cycles]
    if non_runtime:
        lines.append(f"Guarded/lazy cycles ({len(non_runtime)}):")
        for cyc in non_runtime:
            lines.append("  [GUARDED CYCLE] " + " -> ".join(cyc))

    if cycles_only:
        return "\n".join(lines)

    if report.top_hubs:
        lines.append("Top hubs (fan-in / fan-out / instability):")
        for hub in report.top_hubs:
            lines.append(
                f"  {hub.file}  in={hub.fan_in}  out={hub.fan_out}  I={hub.instability:.3f}"
            )
    if report.orphans:
        lines.append(f"Orphan modules ({len(report.orphans)}): " + ", ".join(report.orphans))
    return "\n".join(lines)
