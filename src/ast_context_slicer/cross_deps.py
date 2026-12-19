"""Cross-file local Python import & symbol dependency slicing (stdlib-only)."""

from __future__ import annotations

import ast
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .deps import resolve_python_target_deps
from .discovery import read_source_text
from .slicer import SliceResult, slice_path
from .symbols import PYTHON_SUFFIXES

_PROJECT_MARKERS = (".git", "pyproject.toml", "setup.cfg", "setup.py")
_FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class ImportBinding:
    """Single imported local name binding discovered in a Python module."""

    local_name: str
    module: str | None
    level: int
    imported_symbol: str | None  # None for `import pkg.mod`


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def discover_project_roots(
    entry_file: Path,
    explicit_root: str | Path | None = None,
) -> tuple[Path, list[Path]]:
    """Infer workspace root and candidate Python import roots strictly within it."""
    resolved = entry_file.resolve()
    if explicit_root is not None:
        root = Path(explicit_root).resolve()
        if root.is_file():
            root = root.parent
    else:
        root = resolved.parent
        for ancestor in (resolved.parent, *resolved.parents):
            if any((ancestor / marker).exists() for marker in _PROJECT_MARKERS):
                root = ancestor
                break

    # Climb past nested packages (`__init__.py`) without leaving `root`.
    pkg_parent = resolved.parent
    while (pkg_parent / "__init__.py").is_file() and pkg_parent != root and _is_within_root(pkg_parent.parent, root):
        pkg_parent = pkg_parent.parent

    import_roots: list[Path] = []
    for cand in (root, root / "src", pkg_parent, resolved.parent):
        if cand.is_dir() and _is_within_root(cand, root):
            r_cand = cand.resolve()
            if r_cand not in import_roots:
                import_roots.append(r_cand)
    return root, import_roots


def extract_import_bindings(tree: ast.Module) -> list[ImportBinding]:
    """Collect module-level and conditional `import` / `from ... import` bindings."""
    bindings: list[ImportBinding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                bindings.append(
                    ImportBinding(
                        local_name=local,
                        module=alias.name,
                        level=0,
                        imported_symbol=None,
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                bindings.append(
                    ImportBinding(
                        local_name=local,
                        module=node.module,
                        level=node.level,
                        imported_symbol=alias.name,
                    )
                )
    return bindings


def _candidate_module_file(base_dir: Path, dotted: str, project_root: Path) -> Path | None:
    parts = [p for p in dotted.split(".") if p]
    if not parts:
        return None
    mod_file = (base_dir.joinpath(*parts)).with_suffix(".py")
    if mod_file.is_file() and _is_within_root(mod_file, project_root):
        return mod_file.resolve()
    pkg_init = base_dir.joinpath(*parts, "__init__.py")
    if pkg_init.is_file() and _is_within_root(pkg_init, project_root):
        return pkg_init.resolve()
    return None


def resolve_import_target(
    current_file: Path,
    binding: ImportBinding,
    project_root: Path,
    import_roots: Sequence[Path],
) -> tuple[Path, str | None] | None:
    """Resolve an ``ImportBinding`` to ``(local_py_file, symbol_name_or_None)`` within root."""
    if binding.level > 0:
        anchor = current_file.resolve().parent
        for _ in range(binding.level - 1):
            anchor = anchor.parent
        if not _is_within_root(anchor, project_root):
            return None
        if binding.module:
            if binding.imported_symbol:
                sub = _candidate_module_file(anchor, f"{binding.module}.{binding.imported_symbol}", project_root)
                if sub is not None:
                    return sub, None
            mod = _candidate_module_file(anchor, binding.module, project_root)
            if mod is not None:
                return mod, binding.imported_symbol
        elif binding.imported_symbol:
            sub = _candidate_module_file(anchor, binding.imported_symbol, project_root)
            if sub is not None:
                return sub, None
            init_file = anchor / "__init__.py"
            if init_file.is_file() and _is_within_root(init_file, project_root):
                return init_file.resolve(), binding.imported_symbol
        return None

    if not binding.module:
        return None
    for root in import_roots:
        if binding.imported_symbol:
            sub = _candidate_module_file(root, f"{binding.module}.{binding.imported_symbol}", project_root)
            if sub is not None:
                return sub, None
        mod = _candidate_module_file(root, binding.module, project_root)
        if mod is not None:
            return mod, binding.imported_symbol
    return None


def _select_scope_nodes(tree: ast.Module, targets: Sequence[str]) -> list[ast.AST]:
    if not targets:
        return [tree]
    want = set(targets)
    selected: list[ast.AST] = []
    for stmt in tree.body:
        if isinstance(stmt, _FUNC_TYPES) and stmt.name in want:
            selected.append(stmt)
        elif isinstance(stmt, ast.ClassDef):
            if stmt.name in want:
                selected.append(stmt)
                continue
            for item in stmt.body:
                if isinstance(item, _FUNC_TYPES) and (
                    item.name in want or f"{stmt.name}.{item.name}" in want
                ):
                    selected.append(item)
    return selected or [tree]


def _referenced_names_and_attrs(nodes: Sequence[ast.AST]) -> tuple[set[str], dict[str, set[str]]]:
    names: set[str] = set()
    attrs: dict[str, set[str]] = {}
    for root in nodes:
        for child in ast.walk(root):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                names.add(child.id)
            elif isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name):
                attrs.setdefault(child.value.id, set()).add(child.attr)
    return names, attrs


def _collect_local_import_edges(
    file_path: Path,
    targets: Sequence[str],
    project_root: Path,
    import_roots: Sequence[Path],
    *,
    with_deps: bool,
    deps_depth: int,
) -> list[tuple[Path, tuple[str, ...]]]:
    if file_path.suffix.lower() not in PYTHON_SUFFIXES or not file_path.is_file():
        return []
    try:
        tree = ast.parse(read_source_text(file_path))
    except (OSError, SyntaxError, ValueError):
        return []

    effective_targets = (
        resolve_python_target_deps(tree, targets, depth=deps_depth)
        if with_deps and targets
        else tuple(targets)
    )
    bindings = extract_import_bindings(tree)
    if not bindings:
        return []

    scope_nodes = _select_scope_nodes(tree, effective_targets)
    used_names, used_attrs = _referenced_names_and_attrs(scope_nodes)

    grouped: dict[Path, list[str]] = {}
    order: list[Path] = []
    for binding in bindings:
        if targets and binding.local_name not in used_names and binding.local_name not in used_attrs:
            continue
        resolved = resolve_import_target(file_path, binding, project_root, import_roots)
        if resolved is None:
            continue
        dep_file, dep_sym = resolved
        if dep_file == file_path.resolve():
            continue
        if dep_file not in grouped:
            grouped[dep_file] = []
            order.append(dep_file)
        if dep_sym:
            if dep_sym not in grouped[dep_file]:
                grouped[dep_file].append(dep_sym)
        else:
            for attr in sorted(used_attrs.get(binding.local_name, ())):
                if attr not in grouped[dep_file]:
                    grouped[dep_file].append(attr)

    return [(dep, tuple(grouped[dep])) for dep in order]


def slice_with_cross_imports(
    file_path: str | Path,
    target: str | Sequence[str] | None = None,
    *,
    root: str | Path | None = None,
    imports_depth: int = 1,
    with_deps: bool = False,
    deps_depth: int = 1,
    line_numbers: bool = False,
    max_lines: int = 120,
    preserve_comments: bool = False,
    unfold_hints: bool = False,
) -> list[SliceResult]:
    """Slice ``file_path`` plus locally imported Python modules up to ``imports_depth`` hops."""
    if imports_depth <= 0:
        raise ValueError("imports_depth must be a positive integer.")
    entry = Path(file_path)
    if not entry.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    project_root, import_roots = discover_project_roots(entry, explicit_root=root)
    if root is not None and not _is_within_root(entry, project_root):
        raise ValueError(f"Entry path escapes explicit root: {file_path}")
    if isinstance(target, str):
        seed_targets: tuple[str, ...] = (target.strip(),) if target.strip() else ()
    elif target is None:
        seed_targets = ()
    else:
        seed_targets = tuple(t.strip() for t in target if t and t.strip())

    entry_resolved = entry.resolve()
    ordered_files: list[Path] = [entry_resolved]
    file_targets: dict[Path, list[str]] = {entry_resolved: list(seed_targets)}
    display_paths: dict[Path, str] = {entry_resolved: str(entry)}

    queue: deque[tuple[Path, tuple[str, ...], int]] = deque([(entry_resolved, seed_targets, 0)])
    visited_edges: set[tuple[Path, tuple[str, ...]]] = {(entry_resolved, seed_targets)}

    while queue:
        cur_file, cur_targets, dist = queue.popleft()
        if dist >= imports_depth:
            continue
        edges = _collect_local_import_edges(
            cur_file,
            cur_targets,
            project_root,
            import_roots,
            with_deps=with_deps,
            deps_depth=deps_depth,
        )
        for dep_file, dep_syms in edges:
            if dep_file not in file_targets:
                ordered_files.append(dep_file)
                file_targets[dep_file] = []
                try:
                    display_paths[dep_file] = str(dep_file.relative_to(project_root))
                except ValueError:
                    display_paths[dep_file] = str(dep_file)
            for sym in dep_syms:
                if sym not in file_targets[dep_file]:
                    file_targets[dep_file].append(sym)
            edge_key = (dep_file, dep_syms)
            if edge_key not in visited_edges:
                visited_edges.add(edge_key)
                queue.append((dep_file, dep_syms, dist + 1))

    results: list[SliceResult] = []
    for fpath in ordered_files:
        syms = file_targets[fpath]
        res = slice_path(
            str(fpath),
            target=syms or None,
            max_lines=max_lines,
            line_numbers=line_numbers,
            with_deps=with_deps,
            deps_depth=deps_depth,
            preserve_comments=preserve_comments,
            unfold_hints=unfold_hints,
        )
        results.append(
            SliceResult(
                path=display_paths[fpath],
                original_lines=res.original_lines,
                sliced_lines=res.sliced_lines,
                savings_percent=res.savings_percent,
                content=res.content,
            )
        )
    return results
