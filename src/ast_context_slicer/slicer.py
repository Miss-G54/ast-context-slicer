"""AST-based and outline context slicing utilities for coding agents."""

from __future__ import annotations

import ast
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from .deps import resolve_python_target_deps
from .discovery import iter_source_files, read_source_text
from .fallback import slice_text_fallback
from .symbols import (
    DEF_TYPES as _DEF_TYPES,
)
from .symbols import (
    PYTHON_SUFFIXES as _PYTHON_SUFFIXES,
)
from .symbols import (
    SymbolInfo,
    extract_symbols,
    extract_symbols_from_paths,
)
from .symbols import (
    file_matches_any_target as _file_matches_any_target,
)
from .symbols import (
    node_span as _node_span,
)
from .unfolding import slice_python_controlled

__all__ = [
    "OutlineTransformer",
    "SliceResult",
    "SymbolInfo",
    "extract_symbols",
    "extract_symbols_from_paths",
    "format_slice_header",
    "slice_file",
    "slice_path",
    "slice_paths",
    "slice_python_code",
]

_MAX_ASSIGN_CHARS = 160


@dataclass(frozen=True)
class SliceResult:
    """Structured slice metadata and rendered output for a source file."""

    path: str
    original_lines: int
    sliced_lines: int
    savings_percent: float
    content: str


_CLASS_KEEP_TYPES: tuple[type[ast.AST], ...] = tuple(
    t
    for t in (
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.AnnAssign,
        ast.Assign,
        getattr(ast, "TypeAlias", None),
    )
    if t is not None
)


def _normalize_targets(target: str | Sequence[str] | None) -> tuple[str, ...]:
    if target is None:
        return ()
    if isinstance(target, str):
        clean = target.strip()
        return (clean,) if clean else ()
    return tuple(item.strip() for item in target if item.strip())


def _compact_assign(node: ast.Assign, targets: tuple[str, ...] = ()) -> ast.Assign:
    """Keep concise constants verbatim and collapse oversized literal tables unless targeted."""
    assigned_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
    if any(name in targets for name in assigned_names):
        return node
    if len(ast.unparse(node)) <= _MAX_ASSIGN_CHARS:
        return node
    return ast.Assign(targets=node.targets, value=ast.Constant(value=Ellipsis))


def _compact_ann_assign(node: ast.AnnAssign, targets: tuple[str, ...] = ()) -> ast.AnnAssign:
    """Keep concise typed constants verbatim and collapse oversized annotated tables."""
    if node.value is None:
        return node
    if isinstance(node.target, ast.Name) and node.target.id in targets:
        return node
    if len(ast.unparse(node)) <= _MAX_ASSIGN_CHARS:
        return node
    return ast.AnnAssign(
        target=node.target,
        annotation=node.annotation,
        value=ast.Constant(value=Ellipsis),
        simple=node.simple,
    )


class OutlineTransformer(ast.NodeTransformer):
    """Collapse function/method bodies to ``...`` except for requested target symbol(s)."""

    def __init__(self, target_symbol: str | Sequence[str] | None = None) -> None:
        super().__init__()
        self.target_symbols = _normalize_targets(target_symbol)
        self._class_stack: list[str] = []

    def _matches_target(self, name: str) -> bool:
        if not self.target_symbols:
            return False
        qualified = ".".join([*self._class_stack, name])
        for candidate in self.target_symbols:
            if candidate == qualified or ("." not in candidate and name == candidate):
                return True
        return False

    def _truncate_body(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.stmt]:
        if self._matches_target(node.name):
            return node.body
        docstring = ast.get_docstring(node)
        new_body: list[ast.stmt] = []
        if docstring:
            new_body.append(ast.Expr(value=ast.Constant(value=docstring.strip())))
        new_body.append(ast.Expr(value=ast.Constant(value=Ellipsis)))
        return new_body

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        """Keep full body when targeted; otherwise keep signature, docstring, and ``...``."""
        node.body = self._truncate_body(node)
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        """Handle async functions identically to synchronous functions."""
        node.body = self._truncate_body(node)
        return node

    def visit_Assign(self, node: ast.Assign) -> ast.AST:
        """Collapse oversized module-level data tables unless explicitly targeted."""
        return _compact_assign(node, self.target_symbols)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> ast.AST:
        """Collapse oversized typed module-level data tables unless explicitly targeted."""
        return _compact_ann_assign(node, self.target_symbols)

    def _outline_class_stmts(self, stmts: list[ast.stmt]) -> list[ast.stmt]:
        retained: list[ast.stmt] = []
        for item in stmts:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                retained.append(self.visit(item))
            elif isinstance(item, ast.Assign):
                retained.append(_compact_assign(item, self.target_symbols))
            elif isinstance(item, ast.AnnAssign):
                retained.append(_compact_ann_assign(item, self.target_symbols))
            elif isinstance(item, ast.If):
                new_body = self._outline_class_stmts(item.body)
                new_orelse = self._outline_class_stmts(item.orelse)
                if new_body or new_orelse:
                    item.body = new_body or [ast.Expr(value=ast.Constant(value=Ellipsis))]
                    item.orelse = new_orelse
                    retained.append(item)
            elif isinstance(item, ast.Try):
                new_body = self._outline_class_stmts(item.body)
                new_orelse = self._outline_class_stmts(item.orelse)
                new_final = self._outline_class_stmts(item.finalbody)
                new_handlers = []
                for h in item.handlers:
                    hb = self._outline_class_stmts(h.body)
                    if hb:
                        h.body = hb
                        new_handlers.append(h)
                if new_body or new_handlers or new_orelse or new_final:
                    item.body = new_body or [ast.Expr(value=ast.Constant(value=Ellipsis))]
                    item.handlers = new_handlers
                    item.orelse = new_orelse
                    item.finalbody = new_final
                    retained.append(item)
            elif hasattr(ast, "Match") and isinstance(item, ast.Match):
                kept_cases = []
                for c in item.cases:
                    cb = self._outline_class_stmts(c.body)
                    if cb:
                        c.body = cb
                        kept_cases.append(c)
                if kept_cases:
                    item.cases = kept_cases
                    retained.append(item)
            elif isinstance(item, _CLASS_KEEP_TYPES):
                retained.append(item)
        return retained

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        """Keep full class when targeted; otherwise outline methods, fields, and nested classes."""
        if self._matches_target(node.name):
            return node

        docstring = ast.get_docstring(node)
        retained: list[ast.stmt] = []
        if docstring:
            retained.append(ast.Expr(value=ast.Constant(value=docstring.strip())))

        self._class_stack.append(node.name)
        try:
            retained.extend(self._outline_class_stmts(node.body))
        finally:
            self._class_stack.pop()

        if not retained:
            retained.append(ast.Expr(value=ast.Constant(value=Ellipsis)))
        node.body = retained
        return node


def _iter_def_nodes(node: ast.AST) -> Iterator[ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef]:
    """Yield ClassDef/FunctionDef/AsyncFunctionDef nodes in deterministic pre-order."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, _DEF_TYPES):
            yield child
        yield from _iter_def_nodes(child)


def _annotate_line_numbers(sliced_source: str, orig_spans: list[tuple[int, int] | None]) -> str:
    """Attach original source line ranges (``# Lstart-Lend``) onto unparsed definitions."""
    if not sliced_source.strip():
        return sliced_source
    try:
        reparsed = ast.parse(sliced_source)
    except SyntaxError:
        return sliced_source

    reparsed_defs = list(_iter_def_nodes(reparsed))
    if len(reparsed_defs) != len(orig_spans):
        return sliced_source

    lines = sliced_source.splitlines()
    seen_lines: set[int] = set()
    for pnode, span in zip(reparsed_defs, orig_spans, strict=True):
        if span is None:
            continue
        target_idx = pnode.lineno - 1
        if target_idx in seen_lines or not (0 <= target_idx < len(lines)):
            continue
        if lines[target_idx].rstrip().endswith(":"):
            start, end = span
            tag = f"L{start}" if start == end else f"L{start}-L{end}"
            lines[target_idx] = f"{lines[target_idx]}  # {tag}"
            seen_lines.add(target_idx)
    return "\n".join(lines)


def slice_python_code(
    source: str,
    target: str | Sequence[str] | None = None,
    line_numbers: bool = False,
    with_deps: bool = False,
    deps_depth: int = 1,
    preserve_comments: bool = False,
    unfold_hints: bool = False,
) -> str:
    """Return an AST outline of Python source code, expanding ``target`` symbol(s) if set."""
    if preserve_comments or unfold_hints:
        return slice_python_controlled(
            source,
            target=target,
            line_numbers=line_numbers,
            with_deps=with_deps,
            deps_depth=deps_depth,
            unfold_hints=unfold_hints,
        )
    clean_source = source.lstrip("\ufeff")
    try:
        tree = ast.parse(clean_source)
    except (SyntaxError, ValueError) as err:
        return f"# [AST Slicer Error: Syntax error in source: {err}]\n" + clean_source[:500]

    norm_targets = _normalize_targets(target)
    if with_deps and norm_targets:
        effective_target: str | Sequence[str] | None = resolve_python_target_deps(
            tree, norm_targets, depth=deps_depth
        )
    else:
        effective_target = target

    sliced_tree = OutlineTransformer(target_symbol=effective_target).visit(tree)
    orig_spans = [_node_span(node) for node in _iter_def_nodes(sliced_tree)] if line_numbers else []
    ast.fix_missing_locations(sliced_tree)
    try:
        unparsed = ast.unparse(sliced_tree)
    except (RecursionError, TypeError, ValueError) as err:
        return f"# [AST Unparse Error: {err}]\n" + source[:500]

    if not line_numbers:
        return unparsed
    return _annotate_line_numbers(unparsed, orig_spans)


def slice_path(
    file_path: str,
    target: str | Sequence[str] | None = None,
    max_lines: int = 120,
    line_numbers: bool = False,
    with_deps: bool = False,
    deps_depth: int = 1,
    preserve_comments: bool = False,
    unfold_hints: bool = False,
) -> SliceResult:
    """Read ``file_path`` and return structured slice metrics alongside sliced content."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    content = read_source_text(path)
    if path.suffix.lower() in _PYTHON_SUFFIXES:
        sliced = slice_python_code(
            content,
            target=target,
            line_numbers=line_numbers,
            with_deps=with_deps,
            deps_depth=deps_depth,
            preserve_comments=preserve_comments,
            unfold_hints=unfold_hints,
        )
    else:
        sliced = slice_text_fallback(
            content,
            max_lines=max_lines,
            line_numbers=line_numbers,
            target=target,
            suffix=path.suffix.lower(),
        )

    orig_lines = len(content.splitlines())
    new_lines = len(sliced.splitlines())
    savings = 0.0 if orig_lines == 0 else round((1 - (new_lines / orig_lines)) * 100, 1)
    return SliceResult(
        path=str(path),
        original_lines=orig_lines,
        sliced_lines=new_lines,
        savings_percent=savings,
        content=sliced,
    )


def slice_paths(
    paths: Sequence[str | Path],
    target: str | Sequence[str] | None = None,
    max_lines: int = 120,
    line_numbers: bool = False,
    glob_pattern: str | None = None,
    exclude_patterns: Sequence[str] | None = None,
    only_matching: bool = False,
    with_deps: bool = False,
    deps_depth: int = 1,
    preserve_comments: bool = False,
    unfold_hints: bool = False,
) -> list[SliceResult]:
    """Slice one or more files or directories recursively and return ``SliceResult`` entries."""
    source_files = iter_source_files(
        paths,
        glob_pattern=glob_pattern,
        exclude_patterns=exclude_patterns,
    )
    norm_targets = _normalize_targets(target)
    if only_matching and norm_targets:
        source_files = [f for f in source_files if _file_matches_any_target(f, norm_targets)]
    return [
        slice_path(
            str(src_file),
            target=target,
            max_lines=max_lines,
            line_numbers=line_numbers,
            with_deps=with_deps,
            deps_depth=deps_depth,
            preserve_comments=preserve_comments,
            unfold_hints=unfold_hints,
        )
        for src_file in source_files
    ]


def format_slice_header(result: SliceResult) -> str:
    """Format a compact summary header for sliced output."""
    name = Path(result.path).name
    delta_label = f"-{result.savings_percent}%" if result.savings_percent >= 0 else f"+{abs(result.savings_percent)}%"
    return (
        f"# [AST Slicer: {name} | {result.sliced_lines}/{result.original_lines} lines "
        f"({delta_label})]\n\n"
    )


def slice_file(
    file_path: str,
    target: str | Sequence[str] | None = None,
    max_lines: int = 120,
    include_header: bool = True,
    line_numbers: bool = False,
    with_deps: bool = False,
    deps_depth: int = 1,
    preserve_comments: bool = False,
    unfold_hints: bool = False,
) -> str:
    """Slice ``file_path`` and return rendered text with an optional summary header."""
    result = slice_path(
        file_path,
        target=target,
        max_lines=max_lines,
        line_numbers=line_numbers,
        with_deps=with_deps,
        deps_depth=deps_depth,
        preserve_comments=preserve_comments,
        unfold_hints=unfold_hints,
    )
    if not include_header:
        return result.content
    return format_slice_header(result) + result.content
