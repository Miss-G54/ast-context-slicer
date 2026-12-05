"""AST-based and outline context slicing utilities for coding agents."""

from __future__ import annotations

import ast
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

_OUTLINE_PREFIXES = (
    "export ",
    "async function ",
    "function ",
    "class ",
    "data class ",
    "sealed class ",
    "enum class ",
    "interface ",
    "type ",
    "enum ",
    "declare ",
    "def ",
    "async def ",
    "pub async fn ",
    "pub fn ",
    "async fn ",
    "fn ",
    "pub struct ",
    "struct ",
    "pub enum ",
    "pub trait ",
    "trait ",
    "impl ",
    "func ",
    "suspend fun ",
    "fun ",
    "object ",
)
_IMPORT_PREFIXES = ("import ", "from ", "use ", "package ", "#include ")
_PYTHON_SUFFIXES = {".py", ".pyi", ".pyw"}
_MAX_CLASS_ASSIGN_CHARS = 160
_DEF_TYPES = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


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


def _compact_class_assign(node: ast.Assign) -> ast.Assign:
    """Keep concise class constants verbatim and collapse huge literal tables."""
    if len(ast.unparse(node)) <= _MAX_CLASS_ASSIGN_CHARS:
        return node
    return ast.Assign(targets=node.targets, value=ast.Constant(value=Ellipsis))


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
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    retained.append(self.visit(item))
                elif isinstance(item, ast.Assign):
                    retained.append(_compact_class_assign(item))
                elif isinstance(item, _CLASS_KEEP_TYPES):
                    retained.append(item)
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


def _node_span(node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int] | None:
    lineno = getattr(node, "lineno", None)
    if not isinstance(lineno, int) or lineno <= 0:
        return None
    dec_lines = [getattr(d, "lineno", lineno) for d in node.decorator_list if getattr(d, "lineno", None)]
    start = min([lineno, *dec_lines])
    end = getattr(node, "end_lineno", None)
    end_line = end if isinstance(end, int) and end >= start else start
    return start, end_line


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
) -> str:
    """Return an AST outline of Python source code, expanding ``target`` symbol(s) if set."""
    try:
        tree = ast.parse(source)
    except SyntaxError as err:
        return f"# [AST Slicer Error: Syntax error in source: {err}]\n" + source[:500]

    sliced_tree = OutlineTransformer(target_symbol=target).visit(tree)
    orig_spans = [_node_span(node) for node in _iter_def_nodes(sliced_tree)] if line_numbers else []
    ast.fix_missing_locations(sliced_tree)
    try:
        unparsed = ast.unparse(sliced_tree)
    except (RecursionError, TypeError, ValueError) as err:
        return f"# [AST Unparse Error: {err}]\n" + source[:500]

    if not line_numbers:
        return unparsed
    return _annotate_line_numbers(unparsed, orig_spans)


def _format_numbered_lines(items: Sequence[tuple[int, str]], line_numbers: bool) -> str:
    if not line_numbers:
        return "\n".join(line for _, line in items)
    return "\n".join(f"L{num}: {line}" for num, line in items)


def slice_text_fallback(
    text: str,
    max_lines: int = 100,
    line_numbers: bool = False,
) -> str:
    """Extract top-level declarations and imports for non-Python files, or truncate cleanly."""
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return _format_numbered_lines(list(enumerate(lines, start=1)), line_numbers)

    result: list[tuple[int, str]] = []
    in_block = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(_OUTLINE_PREFIXES):
            result.append((idx, line))
            in_block = not stripped.endswith((";", "}"))
        elif in_block and stripped.startswith(("}", ");")):
            result.append((idx, line))
            in_block = False
        elif len(result) < max_lines and stripped.startswith(_IMPORT_PREFIXES):
            result.append((idx, line))

    if not result:
        head = _format_numbered_lines(list(enumerate(lines[:max_lines], start=1)), line_numbers)
        return head + f"\n... [Truncated: {len(lines)} lines total]"
    return _format_numbered_lines(result[:max_lines], line_numbers)


def slice_path(
    file_path: str,
    target: str | Sequence[str] | None = None,
    max_lines: int = 120,
    line_numbers: bool = False,
) -> SliceResult:
    """Read ``file_path`` and return structured slice metrics alongside sliced content."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    content = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() in _PYTHON_SUFFIXES:
        sliced = slice_python_code(content, target=target, line_numbers=line_numbers)
    else:
        sliced = slice_text_fallback(content, max_lines=max_lines, line_numbers=line_numbers)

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
) -> str:
    """Slice ``file_path`` and return rendered text with an optional summary header."""
    result = slice_path(file_path, target=target, max_lines=max_lines, line_numbers=line_numbers)
    if not include_header:
        return result.content
    return format_slice_header(result) + result.content
