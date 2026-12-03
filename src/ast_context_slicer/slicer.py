"""AST-based and outline context slicing utilities for coding agents."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

_OUTLINE_PREFIXES = (
    "export ",
    "function ",
    "class ",
    "interface ",
    "type ",
    "def ",
    "pub fn ",
    "struct ",
)
_IMPORT_PREFIXES = ("import ", "from ", "use ")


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
        getattr(ast, "TypeAlias", None),
    )
    if t is not None
)


class OutlineTransformer(ast.NodeTransformer):
    """Collapse function/method bodies to ``...`` except for an optional target symbol."""

    def __init__(self, target_symbol: str | None = None) -> None:
        super().__init__()
        self.target_symbol = target_symbol
        self._class_stack: list[str] = []

    def _matches_target(self, name: str) -> bool:
        if not self.target_symbol:
            return False
        qualified = ".".join([*self._class_stack, name])
        return self.target_symbol == qualified or (
            "." not in self.target_symbol and name == self.target_symbol
        )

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
        """Keep full class when targeted; otherwise outline methods, annotations, and nested classes."""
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
                elif isinstance(item, _CLASS_KEEP_TYPES):
                    retained.append(item)
        finally:
            self._class_stack.pop()

        if not retained:
            retained.append(ast.Expr(value=ast.Constant(value=Ellipsis)))
        node.body = retained
        return node


def slice_python_code(source: str, target: str | None = None) -> str:
    """Return an AST outline of Python source code, expanding ``target`` if specified."""
    try:
        tree = ast.parse(source)
    except SyntaxError as err:
        return f"# [AST Slicer Error: Syntax error in source: {err}]\n" + source[:500]

    sliced_tree = OutlineTransformer(target_symbol=target).visit(tree)
    ast.fix_missing_locations(sliced_tree)
    try:
        return ast.unparse(sliced_tree)
    except (RecursionError, TypeError, ValueError) as err:
        return f"# [AST Unparse Error: {err}]\n" + source[:500]


def slice_text_fallback(text: str, max_lines: int = 100) -> str:
    """Extract top-level declarations and imports for non-Python files, or truncate cleanly."""
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text

    result: list[str] = []
    in_block = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(_OUTLINE_PREFIXES):
            result.append(line)
            in_block = True
        elif in_block and stripped.startswith(("}", ");")):
            result.append(line)
            in_block = False
        elif len(result) < max_lines and stripped.startswith(_IMPORT_PREFIXES):
            result.append(line)

    if not result:
        return "\n".join(lines[:max_lines]) + f"\n... [Truncated: {len(lines)} lines total]"
    return "\n".join(result[:max_lines])


def slice_path(file_path: str, target: str | None = None, max_lines: int = 120) -> SliceResult:
    """Read ``file_path`` and return structured slice metrics alongside sliced content."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    content = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".py":
        sliced = slice_python_code(content, target=target)
    else:
        sliced = slice_text_fallback(content, max_lines=max_lines)

    orig_lines = len(content.splitlines())
    new_lines = len(sliced.splitlines())
    savings = round((1 - (new_lines / max(orig_lines, 1))) * 100, 1)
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
    return (
        f"# [AST Slicer: {name} | {result.sliced_lines}/{result.original_lines} lines "
        f"(-{result.savings_percent}%)]\n\n"
    )


def slice_file(
    file_path: str,
    target: str | None = None,
    max_lines: int = 120,
    include_header: bool = True,
) -> str:
    """Slice ``file_path`` and return rendered text with an optional summary header."""
    result = slice_path(file_path, target=target, max_lines=max_lines)
    if not include_header:
        return result.content
    return format_slice_header(result) + result.content
