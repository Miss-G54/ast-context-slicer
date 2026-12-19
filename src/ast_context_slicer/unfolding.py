"""Controlled unfolding and comment-preserving span splicing for Python and fallback files.

Inspired by AnTT's *controlled unfolding* and token-span formatting: keep non-target
function/method bodies folded behind ``...`` stubs with optional ``# unfold:`` hints
and direct callee lists, while preserving verbatim formatting and outer comments
(``# SECURITY``, ``# NOTE``, ``# noqa``) without leaking folded-body comments.
"""

from __future__ import annotations

import ast
import io
import tokenize
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .deps import _direct_refs, _index_module_symbols, resolve_python_target_deps
from .discovery import read_source_text
from .symbols import PYTHON_SUFFIXES, extract_symbols, node_span

_MAX_ASSIGN_CHARS = 160
_MAX_HINT_CALLS = 6
_MAX_NEXT_CANDIDATES = 12
_FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class UnfoldedSymbol:
    """Verbatim source slice for an explicitly unfolded symbol."""

    name: str
    kind: str
    start_line: int
    end_line: int
    source: str
    referenced_symbols: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "kind": self.kind,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "source": self.source,
            "referenced_symbols": list(self.referenced_symbols),
        }


def _normalize_targets(target: str | Sequence[str] | None) -> tuple[str, ...]:
    if target is None:
        return ()
    if isinstance(target, str):
        clean = target.strip()
        return (clean,) if clean else ()
    return tuple(item.strip() for item in target if item.strip())


def _matches_target(qname: str, leaf: str, targets: tuple[str, ...]) -> bool:
    return any(cand == qname or ("." not in cand and cand == leaf) for cand in targets)


def _tokenize_source(source: str) -> tuple[list[tokenize.TokenInfo], set[int]]:
    tokens: list[tokenize.TokenInfo] = []
    comment_lines: set[int] = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            tokens.append(tok)
            if tok.type == tokenize.COMMENT:
                comment_lines.add(tok.start[0])
    except (tokenize.TokenError, IndentationError):
        pass
    return tokens, comment_lines


def _find_top_level_op(
    tokens: list[tokenize.TokenInfo],
    start_pos: tuple[int, int],
    end_line: int,
    op: str,
    *,
    require_rparen: bool = False,
) -> tuple[int, int] | None:
    """Locate the first top-level (depth 0) operator ``op`` within ``start_pos..end_line``."""
    depth = 0
    seen_lparen = False
    seen_rparen = not require_rparen
    for tok in tokens:
        if tok.start < start_pos:
            continue
        if tok.start[0] > end_line:
            break
        if tok.type != tokenize.OP:
            continue
        if tok.string in "([{":
            if tok.string == "(" and depth == 0 and not seen_lparen:
                seen_lparen = True
            depth += 1
        elif tok.string in ")]}":
            depth = max(0, depth - 1)
            if tok.string == ")" and depth == 0 and seen_lparen:
                seen_rparen = True
        elif tok.string == op and depth == 0 and seen_rparen:
            return tok.start
    return None


def _docstring_node(node: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.Expr | None:
    if not node.body:
        return None
    first = node.body[0]
    if (
        isinstance(first, ast.Expr)
        and isinstance(first.value, ast.Constant)
        and isinstance(first.value.value, str)
    ):
        return first
    return None


def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _span_label(start: int, end: int) -> str:
    return f"L{start}" if start == end else f"L{start}-L{end}"


def _format_unfold_hint(qname: str, start: int, end: int, refs: Sequence[str]) -> str:
    hint = f"  # unfold: {qname} ({_span_label(start, end)}, {end - start + 1}L)"
    if refs:
        shown = ", ".join(refs[:_MAX_HINT_CALLS])
        extra = f" (+{len(refs) - _MAX_HINT_CALLS})" if len(refs) > _MAX_HINT_CALLS else ""
        hint += f" | calls: {shown}{extra}"
    return hint


def _assign_names(node: ast.Assign | ast.AnnAssign) -> list[str]:
    if isinstance(node, ast.Assign):
        return [t.id for t in node.targets if isinstance(t, ast.Name)]
    return [node.target.id] if isinstance(node.target, ast.Name) else []


def _apply_line_edits(
    lines: list[str],
    edits: list[tuple[int, int, list[str]]],
    header_annotations: dict[int, tuple[int, int]],
    skip_annot_lines: set[int],
    comment_lines: set[int],
    line_numbers: bool,
) -> list[str]:
    edits.sort(key=lambda item: item[0])
    out_lines: list[str] = []
    cursor = 1
    total = len(lines)

    def _annot(line_no: int, text: str) -> str:
        if not line_numbers or line_no in skip_annot_lines:
            return text
        span = header_annotations.get(line_no)
        if span is None:
            return text
        tag = _span_label(span[0], span[1])
        return f"{text} [{tag}]" if line_no in comment_lines else f"{text}  # {tag}"

    for start, end, repl in edits:
        if start < cursor:
            continue
        while cursor < start:
            out_lines.append(_annot(cursor, lines[cursor - 1]))
            cursor += 1
        if len(repl) == 1 and start == end:
            out_lines.append(_annot(start, repl[0]))
        else:
            out_lines.extend(repl)
        cursor = end + 1
    while cursor <= total:
        out_lines.append(_annot(cursor, lines[cursor - 1]))
        cursor += 1
    return out_lines


def slice_python_controlled(
    source: str,
    target: str | Sequence[str] | None = None,
    *,
    line_numbers: bool = False,
    with_deps: bool = False,
    deps_depth: int = 1,
    unfold_hints: bool = False,
) -> str:
    """Slice Python source by exact spans, preserving outer comments and formatting."""
    clean_source = source.lstrip("\ufeff")
    try:
        tree = ast.parse(clean_source)
    except (SyntaxError, ValueError) as err:
        return f"# [AST Slicer Error: Syntax error in source: {err}]\n" + clean_source[:500]

    norm_targets = _normalize_targets(target)
    effective_targets = (
        resolve_python_target_deps(tree, norm_targets, depth=deps_depth)
        if with_deps and norm_targets
        else norm_targets
    )
    lines = clean_source.splitlines()
    if not lines:
        return ""

    tokens, comment_lines = _tokenize_source(clean_source)
    nodes_map, class_methods = _index_module_symbols(tree)
    edits: list[tuple[int, int, list[str]]] = []
    header_annotations: dict[int, tuple[int, int]] = {}
    skip_annot_lines: set[int] = set()
    unfolded_qnames: list[str] = []
    unfolded_set: set[str] = set()
    folded_spans: dict[str, tuple[int, int]] = {}

    def _mark_unfolded(qname: str, node: ast.AST) -> None:
        if qname not in unfolded_set:
            unfolded_set.add(qname)
            unfolded_qnames.append(qname)
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, _FUNC_TYPES):
                    child_q = f"{qname}.{child.name}"
                    if child_q not in unfolded_set:
                        unfolded_set.add(child_q)
                        unfolded_qnames.append(child_q)

    def _walk(stmts: Sequence[ast.stmt], prefix: tuple[str, ...]) -> None:
        for stmt in stmts:
            if isinstance(stmt, _FUNC_TYPES):
                qname = ".".join([*prefix, stmt.name])
                span = node_span(stmt) or (stmt.lineno, stmt.end_lineno or stmt.lineno)
                end_line = stmt.end_lineno or stmt.lineno
                colon_pos = _find_top_level_op(
                    tokens, (stmt.lineno, stmt.col_offset), end_line, ":", require_rparen=True
                )
                if colon_pos is None:
                    raw = lines[stmt.lineno - 1]
                    colon_line, colon_col = stmt.lineno, max(0, raw.rfind(":"))
                else:
                    colon_line, colon_col = colon_pos
                if line_numbers:
                    header_annotations[colon_line] = span

                if _matches_target(qname, stmt.name, effective_targets):
                    _mark_unfolded(qname, stmt)
                    continue

                folded_spans[qname] = span
                refs = _direct_refs(qname, stmt, nodes_map, class_methods) if unfold_hints else []
                hint = _format_unfold_hint(qname, span[0], span[1], refs) if unfold_hints else ""
                if colon_line >= end_line:
                    edits.append(
                        (colon_line, end_line, [lines[colon_line - 1][: colon_col + 1] + " ..." + hint])
                    )
                    if unfold_hints:
                        skip_annot_lines.add(colon_line)
                    continue

                first_body = stmt.body[0]
                body_indent = (
                    _leading_ws(lines[first_body.lineno - 1])
                    if first_body.lineno > colon_line
                    else _leading_ws(lines[stmt.lineno - 1]) + "    "
                )
                doc = _docstring_node(stmt)
                if doc is not None:
                    if doc.lineno > colon_line + 1:
                        # Hide any internal comments sitting between `def ...:` and its docstring.
                        edits.append((colon_line + 1, doc.lineno - 1, []))
                    doc_end = doc.end_lineno or doc.lineno
                    if doc_end < end_line:
                        edits.append((doc_end + 1, end_line, [f"{body_indent}...{hint}"]))
                    else:
                        edits.append((doc_end, doc_end, [lines[doc_end - 1], f"{body_indent}...{hint}"]))
                else:
                    edits.append((colon_line + 1, end_line, [f"{body_indent}...{hint}"]))

            elif isinstance(stmt, ast.ClassDef):
                qname = ".".join([*prefix, stmt.name])
                span = node_span(stmt) or (stmt.lineno, stmt.end_lineno or stmt.lineno)
                end_line = stmt.end_lineno or stmt.lineno
                if line_numbers:
                    cpos = _find_top_level_op(tokens, (stmt.lineno, stmt.col_offset), end_line, ":")
                    header_annotations[cpos[0] if cpos else stmt.lineno] = span
                if _matches_target(qname, stmt.name, effective_targets):
                    _mark_unfolded(qname, stmt)
                else:
                    _walk(stmt.body, (*prefix, stmt.name))

            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                if isinstance(stmt, ast.AnnAssign) and stmt.value is None:
                    continue
                end_line = stmt.end_lineno or stmt.lineno
                names = _assign_names(stmt)
                if end_line - stmt.lineno < 2 or not names:
                    continue
                qnames = [".".join([*prefix, nm]) for nm in names]
                if any(_matches_target(qn, nm, effective_targets) for qn, nm in zip(qnames, names, strict=True)):
                    for qn in qnames:
                        _mark_unfolded(qn, stmt)
                    continue
                if len("\n".join(lines[stmt.lineno - 1 : end_line])) <= _MAX_ASSIGN_CHARS:
                    continue
                eq_pos = _find_top_level_op(tokens, (stmt.lineno, stmt.col_offset), end_line, "=")
                if eq_pos is None:
                    continue
                eq_line, eq_col = eq_pos
                folded_spans[qnames[0]] = (stmt.lineno, end_line)
                hint = _format_unfold_hint(qnames[0], stmt.lineno, end_line, ()) if unfold_hints else ""
                edits.append((eq_line, end_line, [f"{lines[eq_line - 1][: eq_col + 1]} ...{hint}"]))

    _walk(tree.body, ())
    out_lines = _apply_line_edits(
        lines, edits, header_annotations, skip_annot_lines, comment_lines, line_numbers
    )

    if unfold_hints and unfolded_qnames:
        next_cands: list[str] = []
        seen_cands: set[str] = set()
        for qname in unfolded_qnames:
            node = nodes_map.get(qname)
            if node is None:
                continue
            for ref in _direct_refs(qname, node, nodes_map, class_methods):
                if ref not in unfolded_set and ref in folded_spans and ref not in seen_cands:
                    seen_cands.add(ref)
                    s_lo, s_hi = folded_spans[ref]
                    next_cands.append(f"{ref} ({_span_label(s_lo, s_hi)})")
        if next_cands:
            shown = ", ".join(next_cands[:_MAX_NEXT_CANDIDATES])
            extra = (
                f" (+{len(next_cands) - _MAX_NEXT_CANDIDATES} more)"
                if len(next_cands) > _MAX_NEXT_CANDIDATES
                else ""
            )
            out_lines.append(f"# [Next unfold candidates: {shown}{extra}]")

    return "\n".join(out_lines)


def unfold_python_symbols(
    source: str,
    targets: str | Sequence[str],
    *,
    with_hints: bool = True,
) -> list[UnfoldedSymbol]:
    """Extract verbatim source blocks (with decorators & comments) for requested Python symbols."""
    norm = _normalize_targets(targets)
    if not norm:
        return []
    clean_source = source.lstrip("\ufeff")
    try:
        tree = ast.parse(clean_source)
    except (SyntaxError, ValueError):
        return []

    lines = clean_source.splitlines()
    nodes_map, class_methods = _index_module_symbols(tree)
    matched: list[UnfoldedSymbol] = []
    matched_names: set[str] = set()

    def _emit_def(qname: str, kind: str, stmt: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        span = node_span(stmt) or (stmt.lineno, stmt.end_lineno or stmt.lineno)
        refs = (
            tuple(
                r
                for r in _direct_refs(qname, stmt, nodes_map, class_methods)
                if not (kind == "class" and r.startswith(f"{qname}."))
                and not _matches_target(r, r.rsplit(".", 1)[-1], norm)
            )
            if with_hints
            else ()
        )
        matched.append(
            UnfoldedSymbol(
                name=qname,
                kind=kind,
                start_line=span[0],
                end_line=span[1],
                source="\n".join(lines[span[0] - 1 : span[1]]),
                referenced_symbols=refs,
            )
        )
        matched_names.add(qname)

    def _collect(stmts: Sequence[ast.stmt], prefix: tuple[str, ...]) -> None:
        for stmt in stmts:
            if isinstance(stmt, _FUNC_TYPES):
                qname = ".".join([*prefix, stmt.name])
                if _matches_target(qname, stmt.name, norm):
                    kind = "async def" if isinstance(stmt, ast.AsyncFunctionDef) else "def"
                    _emit_def(qname, kind, stmt)
            elif isinstance(stmt, ast.ClassDef):
                qname = ".".join([*prefix, stmt.name])
                if _matches_target(qname, stmt.name, norm):
                    _emit_def(qname, "class", stmt)
                else:
                    _collect(stmt.body, (*prefix, stmt.name))
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                for nm in _assign_names(stmt):
                    qname = ".".join([*prefix, nm])
                    if _matches_target(qname, nm, norm) and qname not in matched_names:
                        end = stmt.end_lineno or stmt.lineno
                        matched.append(
                            UnfoldedSymbol(
                                name=qname,
                                kind="assign",
                                start_line=stmt.lineno,
                                end_line=end,
                                source="\n".join(lines[stmt.lineno - 1 : end]),
                            )
                        )
                        matched_names.add(qname)
                        break

    _collect(tree.body, ())
    return matched


def unfold_file_symbols(
    file_path: str | Path,
    targets: str | Sequence[str],
    *,
    with_hints: bool = True,
) -> list[UnfoldedSymbol]:
    """Unfold verbatim symbol source blocks from a Python or non-Python source file."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    content = read_source_text(path)
    if path.suffix.lower() in PYTHON_SUFFIXES:
        return unfold_python_symbols(content, targets, with_hints=with_hints)

    norm = _normalize_targets(targets)
    if not norm:
        return []
    lines = content.splitlines()
    return [
        UnfoldedSymbol(
            name=sym.name,
            kind=sym.kind,
            start_line=max(1, sym.start_line),
            end_line=min(len(lines), max(max(1, sym.start_line), sym.end_line)),
            source="\n".join(
                lines[max(1, sym.start_line) - 1 : min(len(lines), max(max(1, sym.start_line), sym.end_line))]
            ),
        )
        for sym in extract_symbols(str(path))
        if _matches_target(sym.name, sym.name.rsplit(".", 1)[-1], norm)
    ]


def format_unfolded_text(file_label: str, items: Sequence[UnfoldedSymbol]) -> str:
    """Format unfolded symbols into compact agent-ready text with line spans and next hints."""
    if not items:
        return f"# [No matching symbols unfolded in {file_label}]"
    blocks: list[str] = []
    for item in items:
        header = f"# [Unfolded {item.kind} {item.name} | {file_label}:{_span_label(item.start_line, item.end_line)}]"
        if item.referenced_symbols:
            header += f"\n# [Calls local: {', '.join(item.referenced_symbols)}]"
        blocks.append(f"{header}\n{item.source}")
    return "\n\n".join(blocks)


__all__ = [
    "UnfoldedSymbol",
    "format_unfolded_text",
    "slice_python_controlled",
    "unfold_file_symbols",
    "unfold_python_symbols",
]
