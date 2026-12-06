"""Non-Python declaration outline, symbol extraction, and target-block slicer."""

from __future__ import annotations

import re
from collections.abc import Sequence

_OUTLINE_PREFIXES = (
    "export ",
    "async function ",
    "function ",
    "class ",
    "abstract class ",
    "open class ",
    "data class ",
    "sealed class ",
    "enum class ",
    "interface ",
    "type ",
    "enum ",
    "declare ",
    "def ",
    "async def ",
    "pub(crate) ",
    "pub(super) ",
    "pub async fn ",
    "pub unsafe fn ",
    "pub fn ",
    "async fn ",
    "unsafe fn ",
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
    "companion object",
    "private ",
    "protected ",
    "public ",
    "internal ",
    "override ",
)
_IMPORT_PREFIXES = ("import ", "from ", "use ", "package ", "#include ")
_COMMENT_PREFIXES = ("//", "/*", "*/", "* ", "*", "--", "# ")
_GO_RECEIVER_RE = re.compile(r"\bfunc\s+\([^)]*\)\s+([A-Za-z_][A-Za-z0-9_]*)")
_DECL_NAME_RE = re.compile(
    r"\b(class|struct|enum|trait|interface|type|object|impl|func|fn|function|fun|def)"
    r"\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def format_numbered_lines(items: Sequence[tuple[int, str]], line_numbers: bool) -> str:
    """Format ``(lineno, line)`` pairs with optional ``L<num>: `` prefixes."""
    if not line_numbers:
        return "\n".join(line for _, line in items)
    return "\n".join(f"L{num}: {line}" for num, line in items)


def _normalize_targets(target: str | Sequence[str] | None) -> tuple[str, ...]:
    if target is None:
        return ()
    if isinstance(target, str):
        clean = target.strip()
        return (clean,) if clean else ()
    return tuple(item.strip() for item in target if item.strip())


def _is_comment_line(stripped: str) -> bool:
    if not stripped or stripped.startswith("#include "):
        return False
    return stripped == "#" or stripped.startswith(_COMMENT_PREFIXES)


def _extract_decl_kind_and_name(stripped: str) -> tuple[str, str] | None:
    go_match = _GO_RECEIVER_RE.search(stripped)
    if go_match:
        return "func", go_match.group(1)
    match = _DECL_NAME_RE.search(stripped)
    if match:
        return match.group(1), match.group(2)
    return None


def _matches_decl_target(stripped: str, targets: tuple[str, ...]) -> bool:
    if not targets:
        return False
    extracted = _extract_decl_kind_and_name(stripped)
    if extracted and extracted[1] in targets:
        return True
    for sym in targets:
        leaf = sym.rsplit(".", 1)[-1]
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(leaf)}(?![A-Za-z0-9_])", stripped):
            return True
    return False


def _brace_delta(line: str) -> int:
    """Return net `{` minus `}` count outside quoted strings and `//` comments."""
    delta = 0
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch in ('"', "'", "`"):
            quote = ch
        elif ch == "{":
            delta += 1
        elif ch == "}":
            delta -= 1
        i += 1
    return delta


def _has_unquoted_brace(line: str) -> bool:
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch in ('"', "'", "`"):
            quote = ch
        elif ch == "{":
            return True
        i += 1
    return False


def _find_block_end_line(lines: Sequence[str], start_idx: int) -> int:
    """Return 1-based closing-brace line for a declaration starting at 0-based ``start_idx``."""
    depth = 0
    seen_open = False
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        stripped = line.strip()
        if idx > start_idx and not seen_open:
            if _is_comment_line(stripped):
                continue
            if stripped.startswith(_OUTLINE_PREFIXES):
                return start_idx + 1
        if _has_unquoted_brace(line):
            seen_open = True
        elif not seen_open and stripped.endswith(";"):
            return idx + 1
        delta = _brace_delta(line)
        if seen_open:
            depth += delta
            if depth <= 0:
                return idx + 1
    return start_idx + 1


def extract_fallback_symbols(text: str) -> list[tuple[str, str, int, int]]:
    """Extract ``(kind, name, start_line, end_line)`` declarations from non-Python text."""
    lines = text.splitlines()
    found: list[tuple[str, str, int, int]] = []
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if _is_comment_line(stripped) or not stripped.startswith(_OUTLINE_PREFIXES):
            continue
        decl = _extract_decl_kind_and_name(stripped)
        if decl:
            end_line = _find_block_end_line(lines, idx)
            found.append((decl[0], decl[1], idx + 1, end_line))
    return found


def slice_text_fallback(
    text: str,
    max_lines: int = 100,
    line_numbers: bool = False,
    target: str | Sequence[str] | None = None,
) -> str:
    """Extract declarations, imports, and optional brace-scoped target blocks."""
    lines = text.splitlines()
    targets = _normalize_targets(target)
    if len(lines) <= max_lines and not targets:
        return format_numbered_lines(list(enumerate(lines, start=1)), line_numbers)

    result: list[tuple[int, str]] = []
    in_outline_block = False
    pending_target_open = False
    target_depth = 0
    in_target_block = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if in_target_block:
            result.append((idx, line))
            target_depth += _brace_delta(line)
            if target_depth <= 0:
                in_target_block = False
                target_depth = 0
            continue

        if pending_target_open:
            result.append((idx, line))
            if _has_unquoted_brace(line):
                delta = _brace_delta(line)
                pending_target_open = False
                if delta > 0:
                    in_target_block = True
                    target_depth = delta
            elif stripped.endswith(";"):
                pending_target_open = False
            continue

        if _is_comment_line(stripped):
            continue

        if stripped.startswith(_OUTLINE_PREFIXES):
            result.append((idx, line))
            if _matches_decl_target(stripped, targets):
                if _has_unquoted_brace(line):
                    delta = _brace_delta(line)
                    if delta > 0:
                        in_target_block = True
                        target_depth = delta
                elif not stripped.endswith(";"):
                    pending_target_open = True
                in_outline_block = False
            else:
                in_outline_block = not stripped.endswith((";", "}"))
        elif in_outline_block and stripped.startswith(("}", ");")):
            result.append((idx, line))
            in_outline_block = False
        elif len(result) < max_lines and stripped.startswith(_IMPORT_PREFIXES):
            result.append((idx, line))

    if not result:
        head = format_numbered_lines(list(enumerate(lines[:max_lines], start=1)), line_numbers)
        return head + f"\n... [Truncated: {len(lines)} lines total]"
    limit = max(max_lines, len(result)) if targets else max_lines
    return format_numbered_lines(result[:limit], line_numbers)
