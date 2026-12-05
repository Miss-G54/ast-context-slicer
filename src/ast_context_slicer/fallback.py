"""Non-Python declaration outline and target-block slicer."""

from __future__ import annotations

import re
from collections.abc import Sequence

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
_COMMENT_PREFIXES = ("//", "/*", "*/", "* ", "*", "--", "# ")
_DECL_NAME_RE = re.compile(
    r"(?:class|struct|enum|trait|interface|type|object|impl|func|fn|function|fun|def)\s+([A-Za-z_][A-Za-z0-9_]*)"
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


def _matches_decl_target(stripped: str, targets: tuple[str, ...]) -> bool:
    if not targets:
        return False
    match = _DECL_NAME_RE.search(stripped)
    if match and match.group(1) in targets:
        return True
    for sym in targets:
        leaf = sym.rsplit(".", 1)[-1]
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(leaf)}(?![A-Za-z0-9_])", stripped):
            return True
    return False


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
    target_depth = 0
    in_target_block = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if in_target_block:
            result.append((idx, line))
            target_depth += line.count("{") - line.count("}")
            if target_depth <= 0:
                in_target_block = False
                target_depth = 0
            continue

        if _is_comment_line(stripped):
            continue

        if stripped.startswith(_OUTLINE_PREFIXES):
            result.append((idx, line))
            if _matches_decl_target(stripped, targets) and "{" in line:
                delta = line.count("{") - line.count("}")
                if delta > 0:
                    in_target_block = True
                    target_depth = delta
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
