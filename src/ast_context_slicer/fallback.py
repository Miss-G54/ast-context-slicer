"""Non-Python declaration outline, symbol extraction, and target-block slicer."""

from __future__ import annotations

import re
from collections.abc import Sequence

from .lang_profiles import LexState, detect_lang, extract_lang_decl, scan_line_state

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
    "typedef ",
    "enum ",
    "declare ",
    "def ",
    "async def ",
    "pub(crate) ",
    "pub(super) ",
    "pub const fn ",
    "const fn ",
    "pub type ",
    "pub mod ",
    "mod ",
    "macro_rules! ",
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
    "impl",
    "record ",
    "sealed ",
    "partial ",
    "readonly ",
    "delegate ",
    "event ",
    "func ",
    "suspend fun ",
    "fun ",
    "object ",
    "companion object",
    "namespace ",
    "template ",
    "constexpr ",
    "extern ",
    "static ",
    "inline ",
    "virtual ",
    "friend ",
    "using ",
    "private ",
    "protected ",
    "public ",
    "internal ",
    "override ",
)
_IMPORT_PREFIXES = ("import ", "from ", "use ", "package ", "#include ", "#define ", "source ", ". ")
_COMMENT_PREFIXES = ("//", "/*", "*/", "* ", "*", "--", "# ")
_NON_DECL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "sizeof",
        "alignof",
        "decltype",
        "delete",
        "new",
        "throw",
        "case",
        "do",
        "goto",
        "elif",
        "then",
        "fi",
        "done",
        "esac",
    }
)
_GO_RECEIVER_RE = re.compile(r"\bfunc\s+\([^)]*\)\s+([A-Za-z_][A-Za-z0-9_]*)")
_DECL_NAME_RE = re.compile(
    r"\b(class|struct|enum|trait|interface|type|object|impl|namespace|"
    r"func|fn|function|fun|def)\s+([A-Za-z_][A-Za-z0-9_:]*)"
)
_SHELL_FUNC_RE = re.compile(r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*\(\s*\)\s*(?:\{|$)")
_SHELL_KW_FUNC_RE = re.compile(r"^function\s+([A-Za-z_][A-Za-z0-9_-]*)\s*(?:\(\s*\))?\s*(?:\{|$)")
_C_FUNC_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_:<>,*&~\s]+?)\s+[*&]*([A-Za-z_][A-Za-z0-9_:]*)"
    r"\s*\([^;]*\)\s*(?:const\b\s*)?(?:noexcept\b\s*)?(?:override\b\s*)?"
    r"(?:final\b\s*)?(?:\{|$)"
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
    if not stripped or stripped.startswith(("#include ", "#define ", "#pragma ", "#if", "#el", "#en")):
        return False
    return stripped == "#" or stripped.startswith(_COMMENT_PREFIXES)


def _extract_c_func(stripped: str) -> tuple[str, str] | None:
    if stripped.endswith(";") or "=" in stripped.split("(", 1)[0]:
        return None
    m = _C_FUNC_RE.match(stripped)
    if not m:
        return None
    name = m.group(1)
    leaf = name.rsplit("::", 1)[-1]
    if leaf in _NON_DECL_KEYWORDS:
        return None
    first_tok = stripped.split(None, 1)[0].rstrip("(")
    if first_tok in _NON_DECL_KEYWORDS:
        return None
    return "func", name


def _extract_decl_kind_and_name(stripped: str, lang: str = "generic") -> tuple[str, str] | None:
    lang_hit = extract_lang_decl(stripped, lang)
    if lang_hit is not None:
        return lang_hit
    go_match = _GO_RECEIVER_RE.search(stripped)
    if go_match:
        return "func", go_match.group(1)
    sh_kw = _SHELL_KW_FUNC_RE.match(stripped)
    if sh_kw and sh_kw.group(1) not in _NON_DECL_KEYWORDS:
        return "function", sh_kw.group(1)
    sh_match = _SHELL_FUNC_RE.match(stripped)
    if sh_match and sh_match.group(1) not in _NON_DECL_KEYWORDS:
        return "function", sh_match.group(1)
    match = _DECL_NAME_RE.search(stripped)
    if match:
        return match.group(1), match.group(2)
    return _extract_c_func(stripped)


_SHELL_EXPORT_RE = re.compile(r"^export\s+[A-Za-z_][A-Za-z0-9_]*=")


def _is_decl_line(stripped: str, lang: str = "generic") -> bool:
    if _SHELL_EXPORT_RE.match(stripped):
        return False
    if lang != "generic" and extract_lang_decl(stripped, lang) is not None:
        return True
    if stripped.startswith(_OUTLINE_PREFIXES):
        return True
    if _SHELL_FUNC_RE.match(stripped) or _SHELL_KW_FUNC_RE.match(stripped):
        return True
    return _extract_c_func(stripped) is not None


def _matches_decl_target(stripped: str, targets: tuple[str, ...], lang: str = "generic") -> bool:
    if not targets:
        return False
    extracted = _extract_decl_kind_and_name(stripped, lang=lang)
    if extracted:
        ename = extracted[1]
        eleaf = ename.rsplit("::", 1)[-1]
        if ename in targets or eleaf in targets:
            return True
    for sym in targets:
        leaf = sym.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(leaf)}(?![A-Za-z0-9_])", stripped):
            return True
    return False


def _scan_braces_state(line: str, in_block_comment: bool = False) -> tuple[int, bool, bool, str]:
    """Return ``(net_delta, seen_open_brace, end_in_block_comment, non_comment_code)``."""
    delta = 0
    seen_open = False
    quote: str | None = None
    code_chars: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_block_comment:
            if ch == "*" and i + 1 < n and line[i + 1] == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if quote:
            code_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                code_chars.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "/":
                break
            if nxt == "*":
                in_block_comment = True
                i += 2
                continue
        code_chars.append(ch)
        if ch in ('"', "'", "`"):
            quote = ch
        elif ch == "{":
            delta += 1
            seen_open = True
        elif ch == "}":
            delta -= 1
        i += 1
    return delta, seen_open, in_block_comment, "".join(code_chars)


def _scan_braces(line: str) -> tuple[int, bool]:
    """Return ``(net_delta, seen_open_brace)`` ignoring quotes, ``//``, and ``/* ... */``."""
    delta, seen_open, _, _ = _scan_braces_state(line, False)
    return delta, seen_open


def _brace_delta(line: str) -> int:
    """Return net ``{`` minus ``}`` count outside quoted strings and comments."""
    return _scan_braces(line)[0]


def _has_unquoted_brace(line: str) -> bool:
    return _scan_braces(line)[1]


def _find_block_end_line(lines: Sequence[str], start_idx: int, lang: str = "generic") -> int:
    """Return 1-based closing-brace line for a declaration starting at 0-based ``start_idx``."""
    depth = 0
    seen_open = False
    lex_state = LexState()
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        delta, has_open, lex_state, code_part = scan_line_state(line, lex_state, lang=lang)
        stripped = code_part.strip()
        if idx > start_idx and not seen_open:
            if not stripped or _is_comment_line(stripped):
                continue
            if _is_decl_line(stripped, lang=lang):
                return start_idx + 1
        if has_open:
            seen_open = True
        elif not seen_open and stripped.endswith(";"):
            return idx + 1
        if seen_open:
            depth += delta
            if depth <= 0:
                return idx + 1
    return start_idx + 1


def extract_fallback_symbols(text: str, suffix: str = "") -> list[tuple[str, str, int, int]]:
    """Extract ``(kind, name, start_line, end_line)`` declarations from non-Python text."""
    lang = detect_lang(suffix)
    lines = text.splitlines()
    found: list[tuple[str, str, int, int]] = []
    lex_state = LexState()
    for idx, line in enumerate(lines):
        _, _, lex_state, code_part = scan_line_state(line, lex_state, lang=lang)
        stripped = code_part.strip()
        if not stripped or _is_comment_line(stripped) or not _is_decl_line(stripped, lang=lang):
            continue
        decl = _extract_decl_kind_and_name(stripped, lang=lang)
        if decl:
            end_line = _find_block_end_line(lines, idx, lang=lang)
            found.append((decl[0], decl[1], idx + 1, end_line))
    return found


def slice_text_fallback(
    text: str,
    max_lines: int = 100,
    line_numbers: bool = False,
    target: str | Sequence[str] | None = None,
    suffix: str = "",
) -> str:
    """Extract declarations, imports, and optional brace-scoped target blocks."""
    if max_lines <= 0:
        raise ValueError("max_lines must be a positive integer.")
    lang = detect_lang(suffix)
    lines = text.splitlines()
    targets = _normalize_targets(target)
    if len(lines) <= max_lines and not targets:
        return format_numbered_lines(list(enumerate(lines, start=1)), line_numbers)

    result: list[tuple[int, str]] = []
    in_outline_block = False
    pending_target_open = False
    target_depth = 0
    in_target_block = False
    in_go_import_block = False
    lex_state = LexState()

    for idx, line in enumerate(lines, start=1):
        delta, has_open, lex_state, code_part = scan_line_state(line, lex_state, lang=lang)
        stripped = code_part.strip()
        if in_target_block:
            result.append((idx, line))
            target_depth += delta
            if target_depth <= 0:
                in_target_block = False
                target_depth = 0
            continue

        if pending_target_open:
            result.append((idx, line))
            if has_open:
                pending_target_open = False
                if delta > 0:
                    in_target_block = True
                    target_depth = delta
            elif stripped.endswith(";"):
                pending_target_open = False
            continue

        if in_go_import_block:
            if len(result) < max_lines:
                result.append((idx, line))
            if stripped.startswith(")"):
                in_go_import_block = False
            continue

        if not stripped or _is_comment_line(stripped):
            continue

        if _is_decl_line(stripped, lang=lang):
            result.append((idx, line))
            if _matches_decl_target(stripped, targets, lang=lang):
                if has_open:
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
            if lang == "go" and stripped.startswith("import (") and ")" not in stripped:
                in_go_import_block = True

    if not result:
        head = format_numbered_lines(list(enumerate(lines[:max_lines], start=1)), line_numbers)
        return head + f"\n... [Truncated: {len(lines)} lines total]"
    limit = max(max_lines, len(result)) if targets else max_lines
    return format_numbered_lines(result[:limit], line_numbers)
