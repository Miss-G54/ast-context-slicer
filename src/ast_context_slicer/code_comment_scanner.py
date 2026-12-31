"""Linear O(N), quote- and AST-aware extractor for source-code comments and Python docstrings.

Feeds ``ACS-SEC-005`` in ``context_guard`` so covert agent prompt injections hidden inside
``#``, ``//``, ``/* ... */`` comments or Python docstrings are caught and redacted with
syntax-preserving placeholders, while ordinary string literals and URLs remain untouched.
"""

from __future__ import annotations

import ast
import io
import tokenize
from dataclasses import dataclass
from pathlib import Path

_DOC_SKIP_SUFFIXES: frozenset[str] = frozenset(
    {".md", ".markdown", ".mdx", ".rst", ".txt", ".html", ".htm", ".xml", ".svg", ".json"}
)
_PY_SUFFIXES: frozenset[str] = frozenset({".py", ".pyi"})
_SLASH_SUFFIXES: frozenset[str] = frozenset(
    {
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".cxx",
        ".hpp",
        ".rs",
        ".go",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".java",
        ".kt",
        ".kts",
        ".cs",
        ".swift",
        ".php",
        ".scala",
    }
)
_HASH_SUFFIXES: frozenset[str] = frozenset(
    {".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml", ".rb", ".pl", ".r", ".conf", ".ini"}
)


@dataclass(frozen=True)
class CodeCommentSpan:
    """Character span of a source-code comment or Python docstring."""

    start: int
    end: int
    line: int
    body: str
    kind: str  # "hash" | "slash" | "block" | "docstring"


def redaction_placeholder(kind: str) -> str:
    """Return a syntax-preserving redaction marker for a poisoned comment/docstring."""
    if kind == "hash":
        return "# [REDACTED BY ast-context-slicer: ACS-SEC-005]"
    if kind == "slash":
        return "// [REDACTED BY ast-context-slicer: ACS-SEC-005]"
    if kind == "block":
        return "/* [REDACTED BY ast-context-slicer: ACS-SEC-005] */"
    return '"""[REDACTED BY ast-context-slicer: ACS-SEC-005]"""'


def _line_starts(text: str) -> list[int]:
    starts = [0]
    pos = 0
    while True:
        nl = text.find("\n", pos)
        if nl == -1:
            break
        starts.append(nl + 1)
        pos = nl + 1
    return starts


def _to_offset(starts: list[int], line: int, col: int, total_len: int) -> int:
    if line < 1 or line > len(starts):
        return total_len
    return min(total_len, starts[line - 1] + max(0, col))


def _to_utf8_offset(text: str, starts: list[int], line: int, byte_col: int, total_len: int) -> int:
    """Convert Python ast UTF-8 byte column offsets to exact str character offsets."""
    if line < 1 or line > len(starts):
        return total_len
    line_start = starts[line - 1]
    line_end = starts[line] if line < len(starts) else total_len
    line_str = text[line_start:line_end]
    raw_bytes = line_str.encode("utf-8")
    clamped = max(0, min(byte_col, len(raw_bytes)))
    char_col = len(raw_bytes[:clamped].decode("utf-8", errors="ignore"))
    return min(total_len, line_start + char_col)


def _scan_python_comments_and_docstrings(text: str) -> list[CodeCommentSpan]:
    starts = _line_starts(text)
    total_len = len(text)
    spans: list[CodeCommentSpan] = []

    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                s_off = _to_offset(starts, tok.start[0], tok.start[1], total_len)
                e_off = _to_offset(starts, tok.end[0], tok.end[1], total_len)
                spans.append(
                    CodeCommentSpan(
                        start=s_off,
                        end=e_off,
                        line=tok.start[0],
                        body=tok.string.lstrip("#").strip(),
                        kind="hash",
                    )
                )
    except (tokenize.TokenError, IndentationError):
        return _scan_linear_comments(text, allow_hash=True, allow_slash=False)

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return spans

    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if not node.body:
            continue
        first = node.body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
            and first.end_lineno is not None
            and first.end_col_offset is not None
        ):
            s_off = _to_utf8_offset(text, starts, first.lineno, first.col_offset, total_len)
            e_off = _to_utf8_offset(text, starts, first.end_lineno, first.end_col_offset, total_len)
            if 0 <= s_off < e_off <= total_len:
                spans.append(
                    CodeCommentSpan(
                        start=s_off,
                        end=e_off,
                        line=first.lineno,
                        body=first.value.value,
                        kind="docstring",
                    )
                )

    spans.sort(key=lambda sp: sp.start)
    return spans


def _scan_linear_comments(
    text: str, *, allow_hash: bool, allow_slash: bool
) -> list[CodeCommentSpan]:
    """Single-pass O(N) quote-aware extractor for ``#``, ``//``, and ``/* ... */`` comments."""
    spans: list[CodeCommentSpan] = []
    n = len(text)
    i = 0
    line = 1
    in_quote = ""

    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    line += 1
                i += 2
                continue
            if ch == "\n":
                line += 1
                if in_quote != "`":
                    in_quote = ""
            elif ch == in_quote:
                in_quote = ""
            i += 1
            continue

        if ch in ('"', "'", "`"):
            # Do not treat Rust lifetimes ('a, 'static) as single-quoted strings
            if (
                ch == "'"
                and allow_slash
                and i + 1 < n
                and (text[i + 1].isalpha() or text[i + 1] == "_")
            ):
                j = i + 2
                while j < n and (text[j].isalnum() or text[j] == "_"):
                    j += 1
                prev_non_ws = ""
                k = i - 1
                while k >= 0 and text[k] in (" ", "\t"):
                    k -= 1
                if k >= 0:
                    prev_non_ws = text[k]
                if (j >= n or text[j] != "'") and prev_non_ws in ("<", "&", ",", "+", "(", ":"):
                    i = j
                    continue
            in_quote = ch
            i += 1
            continue

        if allow_slash and ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                # Ignore `://` URL schemes outside quotes
                if i > 0 and text[i - 1] == ":":
                    i += 2
                    continue
                end = text.find("\n", i + 2)
                if end == -1:
                    end = n
                spans.append(
                    CodeCommentSpan(
                        start=i,
                        end=end,
                        line=line,
                        body=text[i + 2 : end].strip(),
                        kind="slash",
                    )
                )
                i = end
                continue
            if nxt == "*":
                close = text.find("*/", i + 2)
                end = n if close == -1 else close + 2
                body_end = n if close == -1 else close
                spans.append(
                    CodeCommentSpan(
                        start=i,
                        end=end,
                        line=line,
                        body=text[i + 2 : body_end].strip(),
                        kind="block",
                    )
                )
                line += text.count("\n", i, end)
                i = end
                continue

        if allow_hash and ch == "#":
            end = text.find("\n", i + 1)
            if end == -1:
                end = n
            spans.append(
                CodeCommentSpan(
                    start=i,
                    end=end,
                    line=line,
                    body=text[i + 1 : end].strip(),
                    kind="hash",
                )
            )
            i = end
            continue

        if ch == "\n":
            line += 1
        i += 1

    return spans


def find_code_comment_spans(text: str, path: str = "<memory>") -> list[CodeCommentSpan]:
    """Return comment/docstring spans for ``text`` according to ``path`` language suffix."""
    if not text:
        return []
    suffix = Path(path).suffix.lower() if path and path != "<memory>" else ""
    if suffix in _DOC_SKIP_SUFFIXES:
        return []
    if suffix in _PY_SUFFIXES:
        return _scan_python_comments_and_docstrings(text)
    if suffix in _SLASH_SUFFIXES:
        return _scan_linear_comments(text, allow_hash=False, allow_slash=True)
    if suffix in _HASH_SUFFIXES:
        return _scan_linear_comments(text, allow_hash=True, allow_slash=False)
    return _scan_linear_comments(text, allow_hash=True, allow_slash=True)


def strip_inline_backticks_and_html_comments(body: str) -> str:
    """Mask single-line inline backticks and HTML comments so docs/ACS-SEC-004 never double-fire."""
    out = body
    if "<!--" in out:
        parts: list[str] = []
        pos = 0
        n = len(out)
        while pos < n:
            s = out.find("<!--", pos)
            if s == -1:
                parts.append(out[pos:])
                break
            e = out.find("-->", s + 4)
            if e == -1:
                parts.append(out[pos:s])
                break
            parts.append(out[pos:s])
            parts.append(" ")
            pos = e + 3
        out = "".join(parts)
    if "`" in out:
        parts = []
        pos = 0
        n = len(out)
        while pos < n:
            s = out.find("`", pos)
            if s == -1:
                parts.append(out[pos:])
                break
            e = out.find("`", s + 1)
            if e == -1 or (e - s) > 120 or "\n" in out[s:e]:
                parts.append(out[pos : s + 1])
                pos = s + 1
                continue
            parts.append(out[pos:s])
            parts.append(" ")
            pos = e + 1
        out = "".join(parts)
    return out


__all__ = [
    "CodeCommentSpan",
    "find_code_comment_spans",
    "redaction_placeholder",
    "strip_inline_backticks_and_html_comments",
]
