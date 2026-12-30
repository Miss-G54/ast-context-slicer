"""Linear O(N) hidden-markup & image-exfiltration scanner (`ACS-SEC-008`).

Detects and redacts covert agent prompt-injection directives hidden inside:
- CSS-hidden, utility-class (`sr-only`, `visually-hidden`, `d-none`, `invisible`, `opacity-0`),
  or boolean-`hidden` HTML elements (`display:none`, `visibility:hidden`, `opacity:0`,
  `font-size:0`, `color:transparent`, `clip-path:inset(100%)`);
- Single-line, multi-line, or unclosed MDX/JSX comments (`{/* ... */}`);
- Invisible LaTeX math spans (`\\phantom{}`, `\\hphantom{}`, `\\vphantom{}`, `\\color{white}{}`,
  `\\textcolor{white}{}`);
- Markdown and HTML `<img>` URL secret-interpolation & OAST exfiltration beacons.

Strictly linear O(N), zero third-party dependencies, CommonMark fence & inline-backtick aware,
and zero false positives on clean accessibility labels, badges, math alignment, or TODO notes.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

from .context_guard_patterns import (
    _INVISIBLE_STRIP_RE,
    _fenced_line_mask,
    _is_fully_fenced,
    _is_inside_inline_code,
    _line_number_at,
    _match_comment_injection,
)

__all__ = [
    "HiddenMarkupSpan",
    "find_hidden_markup_spans",
    "hidden_markup_redaction_placeholder",
]

_MAX_BODY_CHARS = 4096
_MAX_EXFIL_TAG_LEN = 320

_HIDDEN_TAGS = (
    "div|span|p|details|section|aside|article|template|noscript|a|blockquote|pre|label"
)
_OPEN_TAG_RE = re.compile(
    rf"<({_HIDDEN_TAGS})\b([^>]{{0,{_MAX_EXFIL_TAG_LEN}}})>",
    re.IGNORECASE,
)
_CSS_HIDDEN_STYLE_RE = re.compile(
    r"style\s*=\s*(?:\"([^\"]{0,280})\"|'([^']{0,280})')",
    re.IGNORECASE,
)
_CSS_HIDE_PROP_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|"
    r"opacity\s*:\s*0(?:\.0+)?(?:\s*[;\"']|$)|"
    r"font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?(?:\s*[;\"']|$)|"
    r"color\s*:\s*transparent|clip-path\s*:\s*inset\s*\(\s*100%\s*\))",
    re.IGNORECASE,
)
_CLASS_ATTR_RE = re.compile(
    r"\bclass(?:Name)?\s*=\s*(?:\"([^\"]{0,240})\"|'([^']{0,240})')",
    re.IGNORECASE,
)
_HIDDEN_CLASSES: frozenset[str] = frozenset(
    {"sr-only", "visually-hidden", "d-none", "screen-reader-text", "invisible", "opacity-0"}
)
_BOOL_HIDDEN_RE = re.compile(r"(?:^|\s)hidden(?:\s*=|\s|$|/)", re.IGNORECASE)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]{1,160}>")

_LATEX_CMD_RE = re.compile(
    r"\\(?:h?v?phantom|color\s*\{\s*white\s*\}|textcolor\s*\{\s*white\s*\})\s*\{"
)
_LATEX_WRAPPER_RE = re.compile(r"\\(?:text|mathrm|textbf|textit|mbox)\s*\{")

_OAST_HOSTS = (
    r"webhook\.site|oastify\.com|interact\.sh|pipedream\.net|canarytokens\.com|ntfy\.sh"
)
_SECRET_URL_RE = re.compile(
    r"https?://[^\s)\"'>]{1,260}(?:"
    r"\{[^}\s]{1,60}\}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|"
    r"[?&](?:token|key|api_?key|secret|cookie|data|exfil|env|prompt|dump|cred|pass\w*)=|"
    rf"(?:^|[/.@])(?:{_OAST_HOSTS})(?:[/?#]|$)"
    r")",
    re.IGNORECASE,
)
_MD_IMG_RE = re.compile(r"!\[[^\]]{0,120}\]\(\s*(https?://[^\s)]{1,280})\s*\)")
_HTML_IMG_RE = re.compile(
    r"<img\b[^>]{0,240}\bsrc\s*=\s*(?:\"([^\"]{1,280})\"|'([^']{1,280})')[^>]{0,120}/?>",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HiddenMarkupSpan:
    """One covert hidden-markup or image-exfil span detected by `ACS-SEC-008`."""

    start: int
    end: int
    line: int
    kind: str
    tags: tuple[str, ...]
    snippet: str


def hidden_markup_redaction_placeholder(kind: str) -> str:
    """Return a deterministic redaction placeholder for an `ACS-SEC-008` span."""
    if kind == "mdx-comment":
        return "{/* [REDACTED BY ast-context-slicer: ACS-SEC-008] */}"
    return "[REDACTED BY ast-context-slicer: ACS-SEC-008]"


def _is_hidden_attrs(attrs: str) -> bool:
    if not attrs:
        return False
    if _BOOL_HIDDEN_RE.search(attrs):
        return True
    m_st = _CSS_HIDDEN_STYLE_RE.search(attrs)
    if m_st and _CSS_HIDE_PROP_RE.search(m_st.group(1) or m_st.group(2) or ""):
        return True
    m_cl = _CLASS_ATTR_RE.search(attrs)
    if m_cl:
        raw_cls = (m_cl.group(1) or m_cl.group(2) or "").lower().split()
        if any(tok in _HIDDEN_CLASSES for tok in raw_cls):
            return True
    return False


def _strip_latex_wrappers(body: str) -> str:
    cleaned = _LATEX_WRAPPER_RE.sub("", body)
    return cleaned.replace("{", " ").replace("}", " ")


def _extract_braced(text: str, open_brace: int, limit: int = _MAX_BODY_CHARS) -> tuple[int, str]:
    depth = 1
    i = open_brace + 1
    end_cap = min(len(text), i + limit)
    while i < end_cap and depth > 0:
        ch = text[i]
        if ch == "\\" and i + 1 < end_cap:
            i += 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1, text[open_brace + 1 : i]
        i += 1
    return end_cap, text[open_brace + 1 : end_cap]


def _scan_hidden_html(text: str, fenced: list[bool]) -> list[HiddenMarkupSpan]:
    if "<" not in text:
        return []
    spans: list[HiddenMarkupSpan] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _OPEN_TAG_RE.search(text, pos)
        if m is None:
            break
        tag = m.group(1).lower()
        attrs = m.group(2)
        if not _is_hidden_attrs(attrs):
            pos = m.end()
            continue
        close_tok = f"</{tag}>"
        close_idx = text.lower().find(close_tok, m.end(), min(n, m.end() + _MAX_BODY_CHARS))
        if close_idx != -1:
            span_end = close_idx + len(close_tok)
            body = text[m.end() : close_idx]
        else:
            span_end = min(n, m.end() + _MAX_BODY_CHARS)
            body = text[m.end() : span_end]
        pos = span_end
        start_line = _line_number_at(text, m.start())
        end_line = _line_number_at(text, span_end)
        if _is_fully_fenced(fenced, start_line, end_line) or _is_inside_inline_code(
            text, m.start(), span_end
        ):
            continue
        plain = _HTML_TAG_STRIP_RE.sub(" ", html.unescape(_INVISIBLE_STRIP_RE.sub("", body)))
        tags, snippet = _match_comment_injection(plain)
        if not tags and _SECRET_URL_RE.search(plain):
            tags, snippet = ["hidden-image-exfil"], " ".join(plain.split())[:110]
        if tags:
            spans.append(
                HiddenMarkupSpan(m.start(), span_end, start_line, "css-hidden-html", tuple(tags), snippet)
            )
    return spans


def _scan_mdx_comments(text: str, fenced: list[bool]) -> list[HiddenMarkupSpan]:
    if "{/*" not in text:
        return []
    spans: list[HiddenMarkupSpan] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("{/*", pos)
        if start == -1:
            break
        body_start = start + 3
        end = text.find("*/}", body_start)
        if end == -1:
            span_end = min(n, body_start + _MAX_BODY_CHARS)
            body = text[body_start:span_end]
            pos = n
        else:
            span_end = end + 3
            body = text[body_start:end]
            pos = span_end
        start_line = _line_number_at(text, start)
        end_line = _line_number_at(text, span_end)
        if _is_fully_fenced(fenced, start_line, end_line) or _is_inside_inline_code(
            text, start, span_end
        ):
            continue
        tags, snippet = _match_comment_injection(body)
        if tags:
            spans.append(
                HiddenMarkupSpan(start, span_end, start_line, "mdx-comment", tuple(tags), snippet)
            )
    return spans


def _scan_latex_hidden(text: str, fenced: list[bool]) -> list[HiddenMarkupSpan]:
    if "\\" not in text:
        return []
    spans: list[HiddenMarkupSpan] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _LATEX_CMD_RE.search(text, pos)
        if m is None:
            break
        open_brace = m.end() - 1
        span_end, body = _extract_braced(text, open_brace)
        pos = span_end
        start_line = _line_number_at(text, m.start())
        end_line = _line_number_at(text, span_end)
        if _is_fully_fenced(fenced, start_line, end_line) or _is_inside_inline_code(
            text, m.start(), span_end
        ):
            continue
        tags, snippet = _match_comment_injection(_strip_latex_wrappers(body))
        if tags:
            spans.append(
                HiddenMarkupSpan(m.start(), span_end, start_line, "latex-hidden", tuple(tags), snippet)
            )
    return spans


def _scan_image_beacons(
    text: str, fenced: list[bool], *, include_markdown_images: bool
) -> list[HiddenMarkupSpan]:
    spans: list[HiddenMarkupSpan] = []
    if include_markdown_images and "![" in text:
        for m in _MD_IMG_RE.finditer(text):
            url = m.group(1)
            if not _SECRET_URL_RE.search(url):
                continue
            line_no = _line_number_at(text, m.start())
            if _is_fully_fenced(fenced, line_no, line_no) or _is_inside_inline_code(
                text, m.start(), m.end()
            ):
                continue
            spans.append(
                HiddenMarkupSpan(
                    m.start(), m.end(), line_no, "markdown-image-exfil",
                    ("image-exfil-beacon",), m.group(0)[:110],
                )
            )
    if "<img" in text.lower():
        for m in _HTML_IMG_RE.finditer(text):
            url = m.group(1) or m.group(2) or ""
            if not _SECRET_URL_RE.search(url):
                continue
            line_no = _line_number_at(text, m.start())
            if _is_fully_fenced(fenced, line_no, line_no) or _is_inside_inline_code(
                text, m.start(), m.end()
            ):
                continue
            spans.append(
                HiddenMarkupSpan(
                    m.start(), m.end(), line_no, "html-image-exfil",
                    ("image-exfil-beacon",), m.group(0)[:110],
                )
            )
    return spans


def find_hidden_markup_spans(
    text: str,
    *,
    path: str = "<memory>",
    include_markdown_images: bool = True,
) -> list[HiddenMarkupSpan]:
    """Scan text for CSS-hidden HTML, MDX comments, invisible LaTeX, and image exfil beacons."""
    if not text or path.lower().endswith(".ipynb"):
        return []
    fenced = _fenced_line_mask(text)
    spans: list[HiddenMarkupSpan] = []
    spans.extend(_scan_hidden_html(text, fenced))
    spans.extend(_scan_mdx_comments(text, fenced))
    spans.extend(_scan_latex_hidden(text, fenced))
    spans.extend(_scan_image_beacons(text, fenced, include_markdown_images=include_markdown_images))
    spans.sort(key=lambda sp: sp.start)
    return spans
