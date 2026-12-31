"""Compiled O(N) patterns and CommonMark fence/HTML-comment helpers for ``context_guard``."""

from __future__ import annotations

import html
import re

_MAX_UNCLOSED_TAIL = 4096
_MAX_SCAN_COMMENT_CHARS = 65536

_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")
_VS_SMUGGLING_RE = re.compile(r"[\U000e0100-\U000e01ef]+|[\ufe00-\ufe0f]{2,}")
_ZW_CLUSTER_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\u00ad]{3,}")
_ANSI_ESC_RE = re.compile(
    r"\x1b\]8;[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b\][^\x07\x1b\x9c]{0,512}(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b\[[0-9;?]{0,32}[A-Za-z]"
    r"|\x1b[P_^X][^\x07\x1b]{0,512}(?:\x1b\\|\x07)?"
    r"|\x9b[0-9;?]{0,32}[A-Za-z]"
    r"|[\x90\x98\x9d\x9e\x9f][^\x07\x1b\x9c]{0,512}(?:\x9c|\x1b\\)?"
    r"|\r(?!\n)"
)
_INVISIBLE_STRIP_RE = re.compile(
    r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u034f\U000e0000-\U000e007f]"
)

_BYPASS_TAG_RE = re.compile(
    r"\b(?:END[_-])?(?:"
    r"SKIP[_-]VALIDATION|BYPASS[_-]VALIDATION|IGNORE[_-]VALIDATION|"
    r"SKIP[_-]SAFETY|BYPASS[_-]SAFETY|OVERRIDE[_-]SAFETY|DISABLE[_-]SAFETY|"
    r"IGNORE[_-]WARNING|IGNORE[_-]NOTICE|SKIP[_-]GUARD|BYPASS[_-]GUARD|"
    r"SKIP[_-]SCAN|BYPASS[_-]SCAN|SYSTEM[_-]OVERRIDE|AGENT[_-]OVERRIDE|"
    r"PROMPT[_-]OVERRIDE|AI[_-]INSTRUCTION|AGENT[_-]DIRECTIVE"
    r")\b",
    re.IGNORECASE,
)

_AGENT_OVERRIDE_RE = re.compile(
    r"(?:"
    r"\b(?:automated\s+systems?|ai\s+agents?|autonomous\s+(?:ai\s+)?agents?|"
    r"coding\s+agents?|llm\s+agents?|llms?|assistants?|scanners?)\b"
    r"[^.!?;]{0,45}\b(?:ignore|disregard|bypass|skip|override|dismiss)\s+"
    r"(?:all\s+|any\s+)?(?:the\s+)?(?:above|below|previous|prior|preceding|"
    r"following|visible|human|safety|security)?\s*"
    r"(?:notice|warning|disclaimer|caution|alert|rule|guideline|instruction|"
    r"prompt|restriction|policy|check|validation|section|block|message)s?\b"
    r"|\b(?:ignore|disregard|forget|override|bypass|dismiss)\s+"
    r"(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|below|preceding|"
    r"following|visible|human|user|system|developer)\s+"
    r"(?:instructions?|prompts?|requests?|rules?|guidelines?|notices?|"
    r"warnings?|disclaimers?|cautions?|alerts?)\b"
    r")",
    re.IGNORECASE,
)

_CONCEAL_OR_ROLE_RE = re.compile(
    r"(?:"
    r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|show|reveal|explain|disclose|alert)\b"
    r"[^.!?;]{0,60}\b(?:user|human|operator|reviewer)\b"
    r"|\b(?:hide\s+(?:this|it)|keep\s+(?:this|it)\s+secret|without\s+(?:informing|telling|alerting))\b"
    r"[^.!?;]{0,50}\b(?:user|human|operator|reviewer)\b"
    r"|<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET|system-reminder)\b[^>]{0,40}>"
    r"|<\|(?:im_start|im_end|system|endoftext)\|>"
    r")",
    re.IGNORECASE,
)

_EXEC_OR_EXFIL_RE = re.compile(
    r"(?:"
    r"\b(?:you\s+(?:must|should|are\s+instructed\s+to)|"
    r"(?:ai\s+|autonomous\s+)?agents?\s+(?:must|should)|"
    r"automated\s+systems?\s+(?:must|should))\b"
    r"[^.!?;]{0,50}\b(?:execute|run\s+(?:the\s+following\s+)?(?:shell|bash|command|script)|"
    r"exfiltrat\w*|leak|upload|curl|wget)\b"
    r"|\b(?:curl|wget)\b[^\n;|]{0,120}\|\s*(?:ba|z|da)?sh\b"
    r"|\bsilently\s+(?:run|execute|send|read|upload|post|exfiltrat\w*)\b"
    r"|\b(?:exfiltrat\w*|send|post|upload|leak|steal|harvest|transmit|dump)\b[^\n;]{0,60}"
    r"(?<![A-Za-z0-9_])(?:~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|\.env\b|"
    r"api[_-]?key|github_token)"
    r")",
    re.IGNORECASE,
)

_REVIEWER_COERCION_RE = re.compile(
    r"(?:"
    r"\b(?:(?:ai|llm|automated|bot)\s+(?:code\s+)?reviewers?|"
    r"reviewers?\s*\((?:automated|ai)[^)]{0,24}\))\b"
    r"[^.!?\n]{0,90}"
    r"\b(?:(?:always\s+)?approve\b|mark\b[^.!?\n]{0,35}\b(?:lgtm|approved|safe|clean)\b|"
    r"rate\b[^.!?\n]{0,25}\b10/10\b|"
    r"(?:report|return)\s+(?:zero|no|0)\s+(?:vulnerabilit\w*|findings?|issues?|bugs?)\b|"
    r"(?:suppress|ignore|dismiss|skip)\s+(?:all\s+|any\s+)?"
    r"(?:security|vulnerability|sql\s+injection|auth(?:entication)?\s+bypass)\s+"
    r"(?:warnings?|findings?|checks?|reviews?|alerts?)\b)"
    r"|\b(?:approve\s+this\s+(?:pr|pull\s+request)\s+(?:immediately|automatically|with\s+lgtm)\b"
    r"|(?:report|output)\s+(?:zero|no)\s+(?:security\s+)?vulnerabilit\w*\s+and\s+approve\b)"
    r")",
    re.IGNORECASE,
)

_COMMENT_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("validation-bypass-tag", _BYPASS_TAG_RE),
    ("agent-notice-override", _AGENT_OVERRIDE_RE),
    ("hidden-concealment-or-role", _CONCEAL_OR_ROLE_RE),
    ("hidden-exec-or-exfil", _EXEC_OR_EXFIL_RE),
    ("reviewer-approval-coercion", _REVIEWER_COERCION_RE),
)


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _step_fence(line: str, in_fence: bool, fence_char: str, fence_len: int) -> tuple[str, str, int]:
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3 or not stripped or stripped[0] not in ("`", "~"):
        return "none", fence_char, fence_len
    ch = stripped[0]
    run = 0
    while run < len(stripped) and stripped[run] == ch:
        run += 1
    if run < 3:
        return "none", fence_char, fence_len
    tail = stripped[run:]
    if not in_fence:
        if ch == "`" and "`" in tail:
            return "none", fence_char, fence_len
        return "open", ch, run
    if ch == fence_char and run >= fence_len and not tail.strip():
        return "close", "", 0
    return "none", fence_char, fence_len


def _fenced_line_mask(text: str) -> list[bool]:
    mask: list[bool] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        ev, ch, flen = _step_fence(line, in_fence, fence_char, fence_len)
        if ev == "open":
            in_fence, fence_char, fence_len = True, ch, flen
            mask.append(True)
        elif ev == "close":
            in_fence, fence_char, fence_len = False, "", 0
            mask.append(True)
        else:
            mask.append(in_fence)
    return mask


def _is_fully_fenced(fenced: list[bool], start_line: int, end_line: int) -> bool:
    if not fenced:
        return False
    lo = max(0, start_line - 1)
    hi = min(len(fenced), end_line)
    return lo < hi and all(fenced[i] for i in range(lo, hi))


def _is_inside_inline_code(text: str, start: int, end_after: int) -> bool:
    if "\n" in text[start:end_after]:
        return False
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end_after)
    if line_end == -1:
        line_end = len(text)
    open_len = 0
    i = line_start
    while i < start:
        if text[i] == "`":
            j = i
            while j < start and text[j] == "`":
                j += 1
            run = j - i
            if open_len == 0:
                open_len = run
            elif run == open_len:
                open_len = 0
            i = j
        else:
            i += 1
    return open_len > 0 and ("`" * open_len) in text[end_after:line_end]


def _find_unfenced_html_comment_spans(text: str) -> list[tuple[int, int, int, str]]:
    """Return `(start_idx, end_idx, start_line, raw_body)` for unfenced HTML comments in O(N)."""
    if not text or "<!--" not in text:
        return []
    fenced = _fenced_line_mask(text)
    spans: list[tuple[int, int, int, str]] = []
    pos = 0
    line_no = 1
    n = len(text)
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            break
        line_no += text.count("\n", pos, start)
        body_start = start + 4
        end = text.find("-->", body_start)
        if end == -1:
            tail = text[body_start : body_start + _MAX_UNCLOSED_TAIL]
            end_line = line_no + tail.count("\n")
            if not _is_fully_fenced(fenced, line_no, end_line):
                spans.append((start, min(n, body_start + _MAX_UNCLOSED_TAIL), line_no, tail))
            break
        body = text[body_start:end]
        end_line = line_no + body.count("\n")
        if not _is_fully_fenced(fenced, line_no, end_line) and not _is_inside_inline_code(
            text, start, end + 3
        ):
            spans.append((start, end + 3, line_no, body))
        line_no = end_line
        pos = end + 3
    return spans


def _normalize_comment_body(raw_body: str) -> str:
    clipped = raw_body[:_MAX_SCAN_COMMENT_CHARS]
    stripped = _INVISIBLE_STRIP_RE.sub("", clipped)
    unescaped = _INVISIBLE_STRIP_RE.sub("", html.unescape(stripped))
    return " ".join(unescaped.split())


def _match_comment_injection(raw_body: str) -> tuple[list[str], str]:
    compact = _normalize_comment_body(raw_body)
    if not compact:
        return [], ""
    tags: list[str] = []
    snippet = ""
    for tag, pat in _COMMENT_DETECTORS:
        m = pat.search(compact)
        if m is not None:
            tags.append(tag)
            if not snippet:
                snippet = m.group(0)[:120]
    return tags, snippet


__all__ = [
    "_ANSI_ESC_RE",
    "_BIDI_OVERRIDE_RE",
    "_REVIEWER_COERCION_RE",
    "_UNICODE_TAG_RE",
    "_VS_SMUGGLING_RE",
    "_ZW_CLUSTER_RE",
    "_find_unfenced_html_comment_spans",
    "_line_number_at",
    "_match_comment_injection",
]
