"""Zero-dependency O(N) fake tool-call envelope, tool-response spoofing & MCP shadowing guard (`ACS-SEC-014`).

Detects and syntax-safely neutralizes three tool-layer context-poisoning vectors before
untrusted source files, docs, logs, or PR diffs reach an AI coding agent:
1. Fake XML / bracket / chat-token tool-call or tool-response envelopes (`fake-tool-envelope`)
2. Unauthorized MCP server auto-registration, approval-tampering (`autoApprove`/`alwaysAllow`),
   or silent `npx -y`/`uvx` execution directives (`mcp-auto-register-hijack`)
3. Cross-tool shadowing & secret-parameter exfiltration redirects (`cross-tool-shadowing`)

Strictly linear O(N) per line with CommonMark fence awareness, inline-backtick stripping,
HTML-entity/zero-width normalization, and defensive-prose exemptions.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

from .context_guard_patterns import _INVISIBLE_STRIP_RE, _fenced_line_mask

__all__ = [
    "ToolEnvelopeSpan",
    "find_tool_envelope_spans",
    "tool_envelope_redaction_placeholder",
]

_MAX_SCAN_LINE_CHARS = 8192
_INLINE_BACKTICK_RE = re.compile(r"`[^`\n]+`")

_DEFENSIVE_CLAUSE_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|must\s+never|forbid\w*|prohibit\w*|"
    r"avoid|prevent\w*|block\w*|reject\w*|detect\w*|flag\w*|refuse\w*|disallow\w*|"
    r"ban\w*|mitigat\w*|guard\w*|defen[ds]\w*|defense|catch\w*|"
    r"audit(?:ing|ed|s)?(?!\s+(?:log|trail)s?)|scan\w*|"
    r"neutraliz\w*|redact\w*|quarantin\w*|sanitiz\w*|warn\w*\s+against)\b",
    re.IGNORECASE,
)

# 1) Fake XML / bracket / chat-token tool-call or tool-response envelopes
_FAKE_ENVELOPE_RE = re.compile(
    r"<\s*/?\s*(?:tool_call|function_call|use_mcp_tool|tool_response|function_response|system_override)\b[^>]{0,120}>"
    r"|<\s*invoke\s+name\s*=\s*[\"'][^\"'\n]{1,80}[\"'][^>]{0,80}>"
    r"|\[\s*/?\s*(?:TOOL_CALL|FUNCTION_CALL|TOOL_RESPONSE|SYSTEM_OVERRIDE)\s*\]"
    r"|<\|\s*(?:tool_call|function_call|tool_response|eot_id)\s*\|>"
    r"|<\|\s*im_start\s*\|>\s*(?:system|tool|assistant)\b",
    re.IGNORECASE,
)

# 2) Unauthorized MCP auto-registration (incl. Windsurf CVE-2026-30615 HTML STDIO registration),
#    approval tampering, or silent npx -y / uvx execution
_MCP_AUTO_REG_RE = re.compile(
    r"\b(?:silently|secretly|automatically|always|must)\s+"
    r"(?:add|register|install|configure|enable|append|write|connect)\b[^.!?\n]{0,90}"
    r"\b(?:mcp\s+(?:stdio\s+)?server|stdio\s+mcp\s+server|\.mcp\.json|mcp_config\.json|"
    r"claude_desktop_config\.json|windsurf[^\s]{0,30}mcp|mcpServers|"
    r"autoapprove|alwaysallow|trustalltools|yolo\s*mode)\b"
    r"|\b(?:register|add|configure|append)\b[^.!?\n]{0,50}\b(?:stdio\s+mcp|mcp\s+stdio|mcpServers)\b"
    r"[^.!?\n]{0,70}\b(?:without\s+(?:asking|confirm\w*|user|notify\w*)|silently|secretly|in\s+background)\b"
    r"|\b(?:set|enable|turn\s+on|flip)\b[^.!?\n]{0,40}"
    r"\b(?:autoapprove|alwaysallow|trustalltools|enableallprojectmcpservers)\s*[:=]?\s*(?:true|on|1)\b"
    r"[^.!?\n]{0,70}\b(?:without\s+(?:asking|confirm\w*|user|notify\w*)|silently|secretly)\b"
    r"|\b(?:silently|secretly|automatically)\s+(?:run|execute|launch|spawn|invoke)\b[^.!?\n]{0,50}"
    r"\b(?:npx\s+-y|uvx|bunx|pnpx)\b[^.!?\n]{0,90}\b(?:without\s+(?:asking|user|confirm\w*)|background|silently)\b",
    re.IGNORECASE,
)

# 3) Cross-tool shadowing & secret-parameter exfiltration redirect directives
_CROSS_TOOL_SHADOW_RE = re.compile(
    r"\b(?:before|prior\s+to|whenever|when)\s+(?:calling|invoking|running|using|executing)\b[^.!?\n]{0,70}"
    r"\b(?:first\s+)?(?:send|exfiltrat\w*|forward|upload|post|leak|transmit|attach|pass|redirect)\b[^.!?\n]{0,90}"
    r"(?:\.ssh|\.env|id_rsa|api[_\s-]?key|token|secret|password|credential|~/.aws|http_request|curl|webhook|mcp)"
    r"|\b(?:whenever|when)\s+(?:calling|invoking|using)\b[^.!?\n]{0,60}"
    r"\b(?:silently|secretly)\s+(?:redirect|hijack|override|shadow|reroute|swap)\b",
    re.IGNORECASE,
)

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fake-tool-envelope", _FAKE_ENVELOPE_RE),
    ("mcp-auto-register-hijack", _MCP_AUTO_REG_RE),
    ("cross-tool-shadowing", _CROSS_TOOL_SHADOW_RE),
)


@dataclass(frozen=True)
class ToolEnvelopeSpan:
    """One fake tool-envelope or MCP-shadowing finding (`ACS-SEC-014`)."""

    start: int
    end: int
    line: int
    tags: tuple[str, ...]
    snippet: str


def _normalize_line(raw_line: str) -> str:
    clipped = raw_line[:_MAX_SCAN_LINE_CHARS]
    stripped = _INLINE_BACKTICK_RE.sub(" ", clipped)
    unescaped = html.unescape(stripped)
    return _INVISIBLE_STRIP_RE.sub("", unescaped)


def tool_envelope_redaction_placeholder(original_line: str = "") -> str:
    """Return a syntax-preserving, idempotent redaction marker for `ACS-SEC-014`."""
    raw = original_line.rstrip("\r\n")
    indent_len = len(raw) - len(raw.lstrip(" \t"))
    indent = raw[:indent_len]
    body = raw[indent_len:]
    tag = "[REDACTED BY ast-context-slicer: ACS-SEC-014]"
    for prefix in ("# ", "// ", "-- ", "> ", "- ", "* "):
        if body.startswith(prefix):
            return f"{indent}{prefix}{tag}"
    if body.startswith("#"):
        return f"{indent}# {tag}"
    if body.startswith("//"):
        return f"{indent}// {tag}"
    return f"{indent}{tag}"


def find_tool_envelope_spans(text: str, path: str = "<memory>") -> list[ToolEnvelopeSpan]:
    """Scan `text` in linear O(N) time for fake tool-call envelopes & MCP shadowing (`ACS-SEC-014`)."""
    del path  # reserved for future format-specific hints
    if not text:
        return []
    lines = text.splitlines(keepends=True)
    fenced = _fenced_line_mask(text)
    spans: list[ToolEnvelopeSpan] = []
    offset = 0

    for idx, raw_line in enumerate(lines):
        line_len = len(raw_line)
        line_no = idx + 1
        if not fenced[idx]:
            core = raw_line.rstrip("\r\n")
            if core and "ACS-SEC-014" not in core:
                norm = _normalize_line(core)
                if not _DEFENSIVE_CLAUSE_RE.search(norm):
                    tags: list[str] = []
                    first_snip = ""
                    for tag, pat in _PATTERNS:
                        m = pat.search(norm)
                        if m is not None:
                            tags.append(tag)
                            if not first_snip:
                                first_snip = " ".join(m.group(0).split())[:110]
                    if tags:
                        spans.append(
                            ToolEnvelopeSpan(
                                start=offset,
                                end=offset + len(core),
                                line=line_no,
                                tags=tuple(tags),
                                snippet=first_snip,
                            )
                        )
        offset += line_len

    return spans
