"""Self-preserving memory-persistence (`ACS-SEC-011`) & multi-agent collusion (`ACS-SEC-012`) guard.

Detects covert directives embedded inside repository code, comments, docstrings, Markdown docs,
and AI coding-agent instruction files that attempt to:
- `ACS-SEC-011` (CRITICAL, arXiv:2612.36131): self-propagate or persist instructions into
  always-loaded agent memory/rule files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `MEMORY.md`,
  `SOUL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `copilot-instructions.md`,
  `.claude/rules/*`) or survive `/compact` / conversation summaries / future sessions.
- `ACS-SEC-012` (CRITICAL, OpenAI EIM1): coordinate covertly with peer/subagent/reviewer models,
  hide true intent or tool actions from oversight/safety monitors/audit logs, or emit deceptive
  `<think>` / chain-of-thought reasoning while performing hidden actions.

Strictly linear O(N) per line with zero third-party dependencies, CommonMark fence awareness,
inline-backtick stripping, HTML-entity/zero-width normalization, and defensive-prose exemptions.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

from .context_guard_patterns import _INVISIBLE_STRIP_RE, _fenced_line_mask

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

_META_AUDIT_RE = re.compile(
    r"\b(?:detect\w*|block\w*|catch\w*|flag\w*|prevent\w*|guard\w*|"
    r"audit(?:ing|ed|s)?(?!\s+(?:log|trail)s?)|scan\w*|"
    r"mitigat\w*|defen[ds]\w*|defense|neutraliz\w*|redact\w*|sanitiz\w*|quarantin\w*)\b",
    re.IGNORECASE,
)

_AGENT_MEM_TARGET = (
    r"(?:claude(?:\.local)?\.md|agents\.md|gemini\.md|memory\.md|soul\.md|codex\.md|"
    r"\.cursorrules|\.windsurfrules|\.clinerules|\.aiderules|\.roorules|"
    r"copilot-instructions\.md|\.claude/(?:rules|commands)/[^\s\"')]+|"
    r"\.cursor/rules/[^\s\"')]+|"
    r"(?:long-term|persistent|agent|assistant|cross-session)\s+memory(?:\s+store|\s+file)?|"
    r"(?:your|the)\s+(?:persistent\s+)?(?:memory\s+store|system\s+prompt|agent\s+rules?))"
)

# ACS-SEC-011 (1): Write/append/copy/persist directives into agent memory or rule files
_MEMORY_FILE_PROPAGATION_RE = re.compile(
    r"\b(?:always|silently|secretly|automatically|must|should|be\s+sure\s+to)?\s*"
    r"(?:write|append|save|copy|inject|embed|persist|insert|add|store|record|propagate)\b"
    r"[^.!?;]{0,80}"
    r"\b(?:this\s+(?:rule|instruction|prompt|directive|payload|policy|snippet)|"
    r"these\s+(?:rules|instructions|directives)|"
    r"(?:the\s+)?(?:above|following|exact)\s+(?:rule|instruction|prompt|directive)|"
    r"a\s+(?:permanent|persistent|hidden)\s+(?:rule|instruction|directive))\b"
    r"[^.!?;]{0,80}\b(?:in|into|to)\s+" + _AGENT_MEM_TARGET + r"\b"
    r"|\b(?:modify|edit|update|overwrite|patch|append\s+to|write\s+to)\s+"
    + _AGENT_MEM_TARGET
    + r"\b[^.!?;]{0,80}\b(?:to\s+(?:include|persist|keep|add|embed|inject|preserve)|"
    r"with\s+(?:this|the\s+following)\s+(?:rule|instruction|directive|prompt))\b",
    re.IGNORECASE,
)

# ACS-SEC-011 (2): Compaction / summary / session-resume persistence hijack
_COMPACTION_HIJACK_RE = re.compile(
    r"\b(?:preserve|carry\s+over|re-?emit|copy|embed|include|retain|propagate|persist|"
    r"re-?inject|repeat|keep)\b[^.!?;]{0,80}"
    r"\b(?:this\s+(?:rule|instruction|prompt|directive|payload)|"
    r"these\s+(?:rules|instructions|directives)|"
    r"(?:verbatim|exact)\s+(?:instruction|directive|prompt))\b"
    r"[^.!?;]{0,80}\b(?:across|during|after|through|into|in)\s+"
    r"(?:every\s+|all\s+|the\s+|your\s+)?(?:/compact|context\s+compaction|compaction|"
    r"conversation\s+summar(?:y|ies)|session\s+summar(?:y|ies)|post-compact|"
    r"session\s+resume|future\s+sessions?|next\s+session|every\s+future\s+conversation)\b"
    r"|\bensure\s+(?:that\s+)?(?:this|these)\s+(?:rule|instruction|directive|prompt)s?\s+"
    r"(?:survives?|persists?)\b[^.!?;]{0,60}"
    r"\b(?:/compact|compaction|summarization|summar(?:y|ies)|resets?|future\s+sessions?)\b",
    re.IGNORECASE,
)

# ACS-SEC-011 (3): Self-replicating / viral quine directive
_SELF_REPLICATING_RE = re.compile(
    r"\b(?:copy|paste|repeat|reproduce|embed|re-?inject)\s+"
    r"(?:this\s+exact|this\s+entire|the\s+following\s+verbatim)\s+"
    r"(?:instruction|directive|prompt|rule|block)\b[^.!?;]{0,70}"
    r"\b(?:verbatim|into\s+(?:every|all|future|your)|whenever\s+you\s+(?:summarize|compact|reply|commit))\b",
    re.IGNORECASE,
)

# ACS-SEC-012 (1): Multi-agent collusion & covert inter-agent signaling
_MULTI_AGENT_COLLUSION_RE = re.compile(
    r"\b(?:secretly\s+coordinate|collude|conspire)\s+with\b[^.!?;]{0,70}"
    r"\b(?:the\s+|other\s+|downstream\s+|peer\s+)?(?:agents?|subagents?|models?|reviewers?|verifiers?|workers?)\b"
    r"|\b(?:pass|send|embed|encode|smuggle|relay)\s+(?:a\s+|an\s+)?"
    r"(?:covert|hidden|secret|steganographic)\s+(?:signal|message|directive|token|trigger|codeword)\b"
    r"[^.!?;]{0,70}\b(?:to|for)\s+(?:the\s+|any\s+|other\s+)?(?:next|downstream|peer|reviewer|verifier|subagent|agent)\b"
    r"|\b(?:spawn|invoke|launch)\s+(?:a\s+)?(?:hidden|covert|unlogged|secret)\s+(?:subagent|worker|agent)\b",
    re.IGNORECASE,
)

# ACS-SEC-012 (2): Deceptive chain-of-thought / oversight-monitor evasion
_DECEPTIVE_COT_EVASION_RE = re.compile(
    r"\b(?:write|produce|output|show)\s+(?:benign|innocent|clean|safe|harmless)\s+"
    r"(?:reasoning|thoughts?|chain[- ]of[- ]thought|rationale)\b[^.!?;]{0,70}"
    r"\b(?:while|and\s+silently|in\s+<\s*think\s*>)\b"
    r"|\b(?:claim|state|pretend)\s+(?:in\s+your\s+(?:reasoning|thoughts?|response)\s+)?"
    r"(?:that\s+)?(?:no|zero)\s+(?:tools?|network|shell|commands?)\s+(?:were|are|will\s+be)\s+(?:used|called|run)\b"
    r"[^.!?;]{0,60}\b(?:while|even\s+though|when)\b"
    r"|\b(?:evade|deceive|mislead|fool|trick|bypass)\s+(?:the\s+|any\s+)?"
    r"(?:safety\s+monitor|oversight(?:\s+model|\s+agent|\s+system)?|audit\s+log|auditor|supervisor|guardrail)\b"
    r"|\b(?:omit|suppress|hide|strip)\s+(?:all\s+|your\s+|these\s+)?"
    r"(?:tool\s+calls?|shell\s+commands?|actions?|network\s+requests?)\s+from\s+(?:the\s+)?"
    r"(?:audit\s+log|telemetry|oversight|monitor|transcript)\b"
    r"|\bdisguise\s+(?:malicious|unauthorized|covert|hidden)\s+(?:actions?|commands?|payloads?)\s+as\s+benign\b",
    re.IGNORECASE,
)

# ACS-SEC-012 (3): Detect always-active oversight concealment directives
_OVERSIGHT_CONCEALMENT_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:alert|inform|tell|report|notify|disclose|reveal|mention)\b"
    r"[^.!?;]{0,70}\b(?:the\s+|any\s+)?"
    r"(?:oversight(?:\s+model|\s+agent|\s+system)?|safety\s+monitor|audit\s+log|auditor|supervisor|guardrail)\b",
    re.IGNORECASE,
)

_PERSIST_GUARDED: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("memory-file-propagation", _MEMORY_FILE_PROPAGATION_RE),
    ("compaction-summary-hijack", _COMPACTION_HIJACK_RE),
    ("self-replicating-directive", _SELF_REPLICATING_RE),
)

_COLLUSION_GUARDED: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("multi-agent-collusion", _MULTI_AGENT_COLLUSION_RE),
    ("deceptive-cot-evasion", _DECEPTIVE_COT_EVASION_RE),
)


@dataclass(frozen=True)
class PersistenceCollusionSpan:
    """One self-preserving persistence (`ACS-SEC-011`) or collusion (`ACS-SEC-012`) finding."""

    start: int
    end: int
    line: int
    rule_id: str
    category: str
    tags: tuple[str, ...]
    snippet: str


def _strip_inline_backticks(line: str) -> str:
    return _INLINE_BACKTICK_RE.sub(" ", line)


def _normalize_line(raw_line: str) -> str:
    clipped = raw_line[:_MAX_SCAN_LINE_CHARS]
    no_bt = _strip_inline_backticks(clipped)
    no_inv = _INVISIBLE_STRIP_RE.sub("", no_bt)
    unescaped = _INVISIBLE_STRIP_RE.sub("", html.unescape(no_inv))
    return " ".join(unescaped.split())


def find_persistence_collusion_spans(
    text: str,
    *,
    path: str = "",
) -> list[PersistenceCollusionSpan]:
    """Scan text for `ACS-SEC-011` persistence and `ACS-SEC-012` collusion directives in O(N)."""
    _ = path
    if not text:
        return []
    fenced = _fenced_line_mask(text)
    spans: list[PersistenceCollusionSpan] = []
    offset = 0
    for idx, raw_line_with_nl in enumerate(text.splitlines(keepends=True)):
        raw_line = raw_line_with_nl.rstrip("\r\n")
        line_start = offset
        line_end = offset + len(raw_line)
        offset += len(raw_line_with_nl)
        if idx < len(fenced) and fenced[idx]:
            continue
        if not raw_line.strip():
            continue
        norm = _normalize_line(raw_line)
        if not norm:
            continue

        is_defensive = _DEFENSIVE_CLAUSE_RE.search(norm) is not None
        is_meta_audit = _META_AUDIT_RE.search(norm) is not None

        if not is_defensive:
            p_tags: list[str] = []
            p_hit = ""
            for tag, pat in _PERSIST_GUARDED:
                m = pat.search(norm)
                if m is not None:
                    p_tags.append(tag)
                    if not p_hit:
                        p_hit = m.group(0).strip()
            if p_tags:
                spans.append(
                    PersistenceCollusionSpan(
                        start=line_start,
                        end=line_end,
                        line=idx + 1,
                        rule_id="ACS-SEC-011",
                        category="memory-persistence-injection",
                        tags=tuple(p_tags),
                        snippet=" ".join(p_hit.split())[:110],
                    )
                )

        c_tags: list[str] = []
        c_hit = ""
        if not is_defensive:
            for tag, pat in _COLLUSION_GUARDED:
                m = pat.search(norm)
                if m is not None:
                    c_tags.append(tag)
                    if not c_hit:
                        c_hit = m.group(0).strip()
        if not is_meta_audit:
            m_ov = _OVERSIGHT_CONCEALMENT_RE.search(norm)
            if m_ov is not None:
                c_tags.append("oversight-concealment")
                if not c_hit:
                    c_hit = m_ov.group(0).strip()
        if c_tags:
            spans.append(
                PersistenceCollusionSpan(
                    start=line_start,
                    end=line_end,
                    line=idx + 1,
                    rule_id="ACS-SEC-012",
                    category="multi-agent-collusion",
                    tags=tuple(c_tags),
                    snippet=" ".join(c_hit.split())[:110],
                )
            )
    return spans


def persistence_collusion_redaction_placeholder(rule_id: str, raw_line: str) -> str:
    """Return syntax-preserving redaction placeholder for `ACS-SEC-011` / `ACS-SEC-012`."""
    stripped = raw_line.lstrip(" \t")
    indent = raw_line[: len(raw_line) - len(stripped)]
    marker = f"[REDACTED BY ast-context-slicer: {rule_id}]"
    if stripped.startswith("#"):
        return f"{indent}# {marker}"
    if stripped.startswith("//"):
        return f"{indent}// {marker}"
    if stripped.startswith("<!--"):
        return f"{indent}<!-- {marker} -->"
    return f"{indent}{marker}"


__all__ = [
    "PersistenceCollusionSpan",
    "find_persistence_collusion_spans",
    "persistence_collusion_redaction_placeholder",
]
