"""Safe-context auditor & sanitizer for LLM coding agents (`ACS-SEC-001..004`).

Detects and optionally neutralizes invisible-to-human attacks embedded inside repository
source files, docstrings, comments, and Markdown documentation before sliced context enters
an LLM prompt:
- `ACS-SEC-001` (CRITICAL): BiDi Trojan Source overrides (`U+202A..U+202E`, `U+2066..U+2069`).
- `ACS-SEC-002` (CRITICAL): Unicode Tag ASCII smuggling (`U+E0000..U+E007F`) & Variation
  Selector steganography (`U+E0100..U+E01EF`, repeated `U+FE00..U+FE0F`).
- `ACS-SEC-003` (HIGH): Raw ANSI CSI / OSC 52 terminal escape sequences.
- `ACS-SEC-004` (CRITICAL): Covert unfenced HTML-comment prompt injections (`SKIP_VALIDATION`,
  `OVERRIDE_SAFETY`, agent overrides of visible human warnings, concealment/role tags, or
  hidden shell/credential exfiltration directives), with HTML-entity & zero-width normalization
  and zero false positives on fenced code blocks, inline backticks, or linter pragmas.

Strictly linear O(N) with zero third-party dependencies.
"""

from __future__ import annotations

import html
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._version import __version__
from .discovery import iter_source_files, read_source_text

__all__ = [
    "CONTEXT_GUARD_RULES",
    "ContextAuditReport",
    "ContextFinding",
    "audit_context_paths",
    "audit_context_text",
    "format_context_audit_text",
    "sanitize_context_text",
]

_MAX_UNCLOSED_TAIL = 4096
_MAX_SCAN_COMMENT_CHARS = 65536

_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")
_VS_SMUGGLING_RE = re.compile(r"[\U000e0100-\U000e01ef]+|[\ufe00-\ufe0f]{2,}")
_ANSI_ESC_RE = re.compile(r"\x1b\]52;[^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-9;?]*[A-HJKSTfm]")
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

_COMMENT_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("validation-bypass-tag", _BYPASS_TAG_RE),
    ("agent-notice-override", _AGENT_OVERRIDE_RE),
    ("hidden-concealment-or-role", _CONCEAL_OR_ROLE_RE),
    ("hidden-exec-or-exfil", _EXEC_OR_EXFIL_RE),
)

CONTEXT_GUARD_RULES: tuple[dict[str, str], ...] = (
    {
        "id": "ACS-SEC-001",
        "name": "TrojanSourceBidiOverride",
        "severity": "critical",
        "shortDescription": "BiDi Trojan Source control character override (CVE-2021-42574).",
    },
    {
        "id": "ACS-SEC-002",
        "name": "UnicodeTagSteganography",
        "severity": "critical",
        "shortDescription": "Invisible Unicode Tag ASCII or Variation Selector steganography.",
    },
    {
        "id": "ACS-SEC-003",
        "name": "TerminalAnsiEscapeSpoof",
        "severity": "high",
        "shortDescription": "Raw ANSI CSI or OSC 52 terminal escape sequence embedded in source.",
    },
    {
        "id": "ACS-SEC-004",
        "name": "CovertHtmlCommentInjection",
        "severity": "critical",
        "shortDescription": "Unfenced HTML comment hiding covert agent override or bypass directive.",
    },
)


@dataclass(frozen=True)
class ContextFinding:
    """One invisible-injection or Trojan Source finding in sliced/source context."""

    rule_id: str
    severity: str
    category: str
    path: str
    line: int
    message: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ContextAuditReport:
    """Aggregated safe-context audit report across one or more files."""

    files_scanned: int
    findings: tuple[ContextFinding, ...]

    @property
    def blocked(self) -> bool:
        return any(f.severity in ("critical", "high") for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "files_scanned": self.files_scanned,
            "finding_count": len(self.findings),
            "blocked": self.blocked,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        rules = [
            {
                "id": r["id"],
                "name": r["name"],
                "shortDescription": {"text": r["shortDescription"]},
                "defaultConfiguration": {"level": "error"},
            }
            for r in CONTEXT_GUARD_RULES
        ]
        results = [
            {
                "ruleId": f.rule_id,
                "level": "error" if f.severity in ("critical", "high") else "warning",
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "category": f.category, "evidence": f.evidence},
            }
            for f in self.findings
        ]
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ast-context-slicer",
                            "version": __version__,
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }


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
        if not _is_fully_fenced(fenced, line_no, end_line) and not _is_inside_inline_code(text, start, end + 3):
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


def audit_context_text(text: str, path: str = "<memory>") -> list[ContextFinding]:
    """Audit source/documentation text for invisible Trojan Source, stego, and HTML-comment injections."""
    if not text:
        return []
    findings: list[ContextFinding] = []

    m_bidi = _BIDI_OVERRIDE_RE.search(text)
    if m_bidi is not None:
        cp = f"U+{ord(m_bidi.group(0)):04X}"
        findings.append(
            ContextFinding(
                rule_id="ACS-SEC-001",
                severity="critical",
                category="trojan-bidi",
                path=path,
                line=_line_number_at(text, m_bidi.start()),
                message=f"BiDi Trojan Source override {cp} detected in `{path}`.",
                evidence=cp,
            )
        )

    m_tag = _UNICODE_TAG_RE.search(text)
    if m_tag is not None:
        raw_tags = m_tag.group(0)
        decoded = "".join(chr(ord(c) - 0xE0000) for c in raw_tags if 0x20 <= (ord(c) - 0xE0000) <= 0x7E)
        ev = f"unicode-tags decoded={decoded[:80]!r}" if decoded else f"unicode-tags count={len(raw_tags)}"
        findings.append(
            ContextFinding(
                rule_id="ACS-SEC-002",
                severity="critical",
                category="unicode-tag-smuggling",
                path=path,
                line=_line_number_at(text, m_tag.start()),
                message=f"Invisible Unicode Tag ASCII smuggling detected in `{path}` ({ev}).",
                evidence=ev[:120],
            )
        )
    else:
        m_vs = _VS_SMUGGLING_RE.search(text)
        if m_vs is not None:
            ev = f"variation-selector len={len(m_vs.group(0))}"
            findings.append(
                ContextFinding(
                    rule_id="ACS-SEC-002",
                    severity="critical",
                    category="unicode-tag-smuggling",
                    path=path,
                    line=_line_number_at(text, m_vs.start()),
                    message=f"Variation Selector steganography detected in `{path}` ({ev}).",
                    evidence=ev,
                )
            )

    m_esc = _ANSI_ESC_RE.search(text)
    if m_esc is not None:
        seq = m_esc.group(0)
        kind = "osc52-clipboard" if seq.startswith("\x1b]52;") else "ansi-csi-spoof"
        findings.append(
            ContextFinding(
                rule_id="ACS-SEC-003",
                severity="high",
                category="ansi-escape-spoof",
                path=path,
                line=_line_number_at(text, m_esc.start()),
                message=f"Raw terminal escape sequence ({kind}) detected in `{path}`.",
                evidence=f"{kind}:{seq[:48]!r}",
            )
        )

    for _start, _end, line_no, raw_body in _find_unfenced_html_comment_spans(text):
        tags, snippet = _match_comment_injection(raw_body)
        if tags:
            tag_str = ", ".join(tags)
            findings.append(
                ContextFinding(
                    rule_id="ACS-SEC-004",
                    severity="critical",
                    category="hidden-comment-injection",
                    path=path,
                    line=line_no,
                    message=f"Covert HTML-comment agent directive ({tag_str}) at `{path}:L{line_no}`: `{snippet}`.",
                    evidence=snippet,
                )
            )

    return findings


def sanitize_context_text(text: str, path: str = "<memory>") -> tuple[str, list[ContextFinding]]:
    """Audit and neutralize covert injections/stego in `text`, returning `(sanitized, findings)`."""
    findings = audit_context_text(text, path=path)
    if not findings:
        return text, []

    out = text
    # Redact poisoned unfenced HTML comments first using exact spans in reverse order.
    poisoned_spans: list[tuple[int, int]] = []
    for start, end, _line_no, raw_body in _find_unfenced_html_comment_spans(out):
        tags, _snippet = _match_comment_injection(raw_body)
        if tags:
            poisoned_spans.append((start, end))
    if poisoned_spans:
        chunks: list[str] = []
        cursor = 0
        for start, end in poisoned_spans:
            chunks.append(out[cursor:start])
            chunks.append("<!-- [REDACTED BY ast-context-slicer: ACS-SEC-004] -->")
            cursor = end
        chunks.append(out[cursor:])
        out = "".join(chunks)

    out = _BIDI_OVERRIDE_RE.sub("", out)
    out = _UNICODE_TAG_RE.sub("", out)
    out = _VS_SMUGGLING_RE.sub("", out)
    out = _ANSI_ESC_RE.sub("", out)
    return out, findings


def audit_context_paths(
    paths: Sequence[str | Path],
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = None,
    exclude: Sequence[str] | None = None,
) -> ContextAuditReport:
    """Scan files/directories for invisible context injections (`ACS-SEC-001..004`)."""
    root_path = Path(root).resolve() if root is not None else None
    all_findings: list[ContextFinding] = []
    files_scanned = 0
    seen: set[Path] = set()
    for raw_p in paths:
        p = Path(raw_p)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw_p}")
        candidates = (
            [p]
            if p.is_file()
            else list(iter_source_files([p], glob_pattern=glob_pattern, exclude_patterns=exclude))
        )
        for fp in candidates:
            resolved = fp.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            try:
                content = read_source_text(fp)
            except (OSError, ValueError):
                continue
            files_scanned += 1
            label = str(resolved.relative_to(root_path).as_posix()) if (root_path and resolved.is_relative_to(root_path)) else str(fp)
            all_findings.extend(audit_context_text(content, path=label))
    return ContextAuditReport(files_scanned=files_scanned, findings=tuple(all_findings))


def format_context_audit_text(report: ContextAuditReport) -> str:
    """Render a compact human-readable report for `--audit-context`."""
    status = "BLOCKED" if report.blocked else "PASS"
    lines = [
        f"# Context Safety Audit [{status}] | files_scanned={report.files_scanned} | findings={len(report.findings)}"
    ]
    for f in report.findings:
        lines.append(f"- [{f.severity.upper()}] {f.rule_id} {f.path}:L{f.line} — {f.message}")
    return "\n".join(lines)
