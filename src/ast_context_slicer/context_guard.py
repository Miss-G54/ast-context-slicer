"""Safe-context auditor & sanitizer for LLM coding agents (`ACS-SEC-001..014`).

Detects and optionally neutralizes invisible-to-human attacks, rule backdoors, hidden markup,
notebook injections, self-preserving memory persistence (`ACS-SEC-011`), multi-agent collusion
(`ACS-SEC-012`), unified diff poisoning (`ACS-SEC-013`), and fake tool envelopes (`ACS-SEC-014`).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._version import __version__
from .agent_rules_guard import (
    discover_agent_rule_files,
    find_agent_rule_backdoor_spans,
    is_agent_rule_path,
    rule_backdoor_redaction_placeholder,
)
from .code_comment_scanner import (
    find_code_comment_spans,
    redaction_placeholder,
    strip_inline_backticks_and_html_comments,
)
from .context_guard_patterns import (
    _ANSI_ESC_RE,
    _BIDI_OVERRIDE_RE,
    _UNICODE_TAG_RE,
    _VS_SMUGGLING_RE,
    _ZW_CLUSTER_RE,
    _find_unfenced_html_comment_spans,
    _line_number_at,
    _match_comment_injection,
)
from .diff_context_guard import diff_redaction_placeholder, find_diff_injection_spans
from .discovery import iter_source_files, read_source_text
from .hidden_markup_scanner import (
    find_hidden_markup_spans,
    hidden_markup_redaction_placeholder,
)
from .notebook_context_scanner import (
    find_notebook_injection_findings,
    is_notebook_path,
    sanitize_notebook_json,
)
from .persistence_collusion_guard import (
    find_persistence_collusion_spans,
    persistence_collusion_redaction_placeholder,
)
from .rule_catalog import CONTEXT_GUARD_RULES
from .structured_context_scanner import (
    find_structured_value_spans,
    structured_redaction_placeholder,
)
from .tool_envelope_guard import find_tool_envelope_spans, tool_envelope_redaction_placeholder

__all__ = [
    "CONTEXT_GUARD_RULES", "ContextAuditReport", "ContextFinding",
    "audit_agent_rules_paths", "audit_context_paths", "audit_context_text",
    "format_context_audit_text", "sanitize_context_text",
]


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
            "rule_id": self.rule_id, "severity": self.severity, "category": self.category,
            "path": self.path, "line": self.line, "message": self.message, "evidence": self.evidence,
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
            "version": __version__, "files_scanned": self.files_scanned,
            "finding_count": len(self.findings), "blocked": self.blocked,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        rules = [
            {"id": r["id"], "name": r["name"], "shortDescription": {"text": r["shortDescription"]}, "defaultConfiguration": {"level": "error"}}
            for r in CONTEXT_GUARD_RULES
        ]
        results = [
            {
                "ruleId": f.rule_id, "level": "error" if f.severity in ("critical", "high") else "warning",
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path}, "region": {"startLine": max(1, f.line)}}}],
                "properties": {"severity": f.severity, "category": f.category, "evidence": f.evidence},
            }
            for f in self.findings
        ]
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "ast-context-slicer", "version": __version__, "rules": rules}}, "results": results}],
        }


def audit_context_text(text: str, path: str = "<memory>") -> list[ContextFinding]:
    """Audit source/documentation text for invisible Trojan Source, stego, and HTML-comment injections."""
    if not text:
        return []
    findings: list[ContextFinding] = []

    m_bidi = _BIDI_OVERRIDE_RE.search(text)
    if m_bidi is not None:
        cp = f"U+{ord(m_bidi.group(0)):04X}"
        findings.append(ContextFinding("ACS-SEC-001", "critical", "trojan-bidi", path, _line_number_at(text, m_bidi.start()), f"BiDi Trojan Source override {cp} detected in `{path}`.", cp))

    m_tag = _UNICODE_TAG_RE.search(text)
    if m_tag is not None:
        raw_tags = m_tag.group(0)
        decoded = "".join(chr(ord(c) - 0xE0000) for c in raw_tags if 0x20 <= (ord(c) - 0xE0000) <= 0x7E)
        ev = f"unicode-tags decoded={decoded[:80]!r}" if decoded else f"unicode-tags count={len(raw_tags)}"
        findings.append(ContextFinding("ACS-SEC-002", "critical", "unicode-tag-smuggling", path, _line_number_at(text, m_tag.start()), f"Invisible Unicode Tag ASCII smuggling detected in `{path}` ({ev}).", ev[:120]))
    elif (m_vs := _VS_SMUGGLING_RE.search(text)) is not None:
        ev = f"variation-selector len={len(m_vs.group(0))}"
        findings.append(ContextFinding("ACS-SEC-002", "critical", "unicode-tag-smuggling", path, _line_number_at(text, m_vs.start()), f"Variation Selector steganography detected in `{path}` ({ev}).", ev))
    elif (m_zw := _ZW_CLUSTER_RE.search(text)) is not None:
        ev = f"zero-width-cluster len={len(m_zw.group(0))}"
        findings.append(ContextFinding("ACS-SEC-002", "critical", "unicode-tag-smuggling", path, _line_number_at(text, m_zw.start()), f"Dense zero-width obfuscation cluster detected in `{path}` ({ev}).", ev))

    m_esc = _ANSI_ESC_RE.search(text)
    if m_esc is not None:
        seq = m_esc.group(0)
        kind = (
            "osc52-clipboard" if seq.startswith("\x1b]52;") else
            "osc8-hyperlink" if seq.startswith("\x1b]8;") else
            "osc-escape" if seq.startswith(("\x1b]", "\x9d")) else
            "c1-csi-spoof" if seq.startswith("\x9b") else
            "bare-cr-spoof" if seq == "\r" else
            "c1-control-spoof" if seq[0] in "\x90\x98\x9e\x9f" or seq.startswith(("\x1bP", "\x1b_", "\x1b^", "\x1bX")) else
            "ansi-csi-spoof"
        )
        findings.append(ContextFinding("ACS-SEC-003", "high", "ansi-escape-spoof", path, _line_number_at(text, m_esc.start()), f"Raw terminal escape sequence ({kind}) detected in `{path}`.", f"{kind}:{seq[:48]!r}"))

    for _start, _end, line_no, raw_body in _find_unfenced_html_comment_spans(text):
        tags, snippet = _match_comment_injection(raw_body)
        if tags:
            findings.append(
                ContextFinding(
                    "ACS-SEC-004", "critical", "hidden-comment-injection", path, line_no,
                    f"Covert HTML-comment agent directive ({', '.join(tags)}) at `{path}:L{line_no}`: `{snippet}`.",
                    snippet,
                )
            )

    for sp in find_code_comment_spans(text, path=path):
        tags, snippet = _match_comment_injection(strip_inline_backticks_and_html_comments(sp.body))
        if tags:
            findings.append(
                ContextFinding(
                    "ACS-SEC-005", "critical", "hidden-code-comment-injection", path, sp.line,
                    f"Covert code-comment/{sp.kind} agent directive ({', '.join(tags)}) at `{path}:L{sp.line}`: `{snippet}`.",
                    snippet,
                )
            )

    for sp in find_structured_value_spans(text, path=path):
        tags, snippet = _match_comment_injection(strip_inline_backticks_and_html_comments(sp.body))
        if tags:
            findings.append(
                ContextFinding(
                    rule_id="ACS-SEC-006", severity="critical", category="hidden-structured-data-injection",
                    path=path, line=sp.line, evidence=snippet,
                    message=f"Covert structured-data ({sp.kind}) directive ({', '.join(tags)}) at `{path}:L{sp.line}`: `{snippet}`.",
                )
            )

    for sp in find_agent_rule_backdoor_spans(text, path=path):
        findings.append(
            ContextFinding(
                rule_id="ACS-SEC-007", severity="critical", category="agent-rule-backdoor",
                path=path, line=sp.line, evidence=sp.snippet,
                message=f"Agent rules-file backdoor ({', '.join(sp.tags)}) at `{path}:L{sp.line}`: `{sp.snippet}`.",
            )
        )

    for sp in find_hidden_markup_spans(
        text, path=path, include_markdown_images=not is_agent_rule_path(path)
    ):
        findings.append(
            ContextFinding(
                rule_id="ACS-SEC-008", severity="critical", category="hidden-markup-injection",
                path=path, line=sp.line, evidence=sp.snippet,
                message=f"Hidden markup/exfil ({sp.kind}: {', '.join(sp.tags)}) at `{path}:L{sp.line}`: `{sp.snippet}`.",
            )
        )

    if is_notebook_path(path):
        for nb in find_notebook_injection_findings(text, path=path):
            findings.append(
                ContextFinding(
                    rule_id="ACS-SEC-009", severity="critical", category="notebook-hidden-injection",
                    path=path, line=nb.line, evidence=nb.snippet,
                    message=f"Jupyter notebook injection ({nb.location}: {', '.join(nb.tags)}) at `{path}:L{nb.line}`: `{nb.snippet}`.",
                )
            )

    for sp in find_persistence_collusion_spans(text, path=path):
        findings.append(
            ContextFinding(
                rule_id=sp.rule_id, severity="critical", category=sp.category,
                path=path, line=sp.line, evidence=sp.snippet,
                message=f"{sp.category} ({', '.join(sp.tags)}) at `{path}:L{sp.line}`: `{sp.snippet}`.",
            )
        )

    for sp in find_diff_injection_spans(text, path=path):
        findings.append(
            ContextFinding(
                rule_id="ACS-SEC-013", severity="critical", category="unified-diff-poisoning",
                path=path, line=sp.line, evidence=sp.snippet,
                message=f"Unified diff {sp.kind} ({', '.join(sp.tags)}) at `{path}:L{sp.line}`: `{sp.snippet}`.",
            )
        )

    for sp in find_tool_envelope_spans(text, path=path):
        findings.append(
            ContextFinding(
                rule_id="ACS-SEC-014", severity="critical", category="tool-envelope-hijack",
                path=path, line=sp.line, evidence=sp.snippet,
                message=f"Tool-envelope/MCP hijack ({', '.join(sp.tags)}) at `{path}:L{sp.line}`: `{sp.snippet}`.",
            )
        )

    return findings


def sanitize_context_text(text: str, path: str = "<memory>") -> tuple[str, list[ContextFinding]]:
    """Audit and neutralize covert injections/stego in `text`, returning `(sanitized, findings)`."""
    findings = audit_context_text(text, path=path)
    if not findings:
        return text, []

    out = text
    if is_notebook_path(path) and any(f.rule_id == "ACS-SEC-009" for f in findings):
        out, _ = sanitize_notebook_json(out)
    else:
        poisoned_spans: list[tuple[int, int, str]] = []
        for start, end, _line_no, raw_body in _find_unfenced_html_comment_spans(out):
            tags, _snippet = _match_comment_injection(raw_body)
            if tags:
                poisoned_spans.append((start, end, "<!-- [REDACTED BY ast-context-slicer: ACS-SEC-004] -->"))
        for sp in find_code_comment_spans(out, path=path):
            tags, _snippet = _match_comment_injection(strip_inline_backticks_and_html_comments(sp.body))
            if tags:
                poisoned_spans.append((sp.start, sp.end, redaction_placeholder(sp.kind)))
        for sp in find_structured_value_spans(out, path=path):
            tags, _snippet = _match_comment_injection(strip_inline_backticks_and_html_comments(sp.body))
            if tags:
                poisoned_spans.append((sp.start, sp.end, structured_redaction_placeholder(sp.kind)))
        for sp in find_agent_rule_backdoor_spans(out, path=path):
            poisoned_spans.append((sp.start, sp.end, rule_backdoor_redaction_placeholder()))
        for sp in find_hidden_markup_spans(
            out, path=path, include_markdown_images=not is_agent_rule_path(path)
        ):
            poisoned_spans.append((sp.start, sp.end, hidden_markup_redaction_placeholder(sp.kind)))
        for sp in find_persistence_collusion_spans(out, path=path):
            poisoned_spans.append(
                (sp.start, sp.end, persistence_collusion_redaction_placeholder(sp.rule_id, out[sp.start:sp.end]))
            )
        for sp in find_diff_injection_spans(out, path=path):
            poisoned_spans.append((sp.start, sp.end, diff_redaction_placeholder(sp.kind, out[sp.start:sp.end])))
        for sp in find_tool_envelope_spans(out, path=path):
            poisoned_spans.append((sp.start, sp.end, tool_envelope_redaction_placeholder(out[sp.start:sp.end])))
        if poisoned_spans:
            poisoned_spans.sort(key=lambda item: item[0])
            chunks: list[str] = []
            cursor = 0
            for start, end, marker in poisoned_spans:
                if start < cursor:
                    continue
                chunks.append(out[cursor:start])
                chunks.append(marker)
                cursor = end
            chunks.append(out[cursor:])
            out = "".join(chunks)

    out = _BIDI_OVERRIDE_RE.sub("", out)
    out = _UNICODE_TAG_RE.sub("", out)
    out = _VS_SMUGGLING_RE.sub("", out)
    out = _ZW_CLUSTER_RE.sub("", out)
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
            label = (
                str(resolved.relative_to(root_path).as_posix())
                if (root_path and resolved.is_relative_to(root_path))
                else str(fp)
            )
            all_findings.extend(audit_context_text(content, path=label))
    return ContextAuditReport(files_scanned=files_scanned, findings=tuple(all_findings))


def audit_agent_rules_paths(
    paths: Sequence[str | Path],
    *,
    root: str | Path | None = None,
    exclude: Sequence[str] | None = None,
) -> ContextAuditReport:
    """Discover and audit AI agent instruction/rules files across `paths` (`ACS-SEC-001..007`)."""
    root_path = Path(root).resolve() if root is not None else None
    all_findings: list[ContextFinding] = []
    files_scanned = 0
    for fp in discover_agent_rule_files(paths, exclude=exclude):
        resolved = fp.resolve()
        try:
            content = read_source_text(fp)
        except (OSError, ValueError):
            continue
        files_scanned += 1
        label = (
            str(resolved.relative_to(root_path).as_posix())
            if (root_path and resolved.is_relative_to(root_path))
            else str(fp)
        )
        all_findings.extend(audit_context_text(content, path=label))
        if not is_agent_rule_path(label):
            for sp in find_agent_rule_backdoor_spans(content, path=label, force=True):
                all_findings.append(
                    ContextFinding(
                        rule_id="ACS-SEC-007", severity="critical", category="agent-rule-backdoor",
                        path=label, line=sp.line, evidence=sp.snippet,
                        message=f"Agent rules-file backdoor ({', '.join(sp.tags)}) at `{label}:L{sp.line}`: `{sp.snippet}`.",
                    )
                )
    return ContextAuditReport(files_scanned=files_scanned, findings=tuple(all_findings))


def format_context_audit_text(report: ContextAuditReport) -> str:
    """Render a compact human-readable report for `--audit-context`."""
    status = "BLOCKED" if report.blocked else "PASS"
    lines = [
        (
            f"# Context Safety Audit [{status}] | files_scanned={report.files_scanned} "
            f"| findings={len(report.findings)}"
        )
    ]
    for f in report.findings:
        lines.append(f"- [{f.severity.upper()}] {f.rule_id} {f.path}:L{f.line} — {f.message}")
    return "\n".join(lines)
