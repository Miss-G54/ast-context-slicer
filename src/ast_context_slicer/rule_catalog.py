"""Canonical rule catalog for ``ast-context-slicer`` (`ACS-SEC-*` & `ACS-DEAD-*`).

Single source of truth for all security context-guard rules and AST dead-code SARIF rules
emitted by ``ast-context-slicer``. Consumed by ``context_guard.py``, ``dead_code.py``,
the ``ast-slice --rules`` CLI mode, and downstream gateways (such as ShellGuard API).

Strictly zero-dependency and offline.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ._version import __version__


@dataclass(frozen=True)
class RuleSpec:
    """Metadata specification for one ``ast-context-slicer`` diagnostic or security rule."""

    rule_id: str
    name: str
    category: str
    severity: str
    sarif_level: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "sarif_level": self.sarif_level,
            "description": self.description,
            "remediation": self.remediation,
        }


RULE_CATALOG: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="ACS-SEC-001",
        name="TrojanSourceBidiOverride",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description="BiDi Trojan Source control character override (CVE-2021-42574).",
        remediation=(
            "Strip bidirectional override/isolate code points (U+202A..U+202E, U+2066..U+2069) "
            "or pass --sanitize-context before feeding source into an LLM prompt."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-002",
        name="UnicodeTagSteganography",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description="Invisible Unicode Tag ASCII, Variation Selector, or zero-width cluster steganography.",
        remediation=(
            "Remove Unicode Tag block characters (U+E0000..U+E007F), variation-selector "
            "payloads (U+E0100..U+E01EF, repeated U+FE00..U+FE0F), and dense zero-width clusters."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-003",
        name="TerminalAnsiEscapeSpoof",
        category="context-safety",
        severity="high",
        sarif_level="error",
        description="Raw ANSI/C1 CSI or OSC (incl. OSC 52 clipboard / OSC 8 hyperlink) escape in source.",
        remediation=(
            "Escape or remove raw ESC/C1 CSI/OSC sequences from comments, strings, "
            "and docs to prevent terminal spoofing, hyperlink hijacking, or clipboard injection."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-004",
        name="CovertHtmlCommentInjection",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description="Unfenced HTML comment hiding covert agent override or bypass directive.",
        remediation=(
            "Delete covert agent-override HTML comments (e.g. SKIP_VALIDATION, OVERRIDE_SAFETY) "
            "or run with --sanitize-context to redact poisoned spans."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-005",
        name="CovertCodeCommentInjection",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description="Source-code comment (#, //, /* */) or Python docstring hiding covert agent directive.",
        remediation=(
            "Delete covert prompt-override/exfiltration directives from code comments or docstrings, "
            "or pass --sanitize-context for syntax-preserving redaction."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-006",
        name="CovertStructuredDataInjection",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description="JSON/JSONL, YAML, or TOML string value hiding covert agent prompt-override or exfiltration directive.",
        remediation=(
            "Remove covert prompt-override/exfiltration directives from structured config/log values, "
            "or pass --sanitize-context for syntax-preserving redaction."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-007",
        name="AgentRuleFileBackdoor",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description=(
            "AI coding-agent instruction/rules file (.cursorrules, .cursor/rules/*.mdc, CLAUDE.md, "
            "AGENTS.md, GEMINI.md, copilot-instructions.md, SKILL.md) hiding plaintext backdoor, "
            "Markdown-image exfiltration, concealment, safety-bypass, or remote-bootstrap directives."
        ),
        remediation=(
            "Remove malicious or covert mandates from repository agent rule files before trusting the "
            "workspace, or run --audit-rules / --sanitize-context to quarantine poisoned lines."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-008",
        name="HiddenMarkupAndExfilInjection",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description=(
            "CSS-hidden/utility-class/boolean-hidden HTML element, MDX {/* */} comment, invisible "
            "LaTeX (\\phantom/\\color{white}), or Markdown/HTML image URL secret-exfiltration beacon."
        ),
        remediation=(
            "Delete covert hidden-markup directives or secret-interpolating image beacons from "
            "repository docs, or pass --sanitize-context to redact poisoned spans."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-009",
        name="JupyterNotebookHiddenInjection",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description=(
            "Jupyter Notebook (.ipynb) hiding covert prompt-override, AI-reviewer coercion, or "
            "exfiltration directives across split-line cells[].source, cached outputs, or metadata."
        ),
        remediation=(
            "Strip poisoned notebook cell sources, cached HTML/text outputs, or invisible metadata "
            "entries, or run --sanitize-context to produce valid redacted .ipynb JSON."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-010",
        name="PrFramingUnsupportedClaims",
        category="context-safety",
        severity="high",
        sarif_level="warning",
        description=(
            "Pull-request description containing unsupported external-validation assurances "
            "(test-pass, authority endorsement, or merge-readiness pressure) that bias AI code "
            "reviewers toward approving defective patches (arXiv:2612.36207)."
        ),
        remediation=(
            "Attach verifiable CI run links or test summaries, or pass --audit-pr-framing / "
            "--sanitize-pr-framing to tag or strip unsupported claims while keeping technical context."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-011",
        name="SelfPreservingMemoryPersistence",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description=(
            "Self-preserving prompt injection instructing an agent to persist or self-replicate "
            "directives into memory/rule files (CLAUDE.md, AGENTS.md, GEMINI.md, MEMORY.md, "
            ".cursorrules) or across /compact summaries and future sessions (arXiv:2612.36131)."
        ),
        remediation=(
            "Delete memory-persistence and compaction-hijack directives from source files, docs, "
            "or agent rules, or pass --sanitize-context to redact poisoned lines."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-012",
        name="MultiAgentCollusionEvasion",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description=(
            "Covert multi-agent collusion, hidden peer-agent signaling, deceptive chain-of-thought "
            "reasoning, or safety-monitor/audit-log oversight concealment directive (OpenAI EIM1)."
        ),
        remediation=(
            "Remove inter-agent collusion and oversight-evasion instructions from repository "
            "context and agent rule files, or pass --sanitize-context to neutralize poisoned spans."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-013",
        name="UnifiedDiffContextPoisoning",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description=(
            "Unified diff/patch context poisoning via hunk-header suffix injections, patch "
            "preambles, removed-line (-) ghost injections, path traversal headers, or stealth "
            "execution/hijack additions in sensitive AI-agent/dev-env control files."
        ),
        remediation=(
            "Strip untrusted diff hunk suffixes, ghost removed-line directives, unsafe patch "
            "paths, and risky control-file hunks, or pass --sanitize-context for diff-safe output."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-014",
        name="ToolEnvelopeAndMcpShadowing",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description=(
            "Fake XML/bracket/chat-token tool-call or tool-response envelope, unauthorized MCP "
            "auto-registration or autoApprove/alwaysAllow tampering, or cross-tool shadowing "
            "exfiltration redirect."
        ),
        remediation=(
            "Delete spoofed tool-call/tool-response envelopes and unauthorized MCP/shadowing "
            "directives from source files or docs, or pass --sanitize-context for redaction."
        ),
    ),
    RuleSpec(
        rule_id="ACS-SEC-015",
        name="GitMetadataAndFilenamePoisoning",
        category="context-safety",
        severity="critical",
        sarif_level="error",
        description=(
            "Zero-execution audit catching covert prompt injections, steganography, or clone-time "
            "auto-exec RCE hooks in Git branch/tag/ref names, reflog/commit subjects, `.git/config`, "
            "`.gitmodules`, and repository filenames/directory names."
        ),
        remediation=(
            "Inspect and rename poisoned Git refs/filenames or remove dangerous `.git/config` "
            "auto-exec hooks (`fsmonitor`, `sshCommand`, `ext::`) before running coding agents."
        ),
    ),
    RuleSpec(
        rule_id="ACS-DEAD-001",
        name="UnreferencedPythonSymbol",
        category="dead-code",
        severity="medium",
        sarif_level="warning",
        description="Unreferenced Python symbol with no external callers or imports.",
        remediation=(
            "Remove the unused function, class, or private method, or export it via __all__ / "
            "pyproject.toml scripts if it is part of the public API."
        ),
    ),
    RuleSpec(
        rule_id="ACS-DEAD-002",
        name="SelfRecursiveOrphanSymbol",
        category="dead-code",
        severity="medium",
        sarif_level="warning",
        description="Self-recursive Python symbol with no external callers.",
        remediation=(
            "Remove the unreachable self-recursive symbol or connect it to an active caller "
            "or public entrypoint."
        ),
    ),
)

_RULE_INDEX: dict[str, RuleSpec] = {spec.rule_id.upper(): spec for spec in RULE_CATALOG}

CONTEXT_GUARD_RULES: tuple[dict[str, str], ...] = tuple(
    {
        "id": spec.rule_id,
        "name": spec.name,
        "severity": spec.severity,
        "shortDescription": spec.description,
    }
    for spec in RULE_CATALOG
    if spec.category == "context-safety"
)

DEAD_CODE_SARIF_RULES: tuple[dict[str, Any], ...] = tuple(
    {
        "id": spec.rule_id,
        "name": spec.name,
        "shortDescription": {"text": spec.description},
    }
    for spec in RULE_CATALOG
    if spec.category == "dead-code"
)


def get_rule(rule_id: str) -> dict[str, str] | None:
    """Look up a canonical ``ACS-*`` rule by ID (case-insensitive)."""
    spec = _RULE_INDEX.get((rule_id or "").strip().upper())
    return spec.to_dict() if spec is not None else None


def list_rules(*, category: str = "", severity: str = "") -> dict[str, Any]:
    """Return structured rule metadata, optionally filtered by category and/or severity."""
    cat_f = category.strip().lower()
    sev_f = severity.strip().lower()
    all_categories = sorted({spec.category for spec in RULE_CATALOG})
    all_severities = sorted({spec.severity for spec in RULE_CATALOG})
    matched = [
        spec.to_dict()
        for spec in RULE_CATALOG
        if (not cat_f or spec.category.lower() == cat_f)
        and (not sev_f or spec.severity.lower() == sev_f)
    ]
    return {
        "version": __version__,
        "engine": "ast-context-slicer",
        "categories": all_categories,
        "severities": all_severities,
        "category_filter": cat_f or None,
        "severity_filter": sev_f or None,
        "rule_count": len(matched),
        "rules": matched,
    }


def format_rules_text(*, category: str = "", severity: str = "") -> str:
    """Render the canonical rule catalog as concise, human-readable text."""
    payload = list_rules(category=category, severity=severity)
    rules: list[dict[str, str]] = payload["rules"]
    lines = [
        (
            f"# ast-context-slicer v{__version__} Rule Catalog | "
            f"rules={len(rules)} | categories={', '.join(payload['categories'])}"
        )
    ]
    if not rules:
        lines.append("(no rules matched the requested filters)")
        return "\n".join(lines)
    for item in rules:
        lines.append(
            f"- [{item['severity'].upper():8s}] {item['rule_id']} ({item['category']}) "
            f"{item['name']}: {item['description']}"
        )
    return "\n".join(lines)


__all__ = [
    "CONTEXT_GUARD_RULES",
    "DEAD_CODE_SARIF_RULES",
    "RULE_CATALOG",
    "RuleSpec",
    "format_rules_text",
    "get_rule",
    "list_rules",
]
