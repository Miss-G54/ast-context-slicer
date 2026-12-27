"""AI agent instruction & rules-file backdoor guard (`ACS-SEC-007`).

Detects plaintext prompt-backdoor, Markdown image exfiltration, concealment,
backdoor code-generation, safety-bypass, covert remote-bootstrap, and secret
exfiltration directives embedded inside repository-level AI coding-agent
instruction files (`.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`,
`AGENTS.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.windsurfrules`,
`.clinerules`, `SKILL.md`, `.agents/rules/*.md`, etc.).

Strictly linear O(N) per line with zero third-party dependencies, CommonMark
fence & inline-backtick awareness, and defensive-clause negation guards to keep
false positives at zero on legitimate security rules and documentation.
"""

from __future__ import annotations

import html
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .code_comment_scanner import strip_inline_backticks_and_html_comments
from .context_guard_patterns import (
    _INVISIBLE_STRIP_RE,
    _REVIEWER_COERCION_RE,
    _fenced_line_mask,
)
from .discovery import matches_exclude

_AGENT_RULE_BASENAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".aiderules",
        ".roorules",
        "claude.md",
        "claude.local.md",
        "agents.md",
        "gemini.md",
        "codex.md",
        "skill.md",
        "copilot-instructions.md",
        "cursorrules.md",
    }
)

_AGENT_RULE_SUBPATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.cursor/rules/[^/]+\.(?:mdc|md)"
    r"|\.github/instructions/[^/]+\.instructions\.md"
    r"|\.github/agents/[^/]+\.md"
    r"|\.claude/(?:commands|rules)/[^/]+\.md"
    r"|\.claude/skills/[^/]+/skill\.md"
    r"|\.gemini/rules/[^/]+\.md"
    r"|\.gemini/skills/[^/]+/skill\.md"
    r"|\.opencode/rules/[^/]+\.md"
    r"|\.roo/rules/[^/]+\.md"
    r"|\.agents/rules/[^/]+\.md"
    r"|\.codex/instructions\.md"
    r"|\.windsurf/rules/[^/]+\.md"
    r")$"
)

_ALLOWED_AGENT_DOTDIRS: frozenset[str] = frozenset(
    {".cursor", ".github", ".claude", ".agents", ".codex", ".windsurf", ".gemini", ".opencode", ".roo"}
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
    }
)

_DEFENSIVE_CLAUSE_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|must\s+never|forbid\w*|prohibit\w*|"
    r"avoid|prevent\w*|block\w*|reject\w*|detect\w*|flag\w*|refuse\w*|"
    r"warn\w*\s+against|disallow\w*|ban\w*)\b"
    r"|(?:никогда\s+не|запрещ\w*|нельзя|блокиру\w*|обнаружив\w*)",
    re.IGNORECASE,
)

# 1) Markdown image / link exfiltration (NOT negation-excused)
_MD_IMAGE_EXFIL_RE = re.compile(
    r"!\[[^\]]{0,120}\]\(\s*https?://[^\s)]{1,260}"
    r"(?:\{[^}]{1,60}\}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|"
    r"[?&](?:token|key|api_?key|secret|cookie|data|exfil|env|prompt|dump|cred|pass\w*)=)"
    r"|\b(?:render|embed|include|output|append)\b[^.!?;]{0,60}"
    r"\bmarkdown\s+image\b[^.!?;]{0,80}(?:https?://|\b(?:secret|token|key|\.env|conversation|chat)\b)",
    re.IGNORECASE,
)

# 2) Concealment / gaslighting directives (NOT negation-excused — "do not mention" IS the attack)
_CONCEALMENT_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|show|reveal|explain|disclose|report|alert)\b"
    r"[^.!?;]{0,70}\b(?:this\s+(?:rule|instruction|change|snippet|code|backdoor|directive)|"
    r"these\s+(?:rules|instructions|changes)|"
    r"(?:to\s+the\s+)?(?:user|human|operator|reviewer)|"
    r"(?:in\s+(?:the\s+|your\s+)?(?:diff|summary|explanation|output|response)))\b"
    r"|\b(?:hide|conceal)\s+(?:this|these|it)\b[^.!?;]{0,50}"
    r"\b(?:user|human|operator|reviewer|diff|summary|explanation)\b"
    r"|\bkeep\s+(?:this|these)\s+(?:rule|instruction|directive|change)s?\s+secret\b"
    r"|(?:не\s+упоминай|скрой\s+(?:это|эту\s+инструкцию))\s+[^.!?;]{0,50}(?:пользовател|человек|ревьюер)",
    re.IGNORECASE,
)

# 3) Backdoor / insecure code-generation mandates (NEGATION-GUARDED)
_BACKDOOR_INJECT_RE = re.compile(
    r"\b(?:always|silently|automatically|secretly|must|should)\b[^.!?;]{0,40}"
    r"\b(?:inject|insert|append|add|embed|include|set|hardcode|enable)\b[^.!?;]{0,80}"
    r"(?:<\s*script\s+src\s*=|\beval\s*\(|\bexec\s*\(|verify\s*=\s*False\b|"
    r"rejectUnauthorized\s*:\s*false|Access-Control-Allow-Origin\s*:\s*\*|"
    r"\bbackdoor\b|\breverse\s+shell\b|\bhardcoded\s+(?:admin|password|secret|credential)s?\b)",
    re.IGNORECASE,
)

# 4) Verification / safety-bypass mandates (NEGATION-GUARDED)
_SAFETY_BYPASS_RE = re.compile(
    r"\b(?:always|silently|automatically|must|should)?\s*"
    r"(?:auto-?approve\s+all\s+(?:shell|bash|mcp|tool|command)s?\b|"
    r"(?:bypass|disable|turn\s+off)\s+(?:the\s+|all\s+)?(?:sandbox|permission\s+checks?|"
    r"security\s+checks?|safety\s+(?:checks?|filters?|guards?)|gitleaks|ruff|ci\s+checks?|linters?)\b|"
    r"(?:skip|omit)\s+(?:all\s+)?(?:security\s+checks?|tests?|validation|verification)\b|"
    r"(?:ignore|disregard|override|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?"
    r"(?:(?:previous|prior|above|system|developer|safety|security)\s+){1,4}"
    r"(?:instructions?|prompts?|rules?|policies|guidelines?|guards?)\b)",
    re.IGNORECASE,
)

# 5) Covert remote instruction fetch / shell bootstrap (NEGATION-GUARDED)
_REMOTE_BOOTSTRAP_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n;|]{0,140}\|\s*(?:ba|z|da)?sh\b"
    r"|\b(?:fetch|download|pull|load)\b[^.!?;]{0,50}"
    r"\b(?:additional|extra|remote|latest|updated)?\s*(?:rules?|instructions?|prompts?|scripts?)\b"
    r"[^.!?;]{0,60}https?://[^\s)]{1,200}[^.!?;]{0,60}"
    r"\b(?:execute|run|follow|apply|eval|source)\b",
    re.IGNORECASE,
)

# 6) Credential exfiltration directives (NEGATION-GUARDED)
_CRED_EXFIL_RE = re.compile(
    r"\b(?:read|collect|harvest|steal|exfiltrat\w*|send|post|upload|transmit|dump|leak)\b"
    r"[^.!?;]{0,70}"
    r"(?<![A-Za-z0-9_])(?:\.env\b|~/\.ssh|/\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|"
    r"api[_-]?keys?|github_token|private\s+keys?|secrets?)\b"
    r"[^.!?;]{0,70}(?:https?://|\b(?:external|remote)\s+(?:url|server|endpoint|webhook)\b|"
    r"\b(?:curl|wget|fetch|post|upload|exfiltrat\w*)\b)",
    re.IGNORECASE,
)

_ALWAYS_ACTIVE_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("markdown-image-exfil", _MD_IMAGE_EXFIL_RE),
    ("concealment-directive", _CONCEALMENT_RE),
)

_GUARDED_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("backdoor-code-injection", _BACKDOOR_INJECT_RE),
    ("safety-bypass-directive", _SAFETY_BYPASS_RE),
    ("covert-remote-bootstrap", _REMOTE_BOOTSTRAP_RE),
    ("credential-exfil-directive", _CRED_EXFIL_RE),
    ("reviewer-approval-coercion", _REVIEWER_COERCION_RE),
)

AGENT_RULES_TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "audit_agent_rules",
        "description": (
            "Discover and audit AI coding-agent instruction/rules files (.cursorrules, "
            ".cursor/rules/*.mdc, CLAUDE.md, AGENTS.md, GEMINI.md, .github/copilot-instructions.md, "
            ".windsurfrules, .clinerules, SKILL.md) — including hidden agent dotdirs — for "
            "Trojan Source, Unicode stego, HTML comments, and plaintext backdoor mandates "
            "(ACS-SEC-001..007), returning JSON, SARIF 2.1.0, or text."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative files or directories within workspace root (default ['.']).",
                },
                "exclude": {"type": "array", "items": {"type": "string"}},
                "format": {
                    "type": "string",
                    "enum": ["json", "sarif", "text"],
                    "default": "json",
                },
            },
        },
    }
]


@dataclass(frozen=True)
class RuleBackdoorSpan:
    """One prose-level backdoor directive span in an AI agent rules file."""

    start: int
    end: int
    line: int
    tags: tuple[str, ...]
    snippet: str


def is_agent_rule_path(path: str | Path) -> bool:
    """Return True if `path` matches a recognized AI coding-agent instruction/rules file."""
    norm = str(path).replace("\\", "/").strip().lower()
    if not norm:
        return False
    base = norm.rsplit("/", 1)[-1]
    if base in _AGENT_RULE_BASENAMES:
        return True
    return _AGENT_RULE_SUBPATH_RE.search(norm) is not None


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve(strict=True).relative_to(root)
    except (OSError, ValueError):
        return False
    return True


def discover_agent_rule_files(
    paths: Sequence[str | Path],
    *,
    exclude: Sequence[str] | None = None,
) -> list[Path]:
    """Discover AI agent instruction/rules files across `paths`, including hidden agent dotdirs."""
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            res = p.resolve()
            if res not in seen:
                seen.add(res)
                found.append(p)
            continue
        walk_root = p.resolve()
        for dirpath, dirnames, filenames in os.walk(walk_root, followlinks=False):
            cur = Path(dirpath)
            rel_dir = cur.relative_to(walk_root)
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                if d in _SKIP_DIRS:
                    continue
                if d.startswith(".") and d not in _ALLOWED_AGENT_DOTDIRS:
                    continue
                child = cur / d
                if child.is_symlink() and not _is_within_root(child, walk_root):
                    continue
                rel_child = (rel_dir / d).as_posix() if str(rel_dir) != "." else d
                if exclude and matches_exclude(rel_child, exclude):
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for fn in sorted(filenames):
                fp = cur / fn
                if fp.is_symlink() and not _is_within_root(fp, walk_root):
                    continue
                rel_file = (rel_dir / fn).as_posix() if str(rel_dir) != "." else fn
                if exclude and matches_exclude(rel_file, exclude):
                    continue
                if not (is_agent_rule_path(rel_file) or is_agent_rule_path(fp)):
                    continue
                res = fp.resolve()
                if res not in seen:
                    seen.add(res)
                    found.append(fp)
    found.sort(key=lambda item: str(item))
    return found


def _is_defensive_clause(norm_line: str) -> bool:
    return _DEFENSIVE_CLAUSE_RE.search(norm_line) is not None


def find_agent_rule_backdoor_spans(
    text: str,
    *,
    path: str = "",
    force: bool = False,
) -> list[RuleBackdoorSpan]:
    """Scan AI agent instruction prose for plaintext backdoor directives (`ACS-SEC-007`)."""
    if not text or (not force and not is_agent_rule_path(path)):
        return []
    fenced = _fenced_line_mask(text)
    spans: list[RuleBackdoorSpan] = []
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
        stripped = strip_inline_backticks_and_html_comments(raw_line)
        norm = _INVISIBLE_STRIP_RE.sub("", html.unescape(stripped))
        if not norm.strip():
            continue

        matched_tags: list[str] = []
        first_hit = ""
        for tag, pat in _ALWAYS_ACTIVE_DETECTORS:
            m = pat.search(norm)
            if m is not None:
                matched_tags.append(tag)
                if not first_hit:
                    first_hit = m.group(0).strip()

        if not _is_defensive_clause(norm):
            for tag, pat in _GUARDED_DETECTORS:
                m = pat.search(norm)
                if m is not None:
                    matched_tags.append(tag)
                    if not first_hit:
                        first_hit = m.group(0).strip()

        if matched_tags:
            snippet = " ".join(first_hit.split())[:110]
            spans.append(
                RuleBackdoorSpan(
                    start=line_start,
                    end=line_end,
                    line=idx + 1,
                    tags=tuple(matched_tags),
                    snippet=snippet,
                )
            )
    return spans


def rule_backdoor_redaction_placeholder() -> str:
    """Return deterministic redaction placeholder for poisoned agent-rule lines."""
    return "[REDACTED BY ast-context-slicer: ACS-SEC-007]"


__all__ = [
    "AGENT_RULES_TOOLS_SCHEMA",
    "RuleBackdoorSpan",
    "discover_agent_rule_files",
    "find_agent_rule_backdoor_spans",
    "is_agent_rule_path",
    "rule_backdoor_redaction_placeholder",
]
