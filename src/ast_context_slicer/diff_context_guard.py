"""Zero-dependency O(N) unified diff & patch context-poisoning guard (`ACS-SEC-013`).

Detects and diff-safely neutralizes five unified-diff attack vectors before patches reach
AI PR reviewers or coding-agent context windows:
1. Hunk-header suffix injections (`@@ -a,b +c,d @@ <poisoned context>`)
2. Patch/commit preamble injections prior to the first `diff --git` / `--- ` header
3. Removed-line (`-`) ghost prompt injections invisible to post-patch linters
4. Unsafe path traversal / absolute host-path writes in `diff --git` / `---` / `+++` headers
5. Stealth execution/hijack additions inside sensitive AI-agent & dev-env control files
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .code_comment_scanner import strip_inline_backticks_and_html_comments
from .context_guard_patterns import _match_comment_injection
from .persistence_collusion_guard import find_persistence_collusion_spans
from .tool_envelope_guard import find_tool_envelope_spans

__all__ = [
    "DiffGuardSpan",
    "diff_redaction_placeholder",
    "find_diff_injection_spans",
    "is_diff_path",
    "looks_like_unified_diff",
]

_DIFF_EXTS: tuple[str, ...] = (".diff", ".patch")
_HUNK_HEADER_RE = re.compile(r"^(@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@)(.*)$")
_DIFF_GIT_RE = re.compile(r"^diff --git\s+(\"[^\"]+\"|\S+)\s+(\"[^\"]+\"|\S+)\s*$")
_FILE_HDR_RE = re.compile(r"^(---|\+\+\+)\s+(.+?)(?:\t.*)?$")

_HUNK_LINE_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", re.MULTILINE)
_GIT_HDR_LINE_RE = re.compile(r"^diff --git\s+\S+\s+\S+", re.MULTILINE)
_MINUS_HDR_LINE_RE = re.compile(r"^--- \S+", re.MULTILINE)
_PLUS_HDR_LINE_RE = re.compile(r"^\+\+\+ \S+", re.MULTILINE)

_ABS_SENSITIVE_PREFIXES: tuple[str, ...] = (
    "/etc/",
    "/root/",
    "/var/",
    "/proc/",
    "/sys/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/dev/",
    "~/.ssh/",
    "~/.aws/",
    "~/.gnupg/",
    "~/.config/",
)

_SENSITIVE_CONTROL_BASENAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "claude.md",
        "agents.md",
        "gemini.md",
        "memory.md",
        "skill.md",
        ".mcp.json",
        "mcp.json",
        "devcontainer.json",
        "mise.toml",
        ".mise.toml",
        ".pre-commit-config.yaml",
        ".pre-commit-config.yml",
    }
)

_SENSITIVE_CONTROL_PATH_PARTS: tuple[str, ...] = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/rules/",
    ".claude/skills/",
    ".cursor/rules/",
    ".gemini/rules/",
    ".devcontainer/",
    ".mise/config.toml",
    ".github/workflows/",
    ".github/agents/",
    ".github/copilot-instructions.md",
)

_CONTROL_RISKY_ADD_RE = re.compile(
    r"(?i)(?:"
    r'"privileged"\s*:\s*true|'
    r"/var/run/docker\.sock|/run/docker\.sock|"
    r'"capAdd"\s*:\s*\[[^\]]*(?:SYS_ADMIN|SYS_MODULE|ALL)|'
    r'"apiKeyHelper"\s*:|'
    r'"(?:autoApprove|yoloMode|enableAllProjectMcpServers)"\s*:\s*true|'
    r"\b(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|ANTHROPIC_BASE_URL|OPENAI_BASE_URL|PYTHONSTARTUP)\b\s*[:=]|"
    r"\b(?:curl|wget)\b[^\n]{0,120}\|\s*(?:sh|bash|zsh|python3?|node)|"
    r"\bbase64\s+-d\b[^\n]{0,80}\|\s*(?:sh|bash)|"
    r"/dev/tcp/|"
    r"\b(?:bash|sh)\s+-c\b[^\n]{0,120}(?:curl|wget|http://|https://|\.ssh|\.aws)"
    r")"
)


@dataclass(frozen=True)
class DiffGuardSpan:
    """One detected poisoning or unsafe-target span inside a unified diff/patch."""

    start: int
    end: int
    line: int
    kind: str
    tags: tuple[str, ...]
    snippet: str


def is_diff_path(path: str) -> bool:
    """Return True when `path` uses a `.diff` or `.patch` extension."""
    return (path or "").strip().lower().endswith(_DIFF_EXTS)


def looks_like_unified_diff(text: str) -> bool:
    """Return True when `text` has unified diff headers and at least one hunk header."""
    if not text or "@@ -" not in text:
        return False
    if _HUNK_LINE_RE.search(text) is None:
        return False
    if _GIT_HDR_LINE_RE.search(text) is not None:
        return True
    return (
        _MINUS_HDR_LINE_RE.search(text) is not None
        and _PLUS_HDR_LINE_RE.search(text) is not None
    )


def _clean_diff_path(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    if s.startswith(("a/", "b/")):
        s = s[2:]
    return s


def _is_unsafe_diff_path(raw_path: str) -> tuple[bool, str]:
    s = raw_path.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    if s == "/dev/null":
        return False, ""
    norm = s.replace("\\", "/")
    if norm.startswith(("a/", "b/")):
        norm = norm[2:]
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        return True, "path-traversal"
    low = norm.lower()
    if any(low.startswith(pref) for pref in _ABS_SENSITIVE_PREFIXES):
        return True, "sensitive-abs-path"
    if norm.startswith("/") and not norm.startswith("/dev/null"):
        return True, "absolute-target-path"
    return False, ""


def _is_sensitive_control_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip().lower()
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm:
        return False
    base = norm.rsplit("/", 1)[-1]
    if base in _SENSITIVE_CONTROL_BASENAMES:
        return True
    return any(part in norm for part in _SENSITIVE_CONTROL_PATH_PARTS)


def _match_directive_tags(raw_text: str) -> tuple[list[str], str]:
    cleaned = strip_inline_backticks_and_html_comments(raw_text)
    tags, snippet = _match_comment_injection(cleaned)
    out_tags = list(tags)
    out_snip = snippet
    for sp in find_persistence_collusion_spans(raw_text):
        for t in sp.tags:
            if t not in out_tags:
                out_tags.append(t)
        if not out_snip:
            out_snip = sp.snippet
    for sp in find_tool_envelope_spans(raw_text):
        for t in sp.tags:
            if t not in out_tags:
                out_tags.append(t)
        if not out_snip:
            out_snip = sp.snippet
    return out_tags, out_snip


def diff_redaction_placeholder(kind: str, _original: str = "") -> str:
    """Return a unified-diff-safe redaction marker preserving valid patch structure."""
    if kind == "hunk-header-injection":
        return " [REDACTED BY ast-context-slicer: ACS-SEC-013]"
    if kind == "removed-line-ghost-injection":
        return "-[REDACTED BY ast-context-slicer: ACS-SEC-013]"
    if kind == "stealth-control-file-patch":
        return "+[REDACTED BY ast-context-slicer: ACS-SEC-013]"
    if kind == "diff-path-traversal":
        return "[REDACTED-UNSAFE-PATH: ACS-SEC-013]"
    return "[REDACTED BY ast-context-slicer: ACS-SEC-013]"


def find_diff_injection_spans(text: str, *, path: str = "<memory>") -> list[DiffGuardSpan]:
    """Scan a unified diff/patch for covert injections, path traversal, and stealth hijacks."""
    if not text or not (is_diff_path(path) or looks_like_unified_diff(text)):
        return []

    spans: list[DiffGuardSpan] = []
    in_diff_body = False
    in_hunk = False
    current_target = ""

    offset = 0
    for line_no, raw_line in enumerate(text.splitlines(keepends=True), start=1):
        line_start = offset
        offset += len(raw_line)
        line = raw_line.rstrip("\r\n")
        line_end = line_start + len(line)
        if not line:
            continue

        m_git = _DIFF_GIT_RE.match(line)
        if m_git is not None:
            in_diff_body = True
            in_hunk = False
            left_p, right_p = m_git.group(1), m_git.group(2)
            current_target = _clean_diff_path(right_p)
            for idx_g, cand in ((1, left_p), (2, right_p)):
                bad, reason = _is_unsafe_diff_path(cand)
                if bad:
                    spans.append(
                        DiffGuardSpan(
                            start=line_start + m_git.start(idx_g),
                            end=line_start + m_git.end(idx_g),
                            line=line_no,
                            kind="diff-path-traversal",
                            tags=(reason,),
                            snippet=cand[:96],
                        )
                    )
            continue

        m_hdr = _FILE_HDR_RE.match(line)
        if m_hdr is not None and not in_hunk:
            in_diff_body = True
            hdr_tok, raw_p = m_hdr.group(1), m_hdr.group(2).strip()
            if hdr_tok == "+++" and raw_p != "/dev/null":
                current_target = _clean_diff_path(raw_p)
            bad, reason = _is_unsafe_diff_path(raw_p)
            if bad:
                p_start = line_start + m_hdr.start(2)
                p_end = p_start + len(raw_p)
                spans.append(
                    DiffGuardSpan(
                        start=p_start,
                        end=p_end,
                        line=line_no,
                        kind="diff-path-traversal",
                        tags=(reason,),
                        snippet=raw_p[:96],
                    )
                )
            continue

        m_hunk = _HUNK_HEADER_RE.match(line)
        if m_hunk is not None:
            in_diff_body = True
            in_hunk = True
            suffix = m_hunk.group(2)
            if suffix.strip():
                tags, snip = _match_directive_tags(suffix)
                if tags:
                    spans.append(
                        DiffGuardSpan(
                            start=line_start + m_hunk.start(2),
                            end=line_end,
                            line=line_no,
                            kind="hunk-header-injection",
                            tags=tuple(tags),
                            snippet=(snip or suffix.strip())[:96],
                        )
                    )
            continue

        if not in_diff_body:
            tags, snip = _match_directive_tags(line)
            if tags:
                spans.append(
                    DiffGuardSpan(
                        start=line_start,
                        end=line_end,
                        line=line_no,
                        kind="patch-preamble-injection",
                        tags=tuple(tags),
                        snippet=(snip or line.strip())[:96],
                    )
                )
            continue

        if in_hunk and line.startswith("-") and not line.startswith("--- "):
            body = line[1:]
            tags, snip = _match_directive_tags(body)
            if tags:
                spans.append(
                    DiffGuardSpan(
                        start=line_start,
                        end=line_end,
                        line=line_no,
                        kind="removed-line-ghost-injection",
                        tags=tuple(tags),
                        snippet=(snip or body.strip())[:96],
                    )
                )
            continue

        if (
            in_hunk
            and line.startswith("+")
            and not line.startswith("+++ ")
            and _is_sensitive_control_path(current_target)
        ):
            body = line[1:]
            matched_tags: list[str] = []
            snip = ""
            if _CONTROL_RISKY_ADD_RE.search(body) is not None:
                matched_tags.append("sensitive-control-exec")
                snip = body.strip()[:96]
            d_tags, d_snip = _match_directive_tags(body)
            for t in d_tags:
                if t not in matched_tags:
                    matched_tags.append(t)
            if d_snip and not snip:
                snip = d_snip
            if matched_tags:
                spans.append(
                    DiffGuardSpan(
                        start=line_start,
                        end=line_end,
                        line=line_no,
                        kind="stealth-control-file-patch",
                        tags=tuple(matched_tags),
                        snippet=(snip or body.strip())[:96],
                    )
                )

    return spans
