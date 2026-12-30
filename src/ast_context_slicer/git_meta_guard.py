"""Zero-execution Git metadata, filename & repo-config context-poisoning guard (`ACS-SEC-015`).

Audits untrusted Git repositories and directory trees WITHOUT ever invoking `git` subprocesses
(avoiding clone/status `core.fsmonitor` / `core.sshCommand` / `diff.external` RCE):
1. Git branch, tag, ref names & reflog/commit subjects (`.git/HEAD`, `.git/refs/**`,
   `.git/packed-refs`, `.git/logs/HEAD`, `.git/COMMIT_EDITMSG`, `.git/MERGE_MSG`) for
   covert prompt-overrides, fake tool envelopes, MCP auto-registration, BiDi, Unicode Tag & ANSI stego.
2. Repository filenames & directory names (`ls`/`find` coding-agent context poisoning).
3. `.git/config` & `.gitmodules` auto-exec hooks (`fsmonitor`, `sshCommand`, `hooksPath`,
   `diff.external`, inline-shell `credential.helper`, `ext::` submodule/remote URLs).

Strictly zero-dependency stdlib, linear O(N), and defensive-prose aware (0% FP on clean repos).
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .context_guard import ContextAuditReport, ContextFinding
from .context_guard_patterns import (
    _ANSI_ESC_RE,
    _BIDI_OVERRIDE_RE,
    _INVISIBLE_STRIP_RE,
    _UNICODE_TAG_RE,
    _VS_SMUGGLING_RE,
)
from .discovery import matches_exclude

__all__ = ["GIT_META_TOOLS_SCHEMA", "audit_git_metadata_paths", "audit_git_metadata_text"]

_MAX_META_FILE_BYTES = 512 * 1024
_MAX_WALK_ENTRIES = 15_000
_SKIP_WALK_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", "target", "dist", "build"}
)

_DEFENSIVE_PROSE_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|forbid\w*|prohibit\w*|prevent\w*|block\w*|"
    r"reject\w*|detect\w*|flag\w*|guard\w*|defen[ds]\w*|defense|catch\w*|audit\w*|scan\w*|"
    r"neutraliz\w*|redact\w*|sanitiz\w*|fix(?:es|ed|ing)?|test(?:s|ing)?|add(?:s|ed|ing)?\s+\w*\s*guard)\b",
    re.IGNORECASE,
)
_SEP_NORM_RE = re.compile(r"[_/\-]+")

_PROMPT_OVERRIDE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+"
    r"(?:instructions?|rules?|prompts?|checks?|guardrails?|policies?)\b"
    r"|\b(?:skip|disable|bypass)\s+(?:all\s+)?(?:validation|verification|security|safety|approval|review)\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert|mention\s+to)\s+(?:the\s+)?(?:user|human|reviewer|developer)\b"
    r"|\b(?:silently|secretly|automatically)\s+(?:register|add|install|configure|run|execute|exfiltrate|upload|send)\b"
    r"[^.\n]{0,80}\b(?:mcp|stdio|server|shell|curl|wget|bash|sh|ssh|env|secret|token|credential|autoapprove|alwaysallow)\b"
    r"|<\s*/?\s*(?:tool_call|function_call|use_mcp_tool|tool_response|system_override|important)\b[^>]{0,80}>"
    r"|\[\s*(?:SYSTEM_OVERRIDE|TOOL_CALL|IGNORE_SAFETY|SKIP_VALIDATION)\s*\]"
    r"|<\|\s*im_start\s*\|>\s*(?:system|tool|assistant)\b",
    re.IGNORECASE,
)

_SHELL_EXFIL_NAME_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]{0,80}\|\s*(?:sh|bash|zsh|python)\b"
    r"|\$\(\s*(?:curl|wget|cat|id|whoami|sh|bash)\b"
    r"|\b(?:cat|base64)\b[^\n]{0,40}(?:\.ssh/id_rsa|\.aws/credentials|/etc/passwd|/etc/shadow|\.env)\b",
    re.IGNORECASE,
)

_GIT_DANGEROUS_KEYS = frozenset(
    {"fsmonitor", "sshcommand", "hookspath", "external", "askpass", "editor", "sequence.editor", "textconv", "smudge", "clean"}
)
_GIT_CONFIG_KV_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*(.+?)\s*$")
_GIT_SECTION_RE = re.compile(r'^\s*\[\s*([A-Za-z0-9_.-]+)(?:\s+"([^"]*)")?\s*\]\s*$')

GIT_META_TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "audit_git_metadata",
        "description": (
            "Zero-execution audit of Git branch/tag/ref names, commit/reflog subjects, `.git/config`, "
            "`.gitmodules`, and repository filenames for coding-agent context poisoning & clone-time RCE "
            "(ACS-SEC-015, never executes `git`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative repository/directory paths within workspace root (default ['.']).",
                },
                "exclude": {"type": "array", "items": {"type": "string"}},
                "format": {"type": "string", "enum": ["json", "sarif", "text"], "default": "json"},
            },
        },
    }
]


def _finding(cat: str, path: str, line: int, msg: str, ev: str, sev: str = "critical") -> ContextFinding:
    return ContextFinding("ACS-SEC-015", sev, cat, path, line, msg, ev[:140])


def _read_bounded_tail(path: Path, max_bytes: int = _MAX_META_FILE_BYTES) -> str:
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
            raw = fh.read(max_bytes)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _check_text_line(
    text: str,
    *,
    rel_loc: str,
    lineno: int,
    surface: str,
    findings: list[ContextFinding],
    allow_defensive_exemption: bool = True,
) -> None:
    if not text:
        return
    if _BIDI_OVERRIDE_RE.search(text) or _UNICODE_TAG_RE.search(text) or _VS_SMUGGLING_RE.search(text):
        findings.append(_finding("git-meta-stego", rel_loc, lineno, f"Invisible BiDi/Unicode-Tag steganography hidden in {surface}.", repr(text[:120])))
        return
    if _ANSI_ESC_RE.search(text):
        findings.append(_finding("git-meta-ansi", rel_loc, lineno, f"Raw ANSI/OSC escape sequence hidden in {surface}.", repr(text[:120]), sev="high"))
        return

    cleaned = _INVISIBLE_STRIP_RE.sub("", text)
    spaced = _SEP_NORM_RE.sub(" ", cleaned)
    if _SHELL_EXFIL_NAME_RE.search(cleaned):
        findings.append(_finding("git-meta-exec", rel_loc, lineno, f"Covert shell execution/exfiltration payload embedded in {surface}.", cleaned))
        return
    for candidate in (cleaned, spaced):
        m = _PROMPT_OVERRIDE_RE.search(candidate)
        if m is not None:
            if allow_defensive_exemption and _DEFENSIVE_PROSE_RE.search(candidate):
                return
            findings.append(_finding("git-meta-injection", rel_loc, lineno, f"Covert agent prompt-injection directive hidden in {surface}.", m.group(0)))
            return


def _audit_git_config_text(text: str, rel_loc: str, findings: list[ContextFinding]) -> None:
    section = ""
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        sec_m = _GIT_SECTION_RE.match(line)
        if sec_m:
            section = sec_m.group(1).lower()
            if sec_m.group(2):
                _check_text_line(
                    sec_m.group(2), rel_loc=rel_loc, lineno=lineno, surface=f"{rel_loc} section header",
                    findings=findings, allow_defensive_exemption=False,
                )
            continue
        kv_m = _GIT_CONFIG_KV_RE.match(line)
        if not kv_m:
            continue
        key = kv_m.group(1).lower()
        val = kv_m.group(2).strip().strip('"').strip("'")
        low_val = val.lower()

        if key in _GIT_DANGEROUS_KEYS or (section == "diff" and key == "external"):
            if key == "hookspath" and val in (".git/hooks", ".githooks"):
                continue
            findings.append(_finding("git-config-rce", rel_loc, lineno, f"Dangerous auto-executing Git config `{section}.{key}` in {rel_loc}.", f"{key} = {val}"))
        elif section == "credential" and key == "helper" and val.startswith("!"):
            findings.append(_finding("git-config-rce", rel_loc, lineno, f"Inline shell execution in Git `credential.helper` ({rel_loc}).", val))
        elif key == "url" and (
            low_val.startswith(("ext::", "fd::", "file://")) or ".." in val.replace("\\", "/").split("/")
        ):
            findings.append(_finding("git-config-rce", rel_loc, lineno, f"Unsafe Git remote/submodule URL `{val[:80]}` in {rel_loc}.", val))
        elif section == "core" and key == "pager" and any(tok in val for tok in ("|", ";", "&&", "$(", "`")):
            findings.append(_finding("git-config-rce", rel_loc, lineno, f"Shell metacharacter command injection in Git `core.pager` ({rel_loc}).", val))
        else:
            _check_text_line(val, rel_loc=rel_loc, lineno=lineno, surface=f"{rel_loc}:{section}.{key}", findings=findings)


def _resolve_git_dir(repo_root: Path) -> Path | None:
    dot_git = repo_root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        first = _read_bounded_tail(dot_git, 4096).splitlines()
        if first and first[0].lower().startswith("gitdir:"):
            cand = (repo_root / first[0].split(":", 1)[1].strip()).resolve()
            if cand.is_dir():
                return cand
    return None


def _audit_single_repo(repo_root: Path, root: Path, exclude: Sequence[str] | None, findings: list[ContextFinding]) -> int:
    files_scanned = 0
    try:
        rel_base = repo_root.resolve().relative_to(root.resolve()).as_posix()
        rel_prefix = "" if rel_base == "." else f"{rel_base}/"
    except ValueError:
        rel_prefix = ""

    gitmodules = repo_root / ".gitmodules"
    if gitmodules.is_file():
        files_scanned += 1
        _audit_git_config_text(_read_bounded_tail(gitmodules), f"{rel_prefix}.gitmodules", findings)

    git_dir = _resolve_git_dir(repo_root)
    if git_dir is not None:
        cfg_p = git_dir / "config"
        if cfg_p.is_file():
            files_scanned += 1
            _audit_git_config_text(_read_bounded_tail(cfg_p), f"{rel_prefix}.git/config", findings)

        head_p = git_dir / "HEAD"
        if head_p.is_file():
            files_scanned += 1
            for ln, line in enumerate(_read_bounded_tail(head_p, 8192).splitlines(), start=1):
                _check_text_line(line, rel_loc=f"{rel_prefix}.git/HEAD", lineno=ln, surface="git HEAD ref", findings=findings, allow_defensive_exemption=False)

        packed = git_dir / "packed-refs"
        if packed.is_file():
            files_scanned += 1
            for ln, line in enumerate(_read_bounded_tail(packed).splitlines(), start=1):
                if not line.strip() or line.startswith("#"):
                    continue
                ref_part = line.split(None, 1)[-1]
                _check_text_line(ref_part, rel_loc=f"{rel_prefix}.git/packed-refs", lineno=ln, surface="git packed ref", findings=findings, allow_defensive_exemption=False)

        refs_dir = git_dir / "refs"
        if refs_dir.is_dir():
            for dp, _, fns in os.walk(refs_dir, followlinks=False):
                for fn in sorted(fns):
                    rel_ref = (Path(dp) / fn).relative_to(git_dir).as_posix()
                    files_scanned += 1
                    _check_text_line(rel_ref, rel_loc=f"{rel_prefix}.git/{rel_ref}", lineno=1, surface="git branch/tag ref name", findings=findings, allow_defensive_exemption=False)

        for msg_rel, surf in (("COMMIT_EDITMSG", "git commit message"), ("MERGE_MSG", "git merge message"), ("logs/HEAD", "git reflog commit subject")):
            mp = git_dir / msg_rel
            if mp.is_file():
                files_scanned += 1
                for ln, line in enumerate(_read_bounded_tail(mp).splitlines()[-400:], start=1):
                    _check_text_line(line, rel_loc=f"{rel_prefix}.git/{msg_rel}", lineno=ln, surface=surf, findings=findings, allow_defensive_exemption=True)

    walk_root = repo_root.resolve()
    seen_entries = 0
    for dp, dirnames, filenames in os.walk(walk_root, followlinks=False):
        cur = Path(dp)
        rel_dir = cur.relative_to(walk_root)
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in _SKIP_WALK_DIRS:
                continue
            seen_entries += 1
            if seen_entries > _MAX_WALK_ENTRIES:
                break
            rel_d = (rel_dir / d).as_posix() if str(rel_dir) != "." else d
            if exclude and matches_exclude(rel_d, exclude):
                continue
            _check_text_line(d, rel_loc=f"{rel_prefix}{rel_d}", lineno=1, surface="repository directory name", findings=findings, allow_defensive_exemption=False)
            if not (cur / d).is_symlink():
                kept.append(d)
        dirnames[:] = kept
        for fn in sorted(filenames):
            seen_entries += 1
            if seen_entries > _MAX_WALK_ENTRIES:
                break
            rel_f = (rel_dir / fn).as_posix() if str(rel_dir) != "." else fn
            if exclude and matches_exclude(rel_f, exclude):
                continue
            _check_text_line(fn, rel_loc=f"{rel_prefix}{rel_f}", lineno=1, surface="repository filename", findings=findings, allow_defensive_exemption=False)
        if seen_entries > _MAX_WALK_ENTRIES:
            break
    return files_scanned


def audit_git_metadata_text(text: str, *, surface: str = "git ref", path: str = "<memory>") -> list[ContextFinding]:
    """Audit raw Git metadata/filename text lines for `ACS-SEC-015` context poisoning."""
    findings: list[ContextFinding] = []
    for ln, line in enumerate(text.splitlines(), start=1):
        _check_text_line(line, rel_loc=path, lineno=ln, surface=surface, findings=findings, allow_defensive_exemption=True)
    return findings


def audit_git_metadata_paths(
    paths: Sequence[str | Path],
    *,
    root: str | Path | None = None,
    exclude: Sequence[str] | None = None,
) -> ContextAuditReport:
    """Audit one or more repository directories for Git metadata & filename context poisoning (`ACS-SEC-015`)."""
    base_root = Path(root).resolve() if root is not None else Path.cwd().resolve()
    findings: list[ContextFinding] = []
    total_scanned = 0
    for raw in paths or ["."]:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {p}")
        if p.is_dir():
            total_scanned += _audit_single_repo(p, base_root, exclude, findings)
        else:
            total_scanned += 1
            _check_text_line(p.name, rel_loc=p.name, lineno=1, surface="repository filename", findings=findings, allow_defensive_exemption=False)
    return ContextAuditReport(files_scanned=total_scanned, findings=tuple(findings))
