"""Phase 2 of ITR (Interrogate, Then Read): selective handle reader and formatters."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .context_guard import sanitize_context_text
from .diff_budget import estimate_tokens
from .discovery import read_source_text
from .slicer import extract_symbols

if TYPE_CHECKING:
    from .interrogate import InterrogationCard

_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*#*$")
_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
_SPAN_RE = re.compile(r"^(?:span:)?L?(\d+)(?:\s*-\s*L?(\d+))?$", re.IGNORECASE)


@dataclass(frozen=True)
class SelectiveReadChunk:
    """One selectively read span/symbol/JSON/section chunk from Phase 2."""

    handle: str
    path: str
    start_line: int
    end_line: int
    estimated_tokens: int
    truncated: bool
    sanitized_findings: int
    content: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SelectiveReadResult:
    """Result envelope for Phase-2 selective reads with exact token-savings accounting."""

    path: str
    raw_tokens: int
    read_tokens: int
    savings_percent: float
    max_tokens: int | None
    omitted_handles: tuple[str, ...]
    chunks: tuple[SelectiveReadChunk, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "raw_tokens": self.raw_tokens,
            "read_tokens": self.read_tokens,
            "savings_percent": self.savings_percent,
            "max_tokens": self.max_tokens,
            "omitted_handles": list(self.omitted_handles),
            "chunks": [c.to_dict() for c in self.chunks],
        }


def extract_markdown_sections(lines: list[str]) -> list[tuple[int, str, int, int]]:
    """Return ``(level, heading_text, start_line, end_line)`` outside fenced code blocks."""
    raw_heads: list[tuple[int, str, int]] = []
    in_fence = False
    for idx, line in enumerate(lines, start=1):
        if _FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = _HEADING_RE.match(line)
        if m:
            raw_heads.append((len(m.group(1)), m.group(2).strip(), idx))
    sections: list[tuple[int, str, int, int]] = []
    total = len(lines)
    for i, (lvl, title, start_line) in enumerate(raw_heads):
        end_line = total
        for next_lvl, _next_title, next_line in raw_heads[i + 1 :]:
            if next_lvl <= lvl:
                end_line = next_line - 1
                break
        sections.append((lvl, title, start_line, max(start_line, end_line)))
    return sections


def _rel_label(path: Path, root: Path | None) -> str:
    if root is not None:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            pass
    return str(path)


def _resolve_json_handle(text: str, key_path: str) -> str:
    data = json.loads(text)
    cur: Any = data
    for part in key_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and 0 <= int(part) < len(cur):
            cur = cur[int(part)]
        else:
            raise ValueError(f"JSON path not found: {key_path!r}")
    return json.dumps(cur, ensure_ascii=False, indent=2)


def _resolve_single_handle(
    path: Path, rel: str, handle: str, text: str, lines: list[str], line_numbers: bool
) -> tuple[int, int, str]:
    raw_h = handle.strip()
    if raw_h.startswith("sym:"):
        target = raw_h[4:].strip()
        syms = extract_symbols(path)
        match = next((s for s in syms if s.name == target), None)
        if match is None:
            match = next((s for s in syms if s.name.endswith(f".{target}")), None)
        if match is None:
            low = target.lower()
            match = next((s for s in syms if s.name.lower() == low), None)
        if match is None:
            raise ValueError(f"Unresolved ITR symbol handle {raw_h!r} in {rel}")
        s, e = match.start_line, match.end_line
    elif raw_h.startswith("sec:"):
        needle = raw_h[4:].strip().lower()
        sections = extract_markdown_sections(lines)
        sec = next((it for it in sections if it[1].lower() == needle), None)
        if sec is None:
            sec = next((it for it in sections if needle in it[1].lower()), None)
        if sec is None:
            raise ValueError(f"Unresolved ITR section handle {raw_h!r} in {rel}")
        s, e = sec[2], sec[3]
    elif raw_h.startswith("json:"):
        sub = _resolve_json_handle(text, raw_h[5:].strip())
        return 1, len(sub.splitlines()), sub
    else:
        m = _SPAN_RE.match(raw_h)
        if not m:
            raise ValueError(f"Unsupported ITR handle syntax: {raw_h!r}")
        s = int(m.group(1))
        e = int(m.group(2) or s)
        if e < s:
            s, e = e, s
    total = len(lines)
    if total == 0:
        return 1, 1, ""
    s = max(1, min(s, total))
    e = max(s, min(e, total))
    if line_numbers:
        rendered = "\n".join(f"L{ln}: {lines[ln - 1]}" for ln in range(s, e + 1))
    else:
        rendered = "\n".join(lines[s - 1 : e])
    return s, e, rendered


def read_selected_spans(
    file_path: str | Path,
    handles: Sequence[str],
    *,
    root: Path | None = None,
    max_tokens: int | None = None,
    sanitize_context: bool = False,
    line_numbers: bool = True,
) -> SelectiveReadResult:
    """Phase 2 (ITR): read only selected handles with optional token cap and sanitization."""
    clean_handles = list(dict.fromkeys(h.strip() for h in handles if h and h.strip()))
    if not clean_handles:
        raise ValueError("handles must contain at least one non-empty ITR handle")
    path = Path(file_path)
    rel = _rel_label(path, root)
    text = read_source_text(path)
    lines = text.splitlines()
    raw_tokens = estimate_tokens(text)

    chunks: list[SelectiveReadChunk] = []
    omitted: list[str] = []
    used_tokens = 0
    budget_exhausted = False

    for h in clean_handles:
        if budget_exhausted:
            omitted.append(h)
            continue
        start_line, end_line, content = _resolve_single_handle(
            path, rel, h, text, lines, line_numbers
        )
        sanitized_count = 0
        if sanitize_context:
            content, sec_hits = sanitize_context_text(content, path=rel)
            sanitized_count = len(sec_hits)
        toks = estimate_tokens(content)
        truncated = False
        if max_tokens is not None and used_tokens + toks > max_tokens:
            remaining = max_tokens - used_tokens
            if remaining < 24:
                omitted.append(h)
                budget_exhausted = True
                continue
            char_cap = max(48, remaining * 4)
            content = content[:char_cap].rstrip() + "\n# ... [truncated to fit max_tokens budget]"
            toks = estimate_tokens(content)
            truncated = True
            budget_exhausted = True
        used_tokens += toks
        chunks.append(
            SelectiveReadChunk(
                handle=h,
                path=rel,
                start_line=start_line,
                end_line=end_line,
                estimated_tokens=toks,
                truncated=truncated,
                sanitized_findings=sanitized_count,
                content=content,
            )
        )

    savings = round(max(0.0, (1.0 - used_tokens / raw_tokens) * 100.0), 1) if raw_tokens > 0 else 0.0
    return SelectiveReadResult(
        path=rel,
        raw_tokens=raw_tokens,
        read_tokens=used_tokens,
        savings_percent=savings,
        max_tokens=max_tokens,
        omitted_handles=tuple(omitted),
        chunks=tuple(chunks),
    )


def format_interrogation_text(cards: Sequence[InterrogationCard]) -> str:
    """Format Phase-1 ITR interrogation cards into an ultra-compact agent dossier."""
    if not cards:
        return "# [ITR: no matching files to interrogate]"
    blocks: list[str] = []
    for c in cards:
        safety_tag = (
            f"SAFETY_ALERT={c.safety_findings} ({', '.join(c.safety_rules)})"
            if c.safety_findings
            else "safety=clean"
        )
        lines = [
            f"=== ITR CARD: {c.path} [{c.observation_type}] ===",
            f"size: {c.total_lines} lines | {c.byte_size}B | ~{c.estimated_raw_tokens} raw tok | {safety_tag}",
            f"summary: {json.dumps(c.summary, ensure_ascii=False)}",
        ]
        if c.recommended_reads:
            lines.append(f"recommended_reads: {', '.join(c.recommended_reads)}")
        for h in c.handles:
            lines.append(
                f"  - {h.handle} [{h.kind}, L{h.start_line}-L{h.end_line}, ~{h.estimated_tokens}t]: {h.preview}"
            )
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def format_selective_read_text(result: SelectiveReadResult) -> str:
    """Format Phase-2 selective read chunks with exact token-savings header."""
    header = (
        f"# === ITR SELECTIVE READ: {result.path} | "
        f"read={result.read_tokens}t vs raw={result.raw_tokens}t "
        f"(saved {result.savings_percent:.1f}%) ==="
    )
    parts = [header]
    for ch in result.chunks:
        meta = f"# --- handle: {ch.handle} (L{ch.start_line}-L{ch.end_line}, ~{ch.estimated_tokens}t"
        if ch.sanitized_findings:
            meta += f", sanitized={ch.sanitized_findings}"
        if ch.truncated:
            meta += ", truncated"
        meta += ") ---"
        parts.append(f"{meta}\n{ch.content}")
    if result.omitted_handles:
        parts.append(f"# [Omitted by budget: {', '.join(result.omitted_handles)}]")
    return "\n\n".join(parts)


__all__ = [
    "SelectiveReadChunk",
    "SelectiveReadResult",
    "extract_markdown_sections",
    "format_interrogation_text",
    "format_selective_read_text",
    "read_selected_spans",
]
