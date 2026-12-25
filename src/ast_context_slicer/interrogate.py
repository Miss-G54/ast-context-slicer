"""Phase 1 of ITR (Interrogate, Then Read) selective observation engine.

Implements two-phase selective observation access inspired by *Interrogate, Then Read*
(arXiv:2612.38798): produces compact structural observation cards with typed handles
(``sym:``, ``span:``, ``json:``, ``sec:``), token costs, and safety alerts BEFORE
reading raw file bodies.
"""

from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .context_guard import audit_context_text
from .diff_budget import estimate_tokens
from .discovery import (
    BINARY_SUFFIXES,
    DEFAULT_IGNORE_DIRS,
    is_binary_file,
    matches_exclude,
    read_source_text,
)
from .interrogate_read import (
    SelectiveReadChunk,
    SelectiveReadResult,
    extract_markdown_sections,
    format_interrogation_text,
    format_selective_read_text,
    read_selected_spans,
)
from .slicer import extract_symbols

_CODE_SUFFIXES = frozenset(
    {
        ".rs", ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
        ".cs", ".java", ".kt", ".kts", ".c", ".cc", ".cpp", ".h", ".hpp",
    }
)
_JSON_PARSE_LIMIT_BYTES = 8 * 1024 * 1024
_ERROR_RE = re.compile(r"\b(?:ERROR|CRITICAL|FATAL|EXCEPTION|TRACEBACK|PANIC)\b", re.IGNORECASE)
_WARN_RE = re.compile(r"\b(?:WARN|WARNING)\b", re.IGNORECASE)


@dataclass(frozen=True)
class ReadHandle:
    """Selectable Phase-2 observation handle emitted during Phase-1 interrogation."""

    handle: str
    kind: str
    label: str
    start_line: int
    end_line: int
    line_count: int
    estimated_tokens: int
    preview: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class InterrogationCard:
    """Compact Phase-1 structural dossier emitted before reading raw content."""

    path: str
    observation_type: str
    total_lines: int
    byte_size: int
    estimated_raw_tokens: int
    card_estimated_tokens: int
    safety_findings: int
    safety_rules: tuple[str, ...]
    summary: dict[str, Any]
    handles: tuple[ReadHandle, ...]
    recommended_reads: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["safety_rules"] = list(self.safety_rules)
        data["recommended_reads"] = list(self.recommended_reads)
        data["handles"] = [h.to_dict() for h in self.handles]
        return data


def detect_observation_type(path: Path) -> str:
    """Classify a target path into an ITR observation strategy."""
    ext = path.suffix.lower()
    if ext == ".py":
        return "python"
    if ext in _CODE_SUFFIXES:
        return "code"
    if ext == ".json":
        return "json"
    if ext in (".jsonl", ".ndjson"):
        return "jsonl"
    if ext in (".md", ".markdown"):
        return "markdown"
    if ext == ".log":
        return "log"
    return "text"


def _rel_label(path: Path, root: Path | None) -> str:
    if root is not None:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            pass
    return str(path)


def _slice_lines_text(lines: list[str], start: int, end: int) -> str:
    s = max(1, start)
    e = min(len(lines), max(s, end))
    return "\n".join(lines[s - 1 : e])


def _cluster_line_anchors(anchor_lines: list[int], total_lines: int, radius: int = 4) -> list[tuple[int, int]]:
    if not anchor_lines:
        return []
    spans: list[tuple[int, int]] = []
    for ln in sorted(set(anchor_lines)):
        s = max(1, ln - radius)
        e = min(total_lines, ln + radius)
        if spans and s <= spans[-1][1] + 2:
            spans[-1] = (spans[-1][0], max(spans[-1][1], e))
        else:
            spans.append((s, e))
    return spans


def _interrogate_code(
    path: Path, obs_type: str, text: str, lines: list[str]
) -> tuple[dict[str, Any], list[ReadHandle]]:
    syms = extract_symbols(path)
    handles: list[ReadHandle] = []
    imports_count = 0
    if obs_type == "python":
        try:
            tree = ast.parse(text)
            imports_count = sum(1 for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)))
        except SyntaxError:
            imports_count = 0
    first_sym = min((s.start_line for s in syms), default=len(lines) + 1)
    if first_sym > 1 and lines:
        hdr_end = min(first_sym - 1, 30)
        handles.append(
            ReadHandle(
                f"span:L1-L{hdr_end}", "header", "module header / imports",
                1, hdr_end, hdr_end, estimate_tokens(_slice_lines_text(lines, 1, hdr_end)),
                lines[0].strip()[:80],
            )
        )
    for sym in syms:
        chunk = _slice_lines_text(lines, sym.start_line, sym.end_line)
        preview = lines[sym.start_line - 1].strip()[:90] if sym.start_line <= len(lines) else ""
        handles.append(
            ReadHandle(
                f"sym:{sym.name}", sym.kind, sym.name, sym.start_line, sym.end_line,
                max(1, sym.end_line - sym.start_line + 1), estimate_tokens(chunk), preview,
            )
        )
    hotspots = [
        f"{s.name} (L{s.start_line}-L{s.end_line})"
        for s in sorted(syms, key=lambda item: item.end_line - item.start_line, reverse=True)[:5]
    ]
    summary: dict[str, Any] = {"symbol_count": len(syms), "hotspots": hotspots}
    if obs_type == "python":
        summary["imports_count"] = imports_count
    return summary, handles


def _json_preview(val: Any) -> str:
    if isinstance(val, dict):
        return f"object({len(val)} keys)"
    if isinstance(val, list):
        return f"array({len(val)} items)"
    if isinstance(val, str):
        return f"string({len(val)} chars)"
    return f"{type(val).__name__}({val!r})"[:60]


def _interrogate_json(text: str, lines: list[str], byte_size: int) -> tuple[dict[str, Any], list[ReadHandle]]:
    if byte_size > _JSON_PARSE_LIMIT_BYTES:
        return {"root_type": "oversized_json", "parse_skipped": True}, []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {"root_type": "invalid_json", "parse_error": True}, []
    handles: list[ReadHandle] = []
    total = max(1, len(lines))
    if isinstance(parsed, dict):
        for key, val in parsed.items():
            tok = f'"{key}"'
            ln = next((i + 1 for i, row in enumerate(lines) if tok in row), 1)
            handles.append(
                ReadHandle(
                    f"json:{key}", "json_key", str(key), ln, ln, 1,
                    estimate_tokens(json.dumps(val, ensure_ascii=False)), _json_preview(val),
                )
            )
        return {"root_type": "object", "key_count": len(parsed), "keys": list(parsed.keys())[:20]}, handles
    if isinstance(parsed, list):
        idxs = sorted({0, len(parsed) // 2, len(parsed) - 1}) if parsed else []
        for idx in idxs:
            handles.append(
                ReadHandle(
                    f"json:{idx}", "json_item", f"[{idx}]", 1, total, 1,
                    estimate_tokens(json.dumps(parsed[idx], ensure_ascii=False)), _json_preview(parsed[idx]),
                )
            )
        return {"root_type": "array", "length": len(parsed)}, handles
    return {"root_type": type(parsed).__name__}, [
        ReadHandle("span:L1-L1", "json_scalar", "root", 1, 1, 1, estimate_tokens(text), repr(parsed)[:80])
    ]


def _interrogate_jsonl(lines: list[str]) -> tuple[dict[str, Any], list[ReadHandle]]:
    non_empty = 0
    keys: set[str] = set()
    err_lines: list[int] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        non_empty += 1
        if _ERROR_RE.search(stripped):
            err_lines.append(idx)
        if non_empty <= 50:
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    keys.update(str(k) for k in obj)
            except json.JSONDecodeError:
                pass
    handles: list[ReadHandle] = []
    total = len(lines)
    if total:
        end = min(20, total)
        handles.append(
            ReadHandle(
                f"span:L1-L{end}", "head", "first records", 1, end, end,
                estimate_tokens(_slice_lines_text(lines, 1, end)), lines[0].strip()[:80],
            )
        )
    for s, e in _cluster_line_anchors(err_lines, total, radius=2)[:10]:
        handles.append(
            ReadHandle(
                f"span:L{s}-L{e}", "error_span", f"error records L{s}-L{e}", s, e, e - s + 1,
                estimate_tokens(_slice_lines_text(lines, s, e)), lines[s - 1].strip()[:80],
            )
        )
    return {"records": non_empty, "sample_keys": sorted(keys)[:20], "error_lines": len(err_lines)}, handles


def _interrogate_markdown(lines: list[str]) -> tuple[dict[str, Any], list[ReadHandle]]:
    sections = extract_markdown_sections(lines)
    handles = [
        ReadHandle(
            f"sec:{title}", f"h{lvl}", title, s, e, e - s + 1,
            estimate_tokens(_slice_lines_text(lines, s, e)), f"{'#' * lvl} {title}"[:90],
        )
        for lvl, title, s, e in sections
    ]
    return {"heading_count": len(sections), "headings": [t[:70] for _, t, _, _ in sections[:12]]}, handles


def _interrogate_log_or_text(lines: list[str]) -> tuple[dict[str, Any], list[ReadHandle]]:
    err_lines = [i for i, ln in enumerate(lines, start=1) if _ERROR_RE.search(ln)]
    warn_lines = [i for i, ln in enumerate(lines, start=1) if _WARN_RE.search(ln)]
    total = len(lines)
    handles: list[ReadHandle] = []
    for s, e in _cluster_line_anchors(err_lines, total, radius=4)[:12]:
        first_err = next((lines[ln - 1].strip()[:90] for ln in err_lines if s <= ln <= e), "")
        handles.append(
            ReadHandle(
                f"span:L{s}-L{e}", "error_span", f"error cluster L{s}-L{e}", s, e, e - s + 1,
                estimate_tokens(_slice_lines_text(lines, s, e)), first_err,
            )
        )
    if total:
        end = min(25, total)
        handles.append(
            ReadHandle(
                f"span:L1-L{end}", "head", "file head", 1, end, end,
                estimate_tokens(_slice_lines_text(lines, 1, end)), lines[0].strip()[:80],
            )
        )
        if total > 35:
            ts = max(1, total - 24)
            handles.append(
                ReadHandle(
                    f"span:L{ts}-L{total}", "tail", "file tail", ts, total, total - ts + 1,
                    estimate_tokens(_slice_lines_text(lines, ts, total)), lines[-1].strip()[:80],
                )
            )
    return {"error_lines": len(err_lines), "warning_lines": len(warn_lines)}, handles


def _rank_handles(
    handles: list[ReadHandle], *, max_handles: int, query: str | None
) -> tuple[tuple[ReadHandle, ...], tuple[str, ...]]:
    deduped = list({h.handle: h for h in handles}.values())
    terms = [t.lower() for t in re.split(r"\s+", (query or "").strip()) if t]
    if terms:
        def _score(item: ReadHandle) -> tuple[int, int]:
            hay = f"{item.handle} {item.label} {item.preview}".lower()
            hits = sum(1 for t in terms if t in hay)
            exact = 2 if any(t == item.label.lower() for t in terms) else 0
            return (hits + exact, -item.start_line)

        ranked = sorted(deduped, key=_score, reverse=True)
        matched = [h.handle for h in ranked if _score(h)[0] > 0][:6]
        return tuple(ranked[:max_handles]), tuple(matched or [h.handle for h in ranked[:4]])
    prio = {"error_span": 3, "class": 2, "def": 2, "async def": 2, "fn": 2, "struct": 2}
    ordered = sorted(deduped, key=lambda h: (prio.get(h.kind, 1), h.estimated_tokens), reverse=True)
    return tuple(deduped[:max_handles]), tuple(h.handle for h in ordered[:6])


def interrogate_file(
    file_path: str | Path,
    *,
    root: Path | None = None,
    max_handles: int = 25,
    query: str | None = None,
    audit_safety: bool = True,
) -> InterrogationCard:
    """Phase 1 (ITR): build a compact structural interrogation card before reading raw text."""
    path = Path(file_path)
    text = read_source_text(path)
    lines = text.splitlines()
    byte_size = len(text.encode("utf-8"))
    raw_tokens = estimate_tokens(text)
    obs_type = detect_observation_type(path)
    rel = _rel_label(path, root)

    if obs_type in ("python", "code"):
        summary, raw_handles = _interrogate_code(path, obs_type, text, lines)
    elif obs_type == "json":
        summary, raw_handles = _interrogate_json(text, lines, byte_size)
    elif obs_type == "jsonl":
        summary, raw_handles = _interrogate_jsonl(lines)
    elif obs_type == "markdown":
        summary, raw_handles = _interrogate_markdown(lines)
    else:
        summary, raw_handles = _interrogate_log_or_text(lines)

    handles, recs = _rank_handles(raw_handles, max_handles=max(1, min(max_handles, 200)), query=query)
    safety_count = 0
    safety_rules: tuple[str, ...] = ()
    if audit_safety:
        sec_findings = audit_context_text(text, path=rel)
        safety_count = len(sec_findings)
        safety_rules = tuple(sorted({f.rule_id for f in sec_findings}))

    card = InterrogationCard(
        rel, obs_type, len(lines), byte_size, raw_tokens, 0,
        safety_count, safety_rules, summary, handles, recs,
    )
    card_tokens = estimate_tokens(format_interrogation_text([card]))
    return InterrogationCard(**{**card.__dict__, "card_estimated_tokens": card_tokens})


def _iter_interrogable_files(
    paths: Sequence[str | Path],
    *,
    glob_pattern: str | None = None,
    exclude: Sequence[str] | None = None,
) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            rp = p.resolve()
            if rp not in seen and not is_binary_file(rp):
                seen.add(rp)
                found.append(rp)
            continue
        if not p.is_dir():
            continue
        base = p.resolve()
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_IGNORE_DIRS)
            for fname in sorted(filenames):
                fp = Path(dirpath) / fname
                if fp.suffix.lower() in BINARY_SUFFIXES:
                    continue
                if glob_pattern and not (fnmatch.fnmatch(fp.name, glob_pattern) or fp.match(glob_pattern)):
                    continue
                if matches_exclude(fp, exclude, base_dir=base):
                    continue
                rp = fp.resolve()
                if rp not in seen and not is_binary_file(rp):
                    seen.add(rp)
                    found.append(rp)
    return found


def interrogate_paths(
    paths: Sequence[str | Path],
    *,
    root: Path | None = None,
    glob_pattern: str | None = None,
    exclude: Sequence[str] | None = None,
    max_handles: int = 25,
    query: str | None = None,
    audit_safety: bool = True,
) -> list[InterrogationCard]:
    """Phase 1 (ITR): interrogate one or more files or directories."""
    files = _iter_interrogable_files(paths, glob_pattern=glob_pattern, exclude=exclude)
    return [
        interrogate_file(fp, root=root, max_handles=max_handles, query=query, audit_safety=audit_safety)
        for fp in files
    ]


__all__ = [
    "InterrogationCard",
    "ReadHandle",
    "SelectiveReadChunk",
    "SelectiveReadResult",
    "detect_observation_type",
    "format_interrogation_text",
    "format_selective_read_text",
    "interrogate_file",
    "interrogate_paths",
    "read_selected_spans",
]
