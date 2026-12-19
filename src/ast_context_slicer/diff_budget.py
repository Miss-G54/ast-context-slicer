"""Diff-aware symbol expansion and deterministic token-budget packing (stdlib-only)."""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .discovery import matches_exclude
from .slicer import SliceResult, extract_symbols, format_slice_header, slice_path

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_MIN_TRUNCATE_TOKENS = 24


@dataclass(frozen=True)
class BudgetPack:
    """Result of packing sliced files into a deterministic token budget."""

    included: tuple[SliceResult, ...]
    omitted: tuple[str, ...]
    truncated: tuple[str, ...]
    estimated_tokens: int
    max_tokens: int


def estimate_tokens(text: str) -> int:
    """Deterministic zero-dependency token estimate (`ceil(len(text) / 4)`)."""
    if not text:
        return 0
    return (len(text) + 3) // 4


_C_SIMPLE_ESCAPES = {
    '"': ord('"'),
    "\\": ord("\\"),
    "t": ord("\t"),
    "n": ord("\n"),
    "r": ord("\r"),
    "a": ord("\a"),
    "b": ord("\b"),
    "f": ord("\f"),
    "v": ord("\v"),
}


def _unquote_diff_path(raw: str) -> str:
    if not (raw.startswith('"') and raw.endswith('"') and len(raw) >= 2):
        return raw
    inner = raw[1:-1]
    buf = bytearray()
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if (
                i + 3 < n
                and nxt in "01234567"
                and inner[i + 2] in "01234567"
                and inner[i + 3] in "01234567"
            ):
                val = int(inner[i + 1 : i + 4], 8)
                if val <= 255:
                    buf.append(val)
                    i += 4
                    continue
            if nxt in _C_SIMPLE_ESCAPES:
                buf.append(_C_SIMPLE_ESCAPES[nxt])
                i += 2
                continue
        buf.extend(ch.encode("utf-8"))
        i += 1
    return buf.decode("utf-8", errors="replace")


def parse_unified_diff(diff_text: str) -> dict[str, list[tuple[int, int]]]:
    """Parse unified diff output into `{relative_path: [(start_line, end_line), ...]}` (1-based)."""
    changed: dict[str, list[tuple[int, int]]] = {}
    cur_file: str | None = None

    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            raw = _unquote_diff_path(line[4:].split("\t", 1)[0].strip())
            if raw == "/dev/null":
                cur_file = None
                continue
            raw = raw.removeprefix("b/")
            cur_file = raw
            continue
        if cur_file is None:
            continue
        m = _HUNK_RE.match(line)
        if not m:
            continue
        start = int(m.group(1))
        count = int(m.group(2)) if m.group(2) is not None else 1
        if count == 0:
            anchor = max(1, start)
            span = (anchor, anchor)
        else:
            span = (start, start + count - 1)
        changed.setdefault(cur_file, []).append(span)

    return changed


def _ranges_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start <= b_end and b_start <= a_end


def symbols_for_line_ranges(
    file_path: str | Path,
    ranges: Sequence[tuple[int, int]],
) -> list[str]:
    """Return the most specific enclosing symbol names overlapping the given 1-based line ranges."""
    if not ranges:
        return []
    syms = extract_symbols(str(file_path))
    if not syms:
        return []

    chosen: list[str] = []
    seen: set[str] = set()
    for r_start, r_end in ranges:
        overlapping = [s for s in syms if _ranges_overlap(s.start_line, s.end_line, r_start, r_end)]
        if not overlapping:
            continue
        # Drop enclosing classes when at least one inner method/function also overlaps this hunk.
        inner_only = [
            s
            for s in overlapping
            if not any(
                other is not s
                and other.start_line >= s.start_line
                and other.end_line <= s.end_line
                and (other.end_line - other.start_line) < (s.end_line - s.start_line)
                for other in overlapping
            )
        ]
        for sym in inner_only or overlapping:
            if sym.name not in seen:
                seen.add(sym.name)
                chosen.append(sym.name)
    return chosen


def _validate_git_ref(ref: str) -> str:
    cleaned = ref.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned)
    ):
        raise ValueError(f"Invalid git ref: {ref!r}")
    return cleaned


def run_git_diff(
    root: str | Path = ".",
    ref: str | None = None,
    *,
    timeout: float = 30.0,
    ceiling_dir: Path | None = None,
) -> str:
    """Invoke `git diff -U0 --relative` without shell/ext-diff/textconv/prefix drift."""
    base = Path(root).resolve()
    is_file = base.is_file()
    cwd = base.parent if is_file else base
    safe_ref = _validate_git_ref(ref) if ref is not None and ref != "" else None
    env = (
        {**os.environ, "GIT_CEILING_DIRECTORIES": str(ceiling_dir.resolve())}
        if ceiling_dir is not None
        else None
    )
    cmd = [
        "git",
        "-C",
        str(cwd),
        "-c",
        "diff.external=",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "core.quotePath=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "-U0",
        "--no-color",
        "--relative",
    ]
    if safe_ref is not None:
        cmd.append(safe_ref)
    else:
        has_head = subprocess.run(
            ["git", "-C", str(cwd), "-c", "core.fsmonitor=false", "rev-parse", "--verify", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=env,
        )
        if has_head.returncode == 0:
            cmd.append("HEAD")
    if is_file:
        cmd.extend(["--", base.name])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout, env=env)
    if proc.returncode != 0:
        raise OSError(f"git diff failed: {proc.stderr.strip() or f'exit {proc.returncode}'}")
    return proc.stdout


def _resolve_diff_candidate(rel: str, root_path: Path, is_file_root: bool) -> Path | None:
    if not rel or "\x00" in rel:
        return None
    scope_dir = root_path.parent if is_file_root else root_path
    direct = (scope_dir / rel).resolve()
    if (
        (direct == root_path if is_file_root else (scope_dir in direct.parents or direct == scope_dir))
        and direct.is_file()
    ):
        return direct
    for ancestor in (scope_dir, *scope_dir.parents):
        if (ancestor / ".git").exists():
            via_repo = (ancestor / rel).resolve()
            if (
                via_repo == root_path
                if is_file_root
                else (scope_dir in via_repo.parents or via_repo == scope_dir)
            ) and via_repo.is_file():
                return via_repo
            break
    return None


def slice_from_diff(
    diff_text: str,
    *,
    root: str | Path = ".",
    extra_targets: Sequence[str] | None = None,
    max_lines: int = 120,
    line_numbers: bool = False,
    glob_pattern: str | None = None,
    exclude_patterns: Sequence[str] | None = None,
    with_deps: bool = False,
    deps_depth: int = 1,
    preserve_comments: bool = False,
    unfold_hints: bool = False,
) -> list[SliceResult]:
    """Slice files present in a unified diff, expanding ONLY symbols touched by changed hunks."""
    root_path = Path(root).resolve()
    is_file_root = root_path.is_file()
    file_hunks = parse_unified_diff(diff_text)
    extras = [t.strip() for t in (extra_targets or ()) if t.strip()]
    results: list[SliceResult] = []

    for rel in sorted(file_hunks.keys()):
        if glob_pattern and not fnmatch.fnmatch(Path(rel).name, glob_pattern):
            continue
        candidate = _resolve_diff_candidate(rel, root_path, is_file_root)
        if candidate is None:
            continue
        if exclude_patterns and matches_exclude(
            candidate,
            exclude_patterns,
            base_dir=root_path.parent if is_file_root else root_path,
        ):
            continue
        touched = symbols_for_line_ranges(candidate, file_hunks[rel])
        merged_targets: list[str] = []
        for t in [*touched, *extras]:
            if t not in merged_targets:
                merged_targets.append(t)
        results.append(
            slice_path(
                str(candidate),
                target=merged_targets or None,
                max_lines=max_lines,
                line_numbers=line_numbers,
                with_deps=with_deps,
                deps_depth=deps_depth,
                preserve_comments=preserve_comments,
                unfold_hints=unfold_hints,
            )
        )
    return results


def pack_results_to_budget(
    results: Sequence[SliceResult],
    max_tokens: int,
    *,
    priority_paths: set[str] | None = None,
    include_header: bool = True,
) -> BudgetPack:
    """Pack ``SliceResult`` objects into ``max_tokens`` deterministically, preserving priority files."""
    if max_tokens <= 0:
        raise ValueError("max_tokens must be a positive integer.")

    prio = priority_paths or set()
    ordered = sorted(
        enumerate(results),
        key=lambda item: (0 if item[1].path in prio else 1, item[0]),
    )

    included: list[SliceResult] = []
    omitted: list[str] = []
    truncated: list[str] = []
    used = 0

    for _, res in ordered:
        hdr = format_slice_header(res) if include_header else ""
        full_text = hdr + res.content
        cost = estimate_tokens(full_text)
        if used + cost <= max_tokens:
            included.append(res)
            used += cost
            continue

        remaining = max_tokens - used
        hdr_cost = estimate_tokens(hdr)
        body_budget_tokens = remaining - hdr_cost
        if body_budget_tokens >= _MIN_TRUNCATE_TOKENS:
            lines = res.content.splitlines()
            marker_reserve = 18  # tokens for truncation comment line
            char_limit = max(0, (body_budget_tokens - marker_reserve) * 4)
            kept: list[str] = []
            acc = 0
            for ln in lines:
                add_len = len(ln) + (1 if kept else 0)
                if acc + add_len > char_limit:
                    break
                kept.append(ln)
                acc += add_len
            if kept:
                note = f"# ... [truncated to fit token budget: {len(kept)}/{len(lines)} lines]"
                new_content = "\n".join([*kept, note])
                new_cost = estimate_tokens(hdr + new_content)
                if used + new_cost <= max_tokens:
                    included.append(
                        SliceResult(
                            path=res.path,
                            original_lines=res.original_lines,
                            sliced_lines=len(kept),
                            savings_percent=res.savings_percent,
                            content=new_content,
                        )
                    )
                    truncated.append(res.path)
                    used += new_cost
                    continue

        omitted.append(res.path)

    return BudgetPack(
        included=tuple(included),
        omitted=tuple(omitted),
        truncated=tuple(truncated),
        estimated_tokens=used,
        max_tokens=max_tokens,
    )
