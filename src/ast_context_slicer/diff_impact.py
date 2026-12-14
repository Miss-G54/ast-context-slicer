"""Unified git-diff AST blast-radius analysis across modified symbols and affected files."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .diff_budget import (
    _ranges_overlap,
    _resolve_diff_candidate,
    parse_unified_diff,
    symbols_for_line_ranges,
)
from .discovery import iter_source_files, matches_exclude, read_source_text
from .impact import _classify_risk, analyze_impact
from .symbols import PYTHON_SUFFIXES

_RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class ChangedSymbolImpact:
    """Blast-radius summary for one symbol modified inside a diff."""

    file: str
    symbol: str
    risk_level: str
    direct_caller_count: int
    transitive_caller_count: int
    reference_count: int
    subclass_count: int
    affected_files: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DiffImpactReport:
    """Combined AST blast-radius report for an entire unified/git diff."""

    root: str
    depth: int
    risk_level: str
    changed_files: list[str]
    changed_symbols: list[str]
    affected_files: list[str]
    untouched_affected_files: list[str]
    recommended_tests: list[str]
    symbol_impacts: list[ChangedSymbolImpact]

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "depth": self.depth,
            "risk_level": self.risk_level,
            "changed_file_count": len(self.changed_files),
            "changed_symbol_count": len(self.changed_symbols),
            "affected_file_count": len(self.affected_files),
            "untouched_affected_file_count": len(self.untouched_affected_files),
            "changed_files": self.changed_files,
            "changed_symbols": self.changed_symbols,
            "affected_files": self.affected_files,
            "untouched_affected_files": self.untouched_affected_files,
            "recommended_tests": self.recommended_tests,
            "symbol_impacts": [item.to_dict() for item in self.symbol_impacts],
        }


def _is_test_path(rel_posix: str) -> bool:
    parts = Path(rel_posix).parts
    name = parts[-1] if parts else rel_posix
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    return any(p in {"tests", "test"} for p in parts[:-1])


def _extract_top_level_assigned_names(
    file_path: Path,
    ranges: Sequence[tuple[int, int]],
) -> list[str]:
    """Fallback for diff hunks touching module-level constants/assignments outside defs/classes."""
    try:
        tree = ast.parse(read_source_text(file_path))
    except (OSError, SyntaxError, ValueError):
        return []
    found: list[str] = []
    seen: set[str] = set()
    for stmt in tree.body:
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            continue
        start = getattr(stmt, "lineno", 0)
        end = getattr(stmt, "end_lineno", start) or start
        if not any(_ranges_overlap(start, end, r0, r1) for r0, r1 in ranges):
            continue
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        for tgt in targets:
            if isinstance(tgt, ast.Name) and tgt.id not in seen:
                seen.add(tgt.id)
                found.append(tgt.id)
    return found


def _discover_matching_test_files(
    root_path: Path,
    changed_files: Sequence[str],
    exclude: Sequence[str] | None,
) -> list[str]:
    stems = {Path(rel).stem for rel in changed_files if not _is_test_path(rel)}
    if not stems:
        return []
    wanted_names = {f"test_{s}.py" for s in stems} | {f"{s}_test.py" for s in stems}
    matches: list[str] = []
    for cand in iter_source_files([root_path], glob_pattern="*.py", exclude_patterns=exclude):
        if cand.name not in wanted_names:
            continue
        try:
            rel = cand.resolve().relative_to(root_path).as_posix()
        except ValueError:
            continue
        matches.append(rel)
    return matches


def analyze_diff_impact(
    diff_text: str,
    *,
    root: str | Path = ".",
    search_paths: Sequence[str | Path] | None = None,
    depth: int = 2,
    exclude: Sequence[str] | None = None,
    limit: int = 200,
) -> DiffImpactReport:
    """Identify Python symbols touched by ``diff_text`` and compute their combined blast radius."""
    raw_root = Path(root).resolve()
    is_file_root = raw_root.is_file()
    root_path = raw_root.parent if is_file_root else raw_root
    max_depth = max(1, min(int(depth or 2), 3))

    hunks_by_file = parse_unified_diff(diff_text)
    if not hunks_by_file:
        return DiffImpactReport(
            root=root_path.as_posix(),
            depth=max_depth,
            risk_level="none",
            changed_files=[],
            changed_symbols=[],
            affected_files=[],
            untouched_affected_files=[],
            recommended_tests=[],
            symbol_impacts=[],
        )

    scan_paths = list(search_paths) if search_paths else [root_path]
    changed_files: list[str] = []
    changed_symbols: list[str] = []
    symbol_impacts: list[ChangedSymbolImpact] = []
    all_affected: set[str] = set()
    total_hits = 0
    total_subclasses = 0
    merged_ref_counts: dict[str, int] = {}
    max_risk = "none"

    for rel_raw, ranges in sorted(hunks_by_file.items()):
        resolved = _resolve_diff_candidate(rel_raw, raw_root, is_file_root)
        if resolved is None:
            continue
        if exclude and matches_exclude(resolved, exclude, base_dir=root_path):
            continue
        try:
            rel_posix = resolved.relative_to(root_path).as_posix()
        except ValueError:
            rel_posix = resolved.as_posix()
        if rel_posix not in changed_files:
            changed_files.append(rel_posix)
        if resolved.suffix.lower() not in PYTHON_SUFFIXES:
            continue

        touched_syms = symbols_for_line_ranges(resolved, ranges)
        if not touched_syms:
            touched_syms = _extract_top_level_assigned_names(resolved, ranges)

        for sym in touched_syms:
            qualified = f"{rel_posix}::{sym}"
            if qualified in changed_symbols:
                continue
            changed_symbols.append(qualified)
            rep = analyze_impact(
                scan_paths,
                sym,
                root=root_path,
                glob_pattern="*.py",
                exclude=exclude,
                depth=max_depth,
                limit=limit,
            )
            all_affected.update(rep.affected_files)
            total_hits += rep.total_hits
            total_subclasses += len(rep.subclasses)
            for k, v in rep.reference_counts_by_kind.items():
                merged_ref_counts[k] = merged_ref_counts.get(k, 0) + v
            if _RISK_ORDER[rep.risk_level] > _RISK_ORDER[max_risk]:
                max_risk = rep.risk_level
            symbol_impacts.append(
                ChangedSymbolImpact(
                    file=rel_posix,
                    symbol=sym,
                    risk_level=rep.risk_level,
                    direct_caller_count=len(rep.direct_callers),
                    transitive_caller_count=len(rep.transitive_callers),
                    reference_count=len(rep.references),
                    subclass_count=len(rep.subclasses),
                    affected_files=list(rep.affected_files),
                )
            )

    changed_set = set(changed_files)
    affected_sorted = sorted(all_affected)
    untouched = [f for f in affected_sorted if f not in changed_set]

    agg_risk = _classify_risk(len(affected_sorted), total_hits, total_subclasses, merged_ref_counts)
    overall_risk = agg_risk if _RISK_ORDER[agg_risk] > _RISK_ORDER[max_risk] else max_risk

    rec_tests = {f for f in affected_sorted if _is_test_path(f)}
    rec_tests.update(_discover_matching_test_files(root_path, changed_files, exclude))

    return DiffImpactReport(
        root=root_path.as_posix(),
        depth=max_depth,
        risk_level=overall_risk,
        changed_files=sorted(changed_files),
        changed_symbols=changed_symbols,
        affected_files=affected_sorted,
        untouched_affected_files=untouched,
        recommended_tests=sorted(rec_tests),
        symbol_impacts=symbol_impacts,
    )


def format_diff_impact_text(report: DiffImpactReport) -> str:
    """Format a DiffImpactReport into compact agent-readable text."""
    lines = [
        (
            f"# Diff Impact: risk={report.risk_level} | changed_files={len(report.changed_files)} | "
            f"changed_symbols={len(report.changed_symbols)} | untouched_affected={len(report.untouched_affected_files)} | "
            f"depth={report.depth}"
        )
    ]
    if report.changed_files:
        lines.append("Changed files: " + ", ".join(report.changed_files))
    if report.untouched_affected_files:
        lines.append("Untouched affected files: " + ", ".join(report.untouched_affected_files))
    if report.recommended_tests:
        lines.append("Recommended tests: " + ", ".join(report.recommended_tests))
    for item in report.symbol_impacts:
        lines.append(
            f"  [{item.risk_level}] {item.file}::{item.symbol} "
            f"(callers={item.direct_caller_count}+{item.transitive_caller_count}t, "
            f"refs={item.reference_count}, subclasses={item.subclass_count}, "
            f"files={len(item.affected_files)})"
        )
    return "\n".join(lines)
