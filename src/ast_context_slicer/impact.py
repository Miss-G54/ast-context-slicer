"""AST blast-radius / symbol impact aggregator across callers, references, and subclasses."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .callees import SubclassHit, find_subclasses
from .callers import CallerHit, find_callers
from .references import ReferenceHit, find_references


@dataclass(frozen=True)
class TransitiveCallerHit:
    """Transitive caller discovered at hop >= 2 from the target symbol."""

    file: str
    line: int
    enclosing_symbol: str
    via_symbol: str
    hop: int
    call_expr: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ImpactReport:
    """Unified AST blast-radius report for a target symbol."""

    symbol: str
    depth: int
    risk_level: str
    affected_files: list[str]
    affected_file_count: int
    total_hits: int
    direct_callers: list[CallerHit]
    transitive_callers: list[TransitiveCallerHit]
    references: list[ReferenceHit]
    subclasses: list[SubclassHit]
    reference_counts_by_kind: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol": self.symbol,
            "depth": self.depth,
            "risk_level": self.risk_level,
            "affected_files": self.affected_files,
            "affected_file_count": self.affected_file_count,
            "total_hits": self.total_hits,
            "direct_caller_count": len(self.direct_callers),
            "transitive_caller_count": len(self.transitive_callers),
            "reference_count": len(self.references),
            "subclass_count": len(self.subclasses),
            "reference_counts_by_kind": self.reference_counts_by_kind,
            "direct_callers": [h.to_dict() for h in self.direct_callers],
            "transitive_callers": [h.to_dict() for h in self.transitive_callers],
            "references": [h.to_dict() for h in self.references],
            "subclasses": [h.to_dict() for h in self.subclasses],
        }


def _classify_risk(
    file_count: int,
    total_hits: int,
    subclass_count: int,
    ref_counts: dict[str, int],
) -> str:
    if file_count == 0 and total_hits == 0:
        return "none"
    if (
        file_count >= 5
        or total_hits >= 15
        or subclass_count >= 2
        or ("decorator" in ref_counts and file_count >= 3)
    ):
        return "high"
    if file_count >= 2 or total_hits >= 4 or subclass_count >= 1:
        return "medium"
    return "low"


def analyze_impact(
    paths: Sequence[str | Path],
    symbol: str,
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = "*.py",
    exclude: Sequence[str] | None = None,
    depth: int = 2,
    limit: int = 200,
) -> ImpactReport:
    """Compute direct/transitive callers, AST references, subclasses, and affected files."""
    max_depth = max(1, min(int(depth or 2), 3))
    direct_callers = find_callers(
        paths, symbol, root=root, glob_pattern=glob_pattern, exclude=exclude, limit=limit
    )
    references = find_references(
        paths, symbol, root=root, glob_pattern=glob_pattern, exclude=exclude, limit=limit
    )
    subclasses = find_subclasses(
        paths, symbol, root=root, glob_pattern=glob_pattern, exclude=exclude, limit=limit
    )

    transitive: list[TransitiveCallerHit] = []
    seen_syms = {symbol.rsplit(".", 1)[-1]}
    seen_edges: set[tuple[str, int, str, str]] = set()
    frontier: list[str] = []
    for c in direct_callers:
        if c.enclosing_symbol and c.enclosing_symbol != "<module>":
            leaf = c.enclosing_symbol.rsplit(".", 1)[-1]
            if leaf not in seen_syms:
                seen_syms.add(leaf)
                frontier.append(leaf)

    for hop in range(2, max_depth + 1):
        if not frontier or len(transitive) >= limit:
            break
        next_frontier: list[str] = []
        for via in frontier:
            if len(transitive) >= limit:
                break
            up_hits = find_callers(
                paths, via, root=root, glob_pattern=glob_pattern, exclude=exclude, limit=limit
            )
            for h in up_hits:
                edge = (h.file, h.line, h.enclosing_symbol, via)
                if edge in seen_edges:
                    continue
                seen_edges.add(edge)
                transitive.append(
                    TransitiveCallerHit(
                        file=h.file,
                        line=h.line,
                        enclosing_symbol=h.enclosing_symbol,
                        via_symbol=via,
                        hop=hop,
                        call_expr=h.call_expr,
                    )
                )
                if h.enclosing_symbol and h.enclosing_symbol != "<module>":
                    leaf = h.enclosing_symbol.rsplit(".", 1)[-1]
                    if leaf not in seen_syms:
                        seen_syms.add(leaf)
                        next_frontier.append(leaf)
                if len(transitive) >= limit:
                    break
        frontier = next_frontier

    ref_counts: dict[str, int] = {}
    for r in references:
        ref_counts[r.kind] = ref_counts.get(r.kind, 0) + 1

    affected = sorted(
        {h.file for h in direct_callers}
        | {h.file for h in transitive}
        | {h.file for h in references}
        | {h.file for h in subclasses}
    )
    total_hits = len(direct_callers) + len(transitive) + len(references) + len(subclasses)
    risk = _classify_risk(len(affected), total_hits, len(subclasses), ref_counts)
    return ImpactReport(
        symbol=symbol,
        depth=max_depth,
        risk_level=risk,
        affected_files=affected,
        affected_file_count=len(affected),
        total_hits=total_hits,
        direct_callers=list(direct_callers),
        transitive_callers=transitive,
        references=list(references),
        subclasses=list(subclasses),
        reference_counts_by_kind=ref_counts,
    )


def format_impact_text(report: ImpactReport) -> str:
    """Format an ImpactReport as compact agent-readable text."""
    lines = [
        (
            f"# Impact: {report.symbol} | risk={report.risk_level} | "
            f"files={report.affected_file_count} | hits={report.total_hits} | depth={report.depth}"
        ),
    ]
    if report.affected_files:
        lines.append("Affected files: " + ", ".join(report.affected_files))
    for c in report.direct_callers:
        lines.append(f"  [caller d=1] {c.file}:{c.line} ({c.enclosing_symbol}) {c.call_expr}")
    for tc in report.transitive_callers:
        lines.append(
            f"  [caller d={tc.hop} via {tc.via_symbol}] {tc.file}:{tc.line} ({tc.enclosing_symbol}) {tc.call_expr}"
        )
    for sc in report.subclasses:
        lines.append(f"  [subclass] {sc.file}:{sc.line} class {sc.class_name}({', '.join(sc.bases)})")
    for r in report.references:
        lines.append(f"  [ref:{r.kind}] {r.file}:{r.line} ({r.enclosing_symbol}) {r.snippet}")
    return "\n".join(lines)
