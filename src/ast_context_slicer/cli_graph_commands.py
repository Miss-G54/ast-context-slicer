"""Graph, security-audit, dead-code, and symbol-navigation CLI dispatch for ``ast-slice``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Protocol, TypeVar

from .callees import find_callees, find_subclasses, format_callees_text, format_subclasses_text
from .callers import find_callers, format_callers_text
from .context_guard import audit_agent_rules_paths, audit_context_paths, format_context_audit_text
from .dead_code import find_dead_symbols, format_dead_code_text
from .diff_budget import run_git_diff
from .diff_impact import analyze_diff_impact, format_diff_impact_text
from .git_meta_guard import audit_git_metadata_paths
from .impact import analyze_impact, format_impact_text
from .import_graph import analyze_import_graph, format_import_graph_text
from .interrogate import (
    format_interrogation_text,
    format_selective_read_text,
    interrogate_paths,
    read_selected_spans,
)
from .pr_framing_guard import (
    audit_pr_framing_file,
    audit_pr_framing_text,
    format_pr_framing_text,
)
from .references import find_references, format_references_text
from .symbol_nav import (
    find_definitions,
    format_definitions_text,
    format_navigation_text,
    navigate_symbol,
)


class _DictableHit(Protocol):
    def to_dict(self) -> dict[str, Any]: ...


_HitT = TypeVar("_HitT", bound=_DictableHit)


def _resolve_graph_root(explicit_root: str | None, paths: Sequence[str]) -> Path:
    if explicit_root:
        return Path(explicit_root).resolve()
    if len(paths) == 1 and Path(paths[0]).is_dir():
        return Path(paths[0]).resolve()
    return Path.cwd()


def _emit_symbol_hits(
    args: argparse.Namespace,
    flag_val: str,
    label_key: str,
    finder: Callable[..., Sequence[_HitT]],
    formatter: Callable[[str, Sequence[_HitT]], str],
    out_key: str,
) -> int:
    root_dir = _resolve_graph_root(args.root, args.paths)
    hits = finder(
        args.paths or ["."],
        flag_val,
        root=root_dir,
        glob_pattern=args.glob or "*.py",
        exclude=args.exclude,
    )
    if args.json or args.manifest:
        print(
            json.dumps(
                {label_key: flag_val, "count": len(hits), out_key: [h.to_dict() for h in hits]},
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(formatter(flag_val, hits))
    return 0


def _run_graph_commands(args: argparse.Namespace) -> int | None:
    if (
        getattr(args, "import_graph", False)
        or getattr(args, "cycles_only", False)
        or getattr(args, "fail_on_cycles", False)
    ):
        root_dir = _resolve_graph_root(args.root, args.paths)
        rep = analyze_import_graph(
            args.paths or ["."],
            root=root_dir,
            glob_pattern=args.glob or "*.py",
            exclude=args.exclude,
        )
        cycles_only = bool(getattr(args, "cycles_only", False))
        if args.json or args.manifest:
            print(json.dumps(rep.to_dict(cycles_only=cycles_only), ensure_ascii=False, indent=2))
        else:
            print(format_import_graph_text(rep, cycles_only=cycles_only))
        return 2 if (getattr(args, "fail_on_cycles", False) and rep.runtime_cycles) else 0

    if (
        getattr(args, "audit_pr_framing", False)
        or getattr(args, "sanitize_pr_framing", False)
        or getattr(args, "fail_on_framing", False)
    ):
        pr_mode = str(getattr(args, "pr_framing_mode", "tag") or "tag")
        if getattr(args, "pr_stdin", False):
            rep_pr = audit_pr_framing_text(sys.stdin.read(), path="<stdin>", mode=pr_mode)
        else:
            if len(args.paths) != 1:
                print(
                    "Error: --audit-pr-framing requires one PR description file path or --pr-stdin.",
                    file=sys.stderr,
                )
                return 1
            rep_pr = audit_pr_framing_file(args.paths[0], mode=pr_mode)
        if getattr(args, "sarif", False):
            print(json.dumps(rep_pr.to_sarif(), ensure_ascii=False, indent=2))
        elif args.json or args.manifest:
            print(json.dumps(rep_pr.to_dict(), ensure_ascii=False, indent=2))
        elif getattr(args, "sanitize_pr_framing", False):
            print(rep_pr.sanitized_text, end="" if rep_pr.sanitized_text.endswith("\n") else "\n")
        else:
            print(format_pr_framing_text(rep_pr))
        return 2 if (getattr(args, "fail_on_framing", False) and rep_pr.blocked) else 0

    if getattr(args, "audit_rules", False):
        root_dir = _resolve_graph_root(args.root, args.paths)
        rep = audit_agent_rules_paths(args.paths or ["."], root=root_dir, exclude=args.exclude)
        if getattr(args, "sarif", False):
            print(json.dumps(rep.to_sarif(), ensure_ascii=False, indent=2))
        elif args.json or args.manifest:
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_context_audit_text(rep))
        return 2 if (getattr(args, "fail_on_injection", False) and rep.blocked) else 0

    if getattr(args, "audit_git_meta", False):
        root_dir = _resolve_graph_root(args.root, args.paths)
        rep = audit_git_metadata_paths(args.paths or ["."], root=root_dir, exclude=args.exclude)
        if getattr(args, "sarif", False):
            print(json.dumps(rep.to_sarif(), ensure_ascii=False, indent=2))
        elif args.json or args.manifest:
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_context_audit_text(rep))
        return 2 if (getattr(args, "fail_on_injection", False) and rep.blocked) else 0

    if getattr(args, "audit_context", False) or getattr(args, "fail_on_injection", False):
        root_dir = _resolve_graph_root(args.root, args.paths)
        rep = audit_context_paths(
            args.paths or ["."],
            root=root_dir,
            glob_pattern=args.glob or None,
            exclude=args.exclude,
        )
        if getattr(args, "sarif", False):
            print(json.dumps(rep.to_sarif(), ensure_ascii=False, indent=2))
        elif args.json or args.manifest:
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_context_audit_text(rep))
        return 2 if (getattr(args, "fail_on_injection", False) and rep.blocked) else 0

    if getattr(args, "dead_code", False) or getattr(args, "fail_on_dead", False):
        root_dir = _resolve_graph_root(args.root, args.paths)
        rep = find_dead_symbols(
            args.paths or ["."],
            root=root_dir,
            glob_pattern=args.glob or "*.py",
            exclude=args.exclude,
            include_exports=bool(getattr(args, "include_exports", False)),
            include_methods=bool(getattr(args, "include_methods", False)),
            min_confidence=str(getattr(args, "dead_confidence", "medium") or "medium"),
        )
        if getattr(args, "sarif", False):
            print(json.dumps(rep.to_sarif(), ensure_ascii=False, indent=2))
        elif args.json or args.manifest:
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_dead_code_text(rep))
        return 2 if (getattr(args, "fail_on_dead", False) and rep.dead_symbols) else 0

    if getattr(args, "diff_impact", None) is not None:
        raw_ref = args.diff_impact or None
        raw_paths = list(args.paths)
        if not raw_paths and raw_ref and Path(raw_ref).exists():
            raw_paths = [raw_ref]
            raw_ref = None
        target_root = args.root or (raw_paths[0] if raw_paths else ".")
        diff_text = (
            sys.stdin.read()
            if getattr(args, "diff_stdin", False)
            else run_git_diff(root=target_root, ref=raw_ref)
        )
        rep = analyze_diff_impact(
            diff_text,
            root=target_root,
            search_paths=raw_paths or [target_root],
            depth=args.impact_depth,
            exclude=args.exclude,
        )
        if args.json or args.manifest:
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_diff_impact_text(rep))
        return 0

    if getattr(args, "impact", None):
        root_dir = _resolve_graph_root(args.root, args.paths)
        rep = analyze_impact(
            args.paths or ["."],
            args.impact,
            root=root_dir,
            glob_pattern=args.glob or "*.py",
            exclude=args.exclude,
            depth=args.impact_depth,
        )
        if args.json or args.manifest:
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_impact_text(rep))
        return 0

    if getattr(args, "define", None):
        root_dir = _resolve_graph_root(args.root, args.paths)
        defs = find_definitions(
            args.paths or ["."],
            args.define,
            root=root_dir,
            glob_pattern=args.glob or None,
            exclude=args.exclude,
            kind=getattr(args, "kind", None),
            limit=max(1, int(getattr(args, "nav_limit", 20) or 20)),
        )
        if args.json or args.manifest:
            print(
                json.dumps(
                    {
                        "query": args.define,
                        "count": len(defs),
                        "definitions": [d.to_dict() for d in defs],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(format_definitions_text(args.define, defs))
        return 0

    if getattr(args, "navigate", None):
        root_dir = _resolve_graph_root(args.root, args.paths)
        lim = max(1, int(getattr(args, "nav_limit", 20) or 20))
        dossier = navigate_symbol(
            args.paths or ["."],
            args.navigate,
            root=root_dir,
            glob_pattern=args.glob or None,
            exclude=args.exclude,
            max_defs=min(lim, 10),
            max_refs=lim,
            include_body=bool(getattr(args, "show_body", False)),
        )
        if args.json or args.manifest:
            print(json.dumps(dossier.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_navigation_text(dossier))
        return 0

    if getattr(args, "interrogate", False):
        root_dir = _resolve_graph_root(args.root, args.paths)
        cards = interrogate_paths(
            args.paths or ["."],
            root=root_dir,
            glob_pattern=args.glob or None,
            exclude=args.exclude,
            query=getattr(args, "interrogate_query", None),
        )
        if args.json or args.manifest:
            payload: object = cards[0].to_dict() if len(args.paths) == 1 and Path(args.paths[0]).is_file() and len(cards) == 1 else [c.to_dict() for c in cards]
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(format_interrogation_text(cards))
        return 0

    if getattr(args, "read_handles", None):
        if len(args.paths) != 1 or not Path(args.paths[0]).is_file():
            print("Error: --read-handles requires exactly one existing file path.", file=sys.stderr)
            return 1
        raw_handles: list[str] = []
        for item in args.read_handles:
            raw_handles.extend(part.strip() for part in str(item).split(",") if part.strip())
        try:
            res = read_selected_spans(
                args.paths[0],
                raw_handles,
                root=_resolve_graph_root(args.root, args.paths),
                max_tokens=args.max_tokens,
                sanitize_context=bool(getattr(args, "sanitize_context", False)),
                line_numbers=bool(getattr(args, "line_numbers", False)) or True,
            )
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if args.json or args.manifest:
            print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_selective_read_text(res))
        return 0

    if args.callers:
        return _emit_symbol_hits(args, args.callers, "symbol", find_callers, format_callers_text, "callers")
    if args.callees:
        return _emit_symbol_hits(args, args.callees, "symbol", find_callees, format_callees_text, "callees")
    if args.subclasses:
        return _emit_symbol_hits(
            args, args.subclasses, "base_class", find_subclasses, format_subclasses_text, "subclasses"
        )
    if args.references:
        return _emit_symbol_hits(
            args, args.references, "symbol", find_references, format_references_text, "references"
        )
    return None


__all__ = ["_emit_symbol_hits", "_resolve_graph_root", "_run_graph_commands"]
