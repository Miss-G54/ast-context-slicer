"""Command-line entrypoint for ``ast-slice``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any, Protocol, TypeVar


class _DictableHit(Protocol):
    def to_dict(self) -> dict[str, Any]: ...


_HitT = TypeVar("_HitT", bound=_DictableHit)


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

from ._version import __version__
from .callees import find_callees, find_subclasses, format_callees_text, format_subclasses_text
from .callers import find_callers, format_callers_text
from .cli_parser import build_parser
from .context_guard import audit_context_paths, format_context_audit_text, sanitize_context_text
from .cross_deps import slice_with_cross_imports
from .dead_code import find_dead_symbols, format_dead_code_text
from .diff_budget import estimate_tokens, pack_results_to_budget, run_git_diff, slice_from_diff
from .diff_impact import analyze_diff_impact, format_diff_impact_text
from .impact import analyze_impact, format_impact_text
from .import_graph import analyze_import_graph, format_import_graph_text
from .mcp_server import serve_stdio
from .references import find_references, format_references_text
from .slicer import (
    SliceResult,
    extract_symbols,
    extract_symbols_from_paths,
    format_slice_header,
    slice_paths,
)
from .symbol_nav import (
    find_definitions,
    format_definitions_text,
    format_navigation_text,
    navigate_symbol,
)


def _build_manifest_payload(results: Sequence[SliceResult]) -> dict[str, object]:
    files_payload: list[dict[str, object]] = []
    tot_orig = tot_sliced = tot_tokens = 0
    for res in results:
        toks = estimate_tokens(res.content)
        tot_orig += res.original_lines
        tot_sliced += res.sliced_lines
        tot_tokens += toks
        try:
            syms = [
                {
                    "kind": s.kind,
                    "name": s.name,
                    "start_line": s.start_line,
                    "end_line": s.end_line,
                }
                for s in extract_symbols(res.path)
            ]
        except (OSError, ValueError):
            syms = []
        files_payload.append(
            {
                **asdict(res),
                "estimated_tokens": toks,
                "byte_length": len(res.content.encode("utf-8")),
                "symbols": syms,
            }
        )
    return {
        "version": __version__,
        "total_files": len(files_payload),
        "total_original_lines": tot_orig,
        "total_sliced_lines": tot_sliced,
        "total_estimated_tokens": tot_tokens,
        "files": files_payload,
    }


def _resolve_graph_root(explicit_root: str | None, paths: Sequence[str]) -> Path:
    if explicit_root:
        return Path(explicit_root).resolve()
    if len(paths) == 1 and Path(paths[0]).is_dir():
        return Path(paths[0]).resolve()
    return Path.cwd()


def _validate_positive_flags(args: object) -> str | None:
    for flag, val in (
        ("--max-tokens", getattr(args, "max_tokens", None)),
        ("--deps-depth", getattr(args, "deps_depth", None)),
        ("--imports-depth", getattr(args, "imports_depth", None)),
        ("--max-lines", getattr(args, "max_lines", None)),
        ("--impact-depth", getattr(args, "impact_depth", None)),
    ):
        if val is not None and val <= 0:
            return f"Error: {flag} must be a positive integer."
    return None


def _run_graph_commands(args: argparse.Namespace) -> int | None:
    if (
        getattr(args, "import_graph", False)
        or getattr(args, "cycles_only", False)
        or getattr(args, "fail_on_cycles", False)
    ):
        root_dir = _resolve_graph_root(args.root, args.paths)  # type: ignore[attr-defined]
        rep = analyze_import_graph(
            args.paths or ["."],  # type: ignore[attr-defined]
            root=root_dir,
            glob_pattern=args.glob or "*.py",  # type: ignore[attr-defined]
            exclude=args.exclude,  # type: ignore[attr-defined]
        )
        cycles_only = bool(getattr(args, "cycles_only", False))
        if args.json or args.manifest:  # type: ignore[attr-defined]
            print(json.dumps(rep.to_dict(cycles_only=cycles_only), ensure_ascii=False, indent=2))
        else:
            print(format_import_graph_text(rep, cycles_only=cycles_only))
        return 2 if (getattr(args, "fail_on_cycles", False) and rep.runtime_cycles) else 0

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
        root_dir = _resolve_graph_root(args.root, args.paths)  # type: ignore[attr-defined]
        rep = find_dead_symbols(
            args.paths or ["."],  # type: ignore[attr-defined]
            root=root_dir,
            glob_pattern=args.glob or "*.py",  # type: ignore[attr-defined]
            exclude=args.exclude,  # type: ignore[attr-defined]
            include_exports=bool(getattr(args, "include_exports", False)),
            include_methods=bool(getattr(args, "include_methods", False)),
            min_confidence=str(getattr(args, "dead_confidence", "medium") or "medium"),
        )
        if getattr(args, "sarif", False):
            print(json.dumps(rep.to_sarif(), ensure_ascii=False, indent=2))
        elif args.json or args.manifest:  # type: ignore[attr-defined]
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_dead_code_text(rep))
        return 2 if (getattr(args, "fail_on_dead", False) and rep.dead_symbols) else 0

    if getattr(args, "diff_impact", None) is not None:
        raw_ref = args.diff_impact or None  # type: ignore[attr-defined]
        raw_paths = list(args.paths)  # type: ignore[attr-defined]
        if not raw_paths and raw_ref and Path(raw_ref).exists():
            raw_paths = [raw_ref]
            raw_ref = None
        target_root = args.root or (raw_paths[0] if raw_paths else ".")  # type: ignore[attr-defined]
        diff_text = (
            sys.stdin.read()
            if getattr(args, "diff_stdin", False)
            else run_git_diff(root=target_root, ref=raw_ref)
        )
        rep = analyze_diff_impact(
            diff_text,
            root=target_root,
            search_paths=raw_paths or [target_root],
            depth=args.impact_depth,  # type: ignore[attr-defined]
            exclude=args.exclude,  # type: ignore[attr-defined]
        )
        if args.json or args.manifest:  # type: ignore[attr-defined]
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(format_diff_impact_text(rep))
        return 0

    if getattr(args, "impact", None):
        root_dir = _resolve_graph_root(args.root, args.paths)  # type: ignore[attr-defined]
        rep = analyze_impact(
            args.paths or ["."],  # type: ignore[attr-defined]
            args.impact,  # type: ignore[attr-defined]
            root=root_dir,
            glob_pattern=args.glob or "*.py",  # type: ignore[attr-defined]
            exclude=args.exclude,  # type: ignore[attr-defined]
            depth=args.impact_depth,  # type: ignore[attr-defined]
        )
        if args.json or args.manifest:  # type: ignore[attr-defined]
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
                    {"query": args.define, "count": len(defs), "definitions": [d.to_dict() for d in defs]},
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


def main(argv: list[str] | None = None) -> int:
    """Run the ``ast-slice`` CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.mcp:
        return serve_stdio(root=args.root or ".")

    flag_err = _validate_positive_flags(args)
    if flag_err:
        print(flag_err, file=sys.stderr)
        return 1

    use_deps = bool(args.with_deps or args.deps_depth is not None)
    deps_depth = args.deps_depth if args.deps_depth is not None else 1
    use_imports = bool(args.resolve_imports or args.imports_depth is not None)
    imports_depth = args.imports_depth if args.imports_depth is not None else 1

    diff_mode = args.git_diff is not None or args.diff_stdin
    graph_mode = bool(
        args.define
        or args.navigate
        or args.callers
        or args.callees
        or args.subclasses
        or args.references
        or args.impact
        or args.import_graph
        or args.cycles_only
        or args.fail_on_cycles
        or args.dead_code
        or args.fail_on_dead
        or args.audit_context
        or args.fail_on_injection
        or args.diff_impact is not None
    )
    if not args.paths and not diff_mode and not graph_mode:
        parser.error("the following arguments are required: PATH (unless --git-diff/--diff-stdin)")

    if args.symbols:
        try:
            symbols = extract_symbols_from_paths(
                args.paths or ["."],
                glob_pattern=args.glob,
                exclude_patterns=args.exclude,
            )
        except (FileNotFoundError, OSError, ValueError) as err:
            print(f"Error: {err}", file=sys.stderr)
            return 1
        if args.json or args.manifest:
            print(json.dumps([asdict(s) for s in symbols], ensure_ascii=False, indent=2))
            return 0
        for sym in symbols:
            span = (
                f"L{sym.start_line}"
                if sym.start_line == sym.end_line
                else f"L{sym.start_line}-L{sym.end_line}"
            )
            print(f"{sym.path}:{span}\t{sym.kind}\t{sym.name}")
        return 0

    if graph_mode:
        try:
            rc = _run_graph_commands(args)
            if rc is not None:
                return rc
        except (FileNotFoundError, OSError, ValueError) as err:
            print(f"Error: {err}", file=sys.stderr)
            return 1

    try:
        if diff_mode:
            root = args.paths[0] if args.paths else "."
            diff_text = (
                sys.stdin.read()
                if args.diff_stdin
                else run_git_diff(root=root, ref=args.git_diff or None)
            )
            results = slice_from_diff(
                diff_text,
                root=root,
                extra_targets=args.target,
                max_lines=args.max_lines,
                line_numbers=args.line_numbers,
                glob_pattern=args.glob,
                exclude_patterns=args.exclude,
                with_deps=use_deps,
                deps_depth=deps_depth,
                preserve_comments=args.preserve_comments,
                unfold_hints=args.unfold_hints,
            )
        elif use_imports:
            results = []
            seen_paths: set[str] = set()
            for raw_p in args.paths:
                for res in slice_with_cross_imports(
                    raw_p,
                    target=args.target,
                    root=args.root,
                    imports_depth=imports_depth,
                    with_deps=use_deps,
                    deps_depth=deps_depth,
                    line_numbers=args.line_numbers,
                    max_lines=args.max_lines,
                    preserve_comments=args.preserve_comments,
                    unfold_hints=args.unfold_hints,
                ):
                    if res.path not in seen_paths:
                        seen_paths.add(res.path)
                        results.append(res)
        else:
            results = slice_paths(
                args.paths,
                target=args.target,
                max_lines=args.max_lines,
                line_numbers=args.line_numbers,
                glob_pattern=args.glob,
                exclude_patterns=args.exclude,
                only_matching=args.only_matching,
                with_deps=use_deps,
                deps_depth=deps_depth,
                preserve_comments=args.preserve_comments,
                unfold_hints=args.unfold_hints,
            )
    except (FileNotFoundError, OSError, ValueError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    if not results:
        print("Error: No matching source files found.", file=sys.stderr)
        return 1

    if getattr(args, "sanitize_context", False):
        sanitized_results: list[SliceResult] = []
        for res in results:
            cleaned, sec_findings = sanitize_context_text(res.content, path=res.path)
            if sec_findings:
                rule_ids = ", ".join(sorted({f.rule_id for f in sec_findings}))
                notice = f"# [ast-context-slicer] Sanitized {len(sec_findings)} covert injection(s): {rule_ids}\n"
                cleaned = notice + cleaned
            sanitized_results.append(
                SliceResult(
                    path=res.path,
                    original_lines=res.original_lines,
                    sliced_lines=len(cleaned.splitlines()),
                    savings_percent=res.savings_percent,
                    content=cleaned,
                )
            )
        results = sanitized_results

    if args.max_tokens is not None:
        pack = pack_results_to_budget(
            results,
            args.max_tokens,
            include_header=not args.no_header,
        )
        if args.manifest:
            payload = {
                **_build_manifest_payload(pack.included),
                "max_tokens": pack.max_tokens,
                "budget_estimated_tokens": pack.estimated_tokens,
                "truncated": list(pack.truncated),
                "omitted": list(pack.omitted),
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        if args.json:
            payload = {
                "max_tokens": pack.max_tokens,
                "estimated_tokens": pack.estimated_tokens,
                "included": [asdict(r) for r in pack.included],
                "truncated": list(pack.truncated),
                "omitted": list(pack.omitted),
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        rendered = [
            res.content if args.no_header else format_slice_header(res) + res.content
            for res in pack.included
        ]
        footer = f"# [Budget: {pack.estimated_tokens}/{pack.max_tokens} est. tokens"
        if pack.omitted:
            omitted_names = ", ".join(Path(p).name for p in pack.omitted)
            footer += f" | omitted ({len(pack.omitted)}): {omitted_names}"
        footer += "]"
        rendered.append(footer)
        print("\n\n".join(rendered))
        return 0

    if args.manifest:
        print(json.dumps(_build_manifest_payload(results), ensure_ascii=False, indent=2))
        return 0

    single_file_input = (
        not diff_mode and len(args.paths) == 1 and Path(args.paths[0]).is_file() and len(results) == 1
    )
    if args.json:
        payload = asdict(results[0]) if single_file_input else [asdict(r) for r in results]
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    rendered = [
        res.content if args.no_header else format_slice_header(res) + res.content
        for res in results
    ]
    print("\n\n".join(rendered))
    return 0


__all__ = ["_build_manifest_payload", "build_parser", "main"]


if __name__ == "__main__":
    raise SystemExit(main())
