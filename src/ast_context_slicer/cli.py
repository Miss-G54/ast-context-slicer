"""Command-line entrypoint for ``ast-slice``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .callees import find_callees, find_subclasses, format_callees_text, format_subclasses_text
from .callers import find_callers, format_callers_text
from .cross_deps import slice_with_cross_imports
from .diff_budget import estimate_tokens, pack_results_to_budget, run_git_diff, slice_from_diff
from .impact import analyze_impact, format_impact_text
from .mcp_server import serve_stdio
from .references import find_references, format_references_text
from .slicer import (
    SliceResult,
    extract_symbols,
    extract_symbols_from_paths,
    format_slice_header,
    slice_paths,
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
        except OSError:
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


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ast-slice",
        description="Zero-dependency Python AST and text outline slicer for coding agents.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="One or more source files or directories (optional with --git-diff/--diff-stdin)",
    )
    parser.add_argument(
        "-g",
        "--glob",
        default=None,
        help="Optional filename glob filter when slicing directories (e.g. '*.py')",
    )
    parser.add_argument(
        "-x",
        "--exclude",
        action="append",
        default=None,
        metavar="GLOB",
        help="Exclude files/directories matching GLOB (e.g. 'test_*', '*_pb2.py'); repeatable",
    )
    parser.add_argument(
        "-t",
        "--target",
        action="append",
        default=None,
        help="Symbol name (func, ClassName, or ClassName.method) to keep in full; repeatable",
    )
    parser.add_argument(
        "--with-deps",
        action="store_true",
        help="Auto-expand same-file Python helpers/methods/tables referenced by target symbols",
    )
    parser.add_argument(
        "--deps-depth",
        type=int,
        default=None,
        metavar="N",
        help="Transitive hop limit for --with-deps (default: 1; implies --with-deps)",
    )
    parser.add_argument(
        "--resolve-imports",
        action="store_true",
        help="Expand locally imported Python modules/symbols referenced by entry file/targets",
    )
    parser.add_argument(
        "--imports-depth",
        type=int,
        default=None,
        metavar="N",
        help="Transitive hop limit for --resolve-imports (default: 1; implies --resolve-imports)",
    )
    parser.add_argument(
        "--root",
        default=None,
        metavar="DIR",
        help="Workspace root for --resolve-imports or --mcp server jail",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Start read-only stdio MCP JSON-RPC server jailed to --root (or current dir)",
    )
    parser.add_argument(
        "-m",
        "--max-lines",
        type=int,
        default=120,
        help="Maximum lines kept in non-Python fallback mode (default: 120)",
    )
    parser.add_argument(
        "-n",
        "--line-numbers",
        action="store_true",
        help="Annotate Python defs/classes with # Lstart-Lend and fallback lines with Lnum:",
    )
    parser.add_argument(
        "--no-header",
        action="store_true",
        help="Omit the summary comment header from plain output",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output instead of plain text",
    )
    parser.add_argument(
        "--manifest",
        action="store_true",
        help="Emit an agent-ready JSON manifest with token estimates, byte sizes, and symbol spans",
    )
    parser.add_argument(
        "--symbols",
        action="store_true",
        help="List extracted symbol names and line ranges instead of sliced code",
    )
    parser.add_argument(
        "--callers",
        default=None,
        metavar="SYMBOL",
        help="Find AST-verified Python call sites for SYMBOL (or Class.method) across paths",
    )
    parser.add_argument(
        "--callees",
        default=None,
        metavar="SYMBOL",
        help="Find AST-verified Python calls emitted inside SYMBOL (func, Class.method, or Class)",
    )
    parser.add_argument(
        "--subclasses",
        default=None,
        metavar="BASE_CLASS",
        help="Find Python classes inheriting directly from BASE_CLASS across paths",
    )
    parser.add_argument(
        "--references",
        default=None,
        metavar="SYMBOL",
        help="Find AST-verified Python references (imports, types, bases, decorators, calls) for SYMBOL",
    )
    parser.add_argument(
        "--impact",
        default=None,
        metavar="SYMBOL",
        help="Compute AST blast-radius report (direct/transitive callers, refs, subclasses) for SYMBOL",
    )
    parser.add_argument(
        "--impact-depth",
        type=int,
        default=2,
        metavar="N",
        help="Transitive caller hop depth for --impact (1-3, default: 2)",
    )
    parser.add_argument(
        "--only-matching",
        action="store_true",
        help="When --target is set, omit files that do not define any target symbol",
    )
    parser.add_argument(
        "--git-diff",
        nargs="?",
        const="",
        default=None,
        metavar="REF",
        help="Auto-expand only symbols touched by `git diff` (against HEAD or optional REF)",
    )
    parser.add_argument(
        "--diff-stdin",
        action="store_true",
        help="Read unified diff from stdin and auto-expand only touched symbols",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=None,
        help="Deterministic token budget cap (chars/4 estimator); truncates/omits gracefully",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the ``ast-slice`` CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.mcp:
        return serve_stdio(root=args.root or ".")
    if args.max_tokens is not None and args.max_tokens <= 0:
        print("Error: --max-tokens must be a positive integer.", file=sys.stderr)
        return 1
    if args.deps_depth is not None and args.deps_depth <= 0:
        print("Error: --deps-depth must be a positive integer.", file=sys.stderr)
        return 1
    if args.imports_depth is not None and args.imports_depth <= 0:
        print("Error: --imports-depth must be a positive integer.", file=sys.stderr)
        return 1
    use_deps = bool(args.with_deps or args.deps_depth is not None)
    deps_depth = args.deps_depth if args.deps_depth is not None else 1
    use_imports = bool(args.resolve_imports or args.imports_depth is not None)
    imports_depth = args.imports_depth if args.imports_depth is not None else 1

    diff_mode = args.git_diff is not None or args.diff_stdin
    graph_mode = bool(args.callers or args.callees or args.subclasses or args.references or args.impact)
    if not args.paths and not diff_mode and not graph_mode:
        parser.error("the following arguments are required: PATH (unless --git-diff/--diff-stdin)")

    if args.impact:
        root_dir = Path(args.root).resolve() if args.root else (
            Path(args.paths[0]).resolve() if len(args.paths) == 1 and Path(args.paths[0]).is_dir() else Path.cwd()
        )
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

    if args.symbols:
        try:
            symbols = extract_symbols_from_paths(
                args.paths or ["."],
                glob_pattern=args.glob,
                exclude_patterns=args.exclude,
            )
        except (FileNotFoundError, OSError) as err:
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

    for flag_val, label_key, finder, formatter, out_key in (
        (args.callers, "symbol", find_callers, format_callers_text, "callers"),
        (args.callees, "symbol", find_callees, format_callees_text, "callees"),
        (args.subclasses, "base_class", find_subclasses, format_subclasses_text, "subclasses"),
        (args.references, "symbol", find_references, format_references_text, "references"),
    ):
        if flag_val:
            root_dir = Path(args.root).resolve() if args.root else (
                Path(args.paths[0]).resolve() if len(args.paths) == 1 and Path(args.paths[0]).is_dir() else Path.cwd()
            )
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
            )
    except (FileNotFoundError, OSError, ValueError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    if not results:
        print("Error: No matching source files found.", file=sys.stderr)
        return 1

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


if __name__ == "__main__":
    raise SystemExit(main())
