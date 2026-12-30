"""Command-line entrypoint for ``ast-slice``."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from ._version import __version__
from .cli_graph_commands import _resolve_graph_root, _run_graph_commands
from .cli_parser import build_parser
from .context_guard import sanitize_context_text
from .cross_deps import slice_with_cross_imports
from .diff_budget import estimate_tokens, pack_results_to_budget, run_git_diff, slice_from_diff
from .mcp_server import serve_stdio
from .rule_catalog import format_rules_text, list_rules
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


def main(argv: list[str] | None = None) -> int:
    """Run the ``ast-slice`` CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.mcp:
        return serve_stdio(root=args.root or ".")

    if getattr(args, "rules", False):
        cat = str(getattr(args, "rule_category", "") or "")
        sev = str(getattr(args, "rule_severity", "") or "")
        if args.json or args.manifest:
            print(json.dumps(list_rules(category=cat, severity=sev), ensure_ascii=False, indent=2))
        else:
            print(format_rules_text(category=cat, severity=sev))
        return 0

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
        or args.audit_rules
        or args.audit_git_meta
        or args.fail_on_injection
        or args.audit_pr_framing
        or args.sanitize_pr_framing
        or args.fail_on_framing
        or args.interrogate
        or args.read_handles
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
                notice = (
                    f"# [ast-context-slicer] Sanitized {len(sec_findings)} "
                    f"covert injection(s): {rule_ids}\n"
                )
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
        not diff_mode
        and len(args.paths) == 1
        and Path(args.paths[0]).is_file()
        and len(results) == 1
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


__all__ = ["_build_manifest_payload", "_resolve_graph_root", "build_parser", "main"]


if __name__ == "__main__":
    raise SystemExit(main())
