"""Command-line entrypoint for ``ast-slice``."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .slicer import extract_symbols_from_paths, format_slice_header, slice_paths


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
        nargs="+",
        metavar="PATH",
        help="One or more source files or directories to slice",
    )
    parser.add_argument(
        "-g",
        "--glob",
        default=None,
        help="Optional filename glob filter when slicing directories (e.g. '*.py')",
    )
    parser.add_argument(
        "-t",
        "--target",
        action="append",
        default=None,
        help="Symbol name (func, ClassName, or ClassName.method) to keep in full; repeatable",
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
        "--symbols",
        action="store_true",
        help="List extracted symbol names and line ranges instead of sliced code",
    )
    parser.add_argument(
        "--only-matching",
        action="store_true",
        help="When --target is set, omit files that do not define any target symbol",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the ``ast-slice`` CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.symbols:
        try:
            symbols = extract_symbols_from_paths(args.paths, glob_pattern=args.glob)
        except (FileNotFoundError, OSError) as err:
            print(f"Error: {err}", file=sys.stderr)
            return 1
        if args.json:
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

    try:
        results = slice_paths(
            args.paths,
            target=args.target,
            max_lines=args.max_lines,
            line_numbers=args.line_numbers,
            glob_pattern=args.glob,
            only_matching=args.only_matching,
        )
    except (FileNotFoundError, OSError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    if not results:
        print("Error: No matching source files found.", file=sys.stderr)
        return 1

    single_file_input = len(args.paths) == 1 and Path(args.paths[0]).is_file() and len(results) == 1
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
