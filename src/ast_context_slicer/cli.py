"""Command-line entrypoint for ``ast-slice``."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from . import __version__
from .slicer import format_slice_header, slice_path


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
    parser.add_argument("path", help="Path to the source file to slice")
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
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the ``ast-slice`` CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = slice_path(
            args.path,
            target=args.target,
            max_lines=args.max_lines,
            line_numbers=args.line_numbers,
        )
    except (FileNotFoundError, OSError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    elif args.no_header:
        print(result.content)
    else:
        print(format_slice_header(result) + result.content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
