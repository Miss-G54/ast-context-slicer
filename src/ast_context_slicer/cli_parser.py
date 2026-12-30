"""Argparse CLI parser definition for ``ast-slice``."""

from __future__ import annotations

import argparse

from ._version import __version__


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
        "--preserve-comments",
        action="store_true",
        help="Slice Python by source spans to preserve formatting and comments (hides folded body comments)",
    )
    parser.add_argument(
        "--unfold-hints",
        action="store_true",
        help="Emit # unfold: <symbol> (Lstart-Lend, NL) | calls: ... hints on folded bodies (implies --preserve-comments)",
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
        "--define",
        default=None,
        metavar="SYMBOL",
        help="Multi-language go-to-definition lookup for SYMBOL with signature and docstring hover",
    )
    parser.add_argument(
        "--navigate",
        default=None,
        metavar="SYMBOL",
        help="One-shot SWELSP symbol dossier (definition, hover, callers, callees, refs, subclasses)",
    )
    parser.add_argument(
        "--kind",
        default=None,
        metavar="KIND",
        help="Optional symbol kind filter for --define (e.g. class, method, def, fn, struct)",
    )
    parser.add_argument(
        "--show-body",
        action="store_true",
        help="Include primary definition source excerpt in --navigate output",
    )
    parser.add_argument(
        "--nav-limit",
        type=int,
        default=20,
        metavar="N",
        help="Maximum definitions/references returned by --define or --navigate (default: 20)",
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
        help="Transitive caller hop depth for --impact / --diff-impact (1-3, default: 2)",
    )
    parser.add_argument(
        "--import-graph",
        action="store_true",
        help="Analyze local Python module import graph, circular imports, hubs, and orphans",
    )
    parser.add_argument(
        "--cycles-only",
        action="store_true",
        help="Show only detected circular imports (implies --import-graph)",
    )
    parser.add_argument(
        "--fail-on-cycles",
        action="store_true",
        help="Exit with code 2 if runtime circular imports are detected (implies --import-graph)",
    )
    parser.add_argument(
        "--dead-code",
        action="store_true",
        help="Detect unreferenced Python functions, classes, and private methods across paths",
    )
    parser.add_argument(
        "--include-exports",
        action="store_true",
        help="Include __all__ / pyproject entrypoint symbols when running --dead-code",
    )
    parser.add_argument(
        "--include-methods",
        action="store_true",
        help="Include public class methods (in addition to private _methods) in --dead-code",
    )
    parser.add_argument(
        "--dead-confidence",
        choices=("medium", "high"),
        default="medium",
        help="Minimum confidence threshold for --dead-code findings (default: medium)",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help="Emit SARIF 2.1.0 JSON report (supported with --dead-code and --audit-context)",
    )
    parser.add_argument(
        "--fail-on-dead",
        action="store_true",
        help="Exit with code 2 if unused symbols are detected (implies --dead-code)",
    )
    parser.add_argument(
        "--audit-context",
        action="store_true",
        help="Audit source/doc files for invisible Trojan Source, Unicode Tag stego, ANSI, and covert HTML-comment injections (ACS-SEC-001..004)",
    )
    parser.add_argument(
        "--fail-on-injection",
        action="store_true",
        help="Exit with code 2 if covert context injections are detected (implies --audit-context)",
    )
    parser.add_argument(
        "--sanitize-context",
        action="store_true",
        help="Neutralize invisible BiDi/Unicode-Tag/ANSI stego and covert HTML-comment injections in sliced output",
    )
    parser.add_argument(
        "--audit-rules",
        action="store_true",
        help="Audit AI agent instruction/rules files (.cursorrules, CLAUDE.md, AGENTS.md, copilot-instructions.md, SKILL.md) for ACS-SEC-001..007",
    )
    parser.add_argument(
        "--audit-git-meta",
        action="store_true",
        help="Zero-execution audit of Git refs, commit/reflog subjects, .git/config, .gitmodules, and filenames (ACS-SEC-015)",
    )
    parser.add_argument(
        "--audit-pr-framing",
        action="store_true",
        help="Audit a PR description file (or --pr-stdin) for unsupported review-biasing framing claims (ACS-SEC-010)",
    )
    parser.add_argument(
        "--sanitize-pr-framing",
        action="store_true",
        help="Output PR description with unsupported framing claims selectively neutralized while keeping technical context",
    )
    parser.add_argument(
        "--pr-framing-mode",
        choices=("tag", "strip"),
        default="tag",
        help="Selective neutralization mode for --audit-pr-framing / --sanitize-pr-framing (default: tag)",
    )
    parser.add_argument(
        "--pr-stdin",
        action="store_true",
        help="Read PR description text from stdin for --audit-pr-framing / --sanitize-pr-framing",
    )
    parser.add_argument(
        "--fail-on-framing",
        action="store_true",
        help="Exit with code 2 if a high/critical PR framing claim bundle is detected (implies --audit-pr-framing)",
    )
    parser.add_argument(
        "--rules",
        action="store_true",
        help="Print the canonical ACS-* security & dead-code rule catalog offline (combine with --json)",
    )
    parser.add_argument(
        "--rule-category",
        default="",
        metavar="CAT",
        help="Filter --rules output by category (e.g. context-safety, dead-code)",
    )
    parser.add_argument(
        "--rule-severity",
        default="",
        metavar="SEV",
        help="Filter --rules output by severity (e.g. critical, high, medium)",
    )
    parser.add_argument(
        "--diff-impact",
        nargs="?",
        const="",
        default=None,
        metavar="REF",
        help="Compute AST blast-radius for symbols touched by git diff (or --diff-stdin)",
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
        "--interrogate",
        action="store_true",
        help="ITR Phase 1: emit compact structural observation cards with typed handles before reading raw content",
    )
    parser.add_argument(
        "--interrogate-query",
        default=None,
        metavar="QUERY",
        help="Optional keyword focus to rank recommended_reads first during --interrogate",
    )
    parser.add_argument(
        "--read-handles",
        action="append",
        default=None,
        metavar="HANDLE",
        help="ITR Phase 2: selectively read handles (sym:, span:L1-L20, json:a.b, sec:Heading); repeatable or comma-separated",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=None,
        help="Deterministic token budget cap (chars/4 estimator); truncates/omits gracefully",
    )
    return parser
