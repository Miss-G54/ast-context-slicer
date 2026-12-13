"""AST Context Slicer package."""

__version__ = "0.10.0"

from .callees import (
    CalleeHit,
    SubclassHit,
    find_callees,
    find_subclasses,
    format_callees_text,
    format_subclasses_text,
)
from .callers import CallerHit, find_callers, format_callers_text
from .cross_deps import (
    ImportBinding,
    discover_project_roots,
    extract_import_bindings,
    slice_with_cross_imports,
)
from .deps import resolve_python_deps, resolve_python_target_deps
from .diff_budget import (
    BudgetPack,
    estimate_tokens,
    pack_results_to_budget,
    parse_unified_diff,
    run_git_diff,
    slice_from_diff,
    symbols_for_line_ranges,
)
from .discovery import iter_source_files, matches_exclude
from .fallback import slice_text_fallback
from .mcp_server import AstSlicerMcpServer, serve_stdio
from .slicer import (
    OutlineTransformer,
    SliceResult,
    SymbolInfo,
    extract_symbols,
    extract_symbols_from_paths,
    slice_file,
    slice_path,
    slice_paths,
    slice_python_code,
)

__all__ = [
    "AstSlicerMcpServer",
    "BudgetPack",
    "CalleeHit",
    "CallerHit",
    "ImportBinding",
    "OutlineTransformer",
    "SliceResult",
    "SubclassHit",
    "SymbolInfo",
    "__version__",
    "discover_project_roots",
    "estimate_tokens",
    "extract_import_bindings",
    "extract_symbols",
    "extract_symbols_from_paths",
    "find_callees",
    "find_callers",
    "find_subclasses",
    "format_callees_text",
    "format_callers_text",
    "format_subclasses_text",
    "iter_source_files",
    "matches_exclude",
    "pack_results_to_budget",
    "parse_unified_diff",
    "resolve_python_deps",
    "resolve_python_target_deps",
    "run_git_diff",
    "serve_stdio",
    "slice_file",
    "slice_from_diff",
    "slice_path",
    "slice_paths",
    "slice_python_code",
    "slice_text_fallback",
    "slice_with_cross_imports",
    "symbols_for_line_ranges",
]
