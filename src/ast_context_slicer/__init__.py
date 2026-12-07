"""AST Context Slicer package."""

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
from .discovery import iter_source_files
from .fallback import slice_text_fallback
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

__version__ = "0.6.0"
__all__ = [
    "BudgetPack",
    "OutlineTransformer",
    "SliceResult",
    "SymbolInfo",
    "__version__",
    "estimate_tokens",
    "extract_symbols",
    "extract_symbols_from_paths",
    "iter_source_files",
    "pack_results_to_budget",
    "parse_unified_diff",
    "resolve_python_deps",
    "resolve_python_target_deps",
    "run_git_diff",
    "slice_file",
    "slice_from_diff",
    "slice_path",
    "slice_paths",
    "slice_python_code",
    "slice_text_fallback",
    "symbols_for_line_ranges",
]
