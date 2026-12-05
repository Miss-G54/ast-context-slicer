"""AST Context Slicer package."""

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

__version__ = "0.4.0"
__all__ = [
    "OutlineTransformer",
    "SliceResult",
    "SymbolInfo",
    "__version__",
    "extract_symbols",
    "extract_symbols_from_paths",
    "iter_source_files",
    "slice_file",
    "slice_path",
    "slice_paths",
    "slice_python_code",
    "slice_text_fallback",
]
