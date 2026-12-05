"""AST Context Slicer package."""

from .discovery import iter_source_files
from .fallback import slice_text_fallback
from .slicer import (
    OutlineTransformer,
    SliceResult,
    slice_file,
    slice_path,
    slice_paths,
    slice_python_code,
)

__version__ = "0.3.0"
__all__ = [
    "OutlineTransformer",
    "SliceResult",
    "__version__",
    "iter_source_files",
    "slice_file",
    "slice_path",
    "slice_paths",
    "slice_python_code",
    "slice_text_fallback",
]
