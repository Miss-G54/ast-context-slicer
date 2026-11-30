"""AST Context Slicer package."""

from .slicer import (
    OutlineTransformer,
    SliceResult,
    slice_file,
    slice_python_code,
    slice_text_fallback,
)

__version__ = "0.1.0"
__all__ = [
    "OutlineTransformer",
    "SliceResult",
    "__version__",
    "slice_file",
    "slice_python_code",
    "slice_text_fallback",
]
