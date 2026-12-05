# AST Context Slicer (`ast-context-slicer`)

[![CI](https://github.com/Miss-G54/ast-context-slicer/actions/workflows/ci.yml/badge.svg)](https://github.com/Miss-G54/ast-context-slicer/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Zero-dependency Python AST & outline slicer designed to keep LLM coding agents fast, focused, and token-efficient.

Instead of loading hundreds of lines of boilerplate into context, `ast-context-slicer` collapses function and method bodies to `...` while keeping:
- signatures and type annotations,
- module, class, and function docstrings,
- class-level annotated attributes (`AnnAssign`), constants (`Assign`), and PEP 695 `type` aliases,
- full source bodies for one or more requested symbols (`-t func`, `-t ClassName`, `-t ClassName.method`),
- optional AST-accurate line ranges (`-n` / `--line-numbers`) on collapsed & expanded symbols.

Non-Python files (`.rs`, `.kt`, `.go`, `.ts`, `.js`, etc.) fall back to a compact signature/declaration outline (or bounded line truncation).

## Installation

Requires Python 3.10+.

```bash
pip install -e .
```

Or run directly without installation (`PYTHONPATH=src python3 -m ast_context_slicer.cli ...`).

## CLI Usage

```bash
# Structural outline of a Python file with original line ranges
ast-slice path/to/module.py -n

# Slice a directory tree recursively with a filename glob filter
ast-slice src/ -g "*.py" -n

# Expand multiple Python functions, Class.method targets, or non-Python blocks
ast-slice path/to/module.py -t helper -t Calculator.add
ast-slice app/Sync.kt -t handleSync -n

# Emit compact JSON metadata + sliced code
ast-slice path/to/module.py -t helper --json
ast-slice src/ -g "*.py" --json

# Omit the summary comment header
ast-slice path/to/module.py --no-header
```

## Python API

```python
from ast_context_slicer import slice_file, slice_python_code

outline = slice_python_code(source_code, line_numbers=True)
focused = slice_python_code(source_code, target=["helper", "Calculator.add"])
report_text = slice_file("path/to/module.py", target="helper", include_header=True)
```

## Measured Context Reduction

Measured recursively across the 34-file [`gguf-supply-chain-shield`](https://github.com/Miss-G54/gguf-supply-chain-shield) Python package (`ast-slice src/gguf_shield --json`):
- **Lines:** `6,500 -> 1,194` (**`-81.6%`**)
- **Characters:** `254,279 -> 62,236` (**`-75.5%`**)

## Development

```bash
pytest
ruff check src tests
```

## License

MIT
