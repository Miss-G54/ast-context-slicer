# AST Context Slicer (`ast-context-slicer`)

[![CI](https://github.com/Miss-G54/ast-context-slicer/actions/workflows/ci.yml/badge.svg)](https://github.com/Miss-G54/ast-context-slicer/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Zero-dependency Python AST & outline slicer designed to keep LLM coding agents fast, focused, and token-efficient.

Instead of loading hundreds of lines of boilerplate into context, `ast-context-slicer` collapses function and method bodies to `...` while keeping:
- signatures and type annotations,
- module, class, and function docstrings,
- class-level annotated attributes (`AnnAssign`),
- full source bodies for any requested symbol (`func`, `ClassName`, or `ClassName.method`).

Non-Python files fall back to a compact signature/declaration outline (or bounded line truncation).

## Installation

Requires Python 3.10+.

```bash
pip install -e .
```

Or run directly without installation (`PYTHONPATH=src python3 -m ast_context_slicer.cli ...`).

## CLI Usage

```bash
# Structural outline of a Python file
ast-slice path/to/module.py

# Expand a single function or Class.method while keeping the rest collapsed
ast-slice path/to/module.py -t Calculator.add

# Emit compact JSON metadata + sliced code
ast-slice path/to/module.py -t helper --json

# Omit the summary comment header
ast-slice path/to/module.py --no-header
```

## Python API

```python
from ast_context_slicer import slice_file, slice_python_code

outline = slice_python_code(source_code)
focused = slice_python_code(source_code, target="Calculator.add")
report_text = slice_file("path/to/module.py", target="helper", include_header=True)
```

## Development

```bash
pytest
ruff check src tests
```

## License

MIT
