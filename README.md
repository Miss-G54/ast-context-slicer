# AST Context Slicer (`ast-context-slicer`)

[![CI](https://github.com/Miss-G54/ast-context-slicer/actions/workflows/ci.yml/badge.svg)](https://github.com/Miss-G54/ast-context-slicer/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Zero-dependency Python AST & outline slicer designed to keep LLM coding agents fast, focused, and token-efficient.

Instead of loading hundreds of lines of boilerplate into context, `ast-context-slicer` collapses function and method bodies to `...` while keeping:
- signatures and type annotations,
- module, class, and function docstrings,
- class-level and module-level annotated attributes (`AnnAssign`, automatically compacting oversized literal tables to `...` unless targeted), constants (`Assign`), and PEP 695 `type` aliases,
- full source bodies for one or more requested symbols (`-t func`, `-t ClassName`, `-t ClassName.method`, plus `--only-matching` across directories),
- **same-file dependency expansion** (`--with-deps`, `--deps-depth N`) — walks Python AST references from targeted or diff-touched symbols to automatically expand local helper functions, `self.`/`cls.` methods, classes, and oversized constant tables (cycle-safe, respects shadowed local parameters),
- **diff-aware context slicing** (`--git-diff [REF]` / `--diff-stdin`) — parses unified diff hunks (supporting repo roots, subdirectories `ast-slice src/ --git-diff`, single files `ast-slice src/app.py --git-diff`, and quoted paths) and expands *only* the innermost modified functions/methods (Python AST + brace-tracked non-Python `.rs`/`.kt`/`.go`/`.ts`/`.c`/`.cpp`/`.sh`) while keeping sibling methods collapsed to `...`,
- **deterministic token-budget packing** (`--max-tokens N`, `chars/4` estimator) — packs priority slices to fit a strict token budget with graceful line-boundary truncation and an explicit manifest of omitted files,
- **agent-ready JSON manifest** (`--manifest`) — emits totals, per-file `estimated_tokens`, `byte_length`, symbol line spans, and sliced content in one envelope (compatible with `--max-tokens`),
- fast symbol index output (`--symbols` in plain text or `--json`),
- optional AST-accurate line ranges (`-n` / `--line-numbers`) on collapsed & expanded symbols.

Non-Python files (`.rs`, `.kt`, `.go`, `.ts`, `.js`, `.c`, `.h`, `.cpp`, `.hpp`, `.sh`, etc.) extract declarations (including `pub(crate)`, Go receiver methods, Kotlin `private`/`override`/`suspend`, C/C++ functions & namespaces incl. `Class::method` and Allman braces, POSIX/Bash shell functions) and multi-line target blocks with string and `//` / `/* ... */` comment-aware brace tracking.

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
ast-slice src/ -t Engine.run --only-matching -n
ast-slice app/Sync.kt -t handleSync -n

# List all symbols and line ranges (plain text or JSON)
ast-slice src/ --symbols
ast-slice src/ --symbols --json

# Diff-aware review: expand ONLY symbols modified relative to HEAD (or a branch/ref)
ast-slice --git-diff -n
ast-slice . --git-diff main...HEAD --max-tokens 4000
git diff -U0 | ast-slice . --diff-stdin --json

# Fit directory outline into a strict token budget (plain footer or JSON manifest)
ast-slice src/ --max-tokens 2500 --json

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
