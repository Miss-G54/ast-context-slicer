"""Tests for ast_context_slicer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ast_context_slicer import (
    slice_file,
    slice_python_code,
    slice_text_fallback,
)
from ast_context_slicer.cli import main

SAMPLE_PY = '''"""Sample module."""

import math


def helper(x: int) -> int:
    """Compute doubled value."""
    y = x * 2
    z = y + 1
    return z - 1


async def fetch_data(url: str) -> str:
    """Fetch remote payload."""
    step = url.strip()
    return step


class Calculator:
    """Math wrapper."""

    precision: int = 4

    def add(self, a: int, b: int) -> int:
        """Add two numbers."""
        total = a + b
        return total

    def multiply(self, a: int, b: int) -> int:
        total = a * b
        return total


class Other:
    def add(self, a: int) -> int:
        secret = 42
        return a + secret
'''


def test_python_outline_truncates_bodies_preserves_docstrings_and_annotations():
    sliced = slice_python_code(SAMPLE_PY)
    assert "def helper(x: int) -> int:" in sliced
    assert "Compute doubled value." in sliced
    assert "y = x * 2" not in sliced
    assert "async def fetch_data(url: str) -> str:" in sliced
    assert "step = url.strip()" not in sliced
    assert "precision: int = 4" in sliced
    assert "total = a + b" not in sliced


def test_target_symbol_expands_only_requested_function():
    sliced = slice_python_code(SAMPLE_PY, target="helper")
    assert "y = x * 2" in sliced
    assert "return z - 1" in sliced
    assert "step = url.strip()" not in sliced
    assert "total = a + b" not in sliced


def test_target_dotted_method_expands_only_matching_class_method():
    sliced = slice_python_code(SAMPLE_PY, target="Calculator.add")
    assert "total = a + b" in sliced
    assert "total = a * b" not in sliced
    assert "secret = 42" not in sliced


def test_target_class_expands_entire_class():
    sliced = slice_python_code(SAMPLE_PY, target="Calculator")
    assert "total = a + b" in sliced
    assert "total = a * b" in sliced
    assert "y = x * 2" not in sliced


def test_nested_class_is_sliced_properly():
    src = """class Outer:
    class Inner:
        def run(self) -> None:
            x = 123
"""
    sliced = slice_python_code(src)
    assert "class Inner:" in sliced
    assert "def run(self) -> None:" in sliced
    assert "x = 123" not in sliced


def test_syntax_error_falls_back_gracefully():
    bad = "def broken(:\n    pass\n"
    sliced = slice_python_code(bad)
    assert "AST Slicer Error" in sliced
    assert "def broken" in sliced


def test_text_fallback_extracts_signatures_and_truncates_plain_text():
    js_src = "\n".join(
        [
            "import { x } from 'mod';",
            "export function greet(name) {",
            "  const msg = 'hello';",
            "  return msg;",
            "}",
        ]
        + [f"const filler_{i} = {i};" for i in range(60)]
    )
    out = slice_text_fallback(js_src, max_lines=10)
    assert "export function greet" in out
    assert "const msg" not in out

    plain = "\n".join(f"line {i}" for i in range(40))
    plain_out = slice_text_fallback(plain, max_lines=10)
    assert "Truncated" in plain_out
    assert "40 lines total" in plain_out


def test_slice_file_header_and_no_header(tmp_path: Path):
    f = tmp_path / "demo.py"
    f.write_text(SAMPLE_PY, encoding="utf-8")

    with_header = slice_file(str(f))
    assert "# [AST Slicer: demo.py" in with_header
    assert "def helper" in with_header

    no_header = slice_file(str(f), include_header=False)
    assert "# [AST Slicer:" not in no_header
    assert "def helper" in no_header


def test_slice_file_missing_raises_file_not_found(tmp_path: Path):
    missing = tmp_path / "absent.py"
    with pytest.raises(FileNotFoundError):
        slice_file(str(missing))


def test_cli_json_no_header_and_missing_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    f = tmp_path / "mod.py"
    f.write_text(SAMPLE_PY, encoding="utf-8")

    rc = main([str(f), "-t", "helper", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["path"].endswith("mod.py")
    assert payload["original_lines"] > payload["sliced_lines"]
    assert "y = x * 2" in payload["content"]

    rc_no_hdr = main([str(f), "--no-header"])
    assert rc_no_hdr == 0
    out_plain = capsys.readouterr().out
    assert "# [AST Slicer:" not in out_plain

    rc_missing = main([str(tmp_path / "missing.py")])
    assert rc_missing == 1
    assert "not found" in capsys.readouterr().err.lower()


def test_cli_version_and_empty_python_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    from ast_context_slicer import __version__

    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out

    empty_py = tmp_path / "empty.py"
    empty_py.write_text("", encoding="utf-8")
    assert main([str(empty_py), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["original_lines"] == 0
    assert payload["sliced_lines"] == 0


def test_class_level_type_alias_preserved_on_py312_plus():
    import sys

    if sys.version_info < (3, 12):
        pytest.skip("PEP 695 type statement requires Python 3.12+")
    src = "class Box:\n    type ItemId = int\n    def get(self) -> int:\n        return 1\n"
    out = slice_python_code(src)
    assert "type ItemId = int" in out
    assert "return 1" not in out
