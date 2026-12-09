"""Tests for directory slicing, fallback target extraction, and module constant compaction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ast_context_slicer import (
    __version__,
    iter_source_files,
    slice_paths,
    slice_python_code,
    slice_text_fallback,
)
from ast_context_slicer.cli import main


def test_version_and_directory_discovery_filters_ignored_and_binary(tmp_path: Path):
    assert tuple(int(x) for x in __version__.split(".")[:2]) >= (0, 6)
    src = tmp_path / "pkg"
    (src / "__pycache__").mkdir(parents=True)
    (src / ".git").mkdir()
    (src / "sub").mkdir()

    (src / "a.py").write_text("def alpha() -> int:\n    return 1\n", encoding="utf-8")
    (src / "sub" / "b.kt").write_text("fun beta() { println(1) }\n", encoding="utf-8")
    (src / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (src / "__pycache__" / "a.cpython-312.pyc").write_bytes(b"\x00\x01")
    (src / ".git" / "config").write_text("[core]\n", encoding="utf-8")

    all_files = iter_source_files([src])
    assert [p.name for p in all_files] == ["a.py", "b.kt"]

    py_only = iter_source_files([src], glob_pattern="*.py")
    assert [p.name for p in py_only] == ["a.py"]

    results = slice_paths([src])
    assert len(results) == 2


def test_cli_directory_json_array_and_empty_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "one.py").write_text("def first():\n    x = 1\n    return x\n", encoding="utf-8")
    (d / "two.py").write_text("def second():\n    y = 2\n    return y\n", encoding="utf-8")

    rc = main([str(d), "-g", "*.py", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data, list)
    assert len(data) == 2
    assert {Path(item["path"]).name for item in data} == {"one.py", "two.py"}

    rc_single = main([str(d / "one.py"), "--json"])
    assert rc_single == 0
    single = json.loads(capsys.readouterr().out)
    assert isinstance(single, dict)
    assert single["path"].endswith("one.py")

    rc_empty = main([str(d), "-g", "*.rs"])
    assert rc_empty == 1
    assert "No matching source files" in capsys.readouterr().err


def test_fallback_ignores_comment_prose_and_expands_target_block():
    ts_code = """import { z } from 'zod';
// type note inside comment should not look like a declaration
* function fakeDocLine() should be ignored
export function keepClosed(a: number): number {
  const hidden = a * 99;
  return hidden;
}
export async function handleSync(id: string): Promise<boolean> {
  if (!id) {
    return false;
  }
  return true;
}
export class Helper {
  run() { return 7; }
}"""
    out = slice_text_fallback(ts_code, max_lines=5, line_numbers=True, target="handleSync")
    assert "L1: import { z } from 'zod';" in out
    assert "fakeDocLine" not in out
    assert "L2:" not in out
    assert "hidden = a * 99" not in out
    assert "L8: export async function handleSync(id: string): Promise<boolean> {" in out
    assert "L10:     return false;" in out
    assert "L14: export class Helper {" in out


def test_module_level_oversized_assign_compaction_respects_targets():
    big_entries = ", ".join(f"'k{i}': {i}" for i in range(40))
    py_code = f"""SMALL_PORT = 8080
HUGE_LOOKUP = {{{big_entries}}}


def build_data() -> dict:
    local_payload = {{{big_entries}}}
    return local_payload
"""
    outlined = slice_python_code(py_code)
    assert "SMALL_PORT = 8080" in outlined
    assert "HUGE_LOOKUP = ..." in outlined
    assert "'k39': 39" not in outlined

    targeted_var = slice_python_code(py_code, target="HUGE_LOOKUP")
    assert "'k39': 39" in targeted_var

    targeted_fn = slice_python_code(py_code, target="build_data")
    assert "local_payload = {" in targeted_fn
    assert "HUGE_LOOKUP = ..." in targeted_fn
