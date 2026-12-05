"""TDD tests for v0.4.0: AnnAssign compaction, multi-line fallback targets, --symbols, --only-matching."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ast_context_slicer import (
    extract_symbols,
    slice_python_code,
    slice_text_fallback,
)
from ast_context_slicer.cli import main


def test_oversized_annotated_assign_compaction_and_target_override():
    big_items = ", ".join(f"'k{i}': {i}" for i in range(40))
    py_code = f"""PORT: int = 8080
HUGE_MAP: dict[str, int] = {{{big_items}}}


class Config:
    SMALL_TAG: str = "ok"
    BIG_TABLE: dict[str, int] = {{{big_items}}}
"""
    outlined = slice_python_code(py_code)
    assert "PORT: int = 8080" in outlined
    assert "HUGE_MAP: dict[str, int] = ..." in outlined
    assert "BIG_TABLE: dict[str, int] = ..." in outlined
    assert "'k39': 39" not in outlined

    targeted = slice_python_code(py_code, target="HUGE_MAP")
    assert "'k39': 39" in targeted
    assert "BIG_TABLE: dict[str, int] = ..." in targeted


def test_fallback_multiline_rust_kotlin_go_targets_and_quoted_braces():
    rust_code = """use std::io;

pub(crate) async fn handle_batch(
    id: u64,
    label: &str,
) -> Result<usize, io::Error> {
    let tricky = "closing brace } inside string"; // } comment brace
    let count = id as usize + tricky.len();
    Ok(count)
}

pub(super) struct Metrics {
    pub total: usize,
}
"""
    out = slice_text_fallback(rust_code, max_lines=5, line_numbers=True, target="handle_batch")
    assert "L3: pub(crate) async fn handle_batch(" in out
    assert "L6: ) -> Result<usize, io::Error> {" in out
    assert 'closing brace } inside string' in out
    assert "L9:     Ok(count)" in out
    assert "L10: }" in out
    assert "L12: pub(super) struct Metrics {" in out

    go_code = """package api

func (s *Server) HandleHealth(
    code int,
) int {
    msg := "}"
    _ = msg
    return code
}

func IgnoreMe() {
    panic("nope")
}
"""
    go_out = slice_text_fallback(go_code, max_lines=4, target="HandleHealth")
    assert "func (s *Server) HandleHealth(" in go_out
    assert "return code" in go_out
    assert 'panic("nope")' not in go_out

    kt_code = """package vault

private suspend fun syncVault(
    id: String
): Boolean {
    val marker = "}"
    return id.isNotEmpty() && marker == "}"
}

override fun onCleared() {
    println("bye")
}
"""
    kt_out = slice_text_fallback(kt_code, max_lines=4, target="syncVault")
    assert "private suspend fun syncVault(" in kt_out
    assert "return id.isNotEmpty()" in kt_out
    assert 'println("bye")' not in kt_out


def test_extract_symbols_and_cli_symbols_and_only_matching(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    py_file = tmp_path / "service.py"
    py_file.write_text(
        "class Engine:\n"
        "    async def run(self) -> int:\n"
        "        return 1\n\n"
        "def helper() -> str:\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    other_file = tmp_path / "other.py"
    other_file.write_text("def unrelated() -> None:\n    pass\n", encoding="utf-8")

    syms = extract_symbols(str(py_file))
    names = [(s.kind, s.name, s.start_line, s.end_line) for s in syms]
    assert ("class", "Engine", 1, 3) in names
    assert ("async def", "Engine.run", 2, 3) in names
    assert ("def", "helper", 5, 6) in names

    # CLI --symbols --json
    assert main([str(py_file), "--symbols", "--json"]) == 0
    sym_json = json.loads(capsys.readouterr().out)
    assert any(item["name"] == "Engine.run" for item in sym_json)

    # CLI --symbols plain
    assert main([str(py_file), "--symbols"]) == 0
    sym_txt = capsys.readouterr().out
    assert "Engine.run" in sym_txt and "L2-L3" in sym_txt

    # CLI --only-matching skips other.py when targeting Engine.run
    assert main([str(tmp_path), "-t", "Engine.run", "--only-matching", "--json"]) == 0
    matched = json.loads(capsys.readouterr().out)
    assert len(matched) == 1
    assert Path(matched[0]["path"]).name == "service.py"

    # Non-Python symbol extraction & --only-matching on Rust file
    rs_file = tmp_path / "net.rs"
    rs_file.write_text(
        'pub(crate) fn bind_port() {\n    let s = "\\\"}\\\"";\n    println!("{}", s);\n}\n',
        encoding="utf-8",
    )
    rs_syms = extract_symbols(str(rs_file))
    assert any(s.name == "bind_port" and s.kind == "fn" for s in rs_syms)
    assert main([str(tmp_path), "-t", "bind_port", "--only-matching", "--json"]) == 0
    matched_rs = json.loads(capsys.readouterr().out)
    assert len(matched_rs) == 1 and Path(matched_rs[0]["path"]).name == "net.rs"

    # Error path on missing path with --symbols
    assert main([str(tmp_path / "does_not_exist.py"), "--symbols"]) == 1
    assert "Error:" in capsys.readouterr().err
