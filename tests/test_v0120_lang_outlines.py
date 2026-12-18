"""Tests for ast-context-slicer v0.12.0: Rust/Go/TS/C# language profiles & token benchmark."""

from __future__ import annotations

from pathlib import Path

from ast_context_slicer import __version__
from ast_context_slicer.fallback import extract_fallback_symbols, slice_text_fallback
from ast_context_slicer.slicer import slice_path
from ast_context_slicer.symbols import extract_symbols


def test_rust_lifetimes_raw_strings_and_macros(tmp_path: Path) -> None:
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (0, 12, 0)
    rs_src = """use std::fmt;

pub(crate) struct Cache<'a> {
    name: &'a str,
}

macro_rules! log_event {
    ($x:expr) => { println!("{}", $x); };
}

pub const fn parse_slice<'a>(s: &'a str) -> &'a str {
    let raw = r#"{"fake": "brace }"#;
    let ch = '}';
    if ch == '}' {
        return raw;
    }
    s
}

impl<'a> Cache<'a> {
    pub fn label(&self) -> &'a str {
        self.name
    }
}
"""
    p = tmp_path / "cache.rs"
    p.write_text(rs_src, encoding="utf-8")
    syms = {s.name: (s.kind, s.start_line, s.end_line) for s in extract_symbols(str(p))}
    assert "Cache" in syms
    assert "log_event" in syms
    assert "parse_slice" in syms
    # Rust lifetime `'a` must NOT swallow `{` -> block must close at line 18!
    assert syms["parse_slice"][2] > syms["parse_slice"][1]

    sliced = slice_path(str(p), max_lines=5, target="parse_slice")
    assert 'let raw = r#"{"fake": "brace }"#;' in sliced.content
    assert "return raw;" in sliced.content


def test_go_multiline_imports_generics_and_backticks(tmp_path: Path) -> None:
    go_src = """package demo

import (
    "fmt"
    "strings"
)

type Box[T any] struct {
    Val T
}

func (b *Box[T]) Render(prefix string) string {
    tpl := `line1 {
    line2 }`
    return fmt.Sprintf("%s:%s", prefix, strings.TrimSpace(tpl))
}
"""
    p = tmp_path / "box.go"
    p.write_text(go_src, encoding="utf-8")
    syms = {s.name for s in extract_symbols(str(p))}
    assert {"Box", "Render"} <= syms

    out = slice_text_fallback(go_src, max_lines=10, suffix=".go")
    assert '"fmt"' in out
    assert '"strings"' in out


def test_ts_arrows_and_class_methods() -> None:
    ts_src = """export const fetchUser = async (id: string) => {
  const tpl = `hello ${id} { }`;
  return tpl;
};

export class Service {
  constructor(private readonly base: string) {
    this.base = base;
  }

  async loadProfile(uid: string): Promise<string> {
    return this.base + uid;
  }
}
"""
    syms = {name for _, name, _, _ in extract_fallback_symbols(ts_src, suffix=".ts")}
    assert {"fetchUser", "Service", "constructor", "loadProfile"} <= syms


def test_csharp_records_file_scoped_namespace_and_verbatim_strings() -> None:
    cs_src = """using System;

namespace Acme.Tools.Engine;

public sealed record AuditEntry(string Id, int Code);

public partial class Auditor {
    public event Action OnFlush;

    public string Format(AuditEntry e) {
        var s = @"verbatim ""{ }"" string";
        return e.Id + s;
    }

    public int Count() => 42;
}
"""
    syms = {name for _, name, _, _ in extract_fallback_symbols(cs_src, suffix=".cs")}
    assert {"Acme.Tools.Engine", "AuditEntry", "Auditor", "OnFlush", "Format", "Count"} <= syms


def test_token_benchmark_proves_multi_x_savings() -> None:
    import sys

    bench_dir = str(Path(__file__).resolve().parents[1] / "benchmarks")
    if bench_dir not in sys.path:
        sys.path.insert(0, bench_dir)
    import bench_tokens

    rows = bench_tokens.run_benchmark()
    assert len(rows) == 5
    for r in rows:
        assert r["outline_ratio_x"] >= 2.5, f"Low outline savings for {r}"
        assert r["target_ratio_x"] >= 2.0, f"Low target savings for {r}"
