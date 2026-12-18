#!/usr/bin/env python3
"""Reproducible multi-language token-savings benchmark for ast-context-slicer v0.12.0.

Measures raw vs outline vs targeted-symbol token budgets (3x-10x+ compression) across
Python, Rust, Go, TypeScript, and C# without external dependencies.
"""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

from ast_context_slicer.diff_budget import estimate_tokens
from ast_context_slicer.slicer import slice_path


def _generate_corpus(root: Path) -> list[tuple[str, Path, str]]:
    """Generate realistic multi-hundred-line source fixtures in 5 languages."""
    py_lines = ["from __future__ import annotations\n", "import math\n\n"]
    for i in range(18):
        py_lines.append(
            f"def compute_metric_{i}(values: list[float], scale: float = 1.0) -> float:\n"
            f'    """Compute scaled metric #{i}."""\n'
            f"    acc = 0.0\n"
            f"    peak = 0.0\n"
            f"    for idx, val in enumerate(values):\n"
            f"        step = math.sin(val + idx) * scale\n"
            f"        delta = math.cos(val - idx) * 0.25\n"
            f"        acc += step + delta\n"
            f"        if acc > peak:\n"
            f"            peak = acc\n"
            f"        if acc > 1000.0:\n"
            f"            acc = acc * 0.5\n"
            f"        elif acc < -1000.0:\n"
            f"            acc = acc * 0.25\n"
            f"    baseline = peak * 0.1 if peak > 0 else 0.0\n"
            f"    return round(acc + baseline, 4)\n\n"
        )
    py_p = root / "metrics.py"
    py_p.write_text("".join(py_lines), encoding="utf-8")

    rs_lines = ["use std::collections::HashMap;\n\n", "pub(crate) struct Engine<'a> {\n    label: &'a str,\n}\n\n"]
    for i in range(16):
        rs_lines.append(
            f"pub fn process_frame_{i}<'a>(input: &'a str, table: &mut HashMap<String, usize>) -> usize {{\n"
            f'    let raw = r#"{{brace}} literal"#;\n'
            f"    let mut total = input.len() + raw.len();\n"
            f"    for ch in input.chars() {{\n"
            f"        if ch == 'x' {{ total += 1; }}\n"
            f"    }}\n"
            f"    table.insert(format!(\"k{i}\"), total);\n"
            f"    total\n"
            f"}}\n\n"
        )
    rs_p = root / "engine.rs"
    rs_p.write_text("".join(rs_lines), encoding="utf-8")

    go_lines = ['package pipeline\n\nimport (\n\t"fmt"\n\t"strings"\n)\n\n', "type Worker[T any] struct {\n\tID string\n}\n\n"]
    for i in range(16):
        go_lines.append(
            f"func (w *Worker[T]) ExecuteTask{i}(payload string) string {{\n"
            f"\ttpl := `multi-line\n{{raw}} template`\n"
            f"\tcleaned := strings.TrimSpace(payload)\n"
            f"\tif len(cleaned) == 0 {{\n"
            f"\t\treturn tpl\n"
            f"\t}}\n"
            f'\treturn fmt.Sprintf("%s:%d:%s", w.ID, {i}, cleaned)\n'
            f"}}\n\n"
        )
    go_p = root / "worker.go"
    go_p.write_text("".join(go_lines), encoding="utf-8")

    ts_lines = ['import { EventEmitter } from "events";\n\n', "export class TelemetryClient {\n"]
    for i in range(15):
        ts_lines.append(
            f"  async sendBatch{i}(items: string[]): Promise<number> {{\n"
            f"    const note = `batch {{nested}} {i}`;\n"
            f"    let count = 0;\n"
            f"    for (const item of items) {{\n"
            f"      if (item.length > 0) count += note.length;\n"
            f"    }}\n"
            f"    return count;\n"
            f"  }}\n\n"
        )
    ts_lines.append("}\n\nexport const buildClient = (url: string) => {\n  return url.trim();\n};\n")
    ts_p = root / "telemetry.ts"
    ts_p.write_text("".join(ts_lines), encoding="utf-8")

    cs_lines = ["using System;\nusing System.Collections.Generic;\n\nnamespace GemiTins.Core.Runtime;\n\n", "public sealed record JobSpec(string Id, int Priority);\n\n", "public partial class Scheduler {\n"]
    for i in range(15):
        cs_lines.append(
            f"    public int DispatchJob{i}(JobSpec spec) {{\n"
            f'        var banner = @"quoted ""{{brace}}"" text";\n'
            f"        var score = spec.Priority + banner.Length;\n"
            f"        for (var k = 0; k < 4; k++) {{\n"
            f"            score += k * {i};\n"
            f"        }}\n"
            f"        return score;\n"
            f"    }}\n\n"
        )
    cs_lines.append("    public string Label(JobSpec s) => s.Id;\n}\n")
    cs_p = root / "Scheduler.cs"
    cs_p.write_text("".join(cs_lines), encoding="utf-8")

    return [
        ("Python", py_p, "compute_metric_7"),
        ("Rust", rs_p, "process_frame_7"),
        ("Go", go_p, "ExecuteTask7"),
        ("TypeScript", ts_p, "sendBatch7"),
        ("C#", cs_p, "DispatchJob7"),
    ]


def run_benchmark() -> list[dict[str, Any]]:
    """Run outline & targeted-symbol token compression benchmark across 5 languages."""
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as td:
        for lang, path, target_sym in _generate_corpus(Path(td)):
            raw = path.read_text(encoding="utf-8")
            raw_tok = max(1, estimate_tokens(raw))
            out_res = slice_path(str(path), max_lines=40)
            tgt_res = slice_path(str(path), max_lines=40, target=target_sym)
            out_tok = max(1, estimate_tokens(out_res.content))
            tgt_tok = max(1, estimate_tokens(tgt_res.content))
            rows.append(
                {
                    "language": lang,
                    "file": path.name,
                    "raw_lines": out_res.original_lines,
                    "raw_tokens": raw_tok,
                    "outline_tokens": out_tok,
                    "outline_ratio_x": round(raw_tok / out_tok, 2),
                    "target_symbol": target_sym,
                    "target_tokens": tgt_tok,
                    "target_ratio_x": round(raw_tok / tgt_tok, 2),
                }
            )
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Multi-language token-savings benchmark for ast-context-slicer.")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = ap.parse_args(argv)
    rows = run_benchmark()
    if args.as_json:
        print(json.dumps({"results": rows}, indent=2))
    else:
        print("| Language | Raw Lines | Raw Tokens | Outline Tokens | Outline Savings | Target Tokens | Target Savings |")
        print("|---|---:|---:|---:|---:|---:|---:|")
        for r in rows:
            print(
                f"| {r['language']} | {r['raw_lines']} | {r['raw_tokens']} | "
                f"{r['outline_tokens']} | **{r['outline_ratio_x']}x** | "
                f"{r['target_tokens']} | **{r['target_ratio_x']}x** |"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
