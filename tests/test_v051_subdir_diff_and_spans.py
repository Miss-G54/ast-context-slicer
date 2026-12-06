"""v0.5.1 tests: subdirectory & single-file --git-diff, real fallback spans, and CLI --max-tokens."""
from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest

from ast_context_slicer.cli import main
from ast_context_slicer.diff_budget import parse_unified_diff, run_git_diff, slice_from_diff
from ast_context_slicer.fallback import extract_fallback_symbols
from ast_context_slicer.slicer import extract_symbols


def _init_git(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)


def test_subdir_and_single_file_git_diff(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _init_git(tmp_path)
    sub = tmp_path / "pkg"
    sub.mkdir()
    app = sub / "app.py"
    other = sub / "helper.py"
    outside = tmp_path / "root_mod.py"
    app.write_text("def a():\n    return 1\n\ndef b():\n    return 2\n", encoding="utf-8")
    other.write_text("def h():\n    return 3\n", encoding="utf-8")
    outside.write_text("def out():\n    return 4\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    # Modify inside sub/app.py, sub/helper.py, and outside/root_mod.py
    app.write_text("def a():\n    return 10\n\ndef b():\n    return 2\n", encoding="utf-8")
    other.write_text("def h():\n    return 30\n", encoding="utf-8")
    outside.write_text("def out():\n    return 40\n", encoding="utf-8")

    # 1. Subdirectory `--git-diff`: excludes outside root_mod.py cleanly
    assert main([str(sub), "--git-diff", "--no-header"]) == 0
    sub_out = capsys.readouterr().out
    assert "return 10" in sub_out
    assert "return 30" in sub_out
    assert "return 40" not in sub_out

    # 2. Single-file `--git-diff`: isolates strictly to pkg/app.py
    assert main([str(app), "--git-diff", "--no-header"]) == 0
    file_out = capsys.readouterr().out
    assert "return 10" in file_out
    assert "return 30" not in file_out

    # 3. Raw repo-root diff fed via `--diff-stdin` against subdir & file root
    root_diff = run_git_diff(tmp_path)
    sub_res = slice_from_diff(root_diff, root=sub)
    assert sorted(Path(r.path).name for r in sub_res) == ["app.py", "helper.py"]
    file_res = slice_from_diff(root_diff, root=app)
    assert [Path(r.path).name for r in file_res] == ["app.py"]


def test_fallback_brace_spans_and_non_python_git_diff(tmp_path: Path) -> None:
    rs_src = (
        "impl Store {\n"
        "    pub fn untouched(&self) -> i32 {\n"
        "        let a = 1;\n"
        "        a\n"
        "    }\n"
        "\n"
        "    pub fn modified(&self) -> i32 {\n"
        "        let x = 10;\n"
        "        x + 1\n"
        "    }\n"
        "}\n"
    )
    syms = extract_fallback_symbols(rs_src)
    span_map = {name: (s, e) for _, name, s, e in syms}
    assert span_map["Store"] == (1, 11)
    assert span_map["untouched"] == (2, 5)
    assert span_map["modified"] == (7, 10)

    _init_git(tmp_path)
    rs_file = tmp_path / "store.rs"
    rs_file.write_text(rs_src, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    # Edit inside modified() body (line 8), not its signature line 7
    rs_file.write_text(rs_src.replace("let x = 10;", "let x = 99;"), encoding="utf-8")
    diff = run_git_diff(tmp_path)
    res = slice_from_diff(diff, root=tmp_path)
    assert len(res) == 1
    assert "let x = 99;" in res[0].content
    assert "let a = 1;" not in res[0].content

    # Symbol spans also surface via extract_symbols()
    sym_infos = {s.name: (s.start_line, s.end_line) for s in extract_symbols(str(rs_file))}
    assert sym_infos["modified"] == (7, 10)


def test_quoted_diff_paths_and_cli_max_tokens_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    diff_with_quotes = (
        '--- "a/my module.py"\n'
        '+++ "b/my module.py"\n'
        "@@ -2,0 +2,1 @@\n"
        "+    x = 1\n"
    )
    parsed = parse_unified_diff(diff_with_quotes)
    assert parsed == {"my module.py": [(2, 2)]}

    # Invalid --max-tokens returns exit 1
    assert main([str(tmp_path), "--max-tokens", "0"]) == 1
    assert "positive integer" in capsys.readouterr().err

    # CLI --max-tokens + --json and plain budget footer with omitted file
    f1 = tmp_path / "alpha.py"
    f2 = tmp_path / "zeta.py"
    f1.write_text("def first():\n" + "    x = 1\n" * 6, encoding="utf-8")
    f2.write_text("def second():\n" + "    y = 2\n" * 18, encoding="utf-8")

    # Diff both files via stdin
    stdin_diff = (
        "--- a/alpha.py\n+++ b/alpha.py\n@@ -1 +1 @@\n+def first():\n"
        "--- a/zeta.py\n+++ b/zeta.py\n@@ -1 +1 @@\n+def second():\n"
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin_diff))
    assert main([str(tmp_path), "--diff-stdin", "--max-tokens", "40"]) == 0
    plain = capsys.readouterr().out
    assert "[Budget:" in plain
    assert "omitted" in plain

    monkeypatch.setattr("sys.stdin", io.StringIO(stdin_diff))
    assert main([str(tmp_path), "--diff-stdin", "--max-tokens", "40", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["max_tokens"] == 40
    assert payload["omitted"]
