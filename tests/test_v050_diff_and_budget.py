"""TDD tests for ast-context-slicer v0.5.0: diff-aware slicing and token-budget packing."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from ast_context_slicer import (
    estimate_tokens,
    pack_results_to_budget,
    parse_unified_diff,
    slice_from_diff,
    symbols_for_line_ranges,
)
from ast_context_slicer.cli import main
from ast_context_slicer.slicer import SliceResult

SAMPLE_PY = '''"""Demo service module."""


class Engine:
    """Core processor."""

    def untouched(self) -> int:
        x = 1
        y = 2
        return x + y

    def hot_method(self, value: int) -> int:
        scaled = value * 10
        return scaled + 1


def helper_alpha() -> str:
    msg = "alpha"
    return msg


def helper_beta() -> str:
    msg = "beta"
    return msg
'''


def test_parse_unified_diff_hunks_and_deletions() -> None:
    diff = (
        "diff --git a/src/app.py b/src/app.py\n"
        "--- a/src/app.py\n"
        "+++ b/src/app.py\n"
        "@@ -12,2 +13,1 @@ class Engine:\n"
        "-        scaled = value * 2\n"
        "+        scaled = value * 10\n"
        "@@ -22,3 +22,0 @@ def helper_beta():\n"
        "-    old = 1\n"
        "diff --git a/gone.py b/gone.py\n"
        "--- a/gone.py\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
        "-bye\n"
    )
    parsed = parse_unified_diff(diff)
    assert "src/app.py" in parsed
    assert "gone.py" not in parsed
    assert parsed["src/app.py"] == [(13, 13), (22, 22)]


def test_symbols_for_line_ranges_picks_innermost_method(tmp_path: Path) -> None:
    mod = tmp_path / "service.py"
    mod.write_text(SAMPLE_PY, encoding="utf-8")

    # Line 13 is inside Engine.hot_method; should expand Engine.hot_method, NOT whole Engine
    syms = symbols_for_line_ranges(mod, [(13, 13)])
    assert syms == ["Engine.hot_method"]

    diff = (
        "diff --git a/service.py b/service.py\n"
        "--- a/service.py\n"
        "+++ b/service.py\n"
        "@@ -13,1 +13,1 @@\n"
        "-        scaled = value * 2\n"
        "+        scaled = value * 10\n"
    )
    results = slice_from_diff(diff, root=tmp_path, line_numbers=True)
    assert len(results) == 1
    content = results[0].content
    assert "scaled = value * 10" in content
    assert "x = 1" not in content  # Engine.untouched stayed collapsed!
    assert 'msg = "alpha"' not in content  # helper_alpha stayed collapsed!


def test_pack_results_to_budget_respects_priority_and_omits() -> None:
    r1 = SliceResult("a.py", 100, 20, 80.0, "x" * 200)  # 50 tokens
    r2 = SliceResult("b.py", 100, 20, 80.0, "y" * 200)  # 50 tokens
    r3 = SliceResult("c.py", 100, 20, 80.0, "\n".join(f"line_{i} = {i}" for i in range(40)))

    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2

    pack = pack_results_to_budget([r1, r2, r3], max_tokens=70, priority_paths={"b.py"}, include_header=False)
    assert pack.included[0].path == "b.py"
    assert pack.estimated_tokens <= 70
    assert "c.py" in pack.omitted or "a.py" in pack.omitted


def test_cli_git_diff_and_max_tokens(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)

    mod = tmp_path / "service.py"
    mod.write_text(SAMPLE_PY, encoding="utf-8")
    other = tmp_path / "other.py"
    other.write_text("def keep_collapsed():\n    z = 999\n    return z\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    # Modify only helper_beta
    mod.write_text(SAMPLE_PY.replace('msg = "beta"', 'msg = "beta_v2"'), encoding="utf-8")

    rc = main([str(tmp_path), "--git-diff", "--no-header"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "beta_v2" in out
    assert "alpha" not in out.split("def helper_alpha", 1)[1].split("def helper_beta", 1)[0]
    assert "keep_collapsed" not in out

    # JSON budget packing across directory
    rc_b = main([str(tmp_path), "--max-tokens", "60", "--json"])
    assert rc_b == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["max_tokens"] == 60
    assert payload["estimated_tokens"] <= 60
    assert isinstance(payload["included"], list)
    assert isinstance(payload["omitted"], list)


def test_cli_diff_stdin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    import io

    mod = tmp_path / "service.py"
    mod.write_text(SAMPLE_PY, encoding="utf-8")
    diff = (
        "--- a/service.py\n"
        "+++ b/service.py\n"
        "@@ -18,1 +18,1 @@\n"
        '-    msg = "old"\n'
        '+    msg = "alpha"\n'
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(diff))
    rc = main([str(tmp_path), "--diff-stdin", "--no-header"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "msg = 'alpha'" in out
    assert "msg = 'beta'" not in out
