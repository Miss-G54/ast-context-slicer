"""TDD tests for local Python import graph / cycle detection and diff blast-radius analysis."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

from ast_context_slicer.cli import main as cli_main
from ast_context_slicer.mcp_server import AstSlicerMcpServer


def _seed_cycle_package(root: Path) -> Path:
    pkg = root / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    # True runtime cycle: a.py <-> b.py
    (pkg / "a.py").write_text(
        "import os\n"
        "from .b import beta\n"
        "from .hub import shared\n\n"
        "def alpha() -> int:\n"
        "    return beta() + shared()\n",
        encoding="utf-8",
    )
    (pkg / "b.py").write_text(
        "from .a import alpha\n"
        "from .hub import shared\n\n"
        "def beta() -> int:\n"
        "    return shared()\n",
        encoding="utf-8",
    )
    # TYPE_CHECKING-guarded cycle: tc_one.py -> tc_two.py (runtime) and tc_two.py -> tc_one.py (TYPE_CHECKING)
    (pkg / "tc_one.py").write_text(
        "from .tc_two import Two\n\n"
        "class One:\n"
        "    child: Two\n",
        encoding="utf-8",
    )
    (pkg / "tc_two.py").write_text(
        "from typing import TYPE_CHECKING\n\n"
        "if TYPE_CHECKING:\n"
        "    from .tc_one import One\n"
        "else:\n"
        "    from .hub import shared\n\n"
        "class Two:\n"
        "    pass\n",
        encoding="utf-8",
    )
    # Lazy function-body cycle: lazy_x.py -> lazy_y.py (runtime), lazy_y.py -> lazy_x.py (lazy)
    (pkg / "lazy_x.py").write_text(
        "from .lazy_y import y_fn\n\n"
        "def x_fn() -> int:\n"
        "    return 1\n",
        encoding="utf-8",
    )
    (pkg / "lazy_y.py").write_text(
        "def y_fn() -> int:\n"
        "    from .lazy_x import x_fn\n"
        "    return x_fn()\n",
        encoding="utf-8",
    )
    # Central hub imported by multiple modules
    (pkg / "hub.py").write_text(
        "def shared() -> int:\n"
        "    return 42\n",
        encoding="utf-8",
    )
    # Orphan module (never imported, not a script entrypoint)
    (pkg / "orphan_mod.py").write_text(
        "from .hub import shared\n\n"
        "def unused_helper() -> int:\n"
        "    return shared()\n",
        encoding="utf-8",
    )
    # Script with __main__ guard (should NOT be flagged as orphan)
    (pkg / "runner.py").write_text(
        "from .hub import shared\n\n"
        "if __name__ == '__main__':\n"
        "    print(shared())\n",
        encoding="utf-8",
    )
    return pkg


def test_import_graph_runtime_vs_type_checking_and_lazy_cycles(tmp_path: Path) -> None:
    from ast_context_slicer.import_graph import analyze_import_graph, format_import_graph_text

    _seed_cycle_package(tmp_path)
    report = analyze_import_graph([tmp_path], root=tmp_path)

    assert report.module_count == 10
    assert report.edge_count >= 9
    # Only pkg/a.py <-> pkg/b.py is a runtime circular import!
    assert report.runtime_cycles == [["pkg/a.py", "pkg/b.py", "pkg/a.py"]]
    # all_cycles includes runtime, TYPE_CHECKING, and lazy cycles
    assert ["pkg/a.py", "pkg/b.py", "pkg/a.py"] in report.all_cycles
    assert ["pkg/tc_one.py", "pkg/tc_two.py", "pkg/tc_one.py"] in report.all_cycles
    assert ["pkg/lazy_x.py", "pkg/lazy_y.py", "pkg/lazy_x.py"] in report.all_cycles

    # Verify edge kinds: else branch under if TYPE_CHECKING is runtime!
    edge_map = {(e.source, e.target): e.kind for e in report.edges}
    assert edge_map[("pkg/a.py", "pkg/b.py")] == "runtime"
    assert edge_map[("pkg/tc_two.py", "pkg/tc_one.py")] == "type_checking"
    assert edge_map[("pkg/tc_two.py", "pkg/hub.py")] == "runtime"
    assert edge_map[("pkg/lazy_y.py", "pkg/lazy_x.py")] == "lazy"

    # Hub metrics: pkg/hub.py has the highest fan_in
    assert report.top_hubs[0].file == "pkg/hub.py"
    assert report.top_hubs[0].fan_in == 5
    assert report.top_hubs[0].fan_out == 0
    assert report.top_hubs[0].instability == 0.0

    # Orphans: orphan_mod.py is orphan, runner.py (__main__) and __init__.py are NOT
    assert "pkg/orphan_mod.py" in report.orphans
    assert "pkg/runner.py" not in report.orphans
    assert "pkg/__init__.py" not in report.orphans

    text = format_import_graph_text(report)
    assert "pkg/a.py -> pkg/b.py -> pkg/a.py" in text
    cycles_text = format_import_graph_text(report, cycles_only=True)
    assert "Runtime cycles (1):" in cycles_text


def test_import_graph_cli_and_fail_on_cycles_gate(tmp_path: Path, capsys) -> None:
    _seed_cycle_package(tmp_path)
    # Normal JSON run succeeds with rc=0
    rc_ok = cli_main(["--import-graph", "--json", str(tmp_path)])
    assert rc_ok == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["runtime_cycle_count"] == 1
    assert payload["runtime_cycles"] == [["pkg/a.py", "pkg/b.py", "pkg/a.py"]]

    # --fail-on-cycles returns exit code 2 when runtime circular imports exist
    rc_fail = cli_main(["--import-graph", "--cycles-only", "--fail-on-cycles", str(tmp_path)])
    assert rc_fail == 2
    out = capsys.readouterr().out
    assert "pkg/a.py -> pkg/b.py -> pkg/a.py" in out

    # Clean workspace returns 0 even with --fail-on-cycles
    clean = tmp_path / "clean_pkg"
    clean.mkdir()
    (clean / "base.py").write_text("X = 1\n", encoding="utf-8")
    (clean / "app.py").write_text("from base import X\n", encoding="utf-8")
    rc_clean = cli_main(["--import-graph", "--fail-on-cycles", str(clean)])
    assert rc_clean == 0
    capsys.readouterr()


def test_import_graph_mcp_and_jail(tmp_path: Path) -> None:
    _seed_cycle_package(tmp_path)
    srv = AstSlicerMcpServer(root=tmp_path)
    tools = {
        t["name"]
        for t in srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"][
            "tools"
        ]
    }
    assert "analyze_import_graph" in tools

    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "analyze_import_graph", "arguments": {"cycles_only": True}},
        }
    )
    assert resp["result"]["isError"] is False
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["runtime_cycle_count"] == 1
    assert "edges" not in data  # compact cycles_only mode

    esc = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "analyze_import_graph", "arguments": {"paths": ["../outside"]}},
        }
    )
    assert esc["result"]["isError"] is True


def _init_git_repo(root: Path) -> None:
    (root / "pricing.py").write_text(
        "DEFAULT_RATE = 0.2\n\n"
        "def compute_tax(amount: float) -> float:\n"
        "    return amount * DEFAULT_RATE\n\n"
        "class Ledger:\n"
        "    def post(self, total: float) -> float:\n"
        "        return compute_tax(total)\n",
        encoding="utf-8",
    )
    (root / "checkout.py").write_text(
        "from pricing import Ledger, compute_tax\n\n"
        "def run_checkout(amount: float) -> float:\n"
        "    return compute_tax(amount) + Ledger().post(amount)\n",
        encoding="utf-8",
    )
    (root / "api.py").write_text(
        "from checkout import run_checkout\n\n"
        "def checkout_endpoint(amount: float) -> float:\n"
        "    return run_checkout(amount)\n",
        encoding="utf-8",
    )
    tests_dir = root / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_pricing.py").write_text(
        "from pricing import compute_tax\n\n"
        "def test_tax() -> None:\n"
        "    assert compute_tax(10.0) == 2.0\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "ci@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "CI"], check=True)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)


def test_diff_impact_git_cli_stdin_and_mcp(tmp_path: Path, capsys, monkeypatch) -> None:
    from ast_context_slicer.diff_impact import analyze_diff_impact, format_diff_impact_text

    _init_git_repo(tmp_path)
    # Modify compute_tax in pricing.py
    (tmp_path / "pricing.py").write_text(
        "DEFAULT_RATE = 0.2\n\n"
        "def compute_tax(amount: float) -> float:\n"
        "    return round(amount * DEFAULT_RATE, 2)\n\n"
        "class Ledger:\n"
        "    def post(self, total: float) -> float:\n"
        "        return compute_tax(total)\n",
        encoding="utf-8",
    )
    diff_out = subprocess.check_output(
        ["git", "-C", str(tmp_path), "diff", "-U0", "HEAD"],
        text=True,
    )

    rep = analyze_diff_impact(diff_out, root=tmp_path, depth=2)
    assert rep.changed_files == ["pricing.py"]
    assert "pricing.py::compute_tax" in rep.changed_symbols
    assert "checkout.py" in rep.untouched_affected_files
    assert "api.py" in rep.untouched_affected_files
    assert "tests/test_pricing.py" in rep.recommended_tests
    assert rep.risk_level in ("medium", "high")

    txt = format_diff_impact_text(rep)
    assert "Diff Impact:" in txt
    assert "checkout.py" in txt

    # Empty diff -> none risk
    empty = analyze_diff_impact("", root=tmp_path)
    assert empty.risk_level == "none"
    assert empty.changed_files == []

    # CLI --diff-impact directly on git repo
    rc_git = cli_main(["--diff-impact", "--json", str(tmp_path)])
    assert rc_git == 0
    git_payload = json.loads(capsys.readouterr().out)
    assert git_payload["changed_files"] == ["pricing.py"]
    assert "checkout.py" in git_payload["untouched_affected_files"]

    # CLI --diff-stdin --diff-impact
    monkeypatch.setattr("sys.stdin", io.StringIO(diff_out))
    rc_stdin = cli_main(["--diff-stdin", "--diff-impact", "--json", str(tmp_path)])
    assert rc_stdin == 0
    stdin_payload = json.loads(capsys.readouterr().out)
    assert stdin_payload["changed_symbols"] == ["pricing.py::compute_tax"]

    # MCP analyze_diff_impact
    srv = AstSlicerMcpServer(root=tmp_path)
    tools = {
        t["name"]
        for t in srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"][
            "tools"
        ]
    }
    assert "analyze_diff_impact" in tools

    mcp_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "analyze_diff_impact", "arguments": {"depth": 2}},
        }
    )
    assert mcp_resp["result"]["isError"] is False
    mcp_payload = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert "api.py" in mcp_payload["untouched_affected_files"]
    assert "tests/test_pricing.py" in mcp_payload["recommended_tests"]

    # Bad git ref rejected
    bad_ref = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "analyze_diff_impact", "arguments": {"ref": "--exec=bad"}},
        }
    )
    assert bad_ref["result"]["isError"] is True


def test_top_level_exports() -> None:
    import ast_context_slicer as acs

    for name in (
        "analyze_impact",
        "analyze_import_graph",
        "analyze_diff_impact",
        "find_references",
        "ImportGraphReport",
        "DiffImpactReport",
        "ImpactReport",
    ):
        assert hasattr(acs, name), f"Missing top-level export: {name}"


def test_import_graph_star_import_not_type_checking_and_3node_cycle(tmp_path: Path) -> None:
    from ast_context_slicer.import_graph import analyze_import_graph

    pkg = tmp_path / "tri"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "x.py").write_text("from .y import *\n", encoding="utf-8")
    (pkg / "y.py").write_text(
        "from typing import TYPE_CHECKING\n"
        "if not TYPE_CHECKING:\n"
        "    from .z import z_val\n"
        "else:\n"
        "    from .x import x_val\n",
        encoding="utf-8",
    )
    (pkg / "z.py").write_text("from .x import x_val\nz_val = 1\n", encoding="utf-8")

    # Symlink escaping workspace root must be ignored safely
    outside = tmp_path / "outside_secret.py"
    outside.write_text("SECRET = 1\n", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "link.py").symlink_to(outside)

    rep = analyze_import_graph([pkg], root=tmp_path)
    assert rep.runtime_cycles == [["tri/x.py", "tri/y.py", "tri/z.py", "tri/x.py"]]
    edge_kinds = {(e.source, e.target): e.kind for e in rep.edges}
    assert edge_kinds[("tri/y.py", "tri/z.py")] == "runtime"
    assert edge_kinds[("tri/y.py", "tri/x.py")] == "type_checking"

    sub_rep = analyze_import_graph([sub], root=sub)
    assert sub_rep.module_count == 0


def test_diff_impact_module_constant_and_direct_path_cli(tmp_path: Path, capsys) -> None:
    _init_git_repo(tmp_path)
    # Modify ONLY top-level constant DEFAULT_RATE (outside functions/classes)
    (tmp_path / "pricing.py").write_text(
        "DEFAULT_RATE = 0.25\n\n"
        "def compute_tax(amount: float) -> float:\n"
        "    return amount * DEFAULT_RATE\n\n"
        "class Ledger:\n"
        "    def post(self, total: float) -> float:\n"
        "        return compute_tax(total)\n",
        encoding="utf-8",
    )
    # Verify `--diff-impact <path>` (path immediately after flag) works cleanly
    rc = cli_main(["--diff-impact", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "pricing.py::DEFAULT_RATE" in out
    assert "tests/test_pricing.py" in out


def test_discovery_skips_pep405_custom_virtualenvs_and_prunes_glob_dirs(tmp_path: Path) -> None:
    from ast_context_slicer.discovery import _should_prune_dir, iter_source_files

    (tmp_path / "app.py").write_text("X = 1\n", encoding="utf-8")
    custom_venv = tmp_path / "custom_tts_venv"
    (custom_venv / "lib" / "site-packages").mkdir(parents=True)
    (custom_venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (custom_venv / "lib" / "site-packages" / "dep.py").write_text("Y = 2\n", encoding="utf-8")

    ws = tmp_path / "workspaces" / "proj"
    ws.mkdir(parents=True)
    (ws / "junk.py").write_text("Z = 3\n", encoding="utf-8")

    # Custom PEP 405 virtualenv is skipped automatically even without -x
    files = iter_source_files([tmp_path], glob_pattern="*.py")
    rels = [p.relative_to(tmp_path).as_posix() for p in files]
    assert rels == ["app.py", "workspaces/proj/junk.py"]

    # Trailing `/*` or `/**` prunes the directory itself before descending
    assert _should_prune_dir(tmp_path / "workspaces", ("workspaces/*",), base_dir=tmp_path) is True
    assert _should_prune_dir(tmp_path / "workspaces", ("workspaces/**",), base_dir=tmp_path) is True
    assert _should_prune_dir(tmp_path / "workspaces", ("workspaces/*.py",), base_dir=tmp_path) is False

    pruned = iter_source_files([tmp_path], glob_pattern="*.py", exclude_patterns=["workspaces/*"])
    assert [p.relative_to(tmp_path).as_posix() for p in pruned] == ["app.py"]


