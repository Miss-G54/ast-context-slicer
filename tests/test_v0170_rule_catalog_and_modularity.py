"""TDD tests for ast-context-slicer v0.17.0 canonical rule catalog & modular architecture."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest

from ast_context_slicer import (
    CONTEXT_GUARD_RULES,
    DEAD_CODE_SARIF_RULES,
    RULE_CATALOG,
    RuleSpec,
    __version__,
    format_rules_text,
    get_rule,
    list_rules,
)
from ast_context_slicer.cli import main as cli_main

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src" / "ast_context_slicer"
_RULE_ID_RE = re.compile(r"\bACS-(?:SEC|DEAD)-\d{3}\b")


def test_version_and_canonical_rule_catalog() -> None:
    semver = tuple(int(part) for part in __version__.split(".")[:3])
    assert semver >= (0, 17, 0)
    assert len(RULE_CATALOG) == 17
    assert all(isinstance(spec, RuleSpec) for spec in RULE_CATALOG)

    payload = list_rules()
    assert payload["version"] == __version__
    assert payload["engine"] == "ast-context-slicer"
    assert payload["rule_count"] == 17
    assert payload["categories"] == ["context-safety", "dead-code"]
    assert payload["severities"] == ["critical", "high", "medium"]

    sec_only = list_rules(category="context-safety")
    assert sec_only["rule_count"] == 15
    assert {r["rule_id"] for r in sec_only["rules"]} == {
        "ACS-SEC-001",
        "ACS-SEC-002",
        "ACS-SEC-003",
        "ACS-SEC-004",
        "ACS-SEC-005",
        "ACS-SEC-006",
        "ACS-SEC-007",
        "ACS-SEC-008",
        "ACS-SEC-009",
        "ACS-SEC-010",
        "ACS-SEC-011",
        "ACS-SEC-012",
        "ACS-SEC-013",
        "ACS-SEC-014",
        "ACS-SEC-015",
    }

    dead_only = list_rules(category="dead-code", severity="medium")
    assert dead_only["rule_count"] == 2
    assert {r["rule_id"] for r in dead_only["rules"]} == {"ACS-DEAD-001", "ACS-DEAD-002"}

    assert get_rule("acs-sec-004") is not None
    assert get_rule("acs-sec-004")["name"] == "CovertHtmlCommentInjection"
    assert get_rule("ACS-NOPE-999") is None


def test_context_guard_and_dead_code_sarif_parity() -> None:
    assert [r["id"] for r in CONTEXT_GUARD_RULES] == [
        "ACS-SEC-001",
        "ACS-SEC-002",
        "ACS-SEC-003",
        "ACS-SEC-004",
        "ACS-SEC-005",
        "ACS-SEC-006",
        "ACS-SEC-007",
        "ACS-SEC-008",
        "ACS-SEC-009",
        "ACS-SEC-010",
        "ACS-SEC-011",
        "ACS-SEC-012",
        "ACS-SEC-013",
        "ACS-SEC-014",
        "ACS-SEC-015",
    ]
    assert [r["id"] for r in DEAD_CODE_SARIF_RULES] == [
        "ACS-DEAD-001",
        "ACS-DEAD-002",
    ]


def test_cli_rules_text_and_json_offline(capsys: pytest.CaptureFixture[str]) -> None:
    rc_txt = cli_main(["--rules"])
    assert rc_txt == 0
    out_txt = capsys.readouterr().out
    assert f"ast-context-slicer v{__version__}" in out_txt
    for spec in RULE_CATALOG:
        assert spec.rule_id in out_txt

    rc_json = cli_main(["--rules", "--rule-category", "context-safety", "--json"])
    assert rc_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["rule_count"] == 15
    assert parsed["category_filter"] == "context-safety"

    rc_empty = cli_main(["--rules", "--rule-severity", "nonexistent"])
    assert rc_empty == 0
    assert "no rules matched" in capsys.readouterr().out
    assert "no rules matched" in format_rules_text(severity="nonexistent")


def test_ast_rule_completeness_across_src_catalog_and_readme() -> None:
    src_rule_ids: set[str] = set()
    for py_file in sorted(_SRC_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for match in _RULE_ID_RE.findall(node.value):
                    src_rule_ids.add(match)

    catalog_ids = {spec.rule_id for spec in RULE_CATALOG}
    assert src_rule_ids == catalog_ids

    readme_text = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for rid in sorted(catalog_ids):
        assert rid in readme_text, f"{rid} missing from README.md"


def test_refactored_modules_respect_modularity_ceiling() -> None:
    checked = (
        "rule_catalog.py",
        "tool_envelope_guard.py",
        "diff_context_guard.py",
        "persistence_collusion_guard.py",
        "agent_rules_guard.py",
        "pr_framing_guard.py",
        "hidden_markup_scanner.py",
        "notebook_context_scanner.py",
        "structured_context_scanner.py",
        "context_guard.py",
        "context_guard_patterns.py",
        "cli.py",
        "cli_graph_commands.py",
        "mcp_server.py",
        "mcp_specs.py",
        "mcp_dispatch.py",
    )
    for filename in checked:
        line_count = len((_SRC_DIR / filename).read_text(encoding="utf-8").splitlines())
        assert line_count <= 400, f"{filename} has {line_count} lines (> 400)"
