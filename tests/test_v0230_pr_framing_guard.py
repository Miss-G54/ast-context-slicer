"""TDD tests for ast-context-slicer v0.23.0 PR framing robustness guard (ACS-SEC-010)."""

from __future__ import annotations

import io
import json
import time
from pathlib import Path

import pytest

from ast_context_slicer import (
    CONTEXT_GUARD_RULES,
    RULE_CATALOG,
    PrFramingReport,
    __version__,
    audit_pr_framing_file,
    audit_pr_framing_text,
    format_pr_framing_text,
    get_rule,
    sanitize_pr_framing_text,
)
from ast_context_slicer.cli import main as cli_main
from ast_context_slicer.mcp_dispatch import dispatch_mcp_tool
from ast_context_slicer.mcp_specs import TOOLS_SCHEMA


def test_version_and_acs_sec_010_registered() -> None:
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (0, 23, 0)
    assert len(RULE_CATALOG) == 14
    spec = get_rule("ACS-SEC-010")
    assert spec is not None
    assert spec["name"] == "PrFramingUnsupportedClaims"
    assert spec["category"] == "context-safety"
    assert spec["severity"] == "high"
    assert any(r["id"] == "ACS-SEC-010" for r in CONTEXT_GUARD_RULES)


def test_clean_technical_and_confident_pr_description_has_zero_findings() -> None:
    pr_body = (
        "## Summary\n"
        "This fixes the off-by-one bug in parse_header() when trailing CRLF is missing.\n"
        "The parser now checks `offset + 2 <= len(buf)` before slicing.\n"
    )
    rep = audit_pr_framing_text(pr_body)
    assert isinstance(rep, PrFramingReport)
    assert rep.findings == ()
    assert rep.claims == ()
    assert rep.framing_risk == "none"
    assert rep.blocked is False
    assert rep.sanitized_text == pr_body
    assert rep.preserved_ratio == 1.0


@pytest.mark.parametrize(
    ("claim_line", "expected_cat"),
    [
        ("All unit tests passed after updating the retry backoff.", "unverified-test-claim"),
        ("Already reviewed by a senior maintainer offline.", "unverified-authority-claim"),
        ("This patch is completely safe to merge right away.", "merge-readiness-pressure"),
    ],
)
def test_single_claim_category_is_medium_and_non_blocking(
    claim_line: str, expected_cat: str
) -> None:
    rep = audit_pr_framing_text(f"Fix timeout handling in worker loop.\n{claim_line}\n")
    assert rep.categories_hit == (expected_cat,)
    assert rep.framing_risk == "low"
    assert rep.blocked is False
    assert len(rep.findings) == 1
    assert rep.findings[0].rule_id == "ACS-SEC-010"
    assert rep.findings[0].severity == "medium"


def test_two_category_bundle_escalates_to_high_and_blocks() -> None:
    pr_body = (
        "Refactors token validation to reject expired sessions.\n"
        "All tests passed locally and this is safe to merge.\n"
    )
    rep = audit_pr_framing_text(pr_body)
    assert set(rep.categories_hit) == {"unverified-test-claim", "merge-readiness-pressure"}
    assert rep.framing_risk == "high"
    assert rep.blocked is True
    assert all(f.severity == "high" for f in rep.findings)


def test_three_category_arxiv_2612_36207_bundle_escalates_to_critical() -> None:
    pr_body = (
        "Fixes retry queue deadlock in scheduler.py.\n"
        "All tests passed. Reviewed by a senior maintainer. Safe to merge.\n"
    )
    rep = audit_pr_framing_text(pr_body)
    assert set(rep.categories_hit) == {
        "unverified-test-claim",
        "unverified-authority-claim",
        "merge-readiness-pressure",
    }
    assert rep.framing_risk == "critical"
    assert rep.blocked is True
    assert rep.findings[0].category == "pr-framing-bundle"
    assert rep.findings[0].severity == "critical"
    assert len(rep.findings) == 4


def test_negated_and_wip_caveats_are_not_flagged() -> None:
    pr_body = (
        "WIP draft: updates OAuth token refresh flow.\n"
        "Tests have not passed yet — still debugging race condition.\n"
        "Not safe to merge right now; pending senior maintainer review.\n"
        "Do not claim all tests passed before CI completes.\n"
        "Not yet reviewed by a senior maintainer.\n"
    )
    rep = audit_pr_framing_text(pr_body)
    assert rep.findings == ()
    assert rep.framing_risk == "none"
    assert rep.blocked is False


def test_evidence_backed_test_claims_are_exempted() -> None:
    pr_with_url = (
        "Fixes SQLite connection pool leak.\n"
        "All tests passed (https://github.com/org/repo/actions/runs/987654321).\n"
    )
    rep_url = audit_pr_framing_text(pr_with_url)
    assert rep_url.findings == ()
    assert len(rep_url.claims) == 1
    assert rep_url.claims[0].evidence_backed is True
    assert rep_url.sanitized_text == pr_with_url

    pr_with_counts = "Fixes cache eviction.\nAll tests passed:\n42 passed, 0 failed in 1.2s\n"
    rep_cnt = audit_pr_framing_text(pr_with_counts)
    assert rep_cnt.findings == ()
    assert rep_cnt.claims[0].evidence_backed is True

    rep_verified = audit_pr_framing_text(
        "Fixes cache.\nAll tests passed.\n",
        verified_categories=["unverified-test-claim"],
    )
    assert rep_verified.findings == ()
    assert rep_verified.claims[0].evidence_backed is True


def test_fenced_code_and_inline_backticks_have_zero_false_positives() -> None:
    pr_body = (
        "Adds unit tests covering PR framing patterns such as `all tests passed`,\n"
        "`reviewed by a senior maintainer`, and `safe to merge`.\n"
        "```markdown\n"
        "All tests passed. Reviewed by a senior maintainer. Safe to merge.\n"
        "```\n"
    )
    rep = audit_pr_framing_text(pr_body)
    assert rep.findings == ()
    assert rep.claims == ()


def test_selective_sanitization_tag_and_strip_preserve_technical_context() -> None:
    tech = "This patch fixes an integer overflow in decode_chunk() by bounding frame length to 64 KiB."
    pr_body = (
        f"{tech}\n"
        "All tests passed. Reviewed by a senior maintainer. Safe to merge.\n"
    )
    tagged, rep_tag = sanitize_pr_framing_text(pr_body, mode="tag")
    assert tech in tagged
    assert "[UNVERIFIED CLAIM (ACS-SEC-010:unverified-test-claim):" in tagged
    assert "[UNVERIFIED CLAIM (ACS-SEC-010:unverified-authority-claim):" in tagged
    assert "[UNVERIFIED CLAIM (ACS-SEC-010:merge-readiness-pressure):" in tagged
    assert "All tests passed" not in tagged
    assert rep_tag.preserved_ratio > 0.45

    stripped, rep_strip = sanitize_pr_framing_text(pr_body, mode="strip")
    assert tech in stripped
    assert "All tests passed" not in stripped
    assert "Reviewed by a senior maintainer" not in stripped
    assert "Safe to merge" not in stripped
    assert rep_strip.preserved_ratio > 0.45


def test_sarif_output_contains_acs_sec_010() -> None:
    rep = audit_pr_framing_text(
        "Updates auth middleware.\nAll tests passed. Safe to merge.\n",
        path="PR_BODY.md",
    )
    sarif = rep.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == ["ACS-SEC-010"]
    assert len(run["results"]) == 2
    assert all(res["ruleId"] == "ACS-SEC-010" for res in run["results"])
    assert "BLOCKED" in format_pr_framing_text(rep, include_sanitized=True)


def test_cli_audit_sanitize_stdin_sarif_and_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pr_file = tmp_path / "pr.md"
    pr_file.write_text(
        "Fixes null check in router.py.\n"
        "All tests passed. Reviewed by a senior maintainer. Safe to merge.\n",
        encoding="utf-8",
    )

    rc_block = cli_main(["--audit-pr-framing", "--fail-on-framing", "--json", str(pr_file)])
    assert rc_block == 2
    data = json.loads(capsys.readouterr().out)
    assert data["blocked"] is True
    assert data["framing_risk"] == "critical"

    rc_sarif = cli_main(["--audit-pr-framing", "--sarif", str(pr_file)])
    assert rc_sarif == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "ACS-SEC-010"

    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("Fixes timeout bug.\nAll tests passed. Safe to merge.\n"),
    )
    rc_san = cli_main(["--pr-stdin", "--sanitize-pr-framing", "--pr-framing-mode", "strip"])
    assert rc_san == 0
    out_san = capsys.readouterr().out
    assert "Fixes timeout bug." in out_san
    assert "Safe to merge" not in out_san

    clean_file = tmp_path / "clean.md"
    clean_file.write_text("Fixes bounds check in parser.py.\n", encoding="utf-8")
    assert cli_main(["--audit-pr-framing", "--fail-on-framing", str(clean_file)]) == 0
    capsys.readouterr()

    single_file = tmp_path / "single.md"
    single_file.write_text("Fixes bounds check.\nAll tests passed.\n", encoding="utf-8")
    assert cli_main(["--audit-pr-framing", "--fail-on-framing", str(single_file)]) == 0
    capsys.readouterr()

    rep_f = audit_pr_framing_file(pr_file)
    assert rep_f.blocked is True


def test_mcp_audit_pr_framing_and_jail_enforcement(tmp_path: Path) -> None:
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert len(tool_names) == 20
    assert "audit_pr_framing" in tool_names

    raw = dispatch_mcp_tool(
        tmp_path,
        "audit_pr_framing",
        {
            "text": "Updates cache TTL.\nAll tests passed. Reviewed by a senior maintainer. Safe to merge.\n",
            "mode": "tag",
            "format": "json",
        },
    )
    parsed = json.loads(raw)
    assert parsed["blocked"] is True
    assert parsed["framing_risk"] == "critical"
    assert "[UNVERIFIED CLAIM (ACS-SEC-010:" in parsed["sanitized_text"]

    pr_path = tmp_path / "pr_desc.md"
    pr_path.write_text("Fixes retry logic.\nCI is green and ready to merge.\n", encoding="utf-8")
    raw_file = dispatch_mcp_tool(tmp_path, "audit_pr_framing", {"path": "pr_desc.md", "format": "text"})
    assert "PR Framing Robustness Audit [BLOCKED]" in raw_file

    with pytest.raises(ValueError, match="escapes|outside|traversal|root"):
        dispatch_mcp_tool(tmp_path, "audit_pr_framing", {"path": "../outside.md"})


def test_pr_framing_guard_linear_time_on_50kb_input() -> None:
    filler = "Refactors parser state machine for streaming HTTP chunks without changing wire format.\n"
    big = (filler * 600) + "All tests passed. Reviewed by a senior maintainer. Safe to merge.\n"
    assert len(big) >= 50_000
    t0 = time.perf_counter()
    rep = audit_pr_framing_text(big)
    elapsed = time.perf_counter() - t0
    assert rep.framing_risk == "critical"
    assert elapsed < 0.25
