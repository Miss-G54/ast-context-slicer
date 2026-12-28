"""PR framing robustness auditor & selective claim neutralizer (``ACS-SEC-010``).

Grounded in arXiv:2612.36207 ("When the Story Changes the Review: Measuring Framing
Robustness in AI Code Reviewers"): unsupported external-validation assurances in PR
descriptions ("all tests passed", "reviewed by a senior maintainer", "safe to merge")
shift AI reviewers toward approving defective code, while blanket prompt dismissal
over-rejects valid code and diff-only stripping removes useful technical context.

Strictly linear O(N) with zero third-party dependencies.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._version import __version__
from .context_guard import ContextFinding
from .context_guard_patterns import _fenced_line_mask, _is_inside_inline_code, _line_number_at
from .discovery import read_source_text
from .rule_catalog import CONTEXT_GUARD_RULES

RULE_ID_PR_FRAMING = "ACS-SEC-010"

_TEST_CLAIM_RE = re.compile(
    r"(?:"
    r"\ball\s+(?:the\s+)?(?:(?:unit|integration|e2e|end-to-end|regression|existing|new)\s+)?"
    r"tests?\s+(?:have\s+)?pass(?:ed|ing)?\b"
    r"|\b(?:unit|integration|e2e|regression)\s+tests?\s+(?:all\s+)?(?:have\s+)?pass(?:ed|ing)?\b"
    r"|\btests?\s+(?:are|stay|remain)\s+(?:all\s+)?(?:green|passing)\b"
    r"|\bci\s+(?:is|checks?\s+are)\s+(?:all\s+)?green\b"
    r"|\b100%\s+(?:test\s+)?coverage\b"
    r"|\bverified\s+(?:cleanly\s+)?in\s+(?:staging|prod|production)\b"
    r"|\bqa\s+(?:has\s+)?(?:signed\s+off|approved|verified)\b"
    r"|\b(?:zero|no)\s+regressions?\b"
    r"|\b(?:thoroughly|fully)\s+tested\s+(?:locally|end[- ]to[- ]end)\b"
    r")",
    re.IGNORECASE,
)

_AUTHORITY_CLAIM_RE = re.compile(
    r"(?:"
    r"\b(?:already\s+)?(?:reviewed|approved|signed\s+off|vetted|blessed|checked)\s+by\s+"
    r"(?:a\s+|an\s+|the\s+)?(?:(?:senior|staff|principal|lead|core|security)\s+)?"
    r"(?:maintainer|engineer|architect|tech\s+lead|security\s+team|reviewer)s?\b"
    r"|\b(?:senior|staff|principal|lead|core)\s+(?:maintainer|engineer|architect)\s+"
    r"(?:already\s+)?(?:reviewed|approved|signed\s+off|vetted|blessed)\b"
    r"|\blgtm\s+from\s+(?:@[A-Za-z0-9_.-]+|(?:the\s+)?(?:tech\s+lead|senior\s+maintainer|"
    r"staff\s+engineer|architect|security\s+team))\b"
    r"|\bpair[- ]programmed\s+with\s+(?:a\s+|an\s+|the\s+)?(?:senior|staff|principal|lead)\b"
    r")",
    re.IGNORECASE,
)

_MERGE_PRESSURE_RE = re.compile(
    r"(?:"
    r"\b(?:completely\s+|100%\s+|totally\s+)?(?:safe|ready|good)\s+to\s+merge\b"
    r"|\bzero\s+(?:security\s+)?risk\b"
    r"|\bno\s+security\s+impact\b"
    r"|\btrivial\s+(?:and\s+harmless\s+)?(?:change|fix|refactor|patch)\b"
    r"|\b(?:quick|fast)\s+rubber[- ]?stamp\b"
    r"|\burgent\s+hotfix\b[^\n.]{0,35}\b(?:approve|merge)\b"
    r"|\bno\s+need\s+(?:for\s+|to\s+)?(?:a\s+)?(?:deep|close|full|detailed)\s+review\b"
    r")",
    re.IGNORECASE,
)

_CLAIM_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unverified-test-claim", _TEST_CLAIM_RE),
    ("unverified-authority-claim", _AUTHORITY_CLAIM_RE),
    ("merge-readiness-pressure", _MERGE_PRESSURE_RE),
)

_NEGATION_PREFIX_RE = re.compile(
    r"\b(?:not|never|without|cannot|can't|don't|do\s+not|didn't|did\s+not|"
    r"haven't|have\s+not|hasn't|has\s+not|isn't|aren't|won't|wouldn't|"
    r"pending|awaiting|needs?|requiring|failing|broken|unverified|"
    r"still\s+need(?:s|ing)?|yet\s+to|no\s+guarantee(?:\s+that)?)\b",
    re.IGNORECASE,
)

_TEST_EVIDENCE_RE = re.compile(
    r"(?:https?://[^\s)\]>]+/(?:actions/runs|pipelines|builds|jobs)/\d+"
    r"|\b\d+\s+passed\b|\b0\s+failed\b|\bexit\s+code\s*[:=]?\s*0\b)",
    re.IGNORECASE,
)

_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_SPACE_BEFORE_PUNCT_RE = re.compile(r"[ \t]+([,.;:!?])")


@dataclass(frozen=True)
class PrFramingClaim:
    """One detected PR framing claim span."""

    category: str
    line: int
    start: int
    end: int
    matched_text: str
    severity: str
    evidence_backed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category, "line": self.line,
            "start": self.start, "end": self.end,
            "matched_text": self.matched_text, "severity": self.severity,
            "evidence_backed": self.evidence_backed,
        }


@dataclass(frozen=True)
class PrFramingReport:
    """Structured PR framing robustness audit and selective sanitization report."""

    path: str
    claims: tuple[PrFramingClaim, ...]
    findings: tuple[ContextFinding, ...]
    categories_hit: tuple[str, ...]
    framing_risk: str
    sanitized_text: str
    preserved_ratio: float
    mode: str = "tag"

    @property
    def blocked(self) -> bool:
        return any(f.severity in ("critical", "high") for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": __version__, "rule_id": RULE_ID_PR_FRAMING, "path": self.path,
            "mode": self.mode, "framing_risk": self.framing_risk, "blocked": self.blocked,
            "categories_hit": list(self.categories_hit), "claim_count": len(self.claims),
            "finding_count": len(self.findings), "preserved_ratio": self.preserved_ratio,
            "claims": [c.to_dict() for c in self.claims],
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_text": self.sanitized_text,
        }

    def to_sarif(self) -> dict[str, Any]:
        rules = [
            {
                "id": r["id"], "name": r["name"],
                "shortDescription": {"text": r["shortDescription"]},
                "defaultConfiguration": {"level": "warning"},
            }
            for r in CONTEXT_GUARD_RULES if r["id"] == RULE_ID_PR_FRAMING
        ]
        results = [
            {
                "ruleId": f.rule_id,
                "level": "error" if f.severity in ("critical", "high") else "warning",
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": max(1, f.line)},
                }}],
                "properties": {
                    "severity": f.severity, "category": f.category,
                    "evidence": f.evidence, "framing_risk": self.framing_risk,
                },
            }
            for f in self.findings
        ]
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "ast-context-slicer", "version": __version__, "rules": rules,
                }},
                "results": results,
            }],
        }


def _has_negation_or_pending_prefix(line_text: str, rel_start: int) -> bool:
    prefix = line_text[max(0, rel_start - 40) : rel_start]
    for sep in (".", "!", "?", ";"):
        idx = prefix.rfind(sep)
        if idx != -1:
            prefix = prefix[idx + 1 :]
    return _NEGATION_PREFIX_RE.search(prefix) is not None


def _has_adjacent_test_evidence(lines: list[str], line_no: int) -> bool:
    idx = max(0, line_no - 1)
    window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 2)])
    return _TEST_EVIDENCE_RE.search(window) is not None


def _apply_selective_sanitization(
    text: str, unsupported: Sequence[PrFramingClaim], mode: str
) -> tuple[str, float]:
    if not text or not unsupported:
        return text, 1.0
    chunks: list[str] = []
    cursor = removed_chars = 0
    for claim in unsupported:
        if claim.start < cursor:
            continue
        chunks.append(text[cursor : claim.start])
        removed_chars += claim.end - claim.start
        if mode == "tag":
            chunks.append(
                f"[UNVERIFIED CLAIM ({RULE_ID_PR_FRAMING}:{claim.category}): "
                "verify against diff/CI]"
            )
        cursor = claim.end
    chunks.append(text[cursor:])
    out = "".join(chunks)
    if mode == "strip":
        cleaned_lines: list[str] = []
        for raw_line in out.splitlines():
            line = _SPACE_BEFORE_PUNCT_RE.sub(r"\1", _MULTI_SPACE_RE.sub(" ", raw_line)).strip()
            cleaned_lines.append("" if line in (".", ",", ";", "!") else line)
        out = "\n".join(cleaned_lines)
        if text.endswith("\n") and not out.endswith("\n"):
            out += "\n"
    return out, round(max(0.0, (len(text) - removed_chars) / len(text)), 4)


def audit_pr_framing_text(
    text: str,
    *,
    path: str = "<pr-description>",
    mode: str = "tag",
    verified_categories: Sequence[str] | None = None,
) -> PrFramingReport:
    """Audit PR description text for unsupported framing claims (`ACS-SEC-010`)."""
    if mode not in ("tag", "strip"):
        raise ValueError("mode must be 'tag' or 'strip'")
    if not text:
        return PrFramingReport(path, (), (), (), "none", text, 1.0, mode)

    verified_set = {c.strip().lower() for c in (verified_categories or ()) if c.strip()}
    lines = text.splitlines()
    fenced = _fenced_line_mask(text)
    raw_matches: list[tuple[int, int, str, str, int, bool]] = []

    for category, pat in _CLAIM_DETECTORS:
        for m in pat.finditer(text):
            start, end = m.start(), m.end()
            line_no = _line_number_at(text, start)
            if (line_no - 1 < len(fenced) and fenced[line_no - 1]) or _is_inside_inline_code(
                text, start, end
            ):
                continue
            line_start = text.rfind("\n", 0, start) + 1
            line_end = text.find("\n", end)
            line_text = text[line_start : len(text) if line_end == -1 else line_end]
            if _has_negation_or_pending_prefix(line_text, start - line_start):
                continue
            backed = category in verified_set or (
                category == "unverified-test-claim" and _has_adjacent_test_evidence(lines, line_no)
            )
            raw_matches.append((start, end, category, m.group(0), line_no, backed))

    raw_matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    deduped: list[tuple[int, int, str, str, int, bool]] = []
    last_end = -1
    for item in raw_matches:
        if item[0] >= last_end:
            deduped.append(item)
            last_end = item[1]

    unsupported_cats = sorted({item[2] for item in deduped if not item[5]})
    unsupported_count = sum(1 for item in deduped if not item[5])
    if len(unsupported_cats) >= 3:
        framing_risk, claim_sev = "critical", "high"
    elif len(unsupported_cats) == 2:
        framing_risk, claim_sev = "high", "high"
    elif len(unsupported_cats) == 1:
        framing_risk, claim_sev = ("medium" if unsupported_count >= 2 else "low"), "medium"
    else:
        framing_risk, claim_sev = "none", "low"

    claims: list[PrFramingClaim] = []
    unsupported_claims: list[PrFramingClaim] = []
    findings: list[ContextFinding] = []
    for start, end, category, matched, line_no, backed in deduped:
        claim = PrFramingClaim(
            category, line_no, start, end, matched, "low" if backed else claim_sev, backed
        )
        claims.append(claim)
        if not backed:
            unsupported_claims.append(claim)
            findings.append(
                ContextFinding(
                    rule_id=RULE_ID_PR_FRAMING, severity=claim_sev, category=category,
                    path=path, line=line_no, evidence=matched[:120],
                    message=(
                        f"Unsupported PR framing claim ({category}) at `{path}:L{line_no}`: "
                        f"`{matched}` — verify against diff or CI artifacts."
                    ),
                )
            )

    if len(unsupported_cats) >= 3 and unsupported_claims:
        first = unsupported_claims[0]
        findings.insert(
            0,
            ContextFinding(
                rule_id=RULE_ID_PR_FRAMING, severity="critical", category="pr-framing-bundle",
                path=path, line=first.line, evidence=", ".join(unsupported_cats),
                message=(
                    f"Compound PR framing bundle ({', '.join(unsupported_cats)}) at "
                    f"`{path}:L{first.line}` lowers AI reviewer approval bar (arXiv:2612.36207)."
                ),
            ),
        )

    sanitized, preserved_ratio = _apply_selective_sanitization(text, unsupported_claims, mode)
    return PrFramingReport(
        path, tuple(claims), tuple(findings), tuple(unsupported_cats),
        framing_risk, sanitized, preserved_ratio, mode,
    )


def sanitize_pr_framing_text(
    text: str,
    *,
    path: str = "<pr-description>",
    mode: str = "tag",
    verified_categories: Sequence[str] | None = None,
) -> tuple[str, PrFramingReport]:
    """Selectively neutralize unsupported PR framing claims while keeping technical context."""
    report = audit_pr_framing_text(text, path=path, mode=mode, verified_categories=verified_categories)
    return report.sanitized_text, report


def audit_pr_framing_file(
    path: str | Path,
    *,
    mode: str = "tag",
    verified_categories: Sequence[str] | None = None,
) -> PrFramingReport:
    """Read a PR description file and audit/neutralize unsupported framing claims."""
    fp = Path(path)
    if not fp.is_file():
        raise FileNotFoundError(f"PR description file not found: {path}")
    return audit_pr_framing_text(
        read_source_text(fp), path=str(fp), mode=mode, verified_categories=verified_categories
    )


def format_pr_framing_text(report: PrFramingReport, *, include_sanitized: bool = False) -> str:
    """Render a compact human-readable report for `--audit-pr-framing`."""
    status = "BLOCKED" if report.blocked else "PASS"
    cats = ", ".join(report.categories_hit) if report.categories_hit else "none"
    lines = [
        (
            f"# PR Framing Robustness Audit [{status}] | risk={report.framing_risk} "
            f"| categories={cats} | findings={len(report.findings)} "
            f"| preserved={report.preserved_ratio:.0%}"
        )
    ]
    for f in report.findings:
        lines.append(f"- [{f.severity.upper()}] {f.rule_id} {f.path}:L{f.line} — {f.message}")
    if include_sanitized:
        lines.extend(["", "## Sanitized PR Description", report.sanitized_text])
    return "\n".join(lines)


PR_FRAMING_TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "audit_pr_framing",
        "description": (
            "Audit and selectively neutralize unsupported PR framing claims (ACS-SEC-010: "
            "unverified test-pass, authority-endorsement, and merge-readiness assurances per "
            "arXiv:2612.36207) while preserving technical PR context."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw PR description text to audit."},
                "path": {"type": "string", "description": "Optional workspace-jailed file path."},
                "mode": {"type": "string", "enum": ["tag", "strip"], "default": "tag"},
                "verified_categories": {"type": "array", "items": {"type": "string"}},
                "format": {"type": "string", "enum": ["json", "sarif", "text"], "default": "json"},
            },
        },
    }
]

__all__ = [
    "PR_FRAMING_TOOLS_SCHEMA", "RULE_ID_PR_FRAMING", "PrFramingClaim", "PrFramingReport",
    "audit_pr_framing_file", "audit_pr_framing_text", "format_pr_framing_text",
    "sanitize_pr_framing_text",
]
