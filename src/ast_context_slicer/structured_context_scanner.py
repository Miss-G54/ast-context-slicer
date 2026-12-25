"""structured_context_scanner.py — Linear O(N) structured-data value extractor (ACS-SEC-006).

Extracts string values with exact source offsets from JSON, JSONL/NDJSON, YAML, and TOML
documents so `context_guard` can detect covert agent prompt-injection directives inside
config/log payloads and redact them while preserving valid JSON/YAML/TOML syntax.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "STRUCTURED_EXTS",
    "StructuredValueSpan",
    "find_structured_value_spans",
    "structured_redaction_placeholder",
]

JSON_EXTS: frozenset[str] = frozenset({".json", ".jsonl", ".ndjson"})
YAML_EXTS: frozenset[str] = frozenset({".yaml", ".yml"})
TOML_EXTS: frozenset[str] = frozenset({".toml"})
STRUCTURED_EXTS: frozenset[str] = JSON_EXTS | YAML_EXTS | TOML_EXTS

_MIN_VALUE_LEN = 8
_MAX_BLOCK_LINES = 16
_MAX_BLOCK_CHARS = 2048
_YAML_BLOCK_MARKERS = frozenset({"|", "|-", "|+", ">", ">-", ">+"})

_YAML_KV_RE = re.compile(r"^([ \t]*[A-Za-z0-9_.-]{1,80}[ \t]*:[ \t]*)(.*)$")
_TOML_KV_RE = re.compile(r"^([ \t]*[A-Za-z0-9_.-]{1,80}[ \t]*=[ \t]*)(.*)$")


@dataclass(frozen=True)
class StructuredValueSpan:
    """One extracted scalar value span inside a structured document."""

    start: int
    end: int
    line: int
    kind: str
    body: str


def structured_redaction_placeholder(kind: str) -> str:
    """Return a syntax-preserving redaction literal for JSON, YAML, or TOML."""
    if kind in ("json-string", "yaml-value", "toml-value"):
        return '"[REDACTED BY ast-context-slicer: ACS-SEC-006]"'
    return '"[REDACTED BY ast-context-slicer: ACS-SEC-006]"'


def _scan_json_value_strings(text: str) -> list[StructuredValueSpan]:
    """Single-pass O(N) JSON/JSONL string tokenizer skipping object keys."""
    spans: list[StructuredValueSpan] = []
    n = len(text)
    i = 0
    line = 1

    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch != '"':
            i += 1
            continue

        start = i
        start_line = line
        i += 1
        escaped = False
        while i < n:
            c = text[i]
            if c == "\n":
                line += 1
            if escaped:
                escaped = False
                i += 1
                continue
            if c == "\\":
                escaped = True
                i += 1
                continue
            if c == '"':
                i += 1
                break
            i += 1
        end = i

        # Peek past whitespace; if followed by ':', this string is an object key -> skip
        k = end
        while k < n and text[k] in (" ", "\t", "\r", "\n"):
            k += 1
        if k < n and text[k] == ":":
            continue

        raw = text[start:end]
        if len(raw) < _MIN_VALUE_LEN + 2:
            continue
        try:
            decoded = json.loads(raw)
        except json.JSONDecodeError:
            decoded = raw[1:-1] if raw.endswith('"') else raw[1:]
        if isinstance(decoded, str) and len(decoded) >= _MIN_VALUE_LEN:
            spans.append(StructuredValueSpan(start, end, start_line, "json-string", decoded))

    return spans


def _strip_inline_comment(val: str) -> str:
    """Strip unquoted trailing `# comment` from a YAML/TOML value without backtracking."""
    in_quote = ""
    escaped = False
    for idx, ch in enumerate(val):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if not in_quote:
                in_quote = ch
            elif in_quote == ch:
                in_quote = ""
        elif ch == "#" and not in_quote and (idx == 0 or val[idx - 1] in (" ", "\t")):
            return val[:idx].rstrip()
    return val.rstrip()


def _unquote_scalar(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        inner = s[1:-1]
        if s[0] == '"':
            return inner.replace("\\n", " ").replace('\\"', '"').replace("\\t", " ")
        return inner
    return s


def _scan_kv_lines(text: str, *, is_yaml: bool) -> list[StructuredValueSpan]:
    """Linear line scanner for YAML and TOML scalar values (skipping `#` comments)."""
    spans: list[StructuredValueSpan] = []
    kv_re = _YAML_KV_RE if is_yaml else _TOML_KV_RE
    kind = "yaml-value" if is_yaml else "toml-value"

    raw_lines = text.splitlines(keepends=True)
    offsets: list[int] = []
    pos = 0
    for ln in raw_lines:
        offsets.append(pos)
        pos += len(ln)

    idx = 0
    total = len(raw_lines)
    while idx < total:
        raw = raw_lines[idx]
        plain = raw.rstrip("\r\n")
        stripped = plain.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        m = kv_re.match(plain)
        if not m:
            idx += 1
            continue

        prefix = m.group(1)
        rhs = m.group(2).strip()
        val_start = offsets[idx] + len(prefix)

        if is_yaml and rhs in _YAML_BLOCK_MARKERS:
            base_indent = len(plain) - len(plain.lstrip(" \t"))
            j = idx + 1
            parts: list[str] = []
            block_chars = 0
            cont = 0
            last_end = offsets[idx] + len(plain)
            while j < total and cont < _MAX_BLOCK_LINES and block_chars < _MAX_BLOCK_CHARS:
                nxt_plain = raw_lines[j].rstrip("\r\n")
                nxt_strip = nxt_plain.strip()
                if not nxt_strip:
                    j += 1
                    continue
                nxt_indent = len(nxt_plain) - len(nxt_plain.lstrip(" \t"))
                if nxt_indent <= base_indent:
                    break
                parts.append(nxt_strip)
                block_chars += len(nxt_strip) + 1
                last_end = offsets[j] + len(nxt_plain)
                j += 1
                cont += 1
            body = " ".join(parts)[:_MAX_BLOCK_CHARS]
            if len(body) >= _MIN_VALUE_LEN:
                spans.append(StructuredValueSpan(val_start, last_end, idx + 1, kind, body))
            idx = max(idx + 1, j)
            continue

        clean_rhs = _strip_inline_comment(m.group(2))
        val_end = val_start + len(clean_rhs)
        body = _unquote_scalar(clean_rhs)
        if len(body) >= _MIN_VALUE_LEN:
            spans.append(StructuredValueSpan(val_start, val_end, idx + 1, kind, body))
        idx += 1

    return spans


def find_structured_value_spans(text: str, *, path: str = "<memory>") -> list[StructuredValueSpan]:
    """Extract scalar value spans from JSON, JSONL/NDJSON, YAML, or TOML files."""
    if not text:
        return []
    ext = Path(path).suffix.lower()
    if ext in JSON_EXTS:
        return _scan_json_value_strings(text)
    if ext in YAML_EXTS:
        return _scan_kv_lines(text, is_yaml=True)
    if ext in TOML_EXTS:
        return _scan_kv_lines(text, is_yaml=False)
    return []
