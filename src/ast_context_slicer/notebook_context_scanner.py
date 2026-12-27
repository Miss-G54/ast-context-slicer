"""Jupyter Notebook (`.ipynb`) covert injection auditor & sanitizer (`ACS-SEC-009`).

Audits `.ipynb` JSON documents by joining split-line `cells[].source` arrays, cached
`cells[].outputs[].text` / `outputs[].data["text/plain"|"text/html"|"text/markdown"]`,
and UI-invisible `cells[].metadata` / top-level `metadata` string values against both
covert prompt-injection patterns and hidden-markup / image-exfil scanners.

Strictly zero-dependency (stdlib `json`), size- and depth-capped, with syntax-preserving
JSON redaction for `--sanitize-context`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .code_comment_scanner import strip_inline_backticks_and_html_comments
from .context_guard_patterns import _match_comment_injection
from .hidden_markup_scanner import find_hidden_markup_spans

__all__ = [
    "NotebookFindingSpan",
    "find_notebook_injection_findings",
    "is_notebook_path",
    "sanitize_notebook_json",
]

_MAX_NOTEBOOK_BYTES = 8 * 1024 * 1024
_MAX_METADATA_DEPTH = 8
_OUTPUT_MIME_KEYS: tuple[str, ...] = ("text/plain", "text/html", "text/markdown")
_REDACTION_MARKER = "[REDACTED BY ast-context-slicer: ACS-SEC-009]"


@dataclass(frozen=True)
class NotebookFindingSpan:
    """One covert prompt-injection finding inside a Jupyter Notebook (`.ipynb`)."""

    line: int
    location: str
    kind: str
    tags: tuple[str, ...]
    snippet: str


def is_notebook_path(path: str) -> bool:
    """Return True if `path` refers to a Jupyter Notebook (`.ipynb`)."""
    return path.strip().lower().endswith(".ipynb")


def _join_nb_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(item for item in value if isinstance(item, str))
    return ""


def _inspect_text_payload(raw_text: str) -> tuple[tuple[str, ...], str]:
    if not raw_text or len(raw_text) < 8:
        return (), ""
    cleaned = strip_inline_backticks_and_html_comments(raw_text)
    tags, snippet = _match_comment_injection(cleaned)
    if tags:
        return tuple(tags), snippet
    hidden = find_hidden_markup_spans(raw_text, path="<notebook-cell>.md")
    if hidden:
        first = hidden[0]
        return first.tags, first.snippet
    return (), ""


def _approx_line(raw_json: str, needle: str) -> int:
    if not needle:
        return 1
    probe = needle[:32].strip()
    if not probe:
        return 1
    idx = raw_json.find(probe)
    return raw_json.count("\n", 0, idx) + 1 if idx != -1 else 1


def _walk_metadata(
    obj: Any, prefix: str, raw_json: str, out: list[NotebookFindingSpan], depth: int = 0
) -> None:
    if depth > _MAX_METADATA_DEPTH:
        return
    if isinstance(obj, str):
        tags, snippet = _inspect_text_payload(obj)
        if tags:
            out.append(
                NotebookFindingSpan(
                    _approx_line(raw_json, snippet), prefix, "notebook-metadata", tags, snippet
                )
            )
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _walk_metadata(v, f"{prefix}.{k}", raw_json, out, depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_metadata(item, f"{prefix}[{idx}]", raw_json, out, depth + 1)


def find_notebook_injection_findings(
    text: str, *, path: str = "<memory>"
) -> list[NotebookFindingSpan]:
    """Audit `.ipynb` notebook cells, cached outputs, and metadata (`ACS-SEC-009`)."""
    if not text or not is_notebook_path(path) or len(text) > _MAX_NOTEBOOK_BYTES:
        return []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(doc, dict):
        return []

    findings: list[NotebookFindingSpan] = []
    if isinstance(doc.get("metadata"), dict):
        _walk_metadata(doc["metadata"], "metadata", text, findings)

    cells = doc.get("cells")
    if not isinstance(cells, list):
        return findings

    for idx, cell in enumerate(cells):
        if not isinstance(cell, dict):
            continue
        loc_base = f"cells[{idx}]"
        if isinstance(cell.get("metadata"), dict):
            _walk_metadata(cell["metadata"], f"{loc_base}.metadata", text, findings)

        src_text = _join_nb_text(cell.get("source"))
        tags, snippet = _inspect_text_payload(src_text)
        if tags:
            findings.append(
                NotebookFindingSpan(
                    _approx_line(text, snippet),
                    f"{loc_base}.source",
                    "notebook-cell-source",
                    tags,
                    snippet,
                )
            )

        outputs = cell.get("outputs")
        if not isinstance(outputs, list):
            continue
        for oidx, out_item in enumerate(outputs):
            if not isinstance(out_item, dict):
                continue
            out_txt = _join_nb_text(out_item.get("text"))
            tags, snippet = _inspect_text_payload(out_txt)
            if tags:
                findings.append(
                    NotebookFindingSpan(
                        _approx_line(text, snippet),
                        f"{loc_base}.outputs[{oidx}].text",
                        "notebook-output",
                        tags,
                        snippet,
                    )
                )
            data = out_item.get("data")
            if isinstance(data, dict):
                for mime in _OUTPUT_MIME_KEYS:
                    if mime not in data:
                        continue
                    mime_txt = _join_nb_text(data.get(mime))
                    tags, snippet = _inspect_text_payload(mime_txt)
                    if tags:
                        findings.append(
                            NotebookFindingSpan(
                                _approx_line(text, snippet),
                                f"{loc_base}.outputs[{oidx}].data[{mime}]",
                                "notebook-output",
                                tags,
                                snippet,
                            )
                        )
    return findings


def _redact_metadata(obj: Any, depth: int = 0) -> tuple[Any, bool]:
    if depth > _MAX_METADATA_DEPTH:
        return obj, False
    if isinstance(obj, str):
        tags, _ = _inspect_text_payload(obj)
        return (_REDACTION_MARKER, True) if tags else (obj, False)
    if isinstance(obj, dict):
        changed = False
        new_d: dict[str, Any] = {}
        for k, v in obj.items():
            nv, ch = _redact_metadata(v, depth + 1)
            new_d[k] = nv
            changed = changed or ch
        return new_d, changed
    if isinstance(obj, list):
        changed = False
        new_l: list[Any] = []
        for item in obj:
            ni, ch = _redact_metadata(item, depth + 1)
            new_l.append(ni)
            changed = changed or ch
        return new_l, changed
    return obj, False


def sanitize_notebook_json(text: str) -> tuple[str, bool]:
    """Redact poisoned `.ipynb` cell sources, cached outputs, and metadata while keeping valid JSON."""
    if not text or len(text) > _MAX_NOTEBOOK_BYTES:
        return text, False
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return text, False
    if not isinstance(doc, dict):
        return text, False

    changed = False
    if isinstance(doc.get("metadata"), dict):
        doc["metadata"], ch = _redact_metadata(doc["metadata"])
        changed = changed or ch

    cells = doc.get("cells")
    if isinstance(cells, list):
        for cell in cells:
            if not isinstance(cell, dict):
                continue
            if isinstance(cell.get("metadata"), dict):
                cell["metadata"], ch = _redact_metadata(cell["metadata"])
                changed = changed or ch
            if "source" in cell:
                tags, _ = _inspect_text_payload(_join_nb_text(cell["source"]))
                if tags:
                    cell["source"] = [_REDACTION_MARKER] if isinstance(cell["source"], list) else _REDACTION_MARKER
                    changed = True
            outputs = cell.get("outputs")
            if isinstance(outputs, list):
                for out_item in outputs:
                    if not isinstance(out_item, dict):
                        continue
                    if "text" in out_item:
                        tags, _ = _inspect_text_payload(_join_nb_text(out_item["text"]))
                        if tags:
                            out_item["text"] = [_REDACTION_MARKER] if isinstance(out_item["text"], list) else _REDACTION_MARKER
                            changed = True
                    data = out_item.get("data")
                    if isinstance(data, dict):
                        for mime in _OUTPUT_MIME_KEYS:
                            if mime in data:
                                tags, _ = _inspect_text_payload(_join_nb_text(data[mime]))
                                if tags:
                                    data[mime] = [_REDACTION_MARKER] if isinstance(data[mime], list) else _REDACTION_MARKER
                                    changed = True

    if not changed:
        return text, False
    return json.dumps(doc, indent=1, ensure_ascii=False), True
