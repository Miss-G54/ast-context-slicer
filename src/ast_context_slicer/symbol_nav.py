"""SWELSP-style multi-language symbol go-to-definition and 1-shot navigation dossiers.

Provides zero-daemon, zero-dependency LSP-equivalent navigation across Python (full AST
signatures + docstrings + cross-file callers/callees/references/subclasses) and polyglot
outline languages (Rust, Go, TypeScript/JavaScript, C#, Java, Kotlin, C/C++).
"""

from __future__ import annotations

import ast
import fnmatch
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .callees import find_callees, find_subclasses
from .callers import find_callers
from .discovery import iter_source_files, read_source_text
from .fallback import extract_fallback_symbols
from .lang_profiles import detect_lang
from .references import find_references
from .symbols import DEF_TYPES, PYTHON_SUFFIXES, node_span

_MAX_SIG_CHARS = 180
_MAX_DOC_CHARS = 180
_SKIP_NEXT_TARGETS = frozenset(
    {
        "abs", "all", "any", "bool", "bytes", "dict", "enumerate", "filter", "float",
        "frozenset", "getattr", "hasattr", "int", "isinstance", "issubclass", "iter",
        "len", "list", "map", "max", "min", "next", "object", "open", "print", "range",
        "repr", "reversed", "round", "set", "setattr", "sorted", "str", "sum", "super",
        "tuple", "type", "zip",
    }
)


@dataclass(frozen=True)
class SymbolDefinition:
    """Single ranked symbol definition entry with signature and docstring hover metadata."""

    file: str
    name: str
    qualified_name: str
    kind: str
    start_line: int
    end_line: int
    language: str
    signature: str
    docstring: str = ""
    parent: str = ""
    match_score: int = 100

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SymbolDossier:
    """One-shot LSP-equivalent symbol dossier combining definition, hover, and cross-refs."""

    query: str
    definitions: tuple[SymbolDefinition, ...]
    primary_body: str = ""
    callers: tuple[dict[str, Any], ...] = ()
    callees: tuple[dict[str, Any], ...] = ()
    references: tuple[dict[str, Any], ...] = ()
    subclasses: tuple[dict[str, Any], ...] = ()
    next_targets: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "definition_count": len(self.definitions),
            "definitions": [d.to_dict() for d in self.definitions],
            "primary_body": self.primary_body,
            "callers": list(self.callers),
            "callees": list(self.callees),
            "references": list(self.references),
            "subclasses": list(self.subclasses),
            "next_targets": list(self.next_targets),
        }


def _rel_label(src_file: Path, root_path: Path | None) -> str:
    if root_path is not None:
        try:
            return src_file.resolve().relative_to(root_path).as_posix()
        except ValueError:
            pass
    return src_file.as_posix()


def _score_match(query: str, name: str, qualified_name: str) -> int:
    q = query.strip()
    if not q:
        return 50
    q_low = q.lower()
    name_low = name.lower()
    qname_low = qualified_name.lower()

    if any(ch in q for ch in "*?["):
        if fnmatch.fnmatch(qualified_name, q) or fnmatch.fnmatch(name, q):
            return 80
        if fnmatch.fnmatch(qname_low, q_low) or fnmatch.fnmatch(name_low, q_low):
            return 70
        return 0

    if qualified_name == q:
        return 100
    if name == q:
        return 95
    if qualified_name.endswith(f".{q}"):
        return 92
    if qname_low == q_low or name_low == q_low:
        return 85
    if qname_low.endswith(f".{q_low}"):
        return 82
    if name_low.startswith(q_low) or qname_low.startswith(q_low):
        return 72
    if q_low in name_low or q_low in qname_low:
        return 60
    return 0


def _first_doc_line(doc: str | None) -> str:
    if not doc:
        return ""
    for line in doc.splitlines():
        clean = line.strip()
        if clean:
            return clean[:_MAX_DOC_CHARS]
    return ""


def _python_signature(lines: list[str], node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    lineno = getattr(node, "lineno", 1)
    body_start = getattr(node.body[0], "lineno", lineno + 1) if node.body else lineno + 1
    header_lines: list[str] = []
    for idx in range(max(0, lineno - 1), min(len(lines), max(lineno, body_start - 1))):
        stripped = lines[idx].strip()
        if not stripped:
            continue
        header_lines.append(stripped)
        if stripped.endswith(":"):
            break
    sig = " ".join(header_lines).strip()
    if sig.endswith(":"):
        sig = sig[:-1].rstrip()
    return sig[:_MAX_SIG_CHARS]


def _extract_leading_doc_comment(lines: list[str], start_line: int) -> str:
    """Extract nearest leading `///`, `//`, `/** ... */`, or `#` doc comment above `start_line`."""
    idx = start_line - 2
    parts: list[str] = []
    while idx >= 0 and len(parts) < 4:
        raw = lines[idx].strip()
        if not raw:
            if parts:
                break
            idx -= 1
            continue
        if raw.startswith(("///", "//!", "//")):
            clean = raw.lstrip("/!").strip()
            if clean:
                parts.append(clean)
            idx -= 1
            continue
        if raw.startswith(("/**", "/*", "*")) or raw.endswith("*/"):
            clean = raw.removeprefix("/**").removeprefix("/*").removesuffix("*/").lstrip("*").strip()
            if clean:
                parts.append(clean)
            if raw.startswith("/*"):
                break
            idx -= 1
            continue
        break
    parts.reverse()
    return " ".join(parts)[:_MAX_DOC_CHARS]


def _collect_python_defs(
    body: Sequence[ast.stmt],
    lines: list[str],
    rel_file: str,
    query: str,
    kind_filter: str,
    prefix: tuple[str, ...] = (),
) -> list[SymbolDefinition]:
    out: list[SymbolDefinition] = []
    for node in body:
        if isinstance(node, DEF_TYPES):
            span = node_span(node)
            start_line, end_line = span if span else (1, 1)
            qname = ".".join([*prefix, node.name])
            parent = ".".join(prefix)
            if isinstance(node, ast.ClassDef):
                kind = "class"
            elif isinstance(node, ast.AsyncFunctionDef):
                kind = "async method" if prefix else "async def"
            else:
                kind = "method" if prefix else "def"
            score = _score_match(query, node.name, qname)
            if score > 0 and (not kind_filter or kind_filter in kind.lower()):
                out.append(
                    SymbolDefinition(
                        file=rel_file,
                        name=node.name,
                        qualified_name=qname,
                        kind=kind,
                        start_line=start_line,
                        end_line=end_line,
                        language="python",
                        signature=_python_signature(lines, node),
                        docstring=_first_doc_line(ast.get_docstring(node)),
                        parent=parent,
                        match_score=score,
                    )
                )
            if isinstance(node, ast.ClassDef):
                out.extend(_collect_python_defs(node.body, lines, rel_file, query, kind_filter, (*prefix, node.name)))
    return out


def _collect_fallback_defs(
    content: str,
    suffix: str,
    rel_file: str,
    query: str,
    kind_filter: str,
) -> list[SymbolDefinition]:
    lines = content.splitlines()
    raw_lang = detect_lang(suffix) or suffix.lstrip(".") or "text"
    lang = {
        "ts": "typescript",
        "js": "javascript",
        "rs": "rust",
        "cs": "csharp",
        "kt": "kotlin",
    }.get(raw_lang, raw_lang)
    out: list[SymbolDefinition] = []
    for kind, qname, start_line, end_line in extract_fallback_symbols(content, suffix=suffix):
        leaf = qname.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        parent = qname[: -(len(leaf) + 1)] if "." in qname else ""
        score = _score_match(query, leaf, qname)
        if score <= 0 or (kind_filter and kind_filter not in kind.lower()):
            continue
        raw_sig = lines[start_line - 1].strip() if 1 <= start_line <= len(lines) else qname
        sig = raw_sig.rstrip("{").strip()[:_MAX_SIG_CHARS]
        doc = _extract_leading_doc_comment(lines, start_line)
        out.append(
            SymbolDefinition(
                file=rel_file,
                name=leaf,
                qualified_name=qname,
                kind=kind,
                start_line=start_line,
                end_line=end_line,
                language=lang,
                signature=sig,
                docstring=doc,
                parent=parent,
                match_score=score,
            )
        )
    return out


def find_definitions(
    paths: Sequence[str | Path],
    symbol: str,
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = None,
    exclude: Sequence[str] | None = None,
    kind: str | None = None,
    limit: int = 20,
) -> list[SymbolDefinition]:
    """Find ranked multi-language symbol definitions with signatures and docstrings."""
    query = symbol.strip()
    if not query:
        return []
    root_path = Path(root).resolve() if root is not None else None
    kind_filter = (kind or "").strip().lower()
    hits: list[SymbolDefinition] = []

    for src_file in iter_source_files(paths, glob_pattern=glob_pattern, exclude_patterns=exclude):
        rel_file = _rel_label(src_file, root_path)
        content = read_source_text(src_file)
        suffix = src_file.suffix.lower()
        if suffix in PYTHON_SUFFIXES:
            try:
                tree = ast.parse(content)
            except (SyntaxError, ValueError):
                continue
            hits.extend(_collect_python_defs(tree.body, content.splitlines(), rel_file, query, kind_filter))
        else:
            hits.extend(_collect_fallback_defs(content, suffix, rel_file, query, kind_filter))

    hits.sort(key=lambda d: (-d.match_score, d.file, d.start_line, d.qualified_name))
    return hits[: max(1, limit)]


def _read_body_excerpt(
    src_file: Path,
    start_line: int,
    end_line: int,
    max_body_lines: int,
) -> str:
    if not src_file.is_file():
        return ""
    lines = read_source_text(src_file).splitlines()
    s_idx = max(0, start_line - 1)
    e_idx = min(len(lines), end_line)
    cap = max(1, max_body_lines)
    shown = lines[s_idx : min(e_idx, s_idx + cap)]
    out = [f"L{start_line + i}: {ln}" for i, ln in enumerate(shown)]
    omitted = (e_idx - s_idx) - len(shown)
    if omitted > 0:
        out.append(f"# ... (+{omitted} more lines; unfold L{start_line}-L{end_line})")
    return "\n".join(out)


def navigate_symbol(
    paths: Sequence[str | Path],
    symbol: str,
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = None,
    exclude: Sequence[str] | None = None,
    max_defs: int = 5,
    max_refs: int = 15,
    include_body: bool = False,
    max_body_lines: int = 80,
) -> SymbolDossier:
    """Build a 1-shot SWELSP symbol dossier (definitions + hover + callers/callees/refs/subclasses)."""
    defs = find_definitions(
        paths,
        symbol,
        root=root,
        glob_pattern=glob_pattern,
        exclude=exclude,
        limit=max_defs,
    )
    primary = defs[0] if defs else None
    primary_body = ""
    if include_body and primary is not None:
        root_path = Path(root).resolve() if root is not None else None
        candidate = (root_path / primary.file) if root_path is not None else Path(primary.file)
        primary_body = _read_body_excerpt(candidate, primary.start_line, primary.end_line, max_body_lines)

    callers: list[dict[str, Any]] = []
    callees: list[dict[str, Any]] = []
    refs: list[dict[str, Any]] = []
    subclasses: list[dict[str, Any]] = []
    next_targets: list[str] = []

    if primary is not None and primary.language == "python":
        q_target = primary.qualified_name
        cap = max(1, max_refs)
        caller_hits = find_callers(paths, q_target, root=root, glob_pattern="*.py", exclude=exclude)[:cap]
        callee_hits = find_callees(paths, q_target, root=root, glob_pattern="*.py", exclude=exclude)[:cap]
        ref_hits = find_references(paths, primary.name, root=root, glob_pattern="*.py", exclude=exclude)[:cap]
        callers = [h.to_dict() for h in caller_hits]
        callees = [h.to_dict() for h in callee_hits]
        refs = [h.to_dict() for h in ref_hits]

        if primary.kind == "class":
            sub_hits = find_subclasses(paths, primary.name, root=root, glob_pattern="*.py", exclude=exclude)[:cap]
            subclasses = [h.to_dict() for h in sub_hits]

        seen_next: set[str] = {primary.name, primary.qualified_name}
        for hit in callee_hits:
            if hit.callee.startswith("<"):
                continue
            leaf = hit.callee.rsplit(".", 1)[-1]
            if hit.callee not in seen_next and leaf not in _SKIP_NEXT_TARGETS:
                seen_next.add(hit.callee)
                next_targets.append(hit.callee)
        for sub in subclasses:
            cname = str(sub.get("class_name", ""))
            if cname and cname not in seen_next:
                seen_next.add(cname)
                next_targets.append(cname)

    return SymbolDossier(
        query=symbol.strip(),
        definitions=tuple(defs),
        primary_body=primary_body,
        callers=tuple(callers),
        callees=tuple(callees),
        references=tuple(refs),
        subclasses=tuple(subclasses),
        next_targets=tuple(next_targets[:12]),
    )


def format_definitions_text(query: str, defs: Sequence[SymbolDefinition]) -> str:
    """Render concise plain-text go-to-definition results."""
    if not defs:
        return f"# Definitions for `{query}`: 0 matches"
    lines = [f"# Definitions for `{query}` ({len(defs)}):"]
    for d in defs:
        span = f"{d.file}:L{d.start_line}-L{d.end_line}"
        lines.append(f"- [{d.language}/{d.kind}] {d.qualified_name} @ {span} (score={d.match_score})")
        lines.append(f"  sig: {d.signature}")
        if d.docstring:
            lines.append(f"  doc: {d.docstring}")
    return "\n".join(lines)


def format_navigation_text(dossier: SymbolDossier) -> str:
    """Render a compact 1-shot SWELSP navigation dossier for CLI/LLM consumption."""
    lines = [format_definitions_text(dossier.query, dossier.definitions)]
    if dossier.primary_body:
        lines.append("\n## Body")
        lines.append(dossier.primary_body)
    if dossier.callers:
        lines.append(f"\n## Callers ({len(dossier.callers)})")
        for c in dossier.callers:
            lines.append(f"- {c['file']}:{c['line']} in `{c['enclosing_symbol']}` -> `{c['call_expr']}`")
    if dossier.callees:
        lines.append(f"\n## Callees ({len(dossier.callees)})")
        for c in dossier.callees:
            lines.append(f"- {c['file']}:{c['line']} `{c['caller_symbol']}` -> `{c['callee']}`")
    if dossier.subclasses:
        lines.append(f"\n## Subclasses ({len(dossier.subclasses)})")
        for s in dossier.subclasses:
            bases = ", ".join(s.get("bases", []))
            lines.append(f"- {s['file']}:{s['line']} class `{s['class_name']}({bases})`")
    if dossier.references:
        lines.append(f"\n## References ({len(dossier.references)})")
        for r in dossier.references:
            lines.append(f"- {r['file']}:{r['line']} [{r['kind']}] in `{r['enclosing_symbol']}`")
    if dossier.next_targets:
        lines.append(f"\n# Next navigate targets: {', '.join(dossier.next_targets)}")
    return "\n".join(lines)
