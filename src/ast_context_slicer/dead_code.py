"""Zero-dependency AST dead-code and unused-symbol detector for Python projects."""

from __future__ import annotations

import ast
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ._version import __version__
from .discovery import iter_source_files, read_source_text

_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_SCRIPT_ENTRY_RE = re.compile(r'^\s*[A-Za-z0-9_.-]+\s*=\s*["\'][^"\']+:([A-Za-z_][A-Za-z0-9_]*)["\']')
_DYNAMIC_ATTR_BUILTINS = frozenset({"getattr", "hasattr", "setattr", "delattr"})
_EXEMPT_METHODS = frozenset(
    {"generic_visit", "setUp", "setUpClass", "setUpModule", "tearDown", "tearDownClass", "tearDownModule"}
)
_EXEMPT_DECORATORS = frozenset(
    {
        "abstractmethod", "argument", "callback", "command", "computed_field", "delete", "deleter",
        "exception_handler", "field_validator", "fixture", "get", "group", "head", "hook", "hookimpl",
        "hookspec", "middleware", "model_validator", "on_event", "option", "options", "overload",
        "override", "patch", "post", "prompt", "property", "put", "receiver", "register", "resource",
        "root_validator", "route", "setter", "shared_task", "signal", "singledispatch", "task", "tool",
        "validator", "websocket",
    }
)


@dataclass(frozen=True)
class DeadSymbol:
    """Single potentially dead Python symbol with 1-based line span and confidence."""

    file: str
    kind: str
    name: str
    start_line: int
    end_line: int
    lines: int
    confidence: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DeadCodeReport:
    """Project-wide AST dead-code audit summary."""

    root: str
    scanned_files: int
    total_definitions: int
    skipped_exported: int
    dead_symbols: tuple[DeadSymbol, ...]
    reclaimable_lines: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "scanned_files": self.scanned_files,
            "total_definitions": self.total_definitions,
            "skipped_exported": self.skipped_exported,
            "dead_count": len(self.dead_symbols),
            "reclaimable_lines": self.reclaimable_lines,
            "dead_symbols": [s.to_dict() for s in self.dead_symbols],
        }

    def to_sarif(self, tool_version: str = __version__) -> dict[str, Any]:
        """Serialize dead-symbol findings to SARIF 2.1.0 for GitHub Code Scanning / CI."""
        results = [
            {
                "ruleId": "ACS-DEAD-001" if sym.reason == "no_references" else "ACS-DEAD-002",
                "level": "warning" if sym.confidence == "high" else "note",
                "message": {
                    "text": (
                        f"Unused {sym.kind} `{sym.name}` ({sym.lines} lines, "
                        f"confidence={sym.confidence}, reason={sym.reason})."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": sym.file},
                            "region": {"startLine": sym.start_line, "endLine": sym.end_line},
                        }
                    }
                ],
            }
            for sym in self.dead_symbols
        ]
        rules = [
            {"id": "ACS-DEAD-001", "shortDescription": {"text": "Unreferenced Python symbol"}},
            {"id": "ACS-DEAD-002", "shortDescription": {"text": "Self-recursive Python symbol with no external callers"}},
        ]
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "ast-context-slicer", "version": tool_version, "rules": rules}}, "results": results}],
        }


@dataclass(frozen=True)
class _CandidateDef:
    def_id: str
    file: str
    kind: str
    qual_name: str
    short_name: str
    start_line: int
    end_line: int
    confidence: str


def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _has_exempt_decorator(decs: Sequence[ast.expr]) -> bool:
    for dec in decs:
        target = dec.func if isinstance(dec, ast.Call) else dec
        leaf = target.id if isinstance(target, ast.Name) else (target.attr if isinstance(target, ast.Attribute) else "")
        if leaf in _EXEMPT_DECORATORS:
            return True
    return False


def _extract_module_exports(tree: ast.Module) -> set[str]:
    """Collect string names explicitly exported via ``__all__``."""
    exports: set[str] = set()

    def _collect(node: ast.expr | None) -> None:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    exports.add(elt.value)

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets):
                _collect(stmt.value)
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "__all__":
                _collect(stmt.value)
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            fn = stmt.value.func
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "__all__" and stmt.value.args:
                arg0 = stmt.value.args[0]
                if fn.attr == "append" and isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    exports.add(arg0.value)
                elif fn.attr == "extend":
                    _collect(arg0)
    return exports


def _discover_pyproject_entrypoints(root: Path | None) -> set[str]:
    """Read ``[project.scripts]`` / ``[project.gui-scripts]`` target names if present."""
    if root is None or not (root / "pyproject.toml").is_file():
        return set()
    try:
        raw = (root / "pyproject.toml").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return set()
    names: set[str] = set()
    if sys.version_info >= (3, 11):
        try:
            import tomllib

            proj = tomllib.loads(raw).get("project")
            if isinstance(proj, dict):
                for section in ("scripts", "gui-scripts"):
                    entries = proj.get(section)
                    if isinstance(entries, dict):
                        for target in entries.values():
                            if isinstance(target, str) and ":" in target:
                                attr = target.rsplit(":", 1)[1].strip().split(".", 1)[0]
                                if attr:
                                    names.add(attr)
            return names
        except ValueError:
            return set()
    in_scripts = False
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_scripts = s in ("[project.scripts]", "[project.gui-scripts]")
        elif in_scripts:
            m = _SCRIPT_ENTRY_RE.match(s)
            if m:
                names.add(m.group(1))
    return names


def _is_test_file(fp: Path) -> bool:
    return fp.name.startswith("test_") or fp.name.endswith("_test.py") or fp.name == "conftest.py"


class _FileAuditVisitor(ast.NodeVisitor):
    """Collect candidate definitions and scoped references in one AST pass."""

    def __init__(
        self, *, rel_path: str, is_test: bool, exports: set[str], entrypoints: set[str],
        include_exports: bool, include_methods: bool, ref_intersections: dict[str, set[str]],
    ) -> None:
        self.rel_path = rel_path
        self.is_test = is_test
        self.exports = exports
        self.entrypoints = entrypoints
        self.include_exports = include_exports
        self.include_methods = include_methods
        self.ref_intersections = ref_intersections
        self._class_stack: list[str] = []
        self._func_depth = 0
        self._def_id_stack: list[str] = []
        self.candidates: list[_CandidateDef] = []
        self.skipped_exported = 0

    def _record_ref(self, name: str) -> None:
        if not name or _is_dunder(name):
            return
        cur = set(self._def_id_stack)
        if name not in self.ref_intersections:
            self.ref_intersections[name] = cur
        else:
            self.ref_intersections[name].intersection_update(cur)

    def _record_annotation_strings(self, node: ast.AST | None) -> None:
        if node is None:
            return
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                for tok in _IDENT_RE.findall(sub.value):
                    self._record_ref(tok)

    def _add_candidate(self, node: ast.AST, kind: str, qual: str, short: str, conf: str) -> str:
        ln = int(getattr(node, "lineno", 1))
        end_ln = int(getattr(node, "end_lineno", ln) or ln)
        def_id = f"{self.rel_path}:{qual}:{ln}"
        self.candidates.append(_CandidateDef(def_id, self.rel_path, kind, qual, short, ln, end_ln, conf))
        return def_id

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name != "*":
                self._record_ref(alias.name.rsplit(".", 1)[-1])

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self._record_ref(node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self._record_ref(node.attr)
        self.visit(node.value)

    def visit_Call(self, node: ast.Call) -> None:
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in _DYNAMIC_ATTR_BUILTINS
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            and node.args[1].value.isidentifier()
        ):
            self._record_ref(node.args[1].value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._record_annotation_strings(node.annotation)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
            self._record_annotation_strings(base)
        for kw in node.keywords:
            self.visit(kw.value)

        pushed_id: str | None = None
        name = node.name
        if (
            self._func_depth == 0
            and not self._class_stack
            and not _is_dunder(name)
            and not (self.is_test and name.startswith("Test"))
            and not _has_exempt_decorator(node.decorator_list)
        ):
            if (name in self.exports or name in self.entrypoints) and not self.include_exports:
                self.skipped_exported += 1
            else:
                pushed_id = self._add_candidate(
                    node, "class", name, name, "high" if name.startswith("_") else "medium"
                )

        self._class_stack.append(name)
        if pushed_id:
            self._def_id_stack.append(pushed_id)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            if pushed_id:
                self._def_id_stack.pop()
            self._class_stack.pop()

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef, *, is_async: bool) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for arg in (*node.args.posonlyargs, *node.args.args, node.args.vararg, *node.args.kwonlyargs, node.args.kwarg):
            if arg is not None and arg.annotation is not None:
                self.visit(arg.annotation)
                self._record_annotation_strings(arg.annotation)
        for default in (*node.args.defaults, *node.args.kw_defaults):
            if default is not None:
                self.visit(default)
        if node.returns is not None:
            self.visit(node.returns)
            self._record_annotation_strings(node.returns)

        pushed_id: str | None = None
        name = node.name
        if self._func_depth == 0 and not _is_dunder(name) and not _has_exempt_decorator(node.decorator_list):
            if not self._class_stack:
                if name != "main" and not (self.is_test and name.startswith(("test_", "pytest_"))):
                    if (name in self.exports or name in self.entrypoints) and not self.include_exports:
                        self.skipped_exported += 1
                    else:
                        kind = "async_function" if is_async else "function"
                        pushed_id = self._add_candidate(node, kind, name, name, "high" if name.startswith("_") else "medium")
            elif len(self._class_stack) == 1:
                is_priv = name.startswith("_") and not name.startswith("__")
                skip = name in _EXEMPT_METHODS or name.startswith(("visit_", "leave_", "pytest_")) or (self.is_test and name.startswith("test_"))
                if not skip and (is_priv or self.include_methods):
                    kind = "async_method" if is_async else "method"
                    pushed_id = self._add_candidate(node, kind, f"{self._class_stack[0]}.{name}", name, "high" if is_priv else "medium")

        self._func_depth += 1
        if pushed_id:
            self._def_id_stack.append(pushed_id)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            if pushed_id:
                self._def_id_stack.pop()
            self._func_depth -= 1

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node, is_async=False)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node, is_async=True)


def find_dead_symbols(
    paths: Sequence[str | Path],
    *,
    root: str | Path | None = None,
    glob_pattern: str | None = "*.py",
    exclude: Sequence[str] | None = None,
    include_exports: bool = False,
    include_methods: bool = False,
    min_confidence: str = "medium",
    limit: int = 200,
) -> DeadCodeReport:
    """Detect unreferenced Python functions, classes, and methods across ``paths``."""
    if min_confidence not in ("medium", "high"):
        raise ValueError("min_confidence must be 'medium' or 'high'")
    base_root = Path(root).resolve() if root is not None else Path.cwd().resolve()
    entrypoints = _discover_pyproject_entrypoints(base_root)
    cap = max(1, int(limit or 200))

    ref_intersections: dict[str, set[str]] = {}
    all_candidates: list[_CandidateDef] = []
    scanned_files = skipped_exported = 0

    for fp in iter_source_files(paths, glob_pattern=glob_pattern, exclude_patterns=exclude):
        if fp.suffix.lower() != ".py":
            continue
        try:
            tree = ast.parse(read_source_text(fp), filename=str(fp))
        except (OSError, SyntaxError, ValueError):
            continue
        scanned_files += 1
        try:
            rel = fp.resolve().relative_to(base_root).as_posix()
        except ValueError:
            rel = fp.as_posix()

        visitor = _FileAuditVisitor(
            rel_path=rel, is_test=_is_test_file(fp), exports=_extract_module_exports(tree),
            entrypoints=entrypoints, include_exports=include_exports, include_methods=include_methods,
            ref_intersections=ref_intersections,
        )
        visitor.visit(tree)
        all_candidates.extend(visitor.candidates)
        skipped_exported += visitor.skipped_exported

    dead: list[DeadSymbol] = []
    for cand in all_candidates:
        if min_confidence == "high" and cand.confidence != "high":
            continue
        owners = ref_intersections.get(cand.short_name)
        reason = "no_references" if owners is None else ("self_recursive_only" if cand.def_id in owners else None)
        if reason is not None:
            dead.append(
                DeadSymbol(
                    file=cand.file, kind=cand.kind, name=cand.qual_name,
                    start_line=cand.start_line, end_line=cand.end_line,
                    lines=max(1, cand.end_line - cand.start_line + 1),
                    confidence=cand.confidence, reason=reason,
                )
            )

    dead.sort(key=lambda s: (0 if s.confidence == "high" else 1, -s.lines, s.file, s.start_line))
    clipped = tuple(dead[:cap])
    return DeadCodeReport(
        root=base_root.as_posix(), scanned_files=scanned_files, total_definitions=len(all_candidates),
        skipped_exported=skipped_exported, dead_symbols=clipped, reclaimable_lines=sum(s.lines for s in clipped),
    )


def format_dead_code_text(report: DeadCodeReport) -> str:
    """Render a compact human/agent-readable dead-code report."""
    header = (
        f"# Dead-Code Audit ({len(report.dead_symbols)} unused / {report.total_definitions} checked"
        f" across {report.scanned_files} files, {report.skipped_exported} exported skipped"
        f", ~{report.reclaimable_lines} reclaimable lines)"
    )
    if not report.dead_symbols:
        return f"{header}\nNo unused symbols detected."
    lines = [header]
    for sym in report.dead_symbols:
        span = f"L{sym.start_line}" if sym.start_line == sym.end_line else f"L{sym.start_line}-L{sym.end_line}"
        lines.append(f"- [{sym.confidence}] {sym.file}:{span} {sym.kind} `{sym.name}` ({sym.lines}L, {sym.reason})")
    return "\n".join(lines)
