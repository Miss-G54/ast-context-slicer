"""TDD tests for import-alias propagation and dotted module.symbol calls in find_callers."""

from __future__ import annotations

from pathlib import Path

from ast_context_slicer.callers import find_callers


def test_find_callers_tracks_from_import_aliases(tmp_path: Path) -> None:
    (tmp_path / "core.py").write_text(
        "def compute(x: int) -> int:\n    return x * 2\n",
        encoding="utf-8",
    )
    (tmp_path / "consumer.py").write_text(
        "from core import compute as calc\n\n"
        "def pipeline(n: int) -> int:\n"
        "    return calc(n)\n",
        encoding="utf-8",
    )

    hits = find_callers([tmp_path], "compute", root=tmp_path)
    assert [(h.file, h.line, h.enclosing_symbol, h.kind) for h in hits] == [
        ("consumer.py", 4, "pipeline", "direct"),
    ]


def test_find_callers_dotted_module_symbol_matches_direct_and_aliased_from_imports(
    tmp_path: Path,
) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "auth.py").write_text(
        "def verify_token(tok: str) -> bool:\n    return bool(tok)\n",
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "from pkg.auth import verify_token\n"
        "from pkg.auth import verify_token as check_tok\n\n"
        "def handle(tok: str) -> bool:\n"
        "    return verify_token(tok) and check_tok(tok)\n",
        encoding="utf-8",
    )
    (tmp_path / "unrelated.py").write_text(
        "def verify_token(x: str) -> bool:\n    return False\n\n"
        "def run() -> bool:\n    return verify_token('a')\n",
        encoding="utf-8",
    )

    hits = find_callers([tmp_path], "pkg.auth.verify_token", root=tmp_path)
    assert [(h.file, h.line, h.enclosing_symbol, h.kind) for h in hits] == [
        ("api.py", 5, "handle", "direct"),
        ("api.py", 5, "handle", "direct"),
    ]
