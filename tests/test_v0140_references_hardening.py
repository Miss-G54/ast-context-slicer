"""TDD hardening tests for relative imports, dotted module imports, and PEP 695 type_params in find_references."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from ast_context_slicer.references import find_references


def test_find_references_resolves_relative_imports_with_qualifier(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    sub = pkg / "sub"
    sub.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "auth.py").write_text("def verify_token(tok: str) -> bool:\n    return bool(tok)\n", encoding="utf-8")
    (sub / "__init__.py").write_text("", encoding="utf-8")
    (sub / "caller.py").write_text(
        "from ..auth import verify_token as check_rel\n\n"
        "def run() -> bool:\n"
        "    return check_rel('t')\n",
        encoding="utf-8",
    )
    (pkg / "direct.py").write_text(
        "from . import auth\n"
        "from .auth import verify_token\n\n"
        "def run2() -> bool:\n"
        "    return verify_token('t')\n",
        encoding="utf-8",
    )

    hits = find_references([tmp_path], "pkg.auth.verify_token", root=tmp_path)
    triples = [(h.file, h.line, h.kind) for h in hits]
    assert ("pkg/sub/caller.py", 1, "import") in triples
    assert ("pkg/sub/caller.py", 4, "call") in triples
    assert ("pkg/direct.py", 2, "import") in triples
    assert ("pkg/direct.py", 5, "call") in triples


def test_find_references_tracks_dotted_import_alias(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import pkg.Target as PT\n\n"
        "def wrap(item: object) -> object:\n"
        "    return PT(item)\n",
        encoding="utf-8",
    )

    qual_hits = find_references([tmp_path], "pkg.Target", root=tmp_path)
    assert [(h.line, h.kind) for h in qual_hits] == [
        (1, "import"),
        (4, "call"),
    ]


@pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 695 type parameter syntax requires Python 3.12+")
def test_find_references_tracks_pep695_type_params(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "class Box[T: Target]:\n"
        "    pass\n\n"
        "def wrap[U: Target](item: U) -> U:\n"
        "    return item\n",
        encoding="utf-8",
    )

    plain_hits = find_references([tmp_path], "Target", root=tmp_path)
    assert any(h.line == 1 and h.kind == "annotation" for h in plain_hits)
    assert any(h.line == 4 and h.kind == "annotation" for h in plain_hits)
