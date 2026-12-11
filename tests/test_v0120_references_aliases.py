"""TDD tests for import-alias propagation and dotted module.symbol resolution in find_references."""

from __future__ import annotations

from pathlib import Path

from ast_context_slicer.references import find_references


def test_find_references_tracks_import_aliases_in_from_imports(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(
        "class PolicyConfig:\n    pass\n\nclass PolicyError(Exception):\n    pass\n",
        encoding="utf-8",
    )
    (tmp_path / "consumer.py").write_text(
        "from models import PolicyConfig as PC, PolicyError as PE\n\n"
        "class SubConfig(PC):\n"
        "    def run(self, cfg: PC) -> PC:\n"
        "        try:\n"
        "            _ = PC()\n"
        "        except PE as exc:\n"
        "            raise PE('fail') from exc\n",
        encoding="utf-8",
    )

    cfg_hits = find_references([tmp_path], "PolicyConfig", root=tmp_path)
    assert [(h.file, h.line, h.kind, h.enclosing_symbol) for h in cfg_hits] == [
        ("consumer.py", 1, "import", "<module>"),
        ("consumer.py", 3, "base_class", "<module>"),
        ("consumer.py", 4, "annotation", "SubConfig.run"),
        ("consumer.py", 4, "annotation", "SubConfig.run"),
        ("consumer.py", 6, "call", "SubConfig.run"),
    ]

    err_hits = find_references([tmp_path], "PolicyError", root=tmp_path)
    assert [(h.file, h.line, h.kind) for h in err_hits] == [
        ("consumer.py", 1, "import"),
        ("consumer.py", 7, "except"),
        ("consumer.py", 8, "raise"),
    ]


def test_find_references_dotted_module_symbol_resolves_from_import_without_unrelated_noise(
    tmp_path: Path,
) -> None:
    (tmp_path / "auth.py").write_text("def verify_token(tok: str) -> bool:\n    return bool(tok)\n", encoding="utf-8")
    (tmp_path / "api.py").write_text(
        "from auth import verify_token as check_tok\n\n"
        "def endpoint(tok: str) -> bool:\n"
        "    return check_tok(tok)\n",
        encoding="utf-8",
    )
    (tmp_path / "unrelated.py").write_text(
        "def verify_token() -> None:\n    pass\n\ndef local_run() -> None:\n    verify_token()\n",
        encoding="utf-8",
    )

    hits = find_references([tmp_path], "auth.verify_token", root=tmp_path)
    assert [(h.file, h.line, h.kind, h.enclosing_symbol) for h in hits] == [
        ("api.py", 1, "import", "<module>"),
        ("api.py", 4, "call", "endpoint"),
    ]
