"""Regression tests for nested closures, chained callees, and aliased subclass discovery."""

from __future__ import annotations

from pathlib import Path

from ast_context_slicer.callees import find_callees, find_subclasses


def test_find_callees_captures_nested_closures_deep_chains_and_super(tmp_path: Path) -> None:
    src = tmp_path / "svc.py"
    src.write_text(
        "class Parent:\n"
        "    def run(self) -> None:\n"
        "        pass\n\n"
        "class Worker(Parent):\n"
        "    def process(self, ctx) -> None:\n"
        "        def _inner() -> None:\n"
        "            audit_event()\n"
        "        _inner()\n"
        "        super().run()\n"
        "        ctx.app.services.metrics.record.inc()\n",
        encoding="utf-8",
    )

    dotted = [c.callee for c in find_callees([tmp_path], "Worker.process", root=tmp_path)]
    assert "audit_event" in dotted
    assert "super().run" in dotted
    assert "ctx.app.services.metrics.record.inc" in dotted

    unqualified = [c.callee for c in find_callees([tmp_path], "process", root=tmp_path)]
    assert "audit_event" in unqualified


def test_find_subclasses_resolves_aliased_imports_and_sorts_by_line(tmp_path: Path) -> None:
    (tmp_path / "derived.py").write_text(
        "from mypkg.core import BasePlugin as AliasPlugin\n"
        "import mypkg.core as core_mod\n\n"
        "class Outer:\n"
        "    class NestedSub(AliasPlugin):\n"
        "        pass\n\n"
        "class FirstSub(AliasPlugin):\n"
        "    pass\n\n"
        "class SecondSub(core_mod.BasePlugin[str]):\n"
        "    pass\n",
        encoding="utf-8",
    )

    unqualified = find_subclasses([tmp_path], "BasePlugin", root=tmp_path)
    assert [s.class_name for s in unqualified] == ["NestedSub", "FirstSub", "SecondSub"]
    assert [s.line for s in unqualified] == sorted(s.line for s in unqualified)

    qualified = find_subclasses([tmp_path], "mypkg.core.BasePlugin", root=tmp_path)
    assert [s.class_name for s in qualified] == ["NestedSub", "FirstSub", "SecondSub"]
