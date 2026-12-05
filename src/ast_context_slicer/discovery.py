"""Source file discovery for single-file and recursive directory slicing."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Sequence
from pathlib import Path

DEFAULT_IGNORE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
    }
)

BINARY_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".whl",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".apk",
        ".aab",
        ".gguf",
        ".onnx",
        ".safetensors",
        ".pt",
        ".pth",
        ".sqlite",
        ".db",
        ".woff",
        ".woff2",
        ".ttf",
    }
)


def _matches_glob(path: Path, glob_pattern: str | None) -> bool:
    if not glob_pattern:
        return True
    return fnmatch.fnmatch(path.name, glob_pattern) or path.match(glob_pattern)


def iter_source_files(
    paths: Sequence[str | Path],
    glob_pattern: str | None = None,
) -> list[Path]:
    """Expand explicit files and directories into deduplicated sorted text source files."""
    collected: list[Path] = []
    seen: set[Path] = set()

    for raw in paths:
        entry = Path(raw)
        if not entry.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if entry.is_file():
            resolved = entry.resolve()
            if resolved not in seen:
                seen.add(resolved)
                collected.append(entry)
            continue
        if not entry.is_dir():
            raise FileNotFoundError(f"Unsupported path: {raw}")

        for root, dirnames, filenames in os.walk(entry):
            dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_IGNORE_DIRS)
            for fname in sorted(filenames):
                candidate = Path(root) / fname
                if candidate.suffix.lower() in BINARY_SUFFIXES:
                    continue
                if not _matches_glob(candidate, glob_pattern):
                    continue
                resolved = candidate.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    collected.append(candidate)

    return collected
