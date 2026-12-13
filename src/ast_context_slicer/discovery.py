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


def matches_exclude(
    path: Path,
    exclude_patterns: Sequence[str] | None,
    *,
    base_dir: Path | None = None,
) -> bool:
    """Return True when ``path`` matches any glob in ``exclude_patterns``."""
    if not exclude_patterns:
        return False
    rel_posix = ""
    if base_dir is not None:
        try:
            rel_posix = path.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            rel_posix = path.as_posix()
    for pat in exclude_patterns:
        clean = pat.strip()
        if not clean:
            continue
        if fnmatch.fnmatch(path.name, clean) or path.match(clean):
            return True
        if rel_posix and fnmatch.fnmatch(rel_posix, clean):
            return True
    return False


def iter_source_files(
    paths: Sequence[str | Path],
    glob_pattern: str | None = None,
    exclude_patterns: Sequence[str] | None = None,
) -> list[Path]:
    """Expand explicit files and directories into deduplicated sorted text source files."""
    collected: list[Path] = []
    seen: set[Path] = set()
    excludes = tuple(p.strip() for p in (exclude_patterns or ()) if p and p.strip())

    for raw in paths:
        entry = Path(raw)
        if not entry.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if entry.is_file():
            if excludes and matches_exclude(entry, excludes):
                continue
            resolved = entry.resolve()
            if resolved not in seen:
                seen.add(resolved)
                collected.append(entry)
            continue
        if not entry.is_dir():
            raise FileNotFoundError(f"Unsupported path: {raw}")

        entry_root = entry.resolve()
        for root, dirnames, filenames in os.walk(entry):
            root_path = Path(root)
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in DEFAULT_IGNORE_DIRS
                and not (excludes and matches_exclude(root_path / d, excludes, base_dir=entry))
            )
            for fname in sorted(filenames):
                candidate = root_path / fname
                if candidate.suffix.lower() in BINARY_SUFFIXES:
                    continue
                if not _matches_glob(candidate, glob_pattern):
                    continue
                if excludes and matches_exclude(candidate, excludes, base_dir=entry):
                    continue
                resolved = candidate.resolve()
                try:
                    resolved.relative_to(entry_root)
                except ValueError:
                    continue
                if not resolved.is_file():
                    continue
                if resolved not in seen:
                    seen.add(resolved)
                    collected.append(candidate)

    return collected
