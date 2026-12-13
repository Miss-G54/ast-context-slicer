"""JSON-RPC 2.0 stdio framing, path jailing, and strict argument validation for MCP."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, BinaryIO

PROTOCOL_VERSION = "2024-11-05"
MAX_MCP_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB framing cap
_MAX_MCP_HEADERS = 32
_MAX_MCP_HEADER_LINE = 8192
_MAX_DRAIN_BYTES = 16 * 1024 * 1024


def safe_resolve_path(raw: str, root: Path) -> Path:
    """Resolve ``raw`` relative to ``root`` and fail closed on any path escape."""
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ValueError(f"Invalid path: {raw!r}")
    base = root.resolve()
    cand = Path(raw)
    resolved = cand.resolve() if cand.is_absolute() else (base / cand).resolve()
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"Path escapes workspace root: {raw}") from exc
    return resolved


def parse_str_list(args: dict[str, Any], key: str) -> list[str]:
    """Validate optional string or list-of-strings argument strictly."""
    val = args.get(key)
    if val is None:
        return []
    if isinstance(val, str):
        return [val] if val.strip() else []
    if isinstance(val, list):
        out: list[str] = []
        for item in val:
            if not isinstance(item, str):
                raise TypeError(f"{key} items must be strings, got {type(item).__name__}")
            if item.strip():
                out.append(item)
        return out
    raise TypeError(f"{key} must be a string or list of strings, got {type(val).__name__}")


def parse_str(args: dict[str, Any], key: str, default: str = "") -> str:
    """Validate optional string argument strictly."""
    raw = args.get(key)
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise TypeError(f"{key} must be a string, got {type(raw).__name__}")
    return raw


def parse_bool(args: dict[str, Any], key: str, default: bool) -> bool:
    """Validate optional boolean argument strictly (never coerces string 'false' to True)."""
    raw = args.get(key)
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise TypeError(f"{key} must be a boolean, got {raw!r}")
    return raw


def parse_int(
    args: dict[str, Any],
    key: str,
    default: int | None,
    *,
    min_val: int = 1,
    max_val: int = 1_000_000,
) -> int | None:
    raw = args.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise TypeError(f"{key} must be an integer, got {type(raw).__name__}")
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return default
        try:
            val = int(stripped)
        except ValueError as exc:
            raise ValueError(f"{key} must be an integer, got {raw!r}") from exc
    else:
        val = raw
    if val < min_val:
        raise ValueError(f"{key} must be >= {min_val}, got {val}")
    return min(val, max_val)


def _decode_json_object(raw: bytes) -> dict[str, Any]:
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise TypeError("JSON-RPC payload must be a JSON object")
    return parsed


def _drain_line(stream: BinaryIO) -> None:
    drained = 0
    while drained < _MAX_DRAIN_BYTES:
        chunk = stream.readline(65536)
        if not chunk or chunk.endswith(b"\n"):
            break
        drained += len(chunk)


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_mcp_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message from ``stream``; returns ``(payload, framing_mode)``."""
    while True:
        line = stream.readline(_MAX_MCP_HEADER_LINE + 1)
        if not line:
            return None, "ndjson"
        if len(line) > _MAX_MCP_HEADER_LINE and not line.lower().startswith(b"content-length:"):
            rest = stream.readline(MAX_MCP_BODY_BYTES - len(line) + 1)
            line = line + rest
            if len(line) > MAX_MCP_BODY_BYTES:
                if not line.endswith(b"\n"):
                    _drain_line(stream)
                raise ValueError(f"NDJSON line exceeded {MAX_MCP_BODY_BYTES} bytes cap")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:") or (
            b":" in stripped and stripped[:1].isalpha() and not stripped.startswith(b"{")
        ):
            headers: dict[str, str] = {}
            hdr_count = 0
            while stripped:
                hdr_count += 1
                if hdr_count > _MAX_MCP_HEADERS or len(stripped) > _MAX_MCP_HEADER_LINE:
                    raise ValueError("Excessive MCP header count or size")
                if b":" in stripped:
                    k_b, v_b = stripped.split(b":", 1)
                    k = k_b.decode("ascii", errors="ignore").strip().lower()
                    v = v_b.decode("ascii", errors="ignore").strip()
                    if k == "content-length" and k in headers:
                        raise ValueError("Duplicate Content-Length header")
                    headers[k] = v
                line = stream.readline(_MAX_MCP_HEADER_LINE + 1)
                if not line:
                    return None, "content-length"
                stripped = line.strip()
            raw_len = headers.get("content-length", "")
            length = int(raw_len)
            if length <= 0 or length > MAX_MCP_BODY_BYTES:
                raise ValueError(f"Content-Length out of bounds (1..{MAX_MCP_BODY_BYTES}): {length}")
            body = _read_exact(stream, length)
            if not body:
                return None, "content-length"
            if len(body) < length:
                raise ValueError(f"Truncated MCP message body (expected {length} bytes, got {len(body)})")
            return _decode_json_object(body), "content-length"
        return _decode_json_object(stripped), "ndjson"


def write_mcp_message(stream: BinaryIO, payload: dict[str, Any], mode: str = "ndjson") -> None:
    """Write one JSON-RPC response using matching framing mode (``ndjson`` or ``content-length``)."""
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if mode == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()
