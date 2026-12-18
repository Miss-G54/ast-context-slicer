"""Language-aware lexer state and declaration extractors for Rust, Go, TS/JS, C#, Java, Kotlin, and C/C++."""

from __future__ import annotations

import re
from dataclasses import dataclass

_EXT_TO_LANG: dict[str, str] = {
    ".rs": "rust",
    ".go": "go",
    ".ts": "ts",
    ".tsx": "ts",
    ".mts": "ts",
    ".cts": "ts",
    ".js": "ts",
    ".jsx": "ts",
    ".mjs": "ts",
    ".cjs": "ts",
    ".cs": "csharp",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".c": "cpp",
    ".h": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
}

_RUST_MACRO_RE = re.compile(r"^macro_rules!\s+([A-Za-z_][A-Za-z0-9_]*)")
_RUST_DECL_RE = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(?:extern\s+(?:\"[^\"]+\"\s+)?)?"
    r"(fn|struct|enum|trait|type|mod|impl)\b(?:<[^>]*>)?\s*([A-Za-z_][A-Za-z0-9_:]*)"
)
_TS_ARROW_RE = re.compile(
    r"^(?:export\s+(?:default\s+)?)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
    r"(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*[^=]+)?=>"
)
_TS_METHOD_RE = re.compile(
    r"^(?:(?:public|private|protected|readonly|static|override|abstract|async)\s+)*"
    r"(?:(get|set)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::\s*[^{;]+)?\{"
)
_CS_NS_RE = re.compile(r"^namespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*(?:;|\{|$)")
_CS_DECL_RE = re.compile(
    r"^(?:(?:public|private|protected|internal|file|static|sealed|abstract|partial|readonly|ref|unsafe|new)\s+)*"
    r"(record\s+struct|record\s+class|record|class|struct|interface|enum|delegate)\s+"
    r"(?:[A-Za-z_][A-Za-z0-9_<>,.?\[\]]+\s+)?([A-Za-z_][A-Za-z0-9_]*)"
)
_CS_EVENT_RE = re.compile(
    r"^(?:(?:public|private|protected|internal|static|virtual|override|sealed|new)\s+)*"
    r"event\s+[A-Za-z_][A-Za-z0-9_<>,.?\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_CS_EXPR_METHOD_RE = re.compile(
    r"^(?:(?:public|private|protected|internal|static|virtual|override|async|sealed|new|partial)\s+)+"
    r"[A-Za-z_][A-Za-z0-9_<>,.?\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*=>"
)
_GO_FUNC_RE = re.compile(r"^func\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*\(")
_GO_TYPE_RE = re.compile(r"^type\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s+")
_JAVA_TYPE_RE = re.compile(
    r"^(?:(?:public|protected|private|abstract|final|static|sealed|non-sealed|strictfp)\s+)*"
    r"(class|interface|enum|record|@interface)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_JAVA_METHOD_RE = re.compile(
    r"^(?:(?:public|protected|private|static|final|abstract|synchronized|native|default)\s+)+"
    r"(?:<[^>]+>\s+)?[A-Za-z_][A-Za-z0-9_<>,.?\[\]\s]*?\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:throws\s+[^{;]+)?\{"
)
_KT_TYPE_RE = re.compile(
    r"^(?:(?:public|private|protected|internal|open|final|abstract|sealed|data|enum|inner|"
    r"annotation|value|inline|expect|actual)\s+)*"
    r"(class|interface|object|typealias)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_KT_COMPANION_RE = re.compile(
    r"^(?:(?:public|private|protected|internal)\s+)*companion\s+object(?:\s+([A-Za-z_][A-Za-z0-9_]*))?"
)
_KT_FUN_RE = re.compile(
    r"^(?:(?:public|private|protected|internal|open|final|abstract|override|suspend|inline|"
    r"noinline|crossinline|tailrec|operator|infix|external|expect|actual)\s+)*"
    r"fun\s+(?:<[^>]+>\s+)?(?:([A-Za-z_][A-Za-z0-9_.<>?, ]*)\.)?"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]+>)?\s*\("
)
_CPP_NS_RE = re.compile(r"^(?:inline\s+)?namespace\s+([A-Za-z_][A-Za-z0-9_:]*)")
_CPP_TYPE_RE = re.compile(
    r"^(?:template\s*<[^>]*>\s*)?(?:typedef\s+)?"
    r"(class|struct|union|enum\s+class|enum\s+struct|enum)\s+"
    r"(?:alignas\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_:]*)\s*(?:final\s*)?(?::[^{;]+)?(?:\{.*|$)"
)
_CPP_DTOR_RE = re.compile(
    r"^(?:(?:virtual|inline|constexpr)\s+)*([A-Za-z_][A-Za-z0-9_:]*::)?(~[A-Za-z_][A-Za-z0-9_]*)"
    r"\s*\(\s*\)\s*(?:noexcept\b\s*)?(?:override\b\s*)?(?:\{|$)"
)

_NON_METHOD_NAMES = frozenset(
    {"if", "else", "for", "while", "switch", "catch", "return", "throw", "typeof", "match", "loop"}
)


@dataclass(frozen=True)
class LexState:
    """Multi-line lexical context carried across non-Python source lines."""

    in_block_comment: bool = False
    in_backtick: bool = False
    raw_hashes: int | None = None
    in_verbatim_str: bool = False
    in_triple_quote: bool = False
    cpp_raw_delim: str | None = None


def detect_lang(suffix: str) -> str:
    """Map a file extension (e.g. ``.rs``, ``.ts``, ``.cs``) to a profile key."""
    return _EXT_TO_LANG.get((suffix or "").lower().strip(), "generic")


def _is_rust_char_literal(line: str, idx: int) -> int:
    """If ``line[idx] == "'"`` starts a Rust char literal, return end index + 1; else 0 (lifetime)."""
    n = len(line)
    if idx + 2 < n and line[idx + 1] != "\\" and line[idx + 2] == "'":
        return idx + 3
    if idx + 3 < n and line[idx + 1] == "\\":
        end = line.find("'", idx + 2)
        if end != -1 and end - idx <= 10:
            return end + 1
    return 0


def _match_rust_raw_open(line: str, idx: int) -> tuple[int, int] | None:
    """Detect Rust raw string opener ``r"..."`` or ``r#"..."#``; return ``(hashes, next_idx)``."""
    n = len(line)
    if line[idx] != "r":
        return None
    if idx > 0 and (line[idx - 1].isalnum() or line[idx - 1] == "_"):
        return None
    j = idx + 1
    while j < n and line[j] == "#":
        j += 1
    if j < n and line[j] == '"':
        return (j - idx - 1, j + 1)
    return None


def _match_cpp_raw_open(line: str, idx: int) -> tuple[str, int] | None:
    """Detect C++11 raw string opener ``R"delim(``; return ``(delim, next_idx)``."""
    n = len(line)
    if line[idx] != "R" or idx + 2 >= n or line[idx + 1] != '"':
        return None
    if idx > 0 and (line[idx - 1].isalnum() or line[idx - 1] == "_"):
        return None
    j = idx + 2
    while j < n and j - (idx + 2) <= 16:
        ch = line[j]
        if ch == "(":
            return (line[idx + 2 : j], j + 1)
        if ch.isspace() or ch in (")", "\\"):
            return None
        j += 1
    return None


def scan_line_state(
    line: str,
    state: LexState | None = None,
    lang: str = "generic",
) -> tuple[int, bool, LexState, str]:
    """Scan one line returning ``(brace_delta, seen_open_brace, next_state, code_without_comments)``."""
    st = state or LexState()
    in_bc = st.in_block_comment
    in_bt = st.in_backtick
    raw_h = st.raw_hashes
    in_verb = st.in_verbatim_str
    in_tq = st.in_triple_quote
    cpp_delim = st.cpp_raw_delim

    delta = 0
    seen_open = False
    quote: str | None = None
    code_chars: list[str] = []
    i = 0
    n = len(line)

    while i < n:
        ch = line[i]
        if in_bc:
            if ch == "*" and i + 1 < n and line[i + 1] == "/":
                in_bc = False
                i += 2
                continue
            i += 1
            continue

        if raw_h is not None:
            code_chars.append(ch)
            if ch == '"' and line[i + 1 : i + 1 + raw_h] == "#" * raw_h:
                code_chars.append("#" * raw_h)
                i += 1 + raw_h
                raw_h = None
                continue
            i += 1
            continue

        if in_verb:
            code_chars.append(ch)
            if ch == '"':
                if i + 1 < n and line[i + 1] == '"':
                    code_chars.append('"')
                    i += 2
                    continue
                in_verb = False
            i += 1
            continue

        if in_bt:
            code_chars.append(ch)
            if ch == "\\" and lang == "ts" and i + 1 < n:
                code_chars.append(line[i + 1])
                i += 2
                continue
            if ch == "`":
                in_bt = False
            i += 1
            continue

        if cpp_delim is not None:
            closer = f"){cpp_delim}\""
            if line.startswith(closer, i):
                code_chars.append(closer)
                i += len(closer)
                cpp_delim = None
                continue
            code_chars.append(ch)
            i += 1
            continue

        if in_tq:
            if ch == "\\" and lang == "java" and i + 1 < n:
                code_chars.append(line[i : i + 2])
                i += 2
                continue
            if line.startswith('"""', i):
                code_chars.append('"""')
                i += 3
                in_tq = False
                continue
            code_chars.append(ch)
            i += 1
            continue

        if quote is not None:
            code_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                code_chars.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue

        if ch == "/" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "/":
                break
            if nxt == "*":
                in_bc = True
                i += 2
                continue

        if lang == "rust" and ch == "r":
            raw_open = _match_rust_raw_open(line, i)
            if raw_open is not None:
                raw_h, nxt_i = raw_open
                code_chars.append(line[i:nxt_i])
                i = nxt_i
                continue

        if lang == "csharp" and ch == "@" and i + 1 < n and line[i + 1] == '"':
            code_chars.append('@"')
            in_verb = True
            i += 2
            continue

        if lang in ("java", "kotlin") and line.startswith('"""', i):
            code_chars.append('"""')
            in_tq = True
            i += 3
            continue

        if lang == "cpp" and ch == "R":
            cpp_open = _match_cpp_raw_open(line, i)
            if cpp_open is not None:
                cpp_delim, nxt_i = cpp_open
                code_chars.append(line[i:nxt_i])
                i = nxt_i
                continue

        if ch == "`" and lang in ("go", "ts"):
            code_chars.append(ch)
            in_bt = True
            i += 1
            continue

        if ch == "'" and lang == "rust":
            char_end = _is_rust_char_literal(line, i)
            if char_end:
                code_chars.append(line[i:char_end])
                i = char_end
                continue
            code_chars.append(ch)
            i += 1
            continue

        code_chars.append(ch)
        if ch in ('"', "'", "`"):
            quote = ch
        elif ch == "{":
            delta += 1
            seen_open = True
        elif ch == "}":
            delta -= 1
        i += 1

    next_state = LexState(
        in_block_comment=in_bc,
        in_backtick=in_bt,
        raw_hashes=raw_h,
        in_verbatim_str=in_verb,
        in_triple_quote=in_tq,
        cpp_raw_delim=cpp_delim,
    )
    return delta, seen_open, next_state, "".join(code_chars)


def extract_lang_decl(stripped: str, lang: str) -> tuple[str, str] | None:
    """Extract language-specific ``(kind, name)`` for Rust, Go, TypeScript/JS, and C#."""
    if lang == "rust":
        mm = _RUST_MACRO_RE.match(stripped)
        if mm:
            return "macro", mm.group(1)
        mr = _RUST_DECL_RE.match(stripped)
        if mr:
            return mr.group(1), mr.group(2)
        return None

    if lang == "go":
        mg = _GO_FUNC_RE.match(stripped)
        if mg:
            return "func", mg.group(1)
        mt = _GO_TYPE_RE.match(stripped)
        if mt:
            return "type", mt.group(1)
        return None

    if lang == "ts":
        ma = _TS_ARROW_RE.match(stripped)
        if ma:
            return "function", ma.group(1)
        mm = _TS_METHOD_RE.match(stripped)
        if mm and mm.group(2) not in _NON_METHOD_NAMES:
            return "method", mm.group(2)
        return None

    if lang == "csharp":
        mn = _CS_NS_RE.match(stripped)
        if mn:
            return "namespace", mn.group(1)
        mc = _CS_DECL_RE.match(stripped)
        if mc:
            return mc.group(1).split()[0], mc.group(2)
        me = _CS_EVENT_RE.match(stripped)
        if me:
            return "event", me.group(1)
        mx = _CS_EXPR_METHOD_RE.match(stripped)
        if mx and mx.group(1) not in _NON_METHOD_NAMES:
            return "method", mx.group(1)
        return None

    if lang == "java":
        mt = _JAVA_TYPE_RE.match(stripped)
        if mt:
            return mt.group(1).lstrip("@"), mt.group(2)
        mm = _JAVA_METHOD_RE.match(stripped)
        if mm and mm.group(1) not in _NON_METHOD_NAMES:
            return "method", mm.group(1)
        return None

    if lang == "kotlin":
        mc = _KT_COMPANION_RE.match(stripped)
        if mc:
            return "object", mc.group(1) or "Companion"
        mt = _KT_TYPE_RE.match(stripped)
        if mt:
            return mt.group(1), mt.group(2)
        mf = _KT_FUN_RE.match(stripped)
        if mf:
            recv, name = mf.group(1), mf.group(2)
            clean_recv = recv.strip().split("<", 1)[0].strip() if recv else ""
            return "fun", f"{clean_recv}.{name}" if clean_recv else name
        return None

    if lang == "cpp":
        mn = _CPP_NS_RE.match(stripped)
        if mn:
            return "namespace", mn.group(1)
        mt = _CPP_TYPE_RE.match(stripped)
        if mt:
            return mt.group(1).split()[0], mt.group(2)
        md = _CPP_DTOR_RE.match(stripped)
        if md:
            return "func", f"{md.group(1) or ''}{md.group(2)}"
        return None

    return None
