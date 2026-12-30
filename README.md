# AST Context Slicer (`ast-context-slicer`)

[![CI](https://github.com/Miss-G54/ast-context-slicer/actions/workflows/ci.yml/badge.svg)](https://github.com/Miss-G54/ast-context-slicer/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Zero-dependency Python AST & outline slicer designed to keep LLM coding agents fast, focused, and token-efficient.

Instead of loading hundreds of lines of boilerplate into context, `ast-context-slicer` collapses function and method bodies to `...` while keeping:
- signatures and type annotations,
- module, class, and function docstrings,
- class-level and module-level annotated attributes (`AnnAssign`, automatically compacting oversized literal tables to `...` unless targeted), constants (`Assign`), and PEP 695 `type` aliases,
- full source bodies for one or more requested symbols (`-t func`, `-t ClassName`, `-t ClassName.method`, plus `--only-matching` across directories),
- **same-file dependency expansion** (`--with-deps`, `--deps-depth N`) — walks Python AST references from targeted or diff-touched symbols to automatically expand local helper functions, `self.`/`cls.` methods, classes, and oversized constant tables (cycle-safe, respects shadowed local parameters),
- **cross-file Python import resolution** (`--resolve-imports`, `--imports-depth N`) — resolves local relative and project-root Python imports (never crawling stdlib or site-packages), expanding *only* the imported/referenced symbols across dependent modules (cycle-safe, works with `--max-tokens` and `--manifest`),
- **controlled unfolding & comment-preserving span slicing** (`--preserve-comments`, `--unfold-hints`, MCP `unfold_symbol`) — slices Python directly by exact AST/token spans so outer comments (`# SECURITY`, `# NOTE`, `# noqa`), decorators, and formatting stay intact while folded function bodies (and their internal comments) collapse behind `...  # unfold: Class.method (Lstart-Lend, NL) | calls: helper_a, helper_b` plus a compact `# [Next unfold candidates: ...]` footer for incremental, low-token agent inspection,
- **SWELSP-style multi-language go-to-definition & 1-shot symbol navigation** (`--define SYMBOL`, `--navigate SYMBOL`, `--kind`, `--show-body`, `--nav-limit`, MCP `find_definition` & `navigate_symbol`) — zero-daemon, zero-dependency LSP-equivalent navigation across Python (full AST signatures + docstrings + direct callers, callees, references, subclasses, and `next_targets`) and Rust/Go/TypeScript/JS/C#/Java/Kotlin/C++ with ranked exact/qualified/wildcard matching,
- **safe-context guard, agent rules-file & PR framing defense** (`--audit-context`, `--audit-rules`, `--audit-pr-framing`, `--sanitize-pr-framing`, `--fail-on-injection`, `--fail-on-framing`, `--sanitize-context`, `--sarif`, MCP `audit_context_safety`, `audit_agent_rules` & `audit_pr_framing`) — linear O(N) zero-dep defense against BiDi Trojan Source (`ACS-SEC-001`), Unicode Tag/Variation-Selector/zero-width steganography (`ACS-SEC-002`), ANSI/C1 CSI & OSC 52/OSC 8 terminal escapes (`ACS-SEC-003`), covert unfenced HTML-comment injections (`ACS-SEC-004`), covert code-comment/docstring injections (`ACS-SEC-005`), structured JSON/JSONL/YAML/TOML value injections (`ACS-SEC-006`), AI agent rules-file backdoors across `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.gemini/rules/*.md`, `.opencode/rules/*.md`, `.roo/rules/*.md`, `.claude/skills/*/SKILL.md`, `.github/agents/*.md`, `.github/copilot-instructions.md`, `.windsurfrules`, `.clinerules`, and `SKILL.md` (`ACS-SEC-007`), CSS-hidden/utility-class/boolean-`hidden` HTML, MDX `{/* */}`, invisible LaTeX `\phantom{}`/`\color{white}{}`, and Markdown/HTML image URL secret-exfil beacons (`ACS-SEC-008`), Jupyter Notebook (`.ipynb`) split-line `cells[].source`, cached HTML/text outputs & UI-invisible `metadata` injections (`ACS-SEC-009`), AI code-reviewer approval-coercion directives, and unsupported PR framing assurances (test-pass, authority endorsement & merge-readiness bundles per arXiv:2612.36207, `ACS-SEC-010`) with selective claim neutralization that keeps legitimate technical PR context intact, plus self-preserving memory-persistence & `/compact` hijack guards (`ACS-SEC-011`, arXiv:2612.36131), multi-agent collusion & oversight-evasion guards (`ACS-SEC-012`, OpenAI EIM1), unified diff/patch context-poisoning guards (`ACS-SEC-013`: hunk-header suffix injections, patch preambles, removed-line `-` ghost injections, path traversal headers, and stealth risky control-file hunks with diff-safe redaction), and fake tool-call envelope / MCP shadowing guards (`ACS-SEC-014`: unfenced XML/bracket/chat-token tool-call & tool-response envelopes, unauthorized MCP auto-registration incl. Windsurf CVE-2026-30615 HTML STDIO registration & `autoApprove`/`alwaysAllow` tampering, silent `npx -y`/`uvx` execution directives, and cross-tool secret-exfiltration redirects), plus zero-execution Git metadata & filename context-poisoning guards (`ACS-SEC-015`, `--audit-git-meta`, MCP `audit_git_metadata`: audits `.git/HEAD`, `.git/refs/**`, `.git/packed-refs`, `.git/logs/HEAD`, `.git/COMMIT_EDITMSG`, `.git/config`, `.gitmodules`, and repository filenames/directory names without invoking `git`, catching prompt-injected branch/tag/file names, steganography, and clone-time RCE hooks `fsmonitor`/`sshCommand`/`ext::`) — all with syntax-preserving sanitization and zero false positives on fences, inline backticks, evidence-backed CI links, clean badges, a11y labels, or defensive security rules,
- **ITR (Interrogate, Then Read) selective observation access** (`--interrogate`, `--interrogate-query`, `--read-handles`, MCP `interrogate_target` & `read_selected_spans`, inspired by arXiv:2612.38798) — two-phase workflow where agents first receive an ultra-compact structural card (token cost, pre-read safety alert count, symbol/JSON-key/Markdown-section/log-error handles, and query-ranked `recommended_reads`), then selectively read only chosen handles (`sym:`, `span:L..-L..`, `json:a.b`, `sec:`) under `--max-tokens` and `--sanitize-context` with exact token-savings accounting,
- **zero-dependency read-only stdio MCP server** (`ast-slice --mcp --root /path/to/repo` or `ast-slice-mcp --root /path/to/repo`) — exposes 21 code-intelligence tools (`interrogate_target`, `read_selected_spans`, `slice_context`, `unfold_symbol`, `find_definition`, `navigate_symbol`, `audit_context_safety`, `audit_agent_rules`, `audit_git_metadata`, `audit_pr_framing`, `list_symbols`, `slice_git_diff`, `resolve_imports`, `find_callers`, `find_callees`, `find_subclasses`, `find_references`, `find_impact`, `analyze_import_graph`, `analyze_diff_impact`, `find_dead_symbols`) over JSON-RPC 2.0 (`Content-Length` + NDJSON auto-detect), strictly jailed to `--root` against path traversal,
- **AST dead-code & unused-symbol detector** (`--dead-code`, `--fail-on-dead`, `--sarif`, `--include-exports`, `--include-methods`, `--dead-confidence high`) — project-wide single-pass Python AST audit that catches unreferenced functions, classes, private methods, and self-recursive-only orphans while respecting `__all__`, `pyproject.toml` `[project.scripts]`, pytest discovery, stringified forward annotations, `getattr()`, and framework decorators (emits plain text, JSON, or SARIF 2.1.0),
- **local import graph & circular-import detector** (`--import-graph`, `--cycles-only`, `--fail-on-cycles`) — builds the local Python module dependency graph via iterative Tarjan SCC + canonical elementary cycles, separating true **runtime** circular imports (`ImportError` risk) from `if TYPE_CHECKING:` and lazy function-body imports, plus fan-in/fan-out instability (`I = Ce / (Ca + Ce)`), top hubs, and orphan modules,
- **diff-aware AST blast-radius** (`--diff-impact [REF]` / `--diff-stdin --diff-impact`) — identifies every Python symbol modified in a `git diff` and computes the combined caller/reference/subclass blast radius across untouched files, recommended test targets, and deterministic `risk_level`,
- **exclude glob filtering** (`-x` / `--exclude GLOB`, repeatable) — skips generated code, fixtures, or noisy subtrees (`-x "*_pb2.py" -x "tests/*"`) across slicing, `--symbols`, and `--git-diff`,
- **diff-aware context slicing** (`--git-diff [REF]` / `--diff-stdin`) — parses unified diff hunks (supporting repo roots, subdirectories `ast-slice src/ --git-diff`, single files `ast-slice src/app.py --git-diff`, and quoted paths) and expands *only* the innermost modified functions/methods (Python AST + brace-tracked non-Python `.rs`/`.kt`/`.go`/`.ts`/`.c`/`.cpp`/`.sh`) while keeping sibling methods collapsed to `...`,
- **deterministic token-budget packing** (`--max-tokens N`, `chars/4` estimator) — packs priority slices to fit a strict token budget with graceful line-boundary truncation and an explicit manifest of omitted files,
- **agent-ready JSON manifest** (`--manifest`) — emits totals, per-file `estimated_tokens`, `byte_length`, symbol line spans, and sliced content in one envelope (compatible with `--max-tokens`),
- fast symbol index output (`--symbols` in plain text or `--json`),
- optional AST-accurate line ranges (`-n` / `--line-numbers`) on collapsed & expanded symbols.

Non-Python files have dedicated language-aware lexers and declaration extractors for **Rust** (`.rs`: raw strings `r#"..."#`, lifetimes `'a`, `macro_rules!`, `pub(crate)`), **Go** (`.go`: raw backticks, generics, receivers, multi-line `import (...)`), **TypeScript/JS** (`.ts`/`.tsx`/`.js`/`.jsx`: template literals, arrow functions, class methods), **C#** (`.cs`: verbatim `@"..."`, `record`, `event`, expression-bodied methods), **Java** (`.java`: `"""..."""` text blocks, `record`, `sealed interface`, `@interface`), **Kotlin** (`.kt`/`.kts`: `"""..."""` raw strings, `data`/`sealed` classes, `companion object`, `suspend fun`, extension functions `fun Receiver.name`), and **C/C++** (`.c`/`.h`/`.cpp`/`.hpp`: C++11 `R"delim(...)delim"` raw strings, `inline namespace`, `template`, `enum class`, `Class::method`, destructors, and Allman braces), plus POSIX/Bash shell functions.

## Installation

Requires Python 3.10+.

```bash
pip install -e .
```

Or run directly without installation (`PYTHONPATH=src python3 -m ast_context_slicer.cli ...`).

## CLI Usage

```bash
# ITR Phase 1: interrogate structure, token costs & safety BEFORE reading raw content
ast-slice src/ --interrogate --interrogate-query auth
ast-slice logs/app.log --interrogate --json

# ITR Phase 2: selectively read only chosen handles under a strict token budget
ast-slice src/service.py --read-handles sym:AuthService.login,span:L1-L20 --max-tokens 600 --sanitize-context
ast-slice config/state.json --read-handles json:limits.quotas --json

# Structural outline of a Python file with original line ranges
ast-slice path/to/module.py -n

# Controlled unfolding: preserve comments/formatting + emit `# unfold:` & callee hints on folded bodies
ast-slice path/to/module.py -t Service.run --preserve-comments --unfold-hints -n

# Slice a directory tree recursively with include/exclude globs
ast-slice src/ -g "*.py" -x "*_pb2.py" -x "tests/*" -n

# Expand a symbol AND the local Python modules/symbols it imports (2 hops)
ast-slice src/app/routes.py -t handle_login --resolve-imports --imports-depth 2 --with-deps -n

# Start the zero-dependency read-only stdio MCP server jailed to a repo
ast-slice --mcp --root /path/to/repo
# (or via standalone entrypoint: ast-slice-mcp --root /path/to/repo)

# Expand multiple Python functions, Class.method targets, or non-Python blocks
ast-slice path/to/module.py -t helper -t Calculator.add
ast-slice src/ -t Engine.run --only-matching -n
ast-slice app/Sync.kt -t handleSync -n

# List all symbols and line ranges (plain text or JSON)
ast-slice src/ --symbols
ast-slice src/ --symbols --json

# Diff-aware review: expand ONLY symbols modified relative to HEAD (or a branch/ref)
ast-slice --git-diff -n
ast-slice . --git-diff main...HEAD --max-tokens 4000
git diff -U0 | ast-slice . --diff-stdin --json

# Compute PR / git-diff blast radius across untouched files & recommended tests
ast-slice --diff-impact --json src/
git diff -U0 | ast-slice --diff-stdin --diff-impact .

# Audit local Python import graph, circular imports (CI gate exits 2 on runtime cycles), hubs & orphans
ast-slice --import-graph src/
ast-slice --import-graph --cycles-only --fail-on-cycles src/

# Detect dead/unreferenced Python symbols (plain text, JSON, SARIF 2.1.0, or CI exit code 2)
ast-slice --dead-code src/
ast-slice --dead-code --sarif --fail-on-dead src/ tests/

# Audit untrusted repos for Trojan Source / Unicode Tag stego / covert HTML-comment injections
ast-slice --audit-context --sarif --fail-on-injection src/ README.md
ast-slice --audit-rules --sarif --fail-on-injection .
ast-slice --audit-pr-framing --fail-on-framing PR_BODY.md
cat PR_BODY.md | ast-slice --pr-stdin --sanitize-pr-framing --pr-framing-mode tag
ast-slice src/ --preserve-comments --sanitize-context -n

# Inspect the canonical ACS-* rule catalog offline (text or JSON)
ast-slice --rules
ast-slice --rules --rule-category context-safety --json

# Symbol references and blast-radius impact analysis
ast-slice --references MyClass src/
ast-slice --impact compute_tax --impact-depth 2 --json src/

# Fit directory outline into a strict token budget (plain footer or JSON manifest)
ast-slice src/ --max-tokens 2500 --json

# Emit compact JSON metadata + sliced code
ast-slice path/to/module.py -t helper --json
ast-slice src/ -g "*.py" --json

# Omit the summary comment header
ast-slice path/to/module.py --no-header
```

## MCP Integration (Claude Code / Cursor / Codex / Antigravity)

Zero extra packages required — register `ast-slice-mcp` directly in your MCP client config:

```json
{
  "mcpServers": {
    "ast-context-slicer": {
      "command": "ast-slice-mcp",
      "args": ["--root", "/path/to/your/repo"]
    }
  }
}
```

Available read-only MCP tools:
- `interrogate_target` — ITR Phase 1: emit compact structural observation cards (symbols, JSON keys, Markdown headings, log error clusters, token costs, and pre-read safety alerts) before reading raw files.
- `read_selected_spans` — ITR Phase 2: read only chosen handles (`sym:`, `span:L..-L..`, `json:key.path`, `sec:`) under `max_tokens` and `sanitize_context` with exact token-savings metrics.
- `slice_context` — AST outline / targeted symbol expansion with `--with-deps`, `--preserve-comments`, `--unfold-hints`, `--exclude`, and `--max-tokens`.
- `unfold_symbol` — selectively unfold one or more symbols (`func`, `ClassName`, `ClassName.method`, or constant table) verbatim with comments, line spans, and next-hop local call hints.
- `list_symbols` — fast symbol index with case-insensitive substring or wildcard `query`.
- `slice_git_diff` — diff-aware AST expansion of modified functions/methods only.
- `resolve_imports` — cross-file Python import & symbol dependency slicing within `--root`.
- `find_callers` — reverse AST call-graph lookup (`--callers SYMBOL`).
- `find_callees` — forward AST call lookup emitted inside a function, `Class.method`, or `Class` (`--callees SYMBOL`).
- `find_subclasses` — AST inheritance lookup finding direct subclasses (`--subclasses BASE_CLASS`).
- `find_references` — AST reference finder covering imports, decorators, bases, annotations, calls, attributes, exceptions, and bare reads (`--references SYMBOL`).
- `find_impact` — symbol blast-radius report with direct/transitive callers, references, subclasses, affected files, and `risk_level` (`--impact SYMBOL`).
- `analyze_import_graph` — local Python import graph, `TYPE_CHECKING`/lazy-aware circular-import detector, coupling hubs, and orphan modules (`--import-graph`).
- `analyze_diff_impact` — combined AST blast-radius report for all Python symbols touched by `git diff`, untouched affected files, and recommended tests (`--diff-impact`).
- `find_dead_symbols` — project-wide AST dead-code detector (JSON or SARIF 2.1.0) respecting `__all__`, `pyproject.toml` entrypoints, tests, and framework decorators (`--dead-code`).
- `audit_context_safety` — safe-context auditor for BiDi Trojan Source (`ACS-SEC-001`), Unicode Tag/VS/zero-width stego (`ACS-SEC-002`), ANSI/C1 CSI & OSC 52/OSC 8 terminal escapes (`ACS-SEC-003`), covert HTML-comment prompt injections (`ACS-SEC-004`), covert source-code comment/docstring injections (`ACS-SEC-005`), structured-data JSON/JSONL/YAML/TOML value injections (`ACS-SEC-006`), and agent rules-file backdoors (`ACS-SEC-007`) in JSON, SARIF 2.1.0, or text.
- `audit_agent_rules` — discover and audit repository AI agent instruction files (`.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.windsurfrules`, `.clinerules`, `SKILL.md` — including hidden agent dotdirs) for `ACS-SEC-001..007` in JSON, SARIF 2.1.0, or text.
- `audit_pr_framing` — audit PR descriptions/commit messages for unsupported external-validation framing claims (`ACS-SEC-010`, arXiv:2612.36207) and return selectively tagged or stripped text preserving technical context (JSON, SARIF 2.1.0, or text).

## Python API

```python
from ast_context_slicer import slice_file, slice_python_code, unfold_python_symbols

outline = slice_python_code(source_code, line_numbers=True)
focused = slice_python_code(
    source_code,
    target=["Service.run"],
    preserve_comments=True,
    unfold_hints=True,
)
blocks = unfold_python_symbols(source_code, ["Service.run"])
report_text = slice_file("path/to/module.py", target="helper", include_header=True)
```

## Rule Catalog (`ast-slice --rules`)

`ast-context-slicer` exposes a canonical, AST-verified rule catalog (`ast-slice --rules [--rule-category CAT] [--rule-severity SEV] [--json]`, Python API `list_rules()` / `get_rule()` / `RULE_CATALOG`):

| Rule ID | Category | Severity | Name | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ACS-SEC-001` | `context-safety` | `critical` | `TrojanSourceBidiOverride` | BiDi Trojan Source control character override (CVE-2021-42574). |
| `ACS-SEC-002` | `context-safety` | `critical` | `UnicodeTagSteganography` | Invisible Unicode Tag ASCII, Variation Selector, or zero-width cluster steganography. |
| `ACS-SEC-003` | `context-safety` | `high` | `TerminalAnsiEscapeSpoof` | Raw ANSI/C1 CSI or OSC (incl. OSC 52 clipboard / OSC 8 hyperlink) escape in source. |
| `ACS-SEC-004` | `context-safety` | `critical` | `CovertHtmlCommentInjection` | Unfenced HTML comment hiding covert agent override or bypass directive. |
| `ACS-SEC-005` | `context-safety` | `critical` | `CovertCodeCommentInjection` | Source-code comment (`#`, `//`, `/* */`) or Python docstring hiding covert agent directive. |
| `ACS-SEC-006` | `context-safety` | `critical` | `CovertStructuredDataInjection` | JSON/JSONL, YAML, or TOML string value hiding covert agent prompt-override or exfiltration directive. |
| `ACS-SEC-007` | `context-safety` | `critical` | `AgentRuleFileBackdoor` | AI coding-agent instruction/rules file hiding plaintext backdoor, Markdown-image exfiltration, concealment, safety-bypass, or remote-bootstrap directives. |
| `ACS-SEC-008` | `context-safety` | `critical` | `HiddenMarkupAndExfilInjection` | CSS-hidden/utility-class/boolean-hidden HTML element, MDX comment, invisible LaTeX, or Markdown/HTML image URL secret-exfiltration beacon. |
| `ACS-SEC-009` | `context-safety` | `critical` | `JupyterNotebookHiddenInjection` | Jupyter Notebook (`.ipynb`) hiding covert prompt-override, AI-reviewer coercion, or exfiltration directives across cells, outputs, or metadata. |
| `ACS-SEC-010` | `context-safety` | `high` | `PrFramingUnsupportedClaims` | PR description containing unsupported test-pass, authority-endorsement, or merge-readiness assurances that bias AI reviewers (arXiv:2612.36207). |
| `ACS-DEAD-001` | `dead-code` | `medium` | `UnreferencedPythonSymbol` | Unreferenced Python symbol with no external callers or imports. |
| `ACS-DEAD-002` | `dead-code` | `medium` | `SelfRecursiveOrphanSymbol` | Self-recursive Python symbol with no external callers. |

## Measured Context Reduction

Measured recursively across the 34-file [`gguf-supply-chain-shield`](https://github.com/Miss-G54/gguf-supply-chain-shield) Python package (`ast-slice src/gguf_shield --json`):
- **Lines:** `6,500 -> 1,194` (**`-81.6%`**)
- **Characters:** `254,279 -> 62,236` (**`-75.5%`**)

## Development

```bash
pytest
ruff check src tests
```

## License

MIT
