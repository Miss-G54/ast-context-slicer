"""AST Context Slicer package."""

from ._version import __version__
from .callees import (
    CalleeHit,
    SubclassHit,
    find_callees,
    find_subclasses,
    format_callees_text,
    format_subclasses_text,
)
from .callers import CallerHit, find_callers, format_callers_text
from .context_guard import (
    CONTEXT_GUARD_RULES,
    ContextAuditReport,
    ContextFinding,
    audit_context_paths,
    audit_context_text,
    format_context_audit_text,
    sanitize_context_text,
)
from .cross_deps import (
    ImportBinding,
    discover_project_roots,
    extract_import_bindings,
    slice_with_cross_imports,
)
from .dead_code import (
    DeadCodeReport,
    DeadSymbol,
    find_dead_symbols,
    format_dead_code_text,
)
from .deps import resolve_python_deps, resolve_python_target_deps
from .diff_budget import (
    BudgetPack,
    estimate_tokens,
    pack_results_to_budget,
    parse_unified_diff,
    run_git_diff,
    slice_from_diff,
    symbols_for_line_ranges,
)
from .diff_impact import (
    ChangedSymbolImpact,
    DiffImpactReport,
    analyze_diff_impact,
    format_diff_impact_text,
)
from .discovery import iter_source_files, matches_exclude
from .fallback import slice_text_fallback
from .impact import (
    ImpactReport,
    TransitiveCallerHit,
    analyze_impact,
    format_impact_text,
)
from .import_graph import (
    ImportEdge,
    ImportGraphReport,
    ModuleMetrics,
    analyze_import_graph,
    format_import_graph_text,
)
from .mcp_server import AstSlicerMcpServer, serve_stdio
from .references import ReferenceHit, find_references, format_references_text
from .rule_catalog import (
    DEAD_CODE_SARIF_RULES,
    RULE_CATALOG,
    RuleSpec,
    format_rules_text,
    get_rule,
    list_rules,
)
from .slicer import (
    OutlineTransformer,
    SliceResult,
    SymbolInfo,
    extract_symbols,
    extract_symbols_from_paths,
    slice_file,
    slice_path,
    slice_paths,
    slice_python_code,
)
from .symbol_nav import (
    SymbolDefinition,
    SymbolDossier,
    find_definitions,
    format_definitions_text,
    format_navigation_text,
    navigate_symbol,
)
from .unfolding import (
    UnfoldedSymbol,
    format_unfolded_text,
    slice_python_controlled,
    unfold_file_symbols,
    unfold_python_symbols,
)

__all__ = [
    "CONTEXT_GUARD_RULES",
    "DEAD_CODE_SARIF_RULES",
    "RULE_CATALOG",
    "AstSlicerMcpServer",
    "BudgetPack",
    "CalleeHit",
    "CallerHit",
    "ChangedSymbolImpact",
    "ContextAuditReport",
    "ContextFinding",
    "DeadCodeReport",
    "DeadSymbol",
    "DiffImpactReport",
    "ImpactReport",
    "ImportBinding",
    "ImportEdge",
    "ImportGraphReport",
    "ModuleMetrics",
    "OutlineTransformer",
    "ReferenceHit",
    "RuleSpec",
    "SliceResult",
    "SubclassHit",
    "SymbolDefinition",
    "SymbolDossier",
    "SymbolInfo",
    "TransitiveCallerHit",
    "UnfoldedSymbol",
    "__version__",
    "analyze_diff_impact",
    "analyze_impact",
    "analyze_import_graph",
    "audit_context_paths",
    "audit_context_text",
    "discover_project_roots",
    "estimate_tokens",
    "extract_import_bindings",
    "extract_symbols",
    "extract_symbols_from_paths",
    "find_callees",
    "find_callers",
    "find_dead_symbols",
    "find_definitions",
    "find_references",
    "find_subclasses",
    "format_callees_text",
    "format_callers_text",
    "format_context_audit_text",
    "format_dead_code_text",
    "format_definitions_text",
    "format_diff_impact_text",
    "format_impact_text",
    "format_import_graph_text",
    "format_navigation_text",
    "format_references_text",
    "format_rules_text",
    "format_subclasses_text",
    "format_unfolded_text",
    "get_rule",
    "iter_source_files",
    "list_rules",
    "matches_exclude",
    "navigate_symbol",
    "pack_results_to_budget",
    "parse_unified_diff",
    "resolve_python_deps",
    "resolve_python_target_deps",
    "run_git_diff",
    "sanitize_context_text",
    "serve_stdio",
    "slice_file",
    "slice_from_diff",
    "slice_path",
    "slice_paths",
    "slice_python_code",
    "slice_python_controlled",
    "slice_text_fallback",
    "slice_with_cross_imports",
    "symbols_for_line_ranges",
    "unfold_file_symbols",
    "unfold_python_symbols",
]
