"""File discovery and adapter dispatch for the SafeAI scan pipeline.

Extracted from the central orchestrator to provide a defined scan phase
that can be tested, replaced, or extended independently.

Usage::

    from safeai.engine.file_discovery import discover_files, dispatch_adapters

    files, skipped = discover_files(root, excluded_paths=excluded_paths)
    adapters = dispatch_adapters(files, file_cache)
"""

import json
import logging
import os

from safeai.frameworks.codex import is_codex_config_file

logger = logging.getLogger("safeai")

# Directories that are never scanned (version control, dependency caches,
# virtual environments, build outputs, SafeAI's own local state).
EXCLUDED_DIRS = {
    ".git", ".hg", ".svn",
    "node_modules",
    "__pycache__",
    ".venv", "venv", "env",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    "dist", "build", ".eggs",
    ".idea", ".vscode",
    ".safeai", ".ipynb_checkpoints",
}

# SafeAI's own canonical artifacts are never re-scanned.
_EXCLUDED_FILES = {"safeai-manifest.json"}

# Files larger than this are skipped to avoid excessive memory use.
MAX_FILE_BYTES = 2 * 1024 * 1024

# Extensions considered scannable source/config files.
_SCANNABLE_EXTENSIONS = {".py", ".ipynb", ".json", ".yaml", ".yml", ".prompt"}

# Files that are scannable by name (not extension).
_SCANNABLE_NAMES = {
    "claude.md", "agents.md", "gemini.md", "prompt.md", "system_prompt.md",
    ".cursorrules", ".windsurfrules", "copilot-instructions.md",
}

# Additional extensions read inside a ``.claude/`` directory.
_CLAUDE_CONFIG_EXTS = (".md", ".markdown", ".sh", ".bash", ".toml")


def is_scannable_file(filename):
    """Return whether a file is source, configuration, or AI instructions."""
    lower = filename.lower()
    if any(lower.endswith(ext) for ext in _SCANNABLE_EXTENSIONS):
        return True
    if lower.endswith((".prompt.md", ".prompt.txt")):
        return True
    return lower in _SCANNABLE_NAMES


def _is_claude_config_file(full_path):
    """True for Claude Code configuration inside the scanned repository."""
    normalized = str(full_path).replace("\\", "/")
    if "/.claude/" not in normalized:
        return False
    return normalized.lower().endswith(_CLAUDE_CONFIG_EXTS)


def _is_copilot_config_file(full_path):
    """True for Copilot Markdown instructions in the scanned repository."""
    normalized = "/" + str(full_path).replace("\\", "/").lower().lstrip("/")
    if normalized.endswith("/.copilot/instructions.md"):
        return True
    return (
        "/.github/instructions/" in normalized
        and normalized.endswith(".instructions.md")
        and not normalized.endswith("/.instructions.md")
    )


def _is_cursor_rules_file(full_path: str) -> bool:
    """Return True for Cursor rule files under a repository's ``.cursor/rules/``."""
    normalized = "/" + str(full_path).replace("\\", "/").lower().lstrip("/")
    return (
        "/.cursor/rules/" in normalized
        and normalized.endswith(".mdc")
        and not normalized.endswith("/.mdc")
    )


def _is_within_root(root, path):
    """True when ``path`` resolves inside ``root`` after symlink expansion."""
    root_real = os.path.normcase(os.path.realpath(root))
    path_real = os.path.normcase(os.path.realpath(path))
    try:
        return os.path.commonpath([root_real, path_real]) == root_real
    except ValueError:
        return False


def _is_canonical_manifest_path(path, root):
    """True for the canonical root-level manifest filename only."""
    try:
        rel = os.path.relpath(path, root)
    except ValueError:
        return False
    return rel.replace("\\", "/") in _EXCLUDED_FILES



# Known top-level keys produced by a SafeAI JSON scan report. Restricting to
# this set prevents an attacker from hiding an agent configuration (e.g.
# mcpServers, permissions, nodes) by adding "report_type": "safeai.scan"
# alongside valid-looking report fields.
_SAFEAI_SCAN_REPORT_KEYS = frozenset({
    "agent_models",
    "analysis_completeness",
    "approval_check",
    "assurance_boundary",
    "baseline",
    "baseline_approval",
    "capability_diff",
    "component_diff",
    "component_graph",
    "components",
    "counts",
    "delegation_graph",
    "dependencies",
    "dependency_correlation",
    "dependency_inventory",
    "detected_frameworks",
    "diagnostics",
    "evidence_metrics",
    "exception_evaluations",
    "failure_class_matrix",
    "files_scanned",
    "findings",
    "framework_discovery_methods",
    "iac_correlations",
    "import_graph",
    "kya_agents",
    "mcp_assets",
    "mcp_capabilities",
    "normalized_capabilities",
    "parser_provenance",
    "policy_decision",
    "policy_profile",
    "possible_agents",
    "project_graph",
    "registry",
    "report_schema_version",
    "report_type",
    "scanner_metadata",
    "script_tools",
    "separation_of_duties",
    "skipped_files",
    "suppressions",
    "target_taxonomy",
    "tool_implementation",
    "tool_surface",
    "trust_score",
    "unified_models",
})


def _is_int_not_bool(value):
    return isinstance(value, int) and not isinstance(value, bool)


def is_safeai_scan_report(path):
    """Return True when path is a structurally valid SafeAI JSON scan report.

    Recognises SafeAI's own JSON output by content rather than filename, while
    validating both required report fields and the allowed top-level key set so
    an agent configuration cannot opt out of scanning by adding
    "report_type": "safeai.scan".
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(512)
        if not head.lstrip().startswith(b"{") or b"safeai.scan" not in head:
            return False
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, UnicodeDecodeError, ValueError):
        return False

    if not isinstance(data, dict):
        return False
    if data.get("report_type") != "safeai.scan":
        return False
    if not set(data.keys()).issubset(_SAFEAI_SCAN_REPORT_KEYS):
        return False

    findings = data.get("findings")
    counts = data.get("counts")
    files_scanned = data.get("files_scanned")
    agent_models = data.get("agent_models")
    detected_frameworks = data.get("detected_frameworks")
    skipped_files = data.get("skipped_files")

    if not (
        isinstance(findings, list)
        and isinstance(counts, dict)
        and all(isinstance(k, str) and _is_int_not_bool(v) for k, v in counts.items())
        and _is_int_not_bool(files_scanned)
        and isinstance(agent_models, list)
        and isinstance(detected_frameworks, list)
        and isinstance(skipped_files, dict)
    ):
        return False

    if "diagnostics" in data and not isinstance(data["diagnostics"], list):
        return False
    return "scanner_metadata" not in data or isinstance(data["scanner_metadata"], dict)


def discover_files(root, excluded_paths=None):
    """Collect scannable files, pruning excluded directories and oversized files.

    Returns ``(files, skipped)`` where ``files`` is a sorted list of absolute
    paths and ``skipped`` is a ``reason -> count`` dict for files the walk
    declined to read.
    """
    files = []
    skipped = {}

    def note(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    excluded = {
        os.path.normcase(os.path.realpath(os.path.abspath(path)))
        for path in (excluded_paths or [])
        if path
    }

    for d, dirs, fs in os.walk(root):
        dirs[:] = sorted(name for name in dirs if name not in EXCLUDED_DIRS)
        for f in sorted(fs):
            full = os.path.join(d, f)

            full_real = os.path.normcase(os.path.realpath(full))
            if full_real in excluded:
                continue

            if _is_canonical_manifest_path(full, root):
                continue

            if not _is_within_root(root, full):
                note("outside scan root (symlink or path traversal)")
                continue

            if not (
                is_scannable_file(f)
                or _is_claude_config_file(full)
                or _is_copilot_config_file(full)
                or _is_cursor_rules_file(full)
                or is_codex_config_file(full)
            ):
                extension = os.path.splitext(f)[1].lower() or "(no extension)"
                note(f"unsupported file type {extension}")
                continue
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    logger.debug("Skipping oversized file: %s", full)
                    note("larger than the 2 MiB read limit")
                    continue
            except OSError:
                note("unreadable")
                continue
            if is_safeai_scan_report(full):
                relative = os.path.relpath(full, root).replace(os.sep, "/")
                note(f"SafeAI scan report ({relative})")
                continue
            files.append(full)

    return sorted(files), skipped


def dispatch_adapters(files, file_cache, parsers, scan_ctx=None):
    """Run all framework parsers on all files, returning parsed results.

    This is the adapter dispatch phase — each file is tested against every
    registered parser. No mutual exclusion: multiple parsers can match the
    same file.

    Returns ``(agent_models, parse_provenance, detected_frameworks,
    framework_methods, parser_results_by_file)``.
    """
    agent_models = []
    parse_provenance = []
    detected_frameworks = []
    framework_methods = {}
    parser_results_by_file = {}

    for path in files:
        content = file_cache.get(path, "")
        for parser in parsers:
            if parser.detect(path, content, scan_ctx=scan_ctx):
                parsed = parser.parse(path, content, scan_ctx=scan_ctx)
                if parsed is None:
                    continue
                framework = parsed.get("framework")
                if not framework:
                    continue
                agent_models.append({
                    "file": path,
                    "framework": framework,
                    "data": parsed,
                })
                parser_results_by_file.setdefault(path, []).append(parsed)
                parse_provenance.append({
                    "file": path,
                    "framework": framework,
                    "confidence": parsed.get("parser_confidence", 0.65),
                    "source": parsed.get("discovery_method", "regex"),
                    "evidence": parsed.get("detection_evidence", []),
                })
                if framework and framework not in detected_frameworks:
                    detected_frameworks.append(framework)
                framework_methods.setdefault(framework, set()).add(
                    parsed.get("discovery_method", "regex")
                )

    return agent_models, parse_provenance, detected_frameworks, framework_methods, parser_results_by_file
