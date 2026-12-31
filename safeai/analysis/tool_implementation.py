"""Tool ↔ Implementation Mapping (CE 1.5 completion).

Correlates declared tools (from MCP configs, skill definitions, workflow
nodes, and Python agent/server registrations such as ``tools=[...]`` and
``@mcp.tool`` / ``@agent.tool``) with their implementations (tool
definitions found via static analysis).  Surfaces two orphan states:

- **Declared but unimplemented** — a tool is referenced in configuration
  but no corresponding implementation was found in the scanned codebase.
- **Implemented but undeclared** — a tool implementation exists but is
  not referenced by any declared configuration or agent/server
  registration.

Both states are informational; they help reviewers understand the gap
between what an agent *says* it uses and what the code actually provides.

The unattributed bucket (capabilities SafeAI could not tie to a tool) is
not a tool, so it is never reported as an orphan.
"""

import os

from safeai.analysis.tool_identity import UNATTRIBUTED_KEY, tool_key

_TOOL_REGISTRATION_CALLS = frozenset({
    "ToolNode",
    "bind_tools",
    "add_tool",
    "add_tools",
    "register_tool",
    "register_tools",
})
_SKIPPED_PREFIXES = ("mcp:", "mcp_server:")


def _slug_key(name):
    """Return the slugified ``tool_key`` for a raw tool name."""
    return tool_key({"kind": "tool", "name": name})


def _norm_path(path):
    """Normalise path separators for cross-platform lookup."""
    return str(path).replace("\\", "/") if path else ""


def _rel_path(path, root):
    """Return *path* relative to *root* with forward slashes when inside *root*."""
    if not path:
        return ""
    if root:
        try:
            rel = os.path.relpath(path, root)
            if not rel.startswith(".."):
                return _norm_path(rel)
        except ValueError:
            pass
    return _norm_path(path)


def _semantic_doc_index(semantic_docs, root=None):
    """Build exact and root-relative lookup maps for *semantic_docs*."""
    by_exact = {}
    by_rel = {}
    for path, doc in sorted((semantic_docs or {}).items(), key=lambda kv: _norm_path(kv[0])):
        by_exact[_norm_path(path)] = doc
        by_rel[_rel_path(path, root)] = doc
    return by_exact, by_rel


def _lookup_semantic_doc(path, by_exact, by_rel, root=None):
    """Resolve a component file path to its SemanticDocument without guessing."""
    norm = _norm_path(path)
    if not norm:
        return None
    if norm in by_rel:
        return by_rel[norm]
    if norm in by_exact:
        return by_exact[norm]
    if root is None:
        suffix = f"/{norm}"
        matches = [doc for key, doc in by_exact.items() if key.endswith(suffix)]
        if len(matches) == 1:
            return matches[0]
    return None


def _is_bound_symbol(symbol, doc):
    """True when dotted *symbol* refers to an instance method, not an imported module."""
    if not symbol or "." not in symbol:
        return False
    root_name = symbol.split(".", 1)[0]
    if not root_name:
        return False
    if doc is None:
        return True
    return root_name not in (doc.imports or {}) and root_name not in (doc.from_imports or {})


def _extract_ref_names(value, assignments=None, _seen=None):
    """Extract referenced tool names from a semantic literal value."""
    seen = set() if _seen is None else _seen
    names = []
    if isinstance(value, str):
        if value:
            names.append(value)
    elif isinstance(value, dict):
        name = value.get("name") or value.get("tool")
        if isinstance(name, str) and name:
            names.append(name)
    elif isinstance(value, (list, tuple)):
        if (
            len(value) == 2
            and value[0] == "ref"
            and isinstance(value[1], str)
            and value[1]
        ):
            ref_name = value[1]
            if assignments and ref_name in assignments and ref_name not in seen:
                resolved = _extract_ref_names(
                    assignments[ref_name],
                    assignments=assignments,
                    _seen=seen | {ref_name},
                )
                if resolved:
                    names.extend(resolved)
                else:
                    names.append(ref_name)
            else:
                names.append(ref_name)
        elif len(value) == 2 and value[0] == "call":
            return []
        else:
            for item in value:
                names.extend(_extract_ref_names(item, assignments=assignments, _seen=seen))
    return names


def _record_call_refs(refs, names, path, line):
    for name in names:
        key = f"tool:{name}"
        if key not in refs:
            refs[key] = {
                "tool_key": key,
                "kind": "tool",
                "name": name,
                "source": "code_call",
                "path": path,
                "line": line,
            }


def _tool_refs_from_surface(tool_surface):
    """Extract tool references with provenance from the per-tool capability surface."""
    refs = {}
    for entry in (tool_surface or []):
        key = entry.get("tool_key")
        if not key:
            continue
        tool = entry.get("tool") or {}
        # Get provenance from the first evidence item if available
        path = None
        line = None
        for cap in entry.get("capabilities") or []:
            for ev in cap.get("evidence") or []:
                if ev.get("path"):
                    path = ev["path"]
                    line = ev.get("line")
                    break
            if path:
                break
        refs[key] = {
            "tool_key": key,
            "kind": tool.get("kind", "tool"),
            "name": tool.get("name", ""),
            "source": "tool_surface",
            "path": path,
            "line": line,
        }
    return refs


def _tool_refs_from_components(components):
    """Extract tool references with provenance from component definitions."""
    refs = {}
    for comp in (components or []):
        if comp.get("type") != "tool":
            continue
        name = comp.get("name") or ""
        if not name:
            continue
        key = f"tool:{name}"
        refs[key] = {
            "tool_key": key,
            "kind": "tool",
            "name": name,
            "source": "component",
            "path": comp.get("path") or comp.get("file"),
            "line": comp.get("line"),
        }
    return refs


def _tool_refs_from_skills(components):
    """Extract tool references with provenance from skill components."""
    refs = {}
    for comp in (components or []):
        if comp.get("type") != "skill":
            continue
        data = comp.get("data") or {}
        skill_path = comp.get("path") or comp.get("file")
        skill_line = comp.get("line")
        for tool_ref in data.get("tools") or []:
            if isinstance(tool_ref, str):
                name = tool_ref
            elif isinstance(tool_ref, dict):
                name = tool_ref.get("name") or tool_ref.get("tool")
            else:
                continue
            if not name:
                continue
            key = f"tool:{name}"
            if key not in refs:
                refs[key] = {
                    "tool_key": key,
                    "kind": "tool",
                    "name": name,
                    "source": "skill",
                    "path": skill_path,
                    "line": skill_line,
                }
    return refs


def _tool_refs_from_workflows(components):
    """Extract tool references with provenance from workflow components."""
    refs = {}
    for comp in (components or []):
        if comp.get("type") != "workflow":
            continue
        data = comp.get("data") or {}
        wf_path = comp.get("path") or comp.get("file")
        wf_line = comp.get("line")
        for step in data.get("steps") or []:
            tool_name = step.get("tool") or step.get("tool_name")
            if not tool_name:
                continue
            key = f"tool:{tool_name}"
            if key not in refs:
                refs[key] = {
                    "tool_key": key,
                    "kind": "tool",
                    "name": tool_name,
                    "source": "workflow",
                    "path": wf_path,
                    "line": wf_line,
                }
    return refs


def _tool_refs_from_bound_decorators(components, semantic_docs=None, root=None):
    """Extract tool declarations from instance-bound decorators like ``@mcp.tool``."""
    by_exact, by_rel = _semantic_doc_index(semantic_docs, root=root)
    refs = {}
    for comp in (components or []):
        if comp.get("type") != "tool":
            continue
        name = comp.get("name") or ""
        if not name:
            continue
        subtype = comp.get("subtype")
        if subtype == "decorated_function":
            symbol = comp.get("decorator") or ""
        elif subtype == "constructor_call":
            symbol = comp.get("call_name") or ""
        else:
            continue
        comp_path = comp.get("path") or comp.get("file")
        doc = _lookup_semantic_doc(comp_path, by_exact, by_rel, root=root)
        if not _is_bound_symbol(symbol, doc):
            continue
        key = f"tool:{name}"
        if key not in refs:
            refs[key] = {
                "tool_key": key,
                "kind": "tool",
                "name": name,
                "source": "bound_decorator",
                "path": comp_path,
                "line": comp.get("line"),
            }
    return refs


def _tool_refs_from_code_calls(semantic_docs=None, agent_models=None, root=None):
    """Extract tool references registered in Python calls (e.g. ``tools=[add]``).

    Uses *semantic_docs* across all scanned Python files when provided, and
    falls back to ``agent_models`` call kwargs otherwise.
    """
    refs = {}
    if semantic_docs:
        for doc_path, doc in sorted(semantic_docs.items(), key=lambda kv: _norm_path(kv[0])):
            rel = _rel_path(doc_path, root)
            assignments = doc.assignments or {}
            for call in doc.calls or []:
                kwargs = call.get("kwargs") or {}
                line = call.get("line")
                for kw in ("tools", "tool"):
                    if kw in kwargs:
                        _record_call_refs(
                            refs,
                            _extract_ref_names(kwargs[kw], assignments=assignments),
                            rel,
                            line,
                        )
                base = (call.get("name") or "").rsplit(".", 1)[-1]
                args = call.get("args") or []
                if base in _TOOL_REGISTRATION_CALLS and args:
                    _record_call_refs(
                        refs,
                        _extract_ref_names(args[0], assignments=assignments),
                        rel,
                        line,
                    )
        return refs

    for entry in (agent_models or []):
        data = entry.get("data") or {}
        entry_path = entry.get("file") or ""
        for section in ("agents", "workflows"):
            for item in data.get(section) or []:
                if not isinstance(item, dict):
                    continue
                kwargs = item.get("kwargs") or {}
                line = item.get("line")
                for kw in ("tools", "tool"):
                    if kw in kwargs:
                        _record_call_refs(
                            refs,
                            _extract_ref_names(kwargs[kw]),
                            entry_path,
                            line,
                        )
    return refs


def _tool_refs_from_openclaw(agent_models):
    """Extract the tools that OpenClaw configuration files grant."""
    refs = {}
    for model in agent_models or []:
        if not isinstance(model, dict) or model.get("framework") != "openclaw":
            continue
        path = _norm_path(model.get("file"))
        for name in (model.get("data") or {}).get("tools") or []:
            key = _slug_key(name)
            refs.setdefault(key, {
                "tool_key": key,
                "kind": "tool",
                "name": name,
                "source": "openclaw_config",
                "path": path,
                "line": None,
            })
    return refs


def map_tool_implementations(report, semantic_docs=None, root=None):
    """Map declared tools to implementations and surface orphan states.

    Returns ``(findings, summary)`` where findings is a list of
    ``TOOL_ORPHAN_*`` finding dicts and summary is a dict with counts
    and deterministic mappings.

    When *semantic_docs* is supplied (and optionally *root* for resolving
    relative component paths against absolute document paths), Python code
    registrations in ``tools=[...]`` / ``tool=...`` calls, registration
    helpers (``ToolNode``, ``bind_tools``, ``add_tool``, ...), and
    instance-bound decorators (e.g. ``@mcp.tool``, ``@agent.tool``) are
    also treated as declarations for implemented tools.
    """
    tool_surface = report.get("tool_surface") or []
    components = report.get("components") or []
    agent_models = report.get("agent_models") or []

    # Tool references with provenance from each source
    surface_refs = _tool_refs_from_surface(tool_surface)
    component_refs = _tool_refs_from_components(components)
    skill_refs = _tool_refs_from_skills(components)
    workflow_refs = _tool_refs_from_workflows(components)
    bound_refs = _tool_refs_from_bound_decorators(
        components, semantic_docs=semantic_docs, root=root
    )
    call_refs = _tool_refs_from_code_calls(
        semantic_docs=semantic_docs, agent_models=agent_models, root=root
    )

    openclaw_refs = _tool_refs_from_openclaw(agent_models)

    # Implementation refs = tools found in code (surface + component defs).
    # Prefer the canonical slugified surface entry when a component's raw
    # key (e.g. ``tool:run_cmd``) refers to the same tool as ``tool:run-cmd``.
    implementation_refs = dict(surface_refs)
    for key, ref in component_refs.items():
        slug = _slug_key(ref.get("name"))
        if slug != key and slug in surface_refs:
            continue
        implementation_refs[key] = ref

    # Index non-skipped implementation keys by slug so declarations using raw
    # names (e.g. ``run_cmd``) match slugified surface entries (``tool:run-cmd``).
    impl_by_slug = {}
    for key, ref in sorted(implementation_refs.items()):
        if key.startswith(_SKIPPED_PREFIXES) or key == UNATTRIBUTED_KEY:
            continue
        name = ref.get("name") or key.split(":", 1)[-1]
        impl_by_slug.setdefault(_slug_key(name), []).append(key)

    # Configuration declarations (skills + workflows): unmatched entries
    # remain ``TOOL_ORPHAN_DECLARED``.
    declared_refs = {}
    for src_refs in (skill_refs, workflow_refs):
        for key, ref in src_refs.items():
            target_key = key
            if key not in implementation_refs:
                slug_matches = impl_by_slug.get(_slug_key(ref.get("name")), [])
                if len(slug_matches) == 1:
                    target_key = slug_matches[0]
            declared_refs.setdefault(target_key, ref)

    # OpenClaw grants and code-level registrations (bound decorators + call
    # arguments): only match existing implementations so built-in, imported or
    # external tools and plain helpers never trigger TOOL_ORPHAN_DECLARED.
    for src_refs in (openclaw_refs, bound_refs, call_refs):
        for key, ref in src_refs.items():
            if (
                key in implementation_refs
                and not key.startswith(_SKIPPED_PREFIXES)
                and key != UNATTRIBUTED_KEY
            ):
                declared_refs.setdefault(key, ref)
            for matched_key in impl_by_slug.get(_slug_key(ref.get("name")), []):
                declared_refs.setdefault(matched_key, ref)

    # MCP server keys (special handling)
    mcp_keys = {k for k in surface_refs if k.startswith("mcp_server:")}

    findings = []
    mappings = []

    # Build deterministic mapping for all known tool keys
    all_keys = sorted(set(declared_refs.keys()) | set(implementation_refs.keys()))

    for key in all_keys:
        if key.startswith(_SKIPPED_PREFIXES) or key == UNATTRIBUTED_KEY:
            continue

        decl = declared_refs.get(key)
        impl = implementation_refs.get(key)

        if decl and impl:
            # Matched: both declared and implemented
            mappings.append({
                "tool_key": key,
                "declarations": [_provenance_dict(decl)],
                "implementations": [_provenance_dict(impl)],
                "status": "matched",
            })
        elif decl:
            # Declared but not implemented
            mappings.append({
                "tool_key": key,
                "declarations": [_provenance_dict(decl)],
                "implementations": [],
                "status": "orphan_declared",
            })
            findings.append({
                "rule_id": "TOOL_ORPHAN_DECLARED",
                "severity": "medium",
                "owasp_llm": "LLM06",
                "risk_category": "Capability",
                "affected_capability": "Tool",
                "message": f"Tool '{key}' is declared in configuration but no implementation found",
                "confidence": 0.7,
                "source": "tool_implementation_mapping",
                "file": decl.get("path") or "",
                "line": decl.get("line") or 0,
                "remediation": (
                    "Ensure the tool implementation exists in the scanned codebase, "
                    "or remove the declaration if the tool is no longer needed."
                ),
            })
        elif impl:
            # Implemented but not declared
            mappings.append({
                "tool_key": key,
                "declarations": [],
                "implementations": [_provenance_dict(impl)],
                "status": "orphan_implemented",
            })
            findings.append({
                "rule_id": "TOOL_ORPHAN_IMPLEMENTED",
                "severity": "low",
                "owasp_llm": "LLM06",
                "risk_category": "Capability",
                "affected_capability": "Tool",
                "message": (
                    f"Tool '{key}' is implemented but not declared in any agent, "
                    "server, skill, workflow, or MCP configuration"
                ),
                # The wording up to 2.21.0, which baselines and suppressions hold.
                "identity_evidence": (
                    f"Tool '{key}' is implemented but not declared in any skill, "
                    "workflow, or MCP configuration"
                ),
                "confidence": 0.6,
                "source": "tool_implementation_mapping",
                "file": impl.get("path") or "",
                "line": impl.get("line") or 0,
                "remediation": (
                    "Register the tool on an agent or server, declare it in the "
                    "relevant skill/workflow/MCP configuration, or remove the "
                    "dead implementation if it is no longer used."
                ),
            })

    summary = {
        "declared_tools": len([k for k in all_keys if k in declared_refs]),
        "implemented_tools": len([k for k in all_keys if k in implementation_refs]),
        "mcp_tools": len(mcp_keys),
        "orphaned_declared": sum(1 for f in findings if f["rule_id"] == "TOOL_ORPHAN_DECLARED"),
        "orphaned_implemented": sum(1 for f in findings if f["rule_id"] == "TOOL_ORPHAN_IMPLEMENTED"),
        "mappings": mappings,
    }

    return findings, summary


def _provenance_dict(ref):
    """Create a deterministic provenance dict from a tool reference."""
    return {
        "tool_key": ref.get("tool_key"),
        "kind": ref.get("kind"),
        "name": ref.get("name"),
        "source": ref.get("source"),
        "path": ref.get("path"),
        "line": ref.get("line"),
    }
