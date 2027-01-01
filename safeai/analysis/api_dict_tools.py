"""Resolve provider built-in tools passed as dictionaries to LLM APIs.

Supports:
- Anthropic Messages API: ``client.beta.messages.create(..., tools=[{"type": "bash_20250124", ...}])``
- OpenAI Responses API: ``client.responses.create(..., tools=[{"type": "local_shell"}, ...])``

Dictionaries describing custom functions (containing ``input_schema`` or
``parameters``) are skipped, as are calls without ``tools=`` and files that
do not import the corresponding SDK (or shadow it with a local package).
"""

import ast

from safeai.analysis.capabilities import make_capability
from safeai.analysis.semantic import _name_of, resolve_symbol_origin
from safeai.analysis.tool_identity import make_tool_identity

_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)

#: Anthropic built-in tool ``type`` prefixes mapped to
#: ``(capability_name, category, access_mode, risk_weight)``.
ANTHROPIC_PREFIX_CAPABILITIES = (
    ("bash_", ("shell_execution", "Shell", "execute", 1.6)),
    ("text_editor_", ("filesystem_access", "Filesystem", "write", 1.2)),
    ("computer_", ("browser", "Browser", "execute", 1.5)),
    ("code_execution_", ("code_exec", "Shell", "execute", 1.6)),
)

#: OpenAI Responses API built-in tool ``type`` values mapped to
#: ``(capability_name, category, access_mode, risk_weight)``.
OPENAI_TYPE_CAPABILITIES = {
    "shell": ("shell_execution", "Shell", "execute", 1.6),
    "local_shell": ("shell_execution", "Shell", "execute", 1.6),
    "code_interpreter": ("code_exec", "Shell", "execute", 1.6),
    "file_search": ("rag", "RAG", "read", 0.9),
    "mcp": ("mcp_integration", "MCP", "execute", 1.2),
}

_ANTHROPIC_CALL_SUFFIXES = (
    ".messages.create",
    ".messages.stream",
    ".beta.messages.create",
    ".beta.messages.stream",
    ".beta.messages.tool_runner",
)
_OPENAI_CALL_SUFFIXES = (
    ".responses.create",
    ".responses.stream",
    ".responses.parse",
)


def _match_spec(tool_type, exact_map, prefix_map):
    if tool_type in exact_map:
        return exact_map[tool_type]
    for prefix, spec in prefix_map:
        if tool_type.startswith(prefix):
            return spec
    return None


def _is_sdk_import_real(doc, pkg_name, import_graph):
    """True when ``pkg_name`` is imported and not shadowed by a scanned local package."""
    imported = list(doc.imports.values()) + list(doc.from_imports.values())
    matches = [m for m in imported if m == pkg_name or m.startswith(f"{pkg_name}.")]
    if not matches:
        return False
    if not import_graph:
        return True
    for sym in matches:
        origin = resolve_symbol_origin(doc, sym, import_graph=import_graph)
        if origin.get("file"):
            return False
    # Also check top-level local binding name (e.g., ``import anthropic``)
    for local, target in doc.imports.items():
        if target == pkg_name or target.startswith(f"{pkg_name}."):
            origin = resolve_symbol_origin(doc, local, import_graph=import_graph)
            if origin.get("file"):
                return False
    for local, target in doc.from_imports.items():
        if target == pkg_name or target.startswith(f"{pkg_name}."):
            origin = resolve_symbol_origin(doc, local, import_graph=import_graph)
            if origin.get("file"):
                return False
    return True


def _extract_dict_tools(node, resolve, seen=None):
    """Return list of ``(tool_type, tool_name, line)`` from an AST list/tuple of dicts.

    *resolve* follows a variable to its value, for ``[BASH]`` and ``TOOLS + [...]``.
    Each expression is read once, so a list that refers to itself ends.
    """
    seen = set() if seen is None else seen
    if node is None or id(node) in seen:
        return []
    seen.add(id(node))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [tool for side in (node.left, node.right)
                for tool in _extract_dict_tools(resolve(side), resolve, seen)]
    if not isinstance(node, (ast.List, ast.Tuple)):
        return []
    out = []
    for elt in map(resolve, node.elts):
        if not isinstance(elt, ast.Dict):
            continue
        kv = {}
        for k, v in zip(elt.keys, elt.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                kv[k.value] = v
        # Skip custom function tool schemas.
        if "input_schema" in kv or "parameters" in kv:
            continue
        type_node = kv.get("type")
        if not (isinstance(type_node, ast.Constant) and isinstance(type_node.value, str)):
            continue
        tool_type = type_node.value
        name_node = kv.get("name")
        if isinstance(name_node, ast.Constant) and isinstance(name_node.value, str) and name_node.value.strip():
            tool_name = name_node.value.strip()
        else:
            tool_name = tool_type
        out.append((tool_type, tool_name, elt.lineno))
    return out


def _collect_tools_vars(nodes):
    """Map variable name -> AST expression node assigned in ``nodes`` and their blocks."""
    out = {}
    for node in nodes:
        if not isinstance(node, (*_FUNCTION_NODES, ast.ClassDef)):
            for block in ("body", "orelse", "finalbody", "handlers"):
                inner = getattr(node, block, None)
                if isinstance(inner, list):
                    out.update(_collect_tools_vars(inner))
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    value = node.value
                    if (isinstance(value, ast.BinOp) and isinstance(value.left, ast.Name)
                            and value.left.id == target.id and target.id in out):
                        # ``TOOLS = TOOLS + [...]`` keeps what the list held before.
                        value = ast.BinOp(out[target.id], value.op, value.right)
                    out[target.id] = value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            out[node.target.id] = node.value
    return out


def _resolve_tools_node(node, local_vars, module_vars):
    seen = set()
    cur = node
    while isinstance(cur, ast.Name) and cur.id not in seen:
        seen.add(cur.id)
        cur = local_vars.get(cur.id) if cur.id in local_vars else module_vars.get(cur.id)
    return cur


def _scan_dict_tools(content, call_suffixes, exact_map, prefix_map):
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return []

    module_vars = _collect_tools_vars(tree.body)
    call_scopes = []
    # Top-level calls outside functions/classes
    for node in tree.body:
        if isinstance(node, _FUNCTION_NODES):
            fn_vars = _collect_tools_vars(node.body)
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call):
                    call_scopes.append((inner, fn_vars))
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, _FUNCTION_NODES):
                    fn_vars = _collect_tools_vars(member.body)
                    for inner in ast.walk(member):
                        if isinstance(inner, ast.Call):
                            call_scopes.append((inner, fn_vars))
                else:
                    for inner in ast.walk(member):
                        if isinstance(inner, ast.Call):
                            call_scopes.append((inner, {}))
        else:
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call):
                    call_scopes.append((inner, {}))

    found = []
    for call, local_vars in call_scopes:
        call_name = _name_of(call.func) or ""
        if not call_name.endswith(call_suffixes):
            continue
        tools_kw = next((kw.value for kw in call.keywords if kw.arg == "tools"), None)
        if tools_kw is None:
            continue

        def resolve(node, local_vars=local_vars):
            return _resolve_tools_node(node, local_vars, module_vars)

        for tool_type, tool_name, line in _extract_dict_tools(resolve(tools_kw), resolve):
            spec = _match_spec(tool_type, exact_map, prefix_map)
            if spec is not None:
                found.append((tool_type, tool_name, line, spec))
    return found


def extract_api_dict_tools(provider, path, content, doc, import_graph=None):
    """Return ``(tools, capabilities, evidence)`` for provider dict tools.

    ``provider`` is ``"anthropic"`` or ``"openai"``.
    """
    if provider == "anthropic":
        if not _is_sdk_import_real(doc, "anthropic", import_graph):
            return [], [], []
        framework = "anthropic_sdk"
        matches = _scan_dict_tools(
            content, _ANTHROPIC_CALL_SUFFIXES, {}, ANTHROPIC_PREFIX_CAPABILITIES
        )
        as_strings = True
    elif provider == "openai":
        if not _is_sdk_import_real(doc, "openai", import_graph):
            return [], [], []
        framework = "openai_agents"
        matches = _scan_dict_tools(
            content, _OPENAI_CALL_SUFFIXES, OPENAI_TYPE_CAPABILITIES, ()
        )
        as_strings = False
    else:
        return [], [], []

    tools = []
    capabilities = []
    evidence = []
    for tool_type, tool_name, line, spec in matches:
        cap_name, category, access_mode, risk_weight = spec
        ev = f"{tool_type}"
        if as_strings:
            tools.append(tool_name)
        else:
            tools.append({"name": tool_name, "line": line, "kwargs": {}, "evidence": ev})
        capabilities.append(make_capability(
            cap_name,
            category,
            framework,
            ev,
            confidence=0.95,
            risk_weight=risk_weight,
            source="ast",
            resolved_definition=f"{provider}.tools.{tool_type}@unknown",
            tool_identity=make_tool_identity("tool", tool_name, framework, source_path=path),
            access_mode=access_mode,
            line=line,
        ))
        evidence.append(f"api_tool:{tool_type}")
    return tools, capabilities, evidence
