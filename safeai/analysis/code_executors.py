"""Code-executor resolution for agent frameworks.

Maps known code-executor constructors passed via ``code_executor=...`` to
``code_exec: execute`` capabilities whose evidence distinguishes unsandboxed
local execution from sandboxed execution (Docker containers, managed cloud
sandboxes, etc.).

Only executors resolved to the framework's own package and not shadowed by a
local class or scanned project module are reported. Importing an executor
without passing it to an agent produces no finding.
"""

import ast

from safeai.analysis.capabilities import make_capability
from safeai.analysis.semantic import _name_of, resolve_symbol, resolve_symbol_origin
from safeai.analysis.tool_identity import make_tool_identity

_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)

#: Official Google ADK code executors mapped to ``(execution_context, risk_weight)``.
#: Reference: https://google.github.io/adk-docs/tools/built-in-tools/#code-execution
GOOGLE_ADK_CODE_EXECUTOR_PREFIXES = ("google.adk.code_executors.",)
GOOGLE_ADK_CODE_EXECUTORS = {
    "UnsafeLocalCodeExecutor": ("local, unsandboxed", 1.8),
    "ContainerCodeExecutor": ("sandboxed: docker", 1.2),
    "BuiltInCodeExecutor": ("sandboxed: remote", 1.2),
    "VertexAiCodeExecutor": ("sandboxed: remote", 1.2),
    "AgentEngineSandboxCodeExecutor": ("sandboxed: remote", 1.2),
}

#: Official AutoGen 0.4+ code executors mapped to ``(execution_context, risk_weight)``.
#: Reference: https://microsoft.github.io/autogen/stable/reference/python/autogen_ext.code_executors.html
AUTOGEN_CODE_EXECUTOR_PREFIXES = ("autogen_ext.code_executors.",)
AUTOGEN_CODE_EXECUTORS = {
    "LocalCommandLineCodeExecutor": ("local, unsandboxed", 1.8),
    "DockerCommandLineCodeExecutor": ("sandboxed: docker", 1.2),
    "DockerJupyterCodeExecutor": ("sandboxed: docker", 1.2),
    "ACADynamicSessionsCodeExecutor": ("sandboxed: remote", 1.2),
    "JupyterCodeExecutor": ("jupyter kernel, may be local", 1.5),
    "create_default_code_executor": ("docker or local fallback", 1.6),
}


def _scope_info(content):
    """Extract per-function assignments, class names, and module-level assignments."""
    empty = ({}, {}, {})
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return empty

    def _assign_entry(value_node):
        if isinstance(value_node, ast.Call):
            name = _name_of(value_node.func)
            if name:
                return ("call", name, value_node.lineno)
        elif isinstance(value_node, (ast.Name, ast.Attribute)):
            name = _name_of(value_node)
            if name:
                return ("ref", name, value_node.lineno)
        return None

    def _statements(nodes):
        """Statements of one scope in source order, including nested blocks."""
        for node in nodes:
            yield node
            if isinstance(node, (*_FUNCTION_NODES, ast.ClassDef)):
                continue
            for block in ("body", "orelse", "finalbody"):
                yield from _statements(getattr(node, block, None) or [])
            for handler in getattr(node, "handlers", None) or []:
                yield from _statements(handler.body)

    def _collect_assignments(nodes):
        assigns = {}
        classes = set()
        for node in _statements(nodes):
            if isinstance(node, ast.ClassDef):
                classes.add(node.name)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    entry = _assign_entry(item.context_expr)
                    if entry and isinstance(item.optional_vars, ast.Name):
                        assigns[item.optional_vars.id] = entry
            elif isinstance(node, ast.Assign):
                entry = _assign_entry(node.value)
                if entry:
                    for target in node.targets:
                        if isinstance(target, (ast.Name, ast.Attribute)) and _name_of(target):
                            assigns[_name_of(target)] = entry
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                entry = _assign_entry(node.value) if node.value is not None else None
                if entry:
                    assigns[node.target.id] = entry
        return assigns, classes

    module_assigns, _ = _collect_assignments(tree.body)
    func_assigns = {}
    func_classes = {}
    for node in tree.body:
        if isinstance(node, _FUNCTION_NODES):
            pairs = [(node.name, node)]
        elif isinstance(node, ast.ClassDef):
            pairs = [(f"{node.name}.{m.name}", m) for m in node.body
                     if isinstance(m, _FUNCTION_NODES)]
        else:
            continue
        for qual_name, fn in pairs:
            assigns, classes = _collect_assignments(fn.body)
            func_assigns[qual_name] = assigns
            func_classes[qual_name] = classes

    return module_assigns, func_assigns, func_classes


def _resolve_executor_target(agent_call, module_assigns, func_assigns):
    """Return ``(expr, line)`` for an agent call's executor argument.

    ``CodeExecutorAgent(name, code_executor)`` also takes it by position.
    """
    value = (agent_call.get("kwargs") or {}).get("code_executor")
    args = agent_call.get("args") or []
    if value is None and agent_call["name"].rsplit(".", 1)[-1] == "CodeExecutorAgent" and len(args) > 1:
        value = args[1]
    if not isinstance(value, tuple) or len(value) != 2:
        return None, None
    kind, name = value
    if not isinstance(name, str) or not name:
        return None, None
    if kind == "call":
        return name, agent_call.get("line")
    if kind != "ref":
        return None, None

    owner = agent_call.get("function")
    local_assigns = func_assigns.get(owner) or {}
    seen = set()
    current = name
    while current not in seen:
        seen.add(current)
        entry = local_assigns.get(current) or module_assigns.get(current)
        if not entry:
            return None, None
        entry_kind, entry_name, entry_line = entry
        if entry_kind == "call":
            return entry_name, entry_line
        current = entry_name
    return None, None


class CodeExecutorResolver:
    """Resolves ``code_executor=`` arguments on agent calls for one framework."""

    def __init__(self, framework, content, doc, import_graph, prefixes, executors):
        self.framework = framework
        self.doc = doc
        self.import_graph = import_graph
        self.prefixes = prefixes
        self.executors = executors
        self.module_assigns, self.func_assigns, self.func_classes = _scope_info(content)

    def resolve(self, agent_call, path):
        """Return ``(capability, class_name, evidence)`` or ``None``."""
        expr, line = _resolve_executor_target(
            agent_call, self.module_assigns, self.func_assigns
        )
        if not expr:
            return None

        root = expr.split(".", 1)[0]
        owner = agent_call.get("function")
        shadowed = set(self.doc.classes) | self.func_classes.get(owner, set())
        if expr in shadowed or root in shadowed:
            return None

        resolved = resolve_symbol(self.doc, expr)
        if resolved == expr and "." in expr and root in self.doc.from_imports:
            # ``from google.adk import code_executors``, used as ``code_executors.X``.
            resolved = f"{self.doc.from_imports[root]}.{expr.split('.', 1)[1]}"
        if not resolved or not resolved.startswith(self.prefixes):
            return None

        origin = resolve_symbol_origin(self.doc, expr, import_graph=self.import_graph)
        if origin.get("file"):
            return None

        class_name = resolved.rsplit(".", 1)[-1]
        spec = self.executors.get(class_name)
        if spec is None:
            return None

        context, risk_weight = spec
        evidence = f"{class_name} ({context})"
        cap = make_capability(
            "code_exec",
            "Shell",
            self.framework,
            evidence,
            confidence=0.95,
            risk_weight=risk_weight,
            source="ast",
            resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}",
            tool_identity=make_tool_identity(
                "tool", class_name, self.framework, source_path=path
            ),
            access_mode="execute",
            line=line,
        )
        return cap, class_name, evidence
