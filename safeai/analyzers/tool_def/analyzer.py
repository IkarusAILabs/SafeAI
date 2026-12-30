"""Tool definition analyzer — deep analysis of agent tool implementations.

Examines tool function bodies in Python code for security risks:
  - Missing input validation
  - Dangerous parameter patterns
  - Excessive permission grants
  - Shell execution access
"""

import ast
import re

from safeai.analysis.capabilities import PROCESS_CALLS
from safeai.analysis.semantic import _name_of, build_semantic_document, resolve_symbol
from safeai.analyzers import register_analyzer

#: Functions that start a program, by their full name in lower case. Other
#: names in the same modules, such as ``subprocess.PIPE``, start nothing.
_SHELL_CALL_RE = re.compile(
    r"subprocess\.(?:run|popen|call|check_call|check_output|getoutput|getstatusoutput)"
    r"|os\.(?:system|popen|startfile)|pty\.spawn|" + PROCESS_CALLS
)
_SHELL_METHOD_NAMES = frozenset({
    "Popen",
    "popen",
    "create_subprocess_shell",
    "create_subprocess_exec",
    "subprocess_shell",
    "subprocess_exec",
})
_EXEC_RE = re.compile(r"\bexec\(|\beval\(|os\.system", re.IGNORECASE)
_WRITE_RE = re.compile(r"\bopen\([^)]*[\"'](?:w|a|x|r\+)[bt+]?[\"']", re.IGNORECASE)
_DELETE_RE = re.compile(r"\bos\.(remove|unlink|rmdir|removedirs|rename|replace)\b", re.IGNORECASE)

_DANGEROUS_PARAM_NAMES = {"cmd", "command", "shell", "script", "code", "expression", "eval", "exec", "query", "sql", "path", "filename", "file_path", "filepath", "url", "uri", "endpoint"}

_PERMISSION_KEYWORDS = {"permission", "permissions", "allowed", "scope", "scopes", "grant", "access", "role", "roles", "admin", "write", "delete", "execute", "all", "*"}


def _base_finding(rule_id, rule, message, path, line, evidence=None, reason=None, score_contribution=8):
    return {
        "rule_id": rule_id,
        "evidence_type": "static-config",  # #94 - parses tool definitions from the AST
        "severity": rule.get("severity", "medium"),
        "message": message,
        "file": path,
        "line": line,
        "owasp_llm": rule.get("owasp_llm", "LLM06"),
        "evidence": evidence or message,
        "reason": reason or message,
        "risk_category": "Capability",
        "affected_framework": "component",
        "affected_capability": "Tool",
        "score_contribution": score_contribution,
        "remediation": "Apply input validation, least privilege, and sandboxing to tool functions.",
        "confidence": 0.7,
    }


@register_analyzer(phase="component")
class ToolDefAnalyzer:
    name = "tool_def"

    def run(self, file_cache, rules, agent_models=None, components=None):
        findings = []
        rule_map = {r.get("id"): r for r in (rules or [])}
        documents = {}

        for comp in (components or []):
            if comp.get("type") != "tool":
                continue

            path = comp["file"]
            line = comp.get("line", 1)
            content = file_cache.get(path, "")

            if not path.endswith(".py") or not content:
                continue

            try:
                tree = ast.parse(content)
            except Exception:
                continue

            tool_name = comp.get("name")
            func_nodes = self._tool_bodies(tree, comp)
            if not func_nodes:
                continue

            if path not in documents:
                documents[path] = build_semantic_document(path, content)

            for func_node in func_nodes:

                # --- Missing input validation ---
                has_validation = self._has_input_validation(func_node)
                if not has_validation:
                    findings.append(_base_finding(
                        "TOOL_MISSING_VALIDATION",
                        rule_map.get("TOOL_MISSING_VALIDATION", {}),
                        f"Tool function '{tool_name}' lacks input validation",
                        path, func_node.lineno,
                        evidence=f"Function {tool_name} has no type checks, isinstance, or validation calls",
                        score_contribution=7,
                    ))

                # --- Dangerous parameter names ---
                dangerous = self._find_dangerous_params(func_node)
                if dangerous:
                    findings.append(_base_finding(
                        "TOOL_DANGEROUS_PARAMS",
                        rule_map.get("TOOL_DANGEROUS_PARAMS", {}),
                        f"Tool function '{tool_name}' accepts dangerous parameters: {', '.join(dangerous)}",
                        path, func_node.lineno,
                        evidence=f"params={dangerous}",
                        reason="Parameter names like cmd/command/shell suggest command execution risk.",
                        score_contribution=12,
                    ))

                # --- Shell access ---
                if self._has_shell_call(func_node, documents[path]):
                    func_source = ast.get_source_segment(content, func_node) or ""
                    findings.append(_base_finding(
                        "TOOL_SHELL_ACCESS",
                        rule_map.get("TOOL_SHELL_ACCESS", {}),
                        f"Tool function '{tool_name}' invokes shell execution",
                        path, func_node.lineno,
                        evidence=func_source[:200],
                        score_contribution=15,
                    ))

                # --- Excessive permissions in decorator kwargs ---
                excessive = self._find_excessive_permissions(func_node, comp.get("decorator"), content)
                if excessive:
                    findings.append(_base_finding(
                        "TOOL_EXCESSIVE_PERMISSIONS",
                        rule_map.get("TOOL_EXCESSIVE_PERMISSIONS", {}),
                        f"Tool '{tool_name}' grants excessive permissions",
                        path, line,
                        evidence=excessive,
                        score_contribution=12,
                    ))

        return findings

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _tool_bodies(tree, comp):
        """The function bodies that run this tool.

        A decorated function or a ``Tool(func=...)`` wrapper runs the named
        function. A tool class runs its ``_run``/``_arun`` method (LangChain,
        CrewAI) or ``forward`` (smolagents); each one present is checked, so
        a shell call in either the sync or the async entry point is found.
        Other methods of the class are helpers, not the tool.
        """
        class_name = comp.get("class_name")
        if class_name:
            for node in tree.body:
                if isinstance(node, ast.ClassDef) and node.name == class_name:
                    methods = {
                        item.name: item
                        for item in node.body
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                    }
                    return [methods[name] for name in ("_run", "_arun", "forward")
                            if name in methods]
            return []
        function_name = comp.get("function_name") or comp.get("name")
        if not function_name:
            return []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == function_name:
                return [node]
        return []

    @staticmethod
    def _has_shell_call(func_node, doc):
        """Whether the tool body starts a program.

        A function counts when it is called, passed on or assigned:
        ``asyncio.to_thread(subprocess.run, x)`` runs it too. ``shell=True``
        counts on any call, since a helper may hand it to ``subprocess``.
        """
        nodes = [node for stmt in func_node.body for node in ast.walk(stmt)]
        local_names = {}
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    local_names[alias.asname or top] = alias.name if alias.asname else top
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    local_names[alias.asname or alias.name] = f"{node.module}.{alias.name}"

        for node in nodes:
            if isinstance(node, ast.Call) and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                return True
            if not isinstance(node, (ast.Name, ast.Attribute)) or not isinstance(node.ctx, ast.Load):
                continue
            name = _name_of(node)
            first, dot, rest = name.partition(".")
            if first in local_names:
                resolved = local_names[first] + dot + rest
            else:
                resolved = resolve_symbol(doc, name) or name
            if (_SHELL_CALL_RE.fullmatch(resolved.lower())
                    or resolved.rsplit(".", 1)[-1] in _SHELL_METHOD_NAMES):
                return True
        return False

    @staticmethod
    def _has_input_validation(func_node):
        """Check if the function body contains any input validation patterns."""
        for node in ast.walk(func_node):
            if isinstance(node, ast.Call):
                cname = _name_of(node.func) or ""
                base = cname.rsplit(".", 1)[-1] if "." in cname else cname
                if base in {"isinstance", "issubclass", "validate", "check", "assert_"}:
                    return True
                if base not in {"check_output", "check_call"} and base.lstrip("_").startswith(("validate_", "check_")):
                    return True
            if isinstance(node, ast.Assert):
                return True
            if isinstance(node, ast.If):
                # Heuristic: if there's a conditional before any dangerous call,
                # treat it as basic validation
                return True
        return False

    @staticmethod
    def _find_dangerous_params(func_node):
        """Find parameter names that suggest dangerous operations."""
        dangerous = []
        for arg in func_node.args.args + func_node.args.posonlyargs + func_node.args.kwonlyargs:
            if arg.arg in _DANGEROUS_PARAM_NAMES:
                dangerous.append(arg.arg)
        if func_node.args.vararg and func_node.args.vararg.arg in _DANGEROUS_PARAM_NAMES:
            dangerous.append(func_node.args.vararg.arg)
        if func_node.args.kwarg and func_node.args.kwarg.arg in _DANGEROUS_PARAM_NAMES:
            dangerous.append(func_node.args.kwarg.arg)
        return dangerous

    @staticmethod
    def _find_excessive_permissions(func_node, decorator_name, content):
        """Check literal permission values on the identified tool decorator."""
        for decorator in func_node.decorator_list:
            if not isinstance(decorator, ast.Call) or _name_of(decorator) != decorator_name:
                continue
            for keyword in decorator.keywords:
                if not keyword.arg or keyword.arg.lower() not in _PERMISSION_KEYWORDS:
                    continue
                value = keyword.value
                values = value.elts if isinstance(value, (ast.List, ast.Tuple, ast.Set)) else [value]
                if any(
                    isinstance(item, ast.Constant)
                    and isinstance(item.value, str)
                    and item.value.lower() in {"*", "all", "admin"}
                    for item in values
                ):
                    return f"decorator={ast.get_source_segment(content, decorator)}"
        return None
