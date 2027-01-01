"""LangChain framework adapter.

Detects LangChain via dependency metadata (requirements.txt), AST
import analysis, and regex fallback. Extracts agents, chains,
Runnable sequences, tools, prompts, memory, model references,
external integrations (GitHub, Slack, SQL), and infers capabilities
(multi-agent delegation, planner chains, memory, model API).
"""

import re

from safeai.analysis.agent_names import declared_name
from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.analysis.semantic import (
    build_semantic_document,
    resolve_symbol,
    resolve_symbol_origin,
)
from safeai.analysis.tool_calls import ToolCalls
from safeai.analysis.tool_identity import make_tool_identity
from safeai.frameworks import register_parser

#: LangChain built-in tool and middleware classes mapped to
#: (capability_name, category, access_mode, risk_weight).
_BUILTIN_TOOL_PREFIXES = (
    "langchain_community.",
    "langchain_experimental.",
    "langchain.agents.middleware.",
)
_BUILTIN_TOOL_CAPABILITIES = {
    "ShellTool": ("shell_execution", "Shell", "execute", 1.6),
    "PythonREPLTool": ("code_exec", "Shell", "execute", 1.6),
    "WriteFileTool": ("filesystem_access", "Filesystem", "write", 1.2),
    "ReadFileTool": ("filesystem_access", "Filesystem", "read", 0.7),
    "DeleteFileTool": ("filesystem_access", "Filesystem", "mutate", 1.4),
    # Runs any statement the model writes, not only SELECT.
    "QuerySQLDatabaseTool": ("databases", "Databases", "write", 1.3),
    "QuerySQLDataBaseTool": ("databases", "Databases", "write", 1.3),
    "RequestsPostTool": ("external_apis", "External APIs", "write", 1.1),
    "RequestsDeleteTool": ("external_apis", "External APIs", "mutate", 1.3),
    "ShellToolMiddleware": ("shell_execution", "Shell", "execute", 1.6),
}

#: LangChain and LangGraph functions that create an agent.
_AGENT_FUNCTIONS = frozenset({
    "create_agent", "create_json_chat_agent", "create_openai_functions_agent",
    "create_openai_tools_agent", "create_react_agent", "create_self_ask_with_search_agent",
    "create_structured_chat_agent", "create_tool_calling_agent", "create_xml_agent",
    "initialize_agent",
})


@register_parser
class LangChainParser:
    name = "langchain"
    # Shell, file and HTTP calls in registered tool functions are reported
    # as that tool's authority (safeai.analysis.tool_bodies).
    attributes_tool_bodies = True

    def detect(self, path, content, scan_ctx=None):
        if not path.endswith(".py"):
            return False
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
            deps = scan_ctx.get("dependencies", set())
            if "langchain" in deps and "import" in content:
                return True
        doc = build_semantic_document(path, content, module_name=module_name)
        for imported in list(doc.imports.values()) + [v.rsplit(".", 1)[0] for v in doc.from_imports.values()]:
            if imported.startswith("langchain"):
                return True
        return "langchain" in content.lower()

    def parse(self, path, content, scan_ctx=None):
        module_name = ""
        import_graph = None
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
            import_graph = scan_ctx.get("import_graph")
        doc = build_semantic_document(path, content, module_name=module_name)

        agents = []
        tools = []
        workflows = []
        planners = []
        prompts = []
        memory = []
        models = []
        integrations = []
        relationships = []
        capabilities = []

        tool_calls = ToolCalls(doc, content, scan_ctx)
        for call in doc.calls:
            resolved = resolve_symbol(doc, call["name"])
            origin = resolve_symbol_origin(doc, call["name"], import_graph=import_graph)
            lname = (resolved or call["name"]).lower()
            if "agentexecutor" in lname or "initialize_agent" in lname or lname.endswith("agent"):
                agents.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"], **declared_name(call, resolved, packages=("langchain", "langgraph"), functions=_AGENT_FUNCTIONS)})
                capabilities.append(make_capability("multi_agent_or_delegation", "Delegation", self.name, call["name"], confidence=0.75, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
            if "chain" in lname or "runnable" in lname:
                workflows.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"]})
                capabilities.append(make_capability("planner_chain", "Planner", self.name, call["name"], confidence=0.75, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
                planners.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
            if tool_calls.is_tool(call):
                tools.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"]})
            call_root = call["name"].split(".", 1)[0]
            builtin_name = resolved
            if resolved == call["name"] and "." in resolved and call_root in doc.from_imports:
                # ``from langchain_community import tools``, used as ``tools.ShellTool``.
                builtin_name = f"{doc.from_imports[call_root]}.{resolved.split('.', 1)[1]}"
            if (
                builtin_name
                and builtin_name.startswith(_BUILTIN_TOOL_PREFIXES)
                and not origin.get("file")
                and call["name"] not in doc.classes
                and call_root not in doc.classes
            ):
                class_name = builtin_name.rsplit(".", 1)[-1]
                builtin = _BUILTIN_TOOL_CAPABILITIES.get(class_name)
                if builtin is not None:
                    cap_name, category, access_mode, risk_weight = builtin
                    tools.append({
                        "name": class_name,
                        "line": call.get("line"),
                        "kwargs": call.get("kwargs", {}),
                        "evidence": call["name"],
                    })
                    capabilities.append(make_capability(
                        cap_name, category, self.name, class_name,
                        confidence=0.95, risk_weight=risk_weight,
                        access_mode=access_mode,
                        tool_identity=make_tool_identity(
                            "tool", class_name, self.name, source_path=path),
                        line=call.get("line"),
                        resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}",
                    ))
            if "prompt" in lname:
                prompts.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
            if "memory" in lname:
                memory.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                capabilities.append(make_capability("memory", "Memory", self.name, call["name"], confidence=0.9, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
            if any(m in lname for m in ["chatopenai", "openai", "anthropic", "azurechatopenai"]):
                models.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                capabilities.append(make_capability("external_model_api", "External APIs", self.name, call["name"], confidence=0.85, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
            if any(i in lname for i in ["github", "slack", "smtp", "sql", "postgres", "mysql", "requests", "httpx"]):
                integrations.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})

        for workflow in workflows:
            w_kwargs = workflow.get("kwargs", {})
            for rel_key in ["tools", "tool", "memory", "planner", "llm", "model"]:
                if rel_key not in w_kwargs:
                    continue
                relationships.append({
                    "from": workflow.get("name"),
                    "to": str(w_kwargs.get(rel_key)),
                    "type": rel_key,
                    "framework": self.name,
                    "evidence": workflow.get("name"),
                })

        if not tools and not tool_calls.parsed:
            tools = [{"name": t, "evidence": t} for t in re.findall(r"\bTool\(|\btool\(", content)]
        if not prompts:
            prompts = [{"name": p, "evidence": p} for p in re.findall(r"PromptTemplate|ChatPromptTemplate", content)]

        return {
            "framework": "langchain",
            "agents": agents,
            "workflows": workflows,
            "planners": planners,
            "tools": tools,
            "prompts": prompts,
            "memory": memory,
            "models": models,
            "external_services": integrations,
            "relationships": relationships,
            "capabilities": dedupe_capabilities(capabilities),
            "discovery_method": "ast+metadata+regex_fallback",
            "parser_confidence": 0.88,
            "detection_evidence": ["imports:langchain", "ast:calls"],
        }
