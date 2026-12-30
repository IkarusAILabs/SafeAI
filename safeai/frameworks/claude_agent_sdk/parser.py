"""Claude Agent SDK framework adapter.

Detects Python agents built with ``claude_agent_sdk`` via AST imports,
reads ``allowed_tools`` and ``permission_mode`` from ``ClaudeAgentOptions``
(reusing Claude Code's built-in tool permission model), and attributes tool
bodies for ``@tool`` definitions.
"""

from safeai.analysis.capabilities import dedupe_capabilities
from safeai.analysis.semantic import build_semantic_document, resolve_symbol
from safeai.frameworks import register_parser
from safeai.frameworks.claude_code import permissions as cc_permissions


def _is_sdk_import(imported: str) -> bool:
    return imported == "claude_agent_sdk" or imported.startswith("claude_agent_sdk.")


def _resolve_call(doc, symbol: str) -> str:
    resolved = resolve_symbol(doc, symbol)
    if resolved != symbol:
        return resolved
    first, sep, rest = symbol.partition(".")
    if sep and first in doc.from_imports:
        return f"{doc.from_imports[first]}.{rest}"
    return symbol


def _resolve_value(doc, value):
    if isinstance(value, tuple) and len(value) == 2 and value[0] == "ref" and isinstance(value[1], str):
        return doc.assignments.get(value[1], value)
    return value


@register_parser
class ClaudeAgentSdkParser:
    """Parse Python agents built with the Claude Agent SDK."""

    name = "claude_agent_sdk"
    attributes_tool_bodies = True
    tool_entries_are_names = True

    def detect(self, path: str, content: str, scan_ctx=None) -> bool:
        if not path.endswith(".py"):
            return False
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)
        imported = list(doc.imports.values()) + [
            v.rsplit(".", 1)[0] for v in doc.from_imports.values()
        ]
        return any(_is_sdk_import(name) for name in imported)

    def parse(self, path: str, content: str, scan_ctx=None) -> dict:
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)

        agents = []
        tools = []
        capabilities = []
        evidence = []

        for imported in list(doc.imports.values()) + [
            v.rsplit(".", 1)[0] for v in doc.from_imports.values()
        ]:
            if _is_sdk_import(imported):
                tag = f"imports:{imported}"
                if tag not in evidence:
                    evidence.append(tag)

        seen_tools = set()
        for call in doc.calls:
            resolved = _resolve_call(doc, call["name"])
            if not _is_sdk_import(resolved):
                continue
            base = resolved.rsplit(".", 1)[-1]
            kwargs = call.get("kwargs") or {}
            line = call.get("line") or 0

            if base == "ClaudeAgentOptions":
                mode = _resolve_value(doc, kwargs.get("permission_mode"))
                agent_entry = {
                    "name": "ClaudeAgentOptions",
                    "line": line or None,
                    "evidence": call["name"],
                }
                if isinstance(mode, str) and mode.strip():
                    agent_entry["permission_mode"] = mode.strip()
                    evidence.append(f"permission_mode:{mode.strip()}")
                agents.append(agent_entry)

                allowed = _resolve_value(doc, kwargs.get("allowed_tools"))
                if isinstance(allowed, list):
                    for entry in allowed:
                        if not isinstance(entry, str) or not entry.strip():
                            continue
                        record = cc_permissions.classify_entry(
                            entry, "allow", path, line=line, framework=self.name,
                        )
                        if record["tool"] and record["tool"] not in seen_tools:
                            seen_tools.add(record["tool"])
                            tools.append(record["tool"])
                        capabilities.extend(
                            cc_permissions.capabilities_for(
                                record,
                                evidence_prefix="claude agent sdk allowed_tools",
                                framework=self.name,
                            )
                        )
            elif base == "AgentDefinition":
                name_val = _resolve_value(doc, kwargs.get("name"))
                agents.append({
                    "name": name_val.strip() if isinstance(name_val, str) and name_val.strip() else "AgentDefinition",
                    "line": line or None,
                    "evidence": call["name"],
                })
                sub_tools = _resolve_value(doc, kwargs.get("tools"))
                if isinstance(sub_tools, list):
                    for entry in sub_tools:
                        if not isinstance(entry, str) or not entry.strip():
                            continue
                        record = cc_permissions.classify_entry(
                            entry, "allow", path, line=line, framework=self.name,
                        )
                        if record["tool"] and record["tool"] not in seen_tools:
                            seen_tools.add(record["tool"])
                            tools.append(record["tool"])
                        capabilities.extend(
                            cc_permissions.capabilities_for(
                                record,
                                evidence_prefix="claude agent sdk allowed_tools",
                                framework=self.name,
                            )
                        )

        return {
            "framework": self.name,
            "agents": agents,
            "tools": tools,
            "workflows": [],
            "models": [],
            "capabilities": dedupe_capabilities(capabilities),
            "relationships": [],
            "discovery_method": "ast",
            "parser_confidence": 0.85,
            "detection_evidence": evidence,
        }
