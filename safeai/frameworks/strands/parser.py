"""Strands Agents framework adapter.

Detects Strands Agents through Python imports and extracts agents
and their explicitly registered tools.
"""

from safeai.analysis.semantic import build_semantic_document, resolve_symbol
from safeai.analysis.tool_bodies import tool_units
from safeai.frameworks import register_parser


@register_parser
class StrandsParser:
    """Parse Strands Agents definitions."""

    name = "strands"
    attributes_tool_bodies = True
    tool_entries_are_names = True

    def detect(self, path: str, content: str, scan_ctx=None) -> bool:
        """Detect Strands Agents through actual Python imports."""
        if not path.endswith(".py"):
            return False

        doc = build_semantic_document(path, content, module_name="")
        imports = list(doc.imports.values()) + list(doc.from_imports.values())

        return any(
            imported == "strands" or imported.startswith("strands.")
            for imported in imports
        )

    def parse(self, path: str, content: str, scan_ctx=None) -> dict:
        """Extract Strands agents and explicitly registered tool names."""
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")

        doc = build_semantic_document(path, content, module_name=module_name)
        registered_names = tool_units(content)

        result = {
            "framework": self.name,
            "agents": [],
            "tools": [],
            "workflows": [],
            "models": [],
            "capabilities": [],
            "relationships": [],
            "discovery_method": "ast",
            "parser_confidence": 0.82,
            "detection_evidence": ["imports:strands"],
        }

        for call in doc.calls:
            resolved = resolve_symbol(doc, call["name"])

            if resolved not in (
                "strands.Agent",
                "strands.agent.Agent",
                "strands.agent.agent.Agent",
            ):
                continue

            kwargs = call.get("kwargs", {})
            agent_name = kwargs.get("name")

            if not isinstance(agent_name, str) or not agent_name:
                agent_name = "Agent"

            result["agents"].append(agent_name)
            result["detection_evidence"].append(f"Agent: {agent_name}")

            tools = kwargs.get("tools", [])

            if (
                isinstance(tools, tuple)
                and len(tools) == 2
                and tools[0] == "ref"
                and isinstance(tools[1], str)
            ):
                tools = doc.assignments.get(tools[1], [])

            if not isinstance(tools, list):
                continue

            for entry in tools:
                if (
                    isinstance(entry, tuple)
                    and len(entry) == 2
                    and entry[0] == "ref"
                    and isinstance(entry[1], str)
                ):
                    tool_name = registered_names.get(entry[1], entry[1])

                    if tool_name not in result["tools"]:
                        result["tools"].append(tool_name)

        return result
