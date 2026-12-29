"""Python MCP server framework adapter.

Detects Python MCP server files via ``mcp.server`` (official MCP Python SDK)
and ``fastmcp`` imports. Extracts servers and relies on
:mod:`safeai.analysis.tool_bodies` for tool discovery and capability
attribution.
"""

from safeai.analysis.semantic import build_semantic_document, resolve_symbol
from safeai.frameworks import register_parser

_SERVER_CLASSES = frozenset({"FastMCP", "Server"})


def _is_mcp_server_import(imported):
    if imported in ("fastmcp.Client", "fastmcp.client") or imported.startswith("fastmcp.client."):
        return False
    return imported in ("mcp.server", "fastmcp") or imported.startswith(("mcp.server.", "fastmcp."))


def _resolve_call(doc, symbol):
    resolved = resolve_symbol(doc, symbol)
    if resolved != symbol:
        return resolved
    first, sep, rest = symbol.partition(".")
    if sep and first in doc.from_imports:
        return f"{doc.from_imports[first]}.{rest}"
    return symbol


def _server_name(call, fallback):
    val = (call.get("kwargs") or {}).get("name")
    if isinstance(val, str) and val:
        return val
    args = call.get("args") or []
    if args and isinstance(args[0], str) and args[0]:
        return args[0]
    return fallback


@register_parser
class MCPServerParser:
    name = "mcp_server"
    # Shell, file and HTTP calls in registered tool functions are reported
    # as that tool's authority (safeai.analysis.tool_bodies).
    attributes_tool_bodies = True

    def detect(self, path, content, scan_ctx=None):
        if not path.endswith(".py"):
            return False
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)
        imported = list(doc.imports.values()) + list(doc.from_imports.values())
        return any(_is_mcp_server_import(name) for name in imported)

    def parse(self, path, content, scan_ctx=None):
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)

        agents = []
        evidence = []

        for imported in list(doc.imports.values()) + list(doc.from_imports.values()):
            if _is_mcp_server_import(imported):
                tag = f"imports:{imported}"
                if tag not in evidence:
                    evidence.append(tag)

        for call in doc.calls:
            resolved = _resolve_call(doc, call["name"])
            base = resolved.rsplit(".", 1)[-1]
            if base in _SERVER_CLASSES and _is_mcp_server_import(resolved):
                name = _server_name(call, base)
                agents.append({
                    "name": name,
                    "line": call.get("line"),
                    "evidence": call["name"],
                })
                evidence.append(f"{base}: {name}")

        return {
            "framework": self.name,
            "agents": agents,
            "tools": [],
            "workflows": [],
            "models": [],
            "capabilities": [],
            "relationships": [],
            "discovery_method": "ast",
            "parser_confidence": 0.85,
            "detection_evidence": evidence,
        }
