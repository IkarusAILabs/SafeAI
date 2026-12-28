"""MCP schema definitions for supported versions (v1.0 and v1.1).

Each version defines required fields, optional fields, and type
constraints used by the validator and compatibility resolver.
"""

SCHEMA_VERSIONS = {
    "1.0": {
        "required": ["servers", "tools", "resources", "transports"],
        "optional": ["clients", "prompts", "endpoints", "auth", "permissions", "version"],
        "object_rules": {
            "servers": "list",
            "tools": "list",
            "resources": "list",
            "transports": "list",
        },
    },
    "1.1": {
        "required": ["servers", "tools", "resources", "transports", "auth", "permissions"],
        "optional": ["clients", "prompts", "endpoints", "version", "governance"],
        "object_rules": {
            "servers": "list",
            "tools": "list",
            "resources": "list",
            "transports": "list",
            "permissions": "dict_or_list",
        },
    },
}

DEFAULT_SCHEMA_VERSION = "1.1"


def all_servers_define_auth(mcp_data: dict) -> bool:
    """Return True when ``mcpServers`` is non-empty and every entry defines auth."""
    mcp_servers = mcp_data.get("mcpServers") if isinstance(mcp_data, dict) else None
    if not isinstance(mcp_servers, dict) or not mcp_servers:
        return False
    return all(
        isinstance(server, dict) and ("auth" in server or "authentication" in server)
        for server in mcp_servers.values()
    )
