"""Does a parsed JSON or YAML file define MCP servers or tools?

A mention is not enough: the letters "mcp" also occur in lockfile hashes,
compiler paths, translations, test recordings and documentation indexes.
:func:`defines_mcp` looks for a definition instead, at any depth:

- a named server container (``mcpServers``, ``mcp_servers``,
  ``mcp.servers``, ``context_servers``, ...) holding a mapping or a list;
- an ``mcp`` block with SafeAI schema fields or server entries;
- ``servers`` whose entries start a command or name an endpoint (VS Code),
  or ``servers`` beside ``tools``, unless the file is an OpenAPI description;
- one server entry on its own: a transport with a command or URL, or a
  command whose name, command or arguments mention MCP;
- a hosted tool of ``type: mcp``;
- a manifest that describes a server: an MCP registry ``server.json``, an
  ``mcp_config`` block, a Kubernetes ``kind: MCPServer``, a Smithery
  ``startCommand``;
- a list of tools with names and input schemas.
"""

import re

_CONTAINERS = frozenset({
    "mcpserver", "mcpservers", "mcps", "modelcontextprotocolservers", "contextservers",
    "mcpconfig", "mcpserverdefinitionproviders", "mcptoolsets",
})
_SCHEMA_FIELDS = frozenset({"servers", "tools", "resources", "transports", "transport", "clients",
                            "prompts", "endpoints", "endpoint", "auth", "authentication",
                            "permissions"})
_COMMAND = ("command", "cmd")
_URL = ("url", "serverurl", "httpurl", "uri", "endpoint", "baseurl")
_TRANSPORTS = frozenset({"stdio", "sse", "http", "https", "streamablehttp", "websocket", "ws", "wss"})
_CONNECTION_PARAMS = re.compile(r"^(stdio|sse|streamablehttp)?(server|connection)params$")
#: A JSON Schema describes a configuration; it does not define one.
_SCHEMA_CONTAINERS = frozenset({"properties", "patternproperties", "$defs", "definitions"})
_API_DESCRIPTION = frozenset({"openapi", "swagger", "asyncapi"})
_TEXT_DEFINITION = re.compile(
    r"mcp[-_.]?servers[\"']?\s*:|context_servers[\"']?\s*:|[\"']mcp[\"']\s*:|^\s*mcp\s*:"
    r"|kind:\s*MCPServer|type[\"']?\s*:\s*[\"']?mcp\b|[\"']?servers[\"']?\s*:\s*[{\[]",
    re.IGNORECASE | re.MULTILINE)
_MAX_NODES = 200_000


def _norm(key):
    return re.sub(r"[-_.\s]", "", str(key)).lower()


def _values(node):
    if isinstance(node, dict):
        return list(node.values())
    return node if isinstance(node, list) else []


def _mentions_mcp(value):
    if isinstance(value, dict):
        return any(_mentions_mcp(k) or _mentions_mcp(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_mentions_mcp(v) for v in value)
    return isinstance(value, str) and "mcp" in value.lower()


def _starts_or_connects(entry):
    """Whether an entry of a server container starts a command or names an endpoint."""
    if isinstance(entry, str):
        return "://" in entry
    return isinstance(entry, dict) and any(
        _norm(k) in _COMMAND + _URL and isinstance(v, (str, list)) for k, v in entry.items())


def _is_container_service(entry):
    return "image" in entry or "build" in entry


def _is_server(entry, name=None):
    """Whether a mapping is an MCP server definition without a container that says so."""
    fields = {_norm(k): v for k, v in entry.items()}
    command = next((fields[k] for k in _COMMAND if isinstance(fields.get(k), (str, list))), None)
    url = next((fields[k] for k in _URL if isinstance(fields.get(k), str)), None)
    if command is None and url is None:
        return False
    if _is_container_service(entry):
        return False
    transport = fields.get("transport", fields.get("transporttype", fields.get("type")))
    if isinstance(transport, str) and _norm(transport) in _TRANSPORTS:
        return True
    return command is not None and isinstance(fields.get("args"), list) and (
        _mentions_mcp(command) or _mentions_mcp(fields["args"]) or _mentions_mcp(name))


def _is_tool_list(value):
    return isinstance(value, list) and any(
        isinstance(t, dict) and "name" in t and {"inputSchema", "input_schema"} & set(t)
        for t in value)


def _is_mcp_block(value):
    if isinstance(value, list):
        return any(_starts_or_connects(v) for v in value)
    if not isinstance(value, dict):
        return False
    return (any(_norm(k) in _SCHEMA_FIELDS and not isinstance(v, str) or _norm(k) == "transport"
                for k, v in value.items())
            or any(_starts_or_connects(v) for v in _values(value))
            or _starts_or_connects(value) and not _is_container_service(value))


def _defines_here(node, name):
    fields = {_norm(k): v for k, v in node.items()}
    for key, value in fields.items():
        if key in _CONTAINERS or key.endswith("mcpservers"):
            entries = _values(value)
            # A translation file also has an "mcpServers" group, of plain text.
            if entries and not (isinstance(value, dict)
                                and all(isinstance(e, str) and "://" not in e for e in entries)):
                return True
        if _CONNECTION_PARAMS.match(key) and isinstance(value, dict):
            return True
    if "mcp" in fields and _is_mcp_block(fields["mcp"]):
        return True
    servers = fields.get("servers")
    if not _API_DESCRIPTION & set(fields) and (
            "tools" in fields and servers is not None
            or any(_starts_or_connects(e) for e in _values(servers))):
        return True
    if fields.get("type") == "mcp" and {"serverurl", "serverlabel", "url", "connectorid"} & set(fields):
        return True
    if str(fields.get("kind", "")).lower().endswith("mcpserver"):
        return True
    schema = fields.get("$schema")
    if isinstance(schema, str) and "modelcontextprotocol" in schema and (
            {"packages", "remotes"} & set(fields)):
        return True
    start = fields.get("startcommand")
    if isinstance(start, dict) and _norm(start.get("type")) in _TRANSPORTS:
        return True
    return _is_tool_list(fields.get("tools")) or _is_server(node, name)


def _is_declared(data):
    """Top-level keys that count even when empty or bare, so nothing declared is skipped."""
    fields = {_norm(k): v for k, v in data.items()}
    if isinstance(fields.get("mcpservers"), (dict, list)):
        return True
    block = fields.get("mcp")
    if isinstance(block, dict) and not (block and all(isinstance(v, str) for v in block.values())):
        return True
    if fields.get("servers") and not isinstance(fields["servers"], str) \
            and not _API_DESCRIPTION & set(fields):
        return True
    tools = fields.get("tools")
    return isinstance(tools, list) and any(
        isinstance(t, dict) and {"name", "description"} <= set(t) for t in tools)


def defines_mcp(data):
    """Whether parsed JSON or YAML defines MCP servers or tools, at any depth."""
    if isinstance(data, dict) and _is_declared(data):
        return True
    stack = [(data, None)]
    visited = 0
    while stack:
        node, name = stack.pop()
        visited += 1
        if visited > _MAX_NODES:
            # Too large to walk: keep it, so that nothing is dropped unread.
            return True
        if isinstance(node, dict):
            if _defines_here(node, name):
                return True
            stack.extend((v, k) for k, v in node.items()
                         if isinstance(v, (dict, list)) and _norm(k) not in _SCHEMA_CONTAINERS)
        elif isinstance(node, list):
            stack.extend((v, name) for v in node if isinstance(v, (dict, list)))
    return False


def text_defines_mcp(content):
    """The same question for JSON or YAML that does not parse, such as a template."""
    return bool(_TEXT_DEFINITION.search(content))
