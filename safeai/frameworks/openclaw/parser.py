"""OpenClaw configuration-file framework adapter.

OpenClaw projects may declare agent authority in ``.openclaw/config.json``,
other JSON/YAML files below ``.openclaw/``, or a root ``.openclaw.yaml``.
The adapter parses structured configuration first and falls back to scanning
the raw text when a file is empty or malformed.
"""

import json
import re

import yaml

from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.analysis.tool_identity import make_tool_identity
from safeai.frameworks import register_parser

_INSTRUCTION_KEYS = ("systemPrompt", "system_prompt", "instructions", "prompt", "content")
_TOOL_KEYS = ("tools", "allowed_tools", "allowedTools", "permissions", "allow")
_MCP_KEYS = ("mcpServers", "mcp_servers")

_SHELL_RE = re.compile(r"shell|exec|command|subprocess|terminal", re.IGNORECASE)
_FILESYSTEM_RE = re.compile(r"file|filesystem|read.*file|write.*file", re.IGNORECASE)
_HTTP_RE = re.compile(r"\bhttp\b|\bapi\b|[_-]api\b|fetch|request", re.IGNORECASE)
_DATABASE_RE = re.compile(r"database|\bsql\b|postgres|mysql|mongodb", re.IGNORECASE)
_MCP_RE = re.compile(r"\bmcp\b|mcp[_-]?servers?|model.context.protocol", re.IGNORECASE)
_UNRESTRICTED_RE = re.compile(r"^(\*|all|any)$", re.IGNORECASE)
_OPENCLAW_FILE_RE = re.compile(
    r"(^|/)\.openclaw/.+\.(json|ya?ml)$", re.IGNORECASE,
)


def _scan_capabilities(text, caps, evidence_prefix, tool_identity=None):
    """Scan config text for capability keywords, appending to *caps*.

    ``tool_identity`` names the tool that *text* grants, if it grants one.
    """
    patterns = (
        (_SHELL_RE, "shell", "Shell", 0.7, "shell reference"),
        (_FILESYSTEM_RE, "filesystem", "Filesystem", 0.7, "filesystem reference"),
        (_HTTP_RE, "external_apis", "External APIs", 0.6, "HTTP/API reference"),
        (_DATABASE_RE, "databases", "Databases", 0.6, "database reference"),
        (_MCP_RE, "mcp", "MCP", 0.7, "MCP reference"),
    )
    for pattern, name, category, confidence, evidence in patterns:
        if pattern.search(text):
            caps.append(make_capability(
                name, category, "openclaw",
                f"{evidence_prefix}: {evidence}",
                confidence=confidence, source="config",
                tool_identity=tool_identity,
            ))


def _load_structured(content):
    """Try JSON then YAML and return a mapping, or ``None``."""
    try:
        data = json.loads(content)
        if isinstance(data, dict):
            return data
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        data = yaml.safe_load(content)
        if isinstance(data, dict):
            return data
    except yaml.YAMLError:
        pass
    return None


def _named_items(value):
    """Return names from a string, list, or name-keyed mapping."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        items = []
        for entry in value:
            if isinstance(entry, dict) and entry.get("name"):
                items.append(str(entry["name"]))
            elif isinstance(entry, str):
                items.append(entry)
        return items
    if isinstance(value, dict):
        return [str(key) for key in value]
    return []


def _source_name(path):
    normalized = str(path).replace("\\", "/")
    marker = "/.openclaw/"
    if marker in normalized:
        return ".openclaw/" + normalized.split(marker, 1)[1]
    if normalized.startswith(".openclaw/"):
        return normalized
    return normalized.rsplit("/", 1)[-1]


@register_parser
class OpenClawParser:
    """Parse OpenClaw JSON and YAML agent configuration."""

    name = "openclaw"

    def detect(self, path, content, scan_ctx=None):
        normalized = str(path).replace("\\", "/")
        basename = normalized.rsplit("/", 1)[-1].lower()
        return basename in {".openclaw.yaml", ".openclaw.yml"} or bool(
            _OPENCLAW_FILE_RE.search(normalized)
        )

    def parse(self, path, content, scan_ctx=None):
        source = _source_name(path)
        result = {
            "framework": "openclaw",
            "agents": [],
            "tools": [],
            "workflows": [],
            "models": [],
            "mcp_assets": [],
            "capabilities": [],
            "relationships": [],
            "discovery_method": "filename",
            "parser_confidence": 0.8,
            "detection_evidence": [source],
        }

        caps = []
        data = _load_structured(content)
        if data is None:
            result["discovery_method"] = "content"
            _scan_capabilities(content, caps, "freeform config")
        else:
            result["discovery_method"] = "config"
            self._parse_structured(data, result, caps, source)

        if _MCP_RE.search(content) and not result["mcp_assets"]:
            result["mcp_assets"].append({"type": "reference", "source": source})

        result["capabilities"] = dedupe_capabilities(caps)
        return result

    def _parse_structured(self, data, result, caps, source):
        instruction_parts = []
        for key in _INSTRUCTION_KEYS:
            value = data.get(key)
            if isinstance(value, str):
                instruction_parts.append(value)
            elif isinstance(value, list):
                instruction_parts.extend(str(item) for item in value)
        if instruction_parts:
            _scan_capabilities("\n".join(instruction_parts), caps, "instructions")

        tools = []
        for key in _TOOL_KEYS:
            tools.extend(_named_items(data.get(key)))
        result["tools"].extend(tools)
        for tool in tools:
            _scan_capabilities(
                tool, caps, f"tool {tool}",
                make_tool_identity("tool", tool, self.name, source_path=source),
            )
        if any(_UNRESTRICTED_RE.match(tool.strip()) for tool in tools):
            result["detection_evidence"].append(
                "unrestricted tool grant (no per-tool scoping)"
            )

        model = data.get("model")
        if isinstance(model, str):
            result["models"].append(model)

        servers = []
        for key in _MCP_KEYS:
            servers.extend(_named_items(data.get(key)))
        for server in servers:
            result["mcp_assets"].append({
                "type": "server", "name": server, "source": source,
            })
        if servers:
            _scan_capabilities("MCP servers", caps, "mcpServers")
