"""Parse Codex project configuration into report-safe static declarations."""

import math
import tomllib
from urllib.parse import urlsplit

from safeai.analyzers.mcp.secrets import MASK, find_hardcoded_secrets
from safeai.frameworks import register_parser
from safeai.frameworks.claude_code.settings import line_of
from safeai.frameworks.codex import is_codex_config_file
from safeai.kya.util import redact_secrets

_STRING_FIELDS = (
    "command", "url", "cwd", "bearer_token_env_var", "http_headers_helper",
    "auth", "environment_id", "default_tools_approval_mode", "oauth_resource", "startup_readiness",
)
_MAP_FIELDS = ("env", "http_headers", "env_http_headers")
_LIST_FIELDS = ("args", "enabled_tools", "disabled_tools", "scopes", "omit_tools_from")
_BOOLEAN_FIELDS = ("enabled", "required", "supports_parallel_tool_calls")
_TIMEOUT_FIELDS = ("startup_timeout_ms", "startup_timeout_sec", "tool_timeout_sec")
_APPROVAL_MODES = {"auto", "prompt", "writes", "approve"}
_APPROVAL_POLICIES = {"on-request", "never", "on-failure"}  # on-failure is deprecated
_GRANULAR_APPROVALS = {"sandbox_approval", "rules", "mcp_elicitations", "request_permissions", "skill_approval"}
_SANDBOX_MODES = {"read-only", "workspace-write", "danger-full-access"}
_REVIEWED_SETTINGS = {
    "approval_policy": "never",
    "sandbox_mode": "danger-full-access",
}


def _valid_approval(value):
    if isinstance(value, str):
        return value in _APPROVAL_POLICIES
    if not isinstance(value, dict) or set(value) != {"granular"}:
        return False
    granular = value["granular"]
    return isinstance(granular, dict) and all(
        key in _GRANULAR_APPROVALS and isinstance(flag, bool) for key, flag in granular.items()
    )


def _string_map(value):
    return isinstance(value, dict) and all(isinstance(item, str) for item in value.values())


def _origin(url):
    """Keep the endpoint origin for transport checks while dropping URL credentials."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def _valid_env_vars(value):
    return isinstance(value, list) and all(
        isinstance(item, str)
        or (
            isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and item.get("source", "local") in ("local", "remote")
        )
        for item in value
    )


def _positive_integer(value):
    return type(value) is int and value > 0


def _valid_timeout(value):
    if type(value) is int:
        return value >= 0
    return type(value) is float and math.isfinite(value) and value >= 0


def _valid_tool_options(tool):
    if not isinstance(tool, dict):
        return False
    approval = tool.get("approval_mode", "prompt")
    return (
        isinstance(approval, str)
        and approval in _APPROVAL_MODES
        and _positive_integer(tool.get("output_token_limit", 1))
    )


def _server_problem(server):
    if not isinstance(server, dict):
        return "Each MCP server must be a table"
    for field in _STRING_FIELDS:
        if field in server and not isinstance(server[field], str):
            return f"MCP server field '{field}' must be a string"
    for field in _MAP_FIELDS:
        if field in server and not _string_map(server[field]):
            return f"MCP server field '{field}' must map names to strings"
    for field in _LIST_FIELDS:
        if field in server and not (
            isinstance(server[field], list) and all(isinstance(item, str) for item in server[field])
        ):
            return f"MCP server field '{field}' must be a list of strings"
    for field in _BOOLEAN_FIELDS:
        if field in server and not isinstance(server[field], bool):
            return f"MCP server field '{field}' must be a boolean"
    for field in _TIMEOUT_FIELDS:
        if field in server and not _valid_timeout(server[field]):
            return f"MCP server field '{field}' must be a finite nonnegative number"
    if "tool_input_schema_max_bytes" in server and not _positive_integer(server["tool_input_schema_max_bytes"]):
        return "MCP server field 'tool_input_schema_max_bytes' must be a positive integer"
    for field, supported in (
        ("auth", {"oauth", "chatgpt"}),
        ("default_tools_approval_mode", _APPROVAL_MODES),
        ("startup_readiness", {"connection", "catalog"}),
    ):
        if field in server and server[field] not in supported:
            return f"MCP server field '{field}' has an unsupported value"
    if any(surface not in {"direct", "deferred", "code_mode"} for surface in server.get("omit_tools_from", [])):
        return "MCP server field 'omit_tools_from' contains an unsupported surface"
    if "env_vars" in server and not _valid_env_vars(server["env_vars"]):
        return "MCP server field 'env_vars' must contain variable names or source entries"
    if "oauth" in server and not isinstance(server["oauth"], dict):
        return "MCP server field 'oauth' must be a table"
    oauth = server.get("oauth", {})
    for field in ("client_id", "client_secret", "callback_url"):
        if field in oauth and not isinstance(oauth[field], str):
            return f"MCP OAuth field '{field}' must be a string"
    if "callback_port" in oauth and type(oauth["callback_port"]) is not int:
        return "MCP OAuth field 'callback_port' must be an integer"
    if "tools" in server and not (
        isinstance(server["tools"], dict) and all(_valid_tool_options(tool) for tool in server["tools"].values())
    ):
        return "MCP server field 'tools' must map tool names to valid approval and output options"
    if ("command" in server) == ("url" in server):
        return "MCP server must declare exactly one of 'command' or 'url'"
    if "url" in server and _origin(server["url"]) is None:
        return "MCP server field 'url' must be a valid HTTP or HTTPS URL"
    if "command" in server and not server["command"].strip():
        return "MCP server field 'command' must name an executable"
    return None


def _server_projection(server):
    # These options describe constraints. They do not declare a tool catalog.
    restrictions = {
        field: [redact_secrets(name, full_mask=True) for name in server[field]]
        for field in ("enabled_tools", "disabled_tools") if field in server
    }
    if server.get("default_tools_approval_mode") in _APPROVAL_MODES:
        restrictions["default_tools_approval_mode"] = server["default_tools_approval_mode"]
    allowed = server.get("enabled_tools")
    denied = server.get("disabled_tools", [])
    approvals = {
        redact_secrets(name, full_mask=True): tool["approval_mode"]
        for name, tool in server.get("tools", {}).items()
        if (allowed is None or name in allowed)
        and name not in denied
        and tool.get("approval_mode") in _APPROVAL_MODES
    }
    if approvals:
        restrictions["tool_approval_modes"] = approvals

    if "command" in server:
        payload = {"command": redact_secrets(server["command"], full_mask=True), "transport": "stdio"}
        # Any argument position can carry opaque credentials, even without a flag.
        if "args" in server:
            payload["args"] = [MASK] * len(server["args"])
        if "env" in server:
            payload["env"] = {name: MASK for name in server["env"]}
    else:
        payload = {"url": _origin(server["url"]), "transport": "streamable-http"}
        if any(server.get(field) for field in ("http_headers", "env_http_headers")):
            payload["http_headers"] = {
                name: MASK for field in ("http_headers", "env_http_headers")
                for name in server.get(field, {})
            }
        if server.get("bearer_token_env_var", "").strip():
            payload["auth"] = "configured bearer token reference"
        elif any(
            name.lower() == "authorization" and value.strip()
            for field in ("http_headers", "env_http_headers")
            for name, value in server.get(field, {}).items()
        ):
            payload["auth"] = "configured authorization header"
        elif server.get("auth") in ("oauth", "chatgpt") or server.get("oauth", {}).get("client_id", "").strip():
            payload["auth"] = "configured authentication"
        elif server.get("http_headers_helper", "").strip():
            payload["auth_status"] = "unknown"
            payload["auth_reason"] = "configured HTTP header helper"
    return {**payload, **restrictions}


@register_parser
class CodexConfigParser:
    """Recognize Codex project TOML and project only the supported declarations."""

    name = "codex"

    def detect(self, path: str, content: str, scan_ctx=None) -> bool:
        """Recognize the root or a nested project config."""
        return is_codex_config_file(path)

    def parse(self, path: str, content: str, scan_ctx=None) -> dict | None:
        """Return findings inputs and inventories with sensitive values removed."""
        if not is_codex_config_file(path):
            return None

        diagnostics = []
        result = {
            "framework": self.name,
            "capabilities": [],
            "tools": [],
            "models": [],
            "discovery_method": "config",
            "parser_confidence": 1.0,
            "detection_evidence": [".codex/config.toml"],
            "diagnostics": diagnostics,
        }

        def diagnostic(kind, error, stage="configuration_parsing"):
            diagnostics.append({"stage": stage, "kind": kind, "parser": self.name, "error": error})

        try:
            data = tomllib.loads(content)
        except (ValueError, RecursionError):
            diagnostic("codex_toml_parse_error", "Invalid Codex TOML", stage="source_read")
            return result

        risky_settings = {}
        for key, risky_value in _REVIEWED_SETTINGS.items():
            if key not in data:
                continue
            value = data[key]
            if key == "approval_policy":
                valid = _valid_approval(value)
            else:
                valid = isinstance(value, str) and value in _SANDBOX_MODES
            if not valid:
                diagnostic("codex_invalid_setting", f"Invalid Codex setting '{key}'")
            elif value == risky_value:
                risky_settings[key] = line_of(content, key)
        result["risky_settings"] = risky_settings

        servers = data.get("mcp_servers", {})
        if not isinstance(servers, dict):
            diagnostic("codex_field_type_error", "Codex 'mcp_servers' must be a table")
            return result

        enabled = {}
        disabled = []
        secret_paths = set()
        for index, (name, server) in enumerate(sorted(servers.items()), start=1):
            problem = _server_problem(server)
            if problem:
                diagnostic("codex_field_type_error", f"MCP server #{index}: {problem}")
                continue
            credential_fields = {
                key: server[key] for key in ("env", "http_headers", "args", "url") if key in server
            }
            if "client_secret" in server.get("oauth", {}):
                credential_fields["oauth"] = {"client_secret": server["oauth"]["client_secret"]}
            secret_paths.update(find_hardcoded_secrets(
                {"mcp_servers": {f"server[{index}]": credential_fields}},
            ))
            safe_name = redact_secrets(name, full_mask=True)
            if server.get("enabled") is False:
                disabled.append(safe_name)
            else:
                enabled[safe_name] = _server_projection(server)
        result["mcp_config"] = {"mcpServers": enabled}
        result["disabled_mcp_servers"] = disabled
        result["mcp_secret_paths"] = sorted(secret_paths)
        return result
