"""Cursor IDE (.cursorrules and .cursor/rules/*.mdc) framework adapter.

Detects ``.cursorrules`` and ``.cursor/rules/*.mdc`` config files Cursor IDE
uses to define agent behavior, permissions, and tool access, and extracts the
capability-relevant signals they declare — mirroring how the Claude Code
adapter scans ``.claude/settings.json``, but for Cursor's rule files.

``.cursorrules`` has no fixed schema in the wild: some projects write JSON,
some YAML, and many just write free-text instructions. ``.mdc`` rule files
typically begin with a YAML frontmatter block delimited by ``---`` lines
followed by free-text instructions. This adapter parses structured settings
first and scans free-text instructions for capability keywords.
"""

from __future__ import annotations

import json
import re

import yaml

from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.frameworks import register_parser
from safeai.frameworks._instruction_intent import grants_shell_access

# Keys under which a .cursorrules file might declare its instructions and
# its tool/permission grants. Checked in order; the first present key wins.
_RULE_TEXT_KEYS = ("rules", "instructions", "prompt", "content")
_TOOL_KEYS = ("tools", "allowed_tools", "permissions", "allow")

# Same capability vocabulary as the Claude Code adapter's CLAUDE.md fallback
# (safeai/frameworks/claude_code/parser.py:_parse_claude_md), so a rule
# mentioning "shell" is scored the same way regardless of which config
# surface it came from.
_FILESYSTEM_RE = re.compile(r"file|filesystem|read.*file|write.*file", re.IGNORECASE)
_HTTP_RE = re.compile(r"\bhttp\b|\bapi\b|fetch|request", re.IGNORECASE)
_DATABASE_RE = re.compile(r"database|\bsql\b|postgres|mysql|mongodb", re.IGNORECASE)
_MCP_RE = re.compile(r"\bmcp\b|model.context.protocol", re.IGNORECASE)

# A tool/permission grant with no scoping at all.
_UNRESTRICTED_RE = re.compile(r"^(\*|all|any)$", re.IGNORECASE)


def _scan_capabilities(text, caps, evidence_prefix):
    """Scan free text for capability keywords, appending to *caps*."""
    if grants_shell_access(text):
        caps.append(make_capability(
            "shell", "Shell", "cursorrules",
            f"{evidence_prefix}: shell reference", confidence=0.7, source="config",
        ))
    if _FILESYSTEM_RE.search(text):
        caps.append(make_capability(
            "filesystem", "Filesystem", "cursorrules",
            f"{evidence_prefix}: filesystem reference", confidence=0.7, source="config",
        ))
    if _HTTP_RE.search(text):
        caps.append(make_capability(
            "external_apis", "External APIs", "cursorrules",
            f"{evidence_prefix}: HTTP/API reference", confidence=0.6, source="config",
        ))
    if _DATABASE_RE.search(text):
        caps.append(make_capability(
            "databases", "Databases", "cursorrules",
            f"{evidence_prefix}: database reference", confidence=0.6, source="config",
        ))


def _is_cursor_mdc(path: str) -> bool:
    """Return True when *path* is a ``.cursor/rules/*.mdc`` rule file."""
    normalized = "/" + str(path).replace("\\", "/").lower().lstrip("/")
    return (
        "/.cursor/rules/" in normalized
        and normalized.endswith(".mdc")
        and not normalized.endswith("/.mdc")
    )


def _source_name(path: str) -> str:
    """Return a concise relative evidence label for a Cursor rules file."""
    normalized = str(path).replace("\\", "/")
    marker = "/.cursor/rules/"
    lower = normalized.lower()
    if marker in lower:
        idx = lower.index(marker)
        return normalized[idx + 1:]
    if lower.startswith(".cursor/rules/"):
        return normalized
    return normalized.rsplit("/", 1)[-1]


def _load_structured(content: str) -> dict | None:
    """Try JSON then YAML. Returns a dict, or None if neither parses to one."""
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


def _split_frontmatter(content: str) -> tuple[dict | None, str]:
    """Return ``(mapping, body)`` for YAML frontmatter delimited by ``---``."""
    lines = content.splitlines()
    if not lines or lines[0].lstrip("\ufeff").strip() != "---":
        return None, content
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            try:
                data = yaml.safe_load("\n".join(lines[1:index]))
            except yaml.YAMLError:
                data = None
            mapping = data if isinstance(data, dict) else None
            return mapping, "\n".join(lines[index + 1:])
    return None, content


@register_parser
class CursorRulesParser:
    """Parse Cursor IDE ``.cursorrules`` and ``.cursor/rules/*.mdc`` files."""

    name = "cursorrules"

    def detect(self, path, content, scan_ctx=None):
        fname = path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        return fname == ".cursorrules" or _is_cursor_mdc(path)

    def parse(self, path, content, scan_ctx=None):
        source = _source_name(path)
        result = {
            "framework": "cursorrules",
            "agents": [],
            "tools": [],
            "workflows": [],
            "models": [],
            "mcp_assets": [],
            "capabilities": [],
            "relationships": [],
            "discovery_method": "filename",
            "parser_confidence": 0.75,
            "detection_evidence": [source],
        }

        caps = []
        if _is_cursor_mdc(path):
            data, body = _split_frontmatter(content)
            if data is not None:
                self._parse_structured(data, result, caps)
                if body.strip():
                    _scan_capabilities(body, caps, "freeform rules")
            else:
                self._parse_freeform(body, result, caps)
        else:
            data = _load_structured(content)
            if data is not None:
                self._parse_structured(data, result, caps)
            else:
                self._parse_freeform(content, result, caps)

        if _MCP_RE.search(content):
            result["mcp_assets"].append({"type": "reference", "source": source})

        result["capabilities"] = dedupe_capabilities(caps)
        return result

    def _parse_structured(self, data, result, caps):
        result["discovery_method"] = "config"

        rule_text_parts = []
        for key in _RULE_TEXT_KEYS:
            val = data.get(key)
            if isinstance(val, str):
                rule_text_parts.append(val)
            elif isinstance(val, list):
                rule_text_parts.extend(str(v) for v in val)
        rule_text = "\n".join(rule_text_parts)
        if rule_text:
            _scan_capabilities(rule_text, caps, "rules")

        tool_names = []
        for key in _TOOL_KEYS:
            val = data.get(key)
            if isinstance(val, str):
                tool_names.append(val)
            elif isinstance(val, list):
                tool_names.extend(str(v) for v in val)
            elif isinstance(val, dict):
                tool_names.extend(str(k) for k in val)
        for tool in tool_names:
            result["tools"].append(tool)
        # An unscoped grant ("*"/"all"/"any", with no per-tool restriction)
        # is itself the governance-relevant signal: whatever the rule text
        # already implied is unrestricted by any accompanying deny/allowlist.
        # Recorded as a tool identity so a reviewer sees it declared plainly,
        # rather than guessed at through a synthetic capability.
        if any(_UNRESTRICTED_RE.match(t.strip()) for t in tool_names):
            result["detection_evidence"].append("unrestricted tool grant (no per-tool scoping)")

        if "model" in data:
            result["models"].append(str(data["model"]))

    def _parse_freeform(self, content, result, caps):
        result["discovery_method"] = "content"
        _scan_capabilities(content, caps, "freeform rules")
