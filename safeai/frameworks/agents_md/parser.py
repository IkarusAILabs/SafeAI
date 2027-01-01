"""AGENTS.md coding-agent instructions adapter.

Detects ``AGENTS.md`` files at the repository root or in any subfolder and
scans their free-text instructions for the same capability references checked
by the ``.cursorrules`` and ``CLAUDE.md`` adapters.
"""

import os
import re

from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.frameworks import register_parser
from safeai.frameworks._instruction_intent import grants_shell_access


def _has_shell_permission(text: str) -> bool:
    """Return True when *text* grants or ambiguously mentions shell access."""
    return grants_shell_access(text, include_terminal=True)


_FILESYSTEM_RE = re.compile(r"\b(?:file|filesystem)\b|read.*file|write.*file", re.IGNORECASE)
_HTTP_RE = re.compile(r"\bhttp\b|\bapi\b|\bfetch\b|\brequest\b", re.IGNORECASE)
_DATABASE_RE = re.compile(r"\bdatabase\b|\bsql\b|\bpostgres\b|\bmysql\b|\bmongodb\b", re.IGNORECASE)
_MCP_RE = re.compile(r"\bmcp\b|model.context.protocol", re.IGNORECASE)


def _is_agents_md(path: str) -> bool:
    return os.path.basename(path).lower() == "agents.md"


@register_parser
class AgentsMdParser:
    """Parse coding-agent instruction files named ``AGENTS.md``."""

    name = "agents_md"

    def detect(self, path, content, scan_ctx=None):
        return _is_agents_md(path)

    def parse(self, path, content, scan_ctx=None):
        caps = []
        text = content or ""
        if _has_shell_permission(text):
            caps.append(make_capability(
                "shell", "Shell", self.name,
                f"{path}: shell command permission", confidence=0.7, source="config",
            ))
        if _FILESYSTEM_RE.search(text):
            caps.append(make_capability(
                "filesystem", "Filesystem", self.name,
                f"{path}: filesystem reference", confidence=0.7, source="config",
            ))
        if _HTTP_RE.search(text):
            caps.append(make_capability(
                "external_apis", "External APIs", self.name,
                f"{path}: HTTP/API reference", confidence=0.6, source="config",
            ))
        if _DATABASE_RE.search(text):
            caps.append(make_capability(
                "databases", "Databases", self.name,
                f"{path}: database reference", confidence=0.7, source="config",
            ))
        if _MCP_RE.search(text):
            caps.append(make_capability(
                "mcp_integration", "MCP", self.name,
                f"{path}: MCP reference", confidence=0.7, source="config",
            ))

        return {
            "framework": self.name,
            "agents": [],
            "tools": [],
            "workflows": [],
            "models": [],
            "capabilities": dedupe_capabilities(caps),
            "relationships": [],
            "discovery_method": "text",
            "parser_confidence": 0.75,
            "detection_evidence": [f"file:{path}"],
        }
