"""Extract capability signals from Gemini CLI's GEMINI.md instructions."""

import re

from safeai.analysis.capabilities import make_capability
from safeai.frameworks import register_parser
from safeai.frameworks.agents_md.parser import _has_shell_permission
from safeai.frameworks.gemini_cli.instructions import (
    is_gemini_instruction_file,
    shell_ignored_lines,
)

_FILESYSTEM_RE = re.compile(r"\b(?:files?|filesystem)\b", re.IGNORECASE)
_HTTP_RE = re.compile(r"\b(?:https?|api|fetch|requests?)\b", re.IGNORECASE)
_DATABASE_RE = re.compile(r"\b(?:databases?|sql|postgres|mysql|mongodb)\b", re.IGNORECASE)


@register_parser
class GeminiCLIParser:
    """Recognize Gemini CLI instruction files and scan their Markdown text."""

    name = "gemini_cli"

    def detect(self, path: str, content: str, scan_ctx=None) -> bool:
        """Match the instruction basename using either path separator."""
        return is_gemini_instruction_file(path)

    def parse(self, path: str, content: str, scan_ctx=None) -> dict:
        """Return the standard framework result with text-derived capabilities."""
        lines = content.splitlines()
        ignored = shell_ignored_lines(lines, prohibitions=False)
        shell_text = "\n".join(line for number, line in enumerate(lines, 1) if number not in ignored)
        capabilities = []
        if _has_shell_permission(shell_text):
            capabilities.append(make_capability(
                "shell", "Shell", self.name, "GEMINI.md: Shell reference",
                confidence=0.7, source="config",
            ))
        patterns = (
            (_FILESYSTEM_RE, "filesystem", "Filesystem", 0.7),
            (_HTTP_RE, "external_apis", "External APIs", 0.6),
            (_DATABASE_RE, "databases", "Databases", 0.6),
        )
        capabilities.extend(
            make_capability(
                name, category, self.name, f"GEMINI.md: {category} reference",
                confidence=confidence, source="config",
            )
            for pattern, name, category, confidence in patterns
            if pattern.search(content)
        )
        return {
            "framework": self.name,
            "agents": [],
            "tools": [],
            "workflows": [],
            "models": [],
            "mcp_assets": [],
            "relationships": [],
            "capabilities": capabilities,
            "discovery_method": "content",
            "parser_confidence": 0.75,
            "detection_evidence": ["GEMINI.md"],
        }
