"""Extract capability signals from Gemini CLI's GEMINI.md instructions."""

import re

from safeai.analysis.capabilities import make_capability
from safeai.frameworks import register_parser
from safeai.frameworks.gemini_cli.instructions import (
    is_gemini_instruction_file,
    shell_ignored_lines,
)

# Match permission language or a directive to run shell commands. A bare
# mention of the build command (or an instruction not to run it) is insufficient.
_SHELL_RE = re.compile(
    r"^[ \t]*(?:[-*+]\s+|\d+[.)]\s+)?"
    r"(?:(?:you\s+(?:may|can|are allowed to)|(?:the agent|gemini)\s+"
    r"(?:may|can|is allowed to))\s+)?(?:run|execute)\s+"
    r"(?:(?:any|arbitrary|all)\s+commands?\b|"
    r"(?:(?:any|arbitrary|all)\s+)?(?:shell|terminal)\s+commands?\b)",
    re.IGNORECASE | re.MULTILINE,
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
        ignored = shell_ignored_lines(lines)
        shell_text = "\n".join("" if number in ignored else line for number, line in enumerate(lines, 1))
        patterns = (
            (_SHELL_RE, shell_text, "shell", "Shell", 0.7),
            (_FILESYSTEM_RE, content, "filesystem", "Filesystem", 0.7),
            (_HTTP_RE, content, "external_apis", "External APIs", 0.6),
            (_DATABASE_RE, content, "databases", "Databases", 0.6),
        )
        return {
            "framework": self.name,
            "agents": [],
            "tools": [],
            "workflows": [],
            "models": [],
            "mcp_assets": [],
            "relationships": [],
            "capabilities": [
                make_capability(
                    name, category, self.name, f"GEMINI.md: {category} reference",
                    confidence=confidence, source="config",
                )
                for pattern, text, name, category, confidence in patterns
                if pattern.search(text)
            ],
            "discovery_method": "content",
            "parser_confidence": 0.75,
            "detection_evidence": ["GEMINI.md"],
        }
