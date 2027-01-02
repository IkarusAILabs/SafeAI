"""AGENTS.md coding-agent instructions adapter.

Detects ``AGENTS.md`` files at the repository root or in any subfolder and
scans their free-text instructions for the same capability references checked
by the ``.cursorrules`` and ``CLAUDE.md`` adapters.
"""

import os
import re

from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.frameworks import register_parser

_SHELL_PERMISSION_RE = re.compile(
    r"(?:"
    r"\b(?:allow(?:ed)?|permit(?:ted)?|authori[sz]ed|can|may|auto[- ]approv(?:e|ed)|always\s+allow)"
    r"(?:\s+\w+){0,3}\s+(?:to\s+)?(?:run|exec(?:ute)?|invoke|use)"
    r"\s+(?:any\s+|arbitrary\s+|all\s+|unrestricted\s+)?"
    r"(?:(?:shell|bash|zsh|terminal|cli|system)\s+)?commands?\b"
    r"|\b(?:run|exec(?:ute)?|invoke)\s+(?:any|arbitrary|all|unrestricted)\s+"
    r"(?:(?:shell|bash|zsh|terminal|cli|system)\s+)?commands?\b"
    r"|\b(?:run|exec(?:ute)?|invoke)\s+(?:shell|bash|zsh|terminal|cli|system)\s+commands?"
    r"\s+(?:without\s+(?:asking|approval|confirmation|prompting)|freely|directly|autonomously)\b"
    r"|\b(?:unrestricted|full|direct|autonomous)\s+(?:shell|bash|terminal|command)\s+"
    r"(?:access|execution|permissions?)\b"
    r"|\b(?:always\s+allow|auto[- ]approve)\s+(?:shell|bash|terminal|command)"
    r"(?:\s+(?:access|execution|commands?))?\b"
    r"|\b(?:allow(?:ed)?|enable(?:d)?|grant(?:ed)?)\s+(?:unrestricted\s+|full\s+)?"
    r"(?:shell|command)\s+(?:access|execution)\b"
    r"|\b(?:feel\s+free\s+to|always|(?:do\s+not|don't|never)\s+hesitate\s+to)\s+"
    r"(?:run|exec(?:ute)?|invoke|use)\s+(?:any\s+|all\s+)?"
    r"(?:(?:shell|bash|zsh|terminal|cli|system)\s+)?commands?\b"
    r"|\b(?:allowed\s+to|can|may)\s+use\s+(?:the\s+|a\s+)?(?:shell|bash|zsh|terminal)\b"
    r"|\b(?:run|exec(?:ute)?)\s+whatever\s+(?:\w+\s+)?commands?\b"
    # A ban on asking first is a permission, not a prohibition.
    r"|\b(?:do\s+not|don't|never|no\s+need\s+to)\s+(?:stop\s+to\s+)?(?:ask|wait|prompt|confirm)\b"
    r"[^.;!?\n]*\b(?:before|when|to)\s+(?:you\s+)?(?:run|exec(?:ut(?:e|ing))?|running|invok(?:e|ing))\s+"
    r"(?:any\s+|a\s+)?(?:(?:shell|bash|zsh|terminal|cli|system)\s+)?commands?\b"
    r")",
    re.IGNORECASE,
)
_NEGATION_PREFIX_RE = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|cannot|can't|not\s+allowed\s+to|"
    r"prohibited\s+from|forbidden\s+to|ask(?:\s+\w+){0,3}\s+before)\b|\bnot\s*$",
    re.IGNORECASE,
)


def _has_shell_permission(text: str) -> bool:
    """Return True only when *text* grants permission to run shell commands."""
    for line in text.splitlines():
        for m in _SHELL_PERMISSION_RE.finditer(line):
            prefix = line[:m.start()]
            # Split at sentence boundaries so an earlier prohibition doesn't mask a later grant.
            clause = re.split(r"[.;!?]", prefix)[-1]
            # The permission match can begin at "allowed" in "not allowed to".
            if _NEGATION_PREFIX_RE.search(clause):
                continue
            return True
    return False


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
