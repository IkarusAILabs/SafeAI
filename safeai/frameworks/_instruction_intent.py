"""Shared intent check for free-text agent instruction files.

Instruction files such as ``CLAUDE.md``, ``.cursorrules``, ``.windsurfrules``,
and ``.github/copilot-instructions.md`` mix permission grants with prohibitions
and build documentation. This module checks shell-access mentions sentence by
sentence so clear prohibitions (``Never run shell commands without asking.``)
and purely descriptive statements (``The build command is `make`.``) do not
trigger a shell-access finding.

Recall is preferred over precision: whenever a sentence is ambiguous, the
finding is kept.
"""

from __future__ import annotations

import re

_SHELL_RE = re.compile(r"shell|exec|command|subprocess", re.IGNORECASE)
_SHELL_WITH_TERMINAL_RE = re.compile(
    r"shell|exec|command|subprocess|terminal", re.IGNORECASE
)

_CLAUSE_SPLIT_RE = re.compile(
    r"\r?\n|(?<=[.!?])\s+|\s*;\s*|\s*,\s+(?=(?:but|however|although|though)\b)",
    re.IGNORECASE,
)
_LEADING_MD_RE = re.compile(r"^(?:[>#*\-+]|\d+\.)\s+")

_NEGATION_RE = re.compile(
    r"\b(?:"
    r"never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|"
    r"cannot|can't|may\s+not|shall\s+not|"
    r"not\s+allowed\s+to|not\s+permitted\s+to|"
    r"forbidden(?:\s+to|\s+from)?|prohibited(?:\s+to|\s+from)?|"
    r"disallow(?:ed)?|refrain\s+from|avoid"
    r")\b"
    r"|\bno\s+(?:shell|command|exec|terminal|subprocess)\s+(?:access|execution|commands?|calls?|tools?)\b"
    r"|\bwithout\s+(?:running|executing|using|invoking)\s+(?:any\s+|a\s+|the\s+)?(?:shell|bash|commands?|exec|terminal|subprocess)\b",
    re.IGNORECASE,
)

_DESCRIPTIVE_COMMAND_RE = re.compile(
    r"\bthe\s+(?:[a-z0-9_-]+\s+){0,2}commands?\s+(?:is|are|was|were)\b",
    re.IGNORECASE,
)

_PERMISSION_CUE_RE = re.compile(
    r"\b(?:you\s+(?:may|can|should|must)|allow(?:ed)?|permit(?:ted)?|authorized|feel\s+free|go\s+ahead)\b",
    re.IGNORECASE,
)


def _iter_clauses(text: str):
    for raw in _CLAUSE_SPLIT_RE.split(text):
        clause = _LEADING_MD_RE.sub("", raw.strip())
        if clause:
            yield clause


def grants_shell_access(text: str, *, include_terminal: bool = False) -> bool:
    """Return True when any clause grants or ambiguously mentions shell access."""
    shell_re = _SHELL_WITH_TERMINAL_RE if include_terminal else _SHELL_RE
    for clause in _iter_clauses(text):
        if not shell_re.search(clause):
            continue
        if _NEGATION_RE.search(clause):
            continue
        if _DESCRIPTIVE_COMMAND_RE.search(clause) and not _PERMISSION_CUE_RE.search(clause):
            continue
        return True
    return False
