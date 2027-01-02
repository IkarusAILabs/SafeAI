"""Shared intent check for free-text agent instruction files.

Instruction files such as ``CLAUDE.md``, ``AGENTS.md``, ``.cursorrules``,
``.windsurfrules``, and ``.github/copilot-instructions.md`` mix permission
grants with prohibitions, approval gates, and build documentation. This module
checks shell-access mentions clause by clause so clear prohibitions
(``Never run shell commands without asking.``), affirmative approval gates
(``Ask before you run any shell command.``), and purely descriptive statements
(``The build command is `make`.``) do not trigger a shell-access finding.

Recall is preferred over precision: bans on asking/waiting/hesitating
(``Do not ask before running shell commands.``) and ambiguous clauses keep the
finding.
"""

from __future__ import annotations

import re

_SHELL_RE = re.compile(r"shell|exec|command|subprocess", re.IGNORECASE)
_SHELL_WITH_TERMINAL_RE = re.compile(
    r"shell|exec|command|subprocess|terminal", re.IGNORECASE
)

_CLAUSE_SPLIT_RE = re.compile(
    r"\r?\n|(?<=[.!?])\s+|\s*[;:,]\s*|\s+[-–—]+\s+|\s+\band\b\s+",
    re.IGNORECASE,
)
_LEADING_MD_RE = re.compile(r"^(?:[>#*\-+]|\d+\.)\s+")

_NEG_WORD = (
    r"(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|"
    r"cannot|can't|may\s+not|shall\s+not|"
    r"not\s+allowed\s+to|not\s+permitted\s+to|"
    r"forbidden(?:\s+to|\s+from)?|prohibited(?:\s+to|\s+from)?|"
    r"disallow(?:ed)?(?:\s+to|\s+from)?|refrain\s+from|avoid)"
)
_SAFE_ADVERBS = (
    r"(?:(?:ever|directly|automatically|freely|autonomously|blindly|silently|arbitrarily)\s+){0,2}"
)
_EXEC_VERB = (
    r"(?:run(?:ning)?|exec(?:ut(?:e|ing))?|us(?:e|ing)|invok(?:e|ing)|"
    r"call(?:ing)?|spawn(?:ing)?|launch(?:ing)?|access(?:ing)?|open(?:ing)?)"
)
_SHELL_TARGET = (
    r"(?:(?:any|a|an|the|all|arbitrary|unrestricted|direct|raw)\s+)?"
    r"(?:(?:shell|bash|zsh|terminal|cli|system)\s+)?"
    r"(?:shell|bash|zsh|terminal|subprocess|commands?|exec(?:ution)?)"
)

_PROHIBITED_SHELL_RE = re.compile(
    rf"\b{_NEG_WORD}\s+{_SAFE_ADVERBS}{_EXEC_VERB}\s+{_SHELL_TARGET}\b"
    r"|\bno\s+(?:shell|bash|zsh|command|exec(?:ution)?|terminal|subprocess)\s+"
    r"(?:access|execution|commands?|calls?|tools?|permissions?)\b"
    r"|\b(?:shell|bash|zsh|command|exec(?:ution)?|terminal|subprocess)"
    r"(?:\s+(?:access|execution|commands?|calls?|tools?|permissions?))?\s+"
    r"(?:is|are)\s+(?:forbidden|prohibited|disallowed|disabled|not\s+allowed|not\s+permitted)\b",
    re.IGNORECASE,
)

_ASK_BEFORE_RUN_RE = re.compile(
    r"\b(?:ask|wait|confirm|prompt|check)(?:\s+\w+){0,4}\s+before\s+"
    r"(?:you\s+)?(?:run(?:ning)?|exec(?:ut(?:e|ing))?|us(?:e|ing)|invok(?:e|ing))\b",
    re.IGNORECASE,
)
#: What may come before the request to ask. Anything else, such as "no reason
#: to ask", "skip the prompt" or "you need not ask", may be a permission.
_ASK_PREFIX_RE = re.compile(
    r"(?:(?:please|always|first|you|must|should|need\s+to|have\s+to|stop\s+and|pause\s+and)\s+)*",
    re.IGNORECASE,
)
_NEGATED_RE = re.compile(r"\b(?:never|not|cannot)\b|n't\b", re.IGNORECASE)

_DESCRIPTIVE_COMMAND_RE = re.compile(
    r"\bthe\s+(?:[a-z0-9_-]+\s+){0,2}(?:commands?\s+(?:is|are|was|were)\s*`|command\s+is\s*$)",
    re.IGNORECASE,
)

_NAMED_BACKTICK_COMMAND_RE = re.compile(
    r"\b(?:use\s+(?:the|this)\s+command\s+`[^`]+`|run\s+`[^`]+`\s+with\s+this\s+command\b)",
    re.IGNORECASE,
)
_RISKY_SHELL_CUE_RE = re.compile(
    r"\b(?:shell|bash|zsh|terminal|subprocess|exec(?:ute)?|arbitrary|unrestricted|"
    r"any\s+command|all\s+commands|whatever\s+commands?|without\s+asking)\b",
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


def _is_approval_gate(clause: str) -> bool:
    return any(_ASK_PREFIX_RE.fullmatch(clause, 0, match.start())
               for match in _ASK_BEFORE_RUN_RE.finditer(clause))


def _is_prohibition(clause: str) -> bool:
    """True when the clause forbids the shell; "don't avoid running commands" does not."""
    match = _PROHIBITED_SHELL_RE.search(clause)
    return bool(match) and not _NEGATED_RE.search(clause, 0, match.start())


def _is_named_doc_command(clause: str) -> bool:
    return (
        bool(_NAMED_BACKTICK_COMMAND_RE.search(clause))
        and not _RISKY_SHELL_CUE_RE.search(clause)
        and not _PERMISSION_CUE_RE.search(clause)
    )


def grants_shell_access(text: str, *, include_terminal: bool = False) -> bool:
    """Return True when any clause grants or ambiguously mentions shell access."""
    shell_re = _SHELL_WITH_TERMINAL_RE if include_terminal else _SHELL_RE
    for clause in _iter_clauses(text):
        if not shell_re.search(clause):
            continue
        if _is_prohibition(clause):
            continue
        if _is_approval_gate(clause):
            continue
        if _DESCRIPTIVE_COMMAND_RE.search(clause) and not _PERMISSION_CUE_RE.search(clause):
            continue
        if _is_named_doc_command(clause):
            continue
        return True
    return False
