"""Identify Gemini CLI instructions and clearly non-operative shell examples."""

import re

_LIST_MARKER = r"(?:[-*+]\s+|\d+[.)]\s+)?"
_PROHIBITION_RE = re.compile(
    rf"^\s*{_LIST_MARKER}(?:never|do not|don't|(?:you|the agent|gemini) (?:must|may|should) not)"
    r"\s+(?:use|call|invoke|run|execute)\b",
    re.IGNORECASE,
)
_EXAMPLE_LABEL_RE = re.compile(
    r"(?:forbidden (?:instruction |command )?example|illustrative (?:instruction |command )?example|"
    r"example of what not to do|for illustration only|(?:never|do not|don't) (?:run|execute) the following):",
    re.IGNORECASE,
)
_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def is_gemini_instruction_file(path: str) -> bool:
    """Match the instruction basename using either path separator."""
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower() == "gemini.md"


def shell_ignored_lines(lines: list[str], prohibitions: bool = True) -> set[int]:
    """Return one-based line numbers for prohibitions and explicitly labeled examples.

    Without *prohibitions*, only the examples: a line can forbid one thing and
    then allow shell commands, so the permission check has to read it.
    """
    ignored = set()
    previous_text = ""
    fence_marker = ""
    example = False
    for number, line in enumerate(lines, 1):
        fence = _FENCE_RE.match(line)
        if fence_marker:
            if example:
                ignored.add(number)
            if fence and fence[1].startswith(fence_marker) and not fence[2].strip():
                fence_marker = ""
                previous_text = ""
            continue

        if fence and (fence[1][0] == "~" or "`" not in fence[2]):
            fence_marker = fence[1]
            example = bool(_EXAMPLE_LABEL_RE.fullmatch(previous_text))
            if example:
                ignored.add(number)
        elif line.strip():
            previous_text = line.strip().strip("*")
            if prohibitions and _PROHIBITION_RE.match(line):
                ignored.add(number)
    return ignored
