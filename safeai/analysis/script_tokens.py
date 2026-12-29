"""A small tokenizer for JavaScript and TypeScript, standard library only.

It splits source into names, literals and punctuation, drops comments and
matches brackets. That is enough to see calls, object literals and class
headers. It is not a parser: it builds no syntax tree, checks no grammar and
knows no types. JSX text is tokenised as if it were code, which can leave
brackets unmatched; :class:`TokenStream` counts those, so a caller can say
that a file was followed only in part.

Every step moves forward through the text, so the time is linear in its
length, whatever the content. Nothing is executed.
"""

import re

NAME = "name"
STRING = "string"
TEMPLATE = "template"
NUMBER = "number"
REGEX = "regex"
PUNCT = "punct"

_TOKEN = re.compile(
    r"(?P<space>\s+|//[^\n]*)"
    r"|(?P<name>[A-Za-z_$#\u0080-\uffff][\w$]*)"
    r"|(?P<number>\d[\w.]*)"
    r"|(?P<punct>=>|\?\.|\.\.\.|.)",
    re.DOTALL,
)
#: A ``/`` after one of these starts a regular expression, not a division.
_REGEX_AFTER = frozenset("(,=:[!&|?{};+-*%~^<>") | {
    "=>", "...", "return", "typeof", "case", "in", "of", "await", "yield", "else", "void",
    "throw", "delete",
}
#: Steps a reader may look ahead in one file, over all of its constructs. Real
#: files need a few thousand; without a limit a hostile one could cost minutes.
_LOOKAHEAD = 200_000
#: Longest type argument list or class header followed, in tokens.
MAX_HEADER = 2000
_CLOSES = {")": "(", "]": "[", "}": "{"}


class TokenStream:
    """Tokens of one file, with the partner of every matched bracket."""

    __slots__ = ("budget", "close", "kinds", "lines", "unmatched", "values")

    def __init__(self, source):
        self.kinds = []
        self.values = []
        self.lines = []
        self._tokenize(source)
        self.close, self.unmatched = self._match_brackets()
        self.budget = _LOOKAHEAD

    def __len__(self):
        return len(self.values)

    def value(self, index):
        """The text of a token, or ``""`` outside the file."""
        return self.values[index] if 0 <= index < len(self.values) else ""

    def kind(self, index):
        return self.kinds[index] if 0 <= index < len(self.kinds) else ""

    def after(self, index):
        """The next position at the same depth: past a whole bracket pair."""
        return self.close.get(index, index) + 1

    def spend(self):
        """Use one step of this file's allowance for looking ahead."""
        self.budget -= 1
        return self.budget > 0

    def renew(self):
        """Give another reader of the same tokens a full allowance."""
        self.budget = _LOOKAHEAD

    def _add(self, kind, value, line):
        self.kinds.append(kind)
        self.values.append(value)
        self.lines.append(line)

    def _tokenize(self, source):
        position, line, size = 0, 1, len(source)
        # Up to here a quote, or a slash that could open a regular
        # expression, is known to have no end on its line.
        no_end = {'"': 0, "'": 0, "/": 0}
        templates_end = True
        while position < size:
            char = source[position]
            end = None
            kind = PUNCT
            if source.startswith("/*", position):
                found = source.find("*/", position + 2)
                end = size if found < 0 else found + 2
                line += source.count("\n", position, end)
                position = end
                continue
            if char in "\"'" and position >= no_end[char]:
                end, stop = _quoted(source, position)
                kind = STRING
                if end is None:
                    no_end[char] = stop
            elif char == "`" and templates_end:
                end = _template(source, position)
                kind = TEMPLATE
                templates_end = end is not None
            elif (char == "/" and position >= no_end["/"]
                  and source[position + 1:position + 2] != "/"
                  and (not self.values or self.values[-1] in _REGEX_AFTER)):
                end, stop = _regex(source, position)
                kind = REGEX
                if end is None:
                    no_end["/"] = stop
            if end is None:
                match = _TOKEN.match(source, position)
                end, kind = match.end(), match.lastgroup
            if kind != "space":
                self._add(kind, source[position:end], line)
            line += source.count("\n", position, end)
            position = end

    def _match_brackets(self):
        close, waiting, unmatched = {}, [], 0
        open_count = {"(": 0, "[": 0, "{": 0}
        for index, (kind, value) in enumerate(zip(self.kinds, self.values)):
            if kind != PUNCT:
                continue
            if value in open_count:
                waiting.append(index)
                open_count[value] += 1
            elif value in _CLOSES:
                opener = _CLOSES[value]
                if not open_count[opener]:
                    unmatched += 1
                    continue
                while self.values[waiting[-1]] != opener:
                    open_count[self.values[waiting.pop()]] -= 1
                    unmatched += 1
                open_count[opener] -= 1
                close[waiting.pop()] = index
        return close, unmatched + len(waiting)


def _quoted(source, start):
    """``(end, None)`` of a quoted string, or ``(None, line end)``."""
    quote, position, size = source[start], start + 1, len(source)
    while position < size:
        char = source[position]
        if char == "\\":
            position += 2
        elif char == quote:
            return position + 1, None
        elif char == "\n":
            break
        else:
            position += 1
    return None, position


def _regex(source, start):
    """``(end, None)`` of a regular expression, or ``(None, line end)``."""
    position, size, in_class = start + 1, len(source), False
    while position < size:
        char = source[position]
        if char == "\\":
            position += 2
            continue
        if char == "\n":
            break
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            position += 1
            while position < size and source[position].isalpha():
                position += 1
            return position, None
        position += 1
    return None, position


def _template(source, start):
    """End of a template literal, with ``${...}`` nested to any depth, or ``None``."""
    # Each entry is one open template; its value counts the braces open in
    # the current ``${...}``, and is 0 while in the template's own text.
    depth, position, size = [0], start + 1, len(source)
    while position < size:
        char = source[position]
        if char == "\\":
            position += 2
            continue
        if depth[-1] == 0:
            if char == "`":
                depth.pop()
                if not depth:
                    return position + 1
            elif char == "$" and source.startswith("${", position):
                depth[-1] = 1
                position += 1
        elif char == "`":
            depth.append(0)
        elif char in "\"'":
            end, _ = _quoted(source, position)
            if end is not None:
                position = end
                continue
        elif char == "{":
            depth[-1] += 1
        elif char == "}":
            depth[-1] -= 1
        position += 1
    return None


def argument_starts(tokens, start):
    """Start of every argument of the call that opens at ``start``."""
    end = tokens.close.get(start)
    if end is None or end == start + 1:
        return []
    starts, index = [start + 1], start + 1
    while index < end:
        if tokens.value(index) == ",":
            starts.append(index + 1)
            index += 1
        else:
            index = tokens.after(index)
    return [index for index in starts if index < end]


def skip_type_arguments(tokens, index):
    """Position after ``<...>``, or ``index`` when there is none."""
    if tokens.value(index) != "<":
        return index
    depth, position = 0, index
    while position < min(len(tokens), index + MAX_HEADER) and tokens.spend():
        value = tokens.value(position)
        if value == "<":
            depth += 1
        elif value == ">":
            depth -= 1
            if depth == 0:
                return position + 1
        elif value == ";":
            break
        position = tokens.after(position)
    return index
