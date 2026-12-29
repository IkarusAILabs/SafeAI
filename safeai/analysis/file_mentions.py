"""Places in Python source that match the file pattern and use no file.

The capability fallback matches lines of text, so a comment, a type annotation
and an import used only to build path names looked the same as ``open(...)``.
:func:`uses_no_file` finds the matches that are certainly only a mention.
Text inside a string stays reported, because it may be a script.
"""

import ast

from safeai.analysis.shell_mentions import _comments, _inside, _span

_IMPORTS = (ast.Import, ast.ImportFrom)
#: Path methods that read or change something and are rarely anything else.
_PATH_ACCESS = frozenset({
    "read_text", "write_text", "read_bytes", "write_bytes", "unlink", "mkdir", "rmdir", "touch",
    "iterdir", "glob", "rglob", "symlink_to", "hardlink_to", "chmod", "open",
})
_OS_ACCESS = frozenset({
    "remove", "unlink", "rename", "replace", "renames", "mkdir", "makedirs", "rmdir", "removedirs",
    "listdir", "scandir", "walk", "write", "read", "open", "fdopen", "link", "symlink", "chmod",
    "truncate",
})
#: Weaker signs. They only keep an import line that would otherwise be dropped.
_SIGNS = frozenset({
    "exists", "is_file", "is_dir", "stat", "lstat", "rename", "isfile", "isdir", "getsize",
    "getmtime", "NamedTemporaryFile", "TemporaryDirectory", "TemporaryFile", "mkdtemp", "mkstemp",
    "FileHandler", "RotatingFileHandler", "FileResponse", "StaticFiles", "load_dotenv",
    "spec_from_file_location", "extractall", "open_file",
})


def _imported_names(nodes):
    """What each imported name stands for: ``rm`` in ``from os import remove as rm``."""
    names = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            names.update({alias.asname: alias.name for alias in node.names if alias.asname})
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.update({alias.asname or alias.name: f"{node.module}.{alias.name}"
                          for alias in node.names})
    return names


def _dotted(node, imported):
    """``["os", "remove"]`` for a name or attribute; ``?`` stands for any other start."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.extend(reversed(imported.get(node.id, node.id).split("."))
                 if isinstance(node, ast.Name) else ["?"])
    return parts[::-1]


def _is_access(name):
    if name[0] == "webbrowser":
        return False
    if name == ["open"] or name[0] == "shutil" and len(name) > 1:
        return True
    if name[0] == "os" and len(name) == 2:
        return name[1] in _OS_ACCESS
    return len(name) > 1 and name[-1] in _PATH_ACCESS


def _is_sign(name):
    return (_is_access(name) or len(name) > 1 and name[-1] in _SIGNS
            or name[-1] == "connect" and "sqlite" in name[0])


def uses_no_file(content, pattern):
    """Lines where every match of ``pattern`` is only a mention.

    When that leaves no line of the file, but the file uses files in a way the
    pattern cannot see, such as ``path.read_text()``, the first ``pathlib``
    import stays: it is the only sign of that access.

    Source that does not parse gives an empty set, so nothing is dropped.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return frozenset()
    # ``ast`` numbers lines by \\n only; ``splitlines`` also splits on form feeds.
    lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) != len(content.splitlines()) + (content[-1:] in ("\n", "\r")):
        return frozenset()
    matching = [number for number, line in enumerate(lines, 1) if pattern.search(line)]

    nodes = list(ast.walk(tree))
    imported = _imported_names(nodes)
    imports, strings, access_lines = [], [], set()
    mentions = _comments(content)
    for node in nodes:
        if isinstance(node, _IMPORTS):
            imports.append(_span(node))
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            mentions.append(_span(node))  # a docstring
        elif isinstance(node, ast.JoinedStr) or (
                isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))):
            strings.append(_span(node))
        elif isinstance(node, ast.Call) and _is_access(_dotted(node.func, imported)):
            access_lines.update((node.lineno, node.func.end_lineno))

    def is_mention(number, line, match):
        position = (number, len(line[:match.start()].encode("utf-8")))
        if _inside(position, mentions):
            return True
        if _inside(position, strings):
            return False
        text = match.group().lower()
        if text == "pathlib":
            return number not in access_lines
        before = line[:match.start()].rstrip()
        return text.endswith("open(") and (
            before.endswith("webbrowser.") or before.split()[-1:] == ["def"])

    dropped = {number for number in matching
               if all(is_mention(number, lines[number - 1], match)
                      for match in pattern.finditer(lines[number - 1]))}
    if dropped and len(dropped) == len(matching) and any(
            _is_sign(_dotted(node, imported)) for node in nodes
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)):
        first = next((number for number in matching if _imports_pathlib(
            number, lines[number - 1], pattern, imports)), None)
        dropped.discard(first)
    return frozenset(dropped)


def _imports_pathlib(number, line, pattern, imports):
    return any(match.group().lower() == "pathlib"
               and _inside((number, len(line[:match.start()].encode("utf-8"))), imports)
               for match in pattern.finditer(line))
