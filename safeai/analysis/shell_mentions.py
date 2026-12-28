"""Places in Python source that name ``subprocess`` or ``pathlib`` and do nothing.

The capability fallback matches lines of text, so an import, a type
annotation, a comment and ``stdout=subprocess.DEVNULL`` looked the same as a
call. :func:`starts_no_process` and :func:`touches_no_file` find the matches
that are certainly only a mention. Anything else, such as a string that holds a
script or a call inside an annotation, stays reported.
"""

import ast
import io
import tokenize

#: Members of ``subprocess`` and ``asyncio.subprocess`` that run nothing.
_PASSIVE_MEMBERS = frozenset({
    "PIPE", "STDOUT", "DEVNULL", "CalledProcessError", "TimeoutExpired", "SubprocessError",
    "CompletedProcess", "STARTUPINFO", "STARTF_USESHOWWINDOW", "STARTF_USESTDHANDLES", "SW_HIDE",
    "CREATE_NO_WINDOW", "CREATE_NEW_CONSOLE", "CREATE_NEW_PROCESS_GROUP", "DETACHED_PROCESS",
})
_IMPORTS = (ast.Import, ast.ImportFrom)
#: Members of a path, ``os`` or ``shutil`` that reach the file system. The text
#: pattern sees none of them. ``group`` is left out: it is mostly a regex match.
_FILE_MEMBERS = frozenset({
    "absolute", "chmod", "chown", "copy2", "copy_into", "copyfile", "copyfileobj", "copytree",
    "exists", "expanduser", "glob", "hardlink_to", "is_block_device", "is_char_device", "is_dir",
    "is_fifo", "is_file", "is_junction", "is_mount", "is_socket", "is_symlink", "iterdir",
    "lchmod", "link_to", "listdir", "lstat", "makedirs", "mkdir", "move_into", "read_bytes",
    "read_text", "readlink", "removedirs", "rename", "resolve", "rglob", "rmdir", "rmtree",
    "samefile", "scandir", "stat", "symlink_to", "touch", "unlink", "walk", "write_bytes",
    "write_text",
})
#: The same for a path, but also common on strings, lists and dictionaries,
#: where they take no argument (``copy``) or two (``replace``).
_FILE_MEMBERS_WITH_ONE_ARGUMENT = frozenset({"copy", "move", "replace"})


def _span(node):
    return (node.lineno, node.col_offset), (node.end_lineno, node.end_col_offset)


def _inside(position, spans):
    return any(start <= position < end for start, end in spans)


def _comments(content):
    """Spans of comments, in the UTF-8 byte columns that ``ast`` uses."""
    spans = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(content).readline):
            if token.type == tokenize.COMMENT:
                row, column = token.start
                start = len(token.line[:column].encode("utf-8"))
                spans.append(((row, start), (row, start + len(token.string.encode("utf-8")))))
    except (tokenize.TokenError, SyntaxError):
        return []
    return spans


def _is_subprocess_module(node, names):
    if isinstance(node, ast.Name):
        return node.id in names
    return (isinstance(node, ast.Attribute) and node.attr == "subprocess"
            and isinstance(node.value, ast.Name) and node.value.id == "asyncio")


def _names_to_follow(node, pattern):
    """Names bound by an import that can stand for what ``pattern`` matches.

    In ``import logging, subprocess`` that is only ``subprocess``. When the
    module itself matches, as in ``from subprocess import run``, or no single
    name does, it is every name.
    """
    matching = [] if pattern.search(getattr(node, "module", None) or "") else [
        alias for alias in node.names if pattern.search(f"{alias.name} {alias.asname or ''}")]
    return {(alias.asname or alias.name).split(".")[0] for alias in matching or node.names}


def _reaches_files(node):
    """Whether ``node`` can be file access that the text pattern does not see."""
    if isinstance(node, ast.Attribute):
        return (node.attr in _FILE_MEMBERS
                or (isinstance(node.value, ast.Name) and node.value.id == "shutil"))
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in _FILE_MEMBERS_WITH_ONE_ARGUMENT
            and len(node.args) + len(node.keywords) == 1)


def starts_no_process(content, pattern):
    """Lines where every match of ``pattern`` only mentions ``subprocess``."""
    return _mention_lines(content, pattern)


def touches_no_file(content, pattern):
    """Lines where every match of ``pattern`` only mentions file access.

    ``def clean(p: Path): p.unlink()`` names ``Path`` in an annotation only, and
    ``p.unlink()`` does not match ``pattern``. So the import stays reported when
    the file has any call that can be file access through a path.
    """
    return _mention_lines(content, pattern, unseen_use=_reaches_files)


def _mention_lines(content, pattern, unseen_use=None):
    """Lines where every match of ``pattern`` is only a mention.

    An import counts as a mention when each use of the matching name it binds
    is either a mention too or on a line that matches ``pattern`` itself. In
    ``import subprocess as sp``, a later ``sp.run()`` does not match, so the
    import line stays: it is the only sign of that call. Every import also stays
    when ``unseen_use`` is true for a node on a line that is not reported.

    Source that does not parse gives an empty set, so nothing is dropped.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return frozenset()
    nodes = list(ast.walk(tree))
    modules = {alias.asname or alias.name for node in nodes if isinstance(node, ast.Import)
               for alias in node.names if alias.name == "subprocess"}
    modules |= {alias.asname or alias.name for node in nodes if isinstance(node, ast.ImportFrom)
                and node.module == "asyncio" for alias in node.names if alias.name == "subprocess"}

    mentions = _comments(content)
    annotations, annotation_calls = [], []
    for node in nodes:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            mentions.append(_span(node))  # a docstring
        annotation = getattr(node, "annotation", None) or getattr(node, "returns", None)
        if isinstance(annotation, ast.expr):
            annotations.append(_span(annotation))
            # Python evaluates annotations, so ``x: subprocess.run([...])``
            # starts a process when the file loads.
            annotation_calls += [_span(sub) for sub in ast.walk(annotation)
                                 if isinstance(sub, ast.Call)]
        if (isinstance(node, ast.Attribute) and node.attr in _PASSIVE_MEMBERS
                and _is_subprocess_module(node.value, modules)):
            mentions.append(_span(node))

    def is_mention(position):
        return _inside(position, mentions) or (
            _inside(position, annotations) and not _inside(position, annotation_calls))

    # ``ast`` numbers lines by \\n only; ``splitlines`` also splits on form feeds.
    lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) != len(content.splitlines()) + (content[-1:] in ("\n", "\r")):
        return frozenset()
    matching = {number for number, line in enumerate(lines, 1) if pattern.search(line)}
    imports = [(node, _names_to_follow(node, pattern))
               for node in nodes if isinstance(node, _IMPORTS)
               and matching.intersection(range(node.lineno, node.end_lineno + 1))]
    imported = set().union(*(bound for _, bound in imports))
    import_spans = [_span(node) for node, _ in imports]

    def has_match(number, ignored):
        """Whether a match on this line is not ``ignored``."""
        line = lines[number - 1]
        return any(not ignored((number, len(line[:match.start()].encode("utf-8"))))
                   for match in pattern.finditer(line))

    shown = matching
    if unseen_use is not None:
        # A line that matches in its comment only is not reported, so a use on it is unseen.
        shown = {number for number in matching if has_match(
            number, lambda position: is_mention(position) or _inside(position, import_spans))}
    hidden_uses = {node.id for node in nodes if isinstance(node, ast.Name)
                   and node.id in imported and node.lineno not in shown
                   and not is_mention((node.lineno, node.col_offset))}
    # ``end_lineno``: in a chained call it is the line of the member itself.
    if unseen_use is None or not any(
            unseen_use(node) and node.end_lineno not in shown for node in nodes):
        mentions += [_span(node) for node, bound in imports
                     if not bound & hidden_uses and "*" not in bound]

    return frozenset(number for number in matching if not has_match(number, is_mention))
