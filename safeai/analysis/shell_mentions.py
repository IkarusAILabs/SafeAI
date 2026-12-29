"""Places in Python source that name ``subprocess`` or ``pexpect`` and start nothing.

The capability fallback matches lines of text, so an import, a type
annotation, a comment and ``stdout=subprocess.DEVNULL`` looked the same as a
call. :func:`starts_no_process` finds the matches that are certainly only a
mention. Anything else, such as a string that holds a script or a call inside
an annotation, stays reported.
"""

import ast
import io
import tokenize

#: Members of ``subprocess``, ``asyncio.subprocess`` and ``pexpect`` that run nothing.
_PASSIVE_MEMBERS = frozenset({
    "PIPE", "STDOUT", "DEVNULL", "CalledProcessError", "TimeoutExpired", "SubprocessError",
    "CompletedProcess", "STARTUPINFO", "STARTF_USESHOWWINDOW", "STARTF_USESTDHANDLES", "SW_HIDE",
    "CREATE_NO_WINDOW", "CREATE_NEW_CONSOLE", "CREATE_NEW_PROCESS_GROUP", "DETACHED_PROCESS",
    "EOF", "TIMEOUT", "ExceptionPexpect",
})
_IMPORTS = (ast.Import, ast.ImportFrom)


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


def _is_process_module(node, names):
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
    matching = [] if pattern.search(f"from {getattr(node, 'module', None) or ''} import") else [
        alias for alias in node.names
        if pattern.search(f"import {alias.name} {alias.asname or ''}")]
    return {(alias.asname or alias.name).split(".")[0] for alias in matching or node.names}


def starts_no_process(content, pattern):
    """Lines where every match of ``pattern`` is only a mention.

    An import counts as a mention when each use of the matching name it binds
    is either a mention too or on a line that matches ``pattern`` itself. In
    ``import subprocess as sp``, a later ``sp.run()`` does not match, so the
    import line stays: it is the only sign of that call.

    Source that does not parse gives an empty set, so nothing is dropped.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return frozenset()
    nodes = list(ast.walk(tree))
    modules = {alias.asname or alias.name for node in nodes if isinstance(node, ast.Import)
               for alias in node.names if alias.name in ("subprocess", "pexpect")}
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
                and _is_process_module(node.value, modules)):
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
    hidden_uses = {node.id for node in nodes if isinstance(node, ast.Name)
                   and node.id in imported and node.lineno not in matching
                   and not is_mention((node.lineno, node.col_offset))}
    mentions += [_span(node) for node, bound in imports
                 if not bound & hidden_uses and "*" not in bound]

    return frozenset(
        number for number in matching
        if all(is_mention((number, len(lines[number - 1][:match.start()].encode("utf-8"))))
               for match in pattern.finditer(lines[number - 1])))
