"""What a JavaScript or TypeScript tool can be seen to do, for review only.

From the code of a tool this module follows calls, at most
:data:`MAX_CALLS` deep and across the files of the scan, to a call that runs
a command or code, touches a file or uses the network. Each result carries the
path it was reached by, so a reader can check it.

A tool without a result is *not determined*. That is not "no access": the
work is often done by a function handed over when the program starts, by a
package, or by a method of an object whose class is not visible at the call.
A result is never the whole story either.

Three calls is a measured limit. At four, tools that only read a file appear
to use the network, because they write a usage log that is sent on.

Not followed: methods of objects (``service.run()``), packages, other packages
of the same repository, and calls inside template literals. Nothing is
executed.
"""

import bisect
import re
from collections import OrderedDict, deque

from safeai.analysis.script_tokens import (
    NAME,
    NUMBER,
    STRING,
    TEMPLATE,
    TokenStream,
    argument_starts,
    skip_type_arguments,
)

MAX_CALLS = 3
#: Functions visited for one tool, and calls looked at in one scan. Of 1,622
#: tools in 12 projects one reached the first: it runs a whole agent. The
#: second bounds what a hostile project can cost.
_MAX_VISITS = 400
_MAX_STEPS = 3_000_000
_FILES_KEPT = 400
#: A name defined more often than this in one file is not followed.
_MAX_SAME_NAME = 50

SHELL, CODE, NETWORK = "shell", "code", "network"
FILE_READ, FILE_WRITE, FILE_DELETE = "file_read", "file_write", "file_delete"

_PROCESS = frozenset({
    "exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"})
#: What runs a command in these packages. ``""`` is the package itself, and
#: ``$`` also stands for ``$.sync``.
_SHELL_PACKAGES = {
    "execa": frozenset({"", "$", "execa", "execaSync", "execaCommand", "execaCommandSync",
                        "execaNode", "command", "commandSync", "sync", "node"}),
    "zx": frozenset({"", "$"}),
    "shelljs": frozenset({"exec", "cmd"}),
    "node-pty": frozenset({"spawn"}),
    "cross-spawn": frozenset({"", "spawn", "sync"}),
    "bun": frozenset({"$", "spawn", "spawnSync"}),
}
_FILE_PACKAGES = frozenset({"fs", "fs/promises", "fs-extra", "graceful-fs"})
_DELETES = re.compile(r"(unlink|rm|rmdir|remove|emptyDir)(Sync)?$")
_WRITES = re.compile(
    r"(write|append|copy|cp|mkdir|mkdtemp|rename|createWrite|symlink|link|chmod|chown|truncate"
    r"|output|ensure|move|utimes)")
#: Calls in the file packages that read or change no content.
_NO_ACCESS = frozenset({"exists", "existsSync", "watch", "watchFile", "unwatchFile", "close",
                        "closeSync"})
_HTTP_PACKAGES = frozenset({"axios", "got", "undici", "node-fetch", "cross-fetch", "ky"})
_HTTP_REQUESTS = frozenset({
    "", "request", "get", "delete", "head", "options", "post", "put", "patch", "postForm",
    "putForm", "patchForm", "fetch", "stream", "pipeline"})
_VM_CALLS = frozenset({"runInNewContext", "runInThisContext", "runInContext", "compileFunction",
                       "Script"})
_GLOBALS = {
    "fetch": NETWORK, "globalThis.fetch": NETWORK, "window.fetch": NETWORK,
    "eval": CODE, "globalThis.eval": CODE,
    "Bun.$": SHELL, "Bun.spawn": SHELL, "Bun.spawnSync": SHELL, "Bun.write": FILE_WRITE,
}
#: Words that are followed by ``(`` and are not calls.
_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "function", "return", "typeof", "await", "async",
    "super", "import", "with", "constructor", "new", "in", "of", "void", "delete", "yield"})
#: Names that need something before them, so a line can go on with them.
_CONTINUES = frozenset({"in", "of", "instanceof", "as", "satisfies", "extends"})
#: Words that need something after them, so a line cannot end with them.
_WAITS = frozenset({
    "await", "async", "return", "typeof", "void", "delete", "new", "yield", "throw", "in", "of",
    "instanceof", "as", "satisfies", "extends", "else", "case"})


def _package_access(package, member):
    """What calling ``member`` of a package does; ``""`` is the package itself."""
    package = package.removeprefix("node:")
    if package == "child_process":
        return SHELL if member in _PROCESS else None
    if package in _SHELL_PACKAGES:
        return SHELL if member in _SHELL_PACKAGES[package] else None
    if package in _FILE_PACKAGES:
        if not member or member in _NO_ACCESS or member[0].isupper():
            return None
        if _DELETES.match(member):
            return FILE_DELETE
        return FILE_WRITE if _WRITES.match(member) else FILE_READ
    if package in _HTTP_PACKAGES:
        return NETWORK if member in _HTTP_REQUESTS else None
    if package in ("http", "https"):
        return NETWORK if member in ("request", "get") else None
    if package == "vm":
        return CODE if member in _VM_CALLS else None
    return None


class ScriptCode:
    """The functions, classes, imports and calls of one file.

    Built once from the tokens, which are not kept. A *range* is a pair of
    token positions; a call is ``(position, parts, is_new, line)``.
    """

    __slots__ = ("calls", "classes", "functions", "imports", "positions", "reexports",
                 "star_exports")

    def __init__(self, tokens):
        self.functions = {}
        self.classes = {}
        self.calls = []
        self.imports = {}
        self.reexports = {}
        self.star_exports = []
        tokens.renew()
        wrapped = []
        blocks = [(0, len(tokens))]
        for index in range(len(tokens)):
            while index > blocks[-1][1]:
                blocks.pop()
            if tokens.values[index] == "{" and index in tokens.close:
                blocks.append((index, tokens.close[index]))
            if tokens.kinds[index] != NAME or tokens.value(index - 1) in (".", "?."):
                continue
            value = tokens.values[index]
            if value == "function":
                self._function(tokens, index, blocks[-1])
            elif value == "class":
                self._class(tokens, index)
            elif value in ("const", "let", "var"):
                self._variable(tokens, index, wrapped, blocks[-1])
            elif value in ("import", "export"):
                self._module(tokens, index)
            self._call(tokens, index)
        self.positions = [call[0] for call in self.calls]
        for name, target in wrapped:
            found = self.imports.get(target[0])
            if found:
                self.imports[name] = (found[0], target[-1] if len(target) > 1 else found[1])

    def _define(self, name, scope, extent):
        if extent:
            known = self.functions.setdefault(name, [])
            if len(known) <= _MAX_SAME_NAME:
                known.append((scope, extent))

    def function(self, name, position):
        """Range of the function ``name`` means at ``position``: the innermost
        block that defines it wins. ``None`` as position is the file itself."""
        known = self.functions.get(name, ())
        if not known or len(known) > _MAX_SAME_NAME:
            return None
        if position is None:
            position = 0
        seen = [item for item in known if item[0][0] <= position <= item[0][1]]
        return max(seen, key=lambda item: item[0][0])[1] if seen else None

    def _function(self, tokens, index, scope):
        name = index + 2 if tokens.value(index + 1) == "*" else index + 1
        if tokens.kind(name) == NAME:
            self._define(tokens.value(name), scope, _body(tokens, name + 1))

    def _class(self, tokens, index):
        name, position = tokens.value(index + 1), index + 2
        if tokens.kind(index + 1) != NAME or name == "extends":
            return
        limit = min(len(tokens), index + 400)
        while position < limit and tokens.value(position) != "{" and tokens.spend():
            position = max(skip_type_arguments(tokens, position), position + 1)
        end = tokens.close.get(position)
        if end is None or tokens.value(position) != "{":
            return
        methods, member = {}, position + 1
        while member < end:
            if tokens.kinds[member] == NAME:
                opening = skip_type_arguments(tokens, member + 1)
                if tokens.value(opening) == "(":
                    body = _body(tokens, opening)
                    if body:
                        methods.setdefault(tokens.values[member], body)
                elif tokens.value(member + 1) == "=":
                    methods.setdefault(tokens.values[member], _expression(tokens, member + 2))
            member = tokens.after(member)
        self.classes.setdefault(name, ((position, end), methods))

    def _variable(self, tokens, index, wrapped, scope):
        if tokens.value(index + 1) == "{":
            self._destructured(tokens, index + 1)
            return
        name, position = tokens.value(index + 1), index + 2
        if tokens.value(position) == ":":
            limit = min(len(tokens), position + 60)
            while position < limit and tokens.value(position) not in ("=", ";") and tokens.spend():
                position = tokens.after(position)
        if tokens.value(position) != "=" or tokens.kind(index + 1) != NAME:
            return
        start = position + 1
        if tokens.value(start) == "await":
            start += 1
        value = tokens.value(start)
        if value in ("require", "import") and tokens.kind(start + 2) == STRING:
            self.imports[name] = (tokens.value(start + 2)[1:-1], "*")
        elif value == "promisify" or tokens.values[start:start + 3] == ["util", ".", "promisify"]:
            opening = start + 1 if value == "promisify" else start + 3
            wrapped.append((name, _chain(tokens, opening + 1)))
        elif value in ("async", "function", "(", "<") or tokens.value(start + 1) == "=>":
            self._define(name, scope, _expression(tokens, start))

    def _destructured(self, tokens, opening):
        end = tokens.close.get(opening, opening)
        call = end + 3 if tokens.value(end + 2) == "await" else end + 2
        if tokens.value(end + 1) != "=" or tokens.value(call) not in ("require", "import") or (
                tokens.kind(call + 2) != STRING):
            return
        for start in argument_starts(tokens, opening):
            renamed = tokens.value(start + 1) == ":"
            local = tokens.value(start + 2 if renamed else start)
            self.imports[local] = (tokens.value(call + 2)[1:-1], tokens.value(start))

    def _module(self, tokens, index):
        """``import a, { b as c } from "x"``, ``export { b } from "x"``."""
        position, local = index + 1, []
        exporting = tokens.value(index) == "export"
        if tokens.value(position) == "type":
            return
        if tokens.kind(position) == NAME and tokens.value(position + 1) in ("from", ",") and (
                not exporting):
            local.append((tokens.value(position), "default"))
            position += 2 if tokens.value(position + 1) == "," else 1
        if tokens.value(position) == "*":
            if tokens.value(position + 1) == "as":
                local.append((tokens.value(position + 2), "*"))
                position += 3
            elif exporting and tokens.kind(position + 2) == STRING:
                self.star_exports.append(tokens.value(position + 2)[1:-1])
                return
        elif tokens.value(position) == "{" and position in tokens.close:
            for start in argument_starts(tokens, position):
                original = tokens.value(start)
                renamed = tokens.value(start + 1) == "as"
                local.append((tokens.value(start + 2) if renamed else original, original))
            position = tokens.close[position] + 1
        source = None
        if tokens.value(position) == "from" and tokens.kind(position + 1) == STRING:
            source = tokens.value(position + 1)[1:-1]
        for name, original in local:
            if exporting and source is None and name == original:
                continue  # exported under its own name: found as what it is
            if exporting:
                self.reexports[name] = (source, original)
            elif source is not None:
                self.imports[name] = (source, original)

    def _call(self, tokens, index):
        value = tokens.values[index]
        if value in _KEYWORDS:
            return
        parts, position = [value], index + 1
        while tokens.value(position) in (".", "?.") and tokens.kind(position + 1) == NAME:
            parts.append(tokens.value(position + 1))
            position += 2
        if tokens.kind(position) == TEMPLATE:  # execa`ls`
            self.calls.append((index, tuple(parts), False, tokens.lines[index]))
            return
        opening = position
        if tokens.value(position) == "<":
            opening = skip_type_arguments(tokens, position)
        elif tokens.value(position) == "?.":
            opening = position + 1
        previous = tokens.value(index - 1)
        is_new = previous == "new"
        if tokens.value(opening) != "(" or previous == "function":
            return
        if len(parts) == 1 and not is_new:
            following = tokens.value(tokens.close.get(opening, opening) + 1)
            if following == "{" or (following == ":" and previous in (
                    "{", "}", ";", "async", "public", "private", "protected", "static", ",")):
                return  # a method or a signature with this name
        self.calls.append((index, tuple(parts), is_new, tokens.lines[index]))

    def calls_in(self, start, end):
        first = bisect.bisect_left(self.positions, start)
        return self.calls[first:bisect.bisect_left(self.positions, end)]


def _chain(tokens, index):
    parts = [tokens.value(index)]
    while tokens.value(index + 1) == "." and tokens.kind(index + 2) == NAME:
        index += 2
        parts.append(tokens.value(index))
    return parts


def _body(tokens, position):
    """Range of a function, parameters and block; ``None`` for a mere signature."""
    start = skip_type_arguments(tokens, position)
    if tokens.value(start) != "(":
        return None
    index, limit = tokens.after(start), min(len(tokens), start + 4000)
    typed = tokens.value(index) == ":"
    while index < limit and tokens.spend():
        value = tokens.value(index)
        if value == "{" and not (typed and tokens.value(index - 1) in (":", "|", "&", "<", ",")):
            return start, tokens.after(index)
        if value in (";", "}", ")") or index == tokens.after(start) and value not in (":", "{"):
            break
        index = tokens.after(index)
    return None


def _expression(tokens, start):
    """Range of a value: up to the ``,``, ``;`` or line end that ends it."""
    index = start
    while index < len(tokens) and tokens.value(index) not in (",", ";", ")", "}", "]"):
        if not tokens.spend() or index > start and _line_ends_statement(tokens, index):
            break
        if tokens.value(index) == "<":
            index = max(skip_type_arguments(tokens, index), index + 1)
            continue
        block = tokens.value(index) == "{" and tokens.value(index - 1) == "=>"
        index = tokens.after(index)
        if block:
            break
    return start, index


def _line_ends_statement(tokens, index):
    """Whether a statement without ``;`` ended on the line before ``index``.

    As in the language itself: a new line ends a statement when what follows
    could not continue it.
    """
    if tokens.lines[index] == tokens.lines[index - 1]:
        return False
    before, value = tokens.kinds[index - 1], tokens.values[index]
    ended = before in (STRING, TEMPLATE, NUMBER) or tokens.values[index - 1] in (")", "]", "}") or (
        before == NAME and tokens.values[index - 1] not in _WAITS)
    starts = tokens.kinds[index] in (NAME, STRING, NUMBER) or value == "@"
    return ended and starts and value not in _CONTINUES


def tool_ranges(tokens, starts):
    """Ranges of the functions of a tool, or ``(name, position)`` for a name.

    ``starts`` are positions of a function, a name or a class body.
    """
    found = []
    for start in starts:
        if tokens.kind(start) == NAME and tokens.value(start + 1) in (",", "}", ")"):
            found.append((tokens.value(start), start))
        elif tokens.value(start) == "{" and start in tokens.close:
            found.append((start, tokens.close[start]))
        else:
            found.append(_expression(tokens, start))
    return found


class ReachFinder:
    """Follows calls from tools through the files of one scan.

    ``read(path)`` returns a source text or ``None`` and ``resolve(importer,
    source)`` the scanned file an import names or ``None``, so nothing outside
    the scan is opened.
    """

    def __init__(self, read, resolve):
        self._read = read
        self._resolve = resolve
        self._files = OrderedDict()
        self._steps = _MAX_STEPS
        self._known = set()
        self._cut_short = False

    @property
    def exhausted(self):
        return self._cut_short or self._steps <= 0

    def add(self, path, tokens):
        self._files[path] = ScriptCode(tokens)
        self._trim()

    def _trim(self):
        while len(self._files) > _FILES_KEPT:
            self._files.popitem(last=False)

    def _code(self, path):
        if path not in self._files:
            source = self._read(path)
            tokens = TokenStream(source) if source is not None else None
            if path in self._known:
                self._steps -= len(tokens or ())
            self._known.add(path)
            self._files[path] = ScriptCode(tokens) if tokens is not None else None
            self._trim()
        else:
            self._files.move_to_end(path)
        return self._files.get(path)

    def _definition(self, path, name, member=None, position=None, seen=None):
        """``(path, range)`` of a function, class or method, or ``None``."""
        seen = set() if seen is None else seen
        if path is None or (path, name) in seen or len(seen) > 60:
            return None
        seen.add((path, name))
        self._steps -= 1
        code = self._code(path)
        if code is None:
            return None
        if member is None:
            extent = code.function(name, position)
            if extent:
                return path, extent
        if name in code.classes:
            whole, methods = code.classes[name]
            if member is None:
                return path, whole
            return (path, methods[member]) if member in methods else None
        for names in (code.reexports, code.imports):
            if name in names:
                source, original = names[name]
                target = path if source is None else self._resolve(path, source)
                if original == "*" and member:
                    original, member = member, None
                return self._definition(target, original, member, None, seen)
        for source in code.star_exports:
            found = self._definition(self._resolve(path, source), name, member, None, seen)
            if found:
                return found
        return None

    def _access(self, code, parts, is_new, position):
        root, last = parts[0], parts[-1]
        if root in code.classes or code.function(root, position):
            return None  # the file's own, also where an import has the name
        if root in code.imports:
            source, original = code.imports[root]
            if original == "$":
                member = original
            elif len(parts) > 1:
                member = last
            else:
                member = "" if original in ("*", "default") else original
            return _package_access(source, member)
        if is_new:
            return CODE if parts == ("Function",) else None
        return _GLOBALS.get(".".join(parts))

    def find(self, path, ranges):
        """Accesses of one tool, nearest first, each with the calls that lead to it."""
        found, seen, queue = {}, set(), deque()
        for item in ranges:
            if isinstance(item[0], str):
                item = self._definition(path, item[0], None, item[1])
                if item:
                    queue.append((*item, ()))
            else:
                queue.append((path, item, ()))
        while queue:
            where, extent, trail = queue.popleft()
            if (where, extent) in seen:
                continue
            if len(seen) >= _MAX_VISITS or self._steps <= 0:
                self._cut_short = True
                break
            seen.add((where, extent))
            code = self._code(where)
            if code is None:
                continue
            for position, parts, is_new, line in code.calls_in(*extent):
                self._steps -= 1
                if self._steps <= 0:
                    break
                access = self._access(code, parts, is_new, position)
                name = ".".join(parts)
                if access:
                    found.setdefault(access, {
                        "access": access, "file": where, "line": line, "path": [*trail, name]})
                elif len(trail) < MAX_CALLS and len(parts) <= 2:
                    target = self._definition(where, parts[0], *(parts[1:] or (None,)), position)
                    if target:
                        queue.append((*target, (*trail, name)))
        return sorted(found.values(), key=lambda item: (len(item["path"]), item["access"]))
