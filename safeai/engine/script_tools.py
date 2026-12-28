"""Agent tools defined in JavaScript and TypeScript source, for review only.

SafeAI's rules read Python. An agent written in TypeScript used to get a
report without any tool. This module lists where such an agent defines its
tools: name, file and line. It does not say what a tool can do, creates no
finding, and changes no score, gate, status or exit code. The files stay
counted as unread source (:mod:`safeai.engine.unread_source`), because the
rules still do not read them.

Forms recognised:

- a call to a tool factory (:data:`_FACTORIES`) with an object that describes
  the tool: ``tool({description, inputSchema, execute})``,
  ``tool(fn, {name, schema})``, ``new DynamicStructuredTool({...})``;
- a registration on an MCP server: ``server.registerTool("name", {...}, fn)``,
  ``server.tool("name", fn)``;
- a class that extends a class whose name ends in ``Tool``;
- an object literal with a name, a description, an input schema and a
  function to run, in a file that mentions tools;
- plain data that a model API takes as a tool: ``{type: "function", ...}``
  (OpenAI), ``functionDeclarations: [{...}]`` (Google) and
  ``{name, input_schema}`` (Anthropic). Code that converts tools from one
  API to another writes the same objects with a copied name
  (``name: tool.name``). They define nothing, so the name has to be a string
  or refer to a constant.

Not recognised: low-level ``tools/list`` handlers, and helpers with names of
their own. Test code is left out. Nothing is executed.
"""

import bisect
import os
import posixpath
import re

from safeai.analysis.script_tokens import NAME, STRING, TEMPLATE, TokenStream

SCRIPT_EXTENSIONS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
MAX_SCRIPT_BYTES = 2 * 1024 * 1024

_FACTORIES = frozenset({
    "tool", "createTool", "dynamicTool", "defineTool",
    "DynamicTool", "DynamicStructuredTool", "StructuredTool", "FunctionTool",
})
_SCHEMA_KEYS = frozenset({"inputSchema", "parameters", "schema", "input_schema", "input"})
_DATA_SCHEMA_KEYS = frozenset({
    "parameters", "input_schema", "inputSchema", "parametersJsonSchema"})
_RUN_KEYS = frozenset({"execute", "handler", "run", "invoke", "func", "call", "_call"})
_TOOL_BASE = re.compile(r"(^|[a-z])Tool$")

#: Files worth tokenising: the word, and one of the forms above.
_CANDIDATE = re.compile(
    r"[tT]ool\s*[<(]|\bextends\s[^{]{0,300}Tool\b"
    r"|\b(?:inputSchema|parameters|schema|input_schema|input|functionDeclarations)\b"
    r"|[\"']function[\"']")
_TEST_CODE = re.compile(
    r"(^|/)(tests?|__tests__|e2e|integration-tests|__mocks__|mocks?|__fixtures__|fixtures?|test-utils)/"
    r"|\.(test|vitest|spec|test-d|stories)\.[a-z]+$", re.IGNORECASE)

#: Longest type argument list or class header followed, in tokens.
_MAX_HEADER = 2000
#: Files and names visited to resolve one constant.
_MAX_LOOKUPS = 60


def is_test_code(relative_path):
    return _TEST_CODE.search(relative_path) is not None


class _Object:
    """The top-level properties of one object literal."""

    __slots__ = ("shorthand_only", "spread", "values")

    def __init__(self, tokens, start):
        self.values = {}
        self.spread = False
        self.shorthand_only = True
        end = tokens.close.get(start, start)
        index, at_key = start + 1, True
        while index < end:
            if at_key:
                index = self._property(tokens, index)
                at_key = False
                if index >= end:
                    break
            if tokens.value(index) == ",":
                at_key = True
                index += 1
            else:
                index = tokens.after(index)

    def _property(self, tokens, index):
        while tokens.value(index) in ("async", "get", "*") and tokens.value(index + 1) not in (
                ":", ",", "(", "}"):
            index += 1
        if tokens.value(index) == "...":
            self.spread = True
            return index + 1
        following = tokens.value(index + 1)
        if tokens.kind(index) in (NAME, STRING) and following in (":", "(", "<", ",", "}"):
            key = tokens.value(index).strip("\"'")
            self.values[key] = index + 2 if following == ":" else index
            if following in (":", "(", "<"):
                self.shorthand_only = False
            return index + 1
        return index

    def has(self, keys):
        return not keys.isdisjoint(self.values)


def _is_function(tokens, index):
    """Does a function start here, or a name that can stand for one?"""
    value = tokens.value(index)
    if value in ("async", "function"):
        return True
    if value == "(":
        following = tokens.value(tokens.after(index))
        return following in ("=>", ":")
    if value == "<":
        return True
    if tokens.kind(index) != NAME:
        return False
    # ``run``, ``run(input) {``, ``run: handler,``, ``input => ...``
    return tokens.value(index + 1) in (",", "}", ")", "=>", "(")


def _runs(tokens, record):
    return any(_is_function(tokens, record.values[key]) for key in _RUN_KEYS & set(record.values))


def _arguments(tokens, start):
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


def _skip_type_arguments(tokens, index):
    """Position after ``<...>``, or ``index`` when there is none."""
    if tokens.value(index) != "<":
        return index
    depth, position = 0, index
    while position < min(len(tokens), index + _MAX_HEADER) and tokens.spend():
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


class _File:
    """What one source file says about names: constants, imports, re-exports."""

    __slots__ = ("aliases", "constants", "imports", "star_exports")

    def __init__(self, tokens):
        self.constants = {}
        self.aliases = {}
        self.imports = {}
        self.star_exports = []
        for index in range(len(tokens)):
            value = tokens.value(index)
            if tokens.kind(index) != NAME or tokens.value(index - 1) == ".":
                continue
            if value == "const":
                self._constant(tokens, index)
            elif value == "enum" and tokens.value(index + 2) == "{":
                self._members(tokens, tokens.value(index + 1), index + 2, "=")
            elif value in ("import", "export"):
                self._module(tokens, index)

    def _constant(self, tokens, index):
        name = tokens.value(index + 1)
        if name == "{":
            self._require(tokens, index + 1)
            return
        position = index + 2
        if tokens.value(position) == ":":
            position += 2
        if tokens.value(position) != "=" or tokens.kind(index + 1) != NAME:
            return
        text = _literal(tokens, position + 1)
        if text is not None:
            self.constants[name] = text
        elif tokens.value(position + 1) == "{":
            self._members(tokens, name, position + 1, ":")
        elif tokens.kind(position + 1) == NAME and tokens.value(position + 2) in (";", "export", "const"):
            self.aliases[name] = tokens.value(position + 1)

    def _members(self, tokens, name, opening, separator):
        """``enum Names { Shell = "shell" }`` and ``const Names = { Shell: "shell" }``."""
        for start in _arguments(tokens, opening):
            text = _literal(tokens, start + 2)
            if text is not None and tokens.value(start + 1) == separator:
                self.constants[f"{name}.{tokens.value(start)}"] = text

    def _require(self, tokens, opening):
        """``const { tool } = require("package")``."""
        end = tokens.close.get(opening, opening)
        if tokens.values[end + 1:end + 4] != ["=", "require", "("] or (
                tokens.kind(end + 4) != STRING):
            return
        for start in _arguments(tokens, opening):
            renamed = tokens.value(start + 1) == ":"
            local = tokens.value(start + 2 if renamed else start)
            self.imports[local] = (tokens.value(end + 4)[1:-1], tokens.value(start))

    def _module(self, tokens, index):
        position = index + 1
        if tokens.value(position) == "type":
            position += 1
        if tokens.value(position) == "*":
            source = position + 2
            if tokens.value(position + 1) == "from" and tokens.kind(source) == STRING:
                self.star_exports.append(tokens.value(source)[1:-1])
            return
        if tokens.kind(position) == NAME and tokens.value(position + 1) == ",":
            position += 2
        if tokens.value(position) != "{" or position not in tokens.close:
            return
        end = tokens.close[position]
        source = None
        if tokens.value(end + 1) == "from" and tokens.kind(end + 2) == STRING:
            source = tokens.value(end + 2)[1:-1]
        elif tokens.value(index) == "import":
            return
        for start in _arguments(tokens, position):
            if tokens.value(start) == "type" and tokens.kind(start + 1) == NAME:
                start += 1
            original = tokens.value(start)
            local = tokens.value(start + 2) if tokens.value(start + 1) == "as" else original
            if source is not None:
                self.imports[local] = (source, original)
            elif local != original:
                self.aliases[local] = original


def _literal(tokens, index):
    """The text of a plain string at ``index``, or ``None``."""
    kind, value = tokens.kind(index), tokens.value(index)
    if kind == STRING or (kind == TEMPLATE and "${" not in value):
        return value[1:-1]
    return None


class _Finder:
    """Finds the tools of one file. Names may still need another file."""

    def __init__(self, tokens, names):
        self.tokens = tokens
        self.names = names
        self.found = {}
        self.described = set()
        # A package may export the factory; a project's own function called
        # ``tool`` needs more evidence than its name.
        source = names.imports.get("tool", ("", ""))[0]
        self.imports_tool = bool(source)
        #: Positions of ``this.name = ...``.
        self.own_names = [
            index for index in range(len(tokens) - 3)
            if tokens.values[index] == "this" and tokens.values[index + 1:index + 4] == [
                ".", "name", "="]]

    def run(self):
        tokens = self.tokens
        for index in range(len(tokens)):
            value = tokens.value(index)
            if value == "{":
                self._object(index)
            elif tokens.kind(index) != NAME:
                continue
            elif value == "class":
                self._class(index)
            elif value == "registerTool" or value in _FACTORIES:
                self._call(index)
        return [self.found[line] for line in sorted(self.found)]

    def _add(self, index, form, name):
        name, origin = name
        self.found.setdefault((self.tokens.lines[index], index), {
            "name": name, "name_from": origin,
            "line": self.tokens.lines[index], "form": form})

    def _name(self, index):
        """``(name, where it came from)``; a constant is resolved later."""
        if index is None:
            return None, None
        text = _literal(self.tokens, index)
        if text is not None:
            return text, "literal"
        position = index
        while self.tokens.kind(position) == NAME and self.tokens.value(position + 1) == ".":
            position += 2
        if (self.tokens.kind(position) == NAME
                and self.tokens.value(position + 1) in (",", "}", ")", ";", "as")):
            return "".join(self.tokens.values[index:position + 1]), "constant"
        return None, None

    def _name_from_position(self, start):
        """``weather`` in ``weather: tool({`` and ``const weather = tool({``.

        ``tool: tool({`` says nothing, so it gives no name.
        """
        tokens = self.tokens
        index = start - 1
        while tokens.value(index) in ("(", "await", "new"):
            index -= 1
        before = index - 1
        if tokens.value(index) == ":" and tokens.kind(before) in (NAME, STRING):
            key = tokens.value(before).strip("\"'")
            return (key, "key") if key != "tool" else (None, None)
        if (tokens.value(index) == "=" and tokens.kind(before) == NAME
                and tokens.value(before - 1) in ("const", "let", "var")
                and tokens.value(before) != "tool"):
            return tokens.value(before), "variable"
        return None, None

    def _call(self, index):
        tokens = self.tokens
        value, previous = tokens.value(index), tokens.value(index - 1)
        if previous == "function":
            return
        opening = _skip_type_arguments(tokens, index + 1)
        if tokens.value(opening) != "(" or opening not in tokens.close:
            return
        if tokens.value(tokens.close[opening] + 1) == "{":
            return  # a method called ``tool``
        arguments = _arguments(tokens, opening)
        if not arguments:
            return
        start = index
        while tokens.value(start - 1) in (".", "?.") and tokens.kind(start - 2) == NAME:
            start -= 2
        if tokens.value(start - 1) == "new":
            start -= 1
        is_method = previous in (".", "?.")
        if value == "registerTool" or (value == "tool" and is_method):
            self._registration(start, value, arguments)
            return
        self._factory(start, value, arguments, is_method)

    def _registration(self, start, value, arguments):
        tokens = self.tokens
        name = self._name(arguments[0])
        if tokens.value(arguments[0] + 1) in (":", "?", "<"):
            # A type signature, ``registerTool(name: string, ...)``, or a tool
            # made in place, ``registerTool(createTool<Input>({...}))``.
            return
        if tokens.value(arguments[0]) == "{":
            self._factory(start, value, arguments, True)
            return
        if len(arguments) < 2:
            return
        runs = _is_function(tokens, arguments[-1]) or tokens.kind(arguments[-1]) == NAME
        if runs and (name[1] == "literal" or (value == "registerTool" and len(arguments) > 2)):
            self._add(start, "registration", name)

    def _factory(self, start, value, arguments, is_method):
        tokens = self.tokens
        opening = next((a for a in arguments if tokens.value(a) == "{" and a in tokens.close), None)
        function_first = _is_function(tokens, arguments[0])
        if opening is None:
            if value == "tool" and not is_method and self.imports_tool and len(
                    arguments) == 2 and function_first:
                self._add(start, "call", self._name_from_position(start))
            return
        record = _Object(tokens, opening)
        if not record.spread and record.shorthand_only and tokens.value(
                tokens.close[opening] + 1) in (":", "="):
            return  # parameters of a function called ``createTool``
        described = "description" in record.values
        schema, runs = record.has(_SCHEMA_KEYS), record.has(_RUN_KEYS)
        if opening != arguments[0]:
            known = "name" in record.values or schema or (record.spread and self.imports_tool)
        else:
            known = (described and (schema or runs)) or (schema and runs)
        if not known:
            return
        self.described.add(opening)
        name = self._name(record.values.get("name", record.values.get("id")))
        if name[0] is None:
            name = self._name_from_position(start)
        self._add(start, "call", name)

    def _object(self, index):
        tokens = self.tokens
        if index in self.described or tokens.close.get(index, index) - index < 9:
            return
        record = _Object(tokens, index)
        if record.shorthand_only:
            return
        if ({"name", "description"} <= set(record.values)
                and record.has(_SCHEMA_KEYS) and _runs(tokens, record)):
            self._add(index, "object", self._name(record.values["name"]))
        elif _literal(tokens, record.values.get("type", -1)) == "function":
            function = record.values.get("function", index)
            if tokens.value(function) == "{":
                self._data(index, _Object(tokens, function))
            else:
                self._add_data(index, self._name(function))
        elif "input_schema" in record.values:
            self._data(index, record)
        elif "functionDeclarations" in record.values:
            opening = record.values["functionDeclarations"]
            for start in _arguments(tokens, opening) if tokens.value(opening) == "[" else ():
                if tokens.value(start) == "{":
                    self._data(start, _Object(tokens, start))

    def _data(self, index, record):
        """A tool as data: a name, and a description or the input it takes."""
        if "name" in record.values and ("description" in record.values
                                        or record.has(_DATA_SCHEMA_KEYS)):
            self._add_data(index, self._name(record.values["name"]))

    def _add_data(self, index, name):
        text, origin = name
        if origin == "constant" and not (
                text in self.names.constants or text[0].isupper()
                or text.partition(".")[0] in self.names.imports):
            return  # ``tool.name``: copied from a tool defined elsewhere
        if text:
            self._add(index, "data", name)

    def _class(self, index):
        tokens = self.tokens
        if tokens.value(index - 1) in ("abstract", "."):
            return
        name = tokens.value(index + 1) if tokens.value(index + 1) != "extends" else None
        position = index + 1
        if name:
            position = _skip_type_arguments(tokens, index + 2)
        if tokens.value(position) != "extends":
            return
        base = position + 1
        while tokens.value(base + 1) == "." and tokens.kind(base + 2) == NAME:
            base += 2
        if not _TOOL_BASE.search(tokens.value(base)):
            return
        body, limit = base + 1, base + _MAX_HEADER
        while body < min(len(tokens), limit) and tokens.value(body) != "{" and tokens.spend():
            body = tokens.after(body) if tokens.value(body) == "(" else body + 1
            if tokens.value(body) == "<":
                body = max(_skip_type_arguments(tokens, body), body + 1)
        start = index - 1 if tokens.value(index - 1) in ("export", "default") else index
        found = self._class_name(body) if body in tokens.close else (None, None)
        self._add(start, "class", found if found[0] else (name, "class") if name else (None, None))

    def _class_name(self, body):
        """``name = "x"``, ``static readonly Name = X`` or ``this.name = "x"``."""
        tokens, end = self.tokens, self.tokens.close[body]
        index = body + 1
        while index < end:
            if (tokens.value(index) in ("name", "Name", "toolName")
                    and tokens.value(index - 1) != "."):
                value = index + 1
                if tokens.value(value) == ":":
                    value += 2
                if tokens.value(value) == "=":
                    found = self._name(value + 1)
                    if found[0]:
                        return found
            index = tokens.after(index)
        first = bisect.bisect(self.own_names, body)
        if first < len(self.own_names) and self.own_names[first] < end:
            index = self.own_names[first]
            for value in range(index + 4, min(index + 14, end)):
                if tokens.value(value) == ";":
                    break
                text = _literal(tokens, value)
                if text:
                    return text, "literal"
        return None, None


class _Project:
    """Reads the project's script files once and follows constants between them."""

    def __init__(self, root, paths):
        self.root = root
        self.paths = frozenset(paths)
        self.files = {}
        self.unreadable = set()

    def read(self, relative):
        try:
            path = os.path.join(self.root, *relative.split("/"))
            if os.path.getsize(path) > MAX_SCRIPT_BYTES:
                raise OSError("larger than the read limit")
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError:
            self.unreadable.add(relative)
            return None

    def names(self, relative):
        if relative not in self.files:
            source = self.read(relative)
            self.files[relative] = _File(TokenStream(source)) if source is not None else None
        return self.files[relative]

    def _resolve(self, importer, source):
        """The scanned file a relative import names. Packages are not followed."""
        if not source.startswith("."):
            return None
        base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), source))
        stem = re.sub(r"\.[cm]?jsx?$", "", base)
        for candidate in (base, *(stem + e for e in SCRIPT_EXTENSIONS),
                          *(posixpath.join(base, "index" + e) for e in SCRIPT_EXTENSIONS)):
            if candidate in self.paths:
                return candidate
        return None

    def constant(self, relative, name, seen=None):
        """The text of constant ``name`` as seen from a file, or ``None``."""
        seen = set() if seen is None else seen
        if relative is None or (relative, name) in seen or len(seen) >= _MAX_LOOKUPS:
            return None
        seen.add((relative, name))
        names = self.names(relative)
        if names is None:
            return None
        if name in names.constants:
            return names.constants[name]
        # ``Names.Shell`` is looked up where ``Names`` comes from.
        base, dot, member = name.partition(".")
        if base in names.aliases and names.aliases[base] != base:
            return self.constant(relative, names.aliases[base] + dot + member, seen)
        if base in names.imports:
            source, original = names.imports[base]
            return self.constant(self._resolve(relative, source), original + dot + member, seen)
        for source in names.star_exports:
            found = self.constant(self._resolve(relative, source), name, seen)
            if found is not None:
                return found
        return None


def find_script_tools(root, relative_paths):
    """Record of the tools defined in script files, or ``None`` without such files.

    ``relative_paths`` are the script files the scan found, relative to
    ``root`` with ``/`` separators. Constants are looked up in these files
    only, so nothing outside the scan is read.
    """
    paths = sorted(p for p in relative_paths if p.lower().endswith(SCRIPT_EXTENSIONS))
    if not paths:
        return None
    project = _Project(root, paths)
    tools, partly, tests = [], [], 0
    for relative in paths:
        if is_test_code(relative):
            tests += 1
            continue
        source = project.read(relative)
        if source is None or "ool" not in source or not _CANDIDATE.search(source):
            continue
        tokens = TokenStream(source)
        project.files[relative] = names = _File(tokens)
        if tokens.unmatched:
            partly.append(relative)
        for tool in _Finder(tokens, names).run():
            if tool["name_from"] == "constant":
                expression = tool["name"]
                tool["name"] = project.constant(relative, expression)
                if tool["name"] is None:
                    tool["name_from"] = None
                    tool["name_expression"] = expression
            tools.append({"file": relative, **tool})
    return {
        "gateability": "review-only",
        "authority": "not_determined",
        "files": len(paths),
        "test_files_left_out": tests,
        "files_not_read": len(project.unreadable),
        "files_partly_followed": partly,
        "tools": tools,
    }
