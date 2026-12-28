"""Does a call create, load or register an agent tool?

The framework parsers used to accept any call whose dotted name contained
the letters "tool", so ``itertools.count()``, ``functools.partial()`` and
``ToolMessage()`` were reported as agent tools. :func:`is_tool_call`
decides from what the name refers to:

- a construct the framework documents (:data:`TOOL_FACTORIES`, a class
  method such as ``StructuredTool.from_function``, a class imported from a
  framework's tool package);
- a class in the scanned source, followed to its base classes;
- a function in the scanned source, by what it returns or registers.

A name that cannot be followed is kept when it reads as a tool itself
(``SearchTool``, ``make_search_tool``). Reporting a call that is not a tool
costs a reader some time; dropping a real tool hides it. Nothing is
imported or executed.
"""

import ast
import re
from functools import lru_cache

from safeai.analysis.semantic import _name_of, resolve_symbol
from safeai.analysis.tool_bodies import TOOL_DECORATORS

#: Documented callables that return, load or register tools, by last name.
#: LangChain/LangGraph: ``tool``, ``Tool``, ``StructuredTool``, ``ToolNode``,
#: ``bind_tools``, ``as_tool``, ``create_retriever_tool``,
#: ``convert_runnable_to_tool``, ``load_tools``, ``get_tools``.
#: OpenAI Agents: ``function_tool``, ``FunctionTool``, ``as_tool``,
#: ``tool_namespace``. CrewAI: ``tool``, ``to_structured_tool``,
#: ``MCPServerAdapter``. MCP servers: ``add_tool``.
TOOL_FACTORIES = TOOL_DECORATORS | {
    "Tool", "StructuredTool", "FunctionTool", "CrewStructuredTool", "ToolNode",
    "bind_tools", "as_tool", "create_retriever_tool", "convert_runnable_to_tool",
    "load_tools", "load_mcp_tools", "get_tools", "get_mcp_tools", "tool_namespace",
    "to_function_tool", "to_structured_tool", "MCPServerAdapter",
    "add_tool", "add_tools", "register_tool", "register_tools",
}
#: Constructors spelled as class methods: ``StructuredTool.from_function``.
_CLASS_FACTORY = re.compile(r"^(from_|create|build|make|load|new)")
#: Documented operations on a tool that already exists.
_TOOL_OPERATIONS = frozenset({"call_tool", "on_invoke_tool", "invoke_tool", "approve_tool",
                              "reject_tool"})
#: Documented framework names that end like a tool and are not one.
_NOT_TOOLS = frozenset({"StopAtTools", "McpListTools"})
#: Classes that frameworks publish beside their tools: messages, schemas, results.
_SUPPORT_CLASS = re.compile(
    r"(Input|Output|Schema|Config|Args?|Params?|Message|Call|Calls|Part|Error|Exception|Result"
    r"|Results|Event|Context|State|Store|Runtime|Request|Response|Item|Handler|Var|Failure|Usage"
    r"|Info|Options|Settings|Record|Tracker|Origin|Guardrail|Data)$")
#: ``TavilySearchResults`` is a tool: LangChain's community tool package
#: names its tools without a common suffix.
_TOOL_PACKAGES = ("langchain_community.tools", "langchain_community.agent_toolkits",
                  "langchain.tools", "crewai_tools")
_FRAMEWORK_ROOTS = frozenset({"agents", "crewai", "crewai_tools", "langchain", "langchain_core",
                              "langchain_community", "langgraph", "mcp", "openai"})
_TOOL_NAME = re.compile(r"(tool|tools|toolkits?|toolsets?|toolspecs?|toolbox)(_?v?\d+)?_*$",
                        re.IGNORECASE)
_TOOL_WRAPPER = re.compile(r"Tools?(Wrapper|Adapter|Definition|Provider|Factory|Builder|Base)$"
                           r"|^_*tools?_(for|from|of|factory)(_|$)"
                           r"|(^|_)tools?_(cls|class|type|function|wrapper)$")
#: Hosted tools as the OpenAI API types spell them: ``Mcp(server_url=...)``.
_API_TOOL_MODULES = ("openai.types.responses.tool.", "openai.types.responses.tool_param.")
_API_TOOLS = frozenset({"Mcp", "CodeInterpreter", "ImageGeneration", "LocalShell"})
#: The same APIs' tool definitions as typed dicts: ``WebSearchToolParam(type=...)``.
_API_TOOL_PARAM = re.compile(r"^(openai|anthropic)\.types\.(\w+\.)*"
                             r"\w*Tool(?!\w*(Call|Choice|Result|Use|Output|Reference))\w*Param$")
_RECEIVER = re.compile(r"(^|_)(tools?|toolkit|toolset|toolbox)$|Tools?$|Tool([Ss]et|[Kk]it|[Bb]ox)$")
_TOOL_MODULE = re.compile(r"(^|[._])(tools?|toolkits?)([._]|$)")
_SCHEMA_KEYS = ({"type", "function"}, {"name", "parameters"}, {"name", "input_schema"})
_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
_MAX_REEXPORTS = 8
_UNKNOWN = "?"
_TOOL = "!"


class _Function:
    """What one function returns and calls, as names still to be resolved."""

    __slots__ = ("calls", "decorated", "line", "returns", "typed")

    def __init__(self, node, aliases):
        self.line = node.lineno
        self.decorated = _is_decorated(node, aliases)
        self.typed = _annotated_type(node.returns)
        nested = {n.name for n in ast.walk(node) if n is not node
                  and isinstance(n, _FUNCTION_NODES) and _is_decorated(n, aliases)}
        inner = {n.name for n in ast.walk(node) if n is not node
                 and isinstance(n, _FUNCTION_NODES)}
        values = {}
        for sub in ast.walk(node):
            if isinstance(sub, ast.Assign):
                for target in sub.targets:
                    if isinstance(target, ast.Name):
                        values.setdefault(target.id, []).append(sub.value)
            elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.value:
                values.setdefault(sub.target.id, []).append(sub.value)
            elif (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
                  and sub.func.attr in ("append", "extend") and sub.args
                  and isinstance(sub.func.value, ast.Name)):
                values.setdefault(sub.func.value.id, []).append(sub.args[0])
        self.returns = frozenset(
            name for sub in ast.walk(node) if isinstance(sub, ast.Return)
            for name in _value_names(sub.value, values, nested, inner, set()))
        self.calls = frozenset(filter(None, (
            _name_of(sub.func) for sub in ast.walk(node) if isinstance(sub, ast.Call))))
        if nested:
            self.calls |= {_TOOL}


def _is_decorated(node, aliases):
    names = ((_name_of(d) or "").rsplit(".", 1)[-1] for d in node.decorator_list)
    return any(aliases.get(n, n) in TOOL_DECORATORS for n in names)


def _annotated_type(node):
    """``True`` for a tool type, ``False`` for a plain value, ``None`` when undecided."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and node.value is None:
        return False
    names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}
    names |= {word for n in ast.walk(node)
              if isinstance(n, ast.Constant) and isinstance(n.value, str)
              for word in re.findall(r"\w+", n.value)}
    if any(_TOOL_NAME.search(n) for n in names):
        return True
    return False if names and names <= {"str", "bool", "int", "float", "bytes", "None"} else None


def _value_names(node, values, nested, inner, seen):
    """The names a returned expression comes from; ``_TOOL``/``_UNKNOWN`` when no name says."""
    def follow(*nodes):
        return [n for sub in nodes for n in _value_names(sub, values, nested, inner, seen)]

    if node is None or isinstance(node, (ast.Constant, ast.JoinedStr, ast.Compare)):
        return []
    if isinstance(node, ast.Call):
        return [_name_of(node.func) or _UNKNOWN]
    if isinstance(node, ast.Name):
        if node.id in nested:
            return [_TOOL]
        if node.id in values and node.id not in seen:
            seen.add(node.id)
            return follow(*values[node.id])
        if node.id in inner:
            # A plain function: LangChain and AutoGen take one as a tool. For
            # a decorator, its own return statements are read with the rest.
            return [_UNKNOWN]
        return [] if node.id in seen else [_UNKNOWN]
    if isinstance(node, ast.Dict):
        keys = {k.value for k in node.keys if isinstance(k, ast.Constant)}
        return [_TOOL] if any(s <= keys for s in _SCHEMA_KEYS) else []
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return follow(*node.elts)
    if isinstance(node, (ast.ListComp, ast.GeneratorExp)):
        return follow(node.elt)
    if isinstance(node, (ast.Await, ast.Starred)):
        return follow(node.value)
    if isinstance(node, ast.IfExp):
        return follow(node.body, node.orelse)
    if isinstance(node, ast.BoolOp):
        return follow(*node.values)
    if isinstance(node, ast.BinOp):
        return follow(node.left, node.right)
    return [_UNKNOWN]


class _Facts:
    """Classes, functions and decorator calls of one file, at any depth."""

    __slots__ = ("classes", "decorators", "functions", "parsed")

    def __init__(self, content):
        self.classes, self.functions, self.decorators = {}, {}, set()
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError):
            self.parsed = False
            return
        self.parsed = True
        aliases = {a.asname: a.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                   for a in node.names if a.asname}
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                self.classes.setdefault(node.name, tuple(
                    filter(None, (_base_name(b) for b in node.bases))))
            elif isinstance(node, _FUNCTION_NODES):
                self.functions.setdefault(node.name, []).append(_Function(node, aliases))
            if isinstance(node, (*_FUNCTION_NODES, ast.ClassDef)):
                self.decorators.update(
                    (_name_of(d.func), d.lineno) for d in node.decorator_list
                    if isinstance(d, ast.Call))


def _base_name(node):
    return _name_of(node.value if isinstance(node, ast.Subscript) else node)


@lru_cache(maxsize=4096)
def _facts(content):
    return _Facts(content)


def _reads_as_tool(leaf):
    return leaf not in _NOT_TOOLS and bool(_TOOL_NAME.search(leaf) or _TOOL_WRAPPER.search(leaf))


def _is_class_name(leaf):
    bare = leaf.lstrip("_")
    return bare[:1].isupper() and not bare.isupper()


def _resolve(doc, name):
    """``resolve_symbol``, also for an attribute of an aliased import (``ST.from_function``)."""
    resolved = resolve_symbol(doc, name) or name
    root, _, rest = name.partition(".")
    if resolved == name and rest and root in doc.from_imports:
        return f"{doc.from_imports[root]}.{rest}"
    return resolved


def _source_roots(graph):
    """Module names as code below a ``src`` or ``lib`` folder imports them, kept on the graph."""
    index = getattr(graph, "_source_root_modules", None)
    if index is None:
        index = {}
        for module, path in graph.module_to_file.items():
            parts = module.split(".")
            for i, part in enumerate(parts[:-1]):
                if part in ("src", "lib"):
                    index[".".join(parts[i + 1:])] = path
        graph._source_root_modules = index
    return index


class ToolCalls:
    """Answers :meth:`is_tool` for the calls of one parsed file."""

    def __init__(self, doc, content, scan_ctx=None):
        ctx = scan_ctx or {}
        self._graph = ctx.get("import_graph")
        self._docs = ctx.get("semantic_docs") or {}
        self._sources = ctx.get("file_cache") or {}
        self._doc = doc
        self._file = _facts(content)

    def is_tool(self, call):
        """Whether ``call`` (a semantic-document call) creates, loads or registers a tool."""
        used_as_decorator = (call["name"], call.get("line")) in self._file.decorators
        return self._decide(self._doc, self._file, call["name"], used_as_decorator, frozenset())

    @property
    def parsed(self):
        """Whether the file is valid Python. If not, only its text can be searched."""
        return self._file.parsed

    def decorated_functions(self):
        """Functions under a bare tool decorator (``@tool``), at any depth.

        A bare decorator is not a call, so :meth:`is_tool` never sees it.
        """
        return [{"name": name, "line": f.line, "evidence": "tool_function"}
                for name, group in self._file.functions.items() for f in group if f.decorated]

    def _decide(self, doc, facts, name, used_as_decorator, seen):
        if name in (_TOOL, _UNKNOWN):
            return name == _TOOL
        resolved = _resolve(doc, name)
        leaf = resolved.rsplit(".", 1)[-1]
        key = (doc.path, resolved)
        if key in seen:
            return False
        seen = seen | {key}

        where = self._definition(doc, facts, name, resolved)
        if where is not None:
            owner_doc, owner, symbol = where
            if symbol in owner.classes:
                return (_reads_as_tool(symbol)
                        or self._derives_from_tool(owner_doc, owner, symbol, frozenset()))
            if leaf in TOOL_FACTORIES:
                return True
            if "tool" not in resolved.lower():
                # A helper with an unrelated name. A tool it creates is
                # reported at the call that creates it.
                return False
            return any(self._function_is_tool(owner_doc, owner, f, leaf, used_as_decorator, seen)
                       for f in owner.functions[symbol])

        receiver = name.rpartition(".")[0].rsplit(".", 1)[-1]
        if (used_as_decorator or leaf.startswith("register")) and _RECEIVER.search(receiver):
            # browser-use's ``@tools.action("...")``, ``toolkit.register(f)``.
            return True
        root = name.split(".", 1)[0]
        imported = name in doc.from_imports or root in doc.imports
        module = resolved.rsplit(".", 1)[0] if "." in resolved else ""
        if leaf in TOOL_FACTORIES:
            return True
        if leaf in _TOOL_OPERATIONS:
            return False
        if leaf in _API_TOOLS and resolved.startswith(_API_TOOL_MODULES):
            return True
        if _API_TOOL_PARAM.match(resolved):
            return True
        if _reads_as_tool(leaf):
            return True
        if "." in name and _CLASS_FACTORY.search(leaf):
            owner = name.rsplit(".", 1)[0]
            if _is_class_name(_resolve(doc, owner).rsplit(".", 1)[-1]):
                return self._decide(doc, facts, owner, False, seen)
        if not imported:
            return False
        # An import that is not in the scanned source, from a tool package.
        if _is_class_name(leaf):
            if _SUPPORT_CLASS.search(leaf) and not self._is_search_results(module, leaf):
                return False
            return module.startswith(_TOOL_PACKAGES) or (
                bool(_TOOL_MODULE.search(module))
                and module.split(".", 1)[0] not in _FRAMEWORK_ROOTS)
        return (name in doc.from_imports and bool(_TOOL_MODULE.search(module))
                and module.split(".", 1)[0] not in _FRAMEWORK_ROOTS)

    @staticmethod
    def _is_search_results(module, leaf):
        return module.startswith("langchain_community.tools") and leaf.endswith("Results")

    def _definition(self, doc, facts, name, resolved):
        """``(doc, facts, symbol)`` of the class or function a name refers to, if scanned."""
        parts = name.split(".")
        if parts[0] in ("self", "cls") and len(parts) == 2 and parts[1] in facts.functions:
            return doc, facts, parts[1]
        if len(parts) == 1 and name not in doc.from_imports:
            local = resolved if "." not in resolved else name
            if local in facts.classes or local in facts.functions:
                return doc, facts, local
        return self._scanned(resolved)

    def _scanned(self, resolved):
        """The definition of an imported name, following re-exports between scanned files."""
        for _ in range(_MAX_REEXPORTS):
            module, _, symbol = resolved.rpartition(".")
            path = self._module_file(module)
            if path not in self._docs or path not in self._sources:
                return None
            owner = _facts(self._sources[path])
            if symbol in owner.classes or symbol in owner.functions:
                return self._docs[path], owner, symbol
            target = self._docs[path].from_imports.get(symbol)
            if not target or target == resolved:
                return None
            resolved = target
        return None

    def _module_file(self, module):
        """The scanned file of a module, also below a source folder (``src/pkg`` as ``pkg``)."""
        if not self._graph or not module:
            return None
        known = self._graph.module_to_file
        if module in known:
            return known[module]
        return _source_roots(self._graph).get(module)

    def _derives_from_tool(self, doc, facts, cls, seen):
        if (doc.path, cls) in seen:
            return False
        seen = seen | {(doc.path, cls)}
        for base in facts.classes[cls]:
            resolved = _resolve(doc, base)
            where = self._definition(doc, facts, base, resolved)
            if where and where[2] in where[1].classes:
                if (resolved.rsplit(".", 1)[-1] == "BaseTool"
                        or self._derives_from_tool(*where, seen)):
                    return True
            elif _reads_as_tool(resolved.rsplit(".", 1)[-1]):
                return True
        return False

    def _function_is_tool(self, doc, facts, function, leaf, used_as_decorator, seen):
        """A function that is a tool, returns one, or registers one."""
        if function.decorated or function.typed:
            return True
        named = _reads_as_tool(leaf)
        if named and used_as_decorator:
            return True
        if function.typed is not False:
            if named and _UNKNOWN in function.returns:
                return True
            if any(self._decide(doc, facts, r, False, seen) for r in function.returns):
                return True
        return named and any(self._decide(doc, facts, c, False, seen) for c in function.calls)
