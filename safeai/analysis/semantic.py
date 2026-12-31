"""AST-based semantic document builder for Python source analysis.

Provides a lightweight semantic representation of Python files by
extracting imports, function/class definitions, variable assignments,
and call expressions from the AST. Used across all framework parsers
for symbol resolution and capability inference.
"""

import ast
import builtins
from functools import lru_cache


class SemanticDocument:
    """Holds the extracted semantic structure for a single Python file.

    Attributes:
        path: Absolute path of the source file.
        module_name: Fully-qualified Python module name derived from the path.
        imports: Map of local name -> fully-qualified module for ``import X``.
        from_imports: Map of local name -> qualified symbol for ``from X import Y``.
        assignments: Map of variable name -> literal or symbolic value.
        functions: Map of function name -> {line, decorators}.
        classes: Map of class name -> {line, bases}.
        calls: List of call expressions with name, line, kwargs, and args.
    """

    def __init__(self, path, module_name):
        self.path = path
        self.module_name = module_name
        self.imports = {}
        self.from_imports = {}
        self.assignments = {}
        self.functions = {}
        self.classes = {}
        self.calls = []


def _name_of(node):
    """Extract a dotted name string from an AST expression node."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name_of(node.value)
        if base:
            return f"{base}.{node.attr}"
        return node.attr
    if isinstance(node, ast.Call):
        return _name_of(node.func)
    return None


_JSON_CONSTANTS = (str, int, float, bool)


def _literal_value(node):
    """Extract a compile-time literal value from an AST expression node.

    Returns the raw value for constants, a sentinel for f-strings,
    a ``(kind, name)`` tuple for references, or ``None`` when the
    value cannot be statically determined. Only constants JSON can
    represent are returned: ``bytes``, ``...`` and complex numbers
    become ``None``, because these values reach the JSON report.
    """
    if isinstance(node, ast.Constant):
        if node.value is None or isinstance(node.value, _JSON_CONSTANTS):
            return node.value
        return None
    if isinstance(node, ast.JoinedStr):
        return "<fstring>"
    if isinstance(node, ast.Name):
        return ("ref", node.id)
    if isinstance(node, ast.Attribute):
        return ("ref", _name_of(node))
    if isinstance(node, ast.Call):
        return ("call", _name_of(node.func))
    if isinstance(node, ast.Dict):
        out = {}
        for k, v in zip(node.keys, node.values):
            kk = _literal_value(k)
            vv = _literal_value(v)
            if isinstance(kk, str):
                out[kk] = vv
        return out
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_literal_value(i) for i in node.elts]
    return None


def _resolve_from_module(module, level, current_module, path=""):
    """Resolve a relative import to an absolute module name.

    ``level`` corresponds to the number of leading dots in a ``from ... import``.
    When ``path`` ends with ``__init__.py`` the level is reduced by one because
    a relative import from a package's ``__init__`` is resolved relative to the
    package itself, not one level deeper.
    """
    if level == 0:
        return module or ""
    parts = current_module.split(".") if current_module else []
    if path.endswith("__init__.py"):
        level = max(0, level - 1)
    keep = max(0, len(parts) - level)
    prefix = ".".join(parts[:keep])
    if module:
        return f"{prefix}.{module}" if prefix else module
    return prefix


# Each framework parser's detect() and parse() ask for the same file's
# document, so one scan built it about a dozen times per Python file
# (60% of scan time on a 2,400-file repository). The document depends
# only on these three arguments. Callers treat it as read-only.
_DOCUMENT_CACHE_SIZE = 8192


def build_semantic_document(path, content, module_name=""):
    """Parse a Python source string and produce a SemanticDocument.

    Reads the top-level definitions (imports, functions, classes,
    assignments) first, then the imports and the call expressions at any
    depth.

    The result is cached per ``(path, content, module_name)`` and shared
    between callers: do not modify it.
    """
    return _build_semantic_document(path, content, module_name)


_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


@lru_cache(maxsize=_DOCUMENT_CACHE_SIZE)
def _build_semantic_document(path, content, module_name):
    doc = SemanticDocument(path=path, module_name=module_name)
    try:
        tree = ast.parse(content)
    except Exception:
        return doc

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                doc.imports[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            doc.from_imports.update(_from_import_names(node, doc))
        elif isinstance(node, ast.Assign):
            value = _literal_value(node.value)
            for target in node.targets:
                if isinstance(target, ast.Name):
                    doc.assignments[target.id] = value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            doc.assignments[node.target.id] = _literal_value(node.value)
        elif isinstance(node, _FUNCTION_NODES):
            doc.functions[node.name] = {
                "line": node.lineno,
                "decorators": [_name_of(d) for d in node.decorator_list if _name_of(d)],
            }
        elif isinstance(node, ast.ClassDef):
            doc.classes[node.name] = {
                "line": node.lineno,
                "bases": [_name_of(b) for b in node.bases if _name_of(b)],
            }

    _add_nested_imports(doc, tree)

    owners = _call_owners(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            # Agent[Context](...) creates an Agent. Other subscripts, such as
            # handlers[0](), do not say what is called.
            if isinstance(func, ast.Subscript) and (_name_of(func.value) or "").endswith("Agent"):
                func = func.value
            call_name = _name_of(func)
            if not call_name:
                continue
            kwargs = {}
            for kw in node.keywords:
                if kw.arg:
                    kwargs[kw.arg] = _literal_value(kw.value)
            call = {
                "name": call_name,
                "line": node.lineno,
                "kwargs": kwargs,
                "args": [_literal_value(a) for a in node.args],
            }
            if (any(kw.arg is None for kw in node.keywords)
                    or any(isinstance(a, ast.Starred) for a in node.args)):
                call["unpacked"] = True
            if id(node) in owners:
                call["function"] = owners[id(node)]
            doc.calls.append(call)
    return doc


def _from_import_names(node, doc):
    """Map each local name of a ``from X import Y`` to its qualified symbol."""
    base = _resolve_from_module(node.module, node.level, doc.module_name, doc.path)
    return {alias.asname or alias.name: f"{base}.{alias.name}" if base else alias.name
            for alias in node.names}


def _is_type_checking(test):
    return (_name_of(test) or "").rsplit(".", 1)[-1] == "TYPE_CHECKING"


def _run_time_children(node):
    """Child nodes, without the branch of ``if TYPE_CHECKING:`` that never runs."""
    if isinstance(node, ast.If):
        if _is_type_checking(node.test):
            return node.orelse
        if (isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not)
                and _is_type_checking(node.test.operand)):
            return node.body
    return list(ast.iter_child_nodes(node))


def _nodes_with_unit(tree):
    """Yield ``(unit, node)`` in source order.

    The unit is the outermost function or the method a node is in, the class
    for other nodes in a class body, and ``None`` at module level.
    """
    stack = [(None, node) for node in reversed(tree.body)]
    while stack:
        unit, node = stack.pop()
        yield unit, node
        if not isinstance(unit, _FUNCTION_NODES) and isinstance(
                node, (*_FUNCTION_NODES, ast.ClassDef)):
            unit = node
        stack.extend((unit, child) for child in reversed(_run_time_children(node)))


def _add_nested_imports(doc, tree):
    """Add the imports below the top level: in ``try``, ``if``, functions and classes.

    The document has one meaning per name for the whole file, so a name is
    only added when that meaning is clear:

    - A top-level import, function or class of the same name wins.
    - In ``try`` and ``if``, the first import of a name wins, so ``try`` wins
      over ``except ImportError``.
    - An import in a function or class also gives way to a top-level
      assignment and to a builtin. The name is left out when another function
      imports something else under it, or uses it for a parameter or variable.
    - Imports under ``if TYPE_CHECKING:`` do not count: they never run.
    """
    top_level = {id(node) for node in tree.body}
    module_imports, unit_imports, local_names = {}, {}, {}
    for unit, node in _nodes_with_unit(tree):
        found = {}
        if id(node) in top_level:
            continue
        if isinstance(node, ast.Import):
            # ``import os.path`` binds ``os``, so ``os.system`` stays itself.
            for alias in node.names:
                root = alias.name.split(".")[0]
                target = alias.name if alias.asname else root
                found[alias.asname or root] = (doc.imports, target)
        elif isinstance(node, ast.ImportFrom):
            found = {name: (doc.from_imports, target)
                     for name, target in _from_import_names(node, doc).items()}
        elif isinstance(unit, _FUNCTION_NODES):
            name = None
            if isinstance(node, ast.arg):
                name = node.arg
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                name = node.id
            elif isinstance(node, (*_FUNCTION_NODES, ast.ClassDef)):
                name = node.name
            if name:
                local_names.setdefault(name, set()).add(unit)
        for name, entry in found.items():
            if unit is None:
                module_imports.setdefault(name, entry)
            else:
                unit_imports.setdefault(name, {}).setdefault(unit, entry)

    taken = {*doc.imports, *doc.from_imports, *doc.functions, *doc.classes}
    for name, (table, target) in module_imports.items():
        if name not in taken:
            table[name] = target
    taken.update(module_imports, doc.assignments, dir(builtins))
    for name, by_unit in unit_imports.items():
        targets = {target for _, target in by_unit.values()}
        if name in taken or len(targets) > 1 or local_names.get(name, set()) - set(by_unit):
            continue
        table, target = next(iter(by_unit.values()))
        table[name] = target


def _call_owners(tree):
    """Map each call node to the module-level function or method containing it.

    A call inside ``def f`` is owned by ``"f"``; inside a method, by
    ``"Class.method"``. A call in a function nested inside another is owned
    by the outer one, the unit a framework registers as a tool. Calls at
    module level have no owner.
    """
    owners = {}
    for node in tree.body:
        if isinstance(node, _FUNCTION_NODES):
            units = [(node.name, node)]
        elif isinstance(node, ast.ClassDef):
            units = [(f"{node.name}.{n.name}", n) for n in node.body
                     if isinstance(n, _FUNCTION_NODES)]
        else:
            continue
        for name, unit in units:
            for inner in ast.walk(unit):
                if isinstance(inner, ast.Call):
                    owners[id(inner)] = name
    return owners


def resolve_symbol(doc, symbol):
    """Resolve a local symbol name to its fully-qualified form using the document's import tables.

    Follows ``from X import Y as Z``, ``import X.Y``, and simple variable-to-variable
    aliasing (via assignment tracking).
    """
    if symbol in doc.from_imports:
        return doc.from_imports[symbol]
    first = symbol.split(".")[0]
    if first in doc.imports:
        suffix = symbol[len(first):]
        return f"{doc.imports[first]}{suffix}"
    if symbol in doc.assignments and isinstance(doc.assignments[symbol], tuple):
        kind, value = doc.assignments[symbol]
        if kind == "ref" and isinstance(value, str):
            return resolve_symbol(doc, value)
    return symbol


def resolve_symbol_origin(doc, symbol, import_graph=None):
    """Resolve a symbol to its defining module and file path.

    Uses the project-level import graph to locate where the symbol
    is originally defined. Falls back to returning the resolved name
    with ``None`` file/module when the graph is unavailable or the
    symbol is not found.
    """
    resolved = resolve_symbol(doc, symbol)
    if not import_graph:
        return {
            "qualified_name": resolved,
            "file": None,
            "module": None,
            "symbol": resolved,
        }

    match = import_graph.resolve_symbol(resolved)
    if not match:
        return {
            "qualified_name": resolved,
            "file": None,
            "module": None,
            "symbol": resolved,
        }
    match["qualified_name"] = resolved
    return match
