"""Authority held in the bodies of Python functions registered as tools.

A framework parser knows *that* a file registers tools; this module finds
*which functions* are those tools and reports the shell, filesystem,
HTTP and package-manager calls in their bodies as capabilities of that
tool (``tool_identity``), each with its line.

Registration forms recognised, in a file a framework parser has already
detected (the forms are framework-neutral, so a parser only opts in):

- a decorator whose last name is one of :data:`TOOL_DECORATORS`
  (``@tool``, ``@tool("name")``, ``@function_tool``, ``@kernel_function``,
  ``@ai_function``, AutoGen's ``register_for_llm``), on a module-level
  function or on a class method (Semantic Kernel plugins);
- a tool constructor (:data:`TOOL_CONSTRUCTORS`) given the function as
  ``func=``, ``fn=``, ``function=``, ``coroutine=`` or its first positional
  argument; ``ToolNode([f, g])``;
- a module-level function listed in any call's ``tools=[...]``;
- a class whose base is ``BaseTool`` (every method is the tool's).

The tool is named by a literal ``name=`` (or a decorator's first string
argument) when there is one, otherwise by the function or class name.

Only direct calls in the tool's own body are the tool's, plus a database
connection opened at the top of the same file that the tool uses. A helper
the tool calls is not followed, so whose authority it is stays unknown: the
same kinds of call in any other function, method or lambda of the file
are reported as unattributed, with their line. They are never dropped,
because a silent drop would read as "no change" in a comparison. Calls
at module level run when the program starts, not when the agent acts,
and stay as the parser reports them. Nothing is executed or imported.
"""

import ast
import re

from safeai.analysis import package_managers
from safeai.analysis.capabilities import (
    PROCESS_CALLS,
    STRIPE_CLIENT_SERVICES,
    STRIPE_MONEY_CALLS,
    dedupe_capabilities,
    is_file_call,
    make_capability,
    max_access_mode,
)
from safeai.analysis.semantic import build_semantic_document, resolve_symbol
from safeai.analysis.tool_identity import make_tool_identity

TOOL_DECORATORS = frozenset({"tool", "tool_plain", "function_tool", "kernel_function", "ai_function",
                             "register_for_llm", "register_for_execution", "call_tool"})
#: Decorators that count only when they are imported from this package, under
#: any local name. A project's own ``beta_tool`` does not register a tool.
_QUALIFIED_TOOL_DECORATORS = {"beta_tool": "anthropic", "beta_async_tool": "anthropic"}
TOOL_CONSTRUCTORS = frozenset({"Tool", "StructuredTool", "FunctionTool", "from_function",
                               "from_defaults", "ToolNode", "add_tool", "tool",
                               "add_function"})
TOOL_BASES = frozenset({"BaseTool"})
_QUALIFIED_TOOL_BASES = {"Tool": ("smolagents",)}
_FUNCTION_KWARGS = ("func", "fn", "function", "coroutine")
_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)

_SHELL = ("subprocess", "os.system", "os.popen", "popen", "pty.spawn")
_CODE_EXEC = frozenset({"eval", "exec", "builtins.eval", "builtins.exec"})
#: Loading pickled data runs code hidden in the data, so these calls are
#: code execution of the tool that makes them. Names are resolved through
#: the file's imports, so ``json.loads`` and a local ``loads`` do not count.
_UNSAFE_LOAD = frozenset({
    "pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads",
    "dill.load", "dill.loads", "cloudpickle.load", "cloudpickle.loads",
    "yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all",
})
#: YAML loaders that build arbitrary Python objects. ``FullLoader`` is
#: included: it still resolves some Python-specific tags, so it is not a
#: safe loader for untrusted text. ``SafeLoader`` is fine and not listed.
_UNSAFE_YAML_LOADERS = frozenset({
    "yaml.loader", "yaml.unsafeloader", "yaml.fullloader",
    "yaml.cloader", "yaml.cunsafeloader", "yaml.cfullloader",
})
_PROCESS_CALL_RE = re.compile(PROCESS_CALLS)
_HTTP = ("requests.", "httpx.", "urllib.request.urlopen", "urlopen", "aiohttp.")
#: SSH clients: ``exec_command(...)`` on one of their clients runs a
#: command on another machine. The method name alone proves nothing, so
#: it counts only in a file that imports one of these packages.
_SSH_PACKAGES = ("paramiko", "fabric", "asyncssh")
#: Calls that open a database connection, resolved through imports, so a
#: lookalike ``connect`` on another object does not count. Opening the
#: connection is the access: the tool can then run any query on it,
#: including writes, so the mode is ``write``, not ``read``. A connection
#: opened at the top of the same file belongs to a tool that uses it. One
#: passed in as an argument, set on ``self`` or imported from another file
#: is not followed.
_DATABASE_CALLS = frozenset({
    "sqlite3.connect", "psycopg2.connect", "psycopg.connect",
    "sqlalchemy.create_engine", "asyncpg.connect", "asyncpg.create_pool",
    "duckdb.connect", "pymongo.mongoclient",
    "motor.motor_asyncio.asynciomotorclient", "mysql.connector.connect",
    "pymysql.connect", "mariadb.connect", "aiosqlite.connect",
    "sqlalchemy.ext.asyncio.create_async_engine",
    "supabase.create_client", "supabase.acreate_client",
    "google.cloud.bigquery.client",
    "redis.redis", "redis.from_url", "redis.redis.from_url",
    "redis.asyncio.redis", "redis.asyncio.from_url", "redis.asyncio.redis.from_url",
    "elasticsearch.elasticsearch", "elasticsearch.asyncelasticsearch",
    "clickhouse_connect.get_client", "clickhouse_connect.get_async_client",
    "snowflake.connector.connect",
})
#: Creating an S3 client or resource in a tool is cloud storage access.
#: The service name must be the literal "s3", as in the CAP_s3 rule, so
#: a name known only at run time does not count. Other AWS services are
#: in :data:`_AWS_SERVICE_MODES`.
#: Resolved through imports, so a project's own boto3 module does not.
#: The mode is ``read`` only when every use of the client is a direct
#: call of a read method; anything else is ``write``, so a client that
#: is returned, passed on or used through a resource counts as write.
_BOTO3_CLIENT_CALLS = frozenset({
    "boto3.client", "boto3.resource",
    "boto3.session.client", "boto3.session.resource",
    "boto3.session.session.client", "boto3.session.session.resource",
})
_BOTO3_SESSION_CALLS = frozenset({"boto3.session", "boto3.session.session"})
_CLOUD_STORAGE_CLIENT_CALLS = frozenset({
    "google.cloud.storage.client",
    "azure.storage.blob.blobserviceclient",
    "azure.storage.blob.blobserviceclient.from_connection_string",
})
_S3_READ_METHODS = frozenset({
    "download_file", "download_fileobj", "select_object_content",
})
#: The other AWS services whose clients are reported, with the access a
#: client gives when the tool does not show how it uses it. A service
#: that is not listed is not reported: most uses of ``boto3`` are noise.
_AWS_SERVICE_MODES = {
    "iam": "mutate", "sts": "mutate", "lambda": "execute", "ec2": "mutate",
    "secretsmanager": "read", "ssm": "read",
}
#: Methods that run code: a Lambda function, or a command, session or
#: runbook on a managed machine.
_AWS_EXECUTE_METHODS = {
    "lambda": frozenset({"invoke", "invoke_async", "invoke_with_response_stream"}),
    "ssm": frozenset({"send_command", "start_session", "start_automation_execution"}),
}
_AWS_READ_PREFIXES = ("get_", "list_", "describe_", "batch_get_")
#: Named like reads, but they hand out new credentials, as ``assume_role`` does.
_AWS_CREDENTIAL_METHODS = frozenset({"get_session_token", "get_federation_token"})
#: Calls that open a shared HTTP client, resolved through imports, so a
#: project's own ``Session`` does not count. The client itself is not the
#: access: the method a tool calls on it gives the mode, as it does for
#: ``requests.post(...)``. A client passed in from outside is not followed.
_HTTP_CLIENT_CALLS = frozenset({
    "requests.session", "httpx.client", "httpx.asyncclient",
    "aiohttp.clientsession",
})
#: Clients that can send messages, resolved through imports, so a
#: project's own ``telegram`` module does not count. Creating the
#: client is the access: the tool can then send as that account, so
#: the mode is ``write``. A client created outside the tool and
#: passed in is not followed.
_MESSAGING_CALLS = frozenset({
    "twilio.rest.client", "telegram.bot", "telebot.telebot",
    "aiogram.bot", "discord.client", "discord.bot",
    "discord.ext.commands.bot", "discord.webhook.from_url",
    "discord.syncwebhook.from_url",
})
#: Calls that start a browser the tool then controls, resolved through
#: imports, so a project's own ``selenium`` module does not count. The mode
#: is ``execute``, as for the OpenAI Agents SDK's ``ComputerTool``: a tool
#: with a browser can click, type and run scripts in any page it opens.
_BROWSER_CALLS = frozenset({
    *(f"selenium.webdriver.{name}" for name in ("chrome", "firefox", "edge", "safari", "remote")),
    "playwright.sync_api.sync_playwright", "playwright.async_api.async_playwright",
})
#: Calls that open an email transport or send email, resolved through imports.
#: Only outbound email libraries count; reading mailboxes (``imaplib``) or
#: building messages (``email``) do not.
_EMAIL_PACKAGES = ("smtplib", "aiosmtplib", "sendgrid", "resend")
_EMAIL_CALLS = frozenset({
    "smtplib.smtp", "smtplib.smtp_ssl", "smtplib.lmtp",
    "aiosmtplib.smtp", "aiosmtplib.send",
    "sendgrid.sendgridapiclient", "sendgrid.sendgrid.sendgridapiclient",
    "resend.emails.send", "resend.batch.send",
})


_MUTATE_FILE = ("os.remove", "os.unlink", "os.rmdir", "os.chmod", "os.chown", "os.truncate",
                "shutil.rmtree", ".unlink", ".rmdir")
_WRITE_FILE = (".write_text", ".write_bytes", ".mkdir", ".touch", "os.write", "os.makedirs",
               "os.replace", "os.symlink", "os.link", "shutil.copy", "shutil.move", ".rename")
_HTTP_MODES = {"get": "read", "head": "read", "options": "read", "post": "write", "put": "write",
               "patch": "write", "delete": "mutate"}
_STRIPE_CALLS = frozenset(
    f"stripe.{resource.lower()}.{method}"
    for resource, methods in STRIPE_MONEY_CALLS.items()
    for method in methods
)


def _is_file_change(name, calls):
    """Whether *name* is one of *calls*: ``photos.remove`` is not ``os.remove``."""
    return any(s in name if s.startswith(".") else "." + s in "." + name for s in calls)


def _file_mode(name, call):
    """``mutate``, ``write`` or ``read`` for a file call, from its name and open mode."""
    if _is_file_change(name, _MUTATE_FILE):
        return "mutate"
    if _is_file_change(name, _WRITE_FILE):
        return "write"
    if _last(name) == "open":
        args = call.get("args") or []
        mode = (call.get("kwargs") or {}).get("mode", args[1] if len(args) > 1 else "r")
        if isinstance(mode, str) and any(ch in mode for ch in "wax+"):
            return "write"
    return "read"


def _http_mode(name, call=None):
    """The access mode an HTTP call's method implies, or ``None`` when it names none."""
    if name.endswith("urlopen"):
        return "read"
    last = _last(name)
    if last == "request" and call is not None:
        args = call.get("args") or []
        verb = (call.get("kwargs") or {}).get("method", args[0] if args else None)
        return _HTTP_MODES.get(verb.lower()) if isinstance(verb, str) else None
    return _HTTP_MODES.get(last)


def _request_verb_mode(call_node):
    """Access mode implied by a ``.request(method, ...)`` AST call node."""
    verb_node = _kwarg(call_node, "method")
    if verb_node is None and call_node.args:
        verb_node = call_node.args[0]
    verb = _literal_str(verb_node) if verb_node is not None else None
    return _HTTP_MODES.get(verb.lower()) if verb else None


def _urlopen_mode(call_node, doc, relative_imports=frozenset()):
    """Access mode for ``urlopen(...)``, reading ``Request(..., method=...)`` when literal."""
    target = _kwarg(call_node, "url")
    if target is None and call_node.args:
        target = call_node.args[0]
    if not isinstance(target, ast.Call):
        return "read"
    raw = _call_name(target)
    if raw.split(".", 1)[0] in relative_imports:
        return "read"
    qualified = _qualified(doc, raw)
    if qualified != "urllib.request.request":
        return "read"
    method_node = _kwarg(target, "method")
    if method_node is None and len(target.args) >= 6:
        method_node = target.args[5]
    if method_node is not None:
        verb = _literal_str(method_node)
        return _HTTP_MODES.get(verb.lower()) if verb else None
    data_node = _kwarg(target, "data")
    if data_node is None and len(target.args) >= 2:
        data_node = target.args[1]
    if data_node is not None and not (
        isinstance(data_node, ast.Constant) and data_node.value is None
    ):
        return "write"
    return "read"


def _local_http_modes(content, doc, relative_imports=frozenset()):
    """``{(line, name): mode}`` for ``urlopen(Request(...))`` and local HTTP clients.

    The name is part of the key: another HTTP call on the same line, such as
    ``requests.post(url, data=urlopen(other).read())``, keeps its own mode.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return {}
    rank = {"read": 1, "write": 2, "mutate": 3}

    def _pick(existing, candidate):
        if candidate is None:
            return existing
        if existing is None or rank.get(candidate, 0) > rank.get(existing, 0):
            return candidate
        return existing

    def _is_http_client_call(node):
        if not isinstance(node, ast.Call):
            return False
        raw = _call_name(node)
        if not raw or raw.split(".", 1)[0] in relative_imports:
            return False
        return _qualified(doc, raw) in _HTTP_CLIENT_CALLS

    modes = {}
    for function in ast.walk(tree):
        if not isinstance(function, _FUNCTION_NODES):
            continue
        nodes = list(ast.walk(function))
        client_vars = {}
        for node in nodes:
            if (isinstance(node, ast.Assign) and _is_http_client_call(node.value)
                    and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)):
                client_vars[node.targets[0].id] = (node.value.lineno, _call_name(node.value))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if (isinstance(item.optional_vars, ast.Name)
                            and _is_http_client_call(item.context_expr)):
                        client_vars[item.optional_vars.id] = (
                            item.context_expr.lineno, _call_name(item.context_expr))
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            raw = _call_name(node)
            if raw and _last(raw).lower() == "urlopen":
                mode = _urlopen_mode(node, doc, relative_imports)
                modes[node.lineno, raw] = _pick(modes.get((node.lineno, raw)), mode)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                var = node.func.value.id
                if var in client_vars:
                    attr = node.func.attr.lower()
                    mode = (_request_verb_mode(node) if attr == "request"
                            else _HTTP_MODES.get(attr))
                    if mode:
                        key = client_vars[var]
                        modes[key] = _pick(modes.get(key), mode)
    return modes


def _last(name):
    return str(name or "").rsplit(".", 1)[-1]


def _call_name(node):
    func = node.func if isinstance(node, ast.Call) else node
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def _literal_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _kwarg(call, key):
    return next((kw.value for kw in call.keywords if kw.arg == key), None)


def _refs(node):
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.List, ast.Tuple)):
        return [e.id for e in node.elts if isinstance(e, ast.Name)]
    return []


def _module_imports(tree):
    """Collect top-level ``import``, ``from ... import``, star-import modules, and local defs."""
    imports = {}
    from_imports = {}
    star_modules = set()
    local_defs = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                imports[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    if node.level == 0 and base:
                        star_modules.add(base)
                else:
                    local = alias.asname or alias.name
                    from_imports[local] = f"{base}.{alias.name}" if base else alias.name
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            local_defs.add(node.name)
    return imports, from_imports, star_modules, local_defs


def _matches_prefix(module_name, prefixes):
    return any(module_name == p or module_name.startswith(f"{p}.") for p in prefixes)


def _is_tool_base(base, imports, from_imports, star_modules, local_defs):
    name = _call_name(base)
    if not name:
        return False
    if _last(name) in TOOL_BASES:
        return True
    if "." in name:
        first, rest = name.split(".", 1)
        if first in from_imports:
            resolved = f"{from_imports[first]}.{rest}"
        elif first in imports:
            resolved = f"{imports[first]}.{rest}"
        else:
            resolved = name
    else:
        resolved = from_imports.get(name, name)
    if "." in resolved:
        module_part, attr = resolved.rsplit(".", 1)
        prefixes = _QUALIFIED_TOOL_BASES.get(attr)
        return bool(prefixes and _matches_prefix(module_part, prefixes))
    prefixes = _QUALIFIED_TOOL_BASES.get(resolved)
    return bool(
        prefixes
        and resolved not in local_defs
        and any(_matches_prefix(m, prefixes) for m in star_modules)
    )


def _class_tool_units(tree):
    imports, from_imports, star_modules, local_defs = _module_imports(tree)
    units = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and any(
            _is_tool_base(b, imports, from_imports, star_modules, local_defs)
            for b in node.bases
        ):
            declared = next((_literal_str(s.value) for s in node.body
                             if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None
                             and any(isinstance(t, ast.Name) and t.id == "name"
                                     for t in (s.targets if isinstance(s, ast.Assign)
                                               else [s.target]))), None)
            units.setdefault(node.name, declared or node.name)
    return units


def tool_class_units(content):
    """``{class_name: tool_name}`` for classes recognised as agent tools."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return {}
    return _class_tool_units(tree)


#: Statements, and the parts of ``try`` and ``match`` that hold statements.
_STATEMENT_NODES = (ast.stmt, ast.excepthandler, ast.match_case)


def _inner_statements(node):
    """The statements in the blocks of an ``if``, ``with``, ``try`` and the like."""
    return [child for child in ast.iter_child_nodes(node) if isinstance(child, _STATEMENT_NODES)]


def tool_units(content):
    """``{unit: tool_name}``: functions and classes this source registers as tools.

    A unit is a module-level function name, or a class name whose every
    method belongs to the tool. Unparseable source has none.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return {}
    functions = {n.name for n in tree.body if isinstance(n, _FUNCTION_NODES)}
    units = _class_tool_units(tree)
    imports, from_imports = _module_imports(tree)[:2]

    def is_tool_decorator(raw):
        if _last(raw) in TOOL_DECORATORS:
            return True
        first, sep, rest = raw.partition(".")
        qualified = f"{from_imports.get(first) or imports.get(first) or first}{sep}{rest}"
        package = _QUALIFIED_TOOL_DECORATORS.get(_last(qualified))
        return package is not None and qualified.startswith(f"{package}.")

    def add(unit, name=None):
        if unit in functions:
            units.setdefault(unit, name or unit)

    def decorated_name(node):
        for dec in node.decorator_list:
            if not is_tool_decorator(_call_name(dec)):
                continue
            if isinstance(dec, ast.Call):
                return _literal_str(_kwarg(dec, "name")) or (
                    _literal_str(dec.args[0]) if dec.args else None) or node.name
            return node.name
        return None

    def collect_nested(body_nodes, outer_prefix, nested_found):
        for inner in body_nodes:
            if isinstance(inner, _FUNCTION_NODES):
                qual = f"{outer_prefix}.{inner.name}"
                name = decorated_name(inner)
                if name is not None:
                    nested_found.append((qual, name, inner))
                collect_nested(inner.body, qual, nested_found)
            elif isinstance(inner, ast.ClassDef):
                collect_nested(inner.body, f"{outer_prefix}.{inner.name}", nested_found)
            else:
                collect_nested(_inner_statements(inner), outer_prefix, nested_found)

    nested_found = []
    for node in tree.body:
        if isinstance(node, _FUNCTION_NODES):
            name = decorated_name(node)
            if name is not None:
                add(node.name, name)
            collect_nested(node.body, node.name, nested_found)
        elif isinstance(node, ast.ClassDef) and node.name not in units:
            # Semantic Kernel plugins register decorated methods, not the
            # class. Each method is its own unit, keyed as the semantic
            # document names its calls ("Class.method"), so an undecorated
            # method of the same class stays unattributed.
            for method in node.body:
                if not isinstance(method, _FUNCTION_NODES):
                    continue
                name = decorated_name(method)
                if name is not None:
                    units.setdefault(f"{node.name}.{method.name}", name)
                collect_nested(method.body, f"{node.name}.{method.name}", nested_found)

    # Disambiguate nested tools that share the same tool name as another tool
    # in the same file so neither tool is lost silently.
    name_counts = {}
    for name in units.values():
        name_counts[name] = name_counts.get(name, 0) + 1
    for _, name, _ in nested_found:
        name_counts[name] = name_counts.get(name, 0) + 1
    for qual, name, _ in nested_found:
        units.setdefault(qual, qual if name_counts.get(name, 0) > 1 else name)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        short = _last(_call_name(node))
        if short == "ToolNode" and node.args:
            for ref in _refs(node.args[0]):
                add(ref)
        elif short in TOOL_CONSTRUCTORS:
            target = next((_kwarg(node, k) for k in _FUNCTION_KWARGS
                           if _kwarg(node, k) is not None), None)
            if target is None and node.args:
                target = node.args[0]
            for ref in _refs(target) if isinstance(target, ast.Name) else []:
                add(ref, _literal_str(_kwarg(node, "name")))
        tools = _kwarg(node, "tools")
        if tools is not None:
            for ref in _refs(tools):
                if ref in functions:
                    add(ref)
    return units


def owning_tool(call, units):
    """The tool name owning a semantic-document call, or ``None``."""
    owner = call.get("function")
    if not owner:
        return None
    if owner in units:
        return units[owner]
    cls = owner.split(".", 1)[0]
    return units.get(cls) if "." in owner else None


def _email_imported(doc, relative_imports=frozenset()):
    """True when the file imports an outbound email package (not relatively)."""
    for local, module in doc.imports.items():
        if local not in relative_imports and _matches_prefix(module, _EMAIL_PACKAGES):
            return True
    for local, target in doc.from_imports.items():
        if local not in relative_imports and _matches_prefix(target, _EMAIL_PACKAGES):
            return True
    return False


def _is_email_call(doc, call_name, relative_imports=frozenset()):
    """True for import-resolved outbound email calls."""
    first = call_name.split(".", 1)[0]
    if first in relative_imports:
        return False
    return _qualified(doc, call_name) in _EMAIL_CALLS


def _in_function(call, lambdas):
    return bool(call.get("function")) or (call["name"], call.get("line")) in lambdas


def _qualified(doc, name):
    """``name`` in lower case with its first part replaced by what it imports.

    ``pickle.loads`` is ``app.store.pickle.loads`` after ``from app.store
    import pickle``, and ``mysql.connect`` is ``mysql.connector.connect``
    after ``import mysql.connector as mysql``.
    """
    first, sep, rest = name.partition(".")
    module = doc.imports.get(first)
    if first in doc.from_imports:
        name = f"{doc.from_imports[first]}{sep}{rest}"
    elif module and sep and not name.startswith(f"{module}."):
        name = f"{module}.{rest}"
    elif not module:
        name = resolve_symbol(doc, name) or name
    return name.lower()


def _is_browser_call(doc, call_name, relative_imports=frozenset(), import_graph=None):
    """True for a Selenium or Playwright start, not one from the project's own module."""
    if call_name.split(".", 1)[0] in relative_imports:
        return False
    qualified = _qualified(doc, call_name)
    return qualified in _BROWSER_CALLS and not (
        import_graph and import_graph.resolve_symbol(qualified))


def _is_unsafe_load(doc, call):
    """True for a pickle-style load, or a YAML load with an unsafe loader."""
    name = _qualified(doc, call["name"])
    if name in _UNSAFE_LOAD:
        return True
    if name not in ("yaml.load", "yaml.load_all"):
        return False
    loader = (call.get("kwargs") or {}).get("Loader")
    if loader is None:
        args = call.get("args") or []
        loader = args[1] if len(args) > 1 else None
    if isinstance(loader, tuple) and len(loader) == 2 and loader[0] in ("ref", "call"):
        return _qualified(doc, loader[1]) in _UNSAFE_YAML_LOADERS
    return False


def _module_openings(tree, doc, opening_calls, relative_imports=frozenset()):
    """``{name: opening call}`` for connections or clients opened at the top of the file.

    ``opening_calls`` holds the qualified names of the calls that count.

    The last top-level binding of a name wins, so a name rebound to
    something else, imported or redefined no longer counts. A plain alias
    (``db = conn``) does.
    """
    opened = {}
    for node in tree.body:
        targets, value = [], None
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets, value = [node.target.id], node.value
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                opened.pop(alias.asname or alias.name.split(".", 1)[0], None)
            continue
        elif isinstance(node, (*_FUNCTION_NODES, ast.ClassDef)):
            opened.pop(node.name, None)
            continue
        else:
            continue
        opening = None
        if (isinstance(value, ast.Call)
                and _call_name(value).split(".", 1)[0] not in relative_imports
                and _qualified(doc, _call_name(value)) in opening_calls):
            opening = _call_name(value)
        elif isinstance(value, ast.Name):
            opening = opened.get(value.id)
        for name in targets:
            if opening:
                opened[name] = opening
            else:
                opened.pop(name, None)
    return opened


def _parameter_names(args):
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return names


def _bound_names(node):
    """Names bound in one function body, not counting nested scopes."""
    bound, declared_global = set(), set()

    def visit(child):
        if isinstance(child, (*_FUNCTION_NODES, ast.ClassDef)):
            bound.add(child.name)
            return
        if isinstance(child, ast.Lambda):
            return
        if isinstance(child, ast.Global):
            declared_global.update(child.names)
            return
        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            bound.add(child.id)
        elif isinstance(child, (ast.Import, ast.ImportFrom)):
            bound.update(a.asname or a.name.split(".", 1)[0] for a in child.names)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            bound.add(child.name)
        for grandchild in ast.iter_child_nodes(child):
            visit(grandchild)

    for statement in node.body:
        visit(statement)
    return bound - declared_global


def _free_uses(node, bound):
    """``{name: first line}`` loaded in a tool body but not bound there."""
    uses = {}

    def visit(child, scope):
        if isinstance(child, _FUNCTION_NODES):
            inner = scope | _parameter_names(child.args) | _bound_names(child)
            for statement in child.body:
                visit(statement, inner)
            return
        if isinstance(child, ast.Lambda):
            visit(child.body, scope | _parameter_names(child.args))
            return
        if isinstance(child, ast.ClassDef):
            for statement in child.body:
                visit(statement, scope)
            return
        if (isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load)
                and child.id not in scope):
            uses.setdefault(child.id, child.lineno)
        for grandchild in ast.iter_child_nodes(child):
            visit(grandchild, scope)

    visit(node, bound)
    return uses


def _nested_functions(tree):
    """``{qualified name: [(function, names bound around it)]}`` for every function.

    A class holds its methods, as in ``units``. What a class body binds is
    not visible in its methods, so it is not counted as bound around them.
    """
    found = {}

    def collect(nodes, prefix, outer):
        for node in nodes:
            if isinstance(node, _FUNCTION_NODES):
                qual = f"{prefix}{node.name}"
                found.setdefault(qual, []).append((node, outer))
                collect(node.body, f"{qual}.",
                        outer | _parameter_names(node.args) | _bound_names(node))
            elif isinstance(node, ast.ClassDef):
                qual = f"{prefix}{node.name}"
                found.setdefault(qual, []).extend(
                    (m, outer) for m in node.body if isinstance(m, _FUNCTION_NODES))
                collect(node.body, f"{qual}.", outer)
            else:
                collect(_inner_statements(node), prefix, outer)

    collect(tree.body, "", frozenset())
    return found


def _tool_functions(tree, units, helper_tools):
    """Yield ``(tool name, [(function, names that are not the file's own there)])``.

    First each tool's own functions, then the same-file helpers it reaches.
    """
    nodes = {}
    for node in tree.body:
        if isinstance(node, _FUNCTION_NODES):
            nodes[node.name] = [(node, frozenset())]
        elif isinstance(node, ast.ClassDef):
            methods = [n for n in node.body if isinstance(n, _FUNCTION_NODES)]
            nodes[node.name] = [(n, frozenset()) for n in methods]
            nodes.update({f"{node.name}.{n.name}": [(n, frozenset())] for n in methods})
    # Only a tool defined inside a function needs the names bound around it.
    nested = _nested_functions(tree) if units.keys() - nodes.keys() else {}
    helpers = _module_helpers(tree) if helper_tools else {}
    found = [(tool, nodes.get(unit) or nested.get(unit, [])) for unit, tool in units.items()]
    found += [(tool, [(helpers[helper], frozenset())])
              for helper, tools in (helper_tools or {}).items() for tool in tools]
    for tool, functions in found:
        yield tool, [(node, outer | _parameter_names(node.args) | _bound_names(node))
                     for node, outer in functions]


def _shared_connection_capabilities(content, doc, units, framework, path, helper_tools=None):
    """Database access for tools using a connection opened at file top level.

    A use in a same-file helper counts for each tool of ``helper_tools`` that
    reaches it, with the line in the helper.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return []
    connections = _module_openings(tree, doc, _DATABASE_CALLS)
    if not connections:
        return []
    caps = []
    for tool, functions in _tool_functions(tree, units, helper_tools):
        uses = {}
        for node, bound in functions:
            for name, line in _free_uses(node, bound).items():
                uses.setdefault(name, line)
        for name in sorted(connections.keys() & uses.keys()):
            caps.append(make_capability(
                "databases", "Databases", framework, connections[name],
                confidence=0.9, risk_weight=1.2, access_mode="write",
                tool_identity=make_tool_identity("tool", tool, framework,
                                                 source_path=path),
                line=uses[name]))
    return caps


def _stripe_imported(doc, relative_imports=frozenset()):
    """True when the file imports third-party ``stripe`` (not via relative import)."""
    for local, module in doc.imports.items():
        if local not in relative_imports and (module == "stripe" or module.startswith("stripe.")):
            return True
    for local, target in doc.from_imports.items():
        if local not in relative_imports and target.startswith("stripe."):
            return True
    return False


def _body_ast_context(doc, content):
    """Collect lambda calls, relative imports, and ``StripeClient`` bindings in one pass."""
    tree = ast.parse(content)
    lambdas = set()
    relative_imports = set()
    client_assigns = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Lambda):
            for call in ast.walk(node.body):
                if isinstance(call, ast.Call):
                    lambdas.add((_call_name(call), call.lineno))
        elif isinstance(node, ast.ImportFrom) and node.level > 0:
            for alias in node.names:
                if alias.name != "*":
                    relative_imports.add(alias.asname or alias.name)
        elif (isinstance(node, (ast.Assign, ast.AnnAssign))
                and isinstance(node.value, ast.Call)):
            client_assigns.append(node)
    stripe_clients = set()
    if _stripe_imported(doc, relative_imports):
        for node in client_assigns:
            called = _call_name(node.value)
            if not called or called.split(".", 1)[0] in relative_imports:
                continue
            if _qualified(doc, called) != "stripe.stripeclient":
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    stripe_clients.add(target.id)
                elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                    stripe_clients.add(f"{target.value.id}.{target.attr}")
    return lambdas, stripe_clients, relative_imports


def _is_payment_call(doc, call_name, stripe_clients=frozenset(), relative_imports=frozenset()):
    """True for import-resolved Stripe calls that move money."""
    first = call_name.split(".", 1)[0]
    if first in relative_imports:
        return False
    qualified = _qualified(doc, call_name)
    base, dot, method = qualified.rpartition(".")
    if not dot:
        return False
    method = method.removesuffix("_async")
    if f"{base}.{method}" in _STRIPE_CALLS:
        return True
    parts = qualified.split(".")
    if (len(parts) >= 4 and parts[0] == "stripe" and parts[1] == "stripeclient"
            and method in STRIPE_CLIENT_SERVICES.get(parts[-2], ())):
        return True
    raw_parts = call_name.split(".")
    if len(raw_parts) >= 3 and (
        raw_parts[0] in stripe_clients or ".".join(raw_parts[:2]) in stripe_clients
    ):
        raw_method = raw_parts[-1].removesuffix("_async")
        return raw_method in STRIPE_CLIENT_SERVICES.get(raw_parts[-2], ())
    return False


def _shared_http_capabilities(content, doc, units, framework, path,
                              relative_imports=frozenset(), helper_tools=None):
    """External API access for tools using a client opened at file top level.

    ``helper_tools`` counts as in :func:`_shared_connection_capabilities`.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return []
    clients = _module_openings(tree, doc, _HTTP_CLIENT_CALLS, relative_imports)
    if not clients:
        return []
    caps = []
    for tool, functions in _tool_functions(tree, units, helper_tools):
        seen = set()
        for node, bound in functions:
            _visit_shared_http(node, node, bound, clients, seen, caps,
                               tool, framework, path)
    return caps


def _visit_shared_http(child, owner, scope, clients, seen, caps,
                       tool, framework, path):
    """Walk one tool body, recording calls on a shared HTTP client."""
    if isinstance(child, _FUNCTION_NODES) and child is not owner:
        inner = scope | _parameter_names(child.args) | _bound_names(child)
        for statement in child.body:
            _visit_shared_http(statement, owner, inner, clients, seen, caps,
                               tool, framework, path)
        return
    if isinstance(child, ast.Lambda):
        _visit_shared_http(child.body, owner, scope | _parameter_names(child.args),
                           clients, seen, caps, tool, framework, path)
        return
    if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
        base = child.func.value
        method = child.func.attr.lower()
        if (isinstance(base, ast.Name) and base.id in clients
                and base.id not in scope):
            mode = (_request_verb_mode(child) if method == "request"
                    else _HTTP_MODES.get(method))
            key = (base.id, method, mode)
            if mode and key not in seen:
                seen.add(key)
                caps.append(make_capability(
                    "external_apis", "External APIs", framework,
                    f"{base.id}.{method}", confidence=0.85,
                    access_mode=mode,
                    tool_identity=make_tool_identity(
                        "tool", tool, framework, source_path=path),
                    line=child.lineno))
    for grandchild in ast.iter_child_nodes(child):
        _visit_shared_http(grandchild, owner, scope, clients, seen, caps,
                           tool, framework, path)


def _is_boto3_session_call(doc, node, relative_imports=frozenset()):
    if not isinstance(node, ast.Call):
        return False
    called = _call_name(node)
    if not called or called.split(".", 1)[0] in relative_imports:
        return False
    return _qualified(doc, called) in _BOTO3_SESSION_CALLS


def _boto3_session_bindings(content, doc, relative_imports=frozenset()):
    """``{unit_key: set[var_name]}`` of variables bound to ``boto3.Session()``.

    Tracks module-level bindings under ``None`` and per-function bindings
    under the function name (or ``Class.method``), dropping any module-level
    name shadowed by a parameter or rebound to a non-session value.
    """
    tree = ast.parse(content)
    module_sessions = _module_openings(tree, doc, _BOTO3_SESSION_CALLS, relative_imports)
    bindings = {None: set(module_sessions)}

    def collect(func_node, key):
        params = _parameter_names(func_node.args)
        local_sessions = set(module_sessions) - params
        local_non_sessions = set()
        for child in ast.walk(func_node):
            if child is func_node:
                continue
            if isinstance(child, (ast.Assign, ast.AnnAssign)):
                targets = child.targets if isinstance(child, ast.Assign) else [child.target]
                is_session = _is_boto3_session_call(doc, child.value, relative_imports)
                for target in targets:
                    if not isinstance(target, ast.Name):
                        continue
                    if is_session or (
                        isinstance(child.value, ast.Name)
                        and child.value.id in local_sessions
                        and child.value.id not in local_non_sessions
                    ):
                        local_sessions.add(target.id)
                    else:
                        local_non_sessions.add(target.id)
                        local_sessions.discard(target.id)
        bindings[key] = local_sessions

    for node in tree.body:
        if isinstance(node, _FUNCTION_NODES):
            collect(node, node.name)
        elif isinstance(node, ast.ClassDef):
            for method in node.body:
                if isinstance(method, _FUNCTION_NODES):
                    collect(method, f"{node.name}.{method.name}")
    return bindings


def _boto3_service(doc, call, relative_imports=frozenset(), boto3_sessions=None):
    """The literal service name of a ``boto3`` client or resource creation, or ``None``."""
    name = call["name"]
    if name.split(".", 1)[0] in relative_imports:
        return None
    is_factory = _qualified(doc, name) in _BOTO3_CLIENT_CALLS
    if not is_factory and boto3_sessions:
        base, dot, attr = name.rpartition(".")
        func_key = call.get("function")
        func_sessions = (
            boto3_sessions[func_key]
            if func_key in boto3_sessions
            else boto3_sessions.get(None, ())
        )
        is_factory = bool(dot and attr in ("client", "resource") and base in func_sessions)
    if not is_factory:
        return None
    args = call.get("args") or []
    service = (call.get("kwargs") or {}).get(
        "service_name", args[0] if args else None)
    return service if isinstance(service, str) else None


def _is_cloud_storage(doc, call, relative_imports=frozenset(), boto3_sessions=None):
    name = call["name"]
    if name.split(".", 1)[0] in relative_imports:
        return False
    return (_qualified(doc, name) in _CLOUD_STORAGE_CLIENT_CALLS
            or _boto3_service(doc, call, relative_imports, boto3_sessions) == "s3")


def _created_service(node):
    """The service of a ``.client("s3")`` / ``.resource("s3")`` call in the AST, or ``None``.

    Import resolution is checked separately; this only finds the call so
    the uses of its result can set the access mode.
    """
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
    if name not in ("client", "resource"):
        return None
    service = None
    if node.args and isinstance(node.args[0], ast.Constant):
        service = node.args[0].value
    for keyword in node.keywords:
        if keyword.arg == "service_name" and isinstance(keyword.value, ast.Constant):
            service = keyword.value.value
    return service if isinstance(service, str) else None


def _is_s3_creation(node):
    return _created_service(node) == "s3"


def _s3_read_method(method):
    return (method in _S3_READ_METHODS
            or method.startswith(("get_", "list_", "head_")))


def _cloud_access_modes(content):
    """``{line: mode}`` for S3 client creations, from how the client is used.

    ``read`` only when every use of the client is a direct call of a
    read method, and ``write`` for everything else: returning the
    client, passing it on, taking a method off it, going through
    ``meta.client`` or a resource, or calling anything else. That is
    the safe direction for a security report.
    """
    modes = {}
    for function in ast.walk(ast.parse(content)):
        if not isinstance(function, _FUNCTION_NODES):
            continue
        nodes = list(ast.walk(function))
        # The clients and names on which a read method is called directly.
        read = {id(n.func.value) for n in nodes
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and _s3_read_method(n.func.attr)}
        names = {}
        for node in nodes:
            if (isinstance(node, ast.Assign) and _is_s3_creation(node.value)
                    and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)):
                names[id(node.value)] = node.targets[0].id
        for node in nodes:
            if not _is_s3_creation(node):
                continue
            uses = [n for n in nodes if isinstance(n, ast.Name)
                    and isinstance(n.ctx, ast.Load)
                    and n.id == names.get(id(node))]
            only_reads = id(node) in read or uses and all(
                id(n) in read for n in uses)
            # Of several clients on one line, or views of one, ``write`` wins.
            if modes.get(node.lineno) != "write":
                modes[node.lineno] = "read" if only_reads else "write"
    return modes


def _aws_method_mode(service, method):
    """The access one client method gives; a method that is not known to read is ``mutate``."""
    if method in _AWS_EXECUTE_METHODS.get(service, ()):
        return "execute"
    if method.startswith(_AWS_READ_PREFIXES) and method not in _AWS_CREDENTIAL_METHODS:
        return "read"
    return "mutate"


def _aws_access_modes(content):
    """``{(line, service): mode}`` for clients of :data:`_AWS_SERVICE_MODES`.

    The mode is the strongest one among the uses of the client in the
    function. A method counts as what it does, and the client itself,
    returned or passed on, as the access of its service.
    """
    modes = {}
    for function in ast.walk(ast.parse(content)):
        if not isinstance(function, _FUNCTION_NODES):
            continue
        nodes = list(ast.walk(function))
        attributes = {id(n.value): n.attr for n in nodes if isinstance(n, ast.Attribute)}
        names = {}
        for node in nodes:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if all(isinstance(t, ast.Name) for t in targets):
                    names[id(node.value)] = {t.id for t in targets}
        for node in nodes:
            service = _created_service(node)
            if service not in _AWS_SERVICE_MODES:
                continue
            uses = [node]
            if id(node) in names:
                uses = [n for n in nodes if isinstance(n, ast.Name)
                        and isinstance(n.ctx, ast.Load) and n.id in names[id(node)]]
            used = []
            for use in uses:
                method = attributes.get(id(use))
                if method is None:
                    used.append(_AWS_SERVICE_MODES[service])
                # ``except iam.exceptions.NoSuchEntityException`` uses no access.
                elif method != "exceptions":
                    used.append(_aws_method_mode(service, method))
            key = (node.lineno, service)
            modes[key] = max_access_mode(
                [modes.get(key), *(used or [_AWS_SERVICE_MODES[service]])])
    return modes


def _nested_tool_context(content, units):
    """Return ``(call_owners, unit_lines)`` for nested tool units in ``units``."""
    nested_keys = {u for u in units if u.count(".") >= 1}
    if not nested_keys:
        return {}, {}
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return {}, {}

    call_owners = {}
    unit_lines = {}

    def walk_body(body_nodes, prefix, active_unit):
        for node in body_nodes:
            if isinstance(node, _FUNCTION_NODES):
                qual = f"{prefix}.{node.name}"
                next_unit = qual if qual in nested_keys else active_unit
                if qual in nested_keys:
                    unit_lines[qual] = node.lineno
                walk_body(node.body, qual, next_unit)
            elif isinstance(node, ast.ClassDef):
                walk_body(node.body, f"{prefix}.{node.name}", active_unit)
            else:
                walk_body(_inner_statements(node), prefix, active_unit)
                if active_unit is None:
                    continue
                for part in ast.iter_child_nodes(node):
                    if isinstance(part, _STATEMENT_NODES):
                        continue
                    for child in ast.walk(part):
                        if isinstance(child, ast.Call):
                            call_owners[(_call_name(child.func), child.lineno)] = active_unit

    for top in tree.body:
        if isinstance(top, _FUNCTION_NODES):
            walk_body(top.body, top.name, None)
        elif isinstance(top, ast.ClassDef):
            for member in top.body:
                if isinstance(member, _FUNCTION_NODES):
                    walk_body(member.body, f"{top.name}.{member.name}", None)

    return call_owners, unit_lines


#: How many calls a tool is followed through, as for JavaScript tools.
MAX_HELPER_DEPTH = 3


def _rebound_names(nodes):
    """Names that *nodes* and everything inside them bind in any way."""
    names = set()
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                names.add(node.id)
            elif isinstance(node, (*_FUNCTION_NODES, ast.ClassDef, ast.ExceptHandler,
                                   ast.MatchAs, ast.MatchStar)):
                names.add(node.name)
            elif isinstance(node, ast.MatchMapping):
                names.add(node.rest)
            elif isinstance(node, ast.arg):
                names.add(node.arg)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                names.update(a.asname or a.name.split(".", 1)[0] for a in node.names)
    return names


def _module_helpers(tree):
    """``{name: node}`` for top-level functions whose name means nothing else in the file."""
    functions = {}
    other = set()

    def collect(nodes, top):
        for node in nodes:
            if isinstance(node, (*_FUNCTION_NODES, ast.ClassDef)):
                if top and isinstance(node, _FUNCTION_NODES) and node.name not in functions:
                    functions[node.name] = node
                else:
                    other.add(node.name)
                continue
            inner = _inner_statements(node)
            collect(inner, False)
            other.update(_rebound_names([node] if not inner else [
                part for part in ast.iter_child_nodes(node)
                if not isinstance(part, _STATEMENT_NODES)]))

    collect(tree.body, True)
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            other.update(node.names)
    return {name: node for name, node in functions.items() if name not in other}


def _helper_to_tools(content, units, max_depth=MAX_HELPER_DEPTH):
    """``{helper: sorted tool names}`` for same-file helpers the tools call.

    Follows calls by bare name to module-level functions, at most *max_depth*
    deep. A name that is bound again, in the file or around the call, is not
    the helper. Calls of a tool defined inside a function belong to that tool.
    """
    if not units:
        return {}
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return {}

    helpers = _module_helpers(tree)
    scopes = {}

    def collect(nodes, prefix, outer):
        for node in nodes:
            if isinstance(node, _FUNCTION_NODES):
                qual = f"{prefix}{node.name}"
                scopes.setdefault(qual, []).append((node, outer))
                collect(node.body, f"{qual}.", outer | _rebound_names([node.args, *node.body]))
            elif isinstance(node, ast.ClassDef):
                qual = f"{prefix}{node.name}"
                scopes.setdefault(qual, []).extend(
                    (m, outer) for m in node.body if isinstance(m, _FUNCTION_NODES))
                collect(node.body, f"{qual}.", outer)
            else:
                collect(_inner_statements(node), prefix, outer)

    collect(tree.body, "", frozenset())
    tool_nodes = {id(node) for unit in units for node, _ in scopes.get(unit, ())}

    def callees(function, outer):
        hidden = outer | _rebound_names([function.args, *function.body])
        found = []
        pending = list(function.body)
        while pending:
            node = pending.pop()
            if id(node) in tool_nodes:
                continue
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in helpers and node.func.id not in hidden):
                found.append(node.func.id)
            pending.extend(ast.iter_child_nodes(node))
        return found

    edges = {name: callees(node, frozenset()) for name, node in helpers.items()}
    owners = {}
    for unit, tool_name in units.items():
        reached = {name for node, outer in scopes.get(unit, ()) for name in callees(node, outer)}
        seen = {unit}
        for _ in range(max_depth):
            reached -= seen
            seen |= reached
            for name in reached:
                if name not in units:
                    owners.setdefault(name, set()).add(tool_name)
            reached = {callee for name in reached for callee in edges[name]}
    return {helper: sorted(names) for helper, names in owners.items()}


def body_capabilities(doc, units, framework, path, lambdas=frozenset(),
                      stripe_clients=frozenset(), relative_imports=frozenset(),
                      cloud_modes=None, http_modes=None, boto3_sessions=None,
                      aws_modes=None, nested_call_owners=None, helper_tools=None,
                      import_graph=None):
    """Capabilities of the shell, code, database, cloud, email, payment, messaging,
    browser, file and HTTP calls in bodies.

    A call in a tool's body carries that tool's identity. A call in a
    same-file helper that tools reach carries the identity of each of them,
    with the line in the helper. A call in any other function or lambda
    carries none, so it is unattributed.
    """
    caps = []
    ssh_imported = any(
        module == package or module.startswith(f"{package}.")
        for module in (*doc.imports.values(), *doc.from_imports.values())
        for package in _SSH_PACKAGES)
    email_imported = _email_imported(doc, relative_imports)
    stripe_imported = _stripe_imported(doc, relative_imports)
    for call in doc.calls:
        nested_unit = (
            nested_call_owners.get((call["name"], call.get("line")))
            if nested_call_owners else None
        )
        tool = units.get(nested_unit) if nested_unit else owning_tool(call, units)
        if tool is None and not _in_function(call, lambdas):
            continue
        owners = [tool] if tool is not None else (
            (helper_tools or {}).get(call.get("function")) or [None])
        start = len(caps)
        name = (resolve_symbol(doc, call["name"]) or call["name"]).lower()
        identities = [None if owner is None else
                      make_tool_identity("tool", owner, framework, source_path=path)
                      for owner in owners]
        identity = identities[0]
        common = {"tool_identity": identity, "line": call.get("line")}
        if name in _CODE_EXEC or _is_unsafe_load(doc, call):
            caps.append(make_capability("code_exec", "Shell", framework, call["name"],
                                        confidence=0.9, risk_weight=1.6,
                                        access_mode="execute", **common))
        elif any(s in name for s in _SHELL) or _PROCESS_CALL_RE.search(name):
            caps.append(make_capability("shell_execution", "Shell", framework, call["name"],
                                        confidence=0.9, risk_weight=1.6,
                                        access_mode="execute", **common))
            pm = package_managers.call_capability(call, framework, tool_identity=identity)
            if pm:
                caps.append(pm)
        elif ssh_imported and _last(name) == "exec_command":
            caps.append(make_capability("shell_execution", "Shell", framework, call["name"],
                                        confidence=0.9, risk_weight=1.6,
                                        access_mode="execute", **common))
        elif _is_cloud_storage(doc, call, relative_imports, boto3_sessions):
            caps.append(make_capability(
                "cloud", "Cloud", framework, call["name"], confidence=0.9,
                risk_weight=1.2,
                access_mode=(cloud_modes or {}).get(call.get("line"), "write"),
                **common))
        elif (service := _boto3_service(doc, call, relative_imports,
                                        boto3_sessions)) in _AWS_SERVICE_MODES:
            caps.append(make_capability(
                "cloud", "Cloud", framework, call["name"], confidence=0.9,
                risk_weight=1.2,
                access_mode=(aws_modes or {}).get(
                    (call.get("line"), service), _AWS_SERVICE_MODES[service]),
                **common))
        elif (call["name"].split(".", 1)[0] not in relative_imports
              and _qualified(doc, call["name"]) in _DATABASE_CALLS):
            caps.append(make_capability("databases", "Databases", framework,
                                        call["name"], confidence=0.9, risk_weight=1.2,
                                        access_mode="write", **common))
        elif email_imported and _is_email_call(doc, call["name"], relative_imports):
            caps.append(make_capability("email", "Email", framework,
                                        call["name"], confidence=0.9, risk_weight=1.2,
                                        access_mode="write", **common))
        elif stripe_imported and _is_payment_call(
            doc, call["name"], stripe_clients, relative_imports
        ):
            caps.append(make_capability("payments", "Payments", framework,
                                        call["name"], confidence=0.9, risk_weight=1.6,
                                        access_mode="mutate", **common))
        elif (call["name"].split(".", 1)[0] not in relative_imports
              and _qualified(doc, call["name"]) in _MESSAGING_CALLS):
            caps.append(make_capability("messaging", "Messaging", framework,
                                        call["name"], confidence=0.9, risk_weight=1.0,
                                        access_mode="write", **common))
        elif _is_browser_call(doc, call["name"], relative_imports, import_graph):
            caps.append(make_capability("browser", "Browser", framework,
                                        call["name"], confidence=0.9, risk_weight=1.5,
                                        access_mode="execute", **common))
        elif is_file_call(name) or _is_file_change(name, _MUTATE_FILE + _WRITE_FILE):
            caps.append(make_capability("filesystem_access", "Filesystem", framework,
                                        call["name"], confidence=0.85, risk_weight=1.2,
                                        access_mode=_file_mode(name, call), **common))
        elif any(s in name for s in _HTTP):
            key = (call.get("line"), call["name"])
            mode = http_modes[key] if key in (http_modes or {}) else _http_mode(name, call)
            caps.append(make_capability("external_apis", "External APIs", framework,
                                        call["name"], confidence=0.85,
                                        access_mode=mode, **common))
        caps.extend({**cap, "tool_identity": other}
                    for cap in caps[start:] for other in identities[1:])
    return caps


def tool_records(units, doc, unit_lines=None):
    """Tool entries for a parser's ``tools`` list, one per registered unit."""
    unit_lines = unit_lines or {}
    return [{"name": name,
             "line": (doc.functions.get(unit) or doc.classes.get(unit)
                      or doc.classes.get(unit.split(".", 1)[0]) or {}).get("line")
                     or unit_lines.get(unit),
             "evidence": "tool_function"} for unit, name in units.items()]


#: Capabilities this module reports for function bodies; a parser's own
#: unattributed copy of one is dropped when every call behind it is in a
#: function body (it is now reported, with its line, from here).
#: ``databases`` is not listed: parsers report access that is not found here,
#: such as LlamaIndex's ``SQLDatabase``, and it must not be dropped.
BODY_CAPABILITIES = frozenset({"shell_execution", "code_exec", "filesystem_access",
                               "package_manager", "external_apis"})


def attach_tool_bodies(parsed, path, content, framework, as_names=False, units=None,
                       import_graph=None):
    """Add function-body capabilities and tool entries to one parser result, in place.

    ``units`` replaces :func:`tool_units` for a parser that finds its own.
    ``import_graph`` tells a project's own ``selenium.py`` from the package.
    """
    if units is None:
        units = tool_units(content)
    if not units:
        return parsed
    doc = build_semantic_document(path, content)
    lambdas, stripe_clients, relative_imports = _body_ast_context(doc, content)
    nested_owners, nested_lines = _nested_tool_context(content, units)
    module_level = {c["name"] for c in doc.calls if not _in_function(c, lambdas)}
    kept = [c for c in parsed.get("capabilities") or []
            if c.get("tool_identity") or c.get("name") not in BODY_CAPABILITIES
            or c.get("evidence") in module_level]
    boto3_sessions = _boto3_session_bindings(content, doc, relative_imports)
    helper_tools = _helper_to_tools(content, units)
    parsed["capabilities"] = dedupe_capabilities(
        kept + body_capabilities(doc, units, framework, path, lambdas,
                                 stripe_clients, relative_imports,
                                 _cloud_access_modes(content),
                                 _local_http_modes(content, doc, relative_imports),
                                 boto3_sessions, _aws_access_modes(content),
                                 nested_call_owners=nested_owners,
                                 helper_tools=helper_tools,
                                 import_graph=import_graph)
        + _shared_connection_capabilities(content, doc, units, framework, path,
                                          helper_tools)
        + _shared_http_capabilities(content, doc, units, framework, path,
                                    relative_imports, helper_tools))
    tools = parsed.setdefault("tools", [])
    as_strings = as_names or any(isinstance(t, str) for t in tools)
    known = {t if isinstance(t, str) else t.get("name") for t in tools if t}
    for record in tool_records(units, doc, nested_lines):
        if record["name"] not in known:
            tools.append(record["name"] if as_strings else record)
    return parsed
