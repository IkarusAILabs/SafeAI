"""Does an interpolated string reach a place where a model reads it?

``PROMPT_INJECTION`` matches lines of text, so a log line and a prompt looked
the same. :func:`prompt_strings` finds the f-strings and ``.format()`` calls
of a Python file that end up in a chat message, a prompt argument, a model
call, or a variable or function named as a prompt.

A string is followed through local variables, two steps at most, inside one
function. Text that passes through another function or file is not followed.
"""

import ast
import re
from collections import defaultdict
from typing import NamedTuple


class PromptString(NamedTuple):
    start: int
    end: int
    system: bool   # lands in system instructions, not in another prompt
    outside: bool  # an inserted value is named like text from outside
    where: str     # the place, for the finding's reason


#: Last word of a name that usually holds text from a user, a tool or a model.
#: A name is only a hint: it raises or lowers the severity, nothing more.
_OUTSIDE = frozenset({
    "input", "inputs", "request", "requests", "response", "responses", "query", "question",
    "message", "messages", "text", "content", "comment", "body", "email", "title", "description",
    "topic", "document", "documents", "transcript", "conversation", "history", "feedback",
    "output", "result", "results", "answer", "task",
})
#: Parts of a request or response that are not free text.
_METADATA = frozenset({
    "status_code", "status", "reason", "url", "method", "headers", "id", "request_id",
    "response_id", "type", "name", "path", "host", "elapsed", "usage", "model", "size", "shape",
    "dtype", "__name__", "__class__", "input_tokens", "output_tokens", "kind", "role", "port",
    "client",
})
#: ``prompt_tokens`` and ``prompt_path`` are not prompts.
_NOT_TEXT = frozenset({
    "tokens", "token", "count", "id", "ids", "name", "names", "path", "file", "files", "key",
    "keys", "len", "length", "hash", "version", "cost", "url", "dir", "type", "error", "cache",
    "label", "title", "field", "arn", "uri", "size", "index",
})
_MEASURES = frozenset({"len", "type", "id", "bool", "int", "float", "hash", "isinstance", "sum",
                       "count", "round"})
_PROMPT_ARGUMENTS = frozenset({
    "prompt", "system_prompt", "user_prompt", "system", "instructions", "instruction",
    "system_message", "user_message", "system_instruction", "messages", "contents",
})
_MESSAGE_CLASS = re.compile(
    r"(System|Developer|Human|User|Chat|Model|LLM|Instruction)\w*(Message|Prompt|PromptPart|Param)s?$"
    r"|^Message$|PromptTemplate$")
_SYSTEM = re.compile(r"system|developer|instruction", re.IGNORECASE)
_MODEL_METHODS = frozenset({
    "invoke", "ainvoke", "generate", "agenerate", "generate_content", "complete", "acomplete",
    "completion", "acompletion", "chat", "predict", "apredict", "ask", "call", "acall", "stream",
    "astream", "run", "arun", "run_sync", "run_streamed", "run_stream", "create", "send_message",
    "prompt", "query",
})
_MODEL_OBJECTS = frozenset({
    "llm", "model", "chat", "agent", "openai", "anthropic", "completions", "claude", "gemini",
    "gpt", "litellm", "runner", "chain", "responses",
})
_NOT_MODEL_OBJECTS = frozenset({"logger", "log", "session", "db", "subprocess"})
_TEXT_FIELDS = ("content", "text", "parts")
#: Calls that return the text they are given.
_TEXT_CALLS = frozenset({
    "dedent", "cleandoc", "indent", "strip", "lstrip", "rstrip", "replace", "join", "str",
    "format", "Content", "Part", "TextPart", "TextContent", "TextBlock", "from_text",
})
_TEXT_METHODS = ("strip", "lstrip", "rstrip", "replace", "join", "format")
_TRANSPARENT = (ast.JoinedStr, ast.FormattedValue, ast.BinOp, ast.IfExp, ast.BoolOp, ast.List,
                ast.Tuple, ast.Starred, ast.Await)
_MAX_VARIABLE_STEPS = 2


def _words(name):
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", name)]


def _last_word(name):
    return (_words(name) or [""])[-1]


def _leaf(node):
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else None


def _prompt_name(name):
    """``True`` for a system prompt name, ``False`` for another prompt, else ``None``."""
    words = _words(name)
    if not words or words[-1] in _NOT_TEXT:
        return None
    if {"instruction", "instructions"} & set(words) or {"prompt", "system"} <= set(words):
        return True
    if words[-2:] == ["system", "message"]:
        return True
    if {"prompt", "prompts"} & set(words) or words[-2:] in (["user", "message"], ["chat", "history"]):
        return False
    return False if words[-1] == "messages" and len(words) <= 2 else None


def _from_outside(expr):
    """Is this inserted value named like text from outside?"""
    if isinstance(expr, ast.Name):
        return _last_word(expr.id) in _OUTSIDE
    if isinstance(expr, ast.Attribute):
        if _last_word(expr.attr) in _OUTSIDE:
            return True
        if expr.attr in _METADATA or _last_word(expr.attr) in _NOT_TEXT:
            return False
        return _from_outside(expr.value)
    if isinstance(expr, ast.Subscript):
        key = expr.slice.value if isinstance(expr.slice, ast.Constant) else None
        if isinstance(key, str):
            if _last_word(key) in _OUTSIDE:
                return True
            if key in _METADATA:
                return False
        return _from_outside(expr.value)
    if isinstance(expr, ast.Call):
        name = _leaf(expr.func)
        if name in _MEASURES:
            return False
        if isinstance(expr.func, ast.Name) and name == "input":
            return True
        parts = [*expr.args, *(keyword.value for keyword in expr.keywords)]
        if isinstance(expr.func, ast.Attribute):
            parts.append(expr.func.value)
        return any(map(_from_outside, parts))
    if isinstance(expr, (ast.Compare, ast.Constant, ast.Lambda)):
        return False
    if isinstance(expr, ast.IfExp):
        return _from_outside(expr.body) or _from_outside(expr.orelse)
    return any(_from_outside(child) for child in ast.iter_child_nodes(expr)
               if isinstance(child, ast.expr))


def _is_model_call(call):
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in _MODEL_METHODS:
        return False
    words = set(_words(ast.unparse(call.func.value)))
    return bool(words & _MODEL_OBJECTS) and not words & _NOT_MODEL_OBJECTS


class _Source:
    """One parsed file. Every ``_reach*`` method returns ``(system, where)`` or ``None``."""

    def __init__(self, tree):
        self.parent, self.scope = {}, {}
        self.reads = defaultdict(list)
        stack = [(tree, tree)]
        while stack:
            node, scope = stack.pop()
            self.scope[node] = scope
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                self.reads[scope, node.id].append(node)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                scope = node
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
                stack.append((child, scope))

    def reach(self, node, steps=0):
        """Walk outwards from ``node`` until a model reads it or the text ends."""
        while (up := self.parent.get(node)) is not None:
            if isinstance(up, ast.keyword):
                call = self.parent[up]
                if not isinstance(call, ast.Call):
                    return None  # a class keyword
                if up.arg not in _TEXT_FIELDS or _MESSAGE_CLASS.search(_leaf(call.func) or ""):
                    return self._reach_argument(up.arg, call)
                up = call
            elif isinstance(up, ast.Dict):
                found, goes_on = self._reach_dict(up, node)
                if not goes_on:
                    return found
            elif isinstance(up, ast.Call):
                if up.func is node:
                    return None
                name = _leaf(up.func) or ""
                if name not in _TEXT_CALLS:
                    return self._reach_call(up, name, steps)
            elif isinstance(up, ast.Attribute):
                call = self.parent.get(up)
                if up.attr not in _TEXT_METHODS or not isinstance(call, ast.Call):
                    return None
                up = call
            elif isinstance(up, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                return self._reach_assignment(up, steps)
            elif isinstance(up, ast.Return):
                name = getattr(self.scope[up], "name", "")
                system = _prompt_name(name)
                return None if system is None else (system, f"the return value of {name}()")
            elif not isinstance(up, _TRANSPARENT):
                return None
            node = up
        return None

    @staticmethod
    def _reach_argument(argument, call):
        name = _leaf(call.func) or "a call"
        if argument in _PROMPT_ARGUMENTS:
            return bool(_SYSTEM.search(argument)), f"argument {argument}= of {name}()"
        if argument in _TEXT_FIELDS:
            return bool(_SYSTEM.search(name)), f"{name}()"
        if argument == "input" and _is_model_call(call):
            return False, f"argument input= of {name}()"
        return None

    @staticmethod
    def _reach_dict(node, value):
        """``(found, goes_on)``: a message, a prompt key, or a part of something larger."""
        items = {key.value: item for key, item in zip(node.keys, node.values)
                 if isinstance(key, ast.Constant)}
        key = next((name for name, item in items.items() if item is value), None)
        if key in _TEXT_FIELDS:
            if "role" not in items:
                return None, True
            role = getattr(items["role"], "value", None)
            if role in ("tool", "function", "assistant", "ai"):
                return None, False
            label = f"a message with role {role}" if isinstance(role, str) else "a chat message"
            return (role in ("system", "developer"), label), False
        if key in _PROMPT_ARGUMENTS and key not in ("system", "contents"):
            return (bool(_SYSTEM.search(key)), f"key {key}"), False
        return None, False

    def _reach_call(self, call, name, steps):
        if _MESSAGE_CLASS.search(name):
            return bool(_SYSTEM.search(name)), f"{name}()"
        if _is_model_call(call):
            return False, f"{name}()"
        if name in ("append", "extend", "insert") and isinstance(call.func, ast.Attribute):
            return self._reach_name(call.func.value, call, steps)
        return None

    def _reach_assignment(self, node, steps):
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            base = target.value if isinstance(target, ast.Subscript) else target
            if found := self._reach_name(base, node, steps):
                return found
        return None

    def _reach_name(self, target, site, steps):
        """The text is stored in ``target``: a prompt by name, or by its later use."""
        name = _leaf(target)
        if name is None:
            return None
        system = _prompt_name(name)
        if system is not None:
            return system, f"variable {name}"
        if not isinstance(target, ast.Name) or steps >= _MAX_VARIABLE_STEPS:
            return None
        for read in self.reads[self.scope[site], name]:
            if read.lineno >= site.lineno and (found := self.reach(read, steps + 1)):
                return found
        return None


def _inserted_values(node):
    if isinstance(node, ast.JoinedStr):
        values = [part.value for part in node.values if isinstance(part, ast.FormattedValue)]
    elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
          and node.func.attr == "format"):
        values = [*node.args, *(keyword.value for keyword in node.keywords)]
    else:
        return []
    return [value for value in values if not isinstance(value, ast.Constant)]


def prompt_strings(content):
    """The interpolated strings of a Python file that a model reads.

    ``None`` when the file does not parse, so that a caller can tell "nothing
    found" from "could not look".
    """
    # ``ast`` counts lines by newline only; ``splitlines`` also splits elsewhere.
    lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) != len(content.splitlines()) + (content[-1:] in ("\n", "\r")):
        return None
    try:
        source = _Source(ast.parse(content))
        found = []
        for node in source.scope:
            values = _inserted_values(node)
            if values and (place := source.reach(node)):
                found.append(PromptString(node.lineno, node.end_lineno, place[0],
                                          any(map(_from_outside, values)), place[1]))
        return found
    except (SyntaxError, ValueError, RecursionError):
        return None
