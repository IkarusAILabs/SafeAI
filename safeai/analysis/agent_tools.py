"""The tools an agent's own definition gives it.

A file can define several agents, and only some of them hold a given tool.
Each agent record gets:

* ``own_tools``: the tool names its definition lists;
* ``own_tools_status``: ``known`` when that is the whole list, ``partial``
  when the agent has or can have more, ``unknown`` when none could be read.

``known`` is a claim that nothing is missing, so it needs a plain list and no
other way in this file for an agent to get tools. An agent that gets tools
from another file is not noticed: this is a static reading of one file.
"""

import ast

from safeai.analysis.tool_bodies import tool_units

#: Classes and functions that add no tools of their own. Others, such as
#: ``SandboxAgent``, can bring some along.
_PLAIN = frozenset({
    "Agent", "AssistantAgent", "ChatAgent", "RealtimeAgent", "UserProxyAgent",
    "as_agent", "create_agent", "create_json_chat_agent", "create_openai_functions_agent",
    "create_openai_tools_agent", "create_react_agent", "create_self_ask_with_search_agent",
    "create_structured_chat_agent", "create_tool_calling_agent", "create_xml_agent",
    "initialize_agent",
})
#: Functions that can take their tools as a positional argument.
_POSITIONAL = frozenset(name for name in _PLAIN if name.islower()) - {"as_agent"}
#: Other arguments that give an agent tools, or a configuration that can.
_MORE = frozenset({
    "allow_code_execution", "allow_delegation", "apps", "builtin_tools", "capabilities", "code_execution_config",
    "config", "context_providers", "default_options", "from_repository", "function_map",
    "functions", "llm_config", "mcp_config", "mcp_servers", "mcps", "memory", "middleware",
    "multimodal", "plugins", "skills", "toolkits", "toolsets", "workbench",
})
#: Calls that give tools to an agent that exists already.
_REGISTER = frozenset({
    "add_tool", "add_tools", "register_for_execution", "register_for_llm", "register_function",
    "register_tool", "register_tools", "tool", "tool_plain", "toolset",
})
_CHANGE = frozenset({"append", "extend", "insert"})


def _names(value):
    """``(names, complete)`` of a literal tool list."""
    names, complete = [], True
    for item in value:
        name = None
        if isinstance(item, str):
            name = item
        elif isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[1], str):
            last = item[1].rsplit(".", 1)[-1]
            # ``SearchTool()`` is that tool; ``make_tools()`` can be any.
            if item[0] == "ref" or item[0] == "call" and last[:1].isupper():
                name = last
        if name and name != "<fstring>":
            names.append(name)
        else:
            complete = False
    return names, complete


def call_tools(call, last):
    """``own_tools`` fields for a call to ``last`` that defines an agent."""
    kwargs = call.get("kwargs") or {}
    args = call.get("args") or []
    names, complete = [], last in _PLAIN and not call.get("unpacked")
    if "tools" in kwargs:
        given = kwargs["tools"]
    elif last in _POSITIONAL and args:
        lists = [arg for arg in args if isinstance(arg, list)]
        given = lists[0] if len(lists) == 1 else None
    elif len(args) > 2:
        # Third in AutoGen's AssistantAgent and in the OpenAI Agents SDK.
        given = args[2]
        complete = complete and len(args) == 3
    else:
        given = []
    if isinstance(given, list):
        names, whole = _names(given)
        complete = complete and whole
    else:
        complete = False
    if any(key in kwargs and kwargs[key] is not False and kwargs[key] != [] for key in _MORE):
        complete = False
    return {"own_tools": sorted(set(names)),
            "own_tools_status": "known" if complete else "partial" if names else "unknown"}


def _gives_tools_later(tree):
    """Whether this file can give an agent tools outside its definition."""
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and node.attr == "tools"
                and isinstance(node.ctx, ast.Store)):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                isinstance(dec, ast.Attribute) and dec.attr in _REGISTER
                for dec in node.decorator_list):
            return True  # @agent.tool
        if not isinstance(node, ast.Call):
            continue
        func = node.func.value if isinstance(node.func, ast.Subscript) else node.func
        if isinstance(func, ast.Attribute):
            last = func.attr
            if last in _REGISTER:
                return True
            if (last in _CHANGE and isinstance(func.value, ast.Attribute)
                    and func.value.attr == "tools"):
                return True
        else:
            last = func.id if isinstance(func, ast.Name) else ""
            if last in _REGISTER - {"tool"}:
                return True
        # Tools given to a CrewAI task, a copy or a single run.
        if (last in ("Task", "clone", "run", "run_sync", "run_stream", "iter", "kickoff")
                and any(kw.arg in ("tools", "toolsets") for kw in node.keywords)):
            return True
    return False


def attach_own_tools(parsed, content):
    """Finish the ``own_tools`` fields of one parser result, in place.

    Function names become the names their tools are registered under, and
    ``known`` is withdrawn when the file can give agents more tools.
    """
    records = [a for a in parsed.get("agents") or []
               if isinstance(a, dict) and "own_tools_status" in a]
    if not records:
        return parsed
    try:
        later = _gives_tools_later(ast.parse(content))
    except (SyntaxError, ValueError, RecursionError):
        later = True
    units = tool_units(content)
    for record in records:
        record["own_tools"] = sorted({units.get(name) or name for name in record["own_tools"]})
        if later and record["own_tools_status"] == "known":
            record["own_tools_status"] = "partial" if record["own_tools"] else "unknown"
    return parsed
