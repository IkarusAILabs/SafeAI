"""The name an agent is given in the code.

Parsers list an agent under the call that creates it (``Agent``,
``initialize_agent``). Agent IDs, the registry and baselines are built on
that label, so it stays. The name the code gives is recorded next to it:

* ``declared_name``: the literal ``name`` (or CrewAI ``role``), else ``None``.
* ``declared_name_status``: ``literal``; ``unresolved`` when a name is or may
  be given but is only known at run time; ``absent`` when none is given.

A variable the agent is assigned to is not its name.

The same call gives the agent's own tools, see ``agent_tools``.

A record without ``declared_name_status`` from one of ``FRAMEWORKS`` is not
known to create an agent: ``build_agent()``, or a line of text. It stays in
``agent_models`` but gets no registry entry.
"""

from safeai.analysis.agent_tools import call_tools

#: Frameworks whose parsers say which listed records define an agent.
FRAMEWORKS = frozenset({
    "autogen", "crewai", "langchain", "microsoft_agent_framework", "openai_agents",
    "pydantic_ai",
})


def is_definition(framework, item):
    """Whether a record in ``agents`` is known to define an agent."""
    return (framework not in FRAMEWORKS or not isinstance(item, dict)
            or bool(item.get("declared_name_status")))


def possible_agents(agent_models, limit=5):
    """Calls named like an agent that are not known to create one.

    Returns ``{"count", "examples"}``. A call two parsers list counts once. A
    line of text has no line number and is not counted. Nor is a class such as
    ``LlmAgent(...)`` in a file where another parser lists agents by name.
    """
    known, found = set(), {}
    named = {str(model.get("file")) for model in agent_models or []
             if model.get("framework") not in FRAMEWORKS
             and (model.get("data") or {}).get("agents")}
    for model in agent_models or []:
        for item in (model.get("data") or {}).get("agents") or []:
            if not isinstance(item, dict) or not item.get("line"):
                continue
            name = str(item.get("name") or "")
            key = (str(model.get("file")), item["line"], name)
            if is_definition(model.get("framework"), item):
                known.add(key)
            elif (name.lower().endswith(("agent", "agentexecutor"))
                  and not (key[0] in named and name.rsplit(".", 1)[-1][:1].isupper())):
                found[key] = {"file": key[0], "line": item["line"], "name": name}
    items = [found[key] for key in sorted(found.keys() - known)]
    return {"count": len(items), "examples": items[:limit]}


def declared_name(call, resolved, packages=(), functions=(), methods=(),
                  keys=("name",), positional=False, unread=()):
    """Name and tool fields for an agent record, or ``{}`` if the call is not known to
    create an agent of this framework.

    An agent is created by a class whose name ends in ``Agent`` or by one of
    ``functions``, imported from ``packages`` (prefixes of the top package;
    empty when the parser has checked that), or by one of ``methods`` of an
    object. ``keys`` are the arguments that can hold the name, best first;
    with ``positional`` the first positional argument can too. ``unread``
    lists arguments that can hold the name where it is not read.
    """
    symbol = resolved or call["name"]
    last = symbol.rsplit(".", 1)[-1]
    imported = not packages or "." in symbol and symbol.startswith(tuple(packages))
    if not (imported and (last.endswith("Agent") or last in functions)
            or "." in symbol and last in methods):
        return {}
    tools = call_tools(call, last)
    kwargs = call.get("kwargs") or {}
    given = [kwargs[key] for key in keys if key in kwargs]
    if positional and "name" not in kwargs and call.get("args"):
        given.insert(0, call["args"][0])
    for value in given:
        if value == "<fstring>" or not isinstance(value, str):
            return {"declared_name": None, "declared_name_status": "unresolved", **tools}
        if value.strip():
            return {"declared_name": value.strip(), "declared_name_status": "literal", **tools}
    unknown = call.get("unpacked") or any(key in kwargs for key in unread)
    return {"declared_name": None,
            "declared_name_status": "unresolved" if unknown else "absent", **tools}
