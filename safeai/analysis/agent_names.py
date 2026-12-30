"""The name an agent is given in the code.

Parsers list an agent under the call that creates it (``Agent``,
``initialize_agent``). Agent IDs, the registry and baselines are built on
that label, so it stays. The name the code gives is recorded next to it:

* ``declared_name``: the literal ``name`` (or CrewAI ``role``), else ``None``.
* ``declared_name_status``: ``literal``; ``unresolved`` when a name is or may
  be given but is only known at run time; ``absent`` when none is given.

A variable the agent is assigned to is not its name.
"""



def declared_name(call, resolved, packages=(), functions=(), methods=(),
                  keys=("name",), positional=False, unread=()):
    """Name fields for an agent record, or ``{}`` if the call is not known to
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
    kwargs = call.get("kwargs") or {}
    given = [kwargs[key] for key in keys if key in kwargs]
    if positional and "name" not in kwargs and call.get("args"):
        given.insert(0, call["args"][0])
    for value in given:
        if value == "<fstring>" or not isinstance(value, str):
            return {"declared_name": None, "declared_name_status": "unresolved"}
        if value.strip():
            return {"declared_name": value.strip(), "declared_name_status": "literal"}
    unknown = call.get("unpacked") or any(key in kwargs for key in unread)
    return {"declared_name": None,
            "declared_name_status": "unresolved" if unknown else "absent"}
