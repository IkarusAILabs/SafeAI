"""The part of an agent configuration that sets something up.

A description, a prompt or the agent's own name can mention ``http`` or
``azure`` without giving the agent any access. Adapters that infer
capabilities from words in a configuration search this text instead of the
whole file.
"""

# Keys whose values are written for a person or for the model.
_PROSE_KEYS = frozenset((
    "description", "desc", "title", "label", "summary", "notes", "comment",
    "instruction", "instructions", "prompt", "prompts", "system_prompt",
    "pre_prompt", "prompt_template", "opening_statement", "suggested_questions",
    "answer", "placeholder",
))
# A ``name`` below these keys is the name of a tool, which says what is used.
_TOOL_KEYS = frozenset(("tools", "actions", "plugins", "providers"))


def settings_text(data):
    """Return the keys and values of parsed YAML or JSON, without prose, lower-cased."""
    parts = []
    seen = set()  # YAML aliases can repeat a container, or put it inside itself
    stack = [(data, False)]
    while stack:
        value, in_tools = stack.pop()
        if isinstance(value, (dict, list)):
            if (id(value), in_tools) in seen:
                continue
            seen.add((id(value), in_tools))
        if isinstance(value, dict):
            for key, item in value.items():
                name = str(key).lower()
                if name in _PROSE_KEYS or (name == "name" and not in_tools):
                    continue
                parts.append(name)
                stack.append((item, in_tools or name in _TOOL_KEYS))
        elif isinstance(value, list):
            stack.extend((item, in_tools) for item in value)
        elif value is not None:
            parts.append(str(value).lower())
    return "\n".join(parts)
