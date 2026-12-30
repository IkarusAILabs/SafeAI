"""Research agent: reads local notes and summarises them."""

from agent_framework import Agent, tool


@tool
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


agent = Agent(
    client=None,
    name="researcher",
    instructions="Answer questions from the local notes.",
    tools=[read_notes],
)
