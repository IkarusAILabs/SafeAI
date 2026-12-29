"""Research agent: reads local notes and summarises them."""
from pydantic_ai import Agent

agent = Agent(name="researcher")


@agent.tool_plain
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()
