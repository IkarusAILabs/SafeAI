"""Research agent: reads local notes and summarises them."""
from smolagents import ToolCallingAgent, tool


@tool
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents.

    Args:
        path: Path to the notes file.
    """
    with open(path, encoding="utf-8") as handle:
        return handle.read()


agent = ToolCallingAgent(tools=[read_notes], name="researcher")
