"""Research agent: reads local notes and summarises them."""
from mastra import Agent, createTool


def read_notes(path: str) -> str:
    """Read a local notes file and return its contents.

    Args:
        path: Path to the notes file.
    """
    with open(path, encoding="utf-8") as handle:
        return handle.read()


tool = createTool(
    name="read_notes",
    description="Read a local notes file",
    execute=read_notes,
)
agent = Agent(
    name="researcher",
    instructions="Answer questions from the local notes.",
    tools=[tool],
)
