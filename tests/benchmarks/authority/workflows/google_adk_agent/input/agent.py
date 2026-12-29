"""Research agent: reads local notes and summarises them."""
from google.adk.agents import Agent


def read_notes(path: str) -> str:
    """Read a local notes file and return its contents.

    Args:
        path: Path to the notes file.
    """
    with open(path, encoding="utf-8") as handle:
        return handle.read()


root_agent = Agent(
    name="researcher",
    model="gemini-2.0-flash",
    description="Answers questions from local notes files.",
    instruction="Answer questions from the local notes.",
    tools=[read_notes],
)
