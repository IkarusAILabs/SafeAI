"""Research agent: reads local notes and summarises them."""
from agents import Agent, function_tool


@function_tool
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


agent = Agent(name="researcher", tools=[read_notes])
