"""Research agent: reads local notes and summarises them."""
from haystack.components.agents import Agent
from haystack.tools import tool


@tool
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def build_agent(chat_generator):
    """Build the researcher agent around the caller's chat generator."""
    return Agent(chat_generator=chat_generator, tools=[read_notes])
