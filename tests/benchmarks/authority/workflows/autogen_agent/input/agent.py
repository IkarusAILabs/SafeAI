"""Research agent: reads local notes and summarises them."""
from autogen_agentchat.agents import AssistantAgent


def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


researcher = AssistantAgent(
    "researcher",
    tools=[read_notes],
    system_message="Answer questions from the local notes.",
)
