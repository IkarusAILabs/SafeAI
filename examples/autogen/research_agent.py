"""A small AutoGen research agent that answers from local notes.

The agent has two read-only tools. It cannot write files, run commands,
or reach the network through its tools. SafeAI only reads this code, so
scanning it needs no API key and AutoGen does not need to be installed.
"""

import os

from autogen_agentchat.agents import AssistantAgent
from autogen_agentchat.teams import RoundRobinGroupChat
from autogen_ext.models.openai import OpenAIChatCompletionClient

NOTES_DIR = os.path.join(os.path.dirname(__file__), "notes")


def read_notes(path: str) -> str:
    """Read one notes file and return its text."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def list_notes() -> list[str]:
    """List the notes files available to read."""
    return sorted(os.listdir(NOTES_DIR))


model = OpenAIChatCompletionClient(model="gpt-4o-mini")

researcher = AssistantAgent(
    "researcher",
    model_client=model,
    tools=[read_notes, list_notes],
    system_message=(
        "Answer questions from the local notes. List the notes first, "
        "then read only the files you need."
    ),
)

reviewer = AssistantAgent(
    "reviewer",
    model_client=model,
    system_message="Check the answer against the notes and flag anything unsupported.",
)

team = RoundRobinGroupChat([researcher, reviewer], max_turns=4)
