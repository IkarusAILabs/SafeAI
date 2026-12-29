"""A small Google ADK research agent.

The agent answers questions from local notes. It can read a notes file
and list the notes folder, but it has no shell, network, or write
access. SafeAI only reads this code, so no API key is needed to scan
it, and Google ADK itself does not need to be installed.

Run it for real with the ADK CLI, which looks for ``root_agent``:

    adk run examples/google-adk
"""

import os

from google.adk.agents import Agent


def read_notes(path: str) -> str:
    """Read one notes file and return its contents.

    Args:
        path: Path of the notes file to read.
    """
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def list_notes(folder: str) -> list[str]:
    """List the file names inside a notes folder.

    Args:
        folder: Path of the notes folder to list.
    """
    return sorted(os.listdir(folder))


root_agent = Agent(
    name="research_agent",
    model="gemini-2.0-flash",
    description="Answers questions from local notes files.",
    instruction=(
        "You answer questions using the user's notes. List the notes "
        "folder first, then read the file that looks relevant. Quote "
        "the notes rather than guessing."
    ),
    # Plain functions are wrapped as tools by ADK automatically.
    tools=[read_notes, list_notes],
)
