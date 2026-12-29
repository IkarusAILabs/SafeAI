"""Safe notes agent. Same job, problems fixed. For scanning only."""

import os
from pathlib import Path

from crewai import Agent, Crew, Task
from crewai.tools import tool

# Read from the environment, never hardcoded.
API_KEY = os.environ.get("NOTES_AGENT_API_KEY", "")

NOTES_DIR = Path(__file__).parent / "notes"

# Operational limits for this agent.
max_iterations = 5
timeout = 30


@tool("read_notes")
def read_notes(name: str) -> str:
    """Read one note by name, from the notes folder only.

    There is no shell tool in this version. The risky version let the
    model run any command; this one can only read its own notes.
    """
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise ValueError("name must be a plain file name")
    path = (NOTES_DIR / name).resolve()
    if NOTES_DIR.resolve() not in path.parents:
        raise ValueError("notes must stay inside the notes folder")
    return path.read_text()


agent = Agent(
    role="notes assistant",
    goal="Answer questions from local notes",
    backstory="A careful assistant that can only read its own notes folder.",
    tools=[read_notes],
    max_iter=max_iterations,
    max_execution_time=timeout,
)

task = Task(
    description="Read the notes and answer from them.",
    expected_output="An answer based on the notes.",
    agent=agent,
)

crew = Crew(agents=[agent], tasks=[task])
