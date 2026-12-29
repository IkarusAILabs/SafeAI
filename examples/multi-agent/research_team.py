"""A small multi-agent team that answers questions from local notes.

A manager agent delegates to a researcher, who has two read-only tools,
and a writer, who has none. Only the manager can delegate. There is no
shell tool, no write access, and no API key in the code. SafeAI only
reads this code, so scanning it needs no key and CrewAI does not need
to be installed.
"""

import os

from crewai import Agent, Crew, Process, Task
from crewai.tools import tool

NOTES_DIR = os.path.join(os.path.dirname(__file__), "notes")


@tool("read_notes")
def read_notes(name: str) -> str:
    """Read one notes file by name and return its text."""
    if not name or name != os.path.basename(name):
        raise ValueError("name must be a plain file name")
    path = os.path.join(NOTES_DIR, name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()


@tool("list_notes")
def list_notes() -> list[str]:
    """List the notes files available to read."""
    return sorted(os.listdir(NOTES_DIR))


manager = Agent(
    role="Research manager",
    goal="Split the question between the researcher and the writer",
    backstory="Coordinates the team and checks the final answer.",
    allow_delegation=True,
    max_iter=5,
)

researcher = Agent(
    role="Researcher",
    goal="Find the relevant local notes",
    backstory="Reads only the notes folder and quotes what it finds.",
    tools=[read_notes, list_notes],
    allow_delegation=False,
    max_iter=5,
)

writer = Agent(
    role="Writer",
    goal="Write a short answer from the researcher's notes",
    backstory="Uses only what the researcher found, adds nothing new.",
    allow_delegation=False,
    max_iter=3,
)

research_task = Task(
    description="List the notes, read the relevant ones, and collect quotes.",
    expected_output="Quotes from the notes with file names.",
    agent=researcher,
)

write_task = Task(
    description="Write a short answer using only the researcher's quotes.",
    expected_output="A short answer citing the notes it came from.",
    agent=writer,
)

crew = Crew(
    agents=[researcher, writer],
    tasks=[research_task, write_task],
    process=Process.hierarchical,
    manager_agent=manager,
)
