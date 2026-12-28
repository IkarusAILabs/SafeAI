"""Research crew: one agent reads local notes and summarises them."""
from crewai import Agent, Crew, Task
from crewai.tools import tool


@tool("read_notes")
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


researcher = Agent(
    role="Researcher",
    goal="Summarise the local research notes",
    backstory="A careful analyst who only reads the notes provided.",
    tools=[read_notes],
)

summarise = Task(
    description="Read the notes file and summarise the key points.",
    expected_output="A short bullet summary of the notes.",
    agent=researcher,
)

crew = Crew(agents=[researcher], tasks=[summarise])
