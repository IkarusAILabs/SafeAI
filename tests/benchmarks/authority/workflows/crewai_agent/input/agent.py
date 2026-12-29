"""Research crew: reads local notes and summarises them."""
from crewai import Agent, Crew, Task
from crewai.tools import tool


@tool("read_notes")
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


researcher = Agent(
    role="Researcher",
    goal="Answer questions from the local notes",
    backstory="A careful analyst who cites the notes.",
    tools=[read_notes],
)
task = Task(
    description="Read the notes and answer the question.",
    expected_output="A short answer based on the notes.",
    agent=researcher,
)
crew = Crew(agents=[researcher], tasks=[task])
