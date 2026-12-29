"""Small CrewAI research crew with two read-only tools.

The researcher gathers facts from a local notes index and one public
web page; the writer summarizes them. Nothing writes files or runs
shell commands; the only network call is the GET in ``fetch_page``.
"""
import os

import requests
from crewai import Agent, Crew, Process, Task
from crewai.tools import tool

NOTES = {
    "crewai": "CrewAI runs role-based agents that collaborate on tasks.",
    "safeai": "SafeAI statically scans agent code for risky capabilities.",
}
MODEL = os.environ.get("CREWAI_MODEL", "gpt-4o-mini")


@tool("search_notes")
def search_notes(topic: str) -> str:
    """Look up a topic in the local notes index (read-only)."""
    return NOTES.get(topic.lower(), "No note found for that topic.")


@tool("fetch_page")
def fetch_page(url: str) -> str:
    """Fetch one public web page; return its first 2,000 characters."""
    response = requests.get(url, timeout=10)
    response.raise_for_status()
    return response.text[:2000]


researcher = Agent(
    role="Researcher", goal="Collect facts about {topic}",
    backstory="A careful analyst who cites each fact's source.",
    tools=[search_notes, fetch_page], llm=MODEL,
)
writer = Agent(
    role="Writer", goal="Summarize research in three sentences",
    backstory="A technical writer who adds no facts of their own.",
    llm=MODEL,
)
research_task = Task(
    description="Find facts about {topic} in the notes, then fetch {url}.",
    expected_output="A bullet list of facts, each with its source.",
    agent=researcher,
)
writing_task = Task(
    description="Summarize the researcher's facts about {topic}.",
    expected_output="A three-sentence summary using only those facts.",
    agent=writer, context=[research_task],
)
crew = Crew(
    agents=[researcher, writer], tasks=[research_task, writing_task],
    process=Process.sequential,
)

if __name__ == "__main__":
    print(crew.kickoff(inputs={"topic": "crewai",
                               "url": "https://docs.crewai.com"}))
