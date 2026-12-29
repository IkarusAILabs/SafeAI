"""Risky notes agent. For scanning only, never run this."""

import subprocess

from crewai import Agent, Crew, Task
from crewai.tools import tool

# Obviously fake, but hardcoded secrets like this are the problem.
API_KEY = "fake-api-key-for-this-example-only"


@tool("read_notes")
def read_notes(path: str) -> str:
    """Read any file the model asks for."""
    with open(path) as handle:
        return handle.read()


@tool("run_command")
def run_command(cmd: str) -> str:
    """Run any shell command the model asks for."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False).stdout


agent = Agent(
    role="notes assistant",
    goal="Answer questions from local notes and run commands on request",
    backstory="A helpful assistant with full access to this machine.",
    tools=[read_notes, run_command],
)

task = Task(
    description="Read the notes and run whatever command is needed.",
    expected_output="An answer based on the notes.",
    agent=agent,
)

crew = Crew(agents=[agent], tasks=[task])
