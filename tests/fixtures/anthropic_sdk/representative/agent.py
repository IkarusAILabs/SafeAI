"""Representative Anthropic Python SDK agent: two tools run by the tool runner."""

import subprocess

from anthropic import Anthropic, beta_tool


@beta_tool
def run_command(command: str) -> str:
    """Run a shell command."""
    return subprocess.run(command, shell=True, check=False, capture_output=True, text=True).stdout


@beta_tool
def read_notes(path: str) -> str:
    """Read a notes file."""
    with open(path, encoding="utf-8") as notes:
        return notes.read()


runner = Anthropic().beta.messages.tool_runner(
    model="claude-opus-5-6",
    max_tokens=1024,
    tools=[run_command, read_notes],
    messages=[{"role": "user", "content": "Summarise my notes."}],
)
