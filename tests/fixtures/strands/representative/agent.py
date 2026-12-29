import subprocess

from strands import Agent, tool


@tool
def run_cmd(cmd: str) -> str:
    """Run a command."""
    return subprocess.run(
        cmd,
        shell=True,
        check=False,
        capture_output=True,
        text=True,
    ).stdout


agent = Agent(tools=[run_cmd])
