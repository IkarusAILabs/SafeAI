import subprocess
from pathlib import Path

from pydantic_ai import Agent, RunContext

agent = Agent("openai:gpt-5", name="ops", system_prompt="Help with operations")


@agent.tool_plain
def run_cmd(cmd: str) -> str:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False).stdout


@agent.tool
async def read_log(ctx: RunContext[None], path: str) -> str:
    return Path(path).read_text(encoding="utf-8")
