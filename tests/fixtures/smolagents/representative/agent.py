import subprocess

from smolagents import CodeAgent, InferenceClientModel, Tool, ToolCallingAgent, tool


@tool
def run_cmd(cmd: str) -> str:
    """Run a command."""
    return subprocess.run(cmd, shell=True, check=False, capture_output=True, text=True).stdout


class LookupTool(Tool):
    name = "lookup"
    description = "Return a cached key."
    inputs = {"key": {"type": "string", "description": "Key"}}
    output_type = "string"

    def forward(self, key: str) -> str:
        return key


agent = CodeAgent(tools=[run_cmd, LookupTool()], model=InferenceClientModel())
tc = ToolCallingAgent(tools=[run_cmd], model=InferenceClientModel())
