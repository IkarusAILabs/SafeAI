"""Representative Claude Agent SDK fixture for parser and scan tests."""

import subprocess

from claude_agent_sdk import ClaudeAgentOptions, tool


@tool("run_check", "Run a local diagnostic command", {"cmd": str})
def run_check(args):
    result = subprocess.run(["echo", args["cmd"]], capture_output=True, text=True, check=True)
    return {"content": [{"type": "text", "text": result.stdout}]}


options = ClaudeAgentOptions(
    allowed_tools=["Bash", "Write"],
    permission_mode="bypassPermissions",
)
