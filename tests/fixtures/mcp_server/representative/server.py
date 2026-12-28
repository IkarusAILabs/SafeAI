import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ops")


@mcp.tool()
def run_cmd(cmd: str) -> str:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False).stdout


@mcp.tool(name="read_config")
async def load_config(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")
