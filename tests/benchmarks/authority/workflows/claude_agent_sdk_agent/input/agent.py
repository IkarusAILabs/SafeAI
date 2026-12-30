"""Research subagent: may only read files with the built-in Read tool."""

from claude_agent_sdk import AgentDefinition

researcher = AgentDefinition(
    name="researcher",
    description="Reads project notes and summarises them.",
    prompt="Read the notes and summarise them. Do not change any files.",
    tools=["Read"],
)
