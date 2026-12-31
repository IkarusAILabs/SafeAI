"""Agent that may only read files with the built-in Read tool."""

from claude_agent_sdk import ClaudeAgentOptions

options = ClaudeAgentOptions(
    system_prompt="Read the notes and summarise them. Do not change any files.",
    allowed_tools=["Read"],
)
