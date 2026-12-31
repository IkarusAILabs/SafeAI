# Risky Examples

Examples that demonstrate **risky** AI agent patterns.

## What these demonstrate:
- Direct user input interpolation into prompts
- Shell execution with uncontrolled parameters
- Hardcoded API keys, tokens, and passwords
- Missing authentication on MCP endpoints
- Autonomous loops without iteration limits
- Unrestricted filesystem and database access
- Missing timeout and retry configurations

Add `.py`, `.json`, or `.yaml` files showing risky agent configurations.

## notes-agent

A CrewAI agent that reads notes and runs commands, with three clear
problems: a hardcoded (fake) API key, a tool that reads any path the
model asks for, and a tool that passes model text to a shell.

```bash
python -m safeai scan examples/risky --no-registry --all-findings
```

Expect a critical `subprocess invoked with shell=True`, a high
potential secret exposure for `API_KEY`, dangerous `path` and `cmd`
tool parameters, missing input validation, and shell and filesystem
capabilities. The same agent with these fixed is in
`examples/safe/notes-agent`. For scanning only, never run this.
