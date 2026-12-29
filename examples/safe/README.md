# Safe Examples

Examples that demonstrate **safe** AI agent patterns.

## What these demonstrate:
- Properly configured tools with timeouts and retries
- Human approval gates on sensitive actions
- No hardcoded secrets
- Authentication configured on all endpoints
- Safe prompt construction with proper delimiters
- Least-privilege capability design

Add `.py`, `.json`, or `.yaml` files showing safe agent configurations.

## notes-agent

The same CrewAI notes agent as `examples/risky/notes-agent`, with the
problems fixed: the key comes from the environment, the read tool
only accepts a plain file name inside its own notes folder and
validates it, there is no shell tool at all, and the iteration and
timeout limits are set on the agent.

```bash
python -m safeai scan examples/safe --no-registry --all-findings
```

The critical shell finding, the secret exposure, the dangerous
parameters and the missing-validation findings from the risky version
are gone. What remains is mostly observations about the tool itself, which
does not declare governance controls such as timeout or approval
near its definition in either version. For scanning only.
