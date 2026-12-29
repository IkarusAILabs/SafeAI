# AutoGen example

`research_agent.py` is a small AutoGen team that answers questions from
local notes. A `researcher` agent has two read-only tools, `read_notes`
and `list_notes`, and a `reviewer` agent checks the answer. They run in
a `RoundRobinGroupChat` capped at four turns. There is no shell tool,
no write access, and no API key in the code.

SafeAI only reads the code, so you do not need AutoGen installed or an
API key to scan it:

```bash
python -m safeai scan examples/autogen --no-registry --all-findings
```

## What to expect

The scan recognises the `autogen` framework, two agents, and the two
tools. At the time of writing it reports a risk score of 83, with
0 critical, 2 high, 18 medium, 2 low and 2 info findings.

The main findings are:

- Filesystem access, from the tools reading the notes folder. This is
  the capability the example is meant to have, and it is read-only.
- Safeguard observations for each tool: the code does not declare
  things like approval, audit, timeout, rate limit or max iterations
  near the tool definitions. The two high findings are the missing
  `max_iterations` declarations. These are observations about what the
  source does not declare, not proof about runtime behaviour.
- No shell, network, or credential findings, because the tools cannot
  run commands, make requests, or see any key.

One thing to notice: `read_notes` accepts any path the model asks for.
A production version should restrict it to plain file names inside the
notes folder.
