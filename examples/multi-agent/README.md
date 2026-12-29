# Multi-agent example

`research_team.py` is a small CrewAI team that answers questions from
local notes. A manager agent delegates to a researcher, who has two
read-only tools, `read_notes` and `list_notes`, and a writer, who has
no tools and works only from the researcher's quotes. Only the manager
can delegate, and each agent has a `max_iter` cap. There is no shell
tool, no write access, and no API key in the code.

SafeAI only reads the code, so you do not need CrewAI installed or an
API key to scan it:

```bash
python -m safeai scan examples/multi-agent --no-registry --all-findings
```

## What to expect

The scan recognises the `crewai` framework and reports two
agents/workflows. At the time of writing it reports a risk score of
79, with 0 critical, 2 high, 28 medium, 6 low and 2 info findings.

The main findings are:

- Filesystem access, from the researcher's tools reading the notes
  folder. This is the capability the example is meant to have, and it
  is read-only. The writer and manager have no tools, so delegation
  does not spread that access to them.
- Safeguard observations for each tool: the code does not declare
  things like approval, audit, timeout, rate limit or max iterations
  near the tool definitions. The two high findings are the missing
  `max_iterations` declarations near the tools, even though the agents
  themselves set `max_iter`. These are observations about what the
  source does not declare, not proof about runtime behaviour.
- No shell, network, or credential findings, because the tools cannot
  run commands, make requests, or see any key.

One thing to notice: `read_notes` rejects anything that is not a plain
file name, so it stays inside the notes folder. That check is worth
keeping in any version of this pattern, because the researcher is the
only agent with filesystem access and the manager delegates to it.
