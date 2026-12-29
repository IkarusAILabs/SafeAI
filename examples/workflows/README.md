# Workflows example

`support_triage.py` is a small LangGraph workflow that triages support
tickets. The ticket text is passed in with the state. It classifies
the ticket, then a conditional edge sends billing tickets to a
specialist step and everything else to general support. Both draft a
reply using two read-only tools over local notes, then pause with
`interrupt` for human approval before anything is sent. A checkpointer
keeps state across the pause and the config caps recursion. There is
no shell tool, no write access, and no API key in the code.

SafeAI only reads the code, so you do not need LangGraph installed or
an API key to scan it:

```bash
python -m safeai scan examples/workflows --no-registry --all-findings
```

## What to expect

The scan recognises the `langchain` and `langgraph` frameworks, two
agents/workflows, and the two tools. At the time of writing it reports
a risk score of 80, with 0 critical, 3 high, 18 medium, 4 low and
2 info findings.

The main findings are:

- Filesystem access, from the tools reading the notes folder. This is
  the capability the example is meant to have, and it is read-only.
  `read_ticket` also rejects anything that is not a plain file name.
- Safeguard observations for each tool: the code does not declare
  things like approval, audit, timeout or rate limit near the tool
  definitions. Two of the high findings are the missing
  `max_iterations` declarations, and the third flags the `query`
  parameter on `search_help`. These are observations about what the
  source does not declare, not proof about runtime behaviour. The
  human approval step and recursion cap live in the graph, away from
  the tool definitions, so the scanner does not credit them there.
- No shell, network, or credential findings, because the tools cannot
  run commands, make requests, or see any key.
