# Google ADK example

`research_agent.py` is a small Google ADK agent that answers questions
from local notes. The `research_agent` has two read-only tools,
`read_notes` and `list_notes`, passed as plain functions, which ADK
wraps as tools automatically. There is no shell tool, no write access,
and no API key in the code. The agent is exposed as `root_agent`, the
name the ADK CLI looks for.

SafeAI only reads the code, so you do not need Google ADK installed or
an API key to scan it:

```bash
python -m safeai scan examples/google-adk --no-registry --all-findings
```

## What to expect

The scan recognises the `google_adk` framework and one agent. At the
time of writing it reports a risk score of 97, with 0 critical, 0 high,
2 medium, 0 low and 2 info findings.

The main findings are:

- Filesystem access, from the tools reading the notes folder. This is
  the capability the example is meant to have, and it is read-only.
  Both medium findings are this same capability, reported once as a
  discovered capability and once by the fallback pattern that spots
  the file read in `read_notes`.
- No shell, network, or credential findings, because the tools cannot
  run commands, make requests, or see any key. The model name in the
  code is just a string; scanning does not call it.

One thing to notice: `read_notes` accepts any path the model asks for.
A production version should restrict it to plain file names inside the
notes folder.
