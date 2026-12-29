# LangGraph Examples

## research_agent.py

A small research agent that answers questions from local notes. It has
two read-only tools, `read_notes` and `list_notes`, wired into a
`StateGraph` through a `ToolNode`, with a `MemorySaver` checkpointer
keeping conversation state between runs. There is no shell, network,
or write access. The model step is a placeholder, so the example needs
no API key, and SafeAI only reads the code, so LangGraph does not need
to be installed to scan it.

## Scan it

From the repository root:

```bash
python -m pip install -e .
python -m safeai scan examples/langgraph --no-registry --all-findings
```

## Findings to expect

SafeAI recognises the `langgraph` framework (and `langchain`, from the
tool decorator), two agents/workflows, and the two tools. The main findings:

- Filesystem access, attributed to the tools: `read_notes` opens the
  path it is given, and `list_notes` lists a folder. This is the
  point of the example, but note the path is not restricted to a notes
  folder, which is why `read_notes` also gets a high-severity
  "dangerous parameters: path" finding and both tools get "lacks input
  validation". In a real deployment you would pin the tools to one
  directory.
- Missing tool safeguards: neither tool declares approval, audit,
  timeout, rate limit, or a maximum iteration count in source, so
  SafeAI reports those as observations. They are reminders to bound
  the agent loop, not proof the runtime lacks them.
- No shell, code execution, network, or credential findings, because
  the example has none of those.

Overall the scan reports a risk score of 79 with 4 high, 28 medium,
3 low, and 2 info findings, mostly the safeguard observations above.
