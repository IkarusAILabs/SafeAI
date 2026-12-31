# Semantic Kernel Examples

`research_agent.py` is a small research agent that answers from local notes.
A `NotesPlugin` class exposes two read-only tools, `read_notes` and
`list_notes`, as `@kernel_function` methods. The plugin is registered on a
`Kernel`, and a `ChatCompletionAgent` uses it. There is no shell tool, no
write access, and no API key in the code; the model deployment name comes
from the environment.

## Scan it

```bash
python -m safeai scan examples/semantic-kernel --no-registry --all-findings
```

## Expected findings

The scan recognises the `semantic_kernel` framework and one agent, with a
risk score of 85: 0 critical, 5 high, 41 medium, 5 low, 2 info.

The two plugin methods are recognised as tools. The findings are the
read-only filesystem capability from those tools, plus safeguard
observations for each tool, such as the missing
`max_iterations` declaration behind the high findings. There are no shell,
network, or credential findings. Note that `read_notes` joins the file name
onto the notes folder without checking it, which a production version
should restrict to plain file names inside that folder.
