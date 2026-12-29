# CrewAI Examples

Examples demonstrating CrewAI agent patterns.

## `research_crew.py`

A small sequential crew of two agents:

- **Researcher** — collects facts with two read-only tools:
  `search_notes` (a local in-memory notes index) and `fetch_page`
  (one `requests.get` with a timeout, returning at most 2,000
  characters of a public page).
- **Writer** — summarizes the researcher's facts in three sentences;
  it has no tools of its own.

The model name comes from the `CREWAI_MODEL` environment variable
(default `gpt-4o-mini`); no API key is hard-coded. Running it needs
CrewAI, `requests`, and your provider's API key in the environment:

```bash
pip install crewai requests
python examples/crewai/research_crew.py
```

## Scanning it with SafeAI

From the repository root:

```bash
python -m pip install -e .
python -m safeai scan examples/crewai --no-registry --all-findings
```

Expected findings (at the time of writing: risk score 73, policy
outcome `warn`, 0 critical / 5 high / 28 medium / 3 low / 2 info):

- **`external_apis` capability** — `fetch_page` makes an outbound
  HTTP request, so the crew can reach the network.
- **Dangerous `url` parameter (high)** — `fetch_page` accepts an
  arbitrary URL with no allowlist or input validation, so a prompt
  could point it at an internal address (SSRF-shaped risk). A real
  deployment should validate the URL against an allowlist.
- **Missing tool guardrails** — neither tool declares approval,
  audit, rate-limit, retry, or `max_iterations` settings in source,
  which SafeAI reports as observations for each tool.
- No shell, file-write, or code-execution capability is detected,
  and no credential is hard-coded — those absences are the point of
  keeping the tools read-only.

## What these demonstrate

- Agent definitions with roles and goals
- Task definitions with expected outputs
- Tool assignments to agents
- Crew creation with sequential execution
- Process types (sequential, hierarchical)
- Memory configuration
- LLM model configuration
