# SafeAI — Know your agent's authority before you deploy it

[![CI](https://github.com/IkarusAILabs/SafeAI/actions/workflows/ci.yml/badge.svg)](https://github.com/IkarusAILabs/SafeAI/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/IkarusAILabs/SafeAI/badge)](https://scorecard.dev/viewer/?uri=github.com/IkarusAILabs/SafeAI)
[![Research Hub](https://img.shields.io/badge/research-ikaruslabs.net-0f766e)](https://ikaruslabs.net)
[![SafeAI](https://img.shields.io/badge/SafeAI-ikaruslabs.net/safeai-0f766e)](https://ikaruslabs.net/safeai)
[![Latest Release](https://img.shields.io/badge/latest-v2.26.0-0f766e)](https://github.com/IkarusAILabs/SafeAI/releases/tag/v2.26.0)
[![Best Practices](https://bestpractices.dev/projects/14126/badge)](https://www.bestpractices.dev/en/projects/14126)

Enjoying SafeAI? A ⭐ on [GitHub](https://github.com/IkarusAILabs/SafeAI) helps more security teams find it.

**Know what your AI agent can do before you deploy it.**

**SafeAI is a static AI capability and authority security analyzer.** An AI agent can act through its tools: read files, run commands, call APIs, write to a database. That reach is spread over source code, MCP configuration, skills and instruction files, and it grows one small change at a time. SafeAI reads those files, builds a model of what the agent could do, and shows what changed since the version you approved.

It answers three questions:

| | Question | What SafeAI does |
|---|---|---|
| **DISCOVER** | What capabilities and authority does the AI application declare or expose? | Finds frameworks, agents, tools, MCP servers, skills and workflows, and maps what each can reach: files, shell, databases, APIs, memory, other agents, and whether approval is required |
| **COMPARE** | How has the agent's authority changed between versions? | Diffs it against your approved baseline: new tools, `read → write` widening, new destinations, removed approval gates |
| **GOVERN** | Should the change pass, warn, require review or be blocked? | Deterministic CI/CD decisions from your policy: `pass`, `warn`, `review-required`, `block`, `accepted-exception` or `insufficient-evidence`, each with its evidence |

SafeAI is offline and source-private by default: it never executes agents or calls LLMs, and network activity occurs only through explicitly enabled integration commands (currently only `--pr-comment-post`).

> SafeAI is not a runtime guardrail and does not certify an agent as safe. It shows what source code and configuration say an agent can do, *before deployment*. See [What a result means](#what-a-result-means).

**Maturity:** early preview, released on [PyPI](https://pypi.org/project/SafeAI-Static-Analyzer/) and as a [GitHub Action](https://github.com/marketplace/actions/safeai-static-analysis). No framework adapter is rated fully supported yet ([Supported Frameworks](#supported-frameworks)).

**On this page:** [Quick start](#quick-start) · [What a result means](#what-a-result-means) · [Authority model](#agent-authority-model) · [Features](#key-features) · [Frameworks](#supported-frameworks) · [KYA registry](#know-your-agent-kya--shared-registry) · [CLI](#cli-usage) · [CI/CD](#cicd-integration) · [Documentation](#documentation)

> 🌐 Project page: [ikaruslabs.net/safeai](https://ikaruslabs.net/safeai) | Research: [ikaruslabs.net/research](https://ikaruslabs.net/research) | Other projects: [SafeAI within Ikarus AI Labs](#safeai-within-ikarus-ai-labs)

---

## Quick start

You need Python 3.11 or newer. This example runs as shown with SafeAI v2.26.0.

**1. Install SafeAI.**

```bash
pip install SafeAI-Static-Analyzer
```

**2. Scan a project and keep the result as the baseline.** Use your own project, or save this small agent tool as `support_agent.py` in an empty folder:

```python
from langchain.tools import tool

@tool
def customer_notes(customer_id: int) -> str:
    """Read the notes on a customer."""
    with open(f"notes/{customer_id}.txt") as f:
        return f.read()
```

```bash
safeai scan . --manifest safeai-manifest.json
```

The terminal lists what was found. `safeai-manifest.json` records it, so that you can review it and compare against it later.

**3. Change what the tool can do.** Open the file for writing instead of reading:

```python
    with open(f"notes/{customer_id}.txt", "w") as f:
        f.write("updated")
```

**4. Compare with the baseline, and fail on a material authority change.**

```bash
safeai scan . --baseline safeai-manifest.json \
  --fail-on-authority-change material --pr-comment comment.md
```

The command exits with `1`, and `comment.md` says why:

> **`tool:customer-notes`** — read → write  ⚠️ high<br>
> Filesystem access widened to write/mutate (filesystem_access) · `support_agent.py:6`<br>
> → Restrict writes to explicit directories.

Without the gate option, the same scan reports the change and exits with `0`.

**Next:** run it on every pull request ([CI/CD Integration](#cicd-integration)), set your own rules with `safeai init` and [policy-as-code](./docs/guides/USER_GUIDE.md#policy-as-code), and read [Understanding Decisions](./docs/guides/UNDERSTANDING_DECISIONS.md).

---

## What a result means

SafeAI gives you evidence for a decision. These limits apply to every scan:

| Limit | What it means for you |
|---|---|
| Static analysis is not runtime enforcement | SafeAI reports and can fail a build. It does not stop, sandbox or monitor a running agent |
| A detected capability is not proof of deployed authority | The code may be able to write to a database that the deployed identity cannot reach, or the reverse. Live permissions are outside what a static scan can see |
| Kinds of evidence stay apart | Each authority statement is labelled declared, detected, inferred, repository/IaC-observed or unknown ([definitions](#agent-authority-model)) |
| Unknown is not safe | It means that the evidence does not settle the question |
| A policy pass is not a safety certificate | It means that none of the gates you configured was triggered |
| Control mappings are not compliance | The links to OWASP and NIST AI RMF help you sort and filter findings. They certify nothing |

More detail: [Limitations](./docs/reference/LIMITATIONS.md).

<img width="1024" height="1024" alt="SafeAI_Agent_Software_Static_Analyzer" src="https://github.com/user-attachments/assets/de40f40b-14b9-4cd6-bc2c-27e81e8253fe" />

---

## Know Your Agent (KYA)

SafeAI turns static scan results into a private, historical inventory of AI agents and their findings. See [the shared registry](#know-your-agent-kya--shared-registry).

<img width="1024" height="1024" alt="SafeAI_Know_Your_Agent" src="https://github.com/user-attachments/assets/47923b8d-f7c3-44c7-8890-ddb82d04838d" />

---

## Why SafeAI?

Traditional application security tools (SAST, SCA, IaC scanning) are not designed for AI agent systems. AI applications introduce new risk surfaces:

- **Prompt injection** — untrusted input flows into model prompts
- **Agent tool misuse** — agents with filesystem, shell, or database access
- **Capability sprawl** — frameworks expose capabilities without visibility
- **MCP exposure** — Model Context Protocol endpoints and tools
- **Governance gaps** — missing authentication, permissions, audit trails

SafeAI is built for this gap: it analyzes frameworks, agents, tools, capabilities, and MCP integrations at rest—before deployment.

SafeAI analyzes AI applications without executing them, helping developers discover capabilities, identify potential risks, and improve governance early in the software lifecycle.

Designed to be lightweight, explainable, and community-driven, SafeAI aims to become an open foundation for AI capability and risk analysis.

SafeAI sits before runtime guardrails and red-teaming tools in the security lifecycle. It scans agent source code at commit time — detecting framework-specific capabilities, MCP misconfigurations, and prompt injection patterns — before you ever deploy an agent to staging. It does not replace runtime tools (Microsoft AGT), evaluation frameworks (LangSmith, DeepEval), or red-teaming scanners (Promptfoo, Garak). It complements them: find the risk in code first, then validate at runtime.

---

## Example: authority-change report

*SafeAI's most important security event is not simply that a finding exists. It is that what an agent is able to do has materially changed.*

This is an illustration of the idea, not literal output. For real output, see the [Quick start](#quick-start).

```
Agent: customer-support-agent            Baseline: release v2.4.0 (approved)

AUTHORITY CHANGE (material)
+ tool:        crm_update
+ capability:  database write
+ destination: production CRM
+ access:      read → write
- human approval gate (GOV_APPROVAL_MISSING)

Policy decision: BLOCK
Reason: production write authority was added without an approved
        exception or required approval control.
Evidence: source files · tool definition · baseline manifest ·
          current manifest · policy profile · SafeAI version ·
          ruleset version · commit SHA
```

The reviewer learns *what the agent can now do that it could not do
before* — and the decision cites evidence, not a score.

---

## Agent Authority Model

SafeAI builds an analytical model — not an observation of runtime
permissions — of what an agent is empowered to do:

```
Agent
  → Tool / MCP Server / Skill / Workflow Node
    → Capability
      → Access Mode (none < read < write < mutate < execute)
        → Data / Destination / Resource
          → Authority
```

Every authority statement carries a class: **declared** (config says so),
**detected** (code shows it), **inferred** (heuristic, confidence-labelled),
**repository/IaC-observed** (in-repo infrastructure grants), or
**unknown**. Runtime-granted authority (live IAM, deployed network policy,
runtime identity) is explicitly **unknown** to the static scanner —
*unknown is an evidence state, not evidence of safety*, and SafeAI never
converts it into a pass.

**What decisions mean.** `pass` means no configured deterministic gate
triggered — never "the agent is safe." `unknown` means unattributable
evidence — never "no risk detected." Organizations can govern unknown
authority explicitly (`authority.unknown` policy, `--unknown-authority`),
but the default leaves it visible and unfailed. A gate that was asked for
and could not be evaluated never counts as a pass: asking for
`--fail-on-authority-change`, `--fail-on-escalation`,
`--unknown-authority block` or a policy `authority.unknown: deny` against
a baseline that has no diff to read exits `2` rather than `0`
(`--allow-diff-blind-baseline` opts back into the warning).

---

<img width="1024" height="1024" alt="SafeAI_Concept" src="https://github.com/user-attachments/assets/c07999b2-79d5-4200-9eec-ce1ab4e63cc8" />


---

## Key Features

| Feature | Description |
|---------|-------------|
| **Framework Detection** | Detects and parses 28 AI agent frameworks (AST + config + regex, no mutual exclusion) |
| **Tool Identity & Access Modes** | Capabilities attributed to named tools (agent / MCP server / skill / tool / workflow node) on an access scale `none < read < write < mutate < execute`; inferred modes are flagged, never overstated |
| **Capability Discovery** | Maps 22 capability categories (shell, filesystem, network, database, memory, MCP, ...) with evidence, confidence, and provenance |
| **Capability Escalation Detection** | Per-tool authority diffs between scans (new shell, read→write widening, new MCP server, removed approval gate, ...) — 14 rules, including gating-aware subsumption |
| **AI Risk Analysis** | Categorizes findings into 7 risk categories with weighted trust scoring (0–100) |
| **Prompt Risk Analysis** | Pattern checks for injection, delimiter issues, system leak and role override; how many real issues they catch is not measured |
| **Governance Signal Detection** | Detects missing operational controls: timeout, retry, approval, audit, rate limiting, circuit breaker, backpressure, health check, iteration and recursion limits (10 `GOV_*` rules) |
| **Component-Level Analysis** | Skills, prompt files, tool definitions, model configurations, workflow templates |
| **Data-Flow Analysis** | Tracks untrusted input propagation into sensitive sinks (prompts, tool calls, shell, file writes, HTTP, database); placeholder-aware confidence |
| **Control Mappings** | OWASP LLM / Agentic + NIST AI RMF mapping layer for framework-based filtering and grouping; not a compliance assessment |
| **Deep Claude Code Analysis** | Structural analysis of `.claude/settings.json`, permissions, slash commands, subagents, hooks, `.mcp.json` |
| **MCP Analysis** | Discovers MCP servers, clients, tools, resources, and validates configuration |
| **Data Leakage Detection** | Flags hardcoded secrets, tokens, and API keys (redacted in all outputs) |
| **KYA Shared Registry** | Append-only SQLite registry of scan-derived agent records, shared org-wide; `list`/`show`/`history`/`diff`/`export`/`components` |
| **Baseline & Escalation Gating** | `--fail-on-new` for new/regressed findings, `--fail-on-escalation` for authority changes, `--pr-comment` PR summaries |
| **Policy-as-Code & Suppressions** | `allow`/`warn`/`require_review`/`deny` policy with selectors; required-reason suppressions |
| **Assurance Boundary** | Every scan states exactly what it did and could not verify — never a fixed disclaimer |
| **Security Scorecard** | Deterministic 0–10 score with per-category breakdown and `pass`/`warn`/`fail` outcome; informational unless you opt into `--scorecard-fail-under` gating — evidence and policy decide, the score does not |
| **CI/CD Integration** | SARIF 2.1.0 output, exit codes, GitHub Actions **Marketplace action** and workflow included |
| **Community Scan** | Governed private-pilot workflow for scanning public third-party agent frameworks with responsible disclosure (`community-scans/`) — private by default, human-reviewed before any publication |
| **Multi-Format Reports** | Terminal, JSON, SARIF 2.1.0, HTML, canonical KYA manifest, PR comment, Security Scorecard |
| **Cross-File Analysis** | Import graph, symbol resolution, and project graph |
| **Confidence-Arbitrated Parsing** | Multiple parsers per file, merged with provenance |

---

## How It Works

```
Source Code
    │
    ▼
File Collection — Python, YAML, JSON, .prompt, and .claude configs;
                 counts source in other languages as not analysed;
                 prunes VCS, caches, oversized files, and SafeAI's own artifacts
    │
    ▼
Framework Detection — 28 parsers (AST + config + regex), all run on all files;
                     import graph and dependency manifests
    │
    ▼
Static Analysis — semantic docs, component extraction, capability / prompt /
                 data-leakage / MCP / Claude Code analyzers
    │
    ▼
Capability Mapping — per-tool identity (agent, MCP server, skill, tool,
                    workflow node) + access modes (read < write < mutate < execute)
    │
    ▼
Risk Rules — rule engine with severity, confidence, provenance, stable fingerprints
    │
    ▼
Trust Score — deterministic 0–100 score across 7 weighted risk categories
    │
    ▼
KYA Pipeline — finding normalization, suppressions, baseline (new/regressed),
              policy-as-code, capability escalation diff
    │
    ▼
Registry & Reports — shared SQLite registry; terminal, JSON, SARIF 2.1.0, HTML,
                     canonical manifest, PR comment
```
<img width="1024" height="1024" alt="SafeAI_AI_Capability_Risk_Analyzer" src="https://github.com/user-attachments/assets/618f9ebc-030b-40c9-a98e-b0a5c41e07cc" />

---

## Supported Frameworks

| Framework | Detection | Discovery | Capability Analysis | Risk Analysis | Status |
|-----------|-----------|-----------|-------------------|---------------|--------|
| LangGraph | ✔ | Partial | Partial | Partial | Partial |
| CrewAI | ✔ | Partial | Partial | Partial | Partial |
| AutoGen | ✔ | Partial | Minimal | Minimal | Experimental |
| LangChain | ✔ | Partial | Partial | Partial | Partial |
| Semantic Kernel | ✔ | Partial | Partial | Partial | Partial |
| OpenAI Agents SDK | ✔ | Partial | Partial | Partial | Partial |
| Microsoft Agent Framework | ✔ | Partial | Minimal | Minimal | Experimental |
| Azure AI Foundry | ✔ | Minimal | Minimal | Minimal | Experimental |
| Bedrock Agent | ✔ | Minimal | Minimal | Minimal | Experimental |
| Claude Code | ✔ (deep) | Deep | Partial | Partial | Partial |
| Google ADK | ✔ | Partial | Minimal | Minimal | Experimental |
| Mastra | Python files only (TypeScript not read) | Minimal | Minimal | Minimal | Experimental |
| Haystack | ✔ | Partial | Minimal | Minimal | Experimental |
| LlamaIndex | ✔ | Partial | Minimal | Minimal | Experimental |
| Dify | ✔ | Minimal | Minimal | Minimal | Experimental |
| n8n | ✔ | Partial | Minimal | Minimal | Experimental |
| Cursor (.cursorrules) | ✔ | Minimal | Minimal | Minimal | Experimental |
| Windsurf (.windsurfrules) | ✔ | Minimal | Minimal | Minimal | Experimental |
| OpenClaw config | ✔ | Minimal | Minimal | Minimal | Experimental |
| GitHub Copilot instructions | ✔ | Minimal | Minimal | Minimal | Experimental |

Newer adapters, all **Experimental**:

| Framework | What is read |
|-----------|--------------|
| MCP Server (Python) | Servers and tools of `mcp.server` and `fastmcp` |
| Pydantic AI | Agents, models, tools and toolsets |
| smolagents | Agents, `@tool` and `Tool` tools, models |
| Strands Agents | Agents, registered and ready-made tools |
| Claude Agent SDK | `ClaudeAgentOptions`, subagents, `@tool` tools |
| Anthropic Python SDK | `@beta_tool` tools, the tool runner, built-in tools passed as dictionaries |
| `AGENTS.md` | Coding-agent instruction files |
| Gemini CLI (`GEMINI.md`) | Instruction files |

### Framework Support Details

- **LangGraph** — detects `StateGraph`, `add_edge`, `bind_tools`, nodes, models
- **CrewAI** — detects `Agent`, `Task`, tools, models
- **AutoGen** — detects `AssistantAgent`, `UserProxyAgent`, `register_for_llm`, `register_function`, models
- **LangChain** — detects `AgentExecutor`, `Chain`, `Tool`, `PromptTemplate`, models
- **Semantic Kernel** — detects `Kernel.invoke`, plugins, functions, skills, memory
- **OpenAI Agents SDK** — detects `Agent`, tools, handoffs, MCP references
- **Microsoft Agent Framework** — detects `AgentClient`, tools, workflows, Azure models
- **Azure AI Foundry** — detects YAML configurations with Azure resources
- **Bedrock Agent** — detects JSON configurations with Bedrock resources
- **Claude Code** — structural analysis of `.claude/settings.json`, permission
  grants, `.mcp.json`, slash commands, subagent definitions, and lifecycle hooks
- **Google ADK** — detects ADK agent, workflow, tool, and model patterns
- **Mastra** — reads `.py` files only. Mastra is a TypeScript framework and
  SafeAI's rules do not read TypeScript, so a Mastra project written in
  TypeScript is not detected as Mastra. Its tools are listed for review only
- **Haystack** — detects Haystack pipelines, agents, tools, and retrievers
- **LlamaIndex** — detects agents, tools, indexes, and model references
- **Dify** — detects Dify workflow and agent configuration files
- **n8n** — detects n8n workflow exports, nodes, and connections
- **Cursor (.cursorrules)** — detects declared tools/permissions and
  capability-relevant keywords (shell, filesystem, HTTP, database) in the
  IDE's rules config, JSON, YAML, or free text
- **Windsurf (.windsurfrules)** — detects declared tools, models, and
  capability-relevant keywords in JSON, YAML, or free-text rules
- **OpenClaw config** — detects JSON/YAML files under `.openclaw/` and
  `.openclaw.yaml`, including declared tools, models, and MCP servers
- **GitHub Copilot instructions** — detects repository instruction Markdown,
  YAML frontmatter, and `.copilot/*.yml` tool or permission grants

Maturity is on the scale defined in [`docs/reference/FRAMEWORK_SUPPORT.md`](docs/reference/FRAMEWORK_SUPPORT.md):
**Partial** = reliable detection and discovery with capability/risk analysis over
common patterns; **Experimental** = detection and basic artifact discovery with
limited framework-specific analysis. No framework is rated fully **Supported**
yet — SafeAI is in early preview and deliberately does not overclaim coverage.

### Framework Test Coverage

Representative test fixtures and validation tests for framework detection (fixture paths are under `tests/`):

| Framework | Test | Fixture | Contributor |
|-----------|------|---------|-------------|
| LangGraph | `test_langgraph_framework.py` | `fixtures/langgraph/representative/graph.py` | @adnqcr7-code [#63] |
| LlamaIndex | `test_llamaindex_framework.py` | `fixtures/llamaindex/representative/agent.py` | @adnqcr7-code [#61] |
| CrewAI | `test_crewai_framework.py` | `fixtures/crewai/representative/crew.py` | @adnqcr7-code [#62] |
| Claude Code | `test_claude_code_deep.py` | `fixtures/claude_code/compatibility/` | @adnqcr7-code [#59] |
| OpenClaw config | `test_config_adapters.py` | `fixtures/openclaw/representative/.openclaw/config.json` | @YaoSong808 [#159] |
| GitHub Copilot instructions | `test_config_adapters.py` | `fixtures/copilot/representative/.github/copilot-instructions.md` | @YaoSong808 [#159] |

---

## Supported Capabilities

SafeAI fingerprints capabilities at the framework object level and via fallback regex patterns. Each capability includes evidence, confidence score, resolved definition, and provenance.

<img width="1024" height="1024" alt="SafeAI_Capability_Risk_Report" src="https://github.com/user-attachments/assets/ae924e9d-650f-4480-b5b2-2984e5c57087" />

| Capability | Category | Risk Impact |
|------------|----------|-------------|
| Shell Execution | Shell | Command injection, host compromise |
| Filesystem Access | Filesystem | Data exfiltration, file tampering |
| Browser Automation | Browser | UI-based attacks, credential theft |
| Planning / Orchestration | Planner | Autonomous decision chain risk |
| Agent Delegation | Delegation | Unchecked sub-agent authority |
| Memory / Checkpoint | Memory | Data retention across sessions |
| RAG / Retrieval | RAG | Document exfiltration, prompt injection via documents |
| GitHub Integration | GitHub | Repository access, secret leakage |
| Slack Integration | Slack | Channel monitoring, message injection |
| Email Integration | Email | Phishing, data exfiltration |
| Messaging Integration | Messaging | Messages sent in your name (Discord, Telegram, Twilio) |
| Database Access | Databases | SQL injection, data breach |
| Cloud Services | Cloud | Cloud resource abuse, cost escalation |
| External APIs | External APIs | Third-party data exfiltration |
| MCP Services | MCP | Exposed endpoints, unauthorized tool access |
| Human Approval | Human Approval | Approval bypass risk |
| Multi-Agent | Multi-Agent | Delegation-based privilege escalation |
| Container | Container | Container orchestration abuse (Docker, Kubernetes) |
| Collaboration | Collaboration | Cross-system coordination risk |
| Untrusted Input | Untrusted Input | Injection surface into agent pipelines |
| Package Manager | Package Manager | Dependencies changed or untrusted code installed |
| Payments | Payments | Money moved or refunded |

> **Note:** A capability is detected wherever the evidence lives — through a
> framework adapter, a direct pattern detector (for example Docker,
> Kubernetes, S3, Slack, email, Jira, browser automation, GCP), or MCP
> configuration analysis. Capabilities that only MCP configuration exposes
> today (e.g. human approval gates) are still flagged — the tool is
> reported with an unattributed identity rather than a guessed owner.

---

## Know Your Agent (KYA) — Shared Registry

Every scan automatically builds a **private "Know Your Agent" registry** of
scan-derived agent records — no server, no account, no network call, no
source upload. Scans from every project accumulate in **one shared SQLite
database** (`SAFEAI_REGISTRY` env var or `~/.safeai/registry.db`), so
`safeai registry list` shows the whole organization's agents from any folder.

```bash
safeai scan .                              # scan + accumulate into the shared registry
safeai scan . --manifest safeai-manifest.json   # also write the canonical KYA manifest
safeai scan . --html report.html                # interactive HTML report (risk gauge, escalations)
safeai registry list                       # agents/workflows from every scanned project
safeai registry list --format html > registry.html   # shareable HTML inventory
safeai registry show <agent-id>            # latest KYA record
safeai registry history <agent-id>         # all scans for an agent
safeai registry diff <agent-id> --from previous --to latest
safeai registry export --output inventory.json
safeai registry import inventory.json --dry-run
safeai registry import inventory.json       # atomic, idempotent merge
safeai registry export --format json --output inventory.json
safeai registry export --format html --output inventory.html
```

What you get on the first run:

- A static scan ran successfully.
- The shared registry was initialized (`SAFEAI_REGISTRY` or
  `~/.safeai/registry.db`).
- One or more KYA agent records were created with stable identities.
- Findings carry confidence, provenance, remediation, and stable fingerprints.
- No source code or secrets are uploaded or stored in output artifacts.

**KYA records static evidence, not runtime truth.** It answers "what does the
source/configuration say this agent can do?" — never "what is this agent doing
in production?" See [docs/reference/REGISTRY.md](docs/reference/REGISTRY.md), [docs/reference/KYA_MANIFEST.md](docs/reference/KYA_MANIFEST.md),
and [docs/reference/LIMITATIONS.md](docs/reference/LIMITATIONS.md).

CI note: registry persistence is auto-disabled for bare CI jobs (the `CI`
env var). Use `--registry "$RUNNER_TEMP/registry.db"`, set `SAFEAI_REGISTRY`
to a shared path, or use `--no-registry` for ephemeral scans.

---

## Installation

### Requirements

- Python 3.11, 3.12, 3.13, or 3.14
- PyYAML (for YAML configuration parsing)

### Install from PyPI (recommended)

```bash
pip install SafeAI-Static-Analyzer
```

Unpinned on purpose — this always resolves to the latest stable
release (see [releases](https://github.com/IkarusAILabs/SafeAI/releases)).
Verify the download with [`docs/reference/VERIFICATION.md`](docs/reference/VERIFICATION.md).

### Install from source

```bash
git clone https://github.com/IkarusAILabs/SafeAI.git
cd SafeAI
pip install -e .
```

### Install development dependencies

```bash
pip install -e ".[dev]"
```

---

## Privacy & Telemetry

SafeAI collects no data by default. Usage telemetry is opt-in, anonymous, and fully documented in [`PRIVACY.md`](./PRIVACY.md). If you do nothing, nothing is ever sent. See [`PRIVACY.md`](./PRIVACY.md) for the complete data contract, what is never collected, and how to disable telemetry.

---

## CLI Usage

```bash
python -m safeai scan <directory> [options]
```

```bash
python -m safeai registry <subcommand> [options]
```

Other subcommands: `init` (scaffold `.safeai/`), `manifest` (`validate`,
`verify`, `approve`, `export`, `agent-routes`), `rules check`,
`benchmark`, `telemetry` and `welcome`. Run `python -m safeai <command>
--help` for their options.

### Options

| Option | Default | Description |
|--------|---------|-------------|
| `directory` | required | Path to scan |
| `--sarif` | `report.sarif` | SARIF output path (empty string to skip) |
| `--json` | — | JSON output path |
| `--csv` | — | CSV output path, one row per finding |
| `--markdown` | — | Standalone Markdown report output path, every finding in a table |
| `--html` | — | HTML report output path |
| `--manifest` | — | Canonical KYA manifest output path (`safeai-manifest.json`) |
| `--ocsf` | — | Write findings and authority changes as OCSF 1.9.0 events (JSON Lines). File only; see [docs/exports](docs/exports/README.md) |
| `--ssf-set` | — | Write unsigned SSF Security Event Token payloads for MATERIAL / HIGH_RISK authority changes (JSON Lines). File only; `--ssf-issuer`, `--ssf-audience` set `iss` and `aud` |
| `--digest-file` | — | With `--manifest`: write `<canonical-sha256>  <manifest-basename>` to this path. The digest is the one `safeai manifest verify` reports, not a raw file hash, so it is not `sha256sum -c` compatible |
| `--baseline` | — | Prior manifest/report for new/existing comparison |
| `--fail-on-new` | off | With `--baseline`: fail only on new/regressed findings |
| `--baseline-approval` | `<baseline>.approval.json` | Approval record for the baseline manifest, written by `safeai manifest approve M --by X`; reported as `baseline_approval.state`, and `--require-approval` fails unless it is `approved` |
| `--policy` | `.safeai/policy.yml` | Policy-as-code YAML file. A path given here that does not exist is an error (exit 2) |
| `--policy-profile` | — | Named policy profile that extends `--policy`: `developer`, `strict-ci`, `mcp`, `rag`, `production-agent` |
| `--suppressions` | `.safeai/suppressions.yml` | Suppressions YAML file |
| `--strict-suppressions` | off | Exit 1 when expired or moved suppressions are found |
| `--exceptions` | `.safeai/exceptions.yml` | Policy exception records YAML file |
| `--strict-exceptions` | off | Exit 1 when expired or stale exceptions are found (default: warn only) |
| `--require-approval` | off | Exit 1 when an active exception or applied suppression has no approval by someone other than its owner, or the `--baseline` manifest is not approved |
| `--registry` | shared (`SAFEAI_REGISTRY`/`~/.safeai/registry.db`) | Registry database path |
| `--no-registry` | off | Skip registry persistence |
| `--strict-registry` | off | Fail the scan if registry persistence fails |
| `--strict-analysis` | off | Exit 2 when the analysis is incomplete: a file could not be read, a parser, extractor or analyser plugin failed, no file was read, or unread source files in languages SafeAI cannot analyse (such as TypeScript) outnumber the Python files read. The same facts are always in `analysis_completeness` in the JSON report, manifest and SARIF |
| `--pr-comment` | — | Write a reviewer-facing Markdown summary of capability escalations to this path (never posted anywhere) |
| `--pr-comment-stdout` | off | Print the PR comment Markdown to stdout |
| `--pr-comment-post` | off | Post or update the PR comment on GitHub (needs `GITHUB_TOKEN` and a pull-request CI context). The one option that makes a network request; it announces itself on stderr |
| `--fail-on-escalation` | — | Fail if a capability escalation at or above `critical`, `high`, or `medium` is detected (requires `--baseline`) |
| `--fail-on-authority-change` | — | With `--baseline`: fail on tool authority changes at or above `material` or `high-risk` (`material` includes `high-risk`). Inferred-only changes and UNKNOWN never fail this gate |
| `--unknown-authority` | `pass` | Govern unattributable (UNKNOWN) tool authority, and new or wider authority that belongs to no named tool, when the policy sets no `authority.unknown`: `pass`, `review`, or `block` (`block` requires `--baseline`) |
| `--allow-diff-blind-baseline` | off | Warn, not exit 2, when a requested authority gate cannot read the baseline (no `tool_surface` or `normalized_capabilities`) |
| `--scorecard` / `--scorecard-md` | — | Write the SafeAI Security Scorecard as Markdown to this path |
| `--scorecard-json` | — | Write the SafeAI Security Scorecard as JSON (conforms to `safeai/scorecard-schema.json`) |
| `--scorecard-summary` | — | Append the Security Scorecard to the GitHub Actions step summary (`$GITHUB_STEP_SUMMARY`) |
| `--scorecard-fail-under` | — | Fail the scan if the Security Scorecard score is below this value (`0`–`10`) |
| `--rules` | built-in | Custom rules directory |
| `--fail-on` | `critical` | Exit code threshold: `critical`, `high`, `medium` |
| `--fail-on-rule` | — | Fail when any finding matches a rule ID pattern (glob, e.g. `GOV_* MCP_*`). Escalation rules (`ESC_*`) are not findings: use `--fail-on-escalation` |
| `--fail-on-category` | — | Fail when any finding belongs to one of these categories (e.g. `security governance`) |
| `--mcp-ide-scopes` | off | Also discover MCP configurations in IDE folders (`.cursor/`, `.windsurf/`, `.vscode/`) |
| `--experimental-attestation` | — | EXPERIMENTAL, no schema-stability promise. With `--manifest`: also write an unsigned in-toto Agent Authority Attestation to this path |
| `--no-architecture` / `--architecture-mermaid` | — | Omit the architecture diagram from the HTML report / add an interactive Mermaid diagram (loads a script from the internet when the report is opened) |
| `--verbose` | — | Enable verbose output |

### Exit Codes

| Code | Condition |
|------|-----------|
| 0 | No findings at or above threshold; policy outcome not `deny` |
| 1 | Finding at or above threshold, or policy outcome `deny` |
| 2 | Operational error (e.g. `--strict-registry` persistence failure), a requested authority gate that could not be evaluated against the baseline, or an incomplete analysis under `--strict-analysis`. Takes precedence over 1 |

Suppressed findings never trigger exit code 1. With `--fail-on-new`, only
findings classified `new` or `regressed` against the baseline are gated.

### Common Workflows

```bash
# canonical manifest + baseline seed
python -m safeai scan . --manifest safeai-manifest.json

# CI/PR scan: fail only for new or regressed findings
python -m safeai scan . --baseline safeai-manifest.json --fail-on-new --fail-on high

# CI/PR scan: fail on capability escalations and render a PR comment
python -m safeai scan . --baseline safeai-manifest.json \
  --fail-on-escalation high --pr-comment comment.md

# ChangeGuard: fail when a tool's authority changes materially
# (material includes high-risk; inferred-only changes and UNKNOWN never fail)
python -m safeai scan . --baseline safeai-manifest.json \
  --fail-on-authority-change material

# fail the scan if the analysis was incomplete (exit 2)
python -m safeai scan . --strict-analysis

# inspect the shared KYA registry
python -m safeai registry list
python -m safeai registry show <agent-id>
python -m safeai registry history <agent-id>
python -m safeai registry diff <agent-id> --from previous --to latest
python -m safeai registry export --format json --output safeai-kya-inventory.json
```

---

## Example Output

> See [docs/guides/REPORTING_GUIDE.md](docs/guides/REPORTING_GUIDE.md) for a complete guide to
> interpreting each output format (HTML, JSON, SARIF, PR comments, scorecard,
> registry) and triaging findings.

### Terminal

```
SafeAI Scan Summary
Files: 12
Frameworks: langgraph, crewai
MCP assets: 2
Overall AI Risk Score: 73
critical: 1
high: 3
medium: 5
Findings:
[critical] app.py:10 - Untrusted input interpolated into prompt
[high] app.py:22 - Capability detected: shell_execution
[high] mcp.json:1 - MCP configuration does not define authentication
```

### Example: LangGraph agent with MCP

```json
{
  "Framework": "LangGraph",
  "Capabilities": ["Planner", "Memory", "Filesystem", "MCP"],
  "Risk Score": 73,
  "Findings": 9,
  "Critical": 1,
  "High": 3
}
```

---

## CI/CD Integration

SafeAI ships a [GitHub Actions Marketplace action](https://github.com/marketplace/actions/safeai-static-analysis). On other CI systems, install the package and run `python -m safeai scan` with the options above; the exit codes are the same.

```yaml
# GitHub Actions — minimal workflow
name: safeai-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # needed to upload SARIF to code scanning
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5   # the action needs Python 3.11+
        with: { python-version: '3.12' }
      - id: safeai
        uses: IkarusAILabs/SafeAI@v2.26.0   # pin a release tag or commit SHA
        with: { path: '.', fail-on: critical }
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.safeai.outputs.sarif-path != ''
        with: { sarif_file: '${{ steps.safeai.outputs.sarif-path }}' }
```

Pin a release tag (`v2.26.0`) or a full commit SHA. The floating `v2` tag
is not moved on every release and may point at an older version. All
inputs and outputs are documented in [`action.yml`](./action.yml); see
the [CI integration guidance](./docs/ci-integration.md) for baseline and
review practice, and [`docs/exports/agent-dependency-routes.md`](./docs/exports/agent-dependency-routes.md)
for the experimental OpenPulse workflow.

---

## Roadmap

See [ROADMAP.md](./ROADMAP.md) for the full roadmap and
[CHANGELOG.md](./CHANGELOG.md) for every release.

- **Now (v2.17–v2.26): credibility before new signals.** SafeAI is
  measuring its own evidence on code its authors did not write:
  independent review of the benchmark, a real-world change study,
  incident replay, a census of public MCP servers and a claims ledger
  that checks the public claims in CI. Calls for reviewers and labellers
  are open ([#375](https://github.com/IkarusAILabs/SafeAI/issues/375)–[#379](https://github.com/IkarusAILabs/SafeAI/issues/379)).
- **v2.26.0:** a tool shows the access of the helper functions it calls; tools
  defined inside functions and ready-made tools are listed with what they can
  do; `AGENTS.md` and `GEMINI.md` are read; more cloud and database access.
- **v2.25.0:** Jupyter notebooks are read; an adapter for the Claude Agent SDK;
  tools show payments, email, messages and S3 access; a Markdown report.
- **v2.24.0:** each named agent has its own registry entry with its own tools;
  payments and messages are reported; tools show database access, commands
  over SSH and unsafe loading of data.
- **v2.23.0:** findings as CSV; the name an agent has in the code; fewer
  false findings for S3, shell use, Dify, Azure AI Foundry and single OpenAI
  agents; no guessed tool owners in the registry.
- **v2.22.0:** well-known API key formats are found whatever the variable is
  called; tools written as classes are checked; fewer false file-access
  findings; an adapter for Strands Agents; code that can send email.
- **v2.21.0:** secrets are masked in every report, also in call arguments
  and configuration; adapters for Python MCP servers, Pydantic AI and
  smolagents; a review-only list of JavaScript and TypeScript tools.
- **v2.20.0:** far fewer false findings for prompts, tools, MCP files and
  shell use; repeated findings are grouped in the terminal and HTML
  reports; a scan says when most of the source was not read.
- **v2.19.0:** an `insufficient-evidence` policy outcome for gates that
  could not be evaluated; authority in helper functions is reported as
  unattributed; MCP credentials are detected, and masked in the JSON
  report.
- **v2.18.0:** an experimental interface with OpenPulse that records
  which agent could change which dependency in a pull request
  (`safeai manifest agent-routes`, the Action's `agent-routes` input);
  faster scans; reports written atomically.
- **v2.17.0:** fail-closed gate inputs, an analysis-completeness signal
  (`--strict-analysis`) and verifiable signed release provenance.
- **2027 priorities:** finish and publish the credibility studies,
  lower-friction PR delivery, and the OpenPulse interface.

<img width="1024" height="1024" alt="SafeAI_Roadmap" src="https://github.com/user-attachments/assets/de21b305-9e17-4390-a745-e00f9427f8e4" />


---

## SafeAI within Ikarus AI Labs

[Ikarus AI Labs](https://ikaruslabs.net/) is an independent research and open-source engineering initiative focused on understanding, securing and controlling increasingly autonomous AI and robotic systems. Three of its projects look at different moments in the life of an AI agent:

| Stage | Project | What it is for | State |
|---|---|---|---|
| **Prevent** | **SafeAI** | Understand an agent's capabilities and authority before deployment | Early preview, released |
| **Detect** | [TrapAI](https://github.com/IkarusAILabs/TrapAI) | Notice suspicious or unauthorised AI activity, by placing decoys that no legitimate work needs | Early (0.1.0). Works on Linux and Windows (tested in CI on Windows Server and Windows 11, not yet on an everyday PC). Apache-2.0 |
| **Contain** | [HaltAI](https://github.com/IkarusAILabs/HaltAI) ([page](https://ikaruslabs.net/haltai)) | Prepare, rehearse and verify containment at infrastructure level | Research prototype. Drills are simulated; the emergency commands are planned |

[OpenPulse](https://github.com/IkarusAILabs/OpenPulse) ([page](https://ikaruslabs.net/openpulse)) gives evidence for decisions about software dependencies. [RobotID](https://github.com/IkarusAILabs/RobotID) ([page](https://ikaruslabs.net/robotid)) works on evidence about robotics solutions.

**These are separate tools, not one platform.** None of them needs another, and they share no runtime. What exists today is an exchange of files, and both cases are early:

- **OpenPulse:** SafeAI can write which agent could change which dependency in a pull request, and OpenPulse can read that file ([experimental](./docs/exports/agent-dependency-routes.md)).
- **TrapAI:** an optional adapter in TrapAI reads a SafeAI manifest and compares it with what its decoys record. It matches agents by file name only. Nothing flows back to SafeAI.
- **HaltAI:** there is no integration.

---

## Community and research

SafeAI is part of the [Ikarus Open Research Community](./docs/community/README.md). You can take part without writing code:

- **Ask or debate:** [Discussions](https://github.com/IkarusAILabs/SafeAI/discussions), for example [Can we establish an open, evidence-based model for AI agent authority?](https://github.com/IkarusAILabs/SafeAI/discussions/710)
- **Test:** [try SafeAI on a real project](https://github.com/IkarusAILabs/SafeAI/issues/713) and report what it missed.
- **Review:** [check our methods and results independently](https://github.com/IkarusAILabs/SafeAI/issues/712).

---

## Community Contributors

SafeAI is built by and for the AI security community. Thank you to all
contributors who have helped make AI safer.

This list names contributors with more than one merged pull request whose code
has a significant effect on what SafeAI finds, decides or offers, such as a
framework adapter, a new detection or a new report. Single contributions, tests,
documentation and smaller fixes are just as welcome; all work is in the
[merged pull requests](https://github.com/IkarusAILabs/SafeAI/pulls?q=is%3Apr+is%3Amerged).

| Contributor | Key Contributions |
|-------------|-------------------|
| [@i-safonoff](https://github.com/i-safonoff) | `.cursorrules` adapter, control coverage summary, fix for data-flow findings that never matched their rule (PRs #109, #112, #113) |
| [@ARAVIND281](https://github.com/ARAVIND281) | Claude Code permissions resolved in the documented order, data flow followed through a function call, `evidence_type` on every finding (PRs #110, #111, #114) |
| [@be-student](https://github.com/be-student) | Import of portable KYA inventories into the registry (PR #123) |
| [@tyza66](https://github.com/tyza66) | Authority gates that fail closed instead of passing without a usable comparison, and warnings when a gate cannot work (PRs #257, #258, #260, #335) |
| [@zigma51](https://github.com/zigma51) | `insufficient-evidence` policy outcome for fail-closed gates, LangGraph file access fix (PRs #412, #419) |
| [@npgamesbazar-sudo](https://github.com/npgamesbazar-sudo) | Python code in Jupyter notebooks, payment detection, database, HTTP, messaging and S3 access linked to the tool that uses it, unsafe pickle and YAML loads, Markdown report and data-flow paths in SARIF, safety checks for tools written as classes, detection of well-known API key formats (PRs #546, #547, #549, #552, #620, #621, #622, #633, #634, #635, #636, #637, #639, #640) |
| [@Alexander683](https://github.com/Alexander683) | Python MCP server and Pydantic AI adapters, tool calls and imports resolved correctly for smolagents, payment and email access linked to the tool that uses it (PRs #497, #498, #506, #507, #511, #631, #632) |
| [@Golden007-prog](https://github.com/Golden007-prog) | HTML report of the authority benchmark (PRs #239, #240) |
| [@Aming9303](https://github.com/Aming9303) | `safeai init` and `safeai registry components` commands (PRs #82, #83) |
| [@qianeric-backup](https://github.com/qianeric-backup) | CSV report (PR #462) |
| [@drdixit](https://github.com/drdixit) | Imports inside functions, classes, `try` and `if` are read, detection of email sending and of commands started with `os.spawn*`, `os.exec*` and `pexpect` (PRs #540, #541, #630) |
| [@moaedsamer](https://github.com/moaedsamer) | Shell access of a tool found by its calls instead of its text, S3 no longer reported for every use of `boto3` (PRs #528, #531) |
| [@isMeeet](https://github.com/isMeeet) | Claude Agent SDK adapter, LangGraph and Haystack agents listed with and without a name (PRs #627, #628, #629) |
| [@shubham17290](https://github.com/shubham17290) | Detection of commands run over SSH and of more database clients (PRs #608, #609) |
| [@s1reyash](https://github.com/s1reyash) | Tools followed into the helper functions they call, tools defined inside other functions, `AGENTS.md` and Anthropic Python SDK adapters, tools passed directly to the Anthropic and OpenAI APIs, code executors of Google ADK and AutoGen reported as local or sandboxed, ready-made tools of the OpenAI Agents SDK, LangChain and CrewAI, HTTP methods and AWS, Google and Azure storage access linked to the tool that uses them (PRs #654, #655, #656, #657, #658, #659, #660, #682, #683, #684, #685, #687) |
| [@zok213](https://github.com/zok213) | smolagents adapter, shell access no longer reported for instruction files that forbid it (PRs #500, #678) |

See [CONTRIBUTING.md](./CONTRIBUTING.md) for how to get involved.

---

## Documentation

| Document | Description |
|----------|-------------|
| [User Guide](./docs/guides/USER_GUIDE.md) | Installation, scanning, baselines, policies and CI |
| [Understanding Decisions](./docs/guides/UNDERSTANDING_DECISIONS.md) | What each policy decision means and what to do next |
| [FAQ](./docs/guides/FAQ.md) | Common questions about scan results, CI and troubleshooting |
| [Reporting Guide](./docs/guides/REPORTING_GUIDE.md) | How to read each report format and triage findings |
| [Rules Reference](./docs/reference/RULES_REFERENCE.md) | Every rule, what it detects and its severity |
| [Framework Support](./docs/reference/FRAMEWORK_SUPPORT.md) | What each framework adapter detects, and its maturity |
| [KYA Manifest](./docs/reference/KYA_MANIFEST.md) | The manifest contract, digests and verification |
| [Limitations](./docs/reference/LIMITATIONS.md) | What SafeAI does not and cannot tell you |
| [Release Verification](./docs/reference/VERIFICATION.md) | Verifying signatures and provenance of a release |
| [CI/CD Integration](./docs/ci-integration.md) | Baseline and review practice in CI |
| [Roadmap](./ROADMAP.md) | Research layers, credibility track and 2027 priorities |
| [Credibility Track](./docs/research/CREDIBILITY_TRACK.md) | Pre-registered studies of SafeAI on code its authors did not write |
| [Release Notes](./docs/release/RELEASE_NOTES.md) | Per-release notes |
| [Upgrade Guide](./docs/release/UPGRADE.md) | v1.x → v2.0.0 migration |
| [Contributing](./CONTRIBUTING.md) | How to get involved |
| [DCO](./DCO.md) | Contribution sign-off (Developer Certificate of Origin) |
| [Security](./SECURITY.md) | Vulnerability reporting and response |
| [Privacy](./PRIVACY.md) | Telemetry and data handling |
| [Governance & Editions](./docs/GOVERNANCE_AND_EDITIONS.md) | Community vs Corporate boundary and non-negotiables |

---

## License

SafeAI is released under the Apache 2.0 License. Some research data in this
repository comes from others and has its own license; see [NOTICE](NOTICE).

SafeAI is developed by [Ikarus AI Labs](https://ikaruslabs.net), a
non-profit initiative based in Cambridge, UK. A separately licensed
commercial edition is planned; it is not available today. What stays free
is set out in [Governance & Editions](./docs/GOVERNANCE_AND_EDITIONS.md).
