# SafeAI — Support Matrix

## Python Versions

| Version | Status | CI Tested |
|---------|--------|-----------|
| 3.11 | Supported | Yes |
| 3.12 | Supported | Yes |
| 3.13 | Supported | Yes |
| 3.14 | Supported | Yes |
| 3.10 | Not supported | No (`requires-python >= 3.11`) |

## Platforms

| Platform | Status | Notes |
|----------|--------|-------|
| Linux (Ubuntu 24.04) | Supported | Primary CI platform |
| macOS | Supported | No platform-specific code |
| Windows | Supported | No platform-specific code |

## Source Files

| Source | Status | Notes |
|--------|--------|-------|
| Python (`.py`) | Supported | Full analysis |
| Jupyter notebook (`.ipynb`) | Supported | Python code cells only; markdown and outputs are not read, magic and shell lines are left out, a cell that is not Python is skipped and listed by cell number, findings use the line in the `.ipynb` file |
| Codex project TOML | Experimental | `.codex/config.toml` at the scan root or in nested directories |
| Other languages | Counted, not analysed | Reported as unread source |

## Framework Adapters

| Framework | Adapter | Detects | Config Files |
|-----------|---------|---------|--------------|
| Azure AI Foundry | `azure_foundry` | AzureFoundry framework | Python imports |
| Bedrock Agent | `bedrock_agent` | Bedrock Agent framework | Python imports |
| AGENTS.md | `agents_md` | Coding-agent instruction files at root or subfolders | File name |
| Anthropic Python SDK | `anthropic_sdk` | `@beta_tool`, `@beta_async_tool`, and `beta.messages.tool_runner` tools | Python imports |
| Claude Agent SDK | `claude_agent_sdk` | Claude Agent SDK options and `@tool` tools | Python imports |
| Claude Code | `claude_code` | Claude Code config | `.claude/settings.json`, `CLAUDE.md`, `.mcp.json` |
| OpenAI Codex | `codex` | Declared approval policy, sandbox mode, and MCP servers | `.codex/config.toml` |
| CrewAI | `crewai` | CrewAI framework | Python imports |
| Cursor Rules | `cursorrules` | Cursor IDE config | `.cursorrules`, `.cursor/rules/*.mdc` |
| Dify | `dify` | Dify workflow | Python imports |
| Gemini CLI | `gemini_cli` | Gemini CLI Markdown instructions | `GEMINI.md` at the scan root or in nested directories |
| Google ADK | `google_adk` | Google ADK framework | Python imports |
| Haystack | `haystack` | Haystack framework | Python imports |
| LangChain | `langchain` | LangChain framework | Python imports |
| LangGraph | `langgraph` | LangGraph framework | Python imports |
| LlamaIndex | `llamaindex` | LlamaIndex framework | Python imports |
| Mastra | `mastra` | Mastra framework | Python files only; TypeScript projects are not detected |
| MCP Server (Python) | `mcp_server` | `mcp.server` / `fastmcp` servers and tools | Python imports |
| Microsoft Agent | `microsoft_agent_framework` | Microsoft Agent Framework | Python imports |
| n8n | `n8n` | n8n workflow | JSON workflow files |
| OpenAI Agents | `openai_agents` | OpenAI Agents SDK and its ready-made tools | Python imports |
| OpenClaw | `openclaw` | OpenClaw config | `.openclaw/*.json`, `.openclaw/*.yaml`, `.openclaw.yaml` |
| Pydantic AI | `pydantic_ai` | Pydantic AI agents and tools | Python imports |
| GitHub Copilot | `copilot` | Copilot instructions | `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.copilot/instructions.md`, `.copilot/*.yml` |
| Semantic Kernel | `semantic_kernel` | Semantic Kernel | Python imports |
| smolagents | `smolagents` | Hugging Face smolagents | Python imports |
| Strands Agents | `strands` | Strands agents and registered tools | Python imports |
| Windsurf | `windsurf` | Windsurf IDE config | `.windsurfrules` |

## Output Formats

| Format | Flag | Description |
|--------|------|-------------|
| Terminal | (default) | Human-readable terminal output |
| JSON | `--json PATH` | Machine-readable JSON report |
| CSV | `--csv PATH` | One row per finding, for spreadsheets and SIEM import |
| Markdown | `--markdown PATH` | Standalone report with every finding in a table, sorted by severity |
| SARIF 2.1.0 | `--sarif PATH` | GitHub Advanced Security format |
| HTML | `--html PATH` | Self-contained interactive report |
| PR Comment | `--pr-comment-path PATH` | Reviewer-facing escalation summary |
| Scorecard | `--scorecard PATH` | Security scorecard (Markdown) |
| KYA Manifest | Auto-generated | `safeai-manifest.json` in `.safeai/` |

## CI Platforms

| Platform | Status | Notes |
|----------|--------|-------|
| GitHub Actions | Supported | Primary CI, official Action available |
| GitLab CI | Supported | Via `safeai/kya/ci_context.py` |
| Azure Pipelines | Supported | Via `safeai/kya/ci_context.py` |
| Other | Best effort | Generic CI detection |

## GitHub Action

```yaml
- uses: IkarusAILabs/SafeAI@v2.26.0   # pin a release tag or commit SHA
  with:
    path: .
    fail-on: critical
```

### Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `path` | No | `.` | Directory or file to scan |
| `version` | No | `''` | SafeAI PyPI version to install |
| `fail-on` | No | `critical` | Minimum severity for non-zero exit |
| `sarif` | No | `safeai-results.sarif` | SARIF output path |
| `rules` | No | `''` | Custom rules directory |
| `baseline` | No | `''` | Prior report for diff comparison |
| `fail-on-new` | No | `false` | Fail only on new/regressed findings |
| `fail-on-escalation` | No | `''` | Escalation severity threshold |
| `no-registry` | No | `true` | Skip registry creation |
| `extra-args` | No | `[]` | Additional CLI arguments |
| `scorecard` | No | `safeai-scorecard.md` | Scorecard output path |
| `scorecard-json` | No | `safeai-scorecard.json` | JSON scorecard path |
| `scorecard-summary` | No | `true` | Write scorecard to job summary |
| `scorecard-fail-under` | No | `''` | Minimum score threshold |
| `pr-comment-post` | No | `false` | Post PR comment on GitHub |

### Outputs

| Output | Description |
|--------|-------------|
| `sarif-path` | Absolute path to SARIF file |
| `scorecard-path` | Absolute path to scorecard |
| `safeai-version` | Installed SafeAI version |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean scan (no findings at/above threshold) |
| 1 | Findings at or above `--fail-on` threshold |
| 2 | Scan error (invalid path, parse failure, etc.) |

## Rule Coverage

| Category | Rules | Description |
|----------|-------|-------------|
| `CAP_*` | 27 | Capability detection |
| `CC_*` | 10 | Claude Code specific |
| `CODEX_*` | 2 | Codex approval and sandbox settings |
| `DATA_*` | 1 | Data classification |
| `DATAFLOW_*` | 6 | Data-flow tracking |
| `DEP_*` | 2 | Dependency correlation |
| `ENV_*` | 1 | Environment analysis |
| `GOV_*` | 10 | Governance controls |
| `IAC_*` | 4 | Repository IaC identities and grants |
| `MCP_*` | 4 | MCP configuration |
| `MODEL_*` | 3 | Model configuration |
| `PROMPT_*` | 4 | Prompt injection detection |
| `PROMPT_FILE_*` | 4 | Prompt file scanning |
| `SKILL_*` | 5 | Skill analysis |
| `SOD_*` | 1 | Separation of duties |
| `TOOL_*` | 6 | Tool analysis |
| `WORKFLOW_*` | 4 | Workflow analysis |

## Links

- [README](../../README.md)
- [Release Notes](../release/RELEASE_NOTES.md)
- [Upgrade Guide](../release/UPGRADE.md)
- [Release Channels](../release/RELEASE_CHANNELS.md)
- [Security Policy](../../SECURITY.md)
- [Known Limitations](./LIMITATIONS.md)
