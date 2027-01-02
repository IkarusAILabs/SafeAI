# Contributing to SafeAI

Welcome, and thank you for considering contributing to SafeAI.

SafeAI is a **community-driven Static AI Capability & Risk Analyzer** — think SonarQube for AI agents and workflows. We believe that making AI systems safer should be open, collaborative, and accessible to everyone.

This guide will help you get started, whether you're adding your first rule or building a complete framework adapter.

---

## Project Vision

SafeAI is intentionally:

- **Lightweight** — no external services, no runtime, no LLM calls
- **Environment agnostic** — works in any CI/CD pipeline, on any OS
- **CI/CD friendly** — SARIF output, exit codes, GitHub Actions ready
- **Plugin based** — frameworks, analyzers, and rules are all pluggable
- **Community driven** — built by and for the AI security community

Our mission: **The lightweight, open-source Static AI Capability & Risk Analyzer for CI/CD pipelines.**

---

## What SafeAI does, and what it does not claim

SafeAI reads an agent's source code and configuration, without running it, and shows what the agent could do and what changed. It does not watch running agents, see live permissions, or certify that an agent is safe. See [Limitations](./docs/reference/LIMITATIONS.md).

## Ways to take part

You don't have to write code.

| You are… | You could… |
|---|---|
| **A developer** | Take a [starter task](https://github.com/IkarusAILabs/SafeAI/issues/1), or add a framework, rule or capability ([guides](./docs/guides)) |
| **A security researcher** | Look for authority that SafeAI misses, or join the [discussion on a model for agent authority](https://github.com/IkarusAILabs/SafeAI/discussions/710) |
| **An academic researcher** | Review or label for a [pre-registered study](https://github.com/IkarusAILabs/SafeAI/issues/712), or propose one |
| **A tester** | Scan a real project and [tell us what was wrong or missing](https://github.com/IkarusAILabs/SafeAI/issues/713) |
| **A technical writer** | Improve a page that confused you |
| **A practitioner** | [Run SafeAI on your pull requests for a month](https://github.com/IkarusAILabs/SafeAI/issues/379) and say whether it helped |

| You want to… | Go to |
|---|---|
| Ask a technical question | [Discussions, Q&A](https://github.com/IkarusAILabs/SafeAI/discussions/categories/q-a) |
| Discuss a research idea | [Discussions, Ideas](https://github.com/IkarusAILabs/SafeAI/discussions/categories/ideas). Once it is concrete, use the *Research contribution* form |
| Report a bug or a false positive | The [issue forms](https://github.com/IkarusAILabs/SafeAI/issues/new/choose) |
| Report a test or a reproduction | The *Independent evaluation result* form |
| Report a vulnerability | [SECURITY.md](./SECURITY.md), never a public issue |

SafeAI is part of the [Ikarus Open Research Community](./docs/community/README.md). Its [governance page](./docs/community/GOVERNANCE.md) covers credit, conflicts of interest and how a proposal becomes a decision.

---

## Quick Start for Contributors

```bash
git clone https://github.com/IkarusAILabs/SafeAI.git
cd SafeAI
pip install -e ".[dev]"
```

---

## Development Workflow

1. **Fork** the repository
2. **Create a branch** from `main`:
   ```bash
   git checkout -b feat/my-contribution
   ```
3. **Make your changes** — keep them focused and small
4. **Run tests**:
   ```bash
   python -m pytest
   ```
5. **Lint your code**:
   ```bash
   ruff check .
   ```
6. **Commit** using conventional commits (see below)
7. **Push** and open a Pull Request

---

## Running Tests

```bash
# Run all tests
python -m pytest

# Run specific test file
python -m pytest tests/test_semantic.py

# Run with verbose output
python -m pytest -v

# Run with coverage
python -m pytest --cov=safeai

# Verify release metadata, rules, changelog, and Action I/O consistency
python scripts/check_release.py
```

The release workflow runs the same checker before building or publishing
artifacts, so failures block the release at the pre-release checklist gate.

---

## Coding Standards

- Follow **PEP 8**
- Use **type hints** for all public functions and methods
- Keep functions small — one responsibility per function
- Prefer **clarity over cleverness**
- Avoid unnecessary abstractions
- Include **docstrings** for modules, classes, and public functions
- Use **f-strings** for string formatting

---

## Pull Request Process

1. Sign off every commit (`git commit -s`; see [DCO.md](./DCO.md))
2. Ensure all tests pass
3. Add tests for new functionality
4. Update documentation if needed
5. Fill out the PR template completely
6. Reference any related issues

All commits are checked for `Signed-off-by` trailers in CI. Note the
[Community/Corporate boundary](./docs/GOVERNANCE_AND_EDITIONS.md):
detection improvements always belong to the free Community core.

### What reviewers look for:

- **Correctness** — does the code do what it claims?
- **Simplicity** — can it be simpler?
- **Security** — does it introduce new risks?
- **Test coverage** — are edge cases covered?
- **Documentation** — will contributors understand this next month?

---

## Commit Message Recommendations

Use [conventional commits](https://www.conventionalcommits.org/):

```
feat: add Docker capability detection
fix: correct false positive in prompt injection rule
docs: improve architecture documentation for contributors
test: add coverage for capability analyzer
refactor: simplify parser result merging
chore: update dependency versions
```

---

## Documentation Standards

- Keep explanations **simple and practical**
- Include **concrete examples** — not abstract descriptions
- Use **diagrams** where helpful (Mermaid preferred)
- Update documentation **in the same PR** as the code change
- Prefer **active voice** ("Run the scanner" not "The scanner should be run")

---

## Getting Help

- Open a [Discussion](https://github.com/IkarusAILabs/SafeAI/discussions)
- Check [GOOD_FIRST_ISSUES.md](./docs/contributing/GOOD_FIRST_ISSUES.md) for starter tasks
- Read [ARCHITECTURE_FOR_CONTRIBUTORS.md](./docs/architecture/ARCHITECTURE_FOR_CONTRIBUTORS.md) to understand the codebase
---

## Community Contributors

We are grateful to everyone who contributes to SafeAI.

This list names contributors with more than one merged pull request whose code
has a significant effect on what SafeAI finds, decides or offers, such as a
framework adapter, a new detection or a new report. Single contributions, tests,
documentation and smaller fixes are just as welcome; all work is in the
[merged pull requests](https://github.com/IkarusAILabs/SafeAI/pulls?q=is%3Apr+is%3Amerged).

| Contributor | Contributions |
|-------------|---------------|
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

Your contributions help make AI safer for everyone. Thank you!

---

<img width="1024" height="1024" alt="SafeAI_Contribute_Everyone" src="https://github.com/user-attachments/assets/9d0efd4d-c52d-424a-bfaa-941272ce1f63" />


## Code of Conduct

Be respectful, inclusive, and constructive. We welcome contributors of all backgrounds and experience levels.

---

Thank you for making AI safer — one contribution at a time.

If SafeAI is useful to you, consider giving the repo a ⭐ — it helps other teams discover the project and is one of the easiest ways to support it besides code.
