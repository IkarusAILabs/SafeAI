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

This list names contributors for high-impact work, such as a framework adapter, a
new detection, or a fix that changes results for many projects. Work by
other contributors is in the
[merged pull requests](https://github.com/IkarusAILabs/SafeAI/pulls?q=is%3Apr+is%3Amerged).

| Contributor | Contributions |
|-------------|---------------|
| [@i-safonoff](https://github.com/i-safonoff) | `.cursorrules` framework adapter, `rule_coverage_summary()`, RULES_REFERENCE.md, dataflow rule ID casing fix |
| [@ARAVIND281](https://github.com/ARAVIND281) | Claude Code permission evaluation order fix, interprocedural data-flow tracking, `evidence_type` on every finding, exception scope-escape boundary tests (PRs #110, #111, #114, #220) |
| [@adnqcr7-code](https://github.com/adnqcr7-code) | Framework detection tests (LangGraph, CrewAI, LlamaIndex, n8n, Claude Code), CI integration docs, SARIF review guidance |
| [@be-student](https://github.com/be-student) | Portable registry import, MCP tool-pattern golden fixtures, canonical release checklist (PRs #123, #124, #125) |
| [@tyza66](https://github.com/tyza66) | Authority-gate fail-closed audit: per-side access-mode provenance, diff-gate blind warning covering flag and policy-file gates, diff-dependent gates that fail closed (PRs #257, #258, #260, #335) |
| [@WintersCoder](https://github.com/WintersCoder) | Package-manager and SPIFFE benchmark assertions: install-to-publish regression check, per-workload identity-state expectations (PR #307) |
| [@zigma51](https://github.com/zigma51) | `insufficient-evidence` policy outcome for fail-closed gates, six adversarial authority-attribution benchmark fixtures, LangGraph file-access fix, claims ledger extension, FAQ and policy-decision guide (PRs #407, #408, #412, #413, #419, #429) |
| [@npgamesbazar-sudo](https://github.com/npgamesbazar-sudo) | Issue forms, labels guide matched to the real labels, SARIF upload validated in GitHub code scanning and documented (PRs #471, #472, #474) |
| [@Alexander683](https://github.com/Alexander683) | Python MCP server and Pydantic AI adapters, `safeai benchmark` failing when nothing matches, output folder checks for the remaining export options, tool calls and imports resolved correctly for smolagents (PRs #489, #490, #497, #498, #506, #507, #511) |
| [@Solarthis](https://github.com/Solarthis) | Detection of hidden instructions in MCP tool descriptions (PR #107) |
| [@YaoSong808](https://github.com/YaoSong808) | OpenClaw and GitHub Copilot config adapters (PR #159) |
| [@shanatheundead1127-cloud](https://github.com/shanatheundead1127-cloud) | Whole-word matching of MCP tool names, so unrelated words no longer add capabilities (PR #437) |
| [@zok213](https://github.com/zok213) | smolagents adapter (PR #500) |
| [@manuacharya](https://github.com/manuacharya) | Strands Agents adapter (PR #496) |
| [@firefly293](https://github.com/firefly293) | Tools registered in code with an agent or MCP server are no longer reported as orphans (PR #539) |
| [@drdixit](https://github.com/drdixit) | Detection of email sending and of commands started with `os.spawn*`, `os.exec*` and `pexpect` (PRs #540, #541) |

Your contributions help make AI safer for everyone. Thank you!

---

<img width="1024" height="1024" alt="SafeAI_Contribute_Everyone" src="https://github.com/user-attachments/assets/9d0efd4d-c52d-424a-bfaa-941272ce1f63" />


## Code of Conduct

Be respectful, inclusive, and constructive. We welcome contributors of all backgrounds and experience levels.

---

Thank you for making AI safer — one contribution at a time.

If SafeAI is useful to you, consider giving the repo a ⭐ — it helps other teams discover the project and is one of the easiest ways to support it besides code.
