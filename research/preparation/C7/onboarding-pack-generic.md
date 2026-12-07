# SafeAI design-partner onboarding pack (GENERIC DRAFT)

> **AI-prepared draft (Claude), 2026-12-07, for the research owner.** Not
> sent to anyone. C-7 has no protocol yet (decision D-7), so the
> sections on what is recorded and published are **placeholders the owner
> must fill**. Every factual statement cites the file it comes from at
> `main` `a10a852`.

## 1. What SafeAI scans

SafeAI reads the files under the `path` you give it (default `.`, the
repository root; `action.yml` lines 10 to 13). From source code and
configuration it builds a model of what an AI agent in the repository
could *potentially* be allowed to do: its tools, their capabilities and
their access modes. It does **not** run your code, start your MCP
servers or call your agents. That property is tested
(`CREDIBILITY_TRACK.md`, C-8: "Never executes code").

What SafeAI's output means, and does not mean:
- A reported capability is **potential authority found in the files**,
  not proof that an agent uses it, and not a vulnerability.
- SafeAI does not identify which agent actually made a change. A route
  through a configuration or a dependency is not evidence of an actor.
- It says nothing about deployed or run-time state.

## 2. What stays local

- **The scan.** It reads the checked-out workspace and writes report
  files in the runner (`docs/github-actions-example.md`, *Trust boundary*).
- **Telemetry** is off unless someone runs `safeai telemetry on` or sets
  `SAFEAI_TELEMETRY=1`. Even when on, it never sends paths, repository
  names, code or findings (`PRIVACY.md`).
- **Network use by the action itself:**
  - `pip install SafeAI-Static-Analyzer` from PyPI (`scripts/safeai-action.py`, line 77);
  - one GitHub API request, **only** if `pr-comment-post: true`
    (`action.yml` lines 96 to 103).
- **The KYA registry** is not written by default (`no-registry: true`,
  `action.yml` lines 69 to 72).

## 3. GitHub permissions

| You want | Job permissions |
|---|---|
| Scan only, SARIF kept as a workflow artifact | `contents: read` |
| A PR comment | add `pull-requests: write`, and set `pr-comment-post: 'true'` |
| Findings in the code-scanning tab | add `security-events: write`, plus a `github/codeql-action/upload-sarif` step |

Nothing else is needed. Do not pass broad tokens through `extra-args`
(`docs/github-actions-example.md`).

## 4. Recommended review-only configuration

The action **cannot be told never to fail**. `fail-on` accepts only
`critical`, `high` or `medium` (`scripts/safeai-action.py` line 35). For
a trial in which SafeAI must not block merges, mark the step
`continue-on-error: true`.

```yaml
name: SafeAI (review-only trial)
on: [pull_request]
permissions:
  contents: read
  pull-requests: write        # only if you want the PR comment
jobs:
  safeai:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<pinned-sha>
      - uses: actions/setup-python@<pinned-sha>
        with: { python-version: '3.12' }
      - id: safeai
        uses: IkarusAILabs/SafeAI@<pinned-sha-of-a-release>
        continue-on-error: true   # review-only: never blocks the PR
        with:
          path: '.'
          version: '2.17.0'       # pin the scanner; empty means "latest"
          pr-comment-post: 'true' # optional
      - uses: actions/upload-artifact@<pinned-sha>
        if: always()
        with:
          name: safeai-report
          path: ${{ steps.safeai.outputs.sarif-path }}
```

**To check before sending:**
- the pinned SHA of the release the owner chooses;
- that `version: '2.17.0'` is still the release to use;
- that this workflow runs end to end (not run in this draft).

## 5. What the PR comment and SARIF contain

- **The PR comment** is generated report output posted by the action. It
  is not a reviewer's opinion.
- **SARIF 2.1.0** is the standard results format code-scanning tools read.
  Each result carries a stable rule ID and the control-framework entries
  it maps to (`properties.controls`). Those mappings are "not a
  compliance, coverage or conformance claim"
  (`docs/sarif-review-guidance.md`).

## 6. How to remove it

Delete the workflow file, or the SafeAI step. Nothing is installed in the
repository, and nothing persists outside the runner, except the workflow
artifact (governed by your retention setting) and any PR comments
already posted.

## 7. What is recorded and published: OWNER TO FILL (D-7)

Placeholder, from the one line of C-7 in `CREDIBILITY_TRACK.md`: "records,
per review request, whether the maintainer acted on it, dismissed it as
noise, or ignored it."

The owner decides:
- who records this;
- where it is kept;
- whether projects are named in any publication;
- consent wording;
- the trial length (the roadmap says one month).

## 8. Compatibility problems found while preparing this pack

These are reported to the owner and not fixed. See
`../quality-reports/SAMPLE_QA.md`, finding Q-6.

- The README's Actions example (lines 515 to 530):
  - uses the earlier address `ikaruscareer/SafeAI@v2`;
  - reads `steps.safeai.outputs.sarif-path` from a step with no `id: safeai`;
  - uploads SARIF with only `contents: read`.
- The `v2` tag points to commit `b77ed4c` of 2026-09-27, not to v2.17.0.
  A partner following the README gets a September action wrapper (the
  scanner itself installs from PyPI at the latest version unless
  `version` is set).
- The action needs Python 3.11 or later on the runner (`action.yml`,
  first step), so `actions/setup-python` must come first.

## 9. Not included, on purpose

- Anything specific to a project. No prospective partner is named or
  profiled until C-7 has a protocol (D-7).
- Outreach text. Contacting maintainers is the owner's call.
- Any claim that SafeAI identifies which agent made a change.
