# SafeAI design-partner onboarding pack (GENERIC DRAFT, NOT AN INVITATION)

> **AI-prepared draft (Claude) for the research owner.** First written
> 2026-12-07, updated 2026-12-28 to SafeAI 2.19.0. **Internal: not sent
> to anyone, and not an offer to take part.** C-7 has no approved protocol
> (decision D-7). Do not send this pack until it has one and the owner
> agrees to send it. Section 8 holds placeholders the owner must fill. Every file cited is at tag `v2.19.0`
> (commit `00e5f04`).

**What was checked on 2026-12-28.** The commands in section 5, with the
released 2.19.0 package, on a small throwaway project (one MCP
configuration, one Python agent). The action's driver script from
`v2.19.0`, run locally on the same project with the install step
skipped. The workflow in section 4: its YAML parses and its inputs exist
in `action.yml`. **Not checked:** a run in GitHub Actions. That is
outstanding, and needed before anyone receives this.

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
- **Expect a long first report.** "The first scan of a large repository
  still produces far more findings than one person can review"
  (`docs/release/RELEASE_NOTES.md`, v2.19.0, *Known limits*). The
  throwaway project, with two small files, gave 38 findings.

## 2. What stays local

- **The scan.** It reads the checked-out workspace and writes its report
  files there (`docs/github-actions-example.md`, *Trust boundary*). It
  also writes `.safeai/config.yml`, which holds a random project ID, into
  the scanned folder. On a laptop, delete it or ignore it in Git.
- **Telemetry** is off unless someone runs `safeai telemetry on` or sets
  `SAFEAI_TELEMETRY=1`. Even when on, it never sends paths, repository
  names, code or findings (`PRIVACY.md`).
- **Network use by the action itself:**
  - `pip install SafeAI-Static-Analyzer` from PyPI (`scripts/safeai-action.py`, line 77);
  - GitHub API requests to post the comment, **only** if
    `pr-comment-post: 'true'` (`action.yml`, from line 97).
- **The KYA registry** is not written by default (`no-registry: true`,
  `action.yml`, from line 70).

## 3. GitHub permissions

| You want | Job permissions |
|---|---|
| Scan only, SARIF kept as a workflow artifact | `contents: read` |
| A PR comment | add `pull-requests: write`, set `pr-comment-post: 'true'`, and pass `GITHUB_TOKEN` in the step's `env` |
| Findings in the code-scanning tab | add `security-events: write`, plus a `github/codeql-action/upload-sarif` step |

The action does not pass a token on by itself. Without `GITHUB_TOKEN` in
the step's `env`, SafeAI prints "failed to post PR comment (check
GITHUB_TOKEN and CI context)" and the scan's exit code does not change
(checked locally). On pull requests from forks, GitHub normally gives a
read-only token, so no comment is posted there.

Do not pass broad tokens through `extra-args`
(`docs/github-actions-example.md`).

## 4. Recommended review-only configuration

The action **cannot be told never to fail**. `fail-on` accepts only
`critical`, `high` or `medium` (`scripts/safeai-action.py` line 35). To
keep SafeAI from blocking merges, mark the step
`continue-on-error: true`.

```yaml
name: SafeAI (review only)
on: [pull_request]
permissions:
  contents: read
jobs:
  safeai:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: '3.12'  # the action needs 3.11 or later
      - id: safeai
        uses: IkarusAILabs/SafeAI@00e5f049c7eaa3c444537c8743ee6c53902a7ef0 # v2.19.0
        continue-on-error: true   # review only: never blocks the PR
        with:
          path: '.'
          version: '2.19.0'       # pins the scanner; empty means the latest release
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always() && steps.safeai.outputs.sarif-path != ''
        with:
          name: safeai-report
          path: ${{ steps.safeai.outputs.sarif-path }}
```

For a PR comment, add `pull-requests: write` under `permissions`, and
this to the `safeai` step:

```yaml
        env:
          GITHUB_TOKEN: ${{ github.token }}
        with:
          path: '.'
          version: '2.19.0'
          pr-comment-post: 'true'
```

Pin both the action (the commit) and the scanner (`version`). Do not use
the `v2` tag: it still points to commit `b77ed4c` of 2026-09-27.

## 5. Trying it locally first

Python 3.11 to 3.14. Run it in a checkout you can clean up.

```bash
python -m pip install SafeAI-Static-Analyzer==2.19.0
safeai --version
safeai telemetry status
safeai scan . --no-registry --sarif safeai.sarif --json safeai.json --manifest safeai-manifest.json
safeai scan . --no-registry --sarif safeai.sarif --pr-comment safeai-comment.md
safeai scan . --no-registry --sarif safeai.sarif --baseline safeai-manifest.json --fail-on-escalation high
```

The first scan writes a baseline (`safeai-manifest.json`). The second
writes the comment to a file and posts nothing. The third compares with
the baseline; on unchanged code it exits 0. Exit 1 means a gate failed,
and exit 2 means the scan or a gate could not be completed.

## 6. If you already use an earlier version

From `docs/release/RELEASE_NOTES.md`, v2.19.0. **A gate can fail once on
unchanged code**, because SafeAI now reports authority it used to drop.

| Change in 2.19.0 | What you may see | What to do |
|---|---|---|
| Stored `--json` reports from earlier versions contain MCP `env`, header and argument values as written | Literal credentials in old reports | Treat them as exposed and rotate them. SARIF, the manifest and the HTML report did not contain them |
| Authority in helper functions is reported, as unattributed | `--fail-on-escalation` or `--fail-on-new` can fail against an older baseline | Review the result, then write a new baseline |
| `--unknown-authority` also covers unattributed authority | `block` can fail, `review` can ask for review | Same |
| AutoGen tools show write access and HTTP calls | New or wider authority in a first comparison | Same |
| `MCP_HARDCODED_SECRET` never fired before | A new critical finding for a literal credential in an MCP configuration | Rotate the credential and remove it from the file |
| Manifest contract 1.4.0 | Older readers reject a manifest with the `insufficient-evidence` outcome, which only a refused scan writes | Update the reader |

The helper-function change was reproduced on the throwaway project. With
a baseline from 2.18.0 and no code change, 2.19.0 exits 1 with
`--fail-on-escalation high` and with `--unknown-authority block`. With a
baseline from 2.19.0, both exit 0.

## 7. What the PR comment and SARIF contain, and how to remove SafeAI

- **The PR comment** is generated report output posted by the action. It
  is not a reviewer's opinion.
- **SARIF 2.1.0** is the standard results format code-scanning tools read.
  Each result carries a stable rule ID and, where its rule maps to one,
  control-framework entries (`properties.controls`). Those mappings are
  "not a compliance, coverage or conformance claim"
  (`docs/sarif-review-guidance.md`).
- **To remove it,** delete the workflow file, or the SafeAI step. Nothing
  is committed to the repository, and nothing persists outside the
  runner, except the workflow artifact (governed by your retention
  setting) and any PR comments already posted.

## 8. What is recorded and published: OWNER TO FILL (D-7)

Placeholder, from the one line of C-7 in `CREDIBILITY_TRACK.md`: "records,
per review request, whether the maintainer acted on it, dismissed it as
noise, or ignored it."

The owner decides:
- who records this;
- where it is kept;
- whether projects are named in any publication;
- consent wording;
- the trial length (the roadmap says one month).

## 9. Before this pack can be sent

- [ ] The C-7 protocol is approved (D-7) and section 8 is filled.
- [ ] The owner agrees to send it.
- [ ] The section 4 workflow has run end to end in GitHub Actions, with
      and without the PR comment.
- [ ] The versions and commits here are still the ones to use.

The README problems recorded as Q-6 in
`../quality-reports/SAMPLE_QA.md` (earlier address, missing step `id`,
missing permission) are fixed in the 2.19.0 README. Two pages that still
showed `IkarusAILabs/SafeAI@v2` after that release,
`docs/guides/DEVELOPER_GUIDE.md` and `docs/reference/SUPPORT_MATRIX.md`,
now show the README's pin.

## 10. Not included, on purpose

- Anything specific to a project. No prospective partner is named or
  profiled until C-7 has a protocol (D-7).
- Outreach text. Contacting maintainers is the owner's call.
- Any claim that SafeAI identifies which agent made a change.
