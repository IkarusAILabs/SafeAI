# Preparation inventory (milestone 1)

> AI-prepared (Claude), 2026-12-07, from `main` at `a10a852` and the
> local study folders `safeai-c2-study/` and `safeai-c5-census/`. Read
> without opening any file that holds SafeAI's answers (`key.jsonl`,
> `units.jsonl`, replay output).

## Sources read

`ROADMAP.md` (credibility rows and the 2027 priorities),
`docs/research/RESEARCH_ALIGNMENT.md`, `docs/research/CREDIBILITY_TRACK.md`
(in full), `tests/benchmarks/authority-pending/README.md`,
`research/credibility/README.md`, `scripts/label_kit.py`,
`scripts/incident_verify.py`, `scripts/census.py`, `action.yml`,
`scripts/safeai-action.py`, `docs/github-actions-example.md`,
`docs/sarif-review-guidance.md`, `PRIVACY.md`, and
`docs/benchmarks/authority/PENDING_TRUTH_REVIEW_296_300.md`.
**Not read:** the GitHub issues for C-1 to C-7. The GitHub connector
failed to connect in this session, and I did not go to the issues another
way. Anything they add is missing here.

## Per activity

### C-1: review of 44 pending cases

| | |
|---|---|
| Official packets | `python scripts/label_kit.py review-packets --out review/ --reviewers a,b`, which writes 44 packets, `INDEX.md`, and one `review-sheet.<name>.csv` per reviewer. **Verified:** this run produced 44 packets (in a scratch folder, not kept) |
| Agreement | `label_kit.py agreement A.csv B.csv --field verdict`: percent agreement, Cohen's kappa, disagreement list |
| Promotion | By hand, following `authority-pending/README.md` §Promoting a case |
| Status | Review not started; no reviewer recruited (`ROADMAP.md`) |
| What a packet has | The task, the input files (cut at 400 lines), the candidate truth by key with a one-line meaning per key, and the AI-drafted "Author's note" |
| What it lacks | A glossary (access-mode scale, capability names, IaC and identity terms), links to the framework's own documentation, line numbers on the input, and how to read the truth keys that compare exact sets |
| Can be automated without a protocol change | A shared glossary page; for each case, a line-numbered input listing and links to the framework documentation for each file type. Both carry no interpretation of the case |
| Needs a decision | Whether reviewers get any aid (D-2), the Author's note (D-3), the existing AI-assisted worksheet (D-4), and which framework version applies (D-5) |

### C-2: real-world change study, 137 items

| | |
|---|---|
| Official packets | **Already generated** on 2026-12-07: `safeai-c2-study/packets/` holds 136 packets, `INDEX.md`, `sheet.labeller-a.csv`, `sheet.labeller-b.csv` and `key.jsonl` (for the adjudicator only; not opened) |
| Scoring | `label_kit.py agreement` (per field), then `label_kit.py score study/combined adjudicated.csv` |
| Status | 8 change items and 129 silent commits; labelling not started |
| What a packet has | The commit link, date, subject and changed file names (first 100). A change item adds SafeAI's claim without its change class. A silent item says SafeAI reports no change |
| What it lacks | The parent revision, a compare link, a diff summary, line references, and any before/after view of tools, MCP entries, permission rules or dependencies |
| Can be automated without a protocol change | For each item: parent SHA, a compare link, a diffstat, and **mechanical** before/after inventories (registered tool names, handler names, HTTP methods and URL templates, subprocess and exec calls, MCP config entries, permission rules, added or removed dependencies). These are produced by plain extractors (git and pattern matching), **never by SafeAI**, because SafeAI's output is the thing being labelled. The C-2 sample (kept privately) was built this way |
| Needs a decision | D-1 and D-2 |

### C-3: incident verification, 183 candidates

| | |
|---|---|
| Order | `incident_verify.py order` (seed 20261107). **Verified:** rank 1 is `GHSA-hvfh-5mj3-5f3j` |
| Official packets | `incident_verify.py packets --count N --verifiers a,b --out verify/`, which writes the advisory text, CWEs, the fix commit with diff (cut at 120 lines per file) and the full rule catalogue. **Verified:** rank 1 rendered as a 2,160-line packet, about 2,000 lines of it the rule catalogue |
| Apply | `incident_verify.py apply` writes agreed rows to the registry with `verified_by` / `verified_on` |
| Status | 183 candidates, none verified |
| What a packet lacks | The code at the **vulnerable** revision (it shows only the fix diff, cut short); a check of the PRs or commits the advisory names as introducing the flaw; a warning when several candidates share one fix commit |
| Can be automated without a protocol change | Excerpts at `vulnerable_ref` of the files and functions the advisory names; lookup of the PRs the advisory names, and whether the sink first appears there; detection of candidates that share a fix commit (see `quality-reports/SAMPLE_QA.md`, finding Q-3) |
| Must stay out | Any rule mapping or visibility judgement, because both are the verifiers' blind answers |

### C-5: blind check of 30 repositories

| | |
|---|---|
| Sample | `research/credibility/census_sample.json` (200 repositories, pinned) |
| Official sheets | **Already generated** on 2026-12-06: `safeai-c5-census/census/check/check.checker-{a,b}.csv`, with 30 rows, seed 20261108 |
| Agreement | `census.py agreement` compares SafeAI with the adjudicated sheet. Human-to-human agreement can use `label_kit.py agreement a.csv b.csv --field <attr> --key repository` (not tried) |
| Status | Shares held back until the check is adjudicated; two checkers needed |
| What a sheet lacks | Everything except the repository and commit: no definitions, no instructions, no links |
| Can be automated without a protocol change | A navigation index per pinned commit: file tree with sizes, manifests, MCP registration files, entry points, environment-variable names read, network calls, subprocess and exec calls, and CI workflows. The C-5 sample (kept privately) was built this way. It gives **locations only, never attribute values** |
| Needs a decision | Checker definitions and `unknown` handling (D-6); privacy of dossiers (D-8) |

### C-7: design partners

| | |
|---|---|
| Protocol | **None.** Planned, and "gets its protocol here before it starts" |
| What exists | The composite action (`action.yml`, `scripts/safeai-action.py`), `docs/github-actions-example.md`, `docs/sarif-review-guidance.md` and `PRIVACY.md` |
| Facts that matter for onboarding | `fail-on` accepts only `critical`, `high` and `medium`, so the action **cannot be told never to fail**; review-only use needs `continue-on-error: true` on the step. `version` empty installs the latest PyPI release. `no-registry` defaults to true, `pr-comment-post` to false. Telemetry is off unless enabled |
| Can be automated | A generic onboarding pack (done, `C7/`); a feedback-log template |
| Needs a decision | D-7 |

## Cross-cutting

- **The scripts already enforce most blindness.** `label_kit` withholds
  the change class and puts it in a separate `key.jsonl`. `incident_verify`
  never shows scan output. `census` never writes SafeAI's answers into a
  sheet. The preparation layer must not undo this, which is why its
  extractors never run SafeAI.
- **There is no reviewer tracking template** (who has which sheet, when
  it was sent, when it came back). A blank one is cheap and changes
  nothing.
- **There is no QA check for a dossier.** I checked the samples by hand
  (`quality-reports/SAMPLE_QA.md`). A script that re-reads every quoted
  excerpt at its pinned revision and line is the first thing to build
  before bulk processing.
