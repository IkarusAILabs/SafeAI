# Most valuable automation, and reviewer effort

> AI-prepared (Claude), 2026-12-07. **Effort figures are planning
> assumptions, not measurements.** No reviewer has used any of this yet.
> The first real numbers should come from the effort log proposed in
> item 6.

## Ranked improvements

The ranking weighs reviewer time saved against the risk to independence.
Every item follows the same rule: extractors never run SafeAI and never
read SafeAI's answers.

| # | Improvement | Activity | Saves | Changes a protocol? | Waits on |
|---|---|---|---|---|---|
| 1 | **BUILT 2026-12-07 (`tools/qa_gate.py`).** **A dossier QA gate.** A script that reads every `path:line` and excerpt from the dossiers, checks them against the pinned revision, and fails on any SafeAI rule ID or answer-shaped text. It generalises `check_citations_milestone1.py` | All | Prevents wrong evidence reaching people; required before any bulk run | No | Nothing |
| 2 | **BUILT 2026-12-07 (`tools/c2_evidence.py`); run on all 136 C-2 commits; 136 of 136 pass the gate.** **C-2 evidence builder.** Per item: parent SHA, compare link, files changed, sets of `name` literals before and after across the tree, changed lines matching nine fixed patterns (process, network, file write, environment, credential words, registration calls, permission words, package commands, delegation words) with moved-unchanged lines paired off, and dependency-manifest lines. TS/JS/Python/Go. Not built: per-endpoint HTTP method/URL inventories and call tracing (the hand sample did these by hand) | C-2 | The largest volume: 137 items × 2 labellers. Labellers no longer have to find the parent and diff for each item, or search for tool registrations | No (supplementary) | D-1, D-2 |
| 3 | **BUILT 2026-12-08 (`tools/c3_evidence.py`); run on ranks 1 to 20; 20 of 20 pass the gate.** Excerpts follow the lines the fix changes in the drafted paths, not "the functions the advisory names", and nothing says where a sink first appears: both would take judgement. **C-3 evidence builder.** Groups of candidates sharing a fix commit; excerpts at `vulnerable_ref` of the functions the advisory names; lookup of the PRs it names; whether the sink first appears there | C-3 | Shrinks reading of the fix diff; makes the `paths` split explicit (Q-3) | No | D-2 |
| 4 | **C-5 navigation index.** File tree, manifests, MCP registration, entry points, environment variables read, network, process and file-write calls; locations only | C-5 | Checkers jump straight to evidence in 30 repositories | No | D-2, D-6, D-8 |
| 5 | **C-1 shared glossary and line-numbered inputs**, with links to the framework documentation for each file type, and flags for documentation passages that bear on rule syntax (as in Q-1) | C-1 | Removes documentation lookups across 44 cases | No if supplementary | D-2, D-4, D-5 |
| 6 | **Reviewer tracking sheet and effort log**, kept **apart** from the official sheets: who has what, sent and returned dates, and minutes per item | All | Turns the estimates below into measurements | No (the official sheets are untouched) | D-9 |
| 7 | **C-3 rule catalogue as one shared file** instead of about 2,000 lines in every packet | C-3 | Packet size cut by about 90% | **A packet formatting change: owner's OK** | Owner |
| 8 | **C-7 feedback log template** (per review request: acted on, dismissed as noise, or ignored) | C-7 | Consistent records across partners | Needs the C-7 protocol | D-7 |

**Not preparation, but found on the way** (product and documentation
changes, for a separate pull request if you want them):
- fix the README Actions example (address, step `id`,
  `security-events: write`);
- move the `v2` tag;
- add a `fail-on` value that never fails, for review-only use (Q-6).

## Reviewer effort (assumptions)

| Activity | Units × people | Assumed minutes per unit, without aid | With an evidence aid (assumed) | Main uncertainty |
|---|---|---|---|---|
| C-1 | 44 × 2 | 15–30 | 10–20 | Case size varies widely: one 8-line settings file vs IaC and delegation cases |
| C-2 | 137 × 2 | 10–20 (finding the diff dominates) | 5–12 | 129 of the items are silent commits, and some are large refactors |
| C-3 | ≥ 20 per batch × 2 | 30–60 | 20–40 | Shared-fix groups (Q-3) add work that the aid makes visible rather than removing |
| C-5 | 30 × 2 | 20–60 | 15–40 | Repository size; remote-only authority (D-6) |
| C-7 | 3–5 projects | Owner's outreach plus partner setup, about 30 min each with the pack | — | No protocol yet |

Read the "with aid" column as the hope that the items above justify,
not as a result. How much of the preparation is automated is reported
once item 6 measures it.
