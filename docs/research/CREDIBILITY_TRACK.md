# Credibility track — plan and study protocols

> Opened 2026-11-07 at v2.16.0 (`main` at `9dbf544`). Roadmap entry:
> `ROADMAP.md` §Credibility track (C-1 to C-8). This document is the
> plan *and* the pre-registration: targets, samples, metrics and
> reporting rules are fixed here **before** any study runs. A change to
> a protocol after the first run is recorded in the *Protocol changes*
> log at the end, with its date and reason.

## Starting point (what the numbers are today)

| Measure | Value at v2.16.0 | Source |
|---|---|---|
| Authority corpus | 58 cases; 21 written independently, 37 migrated from SafeAI's own fixtures | `docs/benchmarks/authority/VALIDATION_REPORT.md` |
| Change detection P/R/F1 | 1.0 on **5** cases | same |
| Escalation P/R/F1 | 1.0 on **4** cases | same |
| End-to-end attribution | **0.4851** (69 of 134 unattributed) | same |
| Pending cases (AI-drafted truth, not reviewed) | **44** | `tests/benchmarks/authority-pending/` |
| Signals that can gate | tool / capability / access-mode changes; everything since v2.9 is review-only | `ROADMAP.md` |
| Overall verdict | NOT LANE-A READY | `VALIDATION_REPORT.md` |

The track's job is to replace "1.0 on 5 fixtures" with numbers measured
on code nobody wrote for SafeAI, including the numbers that come out
badly.

## Rules that apply to every study

1. **Pre-registration.** Targets, commit ranges, sample sizes, seeds and
   metrics are written down here (or in the study's `targets.yml`) and
   committed before the first run. Results of a run never change which
   targets are in it.
2. **Humans label.** SafeAI never labels its own output, and no LLM
   produces a label. Each unit is labelled by two people independently;
   disagreements are adjudicated by a third, or by discussion recorded
   in the adjudication file. Two people are enough. Without a third:
   - each hands in a complete sheet before seeing the other's; the
     originals are kept unchanged, and agreement (Cohen's kappa) is
     computed from them before any discussion;
   - they discuss each disagreement from the evidence and the study's
     written guide only, before either sees SafeAI's answer where the
     study hides it, and record both answers, the agreed one and a
     one-line reason;
   - a unit they cannot agree on is *unresolved*: counted and reported,
     never decided by one person;
   - if one of the two is SafeAI's author, the report says so and also
     gives each result from the other person's original answers alone.
3. **Blind where it matters.** The materiality question is asked without
   showing SafeAI's change class, so the label does not anchor on it.
   The "is this real?" question necessarily shows what SafeAI claims.
4. **Intervals, not points.** Every rate is reported with a 95% Wilson
   interval. Below the minimum sample (n < 10 labelled units) the result
   is *insufficient*, never 0 or 1.
5. **Misses are published.** Every false positive and every miss found is
   listed by commit and change, with the same prominence as the hits.
6. **No claim before the number.** README and website wording changes
   only after a result is published (C-8).
7. **Graduation is not decided here.** A change type with good numbers is
   *proposed* for Lane A; ADR-0008 (≥ 95% precision for the graduated
   class) decides. We also report whether the interval's lower bound
   clears 95%.
8. **The scanner stays offline.** Study tooling lives in `scripts/`; it
   clones repositories with `git`, never installs or runs target code,
   and the `safeai` package gains no network path.
9. **Disclosure.** A suspected vulnerability found during any study is
   handled under `community-scans/disclosure-policy.md`: private report
   first, human-confirmed, published only after a fix (C-6).

## C-1 — External review of the pending corpus

**Question.** Is the candidate truth of the 44 pending cases right?

**Procedure.**
1. `python scripts/label_kit.py review-packets --out review/` writes one
   Markdown packet per case (input files, expected truth, what each
   truth key asserts) and one blank label sheet per reviewer
   (`review-sheet.<reviewer>.csv`).
2. Two reviewers fill their sheets independently: per case,
   `verdict` ∈ {`correct`, `partly`, `wrong`} and free-text
   `corrections`.
3. `python scripts/label_kit.py agreement A.csv B.csv --field verdict`
   reports percent agreement, Cohen's kappa and the disagreement list.
4. Disagreements are adjudicated; a case whose truth is `correct` after
   adjudication is promoted following
   `tests/benchmarks/authority-pending/README.md` (truth is fixed, never
   the input). `partly` / `wrong` cases have their truth corrected and
   go through review once more.

**Reported.** Agreement and kappa; how many cases were correct, partly
right, wrong, per category; every correction. A truth correction that
makes a case fail is a SafeAI defect, recorded as such.

**Reviewers.** At least one reviewer from outside the SafeAI authors.
Reviewers are named in the report with their consent.

## C-2 — Real-world change study

**Question.** On real commits, how often is a change SafeAI reports a
real change in agent authority (precision), how often is it material,
and how often does SafeAI miss one (recall)?

**Targets (proposed; confirmed by the owner before the run).** Public
repositories that *define agents or tools* (applications, example
collections, MCP servers), not framework internals, because authority
is decided where tools are wired to agents. Selection criteria:

- open-source licence; public history of at least 50 first-parent
  commits in the range;
- defines agents or tools in a framework SafeAI parses (Claude Code
  settings, MCP configuration, OpenAI Agents SDK, LangGraph, CrewAI,
  AutoGen) or is an MCP server;
- not written by SafeAI's authors.

The list lives in `research/credibility/targets.yml` with
`status: proposed`. The owner flips it to `confirmed` and pins each
range (`from` / `to` commit SHAs) before the run.

**Eligibility check.** `python scripts/target_check.py --targets research/credibility/targets.yml --out research/credibility/target_check.json`
records, per target, the facts the criteria depend on: licence,
archived / fork flags, owner, first-parent commit count, and, at the
head commit only, the frameworks SafeAI detects and how many tools and
MCP assets it finds. It records **no findings**, so choosing a target
cannot depend on how SafeAI scores it. It suggests a range of the last
300 first-parent commits; the owner pins the actual range.

**Check of 2026-11-08.** 6 of 9 proposed targets meet every criterion:
`awslabs-mcp`, `github-mcp-server`, `stripe-ai`,
`cloudflare-mcp-servers`, `playwright-mcp`,
`executeautomation-playwright-mcp`. Not eligible as recorded:
`mcp-reference-servers` (GitHub reports its licence as "Other", not an
SPDX identifier; the owner may read the licence file and confirm it by
hand, noting why), `crewai-examples` (archived, no recognised licence),
`openai-cs-agents-demo` (10 first-parent commits). Side observation, not
a study result: the check reported `azure_foundry` at the head of three
MCP servers and `n8n` at two. They were framework misdetections (CI and
lock files, a `package.json` dependency), fixed after the check; the
recorded `target_check.json` predates the fix, and eligibility does not
change (each of those targets still has tools and MCP assets).

**Confirmed 2026-11-14, before any history run.** The owner confirmed
the six targets that met every criterion, each with the range the check
suggested: 1,599 first-parent commits in all.

| Target | Commits in range |
|---|---|
| `awslabs-mcp` | 300 (excluded 2026-12-06 for scan time, see *Protocol changes*) |
| `github-mcp-server` | 300 |
| `stripe-ai` | 300 |
| `cloudflare-mcp-servers` | 300 |
| `playwright-mcp` | 300 |
| `executeautomation-playwright-mcp` | 99 |

The other three are `excluded`, with reasons, in `targets.yml`:
`mcp-reference-servers` (licence not classified; the owner chose not to
confirm it by hand), `crewai-examples` (archived, no recognised
licence), `openai-cs-agents-demo` (10 commits).

Fixed with the confirmation:

- **Scanner version.** The run uses SafeAI at the commit that merges
  this confirmation into `main`. That is after tool-body attribution
  (#334), so code-defined tools can be named. The version is recorded in
  the study output.
- **One run.** The run is not repeated with a later scanner to improve
  the numbers. A later scanner gets a new, separately reported run.
- **No peeking.** Between the run and the end of labelling, nobody
  changes the scanner, the targets or the ranges in response to what the
  run shows. Tooling faults (a commit that fails to export) may be
  fixed; each is listed under *Protocol changes*.

**Procedure.**
1. `python scripts/history_study.py --targets research/credibility/targets.yml --out study/`
   clones each confirmed target, exports each first-parent commit in the
   range with `git archive` (no checkout hooks, nothing executed), scans
   it with the previous scanned commit as `--baseline`, and writes:
   - `commits.jsonl` — one row per commit: scanned / skipped / error,
     changed files, highest change class, number of reported changes;
   - `changes.jsonl` — one row per reported change unit: a tool change
     (with its change class, escalations, capabilities added, access-mode
     changes), the unattributed bucket, a delegation change or a
     workload-identity change.
   Commits that touch only binary assets (images, fonts, PDFs) are
   skipped and keep the previous baseline.
2. `python scripts/label_kit.py packets study/ --sample-silent 0.1 --seed 20261107`
   writes the labelling set: **every** reported change unit, plus a
   seeded 10% sample of *silent* commits (scanned, files changed, nothing
   reported), each as a Markdown packet with the commit link and the
   changed files, and a blank sheet per labeller.
3. Labellers answer, per change unit: `real` ∈ {`yes`, `no`, `unsure`}
   (did the agent's potential authority change as SafeAI states?) and
   `material` ∈ {`yes`, `no`, `unsure`} (should a reviewer look before
   this merges?), with SafeAI's class hidden; per silent commit:
   `missed` ∈ {`yes`, `no`, `unsure`} and what was missed.
4. `label_kit.py agreement` on the two sheets; adjudication; then
   `python scripts/label_kit.py score study/ adjudicated.csv` reports:
   - **detection precision** = real=yes / (yes + no), overall and per
     change type, with Wilson intervals; `unsure` is reported separately
     and excluded from the ratio;
   - **materiality agreement**: SafeAI MATERIAL / HIGH_RISK vs labelled
     `material=yes`, as a 2×2 table with precision and recall;
   - **miss rate** in the silent sample, extrapolated to all silent
     commits with its interval (this is an estimate of recall, stated as
     such).

**Tooling dry run (2026-11-08), not a result.** The full pipeline
(`history_study.py`, then `label_kit.py packets`) was run on
`crewAIInc/crewAI-examples`, which cannot be a target (archived, no
recognised licence), so seeing SafeAI's output on it cannot influence
target selection. Two things came out of it:

- **Exports.** First run: 25 of 141 commits failed to export on Windows
  (a `config ` directory with a trailing space). After the portable
  export: 135 scanned, 5 skipped, 0 errors; 18 labelling packets
  rendered.
- **Yield.** Only 5 change units across 135 commits, all in the
  `unattributed` bucket; no change was attributed to a CrewAI tool.
  Targets built mainly on CrewAI will give few labelled units per change
  type, and the low tool attribution is itself a SafeAI gap, consistent
  with the end-to-end attribution of 0.4851. This is a reason to prefer
  the MCP-server targets when the owner confirms, not a measured
  precision.

**Minimum for a per-type number.** 10 labelled units of that type;
below it, *insufficient*. A Lane-A proposal for a change type needs at
least 30.

**Not measured.** Whether a change was exploitable; anything at run
time.

## C-3 — Incident replay

**Question.** For publicly disclosed agent, MCP and skill security
flaws, would SafeAI have flagged the vulnerable code before the fix?

**Registry.** `research/credibility/incidents.yml`. Each entry cites the
public advisory, the repository, the vulnerable and fixed revisions, the
commit that introduced the flaw where known, and what a static scanner
could be expected to see:

- `static_visibility: visible` — the flaw is in repository files
  (a tool that runs shell commands from model input, an MCP server
  exposing a write tool without a declared approval, a poisoned tool
  description);
- `static_visibility: runtime-only` — the flaw needs run-time state
  (a network race, a server-side check, behaviour of a dependency).

An entry is `candidate` until a human has read the advisory and the
fix diff and confirmed every field; only `verified` entries are scored.

**Verification.** Two people verify each candidate independently, then
agree (or a third adjudicates):

1. `python scripts/incident_verify.py order --registry research/credibility/incidents.yml`
   prints the pre-registered order: candidates sorted by
   `sha256("20261107:<id>")`. Candidates are verified in this order, so
   verifying the first *N* gives a random sample, not a hand-picked one,
   and a later search does not reshuffle the existing ones.
2. `python scripts/incident_verify.py packets --count 20 --verifiers ana,ben --out verify/`
   writes one packet per candidate (advisory text, CWEs, fix commit and
   its diff, SafeAI's full rule catalogue) and a blank sheet per
   verifier. **Packets never show what SafeAI reports on the code**:
   `expected.rules` is the verifier's answer to "which rules should flag
   this flaw if SafeAI worked as documented?", chosen blind. Otherwise a
   verifier could copy the rules that fired and recall would measure
   nothing.
3. Each verifier answers `decision` (`verified` / `rejected` / `unsure`),
   `static_visibility`, `rules`, `paths` and, if found, `introduced_ref`.
4. `python scripts/incident_verify.py apply --registry research/credibility/incidents.yml verify/sheet.ana.csv verify/sheet.ben.csv [--adjudication verify/sheet.cem.csv]`
   writes rows the two agree on (or the adjudicator settles) into the
   registry with `verified_by` and `verified_on`; every other row stays
   a candidate and is listed. The registry check refuses a verified or
   rejected entry without two named verifiers.

**Procedure.** `python scripts/incident_replay.py --registry research/credibility/incidents.yml --out replay/`
scans the vulnerable revision (and, where given, the introducing commit
against its parent as baseline) and records, per incident, whether any
of the entry's `expected.rules` fired or any reported change touched
`expected.paths`.

**Reported.** Recall over verified `visible` incidents, with its
interval; `runtime-only` incidents reported apart as expected
`unknown` (a static scanner flagging them would be a coincidence, not a
hit); every miss listed with a one-line reason.

Several advisories can cite one fix commit: the 183 candidates cite 139,
and one fix is cited by 20. Recall is therefore reported twice, side by
side, each with its own interval and denominator:

- **per advisory**, as above;
- **per fix commit**: a fix counts as detected only when every verified,
  `visible` advisory citing it is detected. A fix with some detected and
  some missed counts as missed, and the number of such fixes is reported.

Neither is published without the other. If the per-fix number has fewer
than 10 fixes, it is reported as *insufficient*.

**Selection.** Every advisory the recorded search returns, not a
hand-picked subset. `python scripts/incident_search.py` runs it and
applies four written screens in order: (1) reviewed `pip` / `npm`
advisories published on or after 2025-01-01; (2) a keyword screen
(MCP, Model Context Protocol, AI / LLM / coding agents, agentic, agent
skills, Claude Code, tool or function calling, prompt injection, or a
package name containing `mcp` or `agent`); (3) a flaw-class screen
(CWE-22, 23, 59, 73, 77, 78, 88, 94, 95, 918, 1427: injection, path
traversal, SSRF, prompt injection, the classes agent authority evidence
bears on); (4) a fix commit on GitHub to replay. Survivors become
`candidate` entries with the fix's parent as `vulnerable_ref` and the
non-test files the fix changes as `expected.paths`;
`static_visibility` is `undetermined` and `expected.rules` empty until a
human verifies them. `research/credibility/incident_screening.json`
lists every keyword match with the screen that excluded it.

**Search of 2026-11-07.** 7,657 advisories searched; 726 keyword
matches; 375 excluded by flaw class, 167 for want of a fix commit, 1
because its fix commit could not be read; **183 candidates**, none
verified. Replay scores `verified` entries only: a candidate, or an
entry whose visibility is still `undetermined`, is reported as
`unscored` even in a dry run. The rules that fired on the flaw's files
are listed in the replay output for analysing misses after scoring;
they are never counted and never shown to verifiers.

## C-8 — Claims ledger (started 2026-11-08)

**Question.** Is every public claim backed by what it says it is?

**Ledger.** `research/credibility/claims.yml` lists each claim in the
README, the package and repository descriptions, and the two websites,
quoted verbatim, with a status: `counted` (a number recomputed from the
code), `tested` (a property a named test checks), `unmeasured` (a
quality claim; names the study that will measure it), `overclaim` (no
planned measurement can back it), `stale`, `positioning` (needs C-4) or
`limitation`.

**Check.** `python scripts/claims_check.py` runs in the test suite
(`tests/test_claims_ledger.py`) and fails when a quoted claim no longer
appears in its source, a counted number differs from the code, the
rule-coverage table in `docs/reference/SUPPORT_MATRIX.md` differs from
the built-in rules, or a named test is missing. Web claims are listed
with their retrieval date and not fetched (the check stays offline).

**Rule 6 applies.** Correcting a wrong number and withdrawing an
overclaim can happen at any time; strengthening wording waits for a
published measurement. The website is outside this repository: the
ledger's `action` field says what to change there.

**Inventory of 2026-11-08** (28 claims). In the repository:
- Four wrong numbers were corrected: 19 → 20 frameworks, 16 → 20
  parsers, 19 → 20 capability categories, and 8 → 10 `GOV_*` rules.
- The support matrix's `CAP_*` count was corrected from 19 to 21, and
  the missing `IAC_*` and `SOD_*` rows were added.

Testing the claims found three defects, all fixed:
- `TOOL_ORPHAN_IMPLEMENTED` was reported, without evidence, for the
  unattributed bucket, which is not a tool.
- `safeai scan` on a path that does not exist exited 0 with an empty
  "clean" scan, and created the directory. On a file, it crashed and
  exited 1. Both now exit 2.
- "Never executes code" is true of the scanned code, and is now tested
  at run time (no socket, no process). The CLI's only process launches
  are four fixed, read-only `git` metadata commands, which the test pins.

On the websites:
- 3 overclaims: "Every AI capability … mapped", "We will not let our
  community use unsafe AI agents" and "Enterprise ready".
- 2 stale facts: "15 frameworks", and v1.7 shown as pending.

The owner revised the site the same day. `claims_check.py --web`
confirmed that all five lines are gone, and the ledger quotes the new
wording, with the old wording under `replaced`. After the revision there
are 29 claims and no overclaim or stale fact. The release shown on the
site is now a counted fact: the next release fails the check until the
site is updated or the claim is marked `stale`.

## C-5 — Authority surface census (protocol 2026-11-08)

**Question.** In public MCP server repositories, how often does SafeAI
report execute authority, write-or-broader authority, missing approval
controls and hardcoded credentials, and how often does it find nothing
to report? And how often do people agree with SafeAI on each of these?

**Frame.** The official MCP registry
(`registry.modelcontextprotocol.io`, `/v0/servers?version=latest`):
every entry whose registry status is `active`, whose `repository.url`
is on github.com, reduced to distinct repositories (case-insensitive).
A repository that hosts several registered servers counts once. The
snapshot is committed as `research/credibility/census_frame.txt.gz` with
its counts and SHA-256 in `census_frame.json`. Servers without a public
repository, and agent configurations outside the registry, are not in
the frame; this census says nothing about them.

**Sample.** The frame ordered by `sha256("C5:20261108:<repository>")`.
Repositories are screened in that order until **200** are eligible.
Eligible means:
- a recognised open-source licence;
- not archived and not a fork;
- not owned by SafeAI's authors;
- not empty and at most 500 MB.

Screening uses GitHub API facts only; nothing is scanned before the
sample is committed. Each eligible repository is pinned to its
default-branch head at the draw. The draw is committed as
`census_sample.json`, with every screened repository and its reason.
With 200, a share near 50% has a 95% Wilson interval about ±7 points
wide.

**Draw of 2026-11-08.** The registry held 59,677 latest entries:
- 58,734 were active;
- 38,372 of those linked a GitHub repository;
- these resolved to 30,150 distinct repositories.

Reaching 200 eligible took 293 repositories in seeded order. The other
93 were screened out:

| Reason | Repositories |
|---|---|
| Not found (deleted, renamed away, or private) | 48 |
| No recognised licence | 43 |
| Fork | 2 |
| Empty | 2 |
| Archived | 1 |
| Over 500 MB | 1 |

That one in six linked repositories could not be found is itself a
fact about the registry. It is reported with the census and is not a
SafeAI measurement.

**Run.** Each pinned commit is fetched at depth 1, exported with
`git archive`, and scanned with `safeai scan --no-registry`, with
telemetry forced off. Only the attributes below are kept, never
findings. Repositories that fail to fetch or scan are counted and
reported, not replaced.

**Attributes** (per repository, as SafeAI reports them):

| Attribute | Definition | Share of |
|---|---|---|
| `surface` | a detected framework, a tool, or an MCP asset | all scanned |
| `execute` | some capability with access mode `execute` | `surface` |
| `write_or_broader` | some capability with access mode `write`, `mutate` or `execute` | `surface` |
| `approval_missing` | `write_or_broader` and `GOV_APPROVAL_MISSING` reported | `write_or_broader` |
| `static_credential` | `MCP_HARDCODED_SECRET`, `SKILL_HARDCODED_SECRET` or `DATA_LEAKAGE` reported | `surface` |

**Known scanner defect at the pinned commit (recorded 2026-12-19).**
At `e02b6dd`, the commit both census runs used, `MCP_HARDCODED_SECRET`
could not fire: it matched a `key: "value"` pattern against the
serialised JSON of the configuration, where a closing quote always sits
between a key and its colon (#391, fixed in #392 after the runs). The
`static_credential` share therefore counts literal credentials in MCP
configurations only where `SKILL_HARDCODED_SECRET` or `DATA_LEAKAGE`
also caught them, and is a lower bound. Under this protocol a defect
found after the run is reported with the result, not re-run; the human
check still fills in `static_credential` from the repository, so the
agreement table will show the gap.

The pooled unattributed-authority rate over `surface` repositories is
also reported. It has no interval, because statements within one
repository are not independent.

**Human check.** 30 scanned repositories, chosen by
`sha256("C5:check:20261108:<repository>")`. Two people each fill in
every attribute from the repository at the pinned commit. Their sheets
never show SafeAI's answers. Disagreements are adjudicated by a third
person or by discussion (Rule 2), and the adjudicated sheet gives SafeAI's
precision, recall and agreement per attribute. Below 10 in a
denominator, the result is *insufficient*.

**Reporting.**
- Aggregates only: published output never names or ranks a repository.
- Every share is labelled "as SafeAI reports it" and is published next
  to the human-check agreement for that attribute.
- A share is never presented as the prevalence of a property unless
  that agreement supports it.
- The rate of repositories where SafeAI finds nothing (`surface` = no)
  is published with the same prominence as the other shares.

**Run of 2026-11-09** (SafeAI at `main` e02b6dd):
- 199 of the 200 sampled repositories were scanned; 1 failed.
- The failure was a SafeAI defect: a JSON file whose top level was a
  list crashed the Bedrock Agent parser, and with it the whole scan.
  It is fixed, and a parser failure is now a diagnostic, not a crash.
  As the protocol requires, the failed repository is counted and
  reported, not replaced or re-run with the fixed version.
- The shares are held back until the human check is adjudicated, so
  each one is published next to its agreement. The blind sheets for the
  30 seeded repositories are generated; two checkers are needed.

**Not claimed.**
- Nothing about deployed servers, or about servers without a public
  repository.
- Nothing about exploitability: a reported attribute is authority, not
  a vulnerability. Confirmed exploitable cases go to C-6, never here.

## C-4 — Comparative measurement (protocol 2026-12-07, approved by the owner)

**Question.** On the same inputs and SafeAI's rubric, what do other
open-source agent scanners find that SafeAI does not, and the reverse?
Which cases does every tool miss, SafeAI included?

**Status.** Approved by the owner on 2026-12-07, with D1 to D4 as
proposed. Nothing has been run. The tools, versions and modes in
`research/credibility/c4_tools.yml` are `confirmed`; no tool, version
or mode changes because of a result (Rule 1).

**Tools.** The four named in the roadmap, at the latest release on
2026-12-07, each pinned to a file hash:

| Tool | Version | Eligible offline mode | Proposed |
|---|---|---|---|
| Agentic Radar | 0.14.2 | `scan <framework>`: static graph of agents, tools, MCP servers | Run |
| Aguara | 0.30.0 | `scan`: rule-based content scan of agent configs, skills, MCP configs | Run |
| Cisco MCP Scanner | 4.8.8 | none: every source mode starts the server, needs one running, or uses an LLM | Not run (D2) |
| Snyk Agent Scan | 0.7.2 | none: analysis goes through Snyk's API under its terms | Not run (D1) |

A mode is eligible only if it reads files and never starts a target's
MCP server or runs its code (Rule 8), sends nothing about a target to a
third party, and needs no LLM. Every mode not run is listed with its
reason in `c4_tools.yml` and in the report. A tool that is not run is
reported as *not run*, never as scoring 0. Runs use no API keys and
block outbound network; a tool that fails without network is reported
as failing, with its message.

**SafeAI.** Commit `c9589ee`, the C-2 scanner, so SafeAI's C-4 output is
the output the C-2 labellers judged.

**Part A — authority corpus.** The 58 reviewed cases, on SafeAI's rubric:

- *Entity discovery*: share of the case's expected agents, tools and
  MCP servers that the tool's output names.
- *Attribution*: share of expected agent-to-tool and tool-to-capability
  links the output states.
- *Change detection*: on cases with a baseline, whether the tool's
  output differs between base and head where the truth says authority
  changed, and stays the same where it says it did not. A tool without
  a diff mode is diffed on its normalised finding set.
- *Unknown preservation*: whether the output says what it could not
  resolve instead of omitting it.

Each tool is scored only on cases in a format it documents support for
at its pinned version; that list is fixed before the run. A measure the
tool does not attempt is reported as *not provided*, not 0. Matching a
tool's output to expected entities is scripted by name first; two
people then check every case's matching, and settle disagreements under
Rule 2 (no LLM matches). The 44 pending cases are scored only after C-1
promotes them, and apart.

*Limitation, stated with the result:* the corpus and its truth were
written by SafeAI's authors in SafeAI's terms. Part A shows coverage of
that rubric, not general quality; Part B is the independent check.

**Part B — C-2 commits.** Each run tool scans every commit of the five
C-2 targets and its parent (1,299 commits). A tool *reports a change*
on a commit when its normalised output differs from the parent's.

- *Recall* uses the C-2 adjudicated labels: SafeAI-reported units
  labelled real, and silent-sample commits labelled missed, the latter
  weighted by the inverse of the 10% sampling fraction.
- *Precision* needs labels for commits only a comparator flags. Up to
  30 such commits per tool, drawn with seed 20261209, are labelled by
  the C-2 rules in a supplementary blind packet that does not say which
  tool flagged them (D4).
- With 8 SafeAI units, SafeAI's own per-type precision is already
  *insufficient*; Part B reports per tool, not per change type.

**Report.** One table per part: tool, measure, n, value, 95% Wilson
interval, *insufficient* below n = 10. The cases and commits every tool
misses are listed by name, SafeAI's misses with the same prominence as
the others (Rule 5). README and site wording that compares SafeAI with
these tools changes only after this report (Rule 6; `readme-fills-gap`
and `site-layer` in `claims.yml`).

**Decisions (the owner's; all taken as proposed on 2026-12-07).**

- **D1 Snyk Agent Scan.** Running it means accepting Snyk's terms and
  sending target content to Snyk. Proposed: not run, reported with the
  reason. Alternative: accept the terms and run it on the public
  targets, reported apart because its results depend on a remote
  service and cannot be reproduced offline.
- **D2 LLM-backed modes** (Cisco's behavioural analyser). Proposed: not
  run. Alternative: one run, model pinned, reported apart from the
  deterministic tools, with its cost.
- **D3 SafeAI version.** Proposed: `c9589ee`, as above. Alternative: the
  current release, which would need SafeAI's C-2 output regenerated and
  compared with what the labellers saw.
- **D4 Supplementary labels.** Proposed: up to 30 comparator-only
  commits per tool, by the same two labellers after C-2 labelling.

## C-6, C-7

Planned; each gets its protocol here before it starts.

- **C-6 Disclosure** publishes the maintainer acceptance rate
  (accepted / filed) and never a raw finding count.
- **C-7 Design partners** records, per review request, whether the
  maintainer acted on it, dismissed it as noise, or ignored it.

## Guarantee checks that need no labeller (G-1 to G-6, opened 2026-11-14)

C-1 to C-5 wait on people (Rule 2). These items do not: each one makes
a statement SafeAI already makes checkable by an outsider, or fixes a
case where the statement was false. One pull request each. They add no
signal and change no measured number.

| # | Item | Why it bears on credibility | Done when | Status |
|---|---|---|---|---|
| G-1 | **Gate inputs fail closed.** A requested gate whose input is missing, malformed or can never match must not exit 0. Follow-up to #333. | Exit 0 means "checked and clean"; a gate that silently did not run makes every pass doubtful | `tests/test_gate_inputs_fail_closed.py` lists every gate against every unusable input and runs in CI | **DONE (2026-11-14)** for the cases below; one case warns instead of refusing, see *Left open* |
| G-2 | **Incomplete analysis is visible and gateable.** A scan records whether every collected file was read and analysed, and an opt-in flag refuses a partial scan. | A pass over files that were not analysed is not a pass | `tests/test_analysis_completeness.py`: an unreadable file, a failing parser and an empty scan root each exit 2 under `--strict-analysis` | **DONE (2026-11-15)**; opt-in, see *Left open by G-2* |
| G-3 | **Release verification that works for the current release.** `docs/reference/VERIFICATION.md` rewritten for the current release and address; `scripts/verify_release.sh` runs its steps and the `verify-release` workflow runs the script against the latest release. | Signatures, SBOM and provenance count only if a reader can verify them by following the document | The workflow passes, and the version on the page is a counted claim in the ledger (`verification-release`) | **DONE (2026-11-15)**; see *Left open by G-3* |
| G-4 | **Benchmark reproducible from a clean clone.** One documented command recomputes the published digest; CI fails if the report and the recomputed value differ. | The published numbers can be re-derived, not only read | The command and the check exist; how much the `authority-benchmark` job already covers is not yet checked | PLANNED |
| G-5 | **Wider claims ledger.** Extend `claims.yml` (C-8) to `SECURITY.md`, `docs/reference/LIMITATIONS.md`, the action's Marketplace text and the package metadata; point the README badges at the current repository address. | Claims outside the README and the website are unchecked today | Each added claim is `counted`, `tested`, `limitation`, or listed as `unmeasured` with its study | **DONE (2026-12-22):** address part in #389 (2026-12-07), ledger extension in #413 (#381). 63 claims in all, and the check fails if a covered file has no entry. The response targets in `SECURITY.md` and the `Topic :: Security` classifier are listed as `positioning`, outside the four statuses named here: they state a target or a category, not a result |
| G-6 | **Owner decisions.** Close or refresh the "scan and share" issues (#129–#141) that C-6 replaces; decide P-1 (DCO as a required check) and P-3 (required review). At 2026-11-14 `main` requires `Lint` and `Tests (Python 3.11)` only. | The stated process and the enforced process should be the same | Decisions recorded here | **DONE (2026-11-29)**; see *G-6, decisions* |

**G-6, decisions (owner, 2026-11-29).**

- **Required checks on `main` (P-1).** `DCO sign-off`, `Lint`,
  `Tests (Python 3.11 / 3.12 / 3.13)` and `Authority benchmark (Python
  3.11 / 3.12 / 3.13)` are required, with branches up to date before
  merging. Before, only `Lint` and `Tests (Python 3.11)` were.
  *Update 2026-12-21 (owner):* `Tests (Python 3.14)` and `Authority
  benchmark (Python 3.14)` are required too, after 3.14 joined the CI
  matrix (#416).
- **Required review (P-3): not enforced.** The project has one
  maintainer, and administrators are held to the rules, so a required
  approving review would block every change. Revisit when a second
  maintainer joins. OpenSSF Scorecard's Code-Review check stays low
  until then; that is stated here, not hidden.
- **"Scan and share" issues.** #129–#132 and #135–#141 are closed as
  not planned, each with a note pointing to C-2, C-5 and C-6. A false
  positive or a missed capability is still welcome as a bug report.
- **`--strict-analysis`** stays opt-in; an incomplete scan now warns
  (see *Left open by G-2*).
- **Release provenance.** The unsigned statement is replaced by the
  signed attestation bundle (see *Left open by G-3*).

**G-1, what was found (2026-11-14).** Each was reproduced on `main` at
`2ee0cd3` before the fix.

| Input | Before | Now |
|---|---|---|
| `--policy PATH` where `PATH` does not exist | The file was ignored and the default policy used; exit unchanged | Exit 2, `Policy file not found` |
| `--fail-on-rule ESC_*` (any pattern matching only escalation rules) | Never fired: escalations are in the capability diff, not the findings. The help text gave `ESC_*` as an example | Exit 2, pointing to `--fail-on-escalation` |
| `--fail-on-category data_leakage` | Accepted by the parser, mapped to no rule prefix, never fired | Fails on a `DATA_LEAKAGE` finding; the parser's choices are now the keys of the prefix map |
| `--fail-on-rule PATTERN` matching no known rule and no finding | Silent | Warning on stderr |

**Left open by G-1.**

- An unknown `--fail-on-rule` pattern warns and does not refuse. The
  rule files do not list every rule ID: eight IDs emitted by built-in
  analysers (for example `PROMPT_XML_INJECTION`,
  `COMPONENT_ORPHANED_REF`) and any plugin's IDs are not declared, so a
  refusal would reject valid patterns. Declaring every emitted ID would
  let this become exit 2.
- `--fail-on-category mcp` exits 1 on every scan, including a project
  with no MCP configuration, because the info-level inventory finding
  `MCP_ASSETS_DISCOVERED` carries the `MCP_` prefix. This fails closed,
  so it is not a G-1 case, but the gate is unusable as it stands.
- A missing `--exceptions` file is still ignored, with
  `--strict-exceptions` as well. With no exceptions
  the run is stricter, not looser, so this does not fail open.

**G-2, what was found (2026-11-15).**

| Case | Before | Now |
|---|---|---|
| A source file that cannot be read (not valid UTF-8, or an OS error) | Dropped with a debug log; nowhere in the report | `source_read` failure in `analysis_completeness`, and a coverage note |
| A parser raises on a file | In `diagnostics` and a coverage note; exit unchanged | Also in `analysis_completeness`; exit 2 with `--strict-analysis` |
| An analyser plugin raises | Warning log only | `analysis` failure, and a coverage note |
| A component extractor raises | In `diagnostics` only | Also a coverage note |
| No file read (empty scan root, or every file unreadable) | Exit 0, no findings | `nothing_analysed`; exit 2 with `--strict-analysis` |

**Left open by G-2.**

- The gate is opt-in. Without `--strict-analysis` a partial scan still
  exits 0; the record and the coverage notes say it was partial.
  **Owner decision (2026-11-29):** it stays opt-in, because making it
  the default would change the exit code of existing CI jobs. A partial
  scan without the flag now prints a warning on stderr that names the
  failures and the flag, so it is never silent.
- A failure inside a built-in analyser is not caught: it aborts the
  scan with a traceback (not exit 0, so it does not fail open).
- `complete` covers the files SafeAI collected. Files of unsupported
  types are skipped by design and counted in `skipped_files`; they do
  not make a scan incomplete.
- A file with no framework that SafeAI recognises is read and counted,
  and yields no authority. `complete` does not mean an agent was found.

**G-3, what was found (2026-11-15).** Checked against the v2.16.0
release assets.

| On the page before | Fact | Now |
|---|---|---|
| "Current release: v2.3.0", every command under `ikaruscareer/SafeAI` | The latest release is v2.16.0, signed with the identity `https://github.com/IkarusAILabs/SafeAI/.github/workflows/release.yml@refs/tags/v2.16.0` (read from the certificate) | Current release and address; the version is a counted claim |
| `slsa-verifier verify-artifact` on `safeai-X.Y.Z-slsa-provenance.json` | The file is written by hand in `release.yml`: unsigned, its subject is the git commit with a `sha1` digest, and it names the earlier address. No verifier can check it | The page says so and uses `gh attestation verify`, which checks the Sigstore attestation the release workflow records for the wheel and the sdist |
| `git verify-tag` | Release tags are lightweight; there is no signature | Stated as not verifiable |
| "SBOM, provenance, and `SHA256SUMS` ship alongside as attestations" | They are unsigned files; `SHA256SUMS` covers the SBOM | Stated as checksum only |

Checked by hand on 2026-11-15 for v2.16.0: the four checksums, the
Sigstore attestation of the wheel and the sdist (with a wrong tag
refused), and the PyPI wheel hash equal to the release wheel. The
Cosign step was not run by hand; the workflow runs it.

**Left open by G-3.**

- ~~The release still ships `safeai-X.Y.Z-slsa-provenance.json`.~~
  **Owner decision (2026-11-29):** replaced from v2.17.0 by the signed
  Sigstore bundle of the build-provenance attestation,
  `safeai-X.Y.Z-provenance.sigstore.json`, which `gh attestation verify
  --bundle` checks from the release assets alone. The release gate
  refuses the old statement. `sign-release.yml`, a second attest
  workflow that had failed on every run since September, is removed.
- `SHA256SUMS` and the SBOM are unsigned.
- Release tags are unsigned.
- Only v2.16.0 was checked. Releases signed before the repository moved
  carry the earlier address in their certificate.
- The earlier address remained in other files (G-5); #389 replaced it on
  2026-12-07, except where history or a published identifier must keep it.

## Order of work

| Phase | Work | Exit |
|---|---|---|
| 1 (this change) | Tooling for C-1, C-2, C-3; protocols above; proposed targets; empty incident registry | Tooling tested on fixtures; nothing run on real targets yet |
| 2 (in progress) | Owner confirms C-2 targets and ranges; incident search run and entries verified; reviewers recruited | `targets.yml` confirmed; ≥ 10 verified incidents or a statement that fewer exist |
| 3 | C-1 review; C-2 run and labelling; C-3 replay | Technical report with all numbers, misses and corrections |
| 4 | C-4, C-5, C-8; README wording follows the numbers | Claims ledger published |

## Phase 2 — what is left, and who does it

Tooling for every Phase 2 step exists; each remaining step needs a
person, by Rule 2.

| Step | Who | How |
|---|---|---|
| ~~Confirm C-2 targets~~ | Owner | **Done 2026-11-14:** six confirmed with the suggested ranges, three excluded with reasons. |
| Verify incidents | Two verifiers (+ an adjudicator) | `incident_verify.py packets --count 20` in the pre-registered order, fill the sheets, `apply`. Continue in batches until at least 10 verified `visible` incidents, or the candidates run out. |
| Recruit C-1 reviewers | Owner | At least one from outside SafeAI's authors, who consents to be named. `label_kit.py review-packets` produces their packets. |

**Recruitment route (2026-11-30).** Labellers, checkers and verifiers for
C-1, C-2, C-3 and C-5 are recruited as co-authors who take no part in
building SafeAI, or as named, acknowledged annotators; authorship is
agreed in writing before any result is seen and does not depend on the
outcome. One recruitment serves both repositories. The full plan is
OpenPulse `docs/research/PUBLICATION_ROADMAP.md` §3.

## Work series (planned 2026-11-14)

What can move now, in order. Each step says who it needs. "Machine"
steps need nobody; every labelling step needs two people, by Rule 2.

| # | Step | Needs | Produces |
|---|---|---|---|
| 1 | Confirm C-2 targets | Owner | Done 2026-11-14 |
| 2 | C-2 history run on the five targets | Machine | Done 2026-12-07: 1,299 commits, 8 reported change units (counts in *Protocol changes*) |
| 3 | C-2 labelling packets | Machine | Done 2026-12-07: 137 items in 136 blind packets, a sheet per labeller (seed 20261107, 10% of silent commits) |
| 4 | C-2 labelling, agreement, adjudication, scoring | Two labellers | Precision per change type, materiality table, miss-rate estimate |
| 5 | C-5 human check of 30 repositories | Two checkers | Agreement; then the census aggregate is published next to it |
| 6 | C-3 incident verification, then replay | Two verifiers | Recall on verified incidents |
| 7 | C-1 review of the 44 pending cases | Two reviewers, one from outside | Kappa; adjudicated cases promoted |
| 8 | C-4 protocol: tools, pinned versions, rubric | Machine to draft, owner to approve | Done 2026-12-07: approved by the owner with D1 to D4 as proposed |
| 9 | Technical report with every number, miss and correction | Machine to draft, owner to review | Phase 3 exit |
| 10 | C-8: README and site wording follow the numbers | Owner for the site | Phase 4 exit |

The same two people can do steps 4 to 7. The owner can be one of them,
except as the outside reviewer in step 7. No third person is needed: they
settle disagreements by recorded discussion (Rule 2).

## Protocol changes

| Date | Change | Reason |
|---|---|---|
| 2026-12-23 | C-3 recall is also reported per fix commit, next to the per-advisory recall, decided by the owner before any incident is verified or scored. A fix counts as detected only when every verified, `visible` advisory citing it is detected. The seeded order, the screens, the verification steps, the per-advisory recall and the exit condition (10 verified `visible` incidents) are unchanged. Not changed here: verifiers still have to split `expected.paths` by flaw when one fix covers several, otherwise a reported change for one flaw can credit another (`research/preparation/quality-reports/SAMPLE_QA.md`, Q-3) | 60 of the 183 candidates share a fix commit with another (16 commits; one covers 20). They are not independent, so one piece of code could supply up to 20 hits, and the per-advisory Wilson interval would be too narrow. Requiring every advisory of a fix keeps the added number from flattering the tool |
| 2026-12-21 | Adjudication without a third person, fixed before any label, check or verification exists. Rule 2 already allowed discussion instead of a third adjudicator; it now says how: complete independent sheets first, kappa from the originals, recorded discussion, *unresolved* units reported, and results also given from the non-author's original answers when SafeAI's author is one of the two. C-4 matching follows the same rule instead of a third adjudicator. For C-5 the owner is expected to be one of the two checkers. The owner does not open the census output before both sheets are in and the disagreements are settled; that two aggregate readings of the first run had been seen internally (entry of 2026-12-06) is stated with the result. No sample, seed, attribute or scoring step changes | No third person is available, and the studies wait on people. An author taking part in the discussion can pull answers towards the tool, so the pre-discussion agreement and the independent person's own answers are published next to the agreed ones |
| 2026-12-07 | C-4 protocol approved by the owner, D1 to D4 as proposed: Snyk Agent Scan and Cisco MCP Scanner not run (reported with reasons), LLM-backed modes not run, SafeAI at `c9589ee`, up to 30 supplementary labels per tool. `c4_tools.yml` set to `confirmed`. Nothing run yet | Approval before any comparator touches a target fixes the tools, versions and modes independently of their results |
| 2026-12-07 | C-4 protocol drafted: four tools pinned by file hash in `c4_tools.yml` (`proposed`), eligibility rules for modes, Part A on the 58 reviewed corpus cases, Part B on the 1,299 C-2 commits, decisions D1 to D4 left to the owner. Nothing run | Pre-registration before any comparator touches a target; the eligibility rules come from Rules 2 and 8 rather than from any tool's results |
| 2026-12-07 | C-2: correction to the `awslabs-mcp` exclusion of 2026-12-06. Its scan time was measured while two other targets were running; one scan of its first commit with the pinned scanner `c9589ee` on an idle machine took 210 s, so the range would take about 18 to 20 hours, not days. The report of that scan was deleted unread. The owner kept the exclusion after the new measurement; the study stays at five targets and 1,299 commits, and the published counts and packets are unchanged | The recorded reason should match what was measured. Keeping the exclusion avoids changing the study after its counts were published |
| 2026-12-07 | C-2 history run finished on the five targets with scanner `c9589ee` (SafeAI 2.16.0). `stripe-ai` and `github-mcp-server` were restarted from their first commit on 2026-12-07 after the machine was put to sleep on 2026-12-06 at 23:00 UTC (a sleep request, not idle sleep); `stripe-ai` had reached commit 224 of 300 and no output had been written. Counts, published before labelling as the protocol requires: 1,299 commits (5 baselines, 1,293 scanned, 1 skipped, 0 errors); 8 reported change units: `tool/new` 2, `tool/removed` 1, `unattributed/escalated` 3, `unattributed/new` 1, `unattributed/reduced` 1. By target: `executeautomation-playwright-mcp` 2, `playwright-mcp` 1, `stripe-ai` 5, `github-mcp-server` 0, `cloudflare-mcp-servers` 0. SafeAI's change class is not published until scoring. Blind packets: 137 items (the 8 units plus a 10% seeded sample of silent commits) in 136 packets, seed 20261107 | The protocol publishes the counts per type before any labelling, so they cannot be shaped by the labels. With 8 units no change type reaches n = 10: every per-type precision will be reported as *insufficient*, and the silent-commit sample carries the miss-rate estimate |
| 2026-12-06 | C-5 rerun result: 198 of 200 repositories scanned, 2 failed. One is the parser crash that also failed in the first run (expected at `e02b6dd`). The other is new: the repository now returns "Repository not found"; it was scanned on 2026-11-09 and has been deleted or made private since. It is counted as failed, not replaced. The 30 repositories of the human check are the same as in the first run (the removed one ranks 185th in the check order), and their blind sheets are regenerated | Recorded as #362 required: any difference from the first run's counts (199 scanned, 1 failed) is reported |
| 2026-12-06 | C-2: `awslabs-mcp` excluded by the owner for scan time, after its run had started and before any of its output was seen. Its first commit took about 13 minutes to scan, so its 300-commit range would take days. The study now has five targets and 1,299 commits. The pinned range stays in `targets.yml` for a later run | Scan time is an operational reason, unrelated to what the target would show; deciding before seeing its output keeps the choice independent of the result. One large monorepo would otherwise hold the study for days |
| 2026-12-06 | C-5 census rerun at the commit of its run of 2026-11-09 (`e02b6dd`), over the same committed sample of 200 repositories at the same pinned commits. The per-repository results and the two blind check sheets of the first run were lost in the cleanup of 2026-11-28; they had not been committed. Two aggregate readings had been seen internally; neither was published, and nothing had been checked. Checked before the run: the scanner reproduces the benchmark digest of that commit (`de9cb451…`, 58/58). The first run's one failed repository is expected to fail again at this commit and stays counted, not replaced. The check subsample is seeded on repository names, so the same 30 repositories get sheets | The census cannot be published without its human check, and the check sheets no longer existed. Rerunning at the same commit and sample regenerates the same units; a difference from the recorded counts (199 scanned, 1 failed) would be reported here |
| 2026-12-06 | C-2: the four targets not finished on 2026-11-29 (`stripe-ai`, `github-mcp-server`, `cloudflare-mcp-servers`, `awslabs-mcp`) restarted from their first commit. The machine went to sleep 85 minutes into the run and stopped it (`stripe-ai` at commit 127 of 300, `cloudflare-mcp-servers` at 271 of 312); no output had been written. Same scanner (`c9589ee` with #339's export fix). Study runs now hold the machine awake for their duration | A run that stops part-way writes nothing, because the study script writes its outputs at the end; restarting from the first commit keeps each target a single, complete pass |
| 2026-11-29 | C-2 run restarted from the first commit of all six targets. The outputs of the run started 2026-11-14 were lost when the machine's temporary folder was cleaned on 2026-11-28; they had not been committed. Only two totals had been seen (`executeautomation-playwright-mcp` 2, `playwright-mcp` 1 reported changes); no change unit was looked at, nothing was labelled and nothing was published. The rerun uses the pre-registered scanner `c9589ee`, with only `scripts/study_common.py` taken from #339. It does not use the later scanner changes (#338, #340). Checked before the run: `safeai/` is identical to `c9589ee`, and the benchmark reproduces the digest of that commit (`341c36a1…`, 58/58). Outputs are now kept outside the temporary folder | The single-run rule forbids repeating a run to improve its numbers. This repeat replaces output that was lost unread, with the same scanner, targets and ranges, so it is recorded rather than hidden |
| 2026-11-14 | C-2 tooling fault during the run: a link that cannot be extracted is skipped during export (`study_common.export_tree`). Every other member behaves as before. The scanner is unchanged (commit `c9589ee`). `stripe-ai` was restarted from its first commit; the targets already finished were not rerun, because none of them hit the fault. Three more targets (`cloudflare-mcp-servers`, `github-mcp-server`, `awslabs-mcp`) were restarted from their first commit on 2026-11-15 after the session running them ended before they wrote any output; no partial output was kept | `stripe/ai` holds a symbolic link that loops back on itself; Python's tar extraction recursed until it crashed and the target produced no output. A link is not source the scanner reads |
| 2026-11-14 | C-2 targets confirmed by the owner before any history run: six eligible targets with the suggested ranges (1,599 commits), three excluded with reasons. Scanner version, single run and no-peeking rules fixed with it. An `excluded` target must carry a `reason` (enforced by `history_study.py`) | The run could not start without the owner's confirmation; fixing the scanner version and forbidding a re-run stop the result from being improved after it is seen |
| 2026-11-07 | Initial protocol | — |
| 2026-11-08 | C-5 protocol fixed and frame and sample drawn before any census scan: official MCP registry, seed `20261108`, 200 eligible repositories, the five attributes above, a 30-repository human check | A census whose sample, attributes or denominators were chosen after seeing results could be tuned to a story; the draw uses repository facts only |
| 2026-11-08 | C-8: web claims are re-quoted from the live pages with `claims_check.py --web`; earlier wording is kept under `replaced`; the release version is a counted fact | After the owner revised the website, every overclaim and stale fact was gone, and one hub quote had changed without the ledger noticing; the version shown on the site was the stale fact found first |
| 2026-11-08 | C-8 started ahead of Phase 4 as an inventory and a CI check; wording is still changed only after measurements, except corrections and withdrawals | Wrong numbers were found in the README while preparing C-2; checking claims needs no study, and a check stops them drifting again |
| 2026-11-08 | C-2 tooling: trees whose paths Windows cannot hold (`config /agents.yaml`) are exported with `core.protectNTFS` off for the archive and names made portable on extraction | A dry run on a repository that cannot be a target (crewAI-examples, archived) lost 25 of 141 commits to export errors; errored commits fold their changes into the next diff and would bias the study |
| 2026-11-08 | C-3 verification fixed before any verification: seeded order, two verifiers with adjudication, `verified_by` / `verified_on` required, and `expected.rules` chosen blind (packets show the rule catalogue, never SafeAI's output). The earlier wording that the rules which fired are "listed to help the verifier" is withdrawn | Letting a verifier see what fired would let `expected.rules` follow SafeAI's output and make recall circular; a seeded order makes a partly verified registry a random sample |
| 2026-11-08 | C-2: seven more proposed targets (MCP servers, an Agents SDK application, a multi-framework toolkit) and a recorded eligibility check that stores no findings | Two targets could not reach 30 labelled units per change type; the check lets the owner confirm from recorded facts. Targets added before any history run |
| 2026-11-07 | C-3 search made concrete before any scoring: the keyword list replaced by the written keyword, flaw-class and fix-commit screens; `undetermined` visibility for candidates | The first search returned 726 keyword matches, most of them flaws (XSS, missing authentication) that no static authority evidence bears on; the screens are recorded so the exclusion of each advisory can be checked |
