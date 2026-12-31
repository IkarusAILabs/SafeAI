# Publications — what we publish, when, and on what evidence

> Opened 2026-11-30 at v2.17.0. Status: **proposed**; the owner confirms
> or removes each item. Roadmap entries: `ROADMAP.md` §Layer 8 and
> §Credibility track. Companion list for the ecosystem plane:
> OpenPulse `docs/PUBLICATIONS.md`. Pieces that belong to the whole
> programme (both planes) are listed here, in §Programme pieces, and
> only linked from OpenPulse, so the two lists cannot drift. The
> full-paper plan for both repositories (owner-only steps, the people
> each study needs, the co-author route, deadlines) is OpenPulse
> `docs/research/PUBLICATION_ROADMAP.md`; SafeAI's labelled studies are
> its paper C.

Until now, publication was planned only as the credibility track's
Phase 3 technical report and the B5 Blueprint report. Much of what the
track has already produced (the claims ledger, fail-closed gates, the
pre-registration and its protocol-change log) is publishable today and
useful to practitioners. This page lists it, together with the pieces
that must wait for labelled numbers.

## Rules for every publication

1. **No claim before the number** (CREDIBILITY_TRACK Rule 6). A piece
   may report only numbers that are committed in this repository, and
   names the commit they come from.
2. **Every number goes into the claims ledger.** A published piece is
   added to `research/credibility/claims.yml` as a source, with each
   number `counted` or `tested`, exactly as the README is. A correction
   after publication is posted as a dated note on the piece.
3. **Misses with the same prominence as hits** (Rule 5). A piece that
   reports a rate also reports its failures and its denominator, with a
   95% Wilson interval, or *insufficient* below 10.
4. **Say what kind of evidence it is.** Each piece states whether it
   rests on design, on fixtures written by the authors, on a
   pre-registered study, or on independent labels.
5. **Disclose AI assistance** in drafting, reviewing and labelling, in
   the piece itself and following the venue's policy.
6. **Venue after the contribution** for papers (as OpenPulse R-D3).
   Venues below are candidates to check, not commitments. Blog posts go
   to ikaruslabs.net first, then to syndication.
7. **Census rules hold in every piece.** C-5 output is aggregates only;
   no piece names or ranks a repository.

## Status legend

| Status | Meaning |
|---|---|
| READY | The evidence is committed; drafting can start now |
| GATED | The evidence exists; a named condition must be met first |
| BLOCKED: people | Waits on labellers, verifiers or reviewers (Rule 2) |
| LATER | Depends on a study that has not started |

## SafeAI pieces

| # | Working title | Form | Rests on | Status |
|---|---|---|---|---|
| S-1 | **We put our public claims under CI** | Blog; short experience report | C-8: `claims.yml` (63 claims at 2026-12-22), `scripts/claims_check.py`, inventory of 2026-11-08 | READY |
| S-2 | **Exit 0 must mean "checked"** | Blog (practitioner) | G-1, G-2, G-3; `tests/test_gate_inputs_fail_closed.py`, `tests/test_analysis_completeness.py`, `verify-release` workflow | READY |
| S-3 | **Govern authority changes, not findings** | Position paper (workshop) | Agent Authority Model, evidence classes, ChangeGuard; `VALIDATION_REPORT.md` at v2.17.0 | READY, with the current numbers (blind spot 5 corrected 2026-11-30) |
| S-4 | **From advisories to agent incidents: a screening funnel** | Dataset note | C-3 search of 2026-11-07, `incident_screening.json` | READY for part A; part B BLOCKED: people |
| S-5 | **Real-world authority change: precision and misses on 1,599 commits** | Technical report (credibility track Phase 3 exit) | C-2 run (rerun of 2026-11-29), labels, `label_kit.py score` | BLOCKED: people |
| S-6 | **What agent authority looks like in public MCP servers** | Short paper + blog | C-5 run of 2026-11-09 and the 30-repository human check | BLOCKED: people |
| S-7 | **Which Blueprint questions can pre-deployment evidence answer?** | Technical report (= B5) | B5 fixtures, unknown rate | LATER |
| S-8 | **Comparative measurement, including the cases every tool misses** | Paper | C-4 | LATER |
| S-9 | **Disclosure acceptance rate** | Blog / section of S-5 | C-6 | LATER |
| S-10 | **When the gold standard encodes the bug** | Blog; experience report | `docs/benchmarks/authority/REVIEW_TOOL_BODIES.md`, `VALIDATION_REPORT.md` (truth-migration repair, the detector miss found before v2.7.0), CHANGELOG (LangGraph `open` substring) | READY |

### S-1 — We put our public claims under CI

- **Says.** Public claims about a security tool drift from the code.
  Treating each claim as a test (quoted verbatim, typed as `counted`,
  `tested`, `unmeasured`, `overclaim`, `stale`, `positioning` or
  `limitation`) found 4 wrong numbers in the README, 3 overclaims and 2
  stale facts on the website, and, by testing the claims, 3 defects:
  among them a scan of a missing path that exited 0 as "clean".
- **Academic angle.** Claims-as-tests for research software; a typed
  claim taxonomy others can reuse.
- **Must not say.** That the ledger makes the claims true. It shows
  which kind of evidence backs each one, and that the evidence still
  exists.
- **Venue candidates.** Blog first; then a research-software or
  experience-report track.

### S-2 — Exit 0 must mean "checked"

- **Says.** A CI gate that silently did not run (missing baseline,
  malformed input, unreadable file, parser failure) is
  indistinguishable from a pass. SafeAI's rules: a requested gate that
  cannot be evaluated exits 2; a partial analysis is recorded, warns by
  default since v2.17.0 (#349), and can be refused
  (`--strict-analysis`); release verification is itself tested in CI.
- **The release half (G-3) is its own story.** The provenance file
  shipped up to v2.16.0 was written by hand, unsigned, with a `sha1`
  subject, so no verifier could check it; from v2.17.0 the signed
  attestation bundle ships instead (#350). What still cannot be
  verified is said: release tags are lightweight.
- **Must not say.** That every gate is now covered: list what G-1 and
  G-2 leave open, as `CREDIBILITY_TRACK.md` does (`--fail-on-category
  mcp` fires on every scan; `--strict-analysis` stays opt-in by owner
  decision).

### S-3 — Govern authority changes, not findings

- **Says.** For agents, the security event that matters is a material
  change in what the agent can do (new tool, `read → write`, removed
  approval gate), decided deterministically against an approved
  baseline. *Unknown is an evidence state, not evidence of safety.*
- **Must report** (`VALIDATION_REPORT.md`, records of 2026-12-31).
  End-to-end attribution coverage 0.652 (133 of 204), with accuracy 1.0
  only on the 133 attributable. Most of the rise since v2.17.0 (0.5486,
  79 of 144) came from added cases, not the scanner; the report's change
  history separates the two. Change detection on 7
  true positives and escalation on 5; escalation reads LANE-A
  CANDIDATE, change detection LANE-B (model coverage 7/8). 15 observed
  unknowns veto readiness: NOT LANE-A READY. 44 pending cases with
  unreviewed AI-drafted truth. A position paper with these numbers is
  honest; one without them is an overclaim. (The *Starting point*
  table in `CREDIBILITY_TRACK.md` keeps the v2.16.0 figures, 0.4851
  and 5/4 cases, as the baseline; it is not the current state.)
- Blind spot 5 in `VALIDATION_REPORT.md` now reads 7 and 5 true
  positives (corrected 2026-11-30).
- **Venue candidates.** FSE 2027 Ideas, Visions and Reflections
  (12 Feb 2027) or an FSE 2027 workshop (11 Feb 2027); check both.
- **Must not say.** That SafeAI fills a gap other tools leave (C-4 has
  not run).

### S-4 — From advisories to agent incidents

- **Part A (READY).** The screen itself: 7,657 advisories → 726 keyword
  matches → 375 excluded by flaw class, 167 without a fix commit, 1
  unreadable → 183 candidates. Useful to anyone building an agent/MCP
  incident corpus. Every entry is described as a **candidate**.
- **Part B (BLOCKED: people).** Recall on verified incidents, after at
  least 10 verified `visible` incidents (C-3 Phase 2 exit).

### S-10 — When the gold standard encodes the bug

- **Says.** Hand-written benchmark truth inherits the tool's blind
  spots, and maintaining a benchmark can corrupt it. Thirteen gold
  answers encoded the tool-body blind spot and were revised after #334
  (AI-drafted proposals, each decided by the owner); a migration pass
  once overwrote hand-written truth and forced migration was retired;
  a known LangGraph false positive was first left in place because
  fixing it changes the benchmark's digests, and was corrected on
  2026-12-21 (#391, #412), which revised two cases. One of them is among
  the thirteen, so 14 distinct cases changed in all.
- **A separate point, not a truth error.** On 2026-10-22, before the
  v2.7.0 release, `main` held 52 of 58 cases: six failed on a scanner
  false negative (a shell call split over several lines) that had been
  there since the first commit, unseen because no test ran the full
  corpus. No truth changed; the fix and a CI job that runs the whole
  corpus were merged the same evening (#254), and v2.7.0 includes both.
  It belongs in the piece as "run the whole benchmark", not as corrupted
  truth.
- **Must say.** One project; 31 of the 58 cases were annotated
  independently, 27 migrated from SafeAI's own fixtures; the
  revisions were decided by the owner, not by an outside reviewer
  (that is C-1).

### S-5, S-6 — the labelled studies

Published only after labelling and adjudication, as their protocols
require. Before that, only what the protocols already allow:

- S-5: counts of reported changes per type, published as counts only
  (work series step 2). The protocol-change entry of 2026-11-29 (lost
  outputs, rerun with the same scanner) is part of the report.
- S-6: nothing until the human check is adjudicated. The registry facts
  found while drawing the sample (48 of 293 screened repositories not
  found, 43 without a recognised licence) are reported **with** the
  census, as the C-5 protocol says, and not as a SafeAI measurement.

## Programme pieces

Pieces that draw on both planes. Listed here only; OpenPulse links to
this section.

| # | Working title | Form | Rests on | Status |
|---|---|---|---|---|
| X-1 | **Pre-registering a security-tool evaluation, including what went wrong** | Methodology essay; short paper | SafeAI `CREDIBILITY_TRACK.md` (rules, seeded orders, blind packets, protocol-change log); OpenPulse `evaluation/REGISTRATION.md`, `docs/research/TRACK_T_REGISTRATION.md` | READY |
| X-2 | **When "independent" labels and reviews turn out to be AI-assisted** | Methods note | OpenPulse `research/RESEARCH_READINESS_AUDIT.md` F-02, F-03; `labelling/PILOT.md`; SafeAI Rule 2 ("no LLM produces a label") | GATED: F-03 resolved and disclosed in TR-2026-01 first |
| X-4 | **Auditing our own evidence: an experience report** | Short paper (industry or experience track) | Combines S-1, S-10, X-1 and OpenPulse O-5, O-10, O-11 | READY to draft |
| X-3 | **Four evidence planes for AI-mediated software change** | Position paper | `docs/research/RESEARCH_ALIGNMENT.md` | LATER: after S-5 or OpenPulse O-2 has independent numbers |

### X-1 — Pre-registration in an industrial tool evaluation

- **Says.** How a small team fixes targets, seeds, metrics and reporting
  rules before running anything: hash-seeded orders
  (`sha256("<seed>:<id>")`) so a partly done sample is still random;
  blind packets that never show the tool's output; *insufficient*
  instead of 0 or 1; a protocol-change log that records even the
  embarrassing entries (outputs lost unread and rerun with the same
  scanner; tooling faults; an earlier rule withdrawn because it made
  recall circular).
- **What real repositories did to the tooling.** Faults that synthetic
  fixtures never showed, each recorded rather than replaced: a
  directory named `config ` that Windows cannot hold (25 of 141
  dry-run commits), a symbolic link that loops back on itself
  (`stripe/ai`), a JSON file whose top level is a list crashing the
  Bedrock parser in the C-5 run (the failed repository counted, not
  re-run), and false framework detections found by the eligibility
  check.
- **Lesson worth stating.** Study outputs belong in committed or
  backed-up storage from the first run: the C-2 outputs were lost to a
  temporary-folder cleanup on 2026-11-28.
- **Why it matters.** Vendor benchmarks rarely pre-register; this shows
  the cost is low and the tooling is reusable.

### X-4 — Auditing our own evidence (experience report)

- **Why one paper.** S-1, S-10, X-1, O-5, O-10 and O-11 share one theme:
  a small team audited its own evidence and found that the claims, the
  gold standard, the statistics, the regression suite and three
  "discoveries" were wrong in ways the headline numbers hid. As six blog
  posts they repeat each other; as one paper they are a contribution
  (a catalogue of self-audit failure modes, each with the check that
  now catches it). The blog posts are then cut from the paper, not
  written separately.
- **Must say.** Two projects, one maintainer; every effectiveness
  number is still developer-labelled or fixture-based; what each check
  does not catch (D16 only by the invariants, F1 by none of them).
- **Venue candidates** (dates checked 2026-11-30 on conf.researchr.org;
  check the call before writing): FSE 2027 Industry Papers (23 Jan 2027),
  or Ideas, Visions and Reflections (12 Feb 2027). MSR 2027's industry
  track (18 Dec 2026) is too close.
- **Gate.** The two refreshes it cites (OpenPulse F-14, SafeAI blind
  spot 5) are made; AI assistance in drafting is disclosed.

### X-2 — AI-assisted labels and reviews

- **Gate.** The authors decide F-03, and TR-2026-01 and its cover note
  state how the reviews and pilot labels were produced, **before** this
  note is written. The note then describes what was found, what was
  reported (κ 0.722 and 0.825 as a consistency check, never as
  inter-rater reliability), and the rules adopted since.
- **Must not** read as an accusation of the people involved; it is about
  procedure.

## Order

1. Now: X-4 (draft for 23 Jan 2027; S-1, S-10 and X-1 are cut from
   it), S-2, S-4 part A.
2. Next: S-3 (with the current numbers).
3. After F-03 is resolved: X-2.
4. As labellers arrive: S-6 (needs two checkers for 30 repositories,
   the smallest labelled study), then S-5, S-4 part B.
5. Later: S-7, S-8, S-9, X-3.

Recruiting two outside labellers is the critical path for S-4B, S-5 and
S-6, and for OpenPulse O-2 and O-4. The same people can serve both
repositories.
