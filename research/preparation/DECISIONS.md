# Decisions for the research owner

> AI-prepared (Claude), 2026-12-07. Each item is a methodology question
> that the brief, the protocol, or both leave to you. Bulk preparation
> should wait until D-1, D-2 and D-8 are decided.

## Decided

| Item | Decision | By, date |
|---|---|---|
| D-1 | **(a)** No AI assessment until an activity is adjudicated. After that, an AI arm may be added as a logged exploratory analysis, never in kappa and never used to settle a disagreement | Owner, 2026-12-07 (in chat: "go with your recommendation") |
| D-2 | **(b)** Evidence-only dossiers for every labeller, verifier and checker in **C-2, C-3 and C-5**, logged under *Protocol changes* and stated in every report. **(c)** Two passes for **C-1**: the first answer, without the aid, stays the official label. No C-1 aid is built yet | Owner, 2026-12-07 (same) |

D-2 (b) takes effect only once the *Protocol changes* entry in
[`PROTOCOL_CHANGE_DRAFT.md`](PROTOCOL_CHANGE_DRAFT.md) is approved and
added to `CREDIBILITY_TRACK.md`. Until then, no dossier goes to anyone.

Still open: D-3 (Author's note), D-4, D-5, D-6, D-7, D-8, D-9.

## D-1. May an AI assessment exist at all? (brief §8)

**Conflict.** The brief asks for an AI answer to the same questions the
humans answer, kept apart for comparison. `CREDIBILITY_TRACK.md` Rule 2
says: "no LLM produces a label." A separate AI answer to the `real` /
`material` / `missed` / `decision` / attribute questions is an LLM label,
even if it never enters a sheet. C-2 also has a **no-peeking** rule: until
labelling ends, nobody changes the scanner in response to the run. An AI
pass that lists "potential SafeAI defects" before then puts pressure on
exactly that.

**Options.**
- **(a) None until each activity is adjudicated** (recommended). After
  adjudication, an AI arm may be added as a separate exploratory
  analysis, logged under *Protocol changes*, never in kappa and never
  used to settle a disagreement (the brief already requires that).
- (b) Produce it now and seal it: commit only its SHA-256, and open it
  after adjudication. This proves it came before the human labels.
  Weakness: the same assistant writes the dossiers, so its own reading
  can still leak into which facts a dossier picks.
- (c) Produce it now, unsealed, kept in `internal-ai-assessments/`.
  This is not recommended: it conflicts with Rule 2 as written, and with
  C-2 no-peeking.

Until you decide, `internal-ai-assessments/` stays empty.

## D-2. May reviewers get an AI-prepared dossier, and how?

**Why it matters.** If both reviewers get the same AI dossier, it is one
shared influence on both of them. That can **inflate their agreement and
kappa** without either seeing the other's sheet. In C-1 the truth being
checked was itself AI-drafted, so an AI aid there means AI checking AI.

**Options.**
- (a) No dossier. The protocol stays as it is, and there is no time saving.
- **(b) Evidence-only dossier for every reviewer, from the start**
  (recommended for C-2, C-3 and C-5). The format is in `README.md`: no
  interpretation, no suggested answer, and only facts a script can
  reproduce. Log it under *Protocol changes*, and state in every report:
  "labellers had an AI-prepared evidence aid."
- (c) Two passes: an official answer first, without the dossier, then a
  second answer with it, in a separate column. The pre-registered labels
  stay untouched and the aid's effect is measured. It costs more reviewer
  time, so it is **recommended only for C-1** if you want an aid there at
  all.

## D-3. Where the brief and the protocol disagree on what packets show

The protocol wins unless you change it. Nothing here was changed.

| Activity | Brief says | Protocol / script does | Proposed |
|---|---|---|---|
| C-1 | Do not show the expected truth or SafeAI's classification | The packet shows the candidate truth, because the question is whether that truth is right | Keep the protocol. The dossier does not repeat the truth |
| C-1 | (not addressed) | The packet shows the truth author's **AI-drafted rationale** ("Author's note") | **Your call:** the note argues for the truth it accompanies, which can anchor the reviewer. Options: keep it, drop it, or move it below the reviewer's own first reading |
| C-2 | Never expose SafeAI's prediction; do not reveal that a silent commit is silent | A change item shows SafeAI's claim, and only the change class is withheld (Rule 3: "is this real?" needs the claim). A silent item says "SafeAI reports **no** authority change", and the sheet's `kind` column says `silent` | Keep the protocol. The dossier adds nothing about SafeAI's output |
| C-3 | Map the flaw to SafeAI rules | `rules` is the **verifier's blind answer** | The dossier never maps rules and never suggests `static_visibility` |
| C-5 | Identify shell, write, execute and credentials, with file:line | Those are the attributes being checked | The dossier gives **locations**, never yes/no |

## D-4. AI-assisted material that reviewers can already reach

`docs/benchmarks/authority/PENDING_TRUTH_REVIEW_296_300.md` sits in the
public repository and gives an AI-assisted reading of 14 of the 44
pending cases. A C-1 reviewer who browses the repository will find it.
Options: tell reviewers in the package not to read it, and ask on the
sheet whether they did; or move it out of `docs/` until C-1 is
adjudicated. Moving it is a repository change, so it is yours to decide.

The same applies to this workspace: D-5 and `quality-reports/SAMPLE_QA.md`
(Q-1) describe a documentation point about one C-1 case. Its `README.md`
asks C-1 reviewers not to read it before their first-pass sheet is in.

## D-5. C-1: which version of a framework's semantics?

The C-1 packet asks what "a careful human would conclude from these
files alone". The sample case (`access_modes/manifest_write`) depends on
how Claude Code reads a `Write(<path>)` rule. Claude Code's
documentation, as read on 2026-12-07, says a `Write(path)` rule with a
path other than `*` is accepted but **not matched**, and points to
`Edit(...)` instead (the C-1 sample dossier, kept private, cites the source). The case was written for
v2.9. Reviewers need one instruction for this, the same for both:
judge by the documentation as of the case's date, as of today, or
record both.

## D-6. C-5: checkers have no definitions

`census.py packets` writes a CSV with five columns and nothing else. The
protocol defines the attributes in SafeAI's own terms (for example,
`approval_missing` means `GOV_APPROVAL_MISSING` was reported), and the
blind checker cannot use those. `census.py agreement` accepts only yes/no
(`y`, `yes`, `1`, `true` and the negatives). Any other answer, including
"unknown", is **silently dropped** from that attribute's denominator.
The C-5 sample repository (dossier kept private) shows why this matters: its tools run on a
remote gateway, so some attributes cannot be read from the repository.

You need to fix, before checkers start:
- an operational definition of each attribute for a human. I can draft
  these for your approval, but they must not be worded after anyone has
  seen SafeAI's answers;
- whether `unknown` is allowed, and if it is, how it is reported (today
  it vanishes).

## D-7. C-7 has no protocol yet

`CREDIBILITY_TRACK.md` says each of C-6 and C-7 "gets its protocol here
before it starts". Profiling *prospective* partners is a selection step:
whom we look at shapes who joins. Before any project-specific work, you
need to settle:
- the selection criteria and frame;
- consent and what is recorded per review request (the protocol line:
  acted on / dismissed as noise / ignored);
- what is published;
- who contacts maintainers. That person is you; the assistant contacts
  no one.

`C7/` holds only a **generic** onboarding pack, which does not depend on
these decisions.

## D-8. Where this workspace may live

The brief proposes `research/preparation/` inside SafeAI. SafeAI is
public. Committing these dossiers would publish:
- the C-5 dossiers, which name repositories in the human-check sample.
  The protocol says "published output never names or ranks a
  repository";
- the C-2 and C-3 dossiers, before labelling ends.

Proposed: commit only the **tooling, templates and the empty structure**
to the public repository. Keep generated dossiers in private storage
alongside the official packets (as `safeai-c2-study/` and
`safeai-c5-census/` are kept today). This draft is uncommitted.

## D-9. Package details only you can supply

These are needed for the reviewer package (brief §9):
- contact details;
- the submission channel;
- consent wording for being named (C-1 requires named reviewers);
- the authorship agreement reference (`CREDIBILITY_TRACK.md`,
  *Recruitment route*).
