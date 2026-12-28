# Research preparation dashboard

> AI-prepared (Claude). Status at 2026-12-28, checked against `main` at
> `00e5f04` (SafeAI 2.19.0), the study files and the GitHub issues. **No
> human review, labelling, verification or check is recorded as started
> for any activity.** Nothing here claims otherwise.

| Activity | Workload | Official packets / sheets | Prep status | Human work recorded | Call for people | Blocked on |
|---|---|---|---|---|---|---|
| **C-1** pending corpus | 44 cases × 2 reviewers (one from outside) | Script ready (`label_kit.py review-packets`); no packet for a real reviewer recorded | One sample dossier | None | [#375](https://github.com/IkarusAILabs/SafeAI/issues/375) open, no replies | Reviewers; D-4, D-5 |
| **C-2** change study | 137 items (8 change + 129 silent) × 2 labellers | Generated 2026-12-07, after the history run finished | All 137 items built, 136 of 136 dossiers pass the QA gate (private) | None | [#376](https://github.com/IkarusAILabs/SafeAI/issues/376) open, no replies | Labellers; the protocol-change row (D-2) |
| **C-3** incidents | 183 candidates, 0 verified; ≥ 10 verified `visible` needed | Script ready (`incident_verify.py packets`), seeded order | Batch 1 (ranks 1 to 20) built, 20 of 20 pass the gate (private) | None | [#377](https://github.com/IkarusAILabs/SafeAI/issues/377) open, no replies | Verifiers; the protocol-change row (D-2) |
| **C-4** comparison | 58 corpus cases and 1,299 C-2 commits | Not applicable yet | Protocol approved 2026-12-07; **nothing run** | None | None | Part B needs the C-2 labels |
| **C-5** census check | 30 repositories × 2 checkers | Generated 2026-12-06, after the census rerun (198 of 200 scanned) | One sample dossier | None | [#378](https://github.com/IkarusAILabs/SafeAI/issues/378) open; **a volunteer has come forward** (below) | Both checkers' sheets; D-6, D-8; the protocol-change row (D-2) |
| **C-6** disclosure | Not set | None | **No protocol** | None | None | A protocol; a person to confirm each finding |
| **C-7** design partners | 3 to 5 projects, one month | None | Generic pack updated to 2.19.0; **no protocol** | None | [#379](https://github.com/IkarusAILabs/SafeAI/issues/379) open, no replies | Protocol (D-7), then the owner's go-ahead |

**Volunteer.** A volunteer has come forward on #378 and the owner has
replied. No start date is recorded, and no sheet is recorded as sent.

**AI assessments: 0** (D-1). The C-2 and C-5 shares and rates stay
unpublished until people have labelled or checked them.

Effort estimates (assumed, not measured, without an aid): C-1, 11 to 22 h
per reviewer; C-2, 23 to 46 h per labeller; C-3, 10 to 20 h per verifier
for a batch of 20; C-5, 10 to 30 h per checker.

## Decisions

From [`DECISIONS.md`](DECISIONS.md), which records two decisions. Related
work on `main` does not settle the others.

| # | Question | State | Related work since |
|---|---|---|---|
| D-1 | May an AI assessment exist? | **Decided 2026-12-07:** none until an activity is adjudicated | None |
| D-2 | May reviewers get an AI-prepared dossier? | **Decided 2026-12-07, not in effect:** the protocol-change row is still a draft ([`PROTOCOL_CHANGE_DRAFT.md`](PROTOCOL_CHANGE_DRAFT.md)), so no dossier goes to anyone | None |
| D-3 | C-1 "Author's note" in the packet | Open | None |
| D-4 | AI-assisted material that reviewers can reach | Open | None |
| D-5 | C-1: which version of a framework's semantics | Open | None |
| D-6 | C-5: definitions for checkers, and whether `unknown` is allowed | Open | `census.py agreement` now counts `unknown` and `n/a` and refuses empty cells (#414). Whether checkers may answer `unknown` is still the owner's call |
| D-7 | C-7 protocol | Open | Generic pack updated |
| D-8 | Where dossiers may live | Open. In practice they are kept out of this repository | None |

D-9 (contact details, submission channel, consent wording, authorship
agreement) is open too.

## 2026-12-28

- **Releases.** [SafeAI 2.19.0](https://github.com/IkarusAILabs/SafeAI/releases/tag/v2.19.0)
  and [OpenPulse 0.26.0](https://github.com/IkarusAILabs/OpenPulse/releases/tag/v0.26.0)
  were published. Neither contains a study result. The studies keep
  their pinned scanner commits (C-2 and C-4 `c9589ee`, C-5 `e02b6dd`).
- **Python 3.14.** CI tests it, and `Tests (Python 3.14)` and `Authority
  benchmark (Python 3.14)` are required on `main` (#416, #417). Both
  passed on `00e5f04`.
- **Two people are enough.** Rule 2 now says how two people settle a
  disagreement without a third (2026-12-21, #415). For C-5 the owner is
  expected to be one of the two checkers.
- **C-3 recall** will also be reported per fix commit (2026-12-23, #424),
  decided before any incident was verified. This answers the scoring
  part of Q-3; verifiers must still split `expected.paths` by flaw.
- **C-5 known defect.** `MCP_HARDCODED_SECRET` could not fire at the
  pinned commit (#391, recorded 2026-12-19). The `static_credential`
  share will be a lower bound and is not re-run.
- **C-7 pack.** Updated to 2.19.0, with its commands run locally. Its
  workflow has not run in GitHub Actions.

Not rechecked for this update: the private dossier folders. Their counts
are those recorded on 2026-12-07 and 2026-12-08 below.

## Since milestone 1 (2026-12-07)

- D-1 (a) and D-2 decided (`DECISIONS.md`). The protocol-change row is
  drafted (`PROTOCOL_CHANGE_DRAFT.md`) and **not yet added** to
  `CREDIBILITY_TRACK.md`.
- Built: the QA gate and the C-2 evidence builder (`tools/`, 23 tests
  passing).
- **C-2: all 137 items built** (136 commits, one dossier each), in the
  private folder `IkarusLabs/safeai-prep-private/C2/`. **136 of 136 pass
  the QA gate**, with 2,286 citations re-checked against their commits.
  17 dossiers cite nothing, because their commits change no source or
  configuration line; each says so. The logs are `c2-build.log` and
  `c2-gate.log` beside the folder.
- Found during the run and fixed before release: 64 dossiers first
  failed the gate for having nothing to cite, and 17 of those did change
  code that no pattern matched. Each dossier now has a section 4b listing
  such lines, and the gate accepts an empty citation list only when the
  dossier states why.

## 2026-12-08

- The workspace and tools were merged to `main` (#388).
- Built: the C-3 evidence builder (`tools/c3_evidence.py`; 36 tool
  tests in all). **C-3 batch 1 (ranks 1 to 20) is built** in the private
  folder `safeai-prep-private/C3/`. **20 of 20 pass the QA gate**, with
  222 citations at `vulnerable_ref`. All 20 fixes have `vulnerable_ref` as
  their only parent. 7 of the 20 share their fix commit with another
  candidate (Q-3). Each dossier links every pull request or commit the
  advisory names, 40 in all.
- Found and fixed: a full clone of `openclaw/openclaw` passed 13 GB
  without finishing and stopped the first run. C-3 now uses blob-less
  clones (that one is 603 MB), and an interrupted clone is never reused.

## Before any dossier goes to a labeller

1. The owner approves and adds the protocol-change row
   (`PROTOCOL_CHANGE_DRAFT.md`). Not done at 2026-12-28.
2. The owner chooses where labellers get the dossiers (the folder is
   private; D-8, D-9).
3. D-6 and D-8 before C-5; D-7 before C-7.
