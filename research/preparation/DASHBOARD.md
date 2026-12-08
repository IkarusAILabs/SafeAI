# Research preparation dashboard

> AI-prepared (Claude). Status at 2026-12-07, milestone 1. **No human
> review, labelling, verification or check has started for any
> activity.** Nothing here claims otherwise.

| Activity | Workload | Official packets / sheets | Prep status | Samples | QA'd | Missing evidence | Human work remaining | Effort (assumed) | Blocked on |
|---|---|---|---|---|---|---|---|---|---|
| **C-1** pending corpus | 44 cases × 2 reviewers (one from outside) | Script ready (`label_kit.py review-packets`); not yet generated for real reviewers | Sample done | 1 | 1 | Framework-version rule (Q-1); AI-drafted material near reviewers (Q-2) | All 44 reviews, agreement, adjudication, promotion | 11–22 h per reviewer without aid (7–15 with) | Recruiting (owner); D-2, D-4, D-5 |
| **C-2** change study | 137 items (8 change + 129 silent) × 2 labellers | **Generated** 2026-12-07 (`safeai-c2-study/packets`) | Sample done | 1 (silent) | 1 | No parent or diff in packets (Q-7); no change-item sample yet | All 137 labels, agreement, adjudication, scoring | 23–46 h per labeller without aid | Labellers; D-1, D-2 |
| **C-3** incidents | 183 candidates; ≥ 10 verified `visible` needed | Script ready (`incident_verify.py packets`), seeded order | Batch 1 (ranks 1–20) built, 20/20 pass the gate (private) | 1 (rank 1) | 1 | Shared fixes: 60 candidates (Q-3); no vulnerable-revision code in packets (Q-4) | Verification in batches of 20, apply, replay | 10–20 h per verifier per batch of 20 | Verifiers; D-2; scoring decision on Q-3 |
| **C-5** census check | 30 repositories × 2 checkers | **Generated** 2026-12-06 (`safeai-c5-census/census/check`) | Sample done | 1 | 1 | No attribute definitions; "unknown" dropped (Q-5) | 30 × 2 checks, adjudication, then publish aggregates | 10–30 h per checker | Checkers; **D-6 first**; D-8 |
| **C-7** design partners | 3–5 projects, one month | No protocol | Generic pack drafted | Generic pack | Sourced (cited lines verified) | Partner list; recording rules (D-7) | Protocol, selection, outreach, trial, recording | — | **Protocol (D-7)**; owner outreach |

**Packages generated for real reviewers: 0.** **Samples: 5.**
**Citations verified: 108 of 108.** **AI assessments: 0** (D-1).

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

1. You approve and add the protocol-change row (`PROTOCOL_CHANGE_DRAFT.md`).
2. You choose where labellers get the dossiers (the folder is private;
   D-8, D-9).
3. D-6 and D-8 before C-5; D-7 before C-7.
