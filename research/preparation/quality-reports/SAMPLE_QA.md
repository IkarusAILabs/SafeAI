# Quality check of the milestone-1 samples, and evidence-quality findings

> AI-prepared (Claude), 2026-12-07. Each check below was run, not
> assumed. Where a check was done by hand, it says so.

## 1. Mechanical checks

| Check | How | Result |
|---|---|---|
| Every file:line citation in the C-1, C-2, C-3, C-5 and C-7 samples matches its pinned revision | `check_citations_milestone1.py` (kept privately with the samples, because it names the C-5 repository) re-reads 108 citations with `git show <rev>:<path>` and looks for the cited text on the cited line | **108 checked, 0 failed** |
| Commit identifiers | C-2: the parent was read with `git log --format=%P` (one parent). C-3: the fix's parent equals the registry `vulnerable_ref`. PR merge commits from `gh api` | Match |
| The dossiers carry no SafeAI output and no implied answer | `grep` for change classes, rule IDs (`CAP_`, `MCP_`, `GOV_`, …) and `attribute: yes/no` patterns across all dossiers | One hit: the C-1 dossier named a rule ID from the expected truth in its *Not included* list. **Fixed** (it now describes the text without naming the rule) |
| Files holding SafeAI's answers stayed closed | By process: `key.jsonl`, `units.jsonl` and the replay output were never opened in this session | Holds. This is a statement about my process, not something a script can show |
| Official sheets unchanged | The official C-2 and C-5 folders were only read (`cat`, `head`, `ls`). The C-1 and C-3 packets were generated into a scratch folder and not kept | Unchanged. Nothing in `tests/`, `research/credibility/` or `scripts/` was edited (`git status` shows only `research/preparation/`) |
| Counts in the dossiers | By hand, against command output | One error found and **fixed** before this check: C-2 URL uses, written as 19, are 20 |

## 2. Each sample against its protocol

| Sample | Protocol requirement | Met? |
|---|---|---|
| C-1 `access_modes/manifest_write` | The packet shows the truth, the reviewer judges "from these files alone", and nobody runs SafeAI | Yes. The dossier adds only the input with line numbers, the framework documentation and neutral terms. **Caveat:** choosing which documentation passage to show is itself an influence (D-2) |
| C-2 `9697c9e2d067` (silent) | The class is withheld; the labeller answers `missed` | Yes. SafeAI was not run; the comparisons came from plain extractors. **Caveat:** the comparisons are mostly "same", which a labeller may read as a hint. They are facts, and the dossier lists what was *not* compared |
| C-3 rank 1 | `expected.rules` is chosen blind, and no scan output is shown | Yes. No rule and no visibility judgement are in the dossier |
| C-5 row 1 | The sheet never shows SafeAI's answers; nothing published names a repository | Yes for blindness. **Private** under D-8 |
| C-7 generic | No protocol yet | Only generic, sourced facts. The protocol parts are placeholders |

## 3. Evidence-quality findings

**Q-1. C-1: framework semantics may bear on the candidate truth.**
Claude Code's permissions documentation (2026-12-07) says a
`Write(<path>)` rule with a path other than `*` is accepted but not
matched. The sample case has `Write(requirements.txt)`. This is for the
reviewers to judge; how they should treat versions is D-5. A
documentation passage that bears on truth like this could exist for
other cases that depend on rule syntax. Finding them is a preparation
task for bulk work, not a judgement.

**Q-2. C-1: AI-drafted material sits beside the human review.** Each
packet includes the truth author's rationale ("Author's note"), and
`docs/benchmarks/authority/PENDING_TRUTH_REVIEW_296_300.md` gives an
AI-assisted reading of 14 cases (D-3, D-4).

**Q-3. C-3: 60 of 183 candidates share a fix commit (16 commits).** In
**all 16** groups the drafted `expected.paths` are identical across the
advisories. One commit in `mcp-atlassian` is the fix for 20 candidates.
Consequences for the owner:
- Verifiers must split `paths` by flaw. The dossier for rank 1 says so;
  the official packet does not.
- `incident_replay.py` counts a hit when "any reported change touched
  `expected.paths`". Unless `paths` are split, a change for one flaw can
  credit another.
- Advisories fixed by one commit may not be independent units for a
  Wilson interval.

The first point is preparation. The second and third are about scoring
method and are yours to decide.

*Update 2026-12-23:* the third point is decided. Recall is also reported
per fix commit (`docs/research/CREDIBILITY_TRACK.md`, *Protocol
changes*). The second point is still open.

**Q-4. C-3: the packet is mostly catalogue; the code is cut.** The rank-1
packet has 2,160 lines, about 2,000 of them the rule catalogue, which is
repeated in every packet. Each file's fix diff is cut at 120 lines
(`server.py` changed 538 lines in this fix). The packet shows no code at
the vulnerable revision. Moving the catalogue to one shared file is a
formatting change, which the brief allows only if the protocol permits:
your call.

**Q-5. C-5: checkers have no definitions, and "unknown" vanishes.** See
D-6. In the sample repository the five tools run on a remote gateway, so
some attributes depend on code outside the repository.

**Q-6. C-7: the published install example would fail or mislead a new
partner.**
- README lines 515 to 530 use `ikaruscareer/SafeAI@v2` (the earlier
  address).
- The same example reads `steps.safeai.outputs.sarif-path` from a step
  without `id: safeai`.
- It uploads SARIF with only `contents: read`, but upload needs
  `security-events: write`.
- The `v2` tag points to `b77ed4c` (2026-09-27), not v2.17.0.
- There is no way to make the action never fail.

These are product and documentation fixes and were **not made**.

**Q-7. C-2: packets have no parent and no diff.** Labellers must find the
parent and the diff themselves. This can be automated without a protocol
change (see `AUTOMATION_REPORT.md`).

**Q-8. Not read: the GitHub issues for C-1 to C-7.** The GitHub connector
failed to connect in this session. Any requirement stated only in those
issues is missing from this milestone.

**Q-9. Documentation read only in part.** The Claude Code permissions
page was fetched truncated. Only verbatim passages were used, and the
unread parts are listed in the C-1 dossier §6.

## 4. C-2 full run (2026-12-07)

- `c2_evidence.py` built 136 of 136 commits (137 items). `qa_gate.py`
  passed 136 of 136, re-checking 2,286 citations at their pinned commits.
- **Q-10, found and fixed in this run.** At first 64 dossiers had no
  citation. The gate rejected them, as it should. On inspection, 17 of
  them changed code that matched no pattern (for example, the shape of
  tool results in cloudflare `0c1721c8c3f8`). A labeller should see that,
  so each dossier now lists such lines in section 4b, paired off where
  only moved. An empty citation list now passes only with an explicit
  statement in the dossier. 17 dossiers remain with nothing to cite: their
  commits change no source or configuration line.
- Spot-checked by hand: the silent refactor (`9697c9e2d067`) agrees with
  the hand-made sample. The first change item lists the seven new tools.
  The largest dossier (stripe-ai `12fbfa12bf7f`, 208 files) has 372 lines.
  The median dossier has 86 lines. Go tool names are extracted (about 105
  names per github-mcp-server commit).
- Not checked: whether labellers find the dossiers useful. That is what
  the effort log (`AUTOMATION_REPORT.md`, item 6) would measure.

## 5. C-3 batch 1 (2026-12-08)

- `c3_evidence.py` built ranks 1 to 20 in the seeded order. `qa_gate.py`
  passed 20 of 20, re-checking 222 citations at `vulnerable_ref`.
- Rank 1 against the hand-made sample: the builder finds the same
  sibling candidate (`GHSA-w3fx-mc44-mf6j`, rank 121, same drafted
  paths). It also finds the same two pull requests the advisory names in
  its text (#1977 and #2292), with the same merge commits, both in the
  history of `vulnerable_ref`. The hand sample's commentary on
  configuration defaults is not reproduced. It leaned towards an answer.
- Every drafted file at `vulnerable_ref` shows some code. A region longer
  than the file's share shows its first lines, and the rest is linked.
- Words that answer a sheet question appear only inside quoted target
  code (a Flowise prompt string in rank 16).
- Not checked: whether verifiers find the dossiers useful.
