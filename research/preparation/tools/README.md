# Preparation tools (AI-prepared, 2026-12-07)

These implement decision D-2 (b). None of them runs SafeAI or reads a file
that holds SafeAI's answers. Generated dossiers name target repositories
and commits, so they go to a **private folder outside this repository**
(see D-8), never into the public repository.

| Tool | What it does |
|---|---|
| `qa_gate.py` | Fails a dossier if: a cited line no longer matches its pinned revision; it contains a SafeAI rule ID (catalogue plus IDs emitted in source) or a change class; it has answer-shaped text; or it lacks the AI-prepared label or the *Not included* section. **Every dossier must pass before release** |
| `c2_evidence.py` | Builds one C-2 dossier per commit on the blank labeller sheet, with a citations sidecar. Contents: provenance, files changed, name sets before and after, pattern matches in changed lines (lines whose text moved unchanged are paired off), other changed source and configuration lines (§4b), and dependency-manifest lines. A dossier with nothing to cite says so explicitly |
| `c3_evidence.py` | Builds one C-3 dossier per incident candidate, in the pre-registered order, with a citations sidecar. Contents: provenance and a parent check; the other candidates with the same fix commit; every file the fix changes, and which are cut in the official packet; code at `vulnerable_ref` around each line the fix changes in the drafted paths; and the pull requests and commits the advisory names (references, links and `#N` in its text), with merge dates and whether each is in the history of `vulnerable_ref`. No rule mapping, nothing on the sheet's questions, and no claim about which commit introduced a flaw |
| `prep_common.py` | Bare clones (blob-less for C-3), file reads at a revision, and citation sidecars |
| `tests/` | 36 tests: each gate check fails on its target input; both builders run on throwaway repositories |

```bash
# from the worktree root; PRIVATE is a folder outside the repository
python research/preparation/tools/c2_evidence.py \
  --sheet ../safeai-c2-study/packets/sheet.labeller-a.csv \
  --targets research/credibility/targets.yml \
  --cache "$PRIVATE/clones" --out "$PRIVATE/C2" \
  --packets ../safeai-c2-study/packets/packets [--item ID ...]
python research/preparation/tools/c3_evidence.py \n  --registry research/credibility/incidents.yml \n  --cache "$PRIVATE/clones" --out "$PRIVATE/C3" --count 20   # or --id GHSA-... ; gh api for the advisory
python research/preparation/tools/qa_gate.py --cache "$PRIVATE/clones" "$PRIVATE"/C2/*.md   # private output
python -m pytest -q research/preparation/tools/tests
```

The builder's input is the **blank** sheet (item, kind, target, sha). It
refuses `key.jsonl`, `commits.jsonl` and `changes.jsonl` by name.
