# Research preparation workspace (milestone 1, DRAFT)

> Prepared 2026-12-07 by an AI assistant (Claude) for the research owner.
> None of it is a label, a verdict, or a human review. **No dossier is in
> this repository:** dossiers name targets and must not reach labellers
> before the protocol-change row is added, so they are kept in private
> storage with the official packets (D-8). This folder holds the decisions,
> reports, tools and the generic C-7 pack.
>
> **C-1 reviewers: do not read this folder before your first-pass sheet
> is in** (D-2 (c), D-4).

## What this folder is

Material that could shorten the work of the people who label, review,
verify and check for the credibility track (C-1, C-2, C-3, C-5) and who
evaluate SafeAI as design partners (C-7). The protocols are in
`docs/research/CREDIBILITY_TRACK.md`. **This folder changes none of
them.** No official packet, sheet, seed, sample, key, registry entry or
expected truth was modified. The official packets are still produced by
the existing scripts (see `INVENTORY.md`).

## Read in this order

1. [`DECISIONS.md`](DECISIONS.md): methodology questions only the
   owner can decide. **Bulk preparation waits on these.**
2. [`DASHBOARD.md`](DASHBOARD.md): status per activity.
3. [`INVENTORY.md`](INVENTORY.md): what exists, what is missing, what can
   be automated without changing a protocol.
4. One sample dossier per activity, each the **first item in its
   pre-registered order** (not hand-picked), kept **in private storage**,
   not here: C-1 `access_modes/manifest_write`; C-2 `cloudflare-mcp-servers`
   commit `9697c9e2d067` (silent item); C-3 `GHSA-hvfh-5mj3-5f3j` (rank 1);
   C-5 check row 1 (names a sampled repository). Only the generic C-7 pack
   is here: [`C7/`](C7/onboarding-pack-generic.md).
5. [`quality-reports/SAMPLE_QA.md`](quality-reports/SAMPLE_QA.md): each
   sample checked against its protocol, plus the evidence-quality
   findings.
6. [`quality-reports/AUTOMATION_REPORT.md`](quality-reports/AUTOMATION_REPORT.md):
   the most valuable automation, and how much reviewer time it could save.

## Separation rules used here

| Record | Where it lives | Seen by the AI preparing dossiers? |
|---|---|---|
| A. SafeAI output (C-2 `key.jsonl`, C-5 `units.jsonl`, replay output) | Outside this repository, with the study lead | **No.** Not opened while preparing any sample |
| B. Human labels and sheets | Official output folders of each script | Blank sheets only |
| C. AI assessments | `internal-ai-assessments/` | **Empty on purpose.** See `DECISIONS.md` D-1 |

A dossier is **supplementary**. It never replaces the official packet, and
it carries no answer to any question on an official sheet: no verdict,
no `real`, `material`, `missed`, `decision`, `static_visibility`,
`rules` or census attribute value, and no SafeAI output.

## Dossier format (evidence-only)

Every dossier has the same sections:

1. **Provenance.** Who prepared it, when, from which pinned revisions, and
   the commands that reproduce every mechanical fact.
2. **Where to look.** File and line references at the pinned revision, as
   permalinks.
3. **Verbatim excerpts.** Short excerpts, copied by script from the
   pinned revision, never retyped.
4. **Mechanical comparisons.** Counts and set comparisons that a script
   produced, with the script, so a reviewer can rerun them.
5. **Terms.** Definitions taken from the framework's own documentation or
   from SafeAI's neutral vocabulary (the access-mode scale). Never from
   SafeAI's "what we detect" text, because that text describes the
   expected answer.
6. **Open points.** What the evidence leaves open, stated as a question
   and never with a suggested answer.
7. **Not included, on purpose.** What the dossier leaves out, and why.
