# Ikarus AI Labs — Research Alignment

> Research hub: [ikaruslabs.net](https://ikaruslabs.net) | SafeAI: [ikaruslabs.net/safeai](https://ikaruslabs.net/safeai) | OpenPulse: [ikaruslabs.net/openpulse](https://ikaruslabs.net/openpulse) | Publications: [ikaruslabs.net/publications](https://ikaruslabs.net/publications)

## Research thesis

**Evidence-Based Assurance for AI-Mediated Software Change.**

Ikarus AI Labs investigates how organisations can make AI-mediated
software changes observable, explainable and accountable. The core
claim under test: decisions about such changes improve when each
contributing evidence plane is explicit, bounded, and independently
evaluable — before anyone attempts to combine them.

## The four evidence/decision planes

1. **Agent Authority Evidence** — what an AI agent can potentially
   reach and change, derived from source and configuration.
   Primary implementation: **SafeAI**.
2. **Software Ecosystem / Dependency Evidence** — what is happening
   to the components underneath the software (lifecycle, security,
   support, distribution). Primary implementation: **OpenPulse**.
3. **Assurance Policy / Decision** — deterministic rules mapping
   evidence to allow/review/block outcomes, with reasons attached.
   Implemented per-plane today (SafeAI policy engine); cross-plane
   policy is future research.
4. **Human Accountability** — named owners, approvals, exceptions,
   review decisions, and expiry. Recorded as evidence, never as
   automation replacing judgment.

## SafeAI's role

SafeAI is the **Agent Authority Evidence Plane** instrument. It
constructs source-derived, evidence-bounded models of agent authority,
detects material authority changes against approved baselines, and
emits portable, machine-consumable evidence (KYA manifest) for policy
and human review. It does not certify safety and does not prove
runtime state.

## OpenPulse's role

OpenPulse is the **Software Ecosystem Intelligence Plane**
instrument. It tracks dependency lifecycle, security, support, and
distribution signals with applicability scoping (affected version vs
merely related project). It does not model agent authority and does
not gate agent changes.

## The boundary (binding)

- SafeAI answers: *which agent authority or components depend on
  this software component?*
- OpenPulse answers: *what is happening to that component in the
  external ecosystem?*
- Neither product is merged into the other. SafeAI never duplicates
  OpenPulse's intelligence engine; OpenPulse never duplicates
  SafeAI's authority model.
- The shared vocabulary is limited to: component/dependency identity,
  evidence with provenance, confidence, applicability scope, and
  temporal context.

## Research questions

1. Can portable agent-authority evidence be evaluated by an
   independent system without SafeAI internals? (Evidence Contract)
2. How accurately does static repository/IaC evidence constrain an
   agent authority model? (IaC correlation validity)
3. What unknown rate is irreducible vs unjustified, per evidence
   class? (Uncertainty metrology)
4. Does combined authority + dependency evidence improve change
   decisions vs either plane alone? (Flagship experiment)
5. Can authority attestation represent identity, delegation, and
   constraints so third parties can reason over them? (Attestation)

## Planned experiments

- **E1 — IaC correlation validity** (P3): declared vs detected vs
  IaC-observed authority on the benchmark corpus; report precision,
  recall, false-positive/negative rates per verdict class.
- **E2 — Attribution accuracy** (P5): tool/capability/access-mode
  attribution scored against annotated fixtures. Current measurement
  (`docs/benchmarks/authority/VALIDATION_REPORT.md`, canonical
  truth v2.0, 85 cases): attributable-only accuracy 1.0 (133/133
  resolvable), end-to-end 0.652 (133/204) with 71 capabilities in
  `unknown:unattributed` — the quantified code-defined-tools gap.
  Earlier moves of this rate (0.4222 → 0.464 → 0.4851) came from
  corpus mix alone; the move to 0.5486 at v2.17.0 (58 cases) is the
  first from a scanner change (tool-body attribution, #334), with
  thirteen truth revisions reviewed by the owner. Most of the rise
  since then comes from added cases, not from the scanner; the
  validation report explains each move. Authority attribution LANE-B, change
  detection LANE-B at model coverage 0.875 (7/8), escalation detection
  LANE-A CANDIDATE (5/5, on SafeAI's own fixtures), overall NOT
  LANE-A READY with a 15-item unknown veto. Lane-A graduation
  correctly withheld; coverage floor proposed (0.90) reported but not
  gated. All of this is measured on SafeAI's own corpus; measurement
  on code SafeAI's authors did not write is the Credibility track
  (`docs/research/CREDIBILITY_TRACK.md`), with no published result
  yet.

## Benchmark strategy

Grow the existing IaC benchmark corpus (`tests/fixtures/iac/`) into
the Agent Authority Benchmark: capability-escalation,
governance-change, delegation-change, MCP, IaC-mismatch, and unknown
scenarios, each with expected evidence and expected authority
classification, plus an evaluation harness reporting the methodology
metrics (detection, attribution, evidence, change, uncertainty).
Publish dataset + harness + results as the reproducibility package.
Academic publication follows measurement, never precedes it.

First slice delivered (2026-10-04): 37-case corpus
(`tests/benchmarks/authority/`), `safeai benchmark` harness
(`safeai/benchmark/`), published measurements
(`docs/benchmarks/authority/`). Discovery P/R/F1 1.0, determinism
1.0, evidence completeness 1.0, uncertainty expression 1.0, false
escalation rate 0.0. E1 verdict classes measured per-case; full
per-verdict-class precision/recall publication remains open.

Hardened slice as of v2.17.0 (canonical truth v2.0, 58 cases; the corpus
has 85 since, with current figures under E2 above): entity discovery
P/R/F1 with insufficient_evidence; 8 attribution levels with
three-state outcomes (RESOLVED/UNRESOLVED/CONTRADICTED) and coverage
fields; material-change/escalation P/R/F1 with measured corpus
false-escalation (0.0, 5 observed at v2.17.0) and missed-material
(0.0) rates; unknown preservation 1.0 across five uncertainty kinds;
per-class Lane-A at v2.17.0 (3× CANDIDATE: capability, identity,
escalation; authority LANE-B at 0.5486, change LANE-B at 0.875,
overall NOT READY + 17-item veto); 8-area mutation tests; determinism
digests; gold provenance (31 independent / 27 migrated at v2.17.0;
21 / 37 before the #334 truth revisions); canonical-vs-legacy
consistency checking. E1 verdict classes measured per-case; full
per-verdict-class precision/recall publication remains open.
- **E3 — Flagship: combined assurance** (P7): conditions A
  (dependency-only), B (agent-only), C (combined + deterministic
  policy); measure unsafe changes detected, false
  positives/negatives, unnecessary human review, explainability,
  evidence completeness, unknown exposure, human effort,
  reproducibility. The combined model is **not proven**; E3 tests
  whether it holds.

## What this alignment does NOT claim

- No combined SafeAI/OpenPulse assurance model exists yet.
- No cross-plane *decision* is implemented. The only cross-plane
  piece is an experimental, file-based interface (v0.1, D-3 in
  `ROADMAP.md`): SafeAI exports the dependency routes an agent holds,
  and OpenPulse (v0.24.0) reads them and writes back dependency
  change evidence. Neither tool imports the other. The two sides were
  first run together on SafeAI's real exporter output on 2026-12-07,
  locally, on one real dependency change with an added agent
  configuration. That is an interface check, not a validation of any
  combined decision. The same day, after the v2.18.0 release, both
  GitHub Actions ran together on a real pull request and agreed (same
  head commit, lockfile `match`, agent attributed). That is still one
  change with an added agent configuration.
- No runtime authority is proven by either plane.
- Regulatory framings (CRA, AI Act, DORA) are secondary context for
  evidence design, not validation of it.
