# SafeAI — Roadmap

> Research hub: [ikaruslabs.net](https://ikaruslabs.net) | SafeAI: [ikaruslabs.net/safeai](https://ikaruslabs.net/safeai) | OpenPulse: [ikaruslabs.net/openpulse](https://ikaruslabs.net/openpulse)

> SafeAI is one research instrument within the Ikarus AI Labs programme on
> **Evidence-Based Assurance for AI-Mediated Software Change**.
>
> SafeAI focuses on the **Agent Authority Evidence Plane**: constructing
> source-derived, evidence-bounded representations of what an AI agent can
> potentially access, control or change.
>
> OpenPulse independently investigates the **Software Ecosystem Evidence
> Plane**. A future research direction is to investigate whether these
> evidence planes can be combined into more effective, explainable and
> accountable decisions about AI-mediated software changes.
>
> See `docs/research/RESEARCH_ALIGNMENT.md` for the programme thesis,
> the plane definitions, and the SafeAI ↔ OpenPulse boundary.

# SafeAI — Agent Authority Evidence for AI-Mediated Software Change

**Technical description:** SafeAI is a source-first static analyser that
constructs an evidence-bounded model of an AI agent's potentially reachable
authority, detects material authority changes, and produces
machine-readable evidence for policy and human review.

> SafeAI does not certify an agent as safe and does not prove deployed
> runtime permissions or behaviour.

---

## How to read this roadmap

Status labels reflect the actual repository (re-baselined at v2.5.0;
status rows re-checked at v2.16.0 on 2026-11-06; the current release
is v2.26.0, 2027-01-01; the benchmark figures, the Credibility track
and the 2027 items D-2 and D-3 were re-checked against `main` on
2026-12-07, the Credibility track again on 2026-12-19, and the
benchmark figures again on 2027-01-02; see *Repository status*
below), not earlier milestone claims:

- **SHIPPED AND VERIFIED** — implemented, tested, and exercised by
  SafeAI's own tests and benchmark corpus. That corpus was written or
  migrated by SafeAI's authors, so *verified* here is not independent
  validation. No measurement on code SafeAI's authors did not write has
  been published yet; producing one is the Credibility track's job.
- **PARTIALLY SHIPPED** — core exists; stated scope is incomplete.
- **IMPLEMENTED BUT INSUFFICIENTLY VALIDATED** — code exists but no
  published precision/recall or attribution measurement backs it.
- **PLANNED** — accepted direction, not yet implemented.
- **RESEARCH ITEM** — open research question with an experiment, not a
  feature commitment.
- **OBSOLETE / REMOVE** — explicitly dropped; kept here so it stays dropped.

The work is organised in **research layers** (§Layers 1–8), not a
chronological feature list, plus a **Credibility track** (§Credibility
track, C-1 to C-8) that measures the layers on code SafeAI's authors
did not write. Layers 1–3 are the implemented core, validated on
SafeAI's own corpus and not yet independently; Layers
4–6 extend it; Layer 7 is future integration research; Layer 8 validates
all of it. Milestones (P0–P8) sequence the layers; work may proceed in
parallel where dependencies allow.

This roadmap plans work within the edition commitments in
[docs/GOVERNANCE_AND_EDITIONS.md](./docs/GOVERNANCE_AND_EDITIONS.md);
it does not renegotiate them. Community Edition stays Apache 2.0,
offline, and local-first.

---

## 2027 direction (added 2026-12-06)

This section sets priorities for 2027. It removes nothing below: every
layer, credibility item, shipped release and REMOVE entry stays as
written. Commercial plans (pricing, targets, effort) are kept out of
this public roadmap; it records product scope and status only.

**Primary use case.** Change control for AI coding agents across an
organisation's repositories. Coding agents such as Claude Code, Cursor,
Windsurf and Copilot, and the MCP servers they use, are configured in
files that grant shell, network, package-install and credential
authority (`.claude/settings.json`, `.mcp.json`, editor rules). SafeAI
already parses these. ChangeGuard remains the flagship: *what did this
pull request change in what an agent may do, and who approved it?*

**Priority order for 2027.**

1. **Credibility (C-1 to C-8) and onboarding first.** Finish the census
   blind check (C-5) and publish it; run coordinated disclosure (C-6).
   Widen C-7 from open-source projects to companies that run coding
   agents (design partners), with the same rule that maintainers', not
   SafeAI's, judgement of usefulness is what gets recorded.
2. **Delivery where review happens.** PR comments and SARIF already
   ship; the next step is the lowest-friction install (see D-1).
3. **Agent-to-dependency attribution** with OpenPulse, through an
   interface contract rather than a code dependency (see D-3).
4. **EE1 organisation inventory and baselines** may start as a beta
   with design partners alongside C (see the amended P8 below). Lane-A
   graduation still requires published measurements (ADR-0008).
   *Amended 2026-12-20:* the inventory reports agents that are detected
   but not declared in `agent_governance` as their own count, apart from
   declared agents. Finding unsanctioned agents is the first step
   governance guidance now asks for, and auditors need it as a
   completeness control (see *External governance signals* below).

**New work items.**

| # | Item | Layer | Status |
|---|---|---|---|
| D-1 | **One-click PR delivery.** A GitHub App that posts the existing authority-change PR comment and uploads SARIF, as an alternative to the Action YAML. Same scanner, same offline scan path; the App only transports results. | 6 | PLANNED |
| D-2 | **`insufficient-evidence` policy outcome.** An explicit outcome when a required input or check could not be established, alongside `pass \| warn \| review-required \| block \| accepted-exception` (`safeai/kya/contract.py: POLICY_OUTCOMES`). Manifest contract 1.4.0; makes the fail-closed gates (G-1) visible as a decision rather than an error. | 3, 6 | DONE, shipped in v2.19.0 (#419); decision record ADR-0010. Older readers reject a manifest that carries the outcome (`docs/manifest/COMPATIBILITY.md`). OpenPulse's counterpart shipped in OpenPulse v0.23.0 (`PASS` / `VIOLATION` / `INSUFFICIENT_EVIDENCE`, `docs/INSUFFICIENT_EVIDENCE.md` there); SafeAI's outcome stays its own, under the same name |
| D-3 | **Agent-to-dependency attribution interface.** Export, per pull request, the dependency routes an agent holds (`dependency` dimension, shipped in v2.9) and the manifests and lockfiles it changed, in a form OpenPulse can consume for its trust and upstream-change evidence. SafeAI states *that* an agent could and did change dependencies; judging the package stays OpenPulse's plane. Interface approved 2026-12-07 (OpenPulse decision 22): two versioned JSON documents per pull request, `safeai.agent-dependency-routes` and `openpulse.dependency-change-evidence`, v0.1, exchanged as files. Step 1 done: the schemas are adopted as a pinned copy of OpenPulse's (`schemas/agent-interface/v0.1/`), with a cross-check test against `safeai/analysis/package_managers.py` (`tests/test_agent_interface_schemas.py`). Step 2 done: `safeai manifest agent-routes` writes the routes document from a verified manifest and the pull request's `git` diff (`safeai/kya/agent_routes.py`, `docs/exports/agent-dependency-routes.md`). Step 3: the Action's `agent-routes` input and `agent-routes-path` output. | 5, 7 | IN PROGRESS. SafeAI: schemas, the `manifest agent-routes` exporter and the Action wiring, released in v2.18.0 (2026-12-07). OpenPulse: its consumer is released (OpenPulse v0.24.0, 2026-12-07: the strict reader for this document, the change-evidence document, `attest --agent-routes` / `--change-evidence` and the Action inputs), experimental 0.1. First end-to-end run 2026-12-07: this exporter's real output for a real dependency change (`actions/checkout` pull request 2462; the agent configuration was added for the run) was accepted by OpenPulse's strict reader. The lockfile came out as `match` with the agent attributed, and a document whose files no longer matched the checkout was refused. OpenPulse keeps the recorded documents (its `data/fixtures/agent-interface-e2e/`). That run was local. Wiring the Action exposed a CI pitfall: `actions/checkout` defaults to the merge commit, and OpenPulse refuses that head; the Action now stops with an explanation. Released in v2.18.0. In real CI, 2026-12-07: both Actions ran together on a real pull request (a private test repository with the same npm change, the workflow from `docs/exports/agent-dependency-routes.md`). The routes document was accepted, both documents name the same head commit, the lockfile is `match`, and the agent is attributed. Not yet done: a pull request made by a real coding agent rather than an added configuration. The combined decision stays RESEARCH ITEM |
| D-4 | **Agent Change Manifest.** A shared evidence record per agent-made change that references the SafeAI manifest and the OpenPulse evidence contract by digest: agent identity and baseline, tools and MCP integrations, repository/commit/PR, authority changes, dependency changes with trust evidence, infrastructure permission changes, policy decision and approval. Unknown fields stay `unknown`. *Amended 2026-12-20:* cross-check the fields against the agent-catalogue metadata governance platforms and runtime agent supervisors ingest (identity, capabilities, APIs, authentication), so the record can feed them; fields static evidence cannot fill stay `unknown`. | 4, 7 | RESEARCH ITEM |
| D-5 | **Declared action level and level mismatch.** An optional, declared-only action level per agent in `agent_governance` (never inferred), and a *detected minimum level* computed from evidence SafeAI already holds: read-only capabilities only (observe or advise; static analysis cannot tell them apart); `write`, `mutate` or `execute` with a detected approval control (act with approval); the same without one (act autonomously). Reports a *level mismatch* when an agent holds authority above its declared level, and a *level increase* in ChangeGuard when a pull request raises an agent's detected level. Lets policy apply stricter gates to higher levels (governance alignment report, C3). Named `action_level` to keep it apart from the existing `autonomy` dimension and `ESC_AUTONOMY_INCREASED`, which mean unbounded agent loops. | 2, 3, 6 | PLANNED. Lane B (review-only) until C-5 publishes the human-check agreement for `approval_missing`, because the split between the two acting levels rests on approval detection, which matches keywords today; benchmark cases precede any gating |

**Deferred until a design partner asks** (not removed): new collectors
and exports beyond those shipped (further IaC formats, further standards
exports, S3–S5 follow-ups); credentialed live IAM/RBAC reconciliation
(EE3); Blueprint scenario fixtures (B5). Reason: the Credibility track
already found signals running ahead of measurement; new signals now
need a user who asked for them.

**Combined assurance (research hypothesis, not a capability).** An
AI-made change may be reviewed faster and more safely when agent
authority evidence and dependency evidence are combined under one
deterministic policy. This is the Layer 7 flagship experiment, now to
be run on design-partner repositories as well as fixtures. No claim is
made until a working integration exists and the experiment has been
published.

---

## Product model: Discover / Compare / Govern (retained)

- **DISCOVER** — what authority can the agent potentially exercise?
  Tools, MCP servers, filesystem, shell, databases, APIs, cloud
  services, external destinations, memory, delegation, autonomy, human
  approval controls.
- **COMPARE** — what materially changed? New tools, new MCP servers,
  `read → write` / `write → execute` widening, new destinations,
  expanded data reachability, removed approval gates, increased
  autonomy, new delegation paths, new credential dependencies,
  infrastructure authority changes.
- **GOVERN** — should the change be allowed? Deterministic outcomes
  (`pass | warn | review-required | block | accepted-exception |
  insufficient-evidence`, `safeai/kya/contract.py: POLICY_OUTCOMES`;
  the last one since v2.19.0), each explaining what
  changed, why it matters, the evidence, affected tool / capability /
  destination, confidence, responsible policy, and baseline used.
  Scores inform; they never decide.

## ChangeGuard is the flagship operational capability

> SafeAI's primary security event is a **material change in agent
> authority**, not simply the existence of a finding.

```
Agent source/configuration changes
  → SafeAI static analysis
    → Agent authority model
      → Approved baseline
        → Authority diff
          → Material change detection
            → Policy evaluation
              → PASS / REVIEW / BLOCK
                → Evidence artifact
```

Formal change taxonomy (machine-readable, `contract.py: CHANGE_CLASSES`):
`NO_CHANGE | LOW_CHANGE | MATERIAL_CHANGE | HIGH_RISK_CHANGE | UNKNOWN`.

Authority dimensions (machine-readable, `contract.py:
AUTHORITY_DIMENSIONS`): `destinations | data_scope | approval |
autonomy | delegation | credential | identity | dependency`. Each tool's
`authority` block in the capability diff carries these next to its
`capabilities` list (name, access mode, provenance), which is where
authority itself changes. A dimension with no observable signal is
`unknown`. Since v2.9 (E1), `dependency` lists the dependency routes a
tool holds (`<manager>:install`, `<manager>:publish`,
`manifest:<file>`) and `credential` the registry credential names bound
to them; `identity` stays `unknown` per tool: the v2.10 SPIFFE collector (S1) ties an identity to a *workload*, and nothing yet ties a workload to an individual tool. (Until v2.8 this list named roadmap-only terms; `data_reach` is
`data_scope`, `governance_control` is `approval`, `credential_dependency`
is `credential`.)

## Agent Authority Model (core research contribution)

```
Agent
  ↓
Principal / Delegation
  ↓
Tool / MCP / Skill / Workflow
  ↓
Capability
  ↓
Access Mode (none < read < write < mutate < execute)
  ↓
Resource / Data / Destination
  ↓
Authority
  ↓
Evidence
```

This is an analytical model of *potentially reachable* authority, not
observed runtime permission. Every meaningful authority statement
carries provenance and uncertainty. Canonical vocabulary (exact
implementation terms in `contract.py` and the manifest JSON Schema):

`declared | detected | inferred | repo-iac-observed | unknown`

(`RUNTIME_UNVERIFIED` is reserved vocabulary for externally supplied
runtime evidence, Layer 6 / §Runtime evidence; no such evidence is
consumed today and the classes must never be silently mixed.)

**Unknown is a first-class security concept and a research object.**
Tool access: inferred. Runtime IAM: unknown. Dynamic tool binding:
unknown. Network egress: unknown. Runtime identity: unknown. *Unknown
is an evidence state, not evidence of safety* — SafeAI never converts
it into a pass, a false-positive assumption, or a false-negative
assumption. The objective is to *reduce unjustified uncertainty
without converting uncertainty into false certainty.*

## Evidence chain (more important than any aggregate score)

```
SOURCE → OBSERVATION → INTERPRETATION → AUTHORITY STATEMENT
  → CHANGE → POLICY EVALUATION → DECISION
```

Each stage is traceable: source path + line + parser + rule +
baseline + policy. Example: `.claude/settings.json` → tool X allows
command execution → capability `shell`, access_mode `execute` →
agent A can potentially execute shell commands → added relative to
approved baseline → production agents require review for execute
authority → REVIEW, with all of the above attached.

---

## Repository status (verified at v2.5.0; v2.6 benchmark hardened; v2.7 evidence metrics + CI benchmark gate; v2.8 provenance audit + control mappings in JSON/SARIF; v2.10–v2.16 rows updated; benchmark and manifest rows current at v2.26.0)

| Area | Status | Evidence |
|---|---|---|
| Authority diff, ChangeGuard, ESC_* rules, access-mode transitions | SHIPPED AND VERIFIED | `capability_diff.py` schema v2, change classes, `--fail-on-authority-change` |
| Review lanes, policy-as-code, exceptions + strict mode | SHIPPED AND VERIFIED | `policy.py` lanes, `exceptions.py` scope states, #220 scope-escape review |
| Provenance/gateability per finding, assurance boundary | SHIPPED AND VERIFIED | Contract v1 enums, manifest + reports |
| KYA manifest Contract v1, digests, verify | SHIPPED AND VERIFIED | `schemas/safeai-manifest/v1.0.0.json`, `v1.1.0.json` (v2.12), `v1.2.0.json` and `v1.3.0.json` (v2.16), `v1.4.0.json` (v2.19), `v1.4.1.json` (v2.24), `manifest validate/verify` |
| IaC authority evidence (TF + K8s RBAC, identities/grants/bindings, 5 verdicts) | SHIPPED AND VERIFIED | `safeai/iac/`, Lane-B only, benchmark corpus + harness |
| security_brief reporting layer, decision-support HTML | SHIPPED AND VERIFIED | `safeai/report/security_brief.py`, PR Lane-B sections |
| Plugin SDK, custom rules, control mappings (taxonomy) | SHIPPED AND VERIFIED | entry points, `rules check`, OWASP/NIST mappings |
| Registry, suppressions, lifecycle, components, dependency inventory + DEP correlation | SHIPPED AND VERIFIED | SQLite registry, export/import, lockfile |
| Governance signals, dataflow (heuristic), scorecard, SARIF/JSON/terminal | SHIPPED AND VERIFIED | GOV_*, DATAFLOW_* (gate-inert), scorecard opt-in gating |
| IaC precision/recall, attribution accuracy, escalation precision | **SHIPPED AND VERIFIED (v2.6 hardened)** | hardened measurements published: `docs/benchmarks/authority/VALIDATION_REPORT.md` (58/58 hold; digest `de9cb45150bd39da1ba793cc0b44420f32451e2ffbb474408f792fddb515c64b`; entity discovery calibrated 1.0; attributable-only 1.0; end-to-end 0.4851 with 69/134 unattributed; change P/R/F1 1.0 on 5; escalation P/R/F1 1.0 on 4 with measured corpus false-escalation 0.0; per-class verdict: capability/identity LANE-A CANDIDATE, authority attribution/change/escalation LANE-B, overall NOT LANE-A READY + unknown veto; provenance: 21 independent / 37 migrated). **Current (tool-body attribution, #334; LangGraph file-access fix, #412; MCP domain-matching fix, #437; adversarial fixtures, #429; capabilities without a rule, #513; S3 clients, #635):** 85/85 hold; end-to-end 0.652 with 71/204 unattributed; change P/R 1.0 on 7; escalation P/R 1.0 on 5 (LANE-A CANDIDATE on this corpus); provenance 58 independent / 27 migrated; digest `2676f7ed…` |
| Delegation depth (sub-agent scope, indirect authority) | IMPLEMENTED BUT INSUFFICIENTLY VALIDATED (v2.10) | static delegation graph (Claude Code, OpenAI Agents SDK, CrewAI; LangGraph and AutoGen in v2.14) and delegation change types, Lane B; precision pending review (#375, which replaced #300); ESC_COMBO proxies kept |
| CFN/Helm/serverless IaC | IMPLEMENTED BUT INSUFFICIENTLY VALIDATED (v2.16) | `safeai/iac/cloudformation.py`, `serverless.py`, `helm.py`; Lane B; three pending cases |
| Curated signed packs, component manifests | PLANNED | process work |
| Authority attestation object, cross-plane contract, flagship experiment | RESEARCH ITEM (experimental attestation prototype in v2.12; predicate v0.2 with governance metadata in v2.16) | `--experimental-attestation`, `manifest verify --attestation`; unsigned in the Community Edition; §§ below |
| Public authority benchmark (85 cases at v2.26.0, 58 in the v2.6 hardened slice + canonical v2 truth + harness + published measurements) | **SHIPPED AND VERIFIED (v2.6; CI-gated v2.7)** | `tests/benchmarks/authority/` (truth_schema_version 2.0, human-reviewed), `safeai benchmark`, `docs/benchmarks/authority/VALIDATION_REPORT.md`; `authority-benchmark` CI job fails on any case that stops holding |
| Evidence metrics (evidence-backed / inferred / unattributed authority rates, evidence completeness, finding provenance, unknown authority-dimension rate) | **SHIPPED AND VERIFIED (v2.7)** | `safeai/analysis/evidence_metrics.py`, manifest `summary.evidence_metrics`, JSON report; informational, never gates |
| Trend charts (`safeai trend`), generic compliance dashboard, AI-BOM-as-CE-core, exploitability AI triage, interactive MCP consent, per-finding risk scores, runtime enforcement in core | OBSOLETE / REMOVE | kept listed so they stay dropped |

**Drift corrected in this re-baseline:** Outcome 1's lanes and Outcome
2's hardening items were marked ⏳ but shipped in v2.4.0; Outcome 4's
IaC work shipped in v2.5.0; the "Current state" block still pointed at
v2.4.0. The layer statuses above supersede those markers.

---

## Layer 1 — Authority Discovery

*Framework analysis, tools, MCP, skills, prompts, workflows, capabilities.*

- **SHIPPED AND VERIFIED:** 28 framework adapters at v2.26.0 via community
  plugin SDK, 6 rated Partial, 22 Experimental and none Supported yet
  (`docs/reference/FRAMEWORK_SUPPORT.md`; core-team depth on Claude
  Code, MCP, OpenAI Agents, LangGraph, CrewAI, Cursor, Windsurf; long
  tail via packs, not core team);
  config-file adapters; secret/config inventory (names + provenance
  only); destination taxonomy; conservative heuristic dataflow
  (gate-inert); MCP poisoning detection.
- Framework breadth is useful but secondary: it serves evidence
  quality, never adapter-count metrics. No framework-adapter race.

## Layer 2 — Authority Representation

*Access modes, destinations, resources, provenance, confidence,
unknowns, authority model.*

- **SHIPPED AND VERIFIED:** ranked access modes with inference caps;
  per-finding provenance + gateability; confidence labels; unknown as
  explicit state; the canonical model above.
- **Research metric (SHIPPED v2.7, except false attribution rate):**
  unknown authority-dimension rate, inferred authority rate,
  evidence-backed authority rate, unattributed authority rate, and
  evidence completeness are emitted on every scan
  (`summary.evidence_metrics`). False attribution rate needs ground
  truth and stays a benchmark measurement. Unknowns are measured, not
  minimized away — the target is justified uncertainty only.

## Layer 3 — Authority Change

*Baseline, ChangeGuard, materiality, escalation, delegation and
autonomy changes.*

- **SHIPPED AND VERIFIED:** tool-centric diffs, formal change
  taxonomy + dimensions (machine-readable), review lanes, portable
  file-backed exceptions with owner/expiry/scope, deterministic
  policy decisions with reasons.
- **IMPLEMENTED BUT INSUFFICIENTLY VALIDATED (v2.10; extended in
  v2.16):** deeper delegation-change semantics (new sub-agent, broader
  delegated scope, indirect authority) as explicit change types
  (`DELEGATE_ADDED`, `DELEGATION_BREADTH_INCREASED`,
  `DELEGATION_DEPTH_INCREASED`, `DELEGATE_EXCEEDS_DELEGATOR`,
  `SUBAGENT_TOOLS_WIDENED`), Lane B; capability-level comparison since
  v2.16. `ESC_COMBO_DELEGATION_EXTERNAL_SIDE_EFFECT` keeps its
  behaviour until the new types have published precision (see B2).

## Layer 4 — Evidence Contract

*KYA manifest, deterministic artifacts, evidence chain, attestations,
verification, signatures.*

- **SHIPPED AND VERIFIED:** manifest Contract v1 + JSON Schema +
  canonical digests + offline verify; assurance boundary in every
  report and manifest; portable registry export/import; release
  pipeline signs and verifies (Cosign keyless, SLSA/SBOM assets).
- **Outcome — Agent Authority Evidence Contract (PARTIALLY SHIPPED;
  hardening continues):** contracts 1.1.0 to 1.3.0 (v2.12, v2.16) added
  the workload identity, delegation and identity change blocks, declared
  governance metadata and the baseline approval reference. The target remains to
  evolve the manifest toward the interoperable evidence artefact —
  agent identity, principal/delegation where available, intended
  purpose where declared, authority statements, access modes,
  resources/destinations, evidence source, provenance, confidence,
  unknowns, authority change, baseline reference, policy decision +
  profile, exceptions, source commit, scan/tool/ruleset versions,
  assurance boundary, timestamp, deterministic digest. Minimal and
  extensible; unknown stays unknown; never fabricate. See
  `docs/research/RESEARCH_ALIGNMENT.md`.

- **PLANNED (2026-12-20):** an integration guide showing how the KYA
  manifest and the OCSF, SSF and SARIF exports carry inventory,
  authority-change and approval evidence into an AI governance platform
  or SIEM. SafeAI supplies evidence to those systems; it does not become
  one (see *External governance signals*).

## Layer 5 — Authority Context

*Dependency inventory, IaC, repository grants, component relationships.*

- **SHIPPED AND VERIFIED:** env/credential inventory + DEP
  correlation (both mismatch directions); Terraform + Kubernetes
  RBAC evidence with identities, grants, bindings, five strict
  verdicts (Lane B only); component graph + lockfile integrity.
- **Research framing (not regulatory-first):** how accurately can
  static repository/IaC evidence constrain or enrich an agent
  authority model without claiming deployed runtime authority?
  Evaluate declared vs source-detected vs IaC-observed authority,
  mismatches, unresolved scope, confidence, false positives and
  false negatives. Regulatory readiness is secondary context.
- **IMPLEMENTED (v2.16):** CFN/Helm/serverless collectors, Lane B. **PLANNED:** Lane-A
  graduation only with published precision (ADR-0008).
- **Division with OpenPulse:** SafeAI answers *which agent authority
  or components depend on this software component*; OpenPulse answers
  *what is happening to that component in the ecosystem*. SafeAI must
  not duplicate OpenPulse's intelligence engine.

## Layer 6 — Policy & Accountability

*Deterministic policy, review lanes, exceptions, approval metadata,
accountable human decisions.*

- **SHIPPED AND VERIFIED:** policy-as-code + profiles, Lane A/B
  separation (gates print verdicts, review prints questions),
  expiring scoped exceptions, `--strict-exceptions` fail-closed.
- **SHIPPED AND VERIFIED (v2.12, v2.16):** approval metadata (who approved, when,
  escalation owner) on exceptions and suppressions (v2.12) and on the
  baseline itself, bound to the manifest digest (`safeai manifest
  approve`, v2.16); `--require-approval` fails on missing,
  self-approved or mismatched approval. Short of a workflow system.
- **PLANNED:** review-decision records for individual changes,
  linkable from evidence; signed approval records (approvals are
  unsigned metadata today).
- **Runtime boundary (kept):** SafeAI proves no deployed IAM,
  runtime identity, egress, behaviour, or dynamically granted
  permissions. Future research adapters *may* consume externally
  supplied runtime evidence as a separate, labelled class
  (`RUNTIME_UNVERIFIED` until independently verified) — never
  silently mixed with static classes.

## Layer 7 — Cross-Plane Assurance *(RESEARCH / FUTURE INTEGRATION)*

- **Agent Authority Attestation (RESEARCH ITEM):** canonical
  representation of an agent's identity, delegated authority,
  capabilities, constraints, and evidence so another system can
  independently reason about it. Separate machine-derived,
  human-declared, and unknown fields. Prototype object only; no
  commitment to schema stability yet.
- **Cross-Plane Assurance Integration (RESEARCH ITEM):** define the
  interface first — SafeAI exports agent authority evidence +
  component/dependency identity + authority context + affected
  change context; OpenPulse independently supplies dependency
  intelligence + applicability + evidence + confidence + temporal
  context. Do not implement the combined decision until both
  contracts are stable. Explicitly not an implementation commitment.
- **Flagship experiment (RESEARCH ITEM):** Evidence-Based Software
  Change Assurance — conditions A (dependency-only), B (agent-only),
  C (combined + deterministic policy); measure unsafe changes
  detected, false positives/negatives, unnecessary human review,
  decision explainability, evidence completeness, unknown exposure,
  human effort, reproducibility. The eventual programme flagship;
  do not claim the combined model is proven.

## Layer 8 — Research Validation

- **Agent Authority Benchmark (SHIPPED AND VERIFIED on corpus; publishable
  dataset still RESEARCH ITEM):** 85-case corpus (58 at v2.17.0)
  (`tests/benchmarks/authority/` with canonical v2.0 gold truth:
  capability-escalation, governance-change, delegation-change, MCP,
  IaC-mismatch, unknown-scenario, and targeted attribution/adversarial
  fixtures, each with expected evidence and expected authority
  classification) + `safeai benchmark` harness (entity/attribution/change/unknown
  PRF with three-state outcomes, determinism digests, 8-area mutation tests)
  + published measurements (`docs/benchmarks/authority/VALIDATION_REPORT.md`;
  current digest, CI path, `6b73e0b004fc102be451761bc3b7f673deafb367b9521a64b960e568c3c9432f`;
  `d8e3c02f…` at v2.17.0. The report's change history has the earlier ones).
  Target remainder: publishable dataset + reproducibility package.
- **Evaluation methodology (IMPLEMENTED, VALIDATED on corpus):**
  entity discovery P/R/F1 (with insufficient_evidence, never 0/1);
  8-level attribution (tool, capability, agent, identity, grant,
  agent→identity, capability→grant, end-to-end; attributable-only vs
  end-to-end split); evidence completeness, reproducibility,
  determinism; material-change and escalation P/R/F1 plus measured
  false-escalation and missed-material rates (0/0 reports
  insufficient, never 0); unknown preservation across
  UNKNOWN/UNVERIFIED_LINK/PARTIAL/INFERRED/UNRESOLVED; per-class
  Lane-A verdicts (LANE-A CANDIDATE vs LANE-B, overall NOT READY).
- **Research deliverables per milestone:** schema, benchmark, dataset,
  experiment, reproducibility package, technical report, paper, or
  reference implementation — engineering must generate academic value.
  What is published from these, when, and behind which gate:
  `docs/research/PUBLICATIONS.md` (opened 2026-11-30).
- **Metrics already tracked:** unknown/inferred/evidence-backed rates
  are wired into routine reporting since v2.7
  (`summary.evidence_metrics`); report movement in these before
  inventing new ones.

---

## External governance signals (reviewed 2026-12-20)

Analyst guidance published in 2026 was reviewed for what it implies for
SafeAI's scope. Only public sources are relied on; paywalled reports are
described as categories, never quoted. Nothing here is a conformance or
endorsement claim.

- **Governance proportional to how far an agent can act.** Gartner, *Applying Uniform Governance Across AI Agents Will Lead to Enterprise AI Agent Failure*, press release, 26 May 2026 (https://www.gartner.com/en/newsroom/press-releases/2026-05-26-gartner-says-applying-uniform-governance-across-ai-agents-will-lead-to-enterprise-ai-agent-failure) names the
  root cause of agent failure as not distinguishing an agent's ability
  to act from the scope of access it is granted, and recommends four
  autonomy levels (observe, advise, act with approval, act
  autonomously). SafeAI's access modes and approval signals already
  separate most of these; D-5 makes the comparison explicit.
- **Access control as the attack path.** Gartner, *Gartner Forecasts the
  Market for Securing AI Will Reach $4.8 Billion in 2027*, press release,
  26 August 2026, expects more than half of successful attacks on AI
  agents to exploit access-control weaknesses and prompt injection by
  2029. This supports the authority focus; it is context, not a SafeAI
  measurement.
- **Finding unsanctioned agents first.** Gartner, *Gartner Identifies the
  Top Cybersecurity Trends for 2026*, press release, 5 February 2026
  (trends 1 and 4: sanctioned and unsanctioned agents; identity and
  policy-driven authorization for machine actors). Reflected in the EE1
  amendment; identity is already covered by S1 to S3.
- **Platforms and runtime supervision are separate layers.** Gartner's
  2026 Magic Quadrant for AI Governance Platforms and Market Guide for
  Guardian Agents describe central policy platforms and runtime agent
  supervision. SafeAI stays design-time and offline: it is the authority
  evidence those layers consume, through its exports and the planned
  integration guide (Layer 4), not a competitor to them.

**Not adopted:** runtime enforcement or guardian features; governance
platform features (risk workflows, AI value tracking, policy-authoring
UI); analyst market figures in README or site wording. A *proportional
review* claim (only authority-changing pull requests need review) waits
for the C-2 labels and an entry in `claims.yml`.

## External framework alignment — Blueprint Alliance reference architecture

The [Blueprint Alliance](https://blueprintalliance.ai/) (announced
2026-09-22; operated by Okta, with AWS, CrowdStrike, Databricks,
Docker, Google Cloud, Lovable, Proofpoint, Salesforce, ServiceNow,
Wiz and Zscaler as founding members) publishes an open, multi-vendor
reference architecture, *Governing Agentic Execution*, built around
four questions: *Where are my agents? What can they do? What are they
doing? How do I respond?*

**Positioning (binding):** the Blueprint is runtime-centric; SafeAI is
source-first and pre-deployment. SafeAI aligns as an **evidence
source** for the parts of the architecture that static authority
evidence can constrain — posture before registration, permission
ceilings, delegation structure, and re-attestation against a
known-good baseline. It does not implement gateways, runtime
monitoring, containment or recovery, and nothing here reopens the
REMOVE list. Ikarus AI Labs is **not** an Alliance member; SafeAI
artefacts reference the *publicly available* architecture and must
never imply membership, endorsement or certification.

### Component crosswalk

| Blueprint component | SafeAI evidence | Status |
|---|---|---|
| P1 · AI Agent Security Posture Mgmt — tool & skill supply-chain scanning, misconfigurations, "configuration drift introduced after an agent's initial review passed" | Layer 1 discovery, MCP poisoning detection, ChangeGuard baseline diff | SHIPPED AND VERIFIED |
| P1 · Agent Directory — agent governance metadata (owner, lifecycle, risk tier, scope), identity profile (CIMD) | KYA manifest Contract v1 (declared / detected / inferred / unknown); declared `agent_governance` (owner, lifecycle, purpose, CIMD `client_id`) and in-repository CIMD documents (v2.16) | PARTIALLY SHIPPED — governance fields are declared only (owner existence not checked); no risk tier or scope fields |
| P1 · Agent Import — MCP & skill registries as untrusted input | MCP/skill adapters, destination taxonomy | SHIPPED AND VERIFIED (static config only) |
| P2 · Access policies — delegation & inheritance (intersection of entitlements, capped depth/breadth) | Layer 3 delegation semantics: static delegation graph and change types (v2.10; LangGraph, AutoGen and capability-level comparison in v2.16) | IMPLEMENTED BUT INSUFFICIENTLY VALIDATED — Lane B, precision pending review |
| P2 · Governance — agent requests checked against static permission ceilings; Separation of Duties; joiner-mover-leaver | Approved baseline = static ceiling; policy-as-code; exceptions with owner/expiry and approval metadata (v2.12); baseline approval (v2.16); `SOD_CONFLICTING_AUTHORITY` (v2.10; Kubernetes RBAC and organisation pairs in v2.16) | PARTIALLY SHIPPED — SoD is Lane B with precision pending review; no joiner-mover-leaver |
| P3 · Runtime authorization, gateways, monitoring | — | OUT OF SCOPE (runtime boundary kept) |
| P4 · Access Recovery — re-attestation "against a known-good baseline", audit trail closure | `manifest verify` + baseline diff + evidence chain | SHIPPED AND VERIFIED (static evidence only) |
| P4 · Response / kill switch | — | OUT OF SCOPE |
| §3.5 Execution context & risk signals (SSF/CAEP) · telemetry (OCSF) | SARIF / JSON / manifest exports; file-only OCSF 1.9.0 and SSF SET payload exports (v2.13) | IMPLEMENTED — validated against the published OCSF schemas; SSF event type is SafeAI's own (no CAEP type fits) |
| §4.2 Risk tiering inputs — read-only vs transactional, autonomy, blast radius | Access modes, `autonomy` / `destinations` / `data_scope` authority dimensions | SHIPPED AND VERIFIED as *inputs*; SafeAI emits no tier or score. PLANNED: D-5 compares a declared action level with the detected minimum level |
| §4.4 Audit-ready evidence packages, tamper-evident provenance | Evidence chain, signed release, deterministic manifest digests | SHIPPED AND VERIFIED |

Dependency CVEs and execution-environment drift in the Blueprint's
posture layer belong to the **Software Ecosystem Evidence Plane**
(OpenPulse); they are the natural first consumer of Layer 7
cross-plane work and are not duplicated here.

### Alignment work items

- **B1 — Crosswalk + Blueprint control mapping (P0, SHIPPED in v2.8).** Publish
  this crosswalk; add a Blueprint component mapping alongside the
  existing OWASP/NIST mappings (`safeai/controls/mappings.py`) so
  findings and authority changes cite Blueprint components. Mapping is
  taxonomy, not a conformance claim. *v2.8:* a `blueprint` catalog of
  the six static-evidence components (`safeai/controls/catalogs.py`) and
  rule mappings for MCP, skill, IaC, approval and authority-change rules;
  every JSON finding carries `control_mappings`, every SARIF result
  `properties.controls`.
- **B2 — Delegation & SoD change types (P1/P2, IMPLEMENTED in v2.10, Lane B).** Promote
  delegation from combo-rule proxies to explicit change types aligned
  with Blueprint "delegation & inheritance": new sub-agent, delegation
  depth/breadth increase, sub-agent capability not held by its
  delegator (confused-deputy shape). Add a Separation-of-Duties rule
  class for conflicting capability pairs (e.g. create + approve the
  same transaction). Each needs benchmark cases before any gating.
  *v2.10:* `safeai/analysis/delegation.py` builds a static delegation
  graph (Claude Code session → subagents, OpenAI Agents SDK handoffs,
  CrewAI `allow_delegation` and hierarchical managers) and reports
  `DELEGATE_ADDED`, `DELEGATION_BREADTH_INCREASED`,
  `DELEGATION_DEPTH_INCREASED`, `DELEGATE_EXCEEDS_DELEGATOR` and
  `SUBAGENT_TOOLS_WIDENED` under `capability_diff.delegation_changes`,
  all review-only. `ESC_COMBO_DELEGATION_EXTERNAL_SIDE_EFFECT` keeps its
  current behaviour until the new types have published precision.
  Separation of Duties (`safeai/analysis/sod.py`): one holder able to do
  both halves of a pair (create + approve the same transaction, change +
  merge code, act + erase the audit trail, rewrite its own permission
  policy) fires `SOD_CONFLICTING_AUTHORITY` (low, review-only). Only
  authority that names the operation counts; broad grants do not.
  *v2.14:* LangGraph supervisors and swarms and AutoGen handoffs and
  teams join the graph; Kubernetes ServiceAccounts are SoD holders (CSR
  request + approve, `escalate` / `bind` / `impersonate`, deleting
  Events); organisations add pairs in `.safeai/config.yml`.
  *v2.15:* `DELEGATE_EXCEEDS_DELEGATOR` uses the capabilities detected
  inside Python tool functions where they show the delegator already
  holds the authority; tool names decide otherwise.
- **B3 — Attestation as re-attestation baseline (P4, RESEARCH ITEM; experimental prototype in v2.12).**
  Shape the Agent Authority Attestation as a signed in-toto-style
  predicate; map fields to Blueprint agent governance metadata and
  CIMD where declared; position it as the known-good baseline for
  Access Recovery re-attestation. Machine-derived, human-declared and
  unknown fields stay separate; nothing is fabricated to fill a field.
  *v2.12 (experimental):* `--experimental-attestation` writes the
  unsigned in-toto Statement (predicate `agent-authority
  v0.1-experimental`), bound to the manifest both ways and checked by
  `safeai manifest verify --attestation`; Blueprint and CIMD field
  mapping not yet done.
  *v2.16 (experimental):* predicate `agent-authority
  v0.2-experimental` restates declared governance metadata (owner,
  lifecycle, purpose, CIMD `client_id` and in-repository CIMD
  documents) with a Blueprint / CIMD field crosswalk
  (`docs/attestation/agent-authority-v0.2-experimental.md`); verify
  accepts v0.1 and v0.2. Still unsigned.
- **B4 — Standards exports, file-only (P7 / EE, SHIPPED in v2.13.0).** Export
  findings and authority changes as OCSF events, and MATERIAL /
  HIGH_RISK changes as SSF/CAEP Security Event Token payloads.
  Community Edition writes files only — transmission belongs to the
  user's pipeline or the Corporate Edition, so the offline /
  single-network-path commitment is unchanged.
  *v2.13:* `--ocsf` (Application Security Posture Finding 2007 per
  finding, IAM Analysis Finding 2008 per authority change) and
  `--ssf-set` (unsigned SET claims sets with SafeAI's experimental
  agent-authority-change event type: CAEP 1.0 has no event for a static
  authority change, and `risk-level-change` would need a risk score);
  `safeai manifest export`. *v2.14:* delegation and workload-identity
  changes are OCSF IAM Analysis Findings with no severity (manifest
  contract 1.2.0); SoD conflicts were already exported as findings.
- **B5 — Blueprint scenario fixtures (P5, RESEARCH ITEM).** Add
  benchmark cases derived from the whitepaper's "Blueprint in Action"
  composites where static evidence applies (read → transactional
  access-mode widening; multi-agent delegation scope), with runtime-only
  scenarios recorded as expected `unknown`. Publish a technical report:
  *which Blueprint questions can pre-deployment authority evidence
  answer, and with what measured precision and unknown rate?*
- **B6 — Open reference integration (P7, SHIPPED in v2.13.0; standards engagement open).** An Apache-2.0
  reference integration (SafeAI manifest → OCSF / SSF consumer),
  published with reproducible results — the Alliance's stated
  publication form. Engage the open standards communities (OpenID
  Shared Signals, OCSF, IETF WIMSE, MCP) directly; Alliance membership
  is not a prerequisite and is not assumed.
  *v2.13:* `examples/integrations/ocsf-ssf-consumer/` with a fixture and
  `reproduce.py`, checked in CI. Proposing the event type or an OCSF
  extension to the standards bodies has not started.

**Not adopted from the Blueprint:** runtime gateways, monitoring,
containment, kill switches, risk-scoring matrices, and the
"risk scoring" language — these conflict with the runtime boundary,
the REMOVE list, and the roadmap language rules.

---

## External framework alignment — SPIFFE / SPIRE workload identity

[SPIFFE](https://spiffe.io/) (Secure Production Identity Framework for
Everyone) and its reference implementation SPIRE are CNCF graduated
projects: a SPIFFE ID (`spiffe://<trust-domain>/<path>`), X.509- and
JWT-SVIDs, the Workload API, and trust-domain federation. SPIFFE is an
open-governance project (Steering Committee; SIG-Spec, SIG-SPIRE,
SIG-Community; public `proposals/`), not a membership consortium. It
is also the identity substrate the IETF WIMSE working group builds on
for agents (`draft-ietf-wimse-aims`, *AI Identity Management System*,
an Internet-Draft — direction, not a finished standard).

**Positioning (binding):** SPIFFE's trust comes from **runtime
attestation** — SPIRE issues an SVID only after verifying the
workload. SafeAI observes none of that. SafeAI aligns by treating
SPIFFE configuration committed to a repository as **static identity
evidence** for the agent authority model (Layer 5, Lane B): which
SPIFFE ID an agent workload is *configured* to receive, which trust
domains it is *configured* to federate with, and which services
*declare* that identity as an allowed caller. An issued SVID is never
inferred: deployed identity is `RUNTIME_UNVERIFIED` and stays separate
from static classes. SafeAI runs no SPIRE agent, calls no SPIRE server,
issues no SVIDs, and claims no SPIFFE conformance or adopter status
until it actually consumes SPIFFE configuration.

**Fit with the current model:** `safeai/iac/` already models
`aws_iam_role` and `kubernetes_service_account` identities and links
workload → ServiceAccount → binding → role; the benchmark already
measures *agent → identity* attribution as one of its eight levels.
SPIFFE adds the identity layer most agent deployments now authenticate
with, and gives the Blueprint crosswalk's *workload identity* row a
concrete static evidence source.

### Alignment work items

- **S1 — Static SPIFFE identity collector (P3, IMPLEMENTED in v2.10 except SPIRE server configuration, Lane B only).**
  Parse repository-committed SPIFFE configuration: SPIRE controller
  manager `ClusterSPIFFEID` (ID templates, pod/namespace selectors,
  `federatesWith`), `ClusterFederatedTrustDomain`, SPIRE server
  configuration, and service-mesh authorization policy naming SPIFFE
  principals. Add a `spiffe_id` identity kind and link agent workload
  → ServiceAccount → SPIFFE ID. Templates or selectors that cannot be
  resolved statically stay `unknown` — never guessed, never widened
  into a match.
  *v2.10:* `safeai/iac/spiffe.py` reads `ClusterSPIFFEID`,
  `ClusterFederatedTrustDomain`, the controller manager's
  `ControllerManagerConfig` (trust domain, ignored namespaces),
  `Namespace` labels and Istio `AuthorizationPolicy` principals, and
  reports them under `iac_correlations.workload_identity`. SPIRE
  server configuration (HCL) is not read yet.
- **S2 — Identity change types (P1, IMPLEMENTED in v2.10 except JWT-SVID audiences, Lane B).** Map onto the existing
  authority dimensions rather than adding new ones: new or broadened
  SPIFFE ID template → `identity`; new federated trust domain or new
  JWT-SVID audience → `destinations`; new authorization-policy rule
  admitting the agent's SPIFFE ID to another service → `identity`;
  removed workload identity or regression to static credentials →
  `credential`. Benchmark cases precede any gating.
  *v2.10:* `safeai/analysis/identity_diff.py` reports `IDENTITY_ADDED`,
  `IDENTITY_REMOVED`, `IDENTITY_BROADENED`, `CALLER_ADDED` (`identity`),
  `FEDERATION_ADDED` (`destinations`) and `STATIC_CREDENTIAL_ADDED`
  (`credential`) under `capability_diff.workload_identity_changes`, all
  review-only. JWT-SVID audiences are requested by the workload at run
  time and are not in a `ClusterSPIFFEID`, so they have no static change
  type.
- **S3 — Static-credential-where-workload-identity-exists signal
  (Layer 1/5, IMPLEMENTED in v2.10).** Using the existing name-only secret
  inventory, flag an agent relying on a long-lived API key in a
  repository that also configures SPIFFE identity. Review-lane signal,
  not a block; cite WIMSE/AIMS only against the draft text itself.
  *v2.10:* `IAC_STATIC_CREDENTIAL_WITH_WORKLOAD_IDENTITY` reads the
  credential names from the pod spec of a workload that is issued a
  SPIFFE ID (Secret-sourced env, `envFrom`, Secret volumes, literal
  env values with credential names), which ties the credential to the
  workload rather than only to the repository.
- **S4 — Identity in the manifest and attestation (P4, RESEARCH
  ITEM; field shipped in v2.12; workload links in v2.15).** Add the agent's SPIFFE / WIMSE identifier as an evidence
  field with provenance (`declared` | `repo-iac-observed`;
  `RUNTIME_UNVERIFIED` reserved for externally supplied issuance
  evidence). Feeds B3's re-attestation baseline.
  *v2.12:* `agents[].workload_identity` with `declared` and
  `repo-iac-observed` identifiers; the reserved class is spelled
  `runtime-unverified` in the data.
  *v2.16:* a Kubernetes workload links to an agent through the
  `ai.safeai.dev/agent` annotation (`declared`) or a container
  entrypoint naming the agent's file (`repo-iac-observed`), so its
  SPIFFE ID is attributed to that agent; workloads outside Kubernetes
  are not linked.
- **S5 — SPIFFE benchmark cases (P5, RESEARCH ITEM).** Fixtures for
  template resolution, ambiguous selectors, federation widening, and
  principal-based authorization; publish agent → identity attribution
  precision and unknown rate for SPIFFE cases (RQ2, RQ3).
  *v2.10:* five cases in `tests/benchmarks/authority-pending/identity/`,
  awaiting human review; the unknown rate is in the evidence metrics as
  `unknown_workload_identity_rate`.
- **S6 — Community engagement (no membership required).** SPIFFE
  Community Day 2026 (27 October 2026, London + online) has passed; join
  the SPIFFE Slack, and once S1 exists, present it in SIG-SPIRE or SIG-Community as
  pre-deployment detection of identity and federation drift for
  agents; offer evidence-boundary feedback to IETF WIMSE on the AIMS
  draft; request an integrations listing only after S1 ships.

**Not adopted:** runtime attestation, SVID issuance or validation,
Workload API clients, live SPIRE server queries, and any claim that a
configured identity was actually issued — these conflict with the
offline, static-evidence commitments and the runtime boundary.

---

## External developments review (2026-10-28)

Checked against recent research and open-source agent scanners.
Adopted only where static authority evidence is the right instrument;
nothing here reopens the REMOVE list or the runtime boundary.

**Context.** A 2026 study of 117,062 dependency changes found coding
agents selected known-vulnerable versions more often than humans
(2.46% vs 1.64%; [Singla et al.](https://arxiv.org/abs/2601.00205)).
Judging the package belongs to OpenPulse's plane. Whether an agent
*can* change dependencies at all is agent authority, which is SafeAI's.
Open-source scanners with overlapping scope now exist: [Agentic
Radar](https://github.com/splx-ai/agentic-radar), [Cisco MCP
Scanner](https://github.com/cisco-ai-defense/mcp-scanner), Snyk Agent
Scan (formerly Invariant MCP-Scan) and
[Aguara](https://github.com/garagon/aguara), all Apache-2.0. None
publishes authority attribution measured against human-reviewed truth,
which is where SafeAI should compete.

### Work items

- **E1 — Package-manager authority (Layer 1/3, P1, IMPLEMENTED in v2.9, Lane B).**
  Recognise agent authority to add, upgrade, remove or publish
  dependencies: shell allowlist entries for package managers
  (`npm install`, `pip install`, `cargo add`, `go get`, publish
  commands), registry credential names via the existing name-only
  secret inventory, and write access to manifests and lockfiles. Map
  widening onto capability access modes and the `credential`
  dimension, plus a new `dependency` dimension, the one addition
  (see *Authority dimensions* above).
  Benchmark cases come before any gating. SafeAI states *that* the
  agent can change dependencies, never *whether* a chosen package is
  safe. *v2.9:* `CAP_package_manager` from Claude Code `Bash(...)`
  grants, manifest targets on `Write`/`Edit` grants, registry
  credential names from the same settings file's `env` block, and the
  `dependency` dimension; review-only, and excluded from both diff
  gates. Six benchmark cases await human review in
  `tests/benchmarks/authority-pending/`. Follow-up in v2.9: literal
  `subprocess` / `os.system` commands in LangGraph, CrewAI and AutoGen
  source (detected), and MCP tool names (inferred); nine pending cases
  in all, review tracked in #375 (which replaced #296). Still open: parsers that do not model
  subprocess calls (LangChain), and repository-wide credential
  inventory linking.
- **E2 — Comparative measurement against open-source agent scanners
  (Layer 8, P5, RESEARCH ITEM).** Run the scanners above, at pinned
  versions, on the corpus cases they can parse. Score every tool on
  SafeAI's authority rubric (entity discovery, attribution, change
  detection, unknown preservation) rather than on each tool's own
  finding labels. LLM-backed analysers are disabled or reported
  separately because their output varies between runs. Publish as a
  technical report with the cases each tool misses, SafeAI included.
  No superiority claim before results.
- **E3 — External malicious-skill corpus (Layer 8, P5, RESEARCH
  ITEM).** Evaluate MCP and skill poisoning detection on
  [MalSkillBench](https://arxiv.org/abs/2606.07131) (3,944 malicious
  and 4,000 benign coding-agent skills, malicious behaviour verified in
  a sandbox) once its dataset location and licence are confirmed. Its
  runtime labels also measure the static boundary: behaviour that only
  shows at runtime is expected as `unknown`, and is counted separately
  from a miss.

**Not adopted:** runtime enforcement (AgentSpec, guardrail frameworks)
and kill switches, which stay outside the runtime boundary (HaltAI's
plane); dependency vulnerability or lifecycle intelligence
(OpenPulse's plane); LLM analysis in the scan path; dynamic MCP
probing.

## Credibility track (opened 2026-11-07)

> **Why this track exists.** Since v2.9 SafeAI has added more signals
> than it has measured. At v2.16.0 every signal added since v2.9 is
> review-only (Lane B), 44 benchmark cases carry AI-drafted truth that
> no human has reviewed, the change and escalation measurements rest on
> 5 and 4 cases, end-to-end attribution is 0.4851, and the corpus is
> SafeAI's own fixtures (21 independent, 37 migrated). The product
> claims (*Govern*, *fills the gap other tools leave*) need evidence
> from code nobody wrote for SafeAI. This track produces that evidence.
> It ranks ahead of new signals: a new signal adds one more thing that
> has not been measured.

**Rules for every item.** Pre-register the targets, sample and metrics
before the first run (`docs/research/CREDIBILITY_TRACK.md`); report
point estimates with 95% Wilson intervals, and *insufficient* below the
stated minimum sample, never 0 or 1; publish misses and negative
results with the same prominence as hits; humans label, SafeAI never
labels its own output; the study tooling lives in `scripts/`, outside
the scanner, so the scan path stays offline. A Lane-A proposal still
goes through ADR-0008; this track supplies its numbers and does not
lower its bar.

| # | Item | What it measures | Gap it closes | Status |
|---|---|---|---|---|
| C-1 | **External review of the pending corpus.** Two reviewers label each of the 44 pending cases independently, with agreement (Cohen's kappa) published; adjudicated cases are promoted to the authority corpus. | Whether SafeAI's candidate truth is right | AI-drafted, unreviewed truth | **IMPLEMENTED (tooling, v2.17.0):** `scripts/label_kit.py review-packets` / `agreement`; review not started; call for reviewers open (#375) |
| C-2 | **Real-world change study.** Replay the first-parent history of pre-registered open-source agent applications and MCP servers through `--baseline`; humans label every reported change (is it real? is it material?) and a stratified sample of silent commits (was a change missed?). | ChangeGuard precision and recall per change type on real commits | Change / escalation measured on 5 and 4 fixtures; Lane-B signals cannot graduate | **IMPLEMENTED (tooling, v2.17 dev):** `scripts/history_study.py`, `scripts/label_kit.py packets` / `score`, `scripts/target_check.py`; 9 targets proposed, 6 eligible by the recorded check (`research/credibility/target_check.json`); **the owner confirmed those 6 on 2026-11-14** (1,599 commits, ranges pinned before any run); `awslabs-mcp` excluded on 2026-12-06 for scan time, before its output was seen (5 targets, 1,299 commits); **history run finished 2026-12-07** with scanner `c9589ee`: 8 reported change units, counts per type published before labelling (fewer than 10 of any type, so every per-type precision will read *insufficient*); 137 blind items in 136 packets; labelling not started (two labellers needed; call open, #376) |
| C-3 | **Incident replay.** For publicly disclosed agent, MCP and skill security advisories, scan the vulnerable revision (and the commit that introduced the flaw, where known) and record whether SafeAI would have flagged it before the fix. Flaws visible only at run time are counted as expected `unknown`, apart from misses. | Recall on real incidents | No real-world recall | **IMPLEMENTED (tooling, v2.17.0):** `scripts/incident_search.py`, `scripts/incident_replay.py`; `scripts/incident_verify.py` (seeded order, blind two-person verification); search of 2026-11-07: 183 candidate incidents from 726 advisory matches, none verified yet; evidence-only dossiers for the first 20 in the seeded order prepared 2026-12-08 for verifiers (`research/preparation/`, #390); call for verifiers open (#377) |
| C-4 | **Comparative measurement** (= E2 / R-1), with the cases every tool misses, SafeAI's included. | Position against Agentic Radar, Cisco MCP Scanner, Snyk Agent Scan, Aguara | "Fills the gap" claim | **PROTOCOL APPROVED (2026-12-07):** tools pinned in `research/credibility/c4_tools.yml` (`confirmed`), Part A on the 58 reviewed corpus cases, Part B on the 1,299 C-2 commits; Snyk Agent Scan and Cisco MCP Scanner not run, with reasons; nothing run yet |
| C-5 | **Authority surface census.** A descriptive measurement of pre-registered public MCP servers and agent configurations: share with shell / write / execute authority, without a declared approval control, with static credentials, and the unknown rate. Aggregates only; no per-project ranking. | What agent authority looks like in practice | Positioning claims without data | **IMPLEMENTED (tooling, v2.17.0):** `scripts/census.py`; protocol fixed 2026-11-08; frame (official MCP registry) and a seeded sample of 200 eligible repositories committed before any scan; run of 2026-11-09: 199 of 200 scanned, 1 failed (a parser crash, since fixed); its per-repository results were lost uncommitted, and the rerun of 2026-12-06 at the same commit and sample scanned 198 of 200 (the same crash, and one repository deleted since); shares held back until the blind human check (two checkers needed; call open, #378) is adjudicated. Known defect at the pinned commit: `MCP_HARDCODED_SECRET` could not fire (#391), so the `static_credential` share is a lower bound (recorded in `docs/research/CREDIBILITY_TRACK.md`, C-5) |
| C-6 | **Coordinated disclosure as a by-product.** A finding from C-2, C-3 or C-5 that a human has confirmed as exploitable is reported privately under `community-scans/disclosure-policy.md`, published only after a fix. The published number is the **maintainer acceptance rate** (accepted / filed), not a finding count. Replaces the "scan and share" issues (#129–#141). | External precision | Credibility of findings | PLANNED; no automated filing, ever |
| C-7 | **Open-source design partners.** Run the SafeAI action in the CI of 3–5 agent projects for a month; record which review requests maintainers found useful. | Usefulness of review-only output | Whether Lane B helps anyone | PLANNED; call for design partners open (#379) |
| C-8 | **Claims ledger.** Every claim in the README and the website linked to the measurement that backs it, or reworded until one exists. | Honesty of the public claims | Claims ahead of evidence | **STARTED (2026-11-08):** `research/credibility/claims.yml` (30 claims at 2026-11-15, 63 at 2026-12-22 after G-5) and `scripts/claims_check.py` in CI (`--web` re-checks the website); README numbers corrected; website revised by the owner, leaving no overclaim or stale fact; on 2026-12-19 the two README claims the ledger asked to soften were reworded ("is built for this gap"; prompt checks described as pattern checks), with the earlier wording kept under `replaced` |

**Publications from this track** (opened 2026-11-30):
`docs/research/PUBLICATIONS.md`. Pieces that rest on committed evidence
(the claims ledger, fail-closed gates, the pre-registration and its
protocol-change log, the C-3 screening funnel) can be published now;
C-2, C-3 recall and C-5 are published only after labelling, as their
protocols require. Every published number joins the claims ledger.

Guarantee checks that need no labeller (G-1 to G-6, opened 2026-11-14:
gate inputs fail closed, incomplete analysis, release verification,
benchmark reproduction, a wider claims ledger, owner decisions) are in
`docs/research/CREDIBILITY_TRACK.md`. G-1 to G-3, G-5 and G-6 are done; G-4 is PLANNED.

Process items that also bear on credibility stay where they are: P-1
(DCO as a required check), P-2 (OpenSSF Best Practices), P-3 (required
review on `main`) in `docs/releases/IMPLEMENTATION_PLAN_V2_8_TO_V2_13.md`.

---

## Priority sequence

- **P0 — Research Evidence Foundation:** schema hardening, provenance
  completeness, deterministic manifests, assurance boundary honesty,
  unknown handling, evidence verification (mostly shipped; manifest
  unknown-rate surfacing shipped v2.7; provenance audit over the
  authority corpus, control mappings in JSON/SARIF, Blueprint mapping
  (B1) and a single authority-dimension list shipped v2.8).
- **P1 — ChangeGuard:** material-change precision measurement,
  delegation-change types, review-lane UX, portable exceptions,
  explainable decisions (core shipped; measure + deepen; delegation
  and SoD change types, B2; SPIFFE identity change types, S2;
  package-manager authority, E1).
- **P2 — Authority Depth:** MCP depth, delegated authority model,
  tool→implementation mapping precision, destination/resource
  modelling, dataflow precision (scaffolding shipped).
- **P3 — Declared vs Repository/IaC Authority:** CFN/Helm/serverless,
  mismatch precision/recall publication, Lane-A graduation case
  (v2.6); static SPIFFE identity collector and static-credential
  signal, S1/S3. *v2.16:* CFN / Serverless / Helm collectors (Lane B).
- **P4 — Agent Authority Attestation:** canonical representation,
  evidence chain object, external consumer contract; re-attestation
  baseline shape, B3; SPIFFE / WIMSE identity field, S4 (research).
  *v2.16:* predicate v0.2 with governance metadata; workload-to-agent
  identity links.
- **P5 — Research Benchmark:** fixture corpus, expected-truth
  annotations, evaluation harness, reproducibility; Blueprint
  scenario fixtures + coverage report, B5; SPIFFE identity cases,
  S5 (research); comparative scanner measurement and external
  malicious-skill corpus, E2/E3 (research).
- **P6 — Accountability:** review decisions, approvals, exceptions,
  expiry, escalation records. *v2.12:* approval metadata on exceptions
  and suppressions, `--require-approval`. *v2.16:* baseline approval
  (`safeai manifest approve`).
- **P7 — Cross-Plane Assurance Research:** integration contract,
  dependency-context export, combined policy experiment; file-only
  OCSF / SSF-CAEP exports and open reference integration, B4/B6
  (research). *v2.13:* both exports and the reference integration.
- **C — Credibility (opened 2026-11-07, ahead of new signals):**
  external review of the pending corpus, real-world change study,
  incident replay, comparative measurement, census, coordinated
  disclosure, design partners, claims ledger (C-1 to C-8 above).
- **P8 — Enterprise Evidence Plane:** only after the evidence model
  is validated — aggregation, retention, SSO/RBAC, routing,
  integrations (EE0–EE4 sequencing unchanged).
  *Amended 2026-12-06:* EE1 (organisation inventory, cross-repository
  baselines, drift) may run as a design-partner beta alongside C,
  because design-partner use is itself part of the validation (C-7).
  It aggregates Community scan output only; no detection is gated by
  edition. EE3 (live IAM/RBAC reconciliation) waits for a design
  partner that needs it. EE2 and EE4 sequencing is unchanged.
- **D — 2027 delivery and attribution (added 2026-12-06):** one-click
  PR delivery, `insufficient-evidence` outcome, agent-to-dependency
  attribution interface, Agent Change Manifest, declared action level
  (D-1 to D-5 in *2027 direction*; D-5 added 2026-12-20).

---

## What was removed, deferred, merged, or downgraded

- **REMOVE (kept listed so they stay removed):** `safeai trend`
  sparklines; generic compliance dashboard; AI-BOM generator as CE
  core (aggregation lives in EE1); exploitability AI triage;
  interactive MCP consent; per-finding risk scores and
  `--fail-on-risk-over`; runtime enforcement/monitoring in core.
- **DEFER:** CE-V validation packs (after measurement exists);
  curated signed packs (process); component manifests;
  CloudFormation/Helm/serverless (since implemented in v2.16, Lane B;
  kept here as history). *Added 2026-12-06:* further collectors and
  exports, EE3 live reconciliation and B5 fixtures until a design
  partner asks (see *2027 direction*).
- **MERGE:** regulatory profile packs into Layer 4 evidence-mapping
  work (secondary context, not a track); System Card / Evidence Pack
  into the Evidence Contract outcome.
- **DOWNGRADE (not a track):** framework count; dashboard/UI;
  enterprise integrations before validation; regulatory breadth;
  runtime integration; generic compliance functionality.

---

## Roadmap language rules

Prefer: evidence · authority · provenance · applicability ·
uncertainty · benchmark · reproducibility · hypothesis ·
measurement · attestation · accountability.

Avoid excessive use of: compliance · score · dashboard ·
certification · AI safety score · autonomous governance. Scores and
the scorecard remain secondary informational features, never the
research foundation.

---

## Standing commitments (unchanged)

- Offline, source-private, deterministic; no LLM calls in the scan
  path; single explicit network path (`--pr-comment-post`).
- Static truth only; unknown is an evidence state; no certification
  claims; no detection gating by edition.
- Semver + additive-only manifest evolution; branch protection,
  linear history, required checks, DCO sign-off.
- Release pipeline: checklist → build → attest → sign (Cosign,
  verify stage) → publish → GitHub Release; floater-tag discipline.

---

## Shipped release log (condensed; see CHANGELOG.md for detail)

- **v2.26.0** — Same-file helper functions followed from a tool; tools defined
  inside functions and methods; built-in tools of LangChain, CrewAI, the OpenAI
  Agents SDK and the Anthropic and OpenAI APIs; local and sandboxed code
  executors of Google ADK and AutoGen; `anthropic_sdk`, `agents_md` and
  `gemini_cli` adapters; Cursor and Copilot rule folders; six AWS services,
  Google Cloud Storage, Azure Blob Storage, Supabase, BigQuery and Redis per
  tool; `CAP_sharepoint` and `CAP_onedrive`; HTTP modes of `request()`.
- **v2.25.0** — Python cells of Jupyter notebooks; `claude_agent_sdk` adapter
  with subagents; payments, email, messaging and S3 access per tool; database
  connections and HTTP clients opened at the top of a file; imports below the
  top level; LangGraph and Haystack agents by name; `safeai scan --markdown`;
  SARIF `codeFlows`.
- **v2.24.0** — One registry entry per named agent, with its own tools and a
  new ID; `possible_agents`; manifest contract 1.4.1; `CAP_payments` and
  `CAP_messaging`; database, SSH and unsafe-load access per tool; more
  database clients; Microsoft's `agent_framework` package and all LlamaIndex
  agent classes recognised; SafeAI's own JSON reports skipped.
- **v2.23.0** — `safeai scan --csv`; `declared_name` for agents in the JSON
  report; `CAP_s3` only with S3 evidence; `TOOL_SHELL_ACCESS` from calls; no findings from Dify and Azure AI
  Foundry descriptions; OpenClaw access per tool; one OpenAI agent is not
  multi-agent; no guessed tool owners in the registry; the benchmark scores
  agents by the name in the code.
- **v2.22.0** — Well-known API key formats found by shape; tool checks for
  tool classes, `Tool(func=...)` and Semantic Kernel methods; a Strands
  Agents adapter (24 in total); `CAP_email`; fewer false findings for file
  access, undeclared tools and MCP tool names.
- **v2.21.0** — Secrets masked in every report, also in call arguments and
  configuration; adapters for Python MCP servers, Pydantic AI and smolagents
  (23 in total); tool checks for `@mcp.tool` and `@agent.tool`; severities
  in SARIF; an error for a missing suppressions or exceptions file; a
  review-only list of JavaScript and TypeScript tools; `CAP_other` for
  capabilities without a rule of their own.
- **v2.20.0** — False findings removed from `PROMPT_INJECTION` (now with
  three severities), tool detection, MCP file detection, `CAP_shell` and
  `CAP_code_exec`; repeated findings grouped in the terminal and HTML
  reports; incomplete analysis when most source is in languages SafeAI
  cannot read; a warning when no tool is recognised; MCP authentication
  checked per server; JSON reports usable as baselines. No new signal.
- **v2.19.0** — `insufficient-evidence` policy outcome (D-2, manifest
  contract 1.4.0); authority in helper functions reported as
  unattributed; `MCP_HARDCODED_SECRET` works and MCP secrets are masked
  in the JSON report; the scorecard names failed and refused gates;
  GitHub workflows no longer make a scan incomplete. No new signal.
- **v2.18.0** — Agent-to-dependency attribution interface with
  OpenPulse (D-3, experimental v0.1): `safeai manifest agent-routes`
  and the Action's `agent-routes` input; reports stay valid JSON and are
  written atomically; scans 1.9 to 2.5 times faster. No new signal.
- **v2.17.0** — Credibility track, first release: fail-closed gates
  (#333, G-1), analysis completeness (G-2), verifiable release
  provenance (G-3), tool-body attribution across the Python frameworks
  with 13 owner-reviewed benchmark truth revisions (58/58, new
  digests), and study tooling and protocols for C-1 to C-8. No new
  signal; no study result published.
- **v2.16.0** — Plans v2.14 to v2.16 in one release (no v2.14.0 or
  v2.15.0): delegation and identity changes in the OCSF export,
  LangGraph and AutoGen delegation, Kubernetes and organisation
  Separation-of-Duties pairs, workload-to-agent identity links,
  governance metadata in the attestation (predicate v0.2), baseline
  approval, capability-level delegation, CloudFormation / Serverless /
  Helm collectors; manifest contract 1.3.0.
- **v2.13.0** — Interoperability exports, file only: OCSF 1.9.0
  events for findings and authority changes, unsigned SSF SET payloads
  for MATERIAL / HIGH_RISK changes with SafeAI's experimental event
  type (B4), `safeai manifest export`, and an Apache-2.0 reference
  consumer (B6); repository-relative evidence paths in the manifest.
- **v2.12.0** — Attestation and accountability: experimental unsigned
  in-toto Agent Authority Attestation checked by `manifest verify
  --attestation` (B3), agent SPIFFE / WIMSE identity field with
  provenance (S4), approval metadata on exceptions and suppressions
  with `--require-approval` (P6); manifest contract 1.1.0; leading-dot
  path fix. No v2.11.0 (its items shipped in v2.10.0).
- **v2.10.0** — Workload identity, delegation and Separation of Duties:
  static SPIFFE collector with Istio callers (S1), static-credential
  signal (S3), identity change types (S2), delegation graph and change
  types (B2), `SOD_CONFLICTING_AUTHORITY` (B2); all Lane B; precision
  pending human review (#300).
- **v2.9.0** — Package-manager authority (E1): `CAP_package_manager`
  from Claude Code grants, Python source literals and MCP tool names;
  `dependency` dimension; first `credential` evidence; Lane B, outside
  both diff gates; precision pending human review (#296).
- **v2.8.0** — Control mappings in JSON/SARIF, Blueprint reference
  architecture mapping (B1), provenance audit over the authority corpus,
  one authority-dimension list in code and roadmap, UTF-8 I/O fix.
- **v2.7.0** — Evidence metrics on every scan (manifest + JSON +
  brief), `CAP_subprocess_shell` multi-line false negative fixed, full
  authority corpus gated in CI, Blueprint / SPIFFE roadmap alignment.
- **v2.6.0** — Hardened authority evidence validation benchmark
  (58 cases, canonical v2 truth), decision-support HTML reporting.
- **v2.5.0** — IaC Authority Evidence Lane B (graph, verdicts,
  benchmark corpus), security_brief reporting, scope-escape review,
  Teams detector.
- **v2.4.x** — Authority lanes, change classification,
  provenance/gateability, exceptions, manifest evidence, release
  sign+verify, UNKNOWN governance, output sanitization.
- **v2.3.0** — Plugin SDK, community packs, lockfile integrity.
- **v2.2.x** — Manifest Contract v1, integrity, remediation catalog,
  benchmark corpus, edition boundary.
- **v2.1.x** — Quality gates, PR auto-post, MCP poisoning depth,
  binaries, VS Code MVP.
- **v2.0.0** — Governance depth, failure-class matrix, MCP
  hardening, config-file coverage.
- **v1.5–v1.9** — Capability surface, components, lifecycle,
  suppressions, policy profiles, governance signals, dataflow,
  dependency correlation, telemetry Phase 1 (docs; client
  endpoint unprovisioned — Phase 2 blocked).
