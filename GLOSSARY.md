# SafeAI Glossary

Short, plain definitions of terms used in SafeAI's reports and documentation.
SafeAI is a static analyzer: these terms describe evidence found in source and
configuration, not what an agent does at runtime. See
[Limitations](docs/reference/LIMITATIONS.md).

## Access mode

How much a capability lets a tool do, on the ascending scale
`none` < `read` < `write` < `mutate` < `execute`. When SafeAI cannot find a
definite signal it infers a conservative mode (defaulting to `read`) and marks
it `access_mode_inferred: true`.
More: [KYA manifest, tool surface](docs/reference/KYA_MANIFEST.md#tool-surface-added-in-schema-11).

## Assurance boundary

A statement in every manifest of what a scan verified statically and what it
cannot verify, such as IAM permissions or runtime identity.
More: [Limitations](docs/reference/LIMITATIONS.md#the-assurance-boundary).

## Authority

What an agent can potentially do with its tools: which capabilities it can
reach, with what access mode, and on which resources or destinations. It is not
observed runtime permission.
More: [Roadmap, Agent Authority Model](ROADMAP.md#agent-authority-model-core-research-contribution).

## Baseline

The output of an earlier scan that a new scan is compared with, usually a
manifest from the main branch. It shows what is new, resolved or changed.
More: [User Guide, Baseline Workflow](docs/guides/USER_GUIDE.md#baseline-workflow).

## Capability

A kind of thing an agent or tool can do that SafeAI detects, such as shell
execution, filesystem access or email.
More: [Capability Reference](docs/reference/CAPABILITIES.md).

## Escalation

A tool gaining more authority than it had in the baseline, such as a new shell
capability, access widening from `read` to `write`, or a removed approval gate.
Some rules also flag risky combinations within the current scan. The diff needs
a baseline.
More: [User Guide, Capability Escalation](docs/guides/USER_GUIDE.md#pr-comments--capability-escalation).

## Finding

One item SafeAI reports, with a rule ID, severity, confidence and, where
available, a location in the scanned files.
More: [KYA manifest, finding records](docs/reference/KYA_MANIFEST.md#finding-records).

## Gateability

Whether a finding's evidence is strong enough to be used by an automatic gate.

- `deterministic`: may be used by a [Lane A](#lane-a-and-lane-b) gate.
- `review-only`: a question for a person. It applies to inferred, unknown and
  repository-IaC evidence, and to rules that are still in Lane B.

More: [Roadmap, Layer 2](ROADMAP.md#layer-2--authority-representation) and
[`safeai/kya/enrich.py`](safeai/kya/enrich.py).

## KYA manifest

"Know Your Agent" manifest (`safeai-manifest.json`): SafeAI's main portable
record of a scan, listing agents, tools, capabilities, findings, the policy
decision and limitations. It contains no raw source code.
More: [KYA Manifest](docs/reference/KYA_MANIFEST.md).

## Lane A and Lane B

The two paths for a policy result. **Lane A** is a machine verdict that can act
as a gate. **Lane B** is a question for human review: `review-required` belongs
to it. A Lane B result does not by itself fail the command-line scan, so your
merge workflow must enforce any required approval.
More: [Understanding SafeAI's decisions](docs/guides/UNDERSTANDING_DECISIONS.md#review-required)
and [ADR 0008](docs/adr/0008-lane-a-graduation.md).

## Policy outcome

The result of checking the evidence against policy rules: `pass`, `warn`,
`review-required`, `block`, `accepted-exception` or `insufficient-evidence`.
`accepted-exception` is reserved and not currently produced. A `pass` is not a
claim that the project is safe or compliant.
More: [Understanding SafeAI's decisions](docs/guides/UNDERSTANDING_DECISIONS.md).

## Provenance

Where a piece of evidence came from and how it was established. The class of a
finding (`provenance_class`) is one of:

- `declared`: read from structured configuration or a definition, such as an
  MCP server block or a tool definition.
- `detected`: found by structured analysis that is not a declaration or a
  heuristic.
- `inferred`: found by a heuristic, such as a regex fallback.
- `unknown`: there is not enough evidence to say. Unknown does not mean safe.
- `repo-iac-observed`: seen in infrastructure-as-code (IaC) files in the
  repository. This does not show what is deployed.

More: [Roadmap, Agent Authority Model](ROADMAP.md#agent-authority-model-core-research-contribution)
and [`safeai/kya/contract.py`](safeai/kya/contract.py).

## Suppression

A recorded decision, with a reason and an owner, to stop a finding from
affecting gates. Suppressed findings stay visible.
More: [User Guide, Suppressions](docs/guides/USER_GUIDE.md#suppressions--exceptions).

## Tool surface

The manifest's list (`tool_surface`) of the tools a scan identified, each with
its capabilities and access modes.
More: [KYA manifest, tool surface](docs/reference/KYA_MANIFEST.md#tool-surface-added-in-schema-11).

## Unattributed authority

Authority SafeAI detected but could not tie to a named tool, for example from a
shell call in a helper function.
More: [Limitations, coverage caveats](docs/reference/LIMITATIONS.md#coverage-caveats).
