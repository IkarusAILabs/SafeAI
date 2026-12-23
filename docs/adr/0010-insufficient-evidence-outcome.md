# ADR-0010 — `insufficient-evidence` policy outcome for fail-closed gates

- Status: accepted
- Date: 2026-12-22
- Context: SafeAI's policy outcomes were `pass | warn | review-required |
  block | accepted-exception` (`safeai/kya/contract.py: POLICY_OUTCOMES`).
  When a fail-closed gate could not establish a required input — such as a
  diff-blind baseline under G-1 (#333) or an incomplete scan under
  `--strict-analysis` (G-2) — the CLI exited with code `2`, but the
  manifest and reports still carried whatever ordinary policy outcome had
  been evaluated earlier (often `warn` or `pass`). Downstream consumers
  reading the manifest, JSON, SARIF, or PR comment could not tell that a
  gate refused for lack of evidence.
- Decision:
  - Add **`insufficient-evidence`** to `POLICY_OUTCOMES` and to the
    manifest contract schema (`schemas/safeai-manifest/v1.4.0.json`).
    Older manifests (1.0.0–1.3.0, schema_version `1.0`–`1.2`) remain
    valid against the new reader, and existing outcomes keep their
    meaning. However, adding a value to `summary.policy_decision.outcome`
    changes an existing value domain: older readers reject manifests that
    emit `insufficient-evidence` (for example, SafeAI 2.18's
    `safeai manifest validate` fails with `"must be one of pass, warn,
    review-required, block, accepted-exception"`). Per
    `docs/manifest/COMPATIBILITY.md`, changed value domains are
    classified as a major-version change. The project owner
    confirmed `1.4.0` on 2026-12-23 as a deliberate exception: only a
    refused scan emits the new value, whereas `2.0.0` would make every
    1.x reader reject every manifest.
  - Record `insufficient-evidence` in `summary.policy_decision` with
    optional fields: `reason_code` (the primary machine-readable reason,
    such as `baseline-diff-unavailable` or `incomplete-analysis`),
    `reason_codes` (all failing gate reason codes when more than one
    gate fails simultaneously, preserving every missing input without
    overwriting earlier ones), and `message` (a one-line explanation for
    people). Detailed text is also recorded in `reasons`.
  - **Precedence over `block` and `action` field:** when a requested
    fail-closed gate cannot evaluate its required input,
    `insufficient-evidence` takes precedence over any earlier policy
    outcome — including `block` — and the CLI exits `2` rather than `1`.
    Any prior policy `matches` and `reasons` are preserved so an
    already-detected violation (such as a `deny` rule) remains auditable.
    The policy-DSL `action` field (`allow | warn | require_review |
    deny`) and its `lane` are omitted from `report["policy_decision"]`
    when the outcome is `insufficient-evidence`, because they describe
    the replaced outcome. Each entry in `matches` keeps its own.
  - **Multiple failing gates:** when both a diff-blind baseline gate and
    `--strict-analysis` fail in the same scan, `reason_code` keeps the
    first failing gate (`baseline-diff-unavailable`, matching exit-code
    precedence), `reason_codes` records both
    (`["baseline-diff-unavailable", "incomplete-analysis"]`), and
    `reasons` preserves the details from both gates.
  - Keep exit code **`2`** (non-zero, distinct from `1` for findings at
    or above threshold). `insufficient-evidence` can never pass silently.
  - Surface the outcome across terminal, JSON, SARIF
    (`runs[0].properties.policyDecision`), and PR-comment reports.
  - Usage errors before a scan can produce a decision (for example
    `--unknown-authority block` without `--baseline`) continue to exit
    `2` via argparse without changing which conditions fail closed.
- Alternatives:
  - Map missing-evidence refusals to `block` (rejected: conflates a
    proven policy violation with an uncheckable gate input).
  - Keep exit code `2` only, without a policy outcome (rejected: loses
    the decision in stored manifests, SARIF, JSON, and PR comments).
  - Introduce a new exit code (rejected: `2` already means "requested
    control cannot be satisfied" across SafeAI's CLI).
- Consequences: manifest contract moves to **`1.4.0`**
  (`schemas/safeai-manifest/v1.4.0.json`). Older readers (such as SafeAI 2.18) reject
  manifests carrying `insufficient-evidence`, though they still see exit
  code `2` in CI. Older manifests (1.0.0–1.3.0) continue to validate
  against the new reader. No existing gate becomes more permissive, and
  no existing condition stops failing closed.
