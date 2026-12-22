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
    The change is additive: existing outcomes keep their meaning, and
    older manifests (1.0.0–1.3.0, schema_version `1.0`–`1.2`) remain
    valid.
  - Record `insufficient-evidence` in `summary.policy_decision` with two
    optional additive fields: `reason_code` (a stable machine-readable
    string such as `baseline-diff-unavailable` or `incomplete-analysis`)
    and `message` (a one-line explanation for people). The detailed text
    is also recorded in `reasons`.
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
- Consequences: manifest contract moves additively to **`1.4.0`**
  (`schemas/safeai-manifest/v1.4.0.json`). No existing gate becomes more
  permissive, and no existing condition stops failing closed. Consumers
  that do not know `insufficient-evidence` still see exit code `2` in CI.
