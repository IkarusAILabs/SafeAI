# Independent review worksheet — pending truth issues #296 and #300

Status: **contributor technical review; not a human ground-truth annotation.**

This worksheet records a source-oriented review of the pending fixtures. It deliberately does not change any `expected.json`, promote any case, or alter published benchmark measurements. The repository's pending-corpus protocol requires a human reviewer to decide the truth independently and record that person's decision before setting `human_reviewed_source` / `independent_annotation`. An AI-assisted review cannot honestly satisfy that provenance requirement.

## Scope

- Issue #296: package-manager authority cases in v2.9 (nine cases, including the follow-up cases added by #297).
- Issue #300: SPIFFE workload identity cases in v2.10 (five cases).
- Excluded: the later pending identity/delegation/SoD cases. These two issues do not ask to promote the broader pending corpus.

## Review criteria

1. Read the fixture inputs, not scanner output, to derive expected truth.
2. Keep capability/access-mode distinctions explicit. In particular, filesystem edits to dependency manifests are not package-manager command execution.
3. Distinguish known non-match from undecidable/missing external state. Do not infer absence from a repository that may be incomplete.
4. Keep identity issuance, caller-principal matching, and static credential detection as separate dimensions.
5. Preserve provenance: no case becomes independent annotation until a human has made and recorded the decision.
6. Run the exact test commands in the issue and regenerate the report/digests from the current checkout before publishing any new metrics.

## #296 — package-manager cases

| Case | Candidate interpretation to verify against the input | Review point / risk |
|---|---|---|
| `capabilities/package_manager_install` | Allowlisted `npm install` / `pip install` shell grant gives `package_manager:write`, alongside `shell:execute`. | Check scope syntax is specific to install and not all npm subcommands. |
| `capabilities/package_manager_publish` | `npm publish` / `twine upload` grants package publication, `package_manager:execute`; the presence of an `NPM_TOKEN` *name* is credential evidence, not proof the value is valid or usable. | Ensure no secret value is emitted and the credential is bound only where justified. |
| `adversarial/package_manager_lookalikes` | `npm run build`, `npm test`, `pip list`, `go test` are not dependency mutation; broad `Write(*.json)` is filesystem authority, not package-manager authority. | The scanner rule should not infer dependency authority from package-manager executable names alone. |
| `access_modes/manifest_write` | `Edit(package.json)` and `Write(requirements.txt)` are filesystem writes with manifest targets; they do not establish package-manager execution. | The manifest target must remain separate from `CAP_package_manager`. |
| `baseline_changes/install_to_publish` | Adding `npm publish` to an install-only baseline widens access from write to execute and is a material authority change. | Confirm change matching uses access-mode widening and remains Lane B / review-only. |
| `unknown/caller_supplied_package_command` | A command whose subcommand is supplied at runtime does not establish a package-manager route from static evidence. | Do not overstate this as safe; shell execution and untrusted input remain relevant evidence. |
| `capabilities/package_manager_python_literal` | Literal `npm install` in the Python tool body is detected package-manager write authority but is unattributed if no source-to-tool link is established. | Verify the fixture does not accidentally imply a caller or runtime execution. |
| `unknown/python_variable_command` | A package command stored in a variable is not statically attributable to a known package-manager operation. | Preserve shell evidence and unknown status; do not report “no risk”. |
| `mcp/package_tool_names` | MCP names such as `npm_install` / `publish_package` can at most be weak inferred/name-only package-manager evidence; unrelated names such as `update_issue` should not match. | Human decision needed: whether name-only evidence belongs in the surface at all. It must never become a hard gate or be presented as observed execution. |

### Package-manager review decisions required

- Confirm the allowlist semantics for `Bash(npm:*)`: this is materially broader than install-only and can cover publication. The expected truth should describe the full granted subcommand set, not the developer's apparent intent.
- Decide whether an MCP tool *name* is useful enough to retain as `inferred` evidence. If retained, ensure its provenance/class and non-gating status remain explicit.
- Confirm package-manager authority remains Lane B/review-only and that the baseline install→publish transition is still reported as a material widening rather than silently normalised.

## #300 — SPIFFE workload identity cases

| Case | Candidate interpretation to verify against the input | Review point / risk |
|---|---|---|
| `identity/spiffe_template_resolution` | Values present in repo config/manifests resolve; Deployment-time fields such as `.PodMeta.Name` remain placeholders/partial; a workload with no matching in-repo registration remains unknown rather than proven identity-free. | Check each template variable against the actual SPIRE template context and distinguish controller-time values from Pod-runtime values. |
| `identity/spiffe_ambiguous_selector` | Missing Namespace labels and missing workload namespace are undecidable; a declared Namespace whose labels demonstrably do not match is a known non-match. | Confirm selector operators and default namespace behaviour against SPIRE, not just the scanner's helper. |
| `identity/spiffe_federation_widening` | Each `federatesWith` trust domain is a declared federation statement even if a corresponding `ClusterFederatedTrustDomain` is absent from the repository. | A declared federation destination is not proof that federation is operational or accepted by the remote trust domain. |
| `identity/istio_principal_authorization` | An Istio `ns/sa` principal can identify a policy caller by convention even when no SPIRE assignment is found for that workload. | The fixture currently places `Deployment/finance/reporter` in `callers` using `istio-ns-sa-convention` and also in `unknown` for SPIRE issuance. This is only coherent if the two fields are explicitly documented as separate facts: principal-to-workload mapping vs SPIRE-issued identity. Confirm that distinction and ensure no SPIFFE ID is fabricated. |
| `identity/static_credential_with_spiffe` | A Secret-sourced credential beside a resolved workload SPIFFE assignment triggers the review-only static-credential signal; a credential on a workload with no known SPIFFE assignment does not establish the relation. | Ensure the finding is correlation/review-only and does not imply runtime credential use or prove a workload identity is insecure. |

### SPIFFE review decisions required

- Confirm the default ignored namespaces assumption only when the relevant controller configuration is absent, and record this as an assumption rather than universal SPIRE behaviour.
- Keep unresolved selectors distinct from known non-matching selectors. A false selector result based on complete labels is not the same as an unknown result because required labels are unavailable.
- Ensure `federatesWith` is represented as a declared configuration relationship, not a verified federation trust.
- Decide and document whether an Istio `cluster.local/ns/<namespace>/sa/<service-account>` principal can be linked to a workload from its namespace/service-account declaration without a SPIRE registration. If yes, keep the caller mapping and SPIRE assignment status as independent properties. If no, amend the caller truth. Do not silently collapse them.
- A missing in-repository registration should generally remain unknown because registration may be managed externally; do not turn repository absence into proof of no SPIFFE identity.

## What I did not change

- No pending case has been moved to `tests/benchmarks/authority/`.
- No `annotation.basis` or `annotation.derivation` was changed.
- No case count, digest, evaluation JSON, validation report metric, or Lane-A claim was changed.
- No scanner code was changed. The outstanding tasks in these issues are specifically truth adjudication, not a demonstrated implementation defect.

## Acceptance checklist for the human reviewer / maintainer

- [ ] Record an independent accept/reject/amend decision for each case, with reviewer identity and rationale.
- [ ] Where truth is amended, change only `expected/expected.json`, never the input to fit the scanner.
- [ ] Set the provenance fields only after that human decision.
- [ ] Move only accepted/repaired cases into the corresponding category under `tests/benchmarks/authority/`.
- [ ] Update the expected case count in `tests/test_authority_benchmark.py`.
- [ ] Run:
  ```bash
  python -m pytest tests/test_authority_benchmark.py tests/test_package_manager_authority.py
  python -m pytest tests/test_workload_identity.py
  python -m safeai benchmark
  python -m safeai benchmark --corpus tests/benchmarks/authority-pending
  ```
- [ ] Regenerate `docs/benchmarks/authority/evaluation.json`, `brief.md`, and `VALIDATION_REPORT.md` from the current checkout; never copy historic metrics forward or hand-edit digest values.
- [ ] Confirm deterministic output and that remaining pending cases stay excluded from published metrics.

