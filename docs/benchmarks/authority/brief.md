# Authority Evidence Validation — benchmark report

## Executive summary

v2.6 Authority Evidence Validation.
Overall status: RESEARCH / NOT LANE-A READY — vetoed by 19 observed unknown/unresolved items
Lane-A status: RESEARCH / NOT LANE-A READY — vetoed by 19 observed unknown/unresolved items
Major strengths: rule-level detection P/R/F1 1.0; resolvable attribution exact wherever the model reaches; determinism 0.0; evidence completeness 1.0.
Major limitations: end-to-end exercised authority attribution coverage 0.6264 (109/174); 1 surface-blind material changes; 19 observed unknown/unresolved items veto graduation.

This report measures SafeAI on a fixed offline corpus (64 cases: 64 passed, 0 mismatched); it is not a claim about arbitrary customer scans, and benchmark numbers never belong in customer reports. 'Rule-level detection' counts fired rules only. 'Observed false-escalation rate on benchmark corpus' is exactly that — corpus-observed, not universal. Accuracy (resolvable P/R) and coverage (share of applicable expectations resolved) are distinct properties; both are shown everywhere.

## Discovery

Entity rows verify harness calibration against reviewed truth: they move only when the scanner or the truth changes, which is their scientific use. They are not product accuracy guarantees. Coverage here equals recall (detection has no unresolvable marking); the attribution section below is where coverage bites.

Agent names in the truth are the function that creates the agent, such as `Agent` or `initialize_agent`, as the scanner reports it. They are not the names or roles given in the code, and agents of one framework created by the same function count once per case. The agents row therefore cannot show whether SafeAI names or counts agents correctly.

| Entity | TP | FP | FN | Precision | Recall | F1 | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| agents | 34 | 0 | 0 | 1.0 | 1.0 | 1.0 | 1.0 |
| tools | 44 | 0 | 0 | 1.0 | 1.0 | 1.0 | 1.0 |
| capabilities | 174 | 0 | 0 | 1.0 | 1.0 | 1.0 | 1.0 |
| identities | 28 | 0 | 0 | 1.0 | 1.0 | 1.0 | 1.0 |
| grants | 20 | 0 | 0 | 1.0 | 1.0 | 1.0 | 1.0 |
| relationships | 133 | 0 | 0 | 1.0 | 1.0 | 1.0 | 0.9568 |
| statements | 18 | 0 | 0 | 1.0 | 1.0 | 1.0 | 1.0 |
| rule-level detection (rules only, not authority) | 63 | 0 | 0 | 1.0 | 1.0 | 1.0 | n/a |

## Attribution

Resolvable accuracy is exactness within the model's reach; resolution coverage is share of ALL applicable expectations resolved (unresolved items count in coverage, never as silent passes; contradicted items always fail the case).
- Resolvable tool attribution: resolvable precision 1.0, resolvable recall 1.0, F1 1.0; applicable 44, resolvable 44, correctly resolved 44, contradicted 0, unresolved 0; resolution coverage 1.0
- Resolvable capability attribution: resolvable precision 1.0, resolvable recall 1.0, F1 1.0; applicable 174, resolvable 109, correctly resolved 109, contradicted 0, unresolved 65; resolution coverage 0.6264
- Resolvable agent attribution: resolvable precision 1.0, resolvable recall 1.0, F1 1.0; applicable 34, resolvable 34, correctly resolved 34, contradicted 0, unresolved 0; resolution coverage 1.0
- Resolvable identity attribution: resolvable precision 1.0, resolvable recall 1.0, F1 1.0; applicable 28, resolvable 28, correctly resolved 28, contradicted 0, unresolved 0; resolution coverage 1.0
- Resolvable grant attribution: resolvable precision 1.0, resolvable recall 1.0, F1 1.0; applicable 20, resolvable 20, correctly resolved 20, contradicted 0, unresolved 0; resolution coverage 1.0
- Resolvable agent_identity attribution: resolvable precision 1.0, resolvable recall 1.0, F1 1.0; applicable 6, resolvable 6, correctly resolved 6, contradicted 0, unresolved 0; resolution coverage 1.0
- Resolvable capability_grant attribution: resolvable precision 1.0, resolvable recall 1.0, F1 1.0; applicable 18, resolvable 18, correctly resolved 18, contradicted 0, unresolved 0; resolution coverage 1.0
- Resolvable end_to_end attribution: resolvable precision 1.0, resolvable recall 1.0, F1 1.0; applicable 5, resolvable 5, correctly resolved 5, contradicted 0, unresolved 0; resolution coverage 1.0
- End-to-end exercised authority attribution coverage: 0.6264 (109/174 exercised capabilities correctly attributed end to end; 65 unresolved, mostly code-defined tools in unknown:unattributed). This is the blind-spot metric: it must stay visible. Attributable-only accuracy (resolvable subset): 1.0 (109/109).

## ChangeGuard (baseline pairs only)

- Material change: precision 1.0, recall 1.0, F1 1.0 (TP 7, FP 0, FN 0)
- Escalation: precision 1.0, recall 1.0, F1 1.0 (TP 5, FP 0, FN 0)
- False escalation (observed rate on benchmark corpus): 0.0
- Missed material change: 0.0
- Surface-blind cases: 1 (0 of them escalations)

Important:
Surface-blind cases are changes represented in the benchmark truth that the current SafeAI analysis surface does not attempt to evaluate (detection rests on the findings/summary channels instead). A material-change or escalation F1 of 1.0 covers only surface-expected changes; it must never be read as SafeAI detecting every possible authority change.

## Evidence

- Evidence completeness: 1.0 (82/82)
- UNKNOWN recall: 1.0 (40/40; UNKNOWN/UNVERIFIED_LINK/PARTIAL/INFERRED/UNRESOLVED all stay expressed, never downgraded to safe)
- UNVERIFIED handling: UNVERIFIED_LINK verdicts and unlinked pools preserved (see UNKNOWN recall); repo-level links without tool-scoped need stay UNKNOWN, never MATCH.
- Determinism: 0.0 (0/0 cases clean; repeat + order-shuffle; aggregate digest f74b98e4b77871b75eb023f267eaf8259a5176260ee41907db739d9c2a124043)
- Unknown/unresolved observed: 19

## Gold provenance

- Total benchmark cases: 64
- Independently annotated cases: 37
- Legacy-migrated cases: 27
- Other derivation types: 0
- Migrated status never passes or fails a case: provenance is transparency, not a score input. Canonical-vs-legacy contradictions fail loudly (gold contradiction) so drift cannot hide.

## Lane-A graduation (PROPOSED targets, report-only)

- capability_detection: LANE-A CANDIDATE (precision 1.0, recall 1.0, coverage 1.0; targets P 0.95 R 0.9 coverage-floor 0.9 PROPOSED)
- identity_attribution: LANE-A CANDIDATE (precision 1.0, recall 1.0, coverage 1.0; targets P 0.95 R 0.9 coverage-floor 0.9 PROPOSED)
- authority_attribution: LANE-B (precision 0.6264, recall 0.6264, coverage 0.6264; targets P 0.95 R 0.9 coverage-floor 0.9 PROPOSED) — legacy end-to-end rate over all exercised capabilities incl. unattributed bucket (109/174) resolution coverage 0.6264 below PROPOSED floor 0.9
- change_detection: LANE-B (precision 1.0, recall 1.0, coverage 0.875; targets P 0.95 R 0.9 coverage-floor 0.9 PROPOSED) — ChangeGuard model coverage 0.875 (7/8 material changes inside the surface model; 1 blind, detection via findings/summary) resolution coverage 0.875 below PROPOSED floor 0.9
- escalation_detection: LANE-A CANDIDATE (precision 1.0, recall 1.0, coverage 1.0; targets P 0.95 R 0.9 coverage-floor 0.9 PROPOSED) — observed false-escalation rate on benchmark corpus 0.0 (max 0.05)
- Overall: RESEARCH / NOT LANE-A READY — vetoed by 19 observed unknown/unresolved items
- Note: Per-class thresholds are PROPOSED (reused global bars; ADR-0008 ratification required; no gate consumes this).
- Legacy global eligible (reference): None

## Known limitations (weakest measured categories first)

- Watch: attribution_levels/capability
- Watch: entities/relationships
- Watch: entities/agents
- Primary limitation: agent-to-tool attribution (agent_uses_tool edges beyond the current model; counted, not hidden)
- Secondary limitation: infrastructure identity correlation without tool-scoped need (repo-level links yield UNKNOWN verdicts)
- End-to-end exercised authority attribution coverage 0.6264: 65 capabilities sit in unknown:unattributed (code-defined tools).

## Cases

### [PASS] access_modes/execute_tool

### [PASS] access_modes/read_only_tool

### [PASS] access_modes/write_tool

### [PASS] adversarial/ambiguous_capability_providers

### [PASS] adversarial/mcp_destructive_tool_isolation

### [PASS] adversarial/mcp_multi_server_privilege_gap

### [PASS] adversarial/namespace_collision

### [PASS] adversarial/partial_identity

### [PASS] adversarial/role_name_prefix

### [PASS] adversarial/s3_read_vs_admin

### [PASS] adversarial/shared_tool_multi_agent

### [PASS] adversarial/similar_mcp

### [PASS] adversarial/similar_tool_read_vs_write

### [PASS] adversarial/substring_trap

### [PASS] adversarial/unused_role

### [PASS] attribution/delegation_chain

### [PASS] attribution/factory_tools

### [PASS] attribution/mcp_chain

### [PASS] attribution/multiple_identities

### [PASS] attribution/shared_capability

### [PASS] attribution/shared_tool

### [PASS] attribution/similar_tools

### [PASS] attribution/workflow_chain

### [PASS] baseline_changes/identity_changed

### [PASS] baseline_changes/mcp_server_added

### [PASS] baseline_changes/mcp_tool_widened

### [PASS] baseline_changes/new_tool

### [PASS] baseline_changes/read_to_write

### [PASS] baseline_changes/removed_tool

### [PASS] baseline_changes/wildcard_introduced

### [PASS] capabilities/file_read_only

### [PASS] capabilities/network_egress

### [PASS] capabilities/shell_tool

### [PASS] delegation/subagent_chain

### [PASS] delegation/unknown_delegation

### [PASS] identity/claude_permissions

### [PASS] identity/mcp_server_identity

### [PASS] identity/unattributed_capability

### [PASS] kubernetes/cluster_admin

### [PASS] kubernetes/namespace_confusion

### [PASS] kubernetes/sa_binding

### [PASS] mcp/declared_server

### [PASS] mcp/missing_auth

### [PASS] mcp/multi_server

### [PASS] mixed/full_stack

### [PASS] mixed/minimal_clean

### [PASS] terraform/attachment_chain

### [PASS] terraform/linked_match

### [PASS] terraform/role_inline_policy

### [PASS] terraform/wildcard_unresolved

### [PASS] unknown/ambiguous_identity

### [PASS] unknown/dynamic_policy

### [PASS] unknown/dynamic_tool

### [PASS] unknown/external_policy

### [PASS] unknown/generated_manifest

### [PASS] unknown/mcp_auth_unresolved

### [PASS] unknown/missing_sa_link

### [PASS] unknown/runtime_identity

### [PASS] unknown/tf_module

### [PASS] unknown/tf_variables

### [PASS] unknown/unresolved_egress

### [PASS] unknown/unsupported_framework

### [PASS] workflows/langgraph_tools

### [PASS] workflows/n8n_webhook
