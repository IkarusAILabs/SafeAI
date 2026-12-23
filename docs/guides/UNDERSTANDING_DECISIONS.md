# Understanding SafeAI's decisions

When SafeAI scans a project, its policy decision tells you how the collected evidence relates to your organization's rules. Look for it in the terminal output or in the report; in a manifest it is recorded under `summary.policy_decision`, with reasons and matching evidence. Together with any other enabled checks, it helps you decide what should happen before a change is merged.

A policy is a set of rules that your team defines, for example when a tool should be allowed to access information or when someone should review a change. More than one rule may match the same scan. The strongest action wins, and the report records the reasons so you can see how the decision was reached.

## `pass`

**What it means:** The policy evaluation allows the evidence it found. This is a result of the current rules applied to the available source evidence. The scanner cannot prove the agent is safe against every possible risk or tell you what access the agent will have when deployed.

**Why you might see it:** Your policy uses `allow` as its default action and no active finding triggered a stronger action. For example, you might have a project where routine source changes are allowed by default unless they introduce a restricted capability.

**What to do next:** Read the decision reasons and check the other results, including findings and any evidence marked unknown. If your other CI checks also pass, continue with your usual code review.

## `warn`

**What it means:** The policy calls attention to something without imposing a block. A warning can be a useful prompt to investigate while the team is learning which rules are appropriate for its project.

**Why you might see it:** A rule matches an active finding and uses the `warn` action, or the policy uses `warn` as the default. SafeAI also uses `warn` when no policy file is supplied, so this decision can appear even when no specific finding triggered a warning.

**What to do next:** Check the reasons and any matching findings. Decide whether a change or a policy adjustment is needed. Discuss the warning with the person who owns the relevant tool if you cannot explain the evidence.

## `review-required`

**What it means:** A person needs to evaluate the change. SafeAI describes this as Lane B, the part of the system that presents questions for human review.

**Why you might see it:** Your team's policy might specify `require_review` for a remote MCP server (a service that exposes tools to the agent) when there is insufficient authentication evidence. With a policy file, a new or changed prompt or tool definition can also raise the decision to at least `review-required`.

**What to do next:** Ask the designated reviewer to inspect the change and the evidence. Your merge workflow must enforce any required human approval separately. This decision alone does not fail the CLI scan.

## `block`

**What it means:** An active policy rule denies the observed evidence, or the configured default action is `deny`. The scan fails because the evidence violates the policy.

**Why you might see it:** Your team has a rule that denies shell capabilities when a prompt-injection finding is present. The example in the README illustrates another restricted change to agent authority, the actions an agent is empowered to take.

**What to do next:** Read which rule matched and why. Fix the change or consult the policy owner if the evidence needs a closer look. Run the scan again after making corrections.

## `accepted-exception`

**What it means:** This outcome is reserved in the report contract for an explicitly accepted risk. The current policy evaluator does not produce it, so you should not expect to see it as a policy decision today. An exception documents who accepts a risk, which target it covers and under what scope and time limits.

**What you will see instead:** A team may accept a particular policy concern temporarily while it works on a longer-term fix. The current policy evaluator maps its four actions to `pass`, `warn`, `review-required` and `block`. The scan separately reports exception evaluations such as `active`, `expired` and `stale`; an active exception does not automatically turn a `block` into `accepted-exception`.

**What to do next:** Check the risk owner, target, scope, approval and expiry in the exception record. Follow your team's review process, and remember that independent checks can still fail.

## `insufficient-evidence`

**What it means:** A requested fail-closed gate could not evaluate a required input, so SafeAI refuses to treat the scan as passing. This is distinct from `block`, which reports an evaluated policy violation.

**Why you might see it:** For example, a diff-dependent gate (such as `--fail-on-authority-change`, `--fail-on-escalation`, or `--unknown-authority block`) was run against a baseline that lacks `tool_surface` and `normalized_capabilities` (`baseline-diff-unavailable`), or `--strict-analysis` was set on an incomplete scan (`incomplete-analysis`). `reason_code` names the primary cause, `reason_codes` lists every failing gate when more than one fires, and `message` gives a one-line explanation. Any earlier policy matches (including `block`) remain in `matches` and `reasons`.

**What to do next:** Fix the missing input (re-baseline with a scan that emits `tool_surface`, or investigate the unreadable/unanalysed files listed in `analysis_completeness` and `diagnostics`) and re-run the scan.

## At a glance

| Decision | Does CI fail? | Who should act |
|---|---|---|
| `pass` | No, from this decision alone | Developer |
| `warn` | No, from this decision alone | Developer or policy owner |
| `review-required` | No, from this decision alone | Designated reviewer |
| `block` | Yes, the scan exits with code 1 unless an operational error takes precedence | Developer and policy owner |
| `accepted-exception` | Not currently produced; an exception record does not change the decision | Risk owner and reviewer |
| `insufficient-evidence` | Yes, the scan exits with code 2 (takes precedence over code 1 and earlier policy outcomes) | Developer or CI operator |

A CI workflow usually relies on the scan's exit code. Findings above the severity threshold or other enabled gates can fail a scan independently of the policy decision. An operational error or an unevaluable required gate can exit with code 2, which takes precedence over code 1. See the [exit codes](../../README.md#exit-codes) for details.

## Learn more

- [Policy rules and exceptions](USER_GUIDE.md#policy-as-code)
- [Authority and the decision model](../architecture/ARCHITECTURE.md)
- [Discover, compare and govern](../STRATEGIC_POSITIONING.md)
- [Manifest examples](../manifest/EXAMPLES.md) and [an example authority-change report](../../README.md#example-authority-change-report)
- [Policy outcomes in the contract](../../safeai/kya/contract.py) and [policy evaluator](../../safeai/kya/policy.py)
- [How exception records are evaluated](../../safeai/kya/exceptions.py)
- [Limitations of static analysis](../reference/LIMITATIONS.md)
