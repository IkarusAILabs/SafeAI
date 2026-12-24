# Static authority evidence vs runtime authorization

A starting point for the research experiment proposed in
[discussion #251](https://github.com/IkarusAILabs/SafeAI/discussions/251):
can source-derived evidence about an agent's authority help explain,
predict or audit runtime authorization decisions?

**Status: `m1-draft`.** Both projects agreed the amendments in
[PR #406](https://github.com/IkarusAILabs/SafeAI/pull/406). The
specification is not frozen and no runtime has been run. The scenario
ground truth and the identity mapping are AI-assisted drafts awaiting
review by named people.

## What is here

| Path | What it is |
|---|---|
| [`SPEC.md`](SPEC.md) | Draft experiment specification: scenarios, record formats, outcome rules, reporting, boundaries |
| `scenarios/<id>/fixture/` | Six synthetic agent projects |
| `scenarios/<id>/scenario.yml` | Draft intent, proposed runtime policy and planned requests |
| [`identity-mapping.yml`](identity-mapping.yml) | Proposed agent-to-principal labels, awaiting independent review |
| [`approvals.yml`](approvals.yml) | The mapping digest and fixture revision that named people approved. Empty for now |
| `records/static/<id>.json` | SafeAI's static evidence for each scenario, in the proposed neutral format |
| [`scripts/collab_evidence.py`](../../../scripts/collab_evidence.py) | Produces the static records, validates the plan and applies the `m1-draft` rules |

## What works today

The static half runs end to end. For each scenario SafeAI reports:

- the agents, and each tool an agent can reach, directly or through a
  handoff;
- what each tool's body does (read, write, delete, execute), with file
  and line;
- each delegation edge, and whether the delegate holds fewer, the same
  or more tools than the delegator;
- whether the agent is tied to an identity, and why not when it isn't.

The `m1-draft` comparison rules are implemented. They report static/runtime
compatibility, authorization correctness and static accuracy separately,
and leave anything unreviewed or unverified unscored. They are tested
against observations that the tests construct from the *planned* requests.
Those are test inputs. They are not measurements.

## What is missing

- **Runtime observations.** None exist.
- **Reviewed ground truth.** Every scenario and the identity mapping are
  `pending_human_review`.
- **Final agreement on the added formats.** The policy digest, principal
  labels, slot checklist and approved inputs in `SPEC.md` section 5 are
  proposals until v0.2 is frozen.
- **Scenarios beyond the first six.** Dynamic or unknown delegation
  targets and contradictory evidence are left for a later round.

## Known limits of the static side

- It shows potential authority, never a runtime grant.
- Delegation scope is a comparison of tool names. A delegate with
  fewer tools is reported as `narrower`; that says nothing about whether
  a runtime enforces the narrowing.
- Helper functions that a tool calls are not followed.
- All six fixtures use one framework's handoff model.

## Try it

```bash
python scripts/collab_evidence.py check
```
