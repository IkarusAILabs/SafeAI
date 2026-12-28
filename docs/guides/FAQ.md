# Frequently asked questions

## Does a passing scan prove my agent is safe?

No. SafeAI checks evidence in the code and configuration it can read. It cannot verify which permissions a deployed agent actually receives, how a model behaves at runtime, or whether the application is compliant. See [limitations of static analysis](../reference/LIMITATIONS.md).

## Does a scan send my source code anywhere?

No. The scanner is offline by default and does not upload your source files. It does not execute the scanned code or invoke LLMs. Two options use the network, and only if you turn them on: `--pr-comment-post` posts a summary of the results, which can include tool names and file paths, to your GitHub pull request and announces the request on standard error (stderr), and usage telemetry sends an anonymous event that contains no source code, file paths or findings. See the [privacy policy](../../PRIVACY.md) and [CLI options](../../README.md#options).

## What does unknown authority mean in a report?

It means the available evidence is insufficient to attribute authority (what an agent is empowered to do). It provides no assurance that the relevant access is safe or absent. Inspect the evidence and your deployed permissions, and see the [authority model](../architecture/ARCHITECTURE.md#agent-authority-model) and [limitations](../reference/LIMITATIONS.md).

## What is the difference between a gating and a review-only finding?

A deterministic finding has a sufficiently definite evidence basis for a machine-verifiable authority gate (Lane A). A review-only finding (Lane B) raises a question for human review; for example, a source pattern may suggest a capability without proving its authority. Review-only authority changes do not trip the authority-change gate; the separate finding-severity gate and configured policy still apply. See the [manifest overview](../manifest/README.md) and [policy evaluator](../../safeai/kya/policy.py).

## Why did my CI step fail when no findings were printed?

An enabled authority gate may be unable to evaluate an old baseline, or an incomplete scan may be rejected under `--strict-analysis`, for example because most of the source is TypeScript, which SafeAI's rules do not read. Check the exit code and stderr, and inspect `analysis_completeness` in your report. Exit code 2 signals an operational error or unevaluable required check. See [exit codes](../../README.md#exit-codes) and [baseline guidance](../ci-integration.md).

## How do I suppress a known false positive, and can the suppression expire?

Add a scoped entry to `.safeai/suppressions.yml` with its reason, owner and creation date. Set `expires` if it should stop applying on a particular date. Suppressed findings remain visible for audit but cease to trigger finding gates. See [suppressions and exceptions](USER_GUIDE.md#suppressions--exceptions).

## How do I record a temporary policy exception?

Record the accepted risk in `.safeai/exceptions.yml`, including the target, risk owner, rationale and, for a time-limited exception, `expires_at`. An exception record documents the acceptance and does not automatically override a policy denial; `--strict-exceptions` can fail scans on problematic records. See the [exception record implementation](../../safeai/kya/exceptions.py) and [CLI flags](../../README.md#options).

## How do baselines and `--fail-on-new` work?

A baseline captures prior scan evidence. With `--baseline` and `--fail-on-new`, only new or regressed findings are considered for the finding-severity gate; independent policy and other enabled gates can still fail the scan. See the [baseline workflow](USER_GUIDE.md#baseline-workflow).

## Which frameworks are supported?

Support and detection maturity vary by framework, so consult the current [framework support matrix](../reference/FRAMEWORK_SUPPORT.md) for what's covered. Dynamic code or custom wrappers may still limit discovery, even for supported frameworks.

## How do I verify a release I downloaded?

Follow the [release verification guide](../reference/VERIFICATION.md) to verify the artifact's checksum, signature and available provenance against the published release. Follow the instructions for your platform and downloaded artifact.

## The `safeai` command is not found after installation. What should I do?

Ensure you are using the environment where SafeAI was installed. Try its equivalent Python module entry point:

```sh
python -m safeai scan --help
```

If Python cannot find the module either, check your selected interpreter and installation. See the [installation guide](USER_GUIDE.md#installation).
