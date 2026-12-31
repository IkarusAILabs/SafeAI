# CI Integration Guidance

SafeAI can be used as a review gate for changes to an agent's declared capabilities, prompts, tools, and MCP configuration. The safest CI pattern is to scan the same manifest that will be deployed and to make the report available as a build artifact.

## Recommended pipeline

Scan the default branch once, review the result, and commit it as `safeai-manifest.json`:

```bash
safeai scan . --no-registry --manifest safeai-manifest.json --sarif ""
```

This command exits with code 1 if there are critical findings, but it still writes the manifest.

Then compare each pull request or merge request with the committed manifest:

```bash
safeai scan . --no-registry --baseline safeai-manifest.json --fail-on high --fail-on-new --html safeai-report.html --json safeai-report.json --sarif ""
```

A pull request should fail only when it introduces a new or regressed finding according to the repository's chosen policy. This keeps existing technical debt visible without making every unrelated change impossible to merge.

## Review boundaries

A generated report is evidence for review, not a substitute for review. Teams should decide which findings are blocking, which require a human acknowledgement, and which are informational. Keep secrets out of manifests and configure CI logs so that tokens and private prompts cannot be echoed accidentally.

## Reproducibility

Pin the SafeAI version used by CI, record the input manifest path, and publish the machine-readable report alongside the human-readable summary. When a policy changes, update `safeai-manifest.json` in a separate pull request so the reason for the change remains visible.

## Examples

- [GitHub Actions](github-actions-example.md)
- [GitLab CI](gitlab-ci-example.md)
