# Minimal GitHub Actions Example

A small CI integration should scan the agent manifest that is actually being reviewed and publish the machine-readable report as an artifact. Keep the policy decision explicit: teams may fail on new findings, capability escalations, or only on selected severities.

The example below is intentionally schematic so it does not prescribe a repository-specific command or hide a version pin:

```yaml
name: SafeAI scan
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - name: Install SafeAI
        run: pip install SafeAI-Static-Analyzer==<reviewed-version>
      - name: Scan manifest
        run: safeai scan path/to/manifest --sarif safeai.sarif
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: safeai-report
          path: safeai.sarif
```

Do not place credentials in the manifest or echo private prompts into CI logs. Review the generated report as evidence, and keep baseline changes separate from unrelated implementation changes.

## Trust boundary and permissions

Keep the workflow's authority narrow and explicit:

- `contents: read` is enough for the minimal scan-and-upload pattern above.
- The scan step reads the checked-out workspace and writes local report files; it should not need repository write permissions.
- Installing from PyPI and uploading an artifact are network operations performed by the CI environment, not by the scanned agent. Pin the SafeAI version you review so this boundary is reproducible.
- If you enable PR comments through the composite action's `pr-comment-post` option, grant only the additional permission required for that job, for example `pull-requests: write`, and treat the resulting comment as generated report output.
- Do not pass broad tokens through `extra-args` or environment variables unless a specific integration requires them and the workflow documents why.

This keeps the evidence boundary clear: SafeAI reports what it can infer from the repository under review, while GitHub Actions handles checkout, package installation, artifact upload, and any optional PR comment publishing.

## GitHub Code Scanning (SARIF upload)

SafeAI's SARIF output can be uploaded to GitHub Code Scanning so findings
appear as alerts in the repository's Security tab. This needs one extra
permission, `security-events: write`, on top of the minimal pattern above:

```yaml
name: SafeAI code scanning
on: [push, pull_request]
jobs:
  safeai:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install SafeAI
        run: pip install SafeAI-Static-Analyzer==<reviewed-version>
      - name: Generate SARIF
        run: safeai scan path/to/agent --no-registry --sarif safeai-results.sarif
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: safeai-results.sarif
          category: safeai
```

Validated on 2026-12-28 against a synthetic CrewAI fixture in a public fork
([workflow run](https://github.com/npgamesbazar-sudo/SafeAI/actions/runs/52324266518)):
the upload was accepted ("Analysis upload status is complete") and all 30
SARIF results appeared as open Code Scanning alerts detected by `safeai`,
with rule IDs (e.g. `CAP_filesystem`, `TOOL_MISSING_VALIDATION`,
`GOV_HEALTH_CHECK_MISSING`), messages and line numbers preserved.

Known limitations observed during validation:

- **Severity belongs to the rule.** GitHub takes Critical, High, Medium or Low
  from the rule's `security-severity`, so all alerts of one rule show the
  highest severity among that rule's findings in the report. The validation
  run above predates this mapping, when every alert showed as **Warning**. See
  [the severity table](guides/REPORTING_GUIDE.md#severity-in-github).
- **Locations are relative to the scanned path**, not the repository root
  (e.g. `crew.py` rather than `path/to/agent/crew.py`), and scan-level
  findings use a `<scan>` pseudo-file. Alerts are created and listed, but
  GitHub cannot load the code preview for them ("alert's location is not
  available in the repository") and the upload step warns it could not
  determine the base path. Scanning from the repository root avoids the
  relative-path part of this.
