## Overview

This example demonstrates how SafeAI's baseline mechanism and `--fail-on-new` flag can be used in a pull request workflow to prevent newly introduced security findings from passing CI, without failing checks due to existing baseline findings.

## Synthetic Fixture

The example contains a synthetic agent with filesystem access and an MCP configuration with weak authentication. A modified MCP configuration introduces an additional security finding by declaring an endpoint using unencrypted HTTP.

All configurations are synthetic. 

## Reproduction Steps

Run the following commands from the repository root using a clean checkout.

### 1. Install SafeAI

```
pip install -e ".[dev]"
```

### 2. Scan without a baseline

```
python -m safeai scan examples/baseline-gating/agent --fail-on high --no-registry
```

Expected exit code: `1`

The existing high-severity MCP finding causes the scan to fail.

### 3. Generate the baseline

A baseline is already provided in this example. To regenerate it from the original fixture, run:

```
python -m safeai scan examples/baseline-gating/agent --manifest examples/baseline-gating/baseline.json --no-registry
```

### 4. Scan with the baseline

```
python -m safeai scan examples/baseline-gating/agent --baseline examples/baseline-gating/baseline.json --fail-on-new --fail-on high --no-registry
```

Expected exit code: `0`

The existing findings are recorded in the baseline and therefore do not trigger a failure.

### 5. Introduce a new finding

Replace the original MCP configuration with the modified scenario:

```
cp examples/baseline-gating/scenarios/mcp-with-exposed-endpoint.json examples/baseline-gating/agent/mcp.json
```

Run the scan again against the original baseline:

```
python -m safeai scan examples/baseline-gating/agent --baseline examples/baseline-gating/baseline.json --fail-on-new --fail-on high --no-registry
```

Expected exit code: `1`

The newly introduced MCP security finding exceeds the configured severity threshold and triggers a failure.

Do not regenerate the baseline after introducing the new finding.

### 6. Restore the original fixture

```
git restore examples/baseline-gating/agent/mcp.json examples/baseline-gating/baseline.json
```

## Expected Results

| Scenario                                | Expected exit code |
| --------------------------------------- | ------------------ |
| Original fixture without baseline       | 1                  |
| Original fixture with baseline          | 0                  |
| Modified fixture with original baseline | 1                  |

Exit codes can be checked immediately after each scan using `echo $?` in Bash or `$LASTEXITCODE` in PowerShell.

## CI Integration

The GitHub Actions workflow in `.github/workflows/baseline-gating.yml` automates the baseline gating scenarios on pull requests targeting `main`.
