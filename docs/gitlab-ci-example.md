# GitLab CI Example

SafeAI runs in GitLab CI the same way it runs anywhere else: install a
pinned version, scan the repository, and keep the reports as job
artifacts. SafeAI does not post comments on GitLab merge requests, so
the job log and the artifacts are where reviewers look.

Copy this into `.gitlab-ci.yml` at the root of your repository:

```yaml
safeai:
  image: python:3.12
  stage: test
  script:
    - pip install SafeAI-Static-Analyzer==2.21.0
    - safeai scan . --no-registry --all-findings --fail-on high
        --html safeai-report.html --json safeai-report.json
  artifacts:
    when: always
    paths:
      - safeai-report.html
      - safeai-report.json
    expire_in: 1 week
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

Pin the version you have reviewed, and update the pin in its own
merge request so a scanner upgrade never hides inside an unrelated
change. `--no-registry` keeps the job from creating or updating a
local KYA registry in the runner workspace.

## What makes the job fail

`--fail-on high` makes the scan exit non-zero when it finds a high or
critical finding, and a non-zero exit fails the job. Medium, low and
info findings are reported but do not fail it. Use `--fail-on
critical` for a looser gate, or `--fail-on medium` for a stricter
one.

The reports are written before the exit code is decided, and
`artifacts: when: always` uploads them even when the job fails. Open
the failed job in GitLab, then download `safeai-report.html` from its
artifacts for the readable report, or `safeai-report.json` for the
machine-readable one.

## Failing only on new findings

If the repository already has findings, failing on all of them blocks
every merge request. Compare against a baseline manifest instead, so
only new or regressed findings at or above the chosen severity fail
the job.

Create the manifest once, from a scan of the default branch:

```bash
safeai scan . --no-registry --all-findings --manifest safeai-manifest.json
```

Review `safeai-manifest.json` and commit it. Use that file name: if
the committed baseline is named `safeai-baseline.json`, a later scan
picks that file up and scans it itself, and the job fails on its own
baseline.

Then run the merge request job against the committed manifest:

```bash
safeai scan . --no-registry --all-findings --baseline safeai-manifest.json --fail-on high --fail-on-new --html safeai-report.html --json safeai-report.json
```

Update `safeai-manifest.json` in a separate merge request when the
accepted findings change, so the manifest diff is visible in review.

## Notes

- The job only needs to read the checked-out repository. It does not
  need a GitLab access token, and no token should be passed to the
  scan.
- Installing from PyPI is a network operation by the runner, not by
  the scanned agent. On a self-managed runner without internet
  access, mirror the package internally and install from there.
- Scan the path that will actually be deployed if the agent does not
  live at the repository root, for example `safeai scan agents/support`.
