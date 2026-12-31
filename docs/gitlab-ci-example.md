# GitLab CI Example

Copy this into `.gitlab-ci.yml` at the root of your repository:

```yaml
safeai:
  image: python:3.12-slim
  stage: test
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - pip install SafeAI-Static-Analyzer==2.24.0
    - mkdir -p safeai-reports
    - >
      safeai scan .
      --no-registry
      --fail-on high
      --html safeai-reports/safeai.html
      --json safeai-reports/safeai.json
      --sarif ""
  artifacts:
    when: always
    paths:
      - safeai-reports/
    expire_in: 1 week
```

The job runs for merge requests and for commits on the default branch. If your file already defines `stages`, make sure `test` is one of them or change the job's `stage`.

- `--no-registry` stops SafeAI from writing its local registry database, which a throwaway CI runner does not need.
- `--sarif ""` turns off the SARIF file that SafeAI otherwise writes by default.
- `expire_in` sets how long GitLab keeps the reports. Choose a period that fits your reviews.

Change the pinned version only after reviewing the new release, and do it in its own merge request, so that a scanner upgrade is not hidden in an unrelated change.

## What makes the job fail

`--fail-on high` makes `safeai scan` exit with code 1 when it has a finding of **high or critical** severity, and GitLab marks the job as failed. This covers all such findings in the repository, not only the ones the merge request introduced; see [Compare with a baseline](#compare-with-a-baseline) to change that. Use `--fail-on critical` for a looser gate or `--fail-on medium` for a stricter one. A policy file in the repository (`.safeai/policy.yml`) can add further reasons to fail. Exit code 2 means the scan could not run as requested, for example because of an invalid option or an unreadable baseline. The job log says why.

A failed job does not block merging on its own. To block it, enable **Settings > Merge requests > Pipelines must succeed** in your GitLab project.

## Where to find the reports

Open the job and select **Browse** under **Job artifacts**, then open the `safeai-reports` directory:

- `safeai.html`: the report to read (download it to view it in a browser)
- `safeai.json`: the machine-readable report

`when: always` keeps the reports when the job fails, which is when you need them most. If installation fails or the scan stops early, there may be no reports; check the job log.

SafeAI does not post comments on GitLab merge requests. Reviewers read the job log and the artifacts.

## Compare with a baseline

A baseline lets an existing project adopt the gate without fixing every old finding first. Create the manifest from a clean checkout of your default branch, using the same SafeAI version as CI:

```bash
safeai scan . --no-registry --manifest safeai-manifest.json --sarif ""
```

This command exits with code 1 if there are critical findings, but it still writes the manifest. Review the file and commit it. Then replace the scan command in the job with:

```yaml
    - >
      safeai scan .
      --no-registry
      --baseline safeai-manifest.json
      --fail-on high
      --fail-on-new
      --html safeai-reports/safeai.html
      --json safeai-reports/safeai.json
      --sarif ""
```

The severity gate now fails only on **new or regressed** findings at high severity or above. The job reads the baseline from the branch being scanned, so a merge request can change it. Review any change to `safeai-manifest.json` carefully, and preferably update it in a separate merge request.

## Notes

- **No token needed:** the job only reads the checked-out repository. Do not pass a GitLab access token to the scan.
- **Runners without internet access:** `pip install` downloads SafeAI from PyPI. On such a runner, install it from an internal package mirror.
- **Agent in a subfolder:** scan the folder that you deploy, for example `safeai scan agents/support` instead of `safeai scan .`, and use the same folder when you create the baseline.

See [CI Integration Guidance](ci-integration.md) for general advice.
