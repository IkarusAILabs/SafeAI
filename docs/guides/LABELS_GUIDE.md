# GitHub Labels Guide

These labels are used across the SafeAI repository to organize issues, pull requests, and discussions.
Names, colours and descriptions below match the repository's [label list](https://github.com/IkarusAILabs/SafeAI/labels).

---

## Issue Type Labels

| Label | Color | Description |
|-------|-------|-------------|
| `bug` | `#d73a4a` | Something isn't working |
| `enhancement` | `#a2eeef` | New feature or request |
| `documentation` | `#0075ca` | Improvements or additions to documentation |
| `question` | `#d876e3` | Further information is requested |
| `false-positive` | `#fbca04` | Incorrect detection or finding |
| `regression` | `#e99695` | Broken in a recent version |
| `security` | `#d93f0b` | Security vulnerability or concern |
| `breaking-change` | `#b60205` | Requires major version bump |

---

## Component Labels

| Label | Color | Description |
|-------|-------|-------------|
| `adapter` | `#1d76db` | Framework adapter issue |
| `rule-content` | `#0e8a16` | Rule logic, severity, or mapping |
| `python` | `#2b67c6` | Pull requests that update python code |
| `github_actions` | `#000000` | Pull requests that update GitHub Actions code |
| `dependencies` | `#0366d6` | Pull requests that update a dependency file |
| `test-coverage` | `#ededed` | *(no description on GitHub)* |
| `marketing` | `#d4c5f9` | Announcements, social posts and other promotional content |
| `community` | `#0e8a16` | Community outreach and advocacy |
| `research` | `#5319e7` | Research question, study or method |
| `evaluation` | `#1d76db` | Independent testing, review or benchmark result |
| `architecture` | `#c5def5` | Design or architecture decision |
| `discussion follow-up` | `#bfd4f2` | Concrete work that came out of a GitHub Discussion |
| `claude-code` | `#ededed` | *(no description on GitHub)* |
| `v1.4` | `#ededed` | *(no description on GitHub)* |

---

## Priority Labels

| Label | Color | Description |
|-------|-------|-------------|
| `priority:critical` | `#b60205` | Must fix before next release |
| `priority:high` | `#d93f0b` | Should fix soon |
| `priority:medium` | `#fbca04` | Fix when possible |
| `priority:low` | `#0e8a16` | Nice to have |

---

## Contributor Labels

| Label | Color | Description |
|-------|-------|-------------|
| `good first issue` | `#7057ff` | Good for newcomers |
| `help wanted` | `#008672` | Extra attention is needed |

---

## Status Labels

| Label | Color | Description |
|-------|-------|-------------|
| `duplicate` | `#cfd3d7` | This issue or pull request already exists |
| `invalid` | `#e4e669` | This doesn't seem right |
| `wontfix` | `#ffffff` | This will not be worked on |

---

## How to Apply Labels

### Maintainers
Apply labels when triaging issues. Use component labels to indicate which part of the codebase is affected.

### Contributors
You can suggest labels in your issue description. A maintainer will apply the appropriate ones.

---

## Label Combinations

Common combinations:

- `bug` + `adapter` = bug in a framework adapter
- `enhancement` + `rule-content` = request for a new or changed rule
- `good first issue` + `rule-content` = beginner-friendly rule task
- `good first issue` + `documentation` = beginner-friendly docs task
- `priority:critical` + `bug` = critical bug to fix before the next release
- `help wanted` + `adapter` = looking for a framework adapter contributor
- `false-positive` + `regression` = a detection that started flagging safe code in a recent version
