# Agent dependency routes for OpenPulse (v0.1, experimental)

ROADMAP D-3. One JSON document per pull request,
`safeai.agent-dependency-routes` v0.1: which agent held which dependency
route, and which manifests and lockfiles the pull request changed. It is
SafeAI's half of the agent-to-dependency attribution interface agreed with
OpenPulse; OpenPulse answers with `openpulse.dependency-change-evidence`.
Schemas: [`schemas/agent-interface/v0.1/`](../../schemas/agent-interface/README.md).

SafeAI states only that an agent *could* and *did* change dependencies.
Judging the packages is OpenPulse's.

```bash
# in the pull request's checkout (the head), after a scan
safeai scan . --manifest safeai-manifest.json
safeai manifest agent-routes safeai-manifest.json \
  --base "$BASE_SHA" -o agent-dependency-routes.json
# outside a pull-request CI run, also: --repository owner/name --pull-request N
```

In GitHub Actions, `$BASE_SHA` is `${{ github.event.pull_request.base.sha }}`;
repository and pull request number come from the environment. Fetch enough
history for the base commit to be present (`fetch-depth: 0`, or fetch it).

**File only, offline.** The command reads the manifest and runs `git` on
the local checkout. It sends nothing. The two tools exchange the file
(a workflow artifact or the workspace); neither waits for the other.

## What goes in

| Field | From |
|---|---|
| `agents[].agent_id` | the manifest's `agents[].agent_id` |
| `agents[].routes` | the targets (`<manager>:install`, `<manager>:publish`, `manifest:<file>`) on the agent's tools in the manifest's `tool_surface`: the v2.9 `dependency` dimension. A tool belongs to an agent when the agent record lists its name under the same framework. |
| `agents[].route_status` | always `observed`: from configuration, what the agent may do, never what it ran |
| `changed_dependency_files` | `git diff --raw --no-renames <base> HEAD`, kept to manifests and lockfiles (`safeai/analysis/package_managers.py: DEPENDENCY_MANIFESTS`, `requirements*.txt`). `head_sha256` is the SHA-256 of the working-tree file (what OpenPulse recomputes); `base_sha256` that of the base blob through git's checkout filters. `null` base: new file; `null` head: deleted. |
| `unknowns` | what SafeAI could not state (below) |
| `safeai_manifest_digest` | `sha256:` + the manifest's canonical payload digest (what `safeai manifest verify` reports) |

## Unknown stays unknown

Listed in `unknowns`, never turned into a route:

- a **shell grant** (`Bash`, or the shell side of `Bash(npm install:*)`):
  dependency changes through it are not inferred beyond the routes listed;
- a **file-write grant that names no manifest** (`Write(*)`);
- **routes inferred from a tool name** (an MCP tool called `npm_install`):
  a name is not a command;
- **routes on a tool no agent is attributed** (for example an MCP server
  the manifest does not tie to an agent);
- a changed dependency file that is a **symlink or submodule**, is not a
  plain file in the checkout, or whose path the schema cannot carry.

## Refusals

No document is written (exit 1) when the manifest's integrity digest does
not verify, the base is not a commit, a changed dependency file in the
working tree differs from `HEAD` (the hashes would not be the commit's),
or a v0.1 limit is exceeded (200 agents, 500 routes per agent, 1,000
files). Missing repository or pull request number outside CI exits 2.

## What it does not do

- It does not tell OpenPulse what to check. The document is built from
  configuration the pull request can change; OpenPulse computes the
  changed dependencies itself and reports any disagreement.
- It does not say which agent made a change: only which agents could.
- It is not D-4. A shared Agent Change Manifest stays a research item.
