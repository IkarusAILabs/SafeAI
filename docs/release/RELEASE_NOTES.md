# SafeAI — Release Notes

> Releases v2.1–v2.6 are documented in `CHANGELOG.md` and on the
> GitHub Releases page.

## v2.26.0 (2027-01-01)

**SafeAI now sees what a tool can do when the work happens in a helper function,
in a tool built inside another function, or in a ready-made tool of a library.**

### Upgrading: gates that can fail on unchanged code

These gates can fail once with a v2.25.0 baseline, if your code has one of the
following. Review the result, then write a new baseline.

| In your code | `--fail-on high --fail-on-new` | `--fail-on medium --fail-on-new` | `--fail-on-escalation medium` | `--fail-on-escalation high` |
|---|---|---|---|---|
| A tool defined inside a function or method that runs commands or sends HTTP requests | fails | fails | fails | fails |
| A tool that calls a helper in the same file, and the helper runs commands or sends data over HTTP | | | fails | fails |
| A ready-made tool that runs commands or code: `ShellTool`, `PythonREPLTool`, `E2BExecTool`, `LocalShellTool`, `CodeInterpreterTool` | fails | fails | fails | fails |
| A shell tool passed as a dictionary to the Anthropic or OpenAI API | fails | fails | fails | fails |
| An `@beta_tool` of the Anthropic Python SDK that runs commands | fails | fails | fails | fails |
| A Google ADK or AutoGen agent with a code executor | fails | fails | fails | fails |
| `AGENTS.md` or `GEMINI.md` that allows any shell command, or a file in `.cursor/rules/` or `.github/instructions/` that mentions shell commands | fails | fails | fails | |
| A ready-made tool that writes files, runs SQL, controls a computer, searches the web or reads websites | | fails | fails | fails |
| `HostedMCPTool` of the OpenAI Agents SDK | | | fails | fails |
| A tool that can change data in Google Cloud Storage, Azure Blob Storage, IAM, Supabase or Redis, or that runs a Lambda function | | fails | fails | fails |
| A tool that writes to S3 through `boto3.Session()` | | fails | fails | fails |
| LangChain's `ReadFileTool`, or a tool that only reads from IAM | | fails | | |
| SharePoint or OneDrive access | | fails | | |
| A tool that changes data with `requests.request("DELETE", ...)` or a session opened in the tool | | | fails | |

**`--fail-on high` can fail without a baseline too** for code executors, shell
tools passed as dictionaries, the instruction files in the table, and tools inside
functions that send HTTP requests. SafeAI reported nothing at that
level for them before. `--fail-on critical` gave the same result in all tests.

We tested each row with a small file and a v2.25.0 baseline. We also compared both
versions on 77 example, fixture and benchmark folders in this repository. Three
differ, and all three are examples for the new adapters. These folders contain
little of the above, so this does not show how often it matters. We did not
compare the versions on public projects.

### What's new

**Tools show access that was missing**

- **Helper functions in the same file are followed**, up to three calls deep. The
  report points to the line in the helper. Before, this access was listed as
  `unknown:unattributed`, so a second tool that started to use the helper went
  unnoticed.
- **Tools defined inside functions and methods** are listed.
- **Ready-made tools** of LangChain, CrewAI and the OpenAI Agents SDK are listed
  with what they can do. So are built-in tools passed as dictionaries to the
  Anthropic and OpenAI APIs.
- **Code executors** of Google ADK and AutoGen are reported, and the report says
  whether the code runs locally or in a sandbox.
- **Cloud and database access per tool:** IAM, STS, Lambda, EC2, Secrets Manager,
  Systems Manager, Google Cloud Storage, Azure Blob Storage, Supabase, BigQuery
  and Redis.
- **`requests.request("DELETE", url)`** and similar calls are reported with the
  right access instead of `read`.

**More files are read**

- Three new adapters, all experimental: the Anthropic Python SDK, `AGENTS.md` and
  Gemini CLI (`GEMINI.md`). SafeAI now has 28.
- Cursor rules in `.cursor/rules/*.mdc` and Copilot files in
  `.github/instructions/`.
- SharePoint and OneDrive access is detected.

**Documentation**

- A clearer README with a quick start, and a GitLab CI guide. The guide has not
  been run on GitLab yet.

### Known limits

- **Cursor, Copilot and Claude Code instruction files can give false alarms.** A
  sentence such as "Never run shell commands" is reported as shell access there
  ([#663](https://github.com/IkarusAILabs/SafeAI/issues/663)). In `AGENTS.md` and
  `GEMINI.md` it is not.
- Helper functions that are methods, or are imported from another file, are not
  followed.
- A tool defined inside a function, and a helper function, are not linked to a
  database connection or HTTP client that is opened at the top of the file.
- Toolkits such as LangChain's `FileManagementToolkit(...).get_tools()` and the
  ready-made tools of Strands Agents are not listed with their access.

## v2.25.0 (2026-12-31)

**SafeAI reads Jupyter notebooks, supports the Claude Agent SDK, and shows which
tool can pay, send messages or use S3.**

### Upgrading: gates that can fail on unchanged code

These gates can fail once with an older baseline, if your code has one of the
following. Review the result, then write a new baseline.

| In your code | `--fail-on high --fail-on-new` | `--fail-on medium --fail-on-new` | `--fail-on-escalation high` |
|---|---|---|---|
| A tool in a notebook that runs commands | fails | fails | fails |
| A Claude Agent SDK agent with `Bash` | fails | fails | fails |
| A tool that runs commands with a function imported inside it (`from subprocess import run`) | fails | fails | fails |
| A tool that moves money with Stripe | fails | fails | fails |
| A tool that sends email, or uses Discord, Telegram or Twilio | | fails | fails |
| A tool that uses a database connection opened at the top of its file | | fails | fails |
| A tool that uses a `requests` or `httpx` client opened at the top of its file | | fails | fails |
| A tool that can write to S3 | | fails | fails |
| A tool that only reads from S3 | | fails | |

Two more things to know if you have notebooks:

- **`--fail-on critical` and `--fail-on high` can fail without a baseline too**,
  because the code in notebooks was not read before.
- **`--strict-analysis` exits 2** when a code cell is not Python, such as a
  `%%bash` cell, or when a notebook file is broken. Notebooks in other languages
  are counted like other source files that SafeAI does not read.

We tested each row with a small file and a 2.24.0 baseline. We also compared
both versions on 126 example, fixture and benchmark folders in this repository.
Ten differ: nine have a tool that uses S3, and one has a Haystack agent with a
new entry. `--fail-on critical` gives the same result on all of them. These
folders contain no notebooks and little of the above, so this does not show how
often it matters. We did not compare the versions on public projects.

### Upgrading: new registry entries

Some agents were in the registry only as an unknown entry, for example
`haystack-unknown` or `langgraph-unknown`. They now have an entry of their own:

- LangGraph agents made with `create_react_agent` or `create_agent`
- Haystack agents without a name
- agents whose package is imported inside a function

**Owner, environment and purpose are not copied from the unknown entry.** If you
set them there, please set them again on the new one. The old entry stays in the
registry.

### What's new

- **Jupyter notebooks:** the Python code cells are analysed like `.py` files, and
  findings point to the line in the `.ipynb` file. Text cells and outputs are not
  read. Skipped cells are listed with their number.
- **Claude Agent SDK:** SafeAI reads the allowed tools, the permission mode, your
  own `@tool` functions and the subagents. Each subagent is listed by its name
  with its own tools.
- **Tools show more of their access:** payments, email, messages, S3, and
  database connections and HTTP clients that are opened at the top of the file.
  So `--fail-on-escalation` now notices when a tool gets this access.
- **LangGraph and Haystack agents** are listed with the name the code gives them.
- **Imports inside functions, classes, `try` and `if`** are read.
- **`safeai scan --markdown PATH`** writes all findings as a Markdown table.
- **SARIF shows the path of untrusted input**, step by step, from where it enters
  to the dangerous call.
- Two more benchmark cases: Claude Agent SDK and Microsoft Agent Framework.

### Known limits

- Connections and clients are followed only within one file. One that is passed
  in as an argument, set on `self` or imported from another file is not linked to
  the tool.
- `session.request(method="POST", ...)` on a shared HTTP client is not linked to
  the tool. `session.post(...)` is.
- An S3 client made with `boto3.Session().client("s3")` is not linked to the
  tool. `boto3.client("s3")` is.
- Payments cover Stripe only.

## v2.24.0 (2026-12-30)

**Each named agent gets its own entry with its own tools, and SafeAI finds more
of what tools can do:** payments, messages, databases, SSH and unsafe loading
of data.

### Upgrading: agent IDs change

Before, all agents created by the same class in one file were one entry, called
for example `Agent`, with all tools of the file. Now each agent that has a name
in the code is an entry of its own. This covers AutoGen, CrewAI, LangChain,
Microsoft Agent Framework, OpenAI Agents SDK and Pydantic AI.

- **If you use the registry:** the first scan copies owner, environment and
  purpose when an old entry became exactly one agent. When it became several,
  the scan names the agents that need an owner.
- **If you set owners with `safeai registry metadata set`:** the command
  reported success but did not save them. Please set them again.
- **If `.safeai/config.yml` refers to an agent:** `agent: Agent` no longer
  matches a named agent. The scan warns and gives the new names.
- **If you link Kubernetes workloads by their start file:** a file that defines
  several agents loses the link. Add the `ai.safeai.dev/agent` annotation.

Agents without a name keep their ID. Old entries stay in the registry, and new
ones give the old ID in `previous_agent_ids`. Baselines do not depend on agent
IDs.

### Upgrading: gates that can fail on unchanged code

These gates can fail once with an older baseline, if your code has one of the
following. Review the result, then write a new baseline.

| In your code | `--fail-on high --fail-on-new` | `--fail-on medium --fail-on-new` | `--fail-on-escalation high` |
|---|---|---|---|
| A Stripe call that moves money | fails | fails | |
| A tool that runs commands over SSH | fails | fails | fails |
| A tool that loads pickled or unsafe YAML data | fails | fails | fails |
| Tools of an agent built with Microsoft's `agent_framework` that run commands | fails | fails | fails |
| A tool that opens a database connection | | fails | fails |
| `asyncpg`, `psycopg` 3, `pymongo`, `motor` or `duckdb` anywhere | | fails | |
| Discord, Telegram or Twilio | | fails | |

In a file with tools, a database connection opened in another function counts
too, as access that belongs to no known tool.

We tested the rows with small files and a 2.23.0 baseline. We also compared
both versions on the 168 example, fixture and benchmark folders in this
repository: the findings and the results of these gates and of
`--fail-on critical` are the same. Those folders contain little of the above,
so this does not show how often it matters. This time we did not compare the
versions on public projects.

### What's new

- **`CAP_payments`** (high) reports Stripe calls that charge, refund, transfer
  or pay out. Reading payments is not reported.
- **`CAP_messaging`** (medium) reports Discord, Telegram and Twilio.
- **Tools show more of their access:** database connections, commands over SSH,
  and loading data with `pickle`, `dill`, `cloudpickle` or an unsafe YAML
  loader.
- **`CAP_db`** also finds `asyncpg`, `psycopg` 3, `pymongo`, `motor` and
  `duckdb`.
- **An agent entry says whether its tool list is complete:** `tools_status` is
  `known`, `partial` or `unknown`. The manifest contract is now `1.4.1`;
  earlier readers ignore the new fields.
- **Possible agents are counted, not listed.** A call such as `build_agent()`
  no longer gets a registry entry.
- Four more benchmark cases: Claude Code, Copilot, Cursor and Windsurf.

### Fixed

- Agents built with Microsoft's `agent_framework` package are found. SafeAI
  looked for the wrong package name.
- LlamaIndex agents made with `FunctionAgent`, `CodeActAgent` and other agent
  classes are listed.
- `Agent[Context](...)` is read as an agent.
- SafeAI skips its own JSON reports, so a saved report used as a baseline no
  longer adds findings.

### Known limits

- A connection opened outside the tool is not linked to the tool
  ([#623](https://github.com/IkarusAILabs/SafeAI/issues/623)).
- Payments, messages, email and cloud storage are reported for the file, not
  for the tool, so `--fail-on-escalation` does not notice them
  ([#624](https://github.com/IkarusAILabs/SafeAI/issues/624)).
- Most imports inside a function are not read, so an agent built there can be
  missed ([#625](https://github.com/IkarusAILabs/SafeAI/issues/625)).
- `CAP_payments` covers Stripe only. Subscriptions and checkout pages are not
  reported.

## v2.23.0 (2026-12-30)

**Fewer false findings, a CSV report, and agents with the name the code gives
them.** Agent IDs do not change in this release.

### Upgrading: gates that can fail on unchanged code

- **S3 findings move to the S3 call.** Before, the line `import boto3` was
  reported. Now it is the line that creates an S3 client or uses it. This
  counts as a new finding of medium severity, so `--fail-on medium
  --fail-on-new` can fail once. `--strict-suppressions` exits 1 if you
  suppressed the finding on the import line; delete that entry.
- **More shell calls in tools are found:** `subprocess` and `os` functions
  imported under another name, and functions passed on without being called.
  `--fail-on high --fail-on-new` can fail once. A tool that only mentions
  `subprocess` in a comment or docstring is no longer reported.
- **Tools in OpenClaw files have their own access.** With an older baseline,
  `--fail-on-escalation medium` can fail once, because these tools count as
  new.

Review the first result, then write a new baseline.

We compared 2.22.0 and 2.23.0 on 44 folders, mostly examples from public
projects (1,473 files). `--fail-on critical` gives the same result on all of
them, and with a 2.22.0 baseline neither `--fail-on high --fail-on-new` nor
`--fail-on-escalation high` fails because of the upgrade. Of about 5,900
findings, 13 are gone and 10 are new. All 23 are S3 findings, and each new
one is on a line that creates or uses an S3 client. These folders contain no
OpenClaw, Dify or Azure AI Foundry projects; we checked those formats only
with one small file each. The change to shell calls has no effect in the 44
folders, so this does not show how often it matters.

### What's new

- **`safeai scan --csv PATH`** writes one row per finding, for spreadsheets
  and log systems. Secrets are masked.
- **Agents carry their name in the JSON report.** `declared_name` is
  `Researcher` where `name` is `Agent`. `declared_name_status` says whether
  the name is written in the code, known only at run time, or missing. This
  covers AutoGen, CrewAI, LangChain, Microsoft Agent Framework, OpenAI Agents
  SDK and Pydantic AI.
- **The benchmark now has two scores for agents:** found, and named
  correctly. The old score compared scanner labels with the same labels, so
  its 34 of 34 did not show whether names were right. On the 64 published
  cases SafeAI finds 40 of 40 agents and names 11 of 11 correctly. The cases
  are small files written for the benchmark, so this does not show accuracy
  on real projects.

### Fixed

- `import boto3` alone is no longer reported as S3 access, nor are clients
  for other AWS services.
- Words in the descriptions and prompts of Dify and Azure AI Foundry files are
  no longer reported as access.
- One OpenAI Agents SDK agent is no longer reported as multi-agent.
- The registry no longer guesses which agent a tool belongs to. If several
  agents or workflows share a file with the tool, `safeai registry export`
  now shows no owner. Rows from earlier scans can still hold a guess.

### Known limits

- The registry still shows several agents of one file as a single entry when
  they are created the same way, with all their tools. A fix is planned for a
  later release. It will change agent IDs.
- An AWS service name that is known only at run time, as in
  `boto3.client(service)`, is not reported as S3.
- SafeAI's rules read Python source only. Tools in JavaScript and TypeScript
  are listed for review.

## v2.22.0 (2026-12-29)

**More hardcoded API keys are found, and tools written as classes are
checked.** Some gates can fail on unchanged code, so read *Upgrading* first.

### Upgrading: gates that can fail on unchanged code

- **Known API keys are found whatever the variable is called.** Keys from
  Anthropic, OpenAI, GitHub, GitLab, Google, Hugging Face, Slack and Stripe
  are reported by their format, in code and in instruction files. If a real
  key is reported, replace it: it is in your repository.
- **Some known keys are now critical instead of high:** those from
  Anthropic, OpenAI, GitHub, GitLab and Stripe, including Stripe test keys.
  `--fail-on critical`, the default, can fail for a key that was already in
  your report.
- **Tools written as classes, and functions wrapped by `Tool(func=...)`, are
  checked** for shell access, risky parameters and missing validation.
  `--fail-on high --fail-on-new` can fail once.
- **Tools and capabilities found for the first time:** Strands Agents tools,
  Semantic Kernel methods, `eval` and `exec` in a tool, commands started
  with `os.spawn*`, `os.exec*` or `pexpect`, and code that can send email.
  `--fail-on-escalation` and `--fail-on-authority-change` can report them.
- **Some undeclared tools count as new once,** because their name was wrong
  before: `tool:('ref', 'lookup')` is now `tool:lookup`. These findings are
  low severity.
- **`--strict-suppressions` exits 1** for a suppression whose finding is
  gone. Many `CAP_filesystem` findings are. Delete those entries.

Review the first result, then write a new baseline.

We compared 2.21.0 and 2.22.0 on 36 folders from public projects, including
our own examples (1,966 files). `--fail-on critical` gives the same result on
all of them. Of 11,794 findings, 587 are gone, 487 of them `CAP_filesystem`,
and 62 are new, 21 of them only because of a corrected tool name. Three of
the 36 folders get a new finding of high severity. None contains a key in one
of the new formats, so this does not show how often those are reported.

### What's new

- **A Strands Agents adapter.** SafeAI now has 24 adapters.
- **`CAP_email`** (medium) reports code that can send email through
  `smtplib`, SendGrid, Resend or the Gmail API.
- **More examples to scan:** AutoGen, CrewAI, Google ADK, LangGraph, Semantic
  Kernel, n8n, prompts and MCP clients. The rule reference has example code
  for more rules.

### Fixed

- Slack app-level tokens (`xapp-`) and Stripe test keys are masked in every
  report. Reports from 2.21.0 and earlier can contain them, for example in
  the arguments of an MCP server. If you use such a key in code, replace it
  and delete the stored reports.
- `urlopen(`, `Popen(` and unused `pathlib` imports are no longer reported
  as file access.
- Tools registered on a Python agent or server are no longer reported as
  undeclared.
- MCP tools with names such as `get_address` or `get_settings` are no longer
  treated as writing or changing data.

### Known limits

- A key is recognised by its format only. SafeAI does not check whether it
  is valid, so an example key that looks real is reported too.
- A password that is itself a known key, such as `password = "ghp_..."`, is
  reported twice.
- Any use of `boto3` is still reported as S3 access
  ([#522](https://github.com/IkarusAILabs/SafeAI/issues/522)).
- SafeAI's rules read Python source only. Tools in JavaScript and TypeScript
  are listed for review.

Thanks to anjalisrgi, drdixit, firefly293, manuacharya, npgamesbazar-sudo and
sarthakshetty94, who contributed to this release.

Full detail in [CHANGELOG.md](../../CHANGELOG.md).

## v2.21.0 (2026-12-28)

**Secrets are masked in every report, and three more frameworks are
recognised.** If you store or share SafeAI reports, read the next section
first.

### Act on this: secrets in stored reports

SafeAI did not mask some hardcoded secrets, or masked only part of them.
Their values could be read in the JSON, SARIF and HTML reports, the KYA
manifest and the local registry. This affects 2.20.0 and earlier versions:

- **keys and passwords passed to a call, such as
  `ChatOpenAI(api_key="sk-...")`** (mainly in the JSON report)
- secrets in agent configuration and commands: `--password abc`, `Bearer`
  tokens, `DB_PASS` and similar variables, `auth=("user", "abc")`
- JSON Web Tokens
- temporary AWS keys (`ASIA...`)
- private keys written on one line
- connection strings without a user name (`redis://:password@host`) or with
  `@` in the password
- long base64 or hex values of a `...key`
- passwords that are very short or contain spaces, commas, braces or
  escaped quotes

If scanned code or configuration held one of these, treat the secret as
exposed to everyone who can open the report, including CI artifacts and
GitHub code scanning. SafeAI did not always report a finding for it.

1. Replace the secret.
2. Upgrade.
3. Delete the stored reports, and the local registry
   (`~/.safeai/registry.db` by default). Upgrading does not change them.

Fingerprints do not change, so baselines and suppressions still match. A
baseline file is a stored report too: write a new one if it may contain a
secret.

### Upgrading: gates that can fail on unchanged code

- **Projects using Python MCP servers, Pydantic AI or smolagents** get
  findings for tools that were not recognised before. With an older
  baseline, `--fail-on high --fail-on-new` can fail once, and
  `--fail-on-escalation` and `--fail-on-authority-change` can report the
  tools as new.
- **`CAP_filesystem` is reported less often.** It was also used for any
  capability without a rule of its own, such as calling a model. Those
  findings disappear, or become `CAP_browser` or the new `CAP_other`
  (medium). A suppression or policy for `CAP_filesystem` does not cover them.
- **`TOOL_EXCESSIVE_PERMISSIONS` reads the decorator.** `@tool(scopes=["*"])`
  is now reported. A function with "all" in its name no longer is.
- **A missing `--suppressions` or `--exceptions` file is an error
  (exit 2).** It used to be read as empty.
- **A missing output folder for `--ocsf`, `--ssf-set`, `--digest-file` or
  `--experimental-attestation` is an error (exit 2)** before the scan
  starts.
- **`safeai benchmark` exits 2** when `--case` or `--corpus` matches
  nothing. It used to report success.
- **`--strict-suppressions` exits 1** for a suppression whose finding is
  gone, which can happen for a combined import such as
  `import logging, subprocess`. Delete that entry.

Review the first result, then write a new baseline.

We compared 2.20.0 and 2.21.0 on 34 example and test projects that use none
of the three frameworks. Gate results are the same on all of them. Findings
are the same on 18; the other 16 lose false `CAP_filesystem` findings, and
two of these get a `CAP_other` finding.

### What's new

- **Three framework adapters:** Python MCP servers (`mcp.server`,
  `fastmcp`), Pydantic AI and smolagents. Shell, file and HTTP calls are
  linked to the tool that makes them. SafeAI now has 23 adapters.
- **Agent tools in JavaScript and TypeScript are listed, for review only.**
  The report gives the name, file and line of each tool it finds, and the
  shell, file, network or code-running call it can be followed to. They do
  not affect findings, scores or gates.
- **Real severities in GitHub code scanning.** Alerts show Critical, High,
  Medium or Low instead of Warning.
- **Help text for every `safeai scan` option.**

### Fixed

- Tools defined with `@mcp.tool`, `@agent.tool` or `@agent.tool_plain` are
  checked for shell access, risky parameters and missing validation.
- `SKILL_HARDCODED_SECRET` points at the line of the secret.
- `import logging, subprocess` no longer counts as running a shell when
  only `logging` is used.
- An email address in `CLAUDE.md` is no longer listed as a tool.

### Known limits

- A secret is masked for its format or for the name next to it. One with
  neither, such as `SESSION=abc` or `connect("abc")`, can still appear in a
  report. Treat reports as confidential.
- Keys with a known format, such as GitHub tokens, are detected only when
  the variable has a telling name
  ([#520](https://github.com/IkarusAILabs/SafeAI/issues/520)).
- SafeAI's rules read Python source only.

Thanks to Adir-html, Alexander683, Arxiel, drdixit, follow-prince, iamsiddharthm,
imanhaikal and zok213, who contributed to this release.

Full detail in [CHANGELOG.md](../../CHANGELOG.md).

## v2.20.0 (2026-12-28)

**Far fewer false findings, and scans that say what they did not read.**
No new signal. Some gates can fail or pass differently on unchanged code,
so read *Upgrading* first.

### Upgrading: gates that can fail on unchanged code

- **`--strict-analysis` exits 2** when source files in languages SafeAI
  cannot read outnumber the Python files, as in a TypeScript project. Such
  a scan used to read as complete. Scan the Python folder on its own, or
  drop the flag.
- **`MCP_AUTH_MISSING` is reported for each server.** When only some
  servers in a file have `auth`, each of the others counts as new against
  an older baseline.
- **Some MCP tools gain a capability they should have had,** such as
  `redis_set` (`databases`). `--fail-on-escalation` and
  `--fail-on-authority-change` can report it once.
- **Some real tools are found for the first time,** so `--fail-on-new` can
  report their `GOV_*_MISSING` findings once.
- **A missing `--rules` folder is an error (exit 2).** It used to fall back
  to the built-in rules without saying so.
- **A missing output folder is an error (exit 2) before the scan starts.**
  A report path such as `--json out/report.json` without `out/` used to
  end in a traceback after the scan (exit 1).
- **`--strict-suppressions` exits 1** for a suppression whose finding is
  gone. Delete that entry.

Review the first result, then write a new baseline.

### Upgrading: gates that can pass where they failed

- **`PROMPT_INJECTION` is no longer always critical.** Critical is kept for
  text that looks user-supplied inside system instructions. In other
  prompts it is medium, and other values are low. A policy that blocks on
  a critical finding blocks less often.
- **Risk scores can rise** because false findings no longer count.

### Fewer false findings

The same code scanned with 2.19.0 and 2.20.0:

| Project | All findings | Critical | Entries in the terminal |
|---|---|---|---|
| browser-use | 2,068 → 1,922 | 16 → 11 | 380 |
| LangGraph | 6,437 → 4,142 | 96 → 7 | 924 |
| OpenAI Agents SDK | 39,914 → 15,585 | 250 → 17 | 3,796 |
| LibreChat | 3,319 → 787 | 12 → 11 | 290 |

2.19.0 printed one entry per finding. LibreChat is mostly TypeScript, so
its scan now says `incomplete`. On LangGraph `--fail-on-new` fails once,
for tools that were not found before.

- **`PROMPT_INJECTION`** needs the text to reach a model. Log lines,
  exceptions and URLs no longer count.
- **Tools** are recognised by their definition, not by the letters "tool"
  in a name.
- **MCP configuration** is recognised by its structure, not by a mention
  of "mcp".
- **`CAP_shell` and `CAP_code_exec`** ignore imports, type annotations,
  constants and longer names such as `literal_eval(`.

### What's new

- **Grouped reports.** The terminal and HTML reports list repeated
  findings once. `--all-findings` prints them all. JSON, SARIF, manifest
  and gates are unchanged by this.
- **A warning when a project can run commands but no tool was
  recognised,** so an empty tool list is not read as "no tools".

### Fixed

- A `--json` report works as a baseline when a finding contains a secret.
  `--fail-on-new` could fail on unchanged code.
- MCP tool names no longer gain capabilities from unrelated words:
  `get_report` is not `github`.

### Known limits

- SafeAI reads Python source. TypeScript and other languages are counted,
  not analysed.
- Prompt text that passes through another function or file before it
  reaches a model is not reported.
- A large repository still produces more findings than one person can
  review.

Full detail in [CHANGELOG.md](../../CHANGELOG.md).

## v2.19.0 (2026-12-28)

**Gates that say when they could not decide, and authority that no longer
goes missing.** No new signal. Several fixes make SafeAI report what it
used to drop, so read *Upgrading* first.

### Act on this: MCP credentials in stored JSON reports

`--json` reports from earlier versions contain MCP server `env`, header
and argument values as written in the configuration. If you stored or
uploaded such a report for a repository with literal MCP credentials,
treat those credentials as exposed and rotate them. SARIF, the KYA
manifest and the HTML report did not contain them. The values are now
masked (#391).

### Upgrading: gates that can fail on unchanged code

- **Authority in helper functions is now reported**, as unattributed. An
  older baseline lacks it, so `--fail-on-escalation` or `--fail-on-new`
  can fail once. Review the result and write a new baseline.
- **`--unknown-authority` now covers unattributed authority.** `block`
  can fail, and `review` can ask for review, where they did not before.
- **AutoGen tools** now show write access and HTTP calls, which a first
  comparison can report as new or wider.
- **`MCP_HARDCODED_SECRET` never fired before.** A repository with a
  literal credential in an MCP configuration now gets this critical
  finding.
- **Manifest contract 1.4.0.** Older readers reject a manifest with the
  new `insufficient-evidence` outcome. Only a refused scan writes it.

### What's new

- **`insufficient-evidence` policy outcome**: a gate that could not be
  evaluated says so in every report. The exit code stays 2.
- **`report_schema_version`** in JSON scan reports, starting at `1.0.0`.
- Python 3.14 is tested and supported.

### Fixed

- The scorecard shows `fail` and names the gate when a gate failed or was
  refused. It used to show `warn` or an ordinary status.
- A GitHub Actions workflow no longer makes the whole scan incomplete, or
  gets read as MCP configuration.
- `MCP_TRANSPORT_INSECURE` no longer flags `wss`-only transports.
- LangGraph no longer reports `ChatOpenAI` and similar names as
  filesystem access.

### Known limits

- Helper functions are reported but not followed: SafeAI does not say
  which tool holds that authority.
- The first scan of a large repository still produces far more findings
  than one person can review.

Full detail in [CHANGELOG.md](../../CHANGELOG.md).

## v2.18.0 (2026-12-07)

**Agent-to-dependency attribution with OpenPulse (experimental, v0.1).**
For a pull request, SafeAI can now state which agent held which
dependency route (install through a package manager, or write access to a
manifest or lockfile) and which manifests and lockfiles changed, as a
`safeai.agent-dependency-routes` document. OpenPulse (v0.24.0 or later)
reads it and answers with its evidence about the changed packages. SafeAI
says only that an agent *could* and *did* change dependencies; judging
the packages stays with OpenPulse.

### What's new

- **`safeai manifest agent-routes`** writes the document from a verified
  manifest and the pull request's `git` diff. It works offline. Anything
  it cannot state (a shell grant, a write grant that names no file, a
  route guessed from a tool name) is listed as unknown, never turned
  into a route.
- **The Action's `agent-routes` input** does the same in CI and exposes
  the file as `agent-routes-path`, for OpenPulse's `agent-routes` input.
  **Check out the pull request's head commit** (`ref:
  ${{ github.event.pull_request.head.sha }}`, `fetch-depth: 0`). With the
  merge commit `actions/checkout` uses by default, OpenPulse would refuse
  the document, so the Action stops with an error instead. A combined
  workflow is in
  [docs/exports/agent-dependency-routes.md](../exports/agent-dependency-routes.md).
- The interface schemas are a pinned copy of OpenPulse's
  (`schemas/agent-interface/v0.1/`).

### Fixed

- Reports stay valid JSON when scanned code holds a bytes literal, and
  JSON and SARIF reports are written atomically (also on Windows, where
  another process may hold the file).

### Faster

- Scans are 1.9 to 2.5 times faster on large repositories, with
  byte-identical reports.

### Not in this release

- The interface's first end-to-end run was local. Running both Actions
  together on a real pull request comes after this release, because the
  Action installs SafeAI from PyPI.
- No combined SafeAI and OpenPulse decision exists; that stays a research
  item.

Full detail in [CHANGELOG.md](../../CHANGELOG.md).

## v2.17.0 (2026-11-29)

**Credibility track.** This release adds no new signal. It makes the
statements SafeAI already makes checkable, and makes the gates refuse
where they used to pass without checking.

### Upgrading: exit codes that change

All three changes refuse where a run used to pass:

- **Authority gates against a baseline with no diff to read exit 2.**
  `--fail-on-authority-change`, `--fail-on-escalation`,
  `--unknown-authority block` or a policy `authority.unknown: deny`
  against a baseline with neither `tool_surface` nor
  `normalized_capabilities` used to exit 0. Re-baseline, or pass
  `--allow-diff-blind-baseline` to keep the old warning.
- **`--unknown-authority block` needs `--baseline`.** Without one it is a
  usage error. A policy file that sets `authority.unknown: deny` with no
  baseline only warns.
- **Gate inputs that could never work refuse.** A `--policy` file that
  does not exist, and a `--fail-on-rule` pattern that matches only
  escalation rules, exit 2.

### What's new

- **Analysis completeness.** Every report says whether each collected
  file was read and analysed (`analysis_completeness`). A partial scan
  prints a warning; `--strict-analysis` makes it exit 2.
- **Tool functions hold their own authority.** In CrewAI, LangChain,
  LangGraph, OpenAI Agents, Google ADK, LlamaIndex, Haystack, Semantic
  Kernel, Microsoft Agent Framework and AutoGen files, the shell, file and
  HTTP calls in a registered tool's body are attributed to that tool,
  with their line and access mode.
- **Verifiable provenance.** The release ships the Sigstore bundle of its
  build-provenance attestation, `safeai-2.17.0-provenance.sigstore.json`,
  in place of an unsigned statement. See
  [docs/reference/VERIFICATION.md](../reference/VERIFICATION.md).

### Fixed

- A parser failure no longer aborts the scan; it is a diagnostic.
- A project with only infrastructure-as-code files (Terraform, Kubernetes
  RBAC, CloudFormation, Serverless, Helm) is counted as analysed.
- Bedrock Agent, Azure AI Foundry and n8n are no longer reported for
  files that only mention them.
- AutoGen agents are inventoried and named by their own names.
- `safeai scan` on a path that does not exist exits 2.

### Benchmark

The authority benchmark holds 58/58. Its digests changed: tool-body
attribution closed a blind spot that 13 expected answers had recorded,
and the project owner reviewed and revised those 13 answers (see
`docs/benchmarks/authority/REVIEW_TOOL_BODIES.md`).

### Research (study tooling, outside the scanner)

Protocols and tooling for the credibility track: external corpus review
(C-1), a real-world change study (C-2, targets confirmed, run under way),
incident replay (C-3), an authority-surface census (C-5) and a claims
ledger in CI (C-8). No study result is published in this release.

Full detail in [CHANGELOG.md](../../CHANGELOG.md).

## v2.16.0 (2026-11-06)

**Change Coverage, Identity & Governance Evidence, IaC Collectors.** One
release for plans v2.14 to v2.16; there is no v2.14.0 or v2.15.0. Every
new signal is review-only (Lane B): it is reported for review and never
fails a gate until its precision is published.

### What's New

- **More in the OCSF export.** Delegation and workload-identity changes
  are IAM Analysis Findings (`severity_id` 0: SafeAI gives them no
  severity). The manifest now keeps those change blocks.
- **LangGraph and AutoGen delegation.** Supervisors (nested ones too),
  swarm handoff tools, AutoGen handoffs and teams, and 0.2 group chats
  join the delegation graph; the delegation change types and Separation
  of Duties apply to them.
- **Separation of Duties for Kubernetes, and your own pairs.**
  ServiceAccounts that can create and approve certificate requests,
  `escalate` / `bind` Roles, `impersonate`, or act and delete Events are
  reported. Declare organisation pairs in `.safeai/config.yml`:

  ```yaml
  separation_of_duties:
    pairs:
      - id: ORG-DEPLOY-APPROVE
        title: deploy a release and approve it
        first: ["deploy_*"]
        second: ["approve_release"]
  ```
- **Agent identity through its workload.** Annotate the pod template with
  `ai.safeai.dev/agent: <name or agent_id>`, or let the container
  entrypoint name the agent's file, and the SPIFFE ID the workload is
  issued is attributed to that agent.
- **Governance metadata in the attestation.** `agent_governance` in
  `.safeai/config.yml` (owner, lifecycle, purpose, CIMD `client_id`) is
  restated in the attestation, with the client metadata document when
  the repository holds it (never fetched).
- **Baseline approval.** `safeai manifest approve baseline.json --by
  security-lead@example.org --owner dev@example.org` records who approved
  the baseline; `--require-approval` now also fails on an unapproved,
  self-approved or changed baseline.
- **Capability-level delegation.** A delegate's tool no longer counts as
  exceeding its delegator when everything detected inside it is
  something the delegator can already do.
- **CloudFormation, Serverless Framework and Helm.** IAM roles and
  policies from CloudFormation templates and `serverless.yml`, and RBAC
  from Helm chart templates, read without evaluating intrinsics,
  variables or template actions.

### Upgrade notes

- No breaking changes. Manifest contract **1.3.0** (schema
  `v1.3.0.json`); readers of 1.0 to 1.1 are unaffected, and no value
  domain changed. Fingerprints, agent IDs and tool keys are unchanged.
- The attestation predicate type is now `agent-authority-v0.2-experimental`;
  `manifest verify --attestation` still accepts v0.1 Statements.
- `--require-approval` with `--baseline` now needs an approved baseline:
  run `safeai manifest approve` once per baseline, or expect the scan to
  fail.
- A CloudFormation YAML file with `!Ref` tags was listed as unparsed IaC;
  it is now read, so IaC counts and correlation verdicts can change for
  repositories that hold such templates.
- The 58-case authority benchmark holds with unchanged digests
  (`ee76875d…`, `de9cb451…`); the 44 pending cases hold.

### Links

- [Changelog](../../CHANGELOG.md#2160---2026-11-06)
- [Implementation plan v2.14–v2.16](../releases/IMPLEMENTATION_PLAN_V2_14_TO_V2_16.md)
- [Attestation predicate v0.2 (experimental)](../attestation/agent-authority-v0.2-experimental.md)
- [OCSF mapping](../exports/OCSF.md)

---

## v2.13.0 (2026-11-03)

**Interoperability Exports.** A scan's findings and authority changes
can now go to a SIEM or a Shared Signals receiver as standard formats,
OCSF events and SSF Security Event Token payloads. SafeAI only writes
the files: nothing is signed or sent, and `--pr-comment-post` is still
the one network path.

### What's New

- **OCSF 1.9.0 export.** `safeai scan . --ocsf events.jsonl` writes one
  Application Security Posture Finding (2007) per finding and one IAM
  Analysis Finding (2008) per tool authority change other than
  `NO_CHANGE`, as JSON Lines. SafeAI-specific fields are under
  `unmapped.safeai`. CI validates every event of a real scan against
  the published OCSF class schemas, vendored in `schemas/ocsf/1.9.0/`.
- **SSF SET payloads.** `safeai scan . --baseline B --ssf-set sets.jsonl`
  writes one unsigned RFC 8417 claims set per `MATERIAL_CHANGE` or
  `HIGH_RISK_CHANGE` tool change, in the OpenID SSF 1.0 envelope, with
  the manifest integrity digest as evidence. Set `iss` and `aud` with
  `--ssf-issuer` and `--ssf-audience`. The event type is SafeAI's own
  and experimental, because no CAEP 1.0 event type describes a static
  authority change.
- **Exports from a stored manifest.**
  `safeai manifest export M --format ocsf|ssf-set -o PATH` checks the
  manifest's integrity digest first; the same manifest always gives the
  same bytes.
- **Reference integration** (Apache-2.0) in
  `examples/integrations/ocsf-ssf-consumer/`: a receiver that validates
  both exports, rejects SETs bound to another manifest and prints a
  review queue. `reproduce.py` rebuilds the committed result, and CI
  checks it.

### Fixed

- Manifests no longer contain the scanning machine's paths:
  tool-surface evidence for MCP and Claude Code configuration files was
  absolute. The JSON report's tool-implementation map and module paths
  are now repository-relative too.
- With a manifest as the baseline, the component diff no longer reports
  every component as both added and removed.

### Upgrade notes

- No breaking changes. The manifest contract stays at **1.1.0**.
  Fingerprints, agent IDs and tool keys are unchanged, so baselines,
  suppressions and registry history keep matching.
- A manifest written by v2.12.0 or earlier still works as a baseline:
  its absolute evidence paths do not show up as authority or component
  changes.
- The 58-case authority benchmark holds with unchanged digests
  (`ee76875d…`, `de9cb451…`); the 33 pending cases hold.

### Links

- [Changelog](../../CHANGELOG.md#2130---2026-11-03)
- [Exports overview](../exports/README.md)
- [OCSF mapping](../exports/OCSF.md)
- [SSF event type v0.1 (experimental)](../exports/ssf-agent-authority-change-v0.1-experimental.md)

---

## v2.12.0 (2026-11-03)

**Attestation & Accountability.** A scan can now hand its authority
evidence to another system as an in-toto Statement, name each agent's
SPIFFE or WIMSE identity with where that name came from, and record who
approved each exception. There is no v2.11.0: its items shipped in
v2.10.0.

### What's New

- **Experimental Agent Authority Attestation.**
  `safeai scan . --manifest M --experimental-attestation A` writes an
  unsigned in-toto Statement v1 about the manifest file. Its predicate
  keeps `machine_derived`, `declared` and `unknown` fields apart, per
  agent and for the repository; every unknown field says why.
  `safeai manifest verify M --attestation A` checks that neither file
  was edited apart from the other. Experimental: no schema-stability
  promise.
- **Agent identity field** `agents[].workload_identity`. Declare
  identities in `.safeai/config.yml`:

  ```yaml
  agent_identities:
    - agent: billing-agent
      id: spiffe://example.org/ns/billing/sa/agent
  ```

  A declared ID that the repository's own `ClusterSPIFFEID` also issues
  is `corroborated`. Nothing is attributed to an agent that declared
  nothing, and `runtime_verified` is always `false`.
- **Approval metadata** on exceptions and suppressions:

  ```yaml
  approval:
    approved_by: security-lead@example.com
    approved_at: 2026-11-02
    escalation_owner: platform-team
  ```

  Reported as `approval_state` (`approved`, `self-approved`,
  `unrecorded`). `--require-approval` fails the scan when an active
  exception or applied suppression has no approval from someone other
  than its owner.

### Fixed

- Paths of dot-files and dot-directories keep their leading dot in
  findings, the manifest and SARIF (`.claude/settings.json`, not
  `claude/settings.json`). Fingerprints and agent IDs are unchanged, and
  suppression and policy globs match either form.

### Upgrade notes

- No breaking changes. Manifest Contract moves to **1.1.0** (new
  optional section and fields; schema `v1.1.0.json`). Readers of 1.0.0
  are unaffected, and `v1.0.0.json` is unchanged.
- Existing baselines, suppressions and registry history keep matching:
  fingerprints and agent IDs did not change.
- `--require-approval` is off by default. Turning it on in CI fails
  every active exception that has no `approval` block yet.
- The 58-case authority benchmark holds with unchanged digests
  (`ee76875d…`, `de9cb451…`); the 33 pending cases hold.

### Links

- [Changelog](../../CHANGELOG.md#2120---2026-11-03)
- [Attestation predicate v0.1 (experimental)](../attestation/agent-authority-v0.1-experimental.md)
- [Manifest compatibility](../manifest/COMPATIBILITY.md)

---

## v2.10.0 (2026-11-01)

**Workload Identity, Delegation & Separation of Duties.** SafeAI now
answers three new questions from repository evidence: *which SPIFFE
identity is each workload issued*, *which agent can hand work to which*,
and *can one holder both perform and approve the same thing*. Every new
signal is Lane B: reported for review, never failing a gate.

### What's New

- **Static SPIFFE workload identity.** `ClusterSPIFFEID`,
  `ClusterFederatedTrustDomain`, the SPIRE controller manager config and
  `Namespace` labels give each workload its SPIFFE ID
  (workload → ServiceAccount → SPIFFE ID). Undecidable selectors leave
  the identity `unknown`, with the reason. Istio `AuthorizationPolicy`
  principals become declared callers. See
  `iac_correlations.workload_identity`.
- **`IAC_STATIC_CREDENTIAL_WITH_WORKLOAD_IDENTITY`** (low): a workload
  with a SPIFFE ID is also handed a static credential. Names only.
- **Delegation graph**: Claude Code session → subagents, OpenAI Agents
  SDK handoffs, CrewAI delegation (`report.delegation_graph`).
- **Change types against a baseline**, in the PR comment:
  - identity: `IDENTITY_ADDED`, `IDENTITY_REMOVED`,
    `IDENTITY_BROADENED`, `CALLER_ADDED`, `FEDERATION_ADDED`,
    `STATIC_CREDENTIAL_ADDED`;
  - delegation: `DELEGATE_ADDED`, `DELEGATION_BREADTH_INCREASED`,
    `DELEGATION_DEPTH_INCREASED`, `DELEGATE_EXCEEDS_DELEGATOR`,
    `SUBAGENT_TOOLS_WIDENED`.
- **`SOD_CONFLICTING_AUTHORITY`** (low): one holder can create and
  approve the same transaction, change and merge code, act and erase the
  audit trail, or rewrite its own permission settings.
- **Evidence metric** `unknown_workload_identity_rate`.

### Lane B: reported, not gating

None of the new change types is read by `--fail-on-authority-change` or
`--fail-on-escalation`, and both new rules are low severity, below the
lowest `--fail-on` threshold. Their precision is **not yet published**:
the twenty-four benchmark cases behind them hold, but await human review
(#300).

### Upgrade notes

- No breaking changes. A baseline taken with v2.9 or earlier carries no
  workload-identity block or delegation graph: the new change types then
  report `baseline_available: false` instead of reporting everything as
  added. Re-baseline with v2.10 to start comparing.
- New report fields: `iac_correlations.workload_identity`,
  `delegation_graph`, `separation_of_duties`, and
  `capability_diff.workload_identity_changes` / `delegation_changes`.
  Manifest Contract stays `1.0.0`; the new manifest fields are optional.
- The 58-case authority benchmark holds with unchanged digests
  (`ee76875d…`, `de9cb451…`).

### Links

- [Changelog](../../CHANGELOG.md#2100---2026-11-01)
- [Rule reference: SOD_CONFLICTING_AUTHORITY](../reference/RULES_REFERENCE.md#sod_conflicting_authority)
- [Rule reference: IAC_STATIC_CREDENTIAL_WITH_WORKLOAD_IDENTITY](../reference/RULES_REFERENCE.md#iac_static_credential_with_workload_identity)
- [Pending benchmark cases](../../tests/benchmarks/authority-pending/README.md)

---

## v2.9.0 (2026-11-01)

**Package-Manager Authority.** SafeAI now reports whether an agent can
change the project's dependencies — install, upgrade, remove or publish —
and which registry credentials it holds for that. It reports *that* the
agent can, never whether a chosen package is safe.

### What's New

- **`CAP_package_manager`** (medium, LLM03) from three sources:
  - Claude Code `Bash(...)` allow grants (settings, slash-command
    `allowed-tools`, subagent tools): `Bash(npm install:*)` is `write`,
    `Bash(npm publish)` is `execute`;
  - literal commands in LangGraph, CrewAI and AutoGen tool code
    (`subprocess.run(["npm", "install", pkg])`), as detected evidence;
  - MCP tools named for a package operation (`npm_install`,
    `publish_package`), as *inferred* evidence, with no finding.
- **`dependency` authority dimension** per tool: `npm:install`,
  `npm:publish`, `manifest:package.json`, … `Edit(package.json)` and
  similar grants show up here as manifest writes.
- **`credential` dimension**, populated for the first time: registry
  credential *names* set in the same Claude Code settings file's `env`
  block (`NPM_TOKEN`, `TWINE_PASSWORD`, …). Values are never read into
  any output.
- Nothing is guessed: a bare `Bash`, `Write(*)`, `npm run build`, or a
  command chosen at run time adds no dependency authority.

### Lane B: reported, not gating

`CAP_package_manager` findings are review-only, and a tool change made
only of package-manager (or inferred) evidence never fails
`--fail-on-authority-change` or `--fail-on-escalation`. Escalations are
still reported; `--fail-on-escalation` acts on the new
`highest_gating_escalation`. Its precision is **not yet published**: the
nine benchmark cases await human review (#296).

### Upgrade notes

- No breaking changes. Upgrading fails neither diff gate against a
  baseline taken with v2.8, even though `package_manager` is new on
  existing tools; a genuine Lane-A change still fails them.
- New report fields: `targets` and `credentials` on tool-surface
  capabilities, `dependency` (and `credential.values`) in each diff
  tool's `authority` block, `review_only` per diff tool, and
  `highest_gating_escalation` on the diff. `evidence_metrics` counts one
  more authority dimension.
- Manifest Contract stays `1.0.0`. The 58-case authority benchmark holds
  with unchanged digests.

### Links

- [Changelog](../../CHANGELOG.md#290---2026-11-01)
- [Rule reference: CAP_package_manager](../reference/RULES_REFERENCE.md#cap_package_manager)
- [Pending benchmark cases](../../tests/benchmarks/authority-pending/README.md)

---

## v2.8.0 (2026-11-01)

**Evidence Hygiene & Mapping.** Findings now name the control-framework
entries they map to, every statement a scan emits is audited for
provenance, and the roadmap's authority dimensions match the code.

### What's New

- **Control mappings in JSON and SARIF.** Each JSON finding carries
  `control_mappings`, each SARIF result `properties.controls`
  (`framework:control_id`), and each SARIF rule tags its control IDs, so
  code-scanning views can filter by them. Taxonomy only, never a
  compliance, coverage or conformance claim.
- **Blueprint reference-architecture mapping.** A `blueprint` framework
  with the six components of the publicly available Blueprint Alliance
  architecture that static authority evidence speaks to, mapped from
  MCP, skill, IaC, approval and authority-change rules. Ikarus AI Labs is
  not an Alliance member; nothing here implies membership or
  endorsement.
- **Provenance audit.** A test scans all 58 authority corpus cases and
  requires an enum-valid provenance class, gateability and evidence
  reference on every finding, capability and authority statement.
- **Per-side provenance on access-mode transitions** (`before_inferred`,
  `after_inferred`) and **evidence metrics in the HTML Security Brief**,
  both merged after v2.7.0.

### Fixed

- Text files are read and written as UTF-8 regardless of the locale; on
  some non-UTF-8 Windows locales scanner metadata reported 0 rules.
- The diff-gate blind warning names `--unknown-authority block` and a
  policy-file `authority.unknown: deny`.

### Upgrade notes

- No breaking changes, no detection changes and no gate or exit-code
  changes. Baselines and suppressions from v2.7 keep matching.
- JSON and SARIF gain fields; consumers that reject unknown keys need to
  allow `control_mappings` (JSON) and `properties.controls` /
  `properties.tags` (SARIF).
- The KYA manifest, its schema, contract version (`1.0.0`) and digest are
  unchanged: mappings go to JSON and SARIF only.
- The authority benchmark holds 58/58 with unchanged digests.

### Links

- [Changelog](../../CHANGELOG.md#280---2026-11-01)
- [Implementation plan v2.8 → v2.13](../releases/IMPLEMENTATION_PLAN_V2_8_TO_V2_13.md)
- [SARIF review guidance: control references](../sarif-review-guidance.md#control-references)

---

## v2.7.0 (2026-10-22)

**Evidence Metrology.** Every scan now says how much of its authority
picture is backed by evidence, and a critical detection gap is closed.

### What's New

- **Authority evidence metrics.** These are new in the JSON report and
  the manifest (`summary.evidence_metrics`), with a short summary in the
  security brief. They give the evidence-backed, inferred and
  unattributed authority rates, evidence completeness, findings per
  provenance class, and, with a baseline, the unknown
  authority-dimension rate. Empty denominators read
  `insufficient_evidence`, never 0 or 1. The metrics are informational
  and never gate.
- **Benchmark gate in CI.** The full 58-case authority corpus now runs
  on every PR (Python 3.11–3.13) and fails when any case stops holding.

### Fixed

- **`CAP_subprocess_shell` on wrapped calls.** `shell=True` on a later
  line than `subprocess.run(`, which is how black/ruff wrap long calls,
  was a silent false negative for this critical rule. An AST pass now
  catches it. Single-line findings keep their line, evidence and
  fingerprint, so existing baselines and suppressions still match.

### Upgrade notes

- No breaking changes. Expect new `CAP_subprocess_shell` findings
  (critical) on code that wraps subprocess calls over several lines.
  Review them before gating with `--fail-on critical` on a baseline
  taken with v2.6.
- Manifest Contract stays `1.0.0`; `summary.evidence_metrics` is an
  optional field that 1.x readers ignore.

### Links

- [Changelog](../../CHANGELOG.md#270---2026-10-22)
- [Implementation plan v2.7 → v2.11](../releases/IMPLEMENTATION_PLAN_V2_7_TO_V2_11.md)
- [Authority benchmark validation report](../benchmarks/authority/VALIDATION_REPORT.md)

---

## v2.0.1 (2026-09-03)

**Release hardening.** Consolidated release pipeline with mandatory
verification gates, GPG-signed artifacts, cross-platform verification
instructions, and pre-release checklist. 744 tests passing.

### What's New

- **Consolidated release pipeline** — 6-job pipeline: checklist → build →
  attest → sign → publish → release. Every gate must pass before the next.
- **Pre-release checklist** — blocks publication if version, rules, tests,
  CHANGELOG, or Action I/O contract is inconsistent.
- **GPG-signed artifacts** — wheel, sdist, checksums, provenance, SBOM
  all signed with detached `.asc` signatures.
- **Cross-platform verification** (`VERIFICATION.md`) — GPG, checksum,
  and provenance verification for Linux, macOS, Windows.
- **Regression fixtures** — 13 tests for 6 high-risk areas: Claude Code
  deny/allow, dataflow rule-ID casing, MCP tool-description injection,
  config-file adapter discovery, governance suppression, runaway-loop
  detection.
- **File discovery extraction** — `safeai/engine/file_discovery.py` with
  `discover_files()` and `dispatch_adapters()` extracted from orchestrator.
- **Scanner metadata** — machine-readable `scanner_metadata` section in
  reports (engine version, schema version, ruleset hash, adapter versions).

### Schema Stability

All v2.0.0 schema stability commitments remain in effect. See
[UPGRADE.md](./UPGRADE.md) for details.

### Links

- [Source Code](https://github.com/ikaruscareer/SafeAI/tree/v2.0.1)
- [Verification](../reference/VERIFICATION.md)
- [Issue Tracker](https://github.com/ikaruscareer/SafeAI/issues)

---

## v2.0.0 (2026-09-03)

**Governance Depth & Ecosystem Expansion.** Deepens governance detection with
runaway-loop and recursion-guard rules, adds Windsurf config-file adapter,
and presents governance gaps as a failure-class coverage matrix. 695 tests
passing, lint clean, all CI workflows green.

### What's New

- **Runaway-loop / recursion-guard detection** — two new `GOV_*` rules:
  `GOV_MAX_ITERATIONS_MISSING` (severity: high) detects agent loops with no
  max-iteration bound; `GOV_RECURSION_GUARD_MISSING` (severity: medium)
  detects recursive tool calls without a depth guard. Both slot into the
  existing `GovernanceAnalyzer` with per-tool dedup and ±10-line source
  confirmation.
- **Failure-class coverage matrix** — new HTML report and JSON section
  groups `GOV_*` findings by failure class (dependency timeout, dependency
  unavailable, resource exhaustion, cascading failure, unbounded recursion,
  missing accountability). Shifts operator question from "which rules fired?"
  to "which failure modes can this agent survive?"
- **Windsurf config-file adapter** — framework adapter for `.windsurfrules`
  (Windsurf IDE config). JSON/YAML/free-text parsing, capability scanning,
  tool/model extraction, unrestricted grant detection, MCP references.
- **Evidence type schema (KYA manifest v1.3)** — `evidence_type` on every
  finding: `static-config`, `static-pattern`, or `runtime-observed`
  (reserved). See PR #114.

### Upgrade Notes

See [UPGRADE.md](./UPGRADE.md) for the full v1.x → v2.0.0 migration guide.
Key changes:

- `GOV_MAX_ITERATIONS_MISSING` and `GOV_RECURSION_GUARD_MISSING` are new
  rule IDs — custom policies referencing GOV_* rules may need updating.
- `failure_class_matrix` is a new field in JSON output — consumers should
  handle its absence gracefully.
- `.windsurfrules` is now a scannable file — scans of repos containing this
  file will produce new findings.
- KYA manifest schema bumped to v1.3 (additive — `evidence_type` field).

### Schema Stability

The following are stable as of v2.0.0 and will not change without a major
version bump:

- **Rule IDs** — `CAP_*`, `CC_*`, `DATA_*`, `DATAFLOW_*`, `DEP_*`,
  `ENV_*`, `GOV_*`, `MCP_*`, `MODEL_*`, `PROMPT_*`, `PROMPT_FILE_*`,
  `SKILL_*`, `TOOL_*`, `WORKFLOW_*` (79 rules in `base_rules.yaml`).
- **SARIF output** — SARIF 2.1.0 with `properties.*` fields:
  `risk_category`, `affected_framework`, `affected_capability`,
  `score_contribution`, `confidence`, `confidence_label`, `evidence_type`,
  `resolved_definition`, `schema_version`, `validation_rule`,
  `affected_object`.
- **JSON report schema** — `findings[]`, `summary`, `assurance_boundary`,
  `failure_class_matrix`, `tool_surface`, `capability_diff`, `components`,
  `kya_agents`, `policy_decision`, `suppressions`, `baseline`.
- **Exit codes** — 0 = clean, 1 = findings at or above threshold,
  2 = scan error.
- **GitHub Action inputs/outputs** — inputs: `path`, `version`, `fail-on`,
  `sarif`, `rules`, `baseline`, `fail-on-new`, `fail-on-escalation`,
  `no-registry`, `extra-args`, `scorecard`, `scorecard-json`,
  `scorecard-summary`, `scorecard-fail-under`. Outputs: `sarif-path`,
  `scorecard-path`, `safeai-version`.
- **KYA manifest** — schema v1.3: `agents`, `components`, `findings`,
  `summary`, `limitations`, `tool_surface`, `assurance_boundary`,
  `evidence_type` on every finding.

### Supported Environments

- **Python**: 3.11, 3.12, 3.13 (CI-tested). `requires-python = ">=3.11"`.
- **Platforms**: Linux (Ubuntu 24.04), macOS, Windows. No platform-specific
  code; all paths are cross-platform.
- **CI**: GitHub Actions (primary), GitLab CI, Azure Pipelines (via
  `safeai/kya/ci_context.py`).
- **Framework adapters**: 16 adapters (azure_foundry, bedrock_agent,
  claude_code, crewai, cursorrules, dify, google_adk, haystack, langchain,
  langgraph, llamaindex, mastra, microsoft_agent, n8n, openai_agents,
  semantic_kernel, windsurf). All load via `@register_parser`.

### Known Limitations and Non-Goals

- **Static analysis only** — SafeAI scans source code and configuration at
  rest. It does not execute agents, call LLMs, or verify runtime behavior.
  See `assurance_boundary` in every report for what was verified vs what
  cannot be verified statically.
- **No compliance certification** — control mappings (OWASP LLM/Agentic,
  NIST AI RMF) are taxonomy references, not compliance claims. A "covered"
  failure class means a governance control was declared in source, not that
  it is enforced at runtime.
- **Heuristic detection** — capability detection, data-flow tracking, and
  governance signal detection use regex and AST heuristics. False positives
  are possible. Confidence labels (`heuristic` vs `high`) reflect this.
- **Single-file analysis** — data-flow tracking follows taint one call deep
  within a file. Cross-file taint propagation is not yet supported.
- **MCP content-level inspection not yet shipped** — MCP tool-description
  poisoning detection is planned for v2.1. The current MCP analyzer is
  structural (resolved vs unresolved-command).
- **No runtime sandbox** — SafeAI is not a runtime security platform,
  observability product, or red-teaming tool. It complements runtime tools
  by finding risk in code first.

### Links

- [Source Code](https://github.com/ikaruscareer/SafeAI/tree/v2.0.0)
- [Upgrade Guide](./UPGRADE.md)
- [Issue Tracker](https://github.com/ikaruscareer/SafeAI/issues)

---

## v1.9.1 (2026-08-30)

**SafeAI 1.9.1 is a post-release hardening release for v1.9.0.** Fixes
AGENTIC04 mojibake, scoped governance source suppression, hardened LangGraph
detection, browser rule enrichment, and removes unused regex patterns.

### Community contributors

Thank you to the following community members for their contributions:

- **[@i-safonoff](https://github.com/i-safonoff)** — filled missing entries
  in RULES_REFERENCE.md (PR [#108](https://github.com/ikaruscareer/SafeAI/pull/108))
  and fixed dataflow rule ID casing mismatch (PR
  [#109](https://github.com/ikaruscareer/SafeAI/pull/109)).
- **[@Solarthis](https://github.com/Solarthis)** — added MCP tool
  description injection detection (PR
  [#107](https://github.com/ikaruscareer/SafeAI/pull/107)).
- **[@ARAVIND281](https://github.com/ARAVIND281)** — implemented
  interprocedural data-flow tracking (PR
  [#110](https://github.com/ikaruscareer/SafeAI/pull/110)) and resolved
  Claude Code permission evaluation order (PR
  [#111](https://github.com/ikaruscareer/SafeAI/pull/111)).
- **[@hadbiaghiles](https://github.com/hadbiaghiles)** — added AutoGen
  to supported frameworks documentation (PR
  [#98](https://github.com/ikaruscareer/SafeAI/pull/98)).
- **[@mikemikimike](https://github.com/mikemikimike)** — added adapter
  negative detection tests (PR
  [#90](https://github.com/ikaruscareer/SafeAI/pull/90)).
- **[@asarakhatun17-lgtm](https://github.com/asarakhatun17-lgtm)** —
  fixed supported frameworks consistency (PR
  [#91](https://github.com/ikaruscareer/SafeAI/pull/91)).
- **[@mahirhir](https://github.com/mahirhir)** — documented Claude Code deep
  analysis fixtures and detection approach (PR
  [#92](https://github.com/ikaruscareer/SafeAI/pull/92)).

### Verification Snapshot

- 641 tests passing, 1 skipped.
- Lint passing (`ruff check safeai/ tests/`).
- 76 built-in rules in `safeai/rules/base_rules.yaml`.

---

## v1.7.0 (Superseded by v1.8.0)

**SafeAI 1.7.0 completes the CE 1.4 and CE 1.6 roadmap milestones.** Adds
IDE-scoped MCP discovery, named policy profiles, registry freshness
indicators, suppression CI failure, component registry persistence, and
component-change diffs. The scanner stays fully offline, static, and
local-first.

### Headline: Multi-source MCP discovery

MCP server configs are now discovered across Cursor, Windsurf, and VS Code
scopes in addition to the scanned repo. Out-of-repo scopes are behind an
explicit `--mcp-ide-scopes` flag and excluded from exports by default.

### Headline: Named policy profiles

Five built-in profiles (`developer`, `strict-ci`, `mcp`, `rag`,
`production-agent`) provide composable policy rule sets. Load with
`--policy-profile NAME`; user overrides in `.safeai/policy.yml` extend the
preset.

### Headline: Registry freshness + suppression enforcement

- Agent records track `last_scan_timestamp` and `scan_count`; `safeai registry
  list` surfaces freshness status.
- `--strict-suppressions` fails the scan on expired or moved suppressions,
  enabling CI enforcement.

### Headline: Component registry + change diffs

- Component snapshots (type, name, path, source, full data JSON) are persisted in
  the KYA registry's `component_snapshots` table (schema v3) with first/last-seen
  provenance; consuming agents are resolved via `get_component_agents`.
- Changed, added, or removed components flag all consuming agents in a new
  `component_diff` section (computed against the baseline scan).

### Upgrade notes

- No breaking changes. All new flags are opt-in.
- Registry schema auto-migrates from v1.6.0 to v3 (adds `component_snapshots`).

---

## v1.8.0 (Shipped — curated scope: "True Authority & Complete Lifecycle")

**SafeAI 1.8.0 bundles the remaining CE 1.4 and CE 1.5 gaps into two cohesive
workstreams and is the gate for starting CE 2.0.** Every item below was confirmed
as not-yet-implemented (or only partially implemented) in the v1.7.0
architectural review.

### Workstream 1 — Lifecycle & Ownership (CE 1.4 completion)

- **Finding Lifecycle Event Engine** — `finding_lifecycle` table (schema v4)
  tracking `introduced → persisting → resolved → reopened` on existing
  fingerprints; new `ESC_RECURRING_RISK` rule for reintroduced findings.
- **Stale Suppression Guard** — compare a suppression's fingerprint against the
  current AST/location; `--strict-suppressions` fails when a waiver exists but
  the underlying code has materially shifted.
- **Agent Enrichment Schema** — `safeai registry metadata set <agent_id>
  --owner … --env …` stored in a decoupled `agent_metadata` table and shown in
  the HTML report.

### Workstream 2 — Code-Level Authority (CE 1.5 completion)

- **Tool ↔ Implementation Mapping** — correlator bridging `tool_def` findings
  with skill/capabilities; surfaces orphan states ("declared but no
  implementation found").
- **Command-Aware MCP Resolution** — statically resolve a local MCP server
  `command`, attempt static extraction, label `assurance: resolved` vs
  `assurance: unresolved-command`.
- **Target Taxonomy Engine** — aggregate external-network capabilities into
  explicit buckets (Database, Object Storage, SaaS APIs) in HTML/JSON reports.

### Workstream 3 — Detection Depth (analysis hardening)

- **Prompt risk depth** — multi-line concatenation, cross-file interpolation,
  indirect injection via tool calls, XML/HTML tag injection, template variable
  injection in `.md` files.
- **Data leakage depth** — private keys, JWT tokens, AWS access keys,
  connection strings, base64/hex-encoded secrets; per-pattern severity.
- **Cross-component analysis** — `component_graph.py` analyzes skill→tool→
  workflow→MCP→model relationships and flags dangerous combinations.

**Community scans:** expanded from 5 to 25 AI tool targets across all categories.
**First-time UX:** `safeai welcome` guided first-run command.

**Definition of done:** all CE 1.4, CE 1.5, and CE 1.8 roadmap items marked ✅ shipped;
a reviewer can see, for any tool or MCP server, where it is declared and where
it is implemented, and SafeAI flags mismatches. Suppressions are provably valid
against the current code, and every finding carries its longitudinal history —
unblocking CE 2.0.

---

## v1.9.0 (Shipped — curated scope: "Component Depth & Ecosystem Foundations")

**SafeAI 1.9.0 carries the remaining depth items not in v1.8.0: CE 1.6
component-record depth, CE 1.4/1.5 governance and data-flow leftovers, and
CE 2.0 ecosystem foundations.** Every item below was confirmed as shipped in
the v1.9.0 architectural review.

### Workstream 1 — Component version/hash (WS1)

- Component `content_hash` (SHA-256, truncated to 16 chars) stored in the KYA
  registry's `component_snapshots` table (schema v5).
- `safeai registry components` CLI lists tracked components with deduplication,
  type filtering, and consuming-agent resolution.
- Hash-based `_has_changed()` in `component_diff` replaces data-equality checks.

### Workstream 2 — `safeai init` + custom rule scaffold (WS2)

- `safeai init [--profile NAME] [--force]` scaffolds `.safeai/` with `config.yml`,
  `policy.yml`, `suppressions.yml`, and `rules/example_rules.yaml`.
- Identity-preserving init: existing `local_project_uuid` and `project_id` are
  never overwritten.
- `load_rules()` auto-discovers `.safeai/rules/` with validation and metadata.

### Workstream 3 — Governance signal detection (WS3)

- `GovernanceAnalyzer` detects missing operational governance controls:
  timeout, retry, approval (HITL), audit logging, rate limiting, circuit breaker
  pattern, backpressure/concurrency limits, and health check/readiness probes.
- Eight rules: `GOV_TIMEOUT_MISSING`, `GOV_RETRY_MISSING`,
  `GOV_APPROVAL_MISSING`, `GOV_AUDIT_MISSING`, `GOV_RATE_LIMIT_MISSING`,
  `GOV_CIRCUIT_BREAKER_MISSING`, `GOV_BACKPRESSURE_MISSING`,
  `GOV_HEALTH_CHECK_MISSING`.
- Per-tool deduplication; source-level confirmation scoped to ±10 lines.

### Workstream 4 — Control mappings taxonomy (WS4)

- Structured mapping layer between SafeAI rules and external control
  frameworks: OWASP Top 10 for LLM Applications (2025), OWASP Top 10 for
  Agentic Applications (2025), and NIST AI RMF 1.0.
- `map_rule_to_controls()` and `map_findings_to_controls()` API.
- Taxonomy only — never a compliance or coverage claim.

### Workstream 5 — Adapter completion (WS5)

- AutoGen framework adapter; detection tightened (requires import, class usage,
  or registration pattern — no bare substring).
- LangGraph parser detects `add_conditional_edges()`; detection tightened
  (requires `StateGraph` — no loose `Graph(` match).
- Browser automation rules split: `CAP_browser_playwright`,
  `CAP_browser_selenium`, `CAP_browser_use`.

### Workstream 6 — Heuristic data-flow depth (WS6)

- `DataFlowAnalyzer` tracks untrusted input propagation into sensitive sinks
  (prompts, tool calls, shell, file writes, HTTP requests, database queries).
- Six rules: `DATAFLOW_prompt`, `DATAFLOW_tool_call`, `DATAFLOW_shell`,
  `DATAFLOW_file_write`, `DATAFLOW_http_request`, `DATAFLOW_database`.
- Placeholder-aware confidence: `test_`, `example_`, `dummy_`, `mock_`,
  `fake_`, `sample_`, `fixture_`, `stub_`, `temp_`, `tmp_` prefixes skipped.
- `.py`-only file filter; governance source confirmation scoped to ±10 lines.

### Community contributors

Thank you to the following community members for their contributions:

- **[@Aming9303](https://github.com/Aming9303)** — contributed
  `safeai registry components` CLI (PR
  [#82](https://github.com/ikaruscareer/SafeAI/pull/82)),
  `safeai init` command (PR
  [#83](https://github.com/ikaruscareer/SafeAI/pull/83)), and a
  GitHub Actions workflow example (PR
  [#84](https://github.com/ikaruscareer/SafeAI/pull/84)).

### Verification Snapshot

- 564 tests passing, 1 skipped.
- Lint passing (`ruff check safeai/ tests/`).
- 76 built-in rules in `safeai/rules/base_rules.yaml`.

---

## v1.6.0 (2026-08-13)

**SafeAI 1.6.0 adds a Security Scorecard, a Community Scan programme, and a
hardened GitHub Action.** The scanner stays fully offline, static, and
local-first — nothing in this release executes agent code or calls an LLM.

### Headline: the SafeAI Security Scorecard

Every scan can now produce a **Security Scorecard** — a single deterministic
0–10 score with per-category breakdowns and a `pass`/`warn`/`fail` outcome,
designed to be the first thing a reviewer reads on a PR.

- **Transparent scoring**: severity weights (`critical=4.0 … info=0.0`),
  diminishing returns for repeated findings, and fingerprint deduplication are
  all documented in `safeai/scorecard.py`. Identical findings always produce an
  identical score.
- **Suppressed findings never move the score** — waivers are respected without
  silently hiding findings.
- **Five new flags**: `--scorecard` / `--scorecard-md`, `--scorecard-json`,
  `--scorecard-summary` (GitHub Actions step summary), and
  `--scorecard-fail-under N` to gate CI on a minimum score.
- **Machine-readable**: `safeai-scorecard.json` conforms to
  `safeai/scorecard-schema.json` (`schema_version: 1`), and every rendering
  Markdown-escapes and secret-redacts untrusted finding text.

```bash
safeai scan . --scorecard scorecard.md --scorecard-json scorecard.json \
  --scorecard-fail-under 7.0
```

### Community Scan programme (private pilot)

SafeAI can now be pointed at **public third-party agent frameworks** under a
governed, responsible-disclosure process (`community-scans/`): a target
manifest, a documented methodology and disclosure policy, provenance manifests,
and a sanitiser that turns a private report into a public-safe summary.
Everything is **private by default**; nothing is published without human
review. CI runs with `contents: read`, SHA-pinned actions, a concurrency group,
and a 30-minute timeout.

### GitHub Action & packaging hardening

- The package version is now read dynamically from `safeai.__version__`, so
  source and metadata cannot drift.
- `scripts/safeai-action.py` supports a hermetic install via
  `SAFEAI_ACTION_FIND_LINKS`, rejects control characters in path inputs, and
  strips newlines from `$GITHUB_OUTPUT` values to block output injection.
- `safeai --version` / `-V` prints a stable machine-readable version line
  (`safeai/version.py`), and a new `DEVELOPER_GUIDE.md` covers local and
  Actions usage.

### Verification Snapshot

- 459 tests collected; scorecard, community-scan, and action suites green.
- Lint passing (`ruff check safeai/ tests/ scripts/ community-scans/`).
- Scorecard output validated against `safeai/scorecard-schema.json`.

### Upgrade Notes

- No breaking changes to existing CLI flags, exit codes, or report shapes; all
  scorecard flags are opt-in.
- The informational scorecard is additive — existing SARIF/JSON/HTML outputs
  are unchanged unless a `--scorecard*` flag is supplied.

## v1.5.0 (2026-08-11)

First **stable** release (`5 - Production/Stable`). In addition to the CE 1.5
environment dependency inventory work, this release makes SafeAI consumable
as a GitHub Actions **Marketplace action**.

### Major Additions

- **GitHub Actions Marketplace action** (`action.yml` composite action):
  - Inputs: `path`, `version`, `fail-on`, `sarif`, `rules`, `baseline`,
    `fail-on-new`, `fail-on-escalation`, `no-registry`, `extra-args`.
  - Output: `sarif-path`.
  - Installs `SafeAI-Static-Analyzer` from PyPI and runs `python -m safeai
    scan` on the repository; native exit codes are preserved.
  - Inputs are passed as environment variables to a pure-Python driver
    (`scripts/safeai-action.py`) and forwarded as an argv list — nothing is
    ever evaluated by a shell. Least-privilege (`contents: read` only).
  - SARIF is written even when a scan fails, so `if: always()` upload steps
    still produce code-scanning alerts. `no-registry: true` is the default to
    keep scans ephemeral.
- **Self-validating CI** (`.github/workflows/action-test.yml`): exercises the
  action itself against fixture repositories, builds/installs the wheel, and
  validates SARIF on every commit. 24 new tests in `tests/test_github_action.py`.
- **Environment and credential dependency inventory** with
  dependency-to-capability correlation (`DEP_UNDECLARED_CAPABILITY`,
  `DEP_ORPHANED_TOOL`).

### Fixed

- Packaging: version → `1.5.0`, classifier → `5 - Production/Stable`;
  `_safeai_version()` resolves through `SafeAI-Static-Analyzer` metadata;
  wheel package-data verified (`safeai/rules/base_rules.yaml`).

### Usage

```yaml
- uses: ikaruscareer/SafeAI@v1.0.0
  with:
    path: .
    fail-on: critical
```

### Verification Snapshot

- Full test suite passing (373 tests, 1 skip).
- Lint passing (`ruff check safeai/ tests/ scripts/`).
- Wheel and source distribution build successfully.
- End-to-end published-style install validated (build → venv install → scan →
  SARIF + exit-code checks) for both a clean fixture (exit 0) and a risky
  fixture (exit 1, SARIF preserved).

## v1.3.0-beta (2026-07-31)

Release 1.3 introduces **KYA (Know Your Agent)** baseline and local registry
capabilities while preserving SafeAI's offline-first static-analysis model.

### Major Additions

- **Canonical manifest**: `safeai-manifest.json` (`schema_version: "1.0"`,
  `manifest_type: "safeai.kya"`) as the portable contract.
- **Deterministic finding identity**: stable `finding_id`/`fingerprint`
  generation, confidence labels (`high|medium|low`), provenance, and
  remediation normalization.
- **Baseline diffing**: `--baseline` and `--fail-on-new` for PR-focused
  gating (new/regressed findings only).
- **Suppressions**: `.safeai/suppressions.yml` with required reason/owner/
  created date, optional expiry and path scope.
- **Policy-as-code**: `.safeai/policy.yml` with actions `allow`, `warn`,
  `require_review`, `deny` and deterministic evaluation.
- **Local SQLite registry**: `.safeai/registry.db` with append-only scan
  history and agent snapshots.
- **Registry CLI**:
  - `safeai registry list`
  - `safeai registry show <agent-id>`
  - `safeai registry history <agent-id>`
  - `safeai registry diff <agent-id> --from previous --to latest`
  - `safeai registry export --format json --output <path>`

### New Scan Flags

- `--manifest`
- `--baseline`
- `--fail-on-new`
- `--registry`
- `--no-registry`
- `--strict-registry`
- `--policy`
- `--suppressions`

### Behavior and Compatibility Notes

- Existing `--fail-on` behavior is preserved unless `--fail-on-new` is
  explicitly used.
- Registry persistence is local-only and enabled by default for interactive
  scans; it is auto-disabled when `CI` is detected unless `--registry` is
  explicitly provided.
- Report schema changes are additive.

### Verification Snapshot

- Full test suite passing (141 tests)
- Lint checks passing (`ruff check safeai/ tests/`)
- End-to-end CLI flows validated for scan, manifest, baseline, suppressions,
  policy, registry, and export.

## v1.1.0-beta (2026-07-24)

Phase 1.5 AI Component Security and stabilization release for SafeAI, the Static AI Capability & Risk Analyzer. This release remains entirely offline and static: SafeAI does not execute agents, invoke tools, call LLMs, or contact reputation services.

### New Features

- **AI Component Security**
  - Discovers skills, prompt files, tool definitions, model configurations, and workflow templates.
  - Reports component inventories in JSON, project graphs, terminal summaries, and HTML reports.

- **Skill Analysis**
  - Detects embedded prompts, hardcoded secrets, excessive permissions, insecure defaults, and risky capabilities.

- **Prompt File Analysis**
  - Scans prompt and system-instruction files for injection-prone placeholders, system prompt exposure, role overrides, and untrusted input interpolation.
  - Supports `CLAUDE.md`, `prompt.md`, `system_prompt.md`, `.prompt`, `.prompt.md`, and `.prompt.txt` artifacts.

- **Tool Definition Analysis**
  - Detects missing input validation, dangerous parameters, shell execution, and excessive tool permissions.

- **Model Configuration Analysis**
  - Detects unsafe temperature settings and explicitly disabled safety controls.
  - Applies provider-aware checks for Google, Bedrock, and Azure model safety settings.

- **Workflow Template Analysis**
  - Detects missing approval gates, insecure defaults, capability sprawl, and missing validation.

- **Deep MCP Analysis**
  - Adds per-tool broad-permission analysis.
  - Detects resources that may expose sensitive data.
  - Detects insecure MCP transports.

- **Framework Coverage**
  - Adds early-preview adapters for Claude Code, Google ADK, Mastra, Haystack, LlamaIndex, Dify, and n8n.
  - SafeAI now includes 15 built-in framework parsers.

- **Capability Diff**
  - Compares the current normalized capability inventory with a previous JSON report.
  - Use `safeai scan <directory> --baseline previous-report.json`.

### Stabilization Improvements

- Parser registry now supports installed third-party parsers through the `safeai.parsers` entry-point group.
- Duplicate parser names and invalid parser interfaces are rejected safely.
- Component paths are normalized to scan-relative paths for portable reports.
- Component extraction diagnostics are exposed in scan reports.
- Dify and n8n detection was tightened to reduce generic configuration false positives.
- Framework dependency extraction includes the new early-preview frameworks.
- README, framework support documentation, roadmap, and release metadata now distinguish established and early-preview adapters.

### Verification

- 51 automated tests passing.
- Ruff checks passing.
- Wheel and source distribution build successfully.

### Known Limitations

- The seven new framework adapters are early-preview integrations with limited framework-specific depth.
- Capability diff compares serialized static inventories; it does not infer runtime behavior.
- JavaScript/TypeScript source analysis remains limited.
- Runtime prompt injection, jailbreak, hallucination, and tool execution testing remain outside the scope of SafeAI.

## v1.0.0-beta (2026-07-14)

Initial beta release of SafeAI — the Static AI Capability & Risk Analyzer for AI agent codebases.

### Features

- **Multi-Framework Scanning**
  - LangGraph, CrewAI, LangChain, Semantic Kernel, OpenAI Agents
  - Microsoft Agent, Azure AI Foundry, Bedrock Agent
  - Automatic framework detection (AST + config + dependency analysis)

- **Prompt Injection Detection**
  - Direct user input interpolation into prompts (LLM01)
  - Missing delimiters between system and user content
  - System prompt leakage detection
  - Role override / instruction override attempts

- **Capability Analysis**
  - Shell execution, filesystem, HTTP, database, code execution
  - Autonomous agent loop detection
  - OWASP LLM06 (Excessive Agency) coverage

- **Data Leakage Detection**
  - Hardcoded API keys, tokens, passwords
  - Environment variable references to secrets

- **MCP (Model Context Protocol) Analysis**
  - Configuration discovery across project files
  - Schema validation (v1.0, v1.1)
  - Authentication and permissions gap detection
  - Endpoint exposure and secret detection

- **Trust Score**
  - Deterministic, reproducible risk scoring (0–100)
  - 7 risk categories with configurable weights
  - Confidence-weighted findings

- **Report Output**
  - Terminal (human-readable summary)
  - JSON (machine-readable)
  - SARIF 2.1.0 (GitHub Advanced Security compatible)
  - HTML (self-contained interactive report)

- **Custom Rules**
  - User-defined YAML rule overrides via `--rules`
  - Merge with built-in rules

- **Exit Code Integration**
  - Configurable `--fail-on` threshold for CI/CD pipelines

### Known Limitations (Beta)

- Dynamic prompt injection at runtime is not detectable via static analysis
- Framework detection is heuristic-based; some complex configurations may not be detected
- Python-only source analysis (JavaScript/TypeScript agent code not yet supported)
- MCP analysis supports v1.0 and v1.1 schemas only
- Dependency scanning is framework-agnostic (name/version extraction only; no CVE matching)

### Installation

```bash
pip install git+https://github.com/ikaruscareer/SafeAI.git
```

### Quick Start

```bash
safeai scan /path/to/project
safeai scan /path/to/project --json report.json
safeai scan /path/to/project --html report.html --fail-on medium
```
