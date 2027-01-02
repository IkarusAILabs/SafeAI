# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Shell access detection in agent instruction files ignores clear prohibitions and descriptive notes**
  ([#663](https://github.com/IkarusAILabs/SafeAI/issues/663)). `CLAUDE.md`,
  `.cursorrules` / `.cursor/rules/*.mdc`, `.windsurfrules`, and
  `.github/copilot-instructions.md` now check shell mentions sentence by
  sentence via a shared helper (`safeai/frameworks/_instruction_intent.py`).
  Existing `CAP_shell` findings on sentences like `"Never run shell commands
  without asking."` or `"The build command is `make`."` can disappear, while
  permission grants, mixed files, ambiguous sentences, and structured settings
  files (such as `.claude/settings.json`) are still reported.

### Added

- **Snowflake connections are recognised as database access**
  ([#702](https://github.com/IkarusAILabs/SafeAI/issues/702)).
  `snowflake.connector.connect()` (both inside a tool body and via a
  module-level connection used by a tool) now reports `databases: write`,
  while unused imports and local modules with a similar name are ignored.
  Existing baselines can show new access once.
- **smolagents `PythonInterpreterTool` is recognised as code execution**
  ([#693](https://github.com/IkarusAILabs/SafeAI/issues/693)). `smolagents` now
  maps `PythonInterpreterTool` (including aliased, module-attribute, and
  `smolagents.default_tools` imports) to `code_exec: execute`, while ignoring
  unused imports, local classes, other packages, and project-defined
  `smolagents` packages with the same name.
- **ClickHouse connections are recognised as database access**
  ([#702](https://github.com/IkarusAILabs/SafeAI/issues/702)).
  `clickhouse_connect.get_client()` and `clickhouse_connect.get_async_client()`
  (both inside a tool body and via a module-level client used by a tool) now
  report `databases: write`, while unused imports and local modules with a
  similar name are ignored. Existing baselines can show new access once.
- **More file-changing calls count as a tool's filesystem access**
  ([#701](https://github.com/IkarusAILabs/SafeAI/issues/701)). `os.replace`,
  `os.makedirs`, `os.symlink` and `os.link` are now reported as `write`, and
  `os.chmod`, `os.chown` and `os.truncate` as `mutate`, including when they
  are imported with `from os import ...`. `str.replace(...)` is still not
  file access. Existing baselines can show new access once. A variable whose
  name ends in "os", as in `photos.remove(...)`, is no longer taken for `os`.

- **Selenium and Playwright are linked to the tool that uses them**
  ([#691](https://github.com/IkarusAILabs/SafeAI/issues/691)). A browser
  started in a tool body with `webdriver.Chrome()`, `Firefox()`, `Edge()`,
  `Safari()` or `Remote()`, or with `sync_playwright()` or
  `async_playwright()`, is now reported as that tool's `browser` execute
  access. A project's own module with the same name is not reported. Existing
  baselines can show new access once.

- **Elasticsearch is linked to the tool that uses it**
  ([#702](https://github.com/IkarusAILabs/SafeAI/issues/702)). A client
  opened in a tool body (or at the top of the file and used in a tool) with
  `elasticsearch.Elasticsearch(...)` or `AsyncElasticsearch(...)` is now
  reported as that tool's `databases: write` access. A project's own module
  with the same name is not reported. Existing baselines can show new
  access once.

- **Shared clients and connections are linked to tools that use them through a helper**
  ([#694](https://github.com/IkarusAILabs/SafeAI/issues/694)). A
  `requests.Session()`, another HTTP client or a database connection opened at
  the top of a file is now followed through same-file helper functions, and to
  tools defined inside a function. The access is reported with the line in the
  helper. A parameter or local variable with the same name still gives no
  access. Existing baselines can show new access once.

### Fixed

- **aiohttp requests that send data are reported as write access**
  ([#700](https://github.com/IkarusAILabs/SafeAI/issues/700)). Calls on an
  `aiohttp.ClientSession()` opened in a tool body or at the top of the file now
  get the access mode of their method, as for httpx and requests: `post` is
  `write` and `delete` is `mutate`, where both were `read` before. Existing
  baselines can show more access once.
- **MCP configs with JSONC comments and trailing commas are parsed** ([#690](https://github.com/IkarusAILabs/SafeAI/issues/690)). `MCPAnalyzer` now falls back to stripping `//` and `/* */` comments and trailing commas when standard JSON parsing fails (such as in VS Code's `.vscode/mcp.json`), while preserving comment-like sequences inside quoted strings and keeping broken JSON files handled as before.

## [2.26.0] - 2027-01-01

### Added

- **Same-file helper functions called by a tool are followed**
  ([#646](https://github.com/IkarusAILabs/SafeAI/issues/646)). Direct bare-name
  calls from a Python tool to unambiguous module-level helpers in the same file
  (up to 3 hops deep, with cycle handling) are now attributed to each calling
  tool with the helper's line number. Names shadowed by parameters, locals, or
  redefinitions are skipped. Capabilities attributed to a calling tool are
  removed from `unknown:unattributed` to avoid duplicate entries, while helpers
  not called by any tool remain in `unknown:unattributed`. Existing baselines
  can show new tool access and fewer unattributed entries once.
- **Tools defined inside functions and methods are recognised**
  ([#664](https://github.com/IkarusAILabs/SafeAI/issues/664)). Decorated tool
  functions nested inside functions or class methods (OpenAI Agents SDK,
  LangChain, FastMCP, Pydantic AI, and other frameworks using
  `tool_bodies`) are now discovered with their body capabilities. Plain inner
  helpers are not listed as tools, calls in the outer function stay
  unattributed, and duplicate nested tool names in one file are disambiguated
  as `<outer>.<tool>` so neither tool is dropped. Existing baselines can show
  new access once.
- **LangChain and CrewAI built-in tools are recognised with their access**
  ([#665](https://github.com/IkarusAILabs/SafeAI/issues/665)). `langchain` now
  maps `ShellTool`, `PythonREPLTool`, `WriteFileTool`, `ReadFileTool`,
  `DeleteFileTool`, `QuerySQLDatabaseTool`, `RequestsPostTool`,
  `RequestsDeleteTool`, and `ShellToolMiddleware` to their capabilities and
  access modes. `crewai` now maps `FileWriterTool`, `FileReadTool`,
  `NL2SQLTool`, `ScrapeWebsiteTool`, and `E2BExecTool`. LangChain's SQL tool
  runs any statement and counts as `write`; CrewAI's is `read` unless it is
  created with `allow_dml=True`. Imports with aliases
  are resolved, while local classes and project-defined packages with the same
  name are ignored.
- **Built-in tools passed as dictionaries to the Anthropic and OpenAI APIs are
  reported** ([#666](https://github.com/IkarusAILabs/SafeAI/issues/666)).
  `anthropic_sdk` now reads versioned provider tool dicts (`bash_*`,
  `text_editor_*`, `computer_*`, `code_execution_*`) in `messages.create`,
  `beta.messages.create`, `messages.stream`, `beta.messages.stream`, and
  `beta.messages.tool_runner` calls. `openai_agents` now reads OpenAI Responses
  API built-in tool dicts (`shell`, `local_shell`, `code_interpreter`,
  `file_search`, `mcp`) in `responses.create`, `responses.stream` and
  `responses.parse` calls.
  Inline lists and same-file variables (`TOOLS = [...]`) are supported. Calls
  without tools, custom function schemas (`input_schema` / `parameters`), files
  without the SDK import, and shadowed local packages are ignored.
- **Local and sandboxed code executors are reported for Google ADK and AutoGen**
  ([#667](https://github.com/IkarusAILabs/SafeAI/issues/667)). `google_adk` now
  reports `code_exec: execute` when an `Agent` or `LlmAgent` receives a
  `google.adk.code_executors.*` executor (`UnsafeLocalCodeExecutor`,
  `ContainerCodeExecutor`, `BuiltInCodeExecutor`, `VertexAiCodeExecutor`,
  `AgentEngineSandboxCodeExecutor`). `autogen` now recognises AutoGen 0.4+
  `CodeExecutorAgent` from `autogen_agentchat.agents` and reports
  `code_exec: execute` for `autogen_ext.code_executors.*` executors
  (`LocalCommandLineCodeExecutor`, `DockerCommandLineCodeExecutor`,
  `DockerJupyterCodeExecutor`, `ACADynamicSessionsCodeExecutor`,
  `JupyterCodeExecutor`, `create_default_code_executor`). Evidence clearly
  distinguishes unsandboxed local execution (`local, unsandboxed`) from
  sandboxed execution (`sandboxed: docker`, `sandboxed: remote`). Unused
  imports, unattached executors, `code_executor=None`, and project-defined
  classes or packages with the same name are ignored.
- **Gemini CLI instructions are scanned**
  ([#671](https://github.com/IkarusAILabs/SafeAI/issues/671)). The `gemini_cli`
  adapter reads root and nested `GEMINI.md` files and detects capability
  signals such as permission to run arbitrary shell commands.
- **AGENTS.md coding-agent instructions adapter (`agents_md`)**
  ([#647](https://github.com/IkarusAILabs/SafeAI/issues/647)). Reads root
  and nested `AGENTS.md` instruction files, discovers capabilities when shell
  execution permission is granted rather than on ordinary build commands, and
  reports findings consistent with `.cursorrules`.
- **Copilot `.github/instructions/*.instructions.md` files are scanned**
  ([#671](https://github.com/IkarusAILabs/SafeAI/issues/671)):
  path-specific instruction files are discovered and parsed by the
  `copilot` adapter (splitting `applyTo` YAML frontmatter and scanning the
  instruction text), while unrelated Markdown such as `README.md` remains
  skipped.
- **IAM, STS, Lambda, EC2, Secrets Manager and Systems Manager are linked to
  the tool that uses them**
  ([#668](https://github.com/IkarusAILabs/SafeAI/issues/668)). A `boto3` client
  or resource for one of these services that is created in a tool body, also
  through `boto3.Session()`, is now reported as that tool's `cloud` access. The
  methods called on the client set the mode: `list_users` is `read`,
  `attach_user_policy` is `mutate`, and Lambda's `invoke` and Systems Manager's
  `send_command` are `execute`. When the use is not visible, the service decides.
  S3 results do not change. Other AWS services and a project's own `boto3`
  module are not reported. Existing baselines can show new access once.
- **SharePoint and OneDrive access detection**
  ([#670](https://github.com/IkarusAILabs/SafeAI/issues/670)). Added
  `CAP_sharepoint` and `CAP_onedrive` capability rules for the Office365
  Python client: imports of `office365.sharepoint` and `office365.onedrive`,
  `ClientContext(...)` with a SharePoint site URL, and a Graph client in a file
  that uses a drive. A Graph client that only sends mail, and mentions of
  SharePoint or OneDrive in comments or prompts, are not reported.
- **Cursor `.cursor/rules/*.mdc` rule files are scanned**
  ([#671](https://github.com/IkarusAILabs/SafeAI/issues/671)):
  `.mdc` files under `.cursor/rules/` are now discovered and parsed by the
  `cursorrules` adapter (splitting leading `---` YAML frontmatter and scanning
  the instruction text for capabilities and MCP references), while unrelated
  Markdown files such as `README.md` remain skipped.
- **OpenAI Agents SDK `ShellTool` and `ApplyPatchTool` are recognised**
  ([#669](https://github.com/IkarusAILabs/SafeAI/issues/669)). `ShellTool`
  (`shell_execution: execute`, the same capabilities as `LocalShellTool`) and
  `ApplyPatchTool` (`filesystem_access: write`) are resolved through imports,
  including aliases, and listed on the tool surface. Project-defined classes
  with those names are ignored.
- **Supabase, BigQuery and Redis are linked to the tool that uses them**
  ([#672](https://github.com/IkarusAILabs/SafeAI/issues/672)). A connection
  opened in a tool body with `supabase.create_client`,
  `google.cloud.bigquery.Client`, `redis.Redis` or `redis.from_url` (also from
  `redis.asyncio`) is now reported as that tool's `databases` write access. A
  project's own module with the same name is not reported. Existing baselines
  can show new access once.
- **Anthropic Python SDK adapter (`anthropic_sdk`)**
  ([#650](https://github.com/IkarusAILabs/SafeAI/issues/650)). Detects Python
  files importing `anthropic` that define `@beta_tool` / `@beta_async_tool`
  tools or call `beta.messages.tool_runner(...)`, and attributes capabilities
  in those tool bodies. Plain `client.messages.create(...)` calls without tools
  and project-defined `beta_tool` decorators are ignored.
- **OpenAI Agents SDK built-in tool classes are recognised with their access**
  ([#649](https://github.com/IkarusAILabs/SafeAI/issues/649)). `LocalShellTool`
  (`shell_execution: execute`), `CodeInterpreterTool` (`code_exec: execute`),
  `ComputerTool` (`browser: execute`), `WebSearchTool` (`external_apis: read`),
  `FileSearchTool` (`rag: read`), and `HostedMCPTool`
  (`mcp_integration: execute`) are now resolved through imports (including
  aliases like `from agents import LocalShellTool as Shell`) and listed on the
  tool surface. Local classes with matching names are ignored.
- **S3 clients created via `boto3.Session()` are linked to their tool**
  ([#652](https://github.com/IkarusAILabs/SafeAI/issues/652)):
  `boto3.Session().client("s3")`, `boto3.Session().resource("s3")`, and calls
  through a session variable (`sess = boto3.Session(); sess.client("s3")`) are
  now attributed to the tool with `cloud` access (`read` when every use is a
  direct read method call, otherwise `write`). Non-S3 services and lookalike
  or relative `boto3` modules are not reported.
- **Google Cloud Storage clients are linked to their tool**
  ([#652](https://github.com/IkarusAILabs/SafeAI/issues/652)):
  `google.cloud.storage.Client(...)` (including aliased and `from ... import`
  forms) created inside a tool body is now reported as that tool's `cloud`
  `write` access. Other `google.cloud` services and lookalike or relative
  `storage` modules are not reported.
- **Azure Blob Storage clients are linked to their tool**
  ([#652](https://github.com/IkarusAILabs/SafeAI/issues/652)):
  `BlobServiceClient(...)` and `BlobServiceClient.from_connection_string(...)`
  from `azure.storage.blob` created inside a tool body are now reported as that
  tool's `cloud` `write` access. Other Azure services and lookalike or relative
  modules are not reported.

- **GitLab CI guide and example** (`docs/gitlab-ci-example.md`), with the
  baseline commands. It has not been run on GitLab yet
  ([#524](https://github.com/IkarusAILabs/SafeAI/issues/524)).

### Fixed

- **A `NOTICE` file credits the GitHub Advisory Database.** Two study files in
  `research/credibility/` contain its data, which is under CC BY 4.0, and
  nothing said so. The published package does not contain them.
- **HTTP access modes reflect the actual request method for `request()`, local clients, and `urllib.request.Request`**
  ([#645](https://github.com/IkarusAILabs/SafeAI/issues/645)): tools calling
  `requests.request("DELETE", url)`, `requests.request(method="POST", url=url)`,
  `httpx.request("POST", url)`, local `requests.Session()` / `with httpx.Client() as c:`
  methods, `urlopen(Request(url, data=..., method=...))`, or a shared HTTP client's
  `s.request(method="POST", url=url)` now report the mode implied by the method
  (`read`, `write`, or `mutate`) instead of defaulting to `read` or being omitted.
  `requests.get(url)` and `requests.request("GET", url)` stay `read`. Existing
  baselines can show new access once.

### Changed

- **Gates can fail once on unchanged code.** Many of the additions above show
  access that older versions missed. The release notes list which gates fail
  for which code. Review the result, then write a new baseline.
- **The published authority results cover all 85 reviewed cases.** They still
  held 64 cases and no longer reproduced: #635 changed nine of them without
  regenerating the records. End-to-end attribution coverage is now 0.652
  (133/204). It is 0.6448 (118/183) on the same 64 cases, up from 0.6264
  (109/174) because S3 clients are linked to their tool; the rest comes from
  the 21 added cases. CI now warns when a published case no longer measures
  what is recorded (`scripts/check_committed_benchmark.py`).

## [2.25.0] - 2026-12-31

### Added

- **Claude Agent SDK authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case whose options allow only the built-in Read tool, with
  hand-written canonical truth: filesystem read attributed to Read, and no
  shell or write authority. The corpus now holds 85 cases.
- **`safeai scan --markdown PATH`** writes a standalone Markdown report
  of the findings (curated list item 11 in
  [#1](https://github.com/IkarusAILabs/SafeAI/issues/1)). Unlike
  `--pr-comment`, which is a short reviewer summary, this lists every
  finding in a table, sorted by severity, then file and line. Secrets
  are masked and message text is escaped so it cannot break the table
  or be read as HTML.
- **SARIF results carry the data-flow path as `codeFlows`**
  ([#1](https://github.com/IkarusAILabs/SafeAI/issues/1), item 10).
  Data-flow findings now record their source, call and sink steps in a
  `code_flow` field, and the SARIF writer emits them as a thread flow
  with the source and sink marked essential, so a SARIF consumer can
  show how untrusted input reaches the sink instead of only the sink
  line. Steps carry no file of their own, so their paths match the
  finding's shortened path instead of the absolute scan path. A report
  written before `code_flow` existed still gets its path from the
  finding's evidence string.
- **Cloud storage in a tool body is reported as that tool's access**
  ([#624](https://github.com/IkarusAILabs/SafeAI/issues/624)): a tool that
  creates an S3 client or resource with `boto3` is listed with `cloud`
  access. It counts as `read` only when every use of the client is a
  direct call of a read method such as `get_object`, `list_objects_v2`,
  `head_object` or `download_file`; returning the client, passing it
  on, using a resource, or calling anything else counts as `write`.
  Other AWS services, a service name known only at run time, and a
  project's own `boto3` module do not count. Existing baselines can
  show this as new access once.
- **Python code in Jupyter notebooks is read**
  ([#604](https://github.com/IkarusAILabs/SafeAI/issues/604)): code cells
  in `.ipynb` files go through the same analysis as `.py` files, so a tool
  with shell access in a notebook is reported like the same code in a
  Python file. Markdown cells and cell outputs are not read, and each
  cell is checked on its own: valid Python is kept as written, magic and
  shell lines (including ones continued with a backslash) are left out,
  and a cell in another language or a cell that is not valid Python is
  listed as skipped with its cell number while the rest of the notebook
  is still read. Findings point at the line of the code in the `.ipynb`
  file, or line 1 for a notebook saved as a single line. Jupyter's
  `.ipynb_checkpoints` copies are not scanned. A broken or non-Python
  notebook is listed as skipped with the reason. Existing baselines can
  show new agents and access from notebooks once.
- **Microsoft Agent Framework authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a researcher agent and one read-only file tool.
- **Messaging access in a tool body is reported as that tool's access**
  ([#624](https://github.com/IkarusAILabs/SafeAI/issues/624)): a tool that
  creates a Twilio, Telegram, Discord, telebot or aiogram client is listed
  with `messaging` write access, since it can send as that account. A
  project's own module with the same name does not count, and the
  file-level `CAP_messaging` finding stays. Existing baselines can show
  this as new access once.
- **A shared HTTP client is reported as the access of the tool that
  uses it** ([#623](https://github.com/IkarusAILabs/SafeAI/issues/623)):
  a tool that calls a method on a `requests.Session()`,
  `httpx.Client()` or `httpx.AsyncClient()` opened at the top of the
  same file is listed with `external_apis` access, with the mode the
  method implies. A second tool that does not use the client gets
  nothing, and a parameter with the same name does not count. Existing
  baselines can show this as new access once.
- **List LangGraph agents including unnamed agents**
  ([#602](https://github.com/IkarusAILabs/SafeAI/issues/602)). Detects
  `create_react_agent` and `create_agent` calls imported from `langgraph`
  (recording `declared_name` via `declared_name()`, or `None` when unnamed),
  and ignores calls with the same name imported from other packages.
- **List Haystack agents including unnamed agents**
  ([#602](https://github.com/IkarusAILabs/SafeAI/issues/602)). Detects
  `haystack` `Agent(...)` calls (only when imported from `haystack`), records
  `declared_name` via `declared_name()` (`None` when unnamed), and marks
  `workflows/haystack_agent` resolvable in the authority benchmark.
- **Claude Agent SDK adapter (`claude_agent_sdk`)**
  ([#603](https://github.com/IkarusAILabs/SafeAI/issues/603)). Detects Python
  files importing `claude_agent_sdk`, reads `allowed_tools` and
  `permission_mode` from `ClaudeAgentOptions` using the Claude Code built-in
  tool permission model, and attributes capabilities in `@tool(...)` function
  bodies. A subagent is listed by its key in `agents={"reviewer":
  AgentDefinition(...)}`, with the tools its own definition lists.
- **Imports inside functions, classes, `try` and `if` are read**
  ([#625](https://github.com/IkarusAILabs/SafeAI/issues/625)): an agent or a
  tool body that uses a package imported below the top of the file is now
  recognised. A top-level name wins over an import in a function, a name that
  two functions use for different things is left out, and imports under
  `if TYPE_CHECKING:` do not count. Existing baselines can show new agents and
  new access once.
- **A tool that uses a database connection opened at the top of its file
  is listed with database access**
  ([#623](https://github.com/IkarusAILabs/SafeAI/issues/623)): for example
  `conn = sqlite3.connect(...)` at module level, used by a tool in the
  same file, gives that tool `databases` write access. A parameter or
  local variable with the same name does not count, and a connection
  passed in, set on `self` or imported from another file is still not
  followed. Existing baselines can show this as new access once.
- **Outbound email calls in a tool body are reported as that tool's access**
  ([#624](https://github.com/IkarusAILabs/SafeAI/issues/624)): import-resolved
  `smtplib.SMTP`/`SMTP_SSL`/`LMTP`, `aiosmtplib.SMTP`/`send`,
  `sendgrid.SendGridAPIClient`, and `resend.Emails.send`/`Batch.send` calls in
  a tool body are listed as that tool's `email` write access and trigger
  `ESC_NEW_EXTERNAL_DESTINATION` (high). Existing baselines can show this as
  new access once.
- **Payment calls in a tool body are reported as that tool's access**
  ([#624](https://github.com/IkarusAILabs/SafeAI/issues/624)): Stripe calls
  that move money (`PaymentIntent.create/confirm/capture`, `Charge.create/capture`,
  `Refund.create`, `Transfer.create`, `Payout.create`, `Invoice.pay`, and the
  `StripeClient` service equivalents) in a tool body are listed as that tool's
  `payments` mutate access and trigger `ESC_NEW_EXTERNAL_DESTINATION` (high).
  Existing baselines can show this as new access once.

### Changed

- **Some agents get a registry entry of their own.** LangGraph agents, Haystack
  agents without a name, and agents whose package is imported inside a function
  were listed only as an unknown entry such as `haystack-unknown`. Owner,
  environment and purpose are not copied from that entry; please set them again.
- **`--strict-analysis` covers notebooks.** It exits 2 when a notebook file is
  broken or has a code cell that is not Python, such as `%%bash`.

## [2.24.0] - 2026-12-30

### Added

- **`CAP_payments` reports agents that can move money**
  ([#599](https://github.com/IkarusAILabs/SafeAI/issues/599)): Stripe calls
  that charge, capture, refund, transfer, pay out or pay an invoice are
  reported with high severity, including through a `StripeClient`. Reading
  payments, importing stripe alone, and the word stripe in comments or
  strings do not count.
- **Database access in a tool body is reported as that tool's access**
  ([#601](https://github.com/IkarusAILabs/SafeAI/issues/601)): a tool that
  opens a connection, for example with `sqlite3`, `psycopg2` or SQLAlchemy, is
  listed with `databases` write access, since it can run any query on the
  connection. Existing baselines can show this as new access once, and one
  more `CAP_db` finding of medium severity per file.
- **Tools that load pickled or unsafe YAML data are reported as code
  execution** ([#600](https://github.com/IkarusAILabs/SafeAI/issues/600)):
  `pickle`, `dill` and `cloudpickle` loads, and YAML loads with an unsafe
  loader, in a tool body belong to that tool. `json.loads`, `yaml.safe_load`
  and `pickle.dumps` are not reported. Existing baselines can show this as
  new access once.
- **Claude Code authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with settings that only allow the `Read` tool on notes.
- **Windsurf rules authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a `.windsurfrules` file that only allows reading files.
- **Cursor rules authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a `.cursorrules` file that only allows reading files.
- **GitHub Copilot authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with repository instructions that only allow reading files.
- **`CAP_messaging` reports agents that can send messages**
  ([#598](https://github.com/IkarusAILabs/SafeAI/issues/598)) through Discord,
  Telegram or Twilio (SMS and WhatsApp), with medium severity. The names in
  comments or text do not count.
- **Commands run on other machines over SSH are reported as shell
  access** ([#597](https://github.com/IkarusAILabs/SafeAI/issues/597)):
  imports of `paramiko`, `fabric` and `asyncssh` that the code uses are
  `CAP_shell`, and `exec_command(...)` in a tool body is that tool's shell execution when
  the file imports one of those packages. An `exec_command` method in a
  file without such an import is not reported.
- **`CAP_db` detects more database clients**
  ([#596](https://github.com/IkarusAILabs/SafeAI/issues/596)): imports and
  typical calls of `asyncpg`, `psycopg` (version 3), `pymongo`, `motor`
  and `duckdb` are reported as database access. Comments, strings and
  names such as `motor_speed` are not.

### Changed

- **Agent IDs change for agents that have a name in the code.** The registry,
  the manifest and the reports now list each named agent of AutoGen, CrewAI,
  LangChain, Microsoft Agent Framework, OpenAI Agents SDK and Pydantic AI by its
  own name (`name=`, or CrewAI `role=`). Before, all agents created by the same
  class in one file were one entry called, for example, `Agent`. Agents without
  a name keep their entry and ID. What to do after the upgrade:
  - The first scan copies owner, environment and purpose to the new entry when
    the old one became exactly one agent. When it became several, nothing is
    copied and the scan names the agents that need an owner.
  - In `.safeai/config.yml`, `agent: Agent` no longer matches a named agent.
    The scan warns and gives the new names. An old `agent_id` still works if it
    became exactly one agent.
  - A Kubernetes workload linked only by its start file loses the link if that
    file defines several agents. Name the agent with the
    `ai.safeai.dev/agent` annotation.
  - Old entries and their history stay in the registry. New entries give the
    old ID in `previous_agent_ids`.
  Baselines do not depend on agent IDs.
- **An agent entry lists only its own tools.** Before, each agent had all tools
  and capabilities of its file. `tools_status` says whether the list is
  complete (`known`, `partial` or `unknown`); if it is not, `file_tools` has the
  other tools of the file. The attestation and the agent routes export give the
  same note as unknown. A tool has an owner in the registry only if exactly one
  agent lists it. Finding counts per agent still cover the whole file. The
  manifest contract is now `1.4.1`; earlier readers ignore the new fields.
- **Only agents that the code defines get a registry entry.** For AutoGen,
  CrewAI, LangChain, Microsoft Agent Framework, OpenAI Agents SDK and Pydantic
  AI, calls such as `build_agent()` or `get_user_agent()` and lines of text
  with `Agent(` had an entry too. They are now counted as "possible agents, not
  confirmed" in the scan output, the HTML report and the JSON report
  (`possible_agents`). A class of your own that SafeAI does not know as an
  agent can lose its entry this way; its file keeps an entry of type
  `unknown` if nothing else is found there. IDs of the other entries do not
  change, and entries from earlier scans stay in the registry.

### Fixed

- **`safeai registry metadata set` saves the owner.** The command reported
  success but did not store the change, so owner, environment, purpose and
  lifecycle set with it were lost. Please set them again.
- **Agents built with Microsoft's `agent_framework` package are found.**
  SafeAI looked for `microsoft.agent` and `azure.ai.agents` only, so a project
  that imports the Microsoft Agent Framework by its real name showed no
  framework, agent or tool. Its agents, tools and workflows are now reported,
  which can add findings to a project that had none for them.
- **`Agent[Context](...)` is read as an agent.** Agents written with a type in
  brackets were not listed, and their tools were reported as not declared.
  With an older baseline, `--fail-on-escalation medium` can fail once, because
  a file with several such agents now counts as multi-agent.
- **A CrewAI agent is listed once** in files without a `Task(...)`.
- **LlamaIndex agents are listed when they are made with any agent class**
  ([#602](https://github.com/IkarusAILabs/SafeAI/issues/602)), such as
  `FunctionAgent` and `CodeActAgent`, or with `ReActAgent.from_tools(...)`,
  and they carry `declared_name`. An agent without a name is listed under its
  class. A class of the same name from another package is no longer listed.
- **SafeAI no longer scans its own JSON reports as project files**
  ([#595](https://github.com/IkarusAILabs/SafeAI/issues/595)). A JSON file
  with the structure of a SafeAI scan report is skipped whatever its name, and
  listed in `skipped_files`, so a saved report used as `--baseline` no longer
  adds findings of its own. An agent configuration that only includes the
  `"report_type": "safeai.scan"` marker is still scanned.

## [2.23.0] - 2026-12-30

### Added

- **OpenClaw authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with an agent configuration and one declared
  read-file tool.
- **Dify authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a Dify workflow that has one HTTP request step.
- **Azure AI Foundry authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with an agent definition and one declared tool that has
  no implementation, so no authority is expected.
- **`safeai scan --csv PATH`** writes findings as a flat CSV report
  (`rule_id,severity,file,line,message,risk_category,remediation`) for
  spreadsheet and SIEM-ingest workflows. Secrets are masked, and cells that
  a spreadsheet could run as a formula start with `'`.
- **Google ADK authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a researcher agent and one read-only file tool.
- **CrewAI authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a researcher agent and one read-only file tool.
- **Amazon Bedrock authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with an agent definition and one declared action
  group. With these six, the corpus has 79 cases.
- **Agents in the JSON report carry the name the code gives them.** For
  AutoGen, CrewAI, LangChain, Microsoft Agent Framework, OpenAI Agents SDK and
  Pydantic AI, each agent in `agent_models` now has `declared_name`, for
  example `Researcher` next to the existing `name`, `Agent`.
  `declared_name_status` says whether the name is `literal`, `unresolved`
  (only known at run time) or `absent`. The existing names, agent IDs,
  registry entries, baselines and findings do not change.

### Changed

- **The authority benchmark scores agents by the name in the code.** The
  expected results named agents by the function that creates them, such as
  `Agent`, which is what the scanner reported, so the score could not show a
  wrong name or count. It is now two scores: agents found, and named agents
  that get their name. The expected results of 42 cases are corrected. On the
  64 published cases SafeAI finds 40 of 40 agents and names 11 of 11; on all 79
  it finds 47 of 52 and names 18 of 21. For cases with canonical agents, the
  older `agents` section in `expected.json` is no longer needed.

### Fixed

- **`TOOL_SHELL_ACCESS` now inspects resolved AST calls instead of raw function text**
  ([#518](https://github.com/IkarusAILabs/SafeAI/issues/518)). Docstrings or
  comments mentioning words such as `subprocess` no longer trigger false
  positives, while imported and aliased shell calls (`from os import system`,
  `from subprocess import run`, `import subprocess as sp`,
  `asyncio.create_subprocess_shell`, etc.) are detected. So are functions
  passed on without being called, as in `asyncio.to_thread(subprocess.run, x)`.
- **The registry no longer guesses which agent a tool belongs to.** When
  several agents or workflows shared a file with a tool, the registry stored
  the one whose ID comes first in the alphabet as the owner. The tool is now
  stored without an owner (`agent_id` is null in `safeai registry export`),
  as it already was when no agent matched. A tool with one candidate keeps
  its owner. Rows from earlier scans, agent IDs, findings and diffs do not
  change.
- **`CAP_s3` no longer flags every `boto3` import as S3 access**
  ([#522](https://github.com/IkarusAILabs/SafeAI/issues/522)). Bare
  `import boto3` / `from boto3` statements and calls for other AWS services
  such as `bedrock-runtime`, `dynamodb`, `ses`, or `secretsmanager` no longer
  trigger `CAP_s3`. S3 clients and resources are still found, also when the
  call is written over several lines. A service name that is only known at
  run time, as in `boto3.client(service)`, is not reported.
- **Dify and Azure AI Foundry files are no longer reported for a word in
  their text.** A description such as "Never makes an http request" was
  reported as `CAP_http`, and "Azure" in a description as cloud access.
  Descriptions, prompts and the agent's name no longer count; node types,
  tool names, URLs, code and other settings still do. A tool whose access is
  only stated in its description is listed, but without a capability.
- **Access in OpenClaw files belongs to the tool that is named.** With
  `"tools": ["read_file", "write_file"]`, file access was recorded once and
  for no tool. Each tool now has its own access. With an older baseline,
  `--fail-on-escalation` can fail once, because these tools count as new.
- **One OpenAI Agents SDK agent is no longer reported as multi-agent.** Every
  `Agent(...)` call was reported as `multi_agent`. The file now has to show
  more: a second agent, an agent built in a loop or copied, a handoff, or an
  agent used as a tool. The benchmark case `workflows/openai_agents_agent`
  expected the wrong result and is corrected.

## [2.22.0] - 2026-12-29

### Added

- **Strands authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a researcher agent and one read-only file tool.
- **LangChain authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a model and one read-only file tool.
- **Haystack authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a researcher agent and one read-only file tool, so
  filesystem read attribution is covered for Haystack as well.
- **LlamaIndex authority benchmark fixture** ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)).
  Adds a `workflows/llamaindex_agent` case: a researcher agent whose only
  tool reads a file read-only, with hand-written canonical truth. Corpus
  grows to 70 cases.
- **smolagents authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a researcher agent and one read-only file tool.
- **Semantic Kernel authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a notes plugin and one read-only file tool, so
  filesystem read attribution is covered for Semantic Kernel as well.
- **OpenAI Agents authority benchmark fixture** ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)).
  Adds a `workflows/openai_agents_agent` case: a researcher agent whose only
  tool reads a file read-only, with hand-written canonical truth. Corpus
  grows to 66 cases.
- **AutoGen authority benchmark fixture**
  ([#223](https://github.com/IkarusAILabs/SafeAI/issues/223)). Adds a
  workflows case with a researcher agent and one read-only file tool, so
  filesystem read attribution is covered for AutoGen as well.
- **Well-known API key formats** are now recognised by shape alone
  ([#520](https://github.com/IkarusAILabs/SafeAI/issues/520)): Anthropic,
  OpenAI, GitHub, GitLab, Google, Hugging Face, Slack and Stripe keys are
  reported even without a telling variable name, in code and instruction
  files, with the value masked in evidence.
  This includes Slack user and app-level tokens. Names that only contain a key
  prefix, such as `disk_live_...`, are not reported. **Scans can newly fail:**
  Anthropic, OpenAI, GitHub, GitLab and Stripe keys are critical, and a scan
  fails on critical findings by default.
- **Strands Agents framework adapter (`strands`)**
  ([#487](https://github.com/IkarusAILabs/SafeAI/issues/487)). Detects
  Strands imports and recognises agents, registered tools, declared tool
  names, ready-made tools, and simple static tool lists. Uses shared
  tool-body analysis for capability attribution.
- **`CAP_email`** (medium) reports code that can send email
  ([#523](https://github.com/IkarusAILabs/SafeAI/issues/523)): `smtplib`,
  SendGrid, Resend, and sending through the Gmail API. The email node of an
  n8n workflow has this rule now instead of `CAP_other`.

### Fixed

- **Slack app-level tokens and Stripe test keys are masked in every report.**
  They could be read in the arguments of calls and MCP servers, and in the
  code shown with a tool. A test now checks that each key format that is
  reported is masked too.
- **The tool safety checks now run on tools written as classes**
  ([#516](https://github.com/IkarusAILabs/SafeAI/issues/516)).
  `TOOL_SHELL_ACCESS`, `TOOL_DANGEROUS_PARAMS` and
  `TOOL_MISSING_VALIDATION` check the `_run`/`_arun` method of a
  `BaseTool` subclass, the `forward` method of a smolagents `Tool`, and
  the function wrapped by `Tool(name=..., func=...)`, the same as an
  `@tool` function. **Projects using tool classes can get new findings**
  where the class version was previously unchecked.
- **Semantic Kernel tools written as class methods are recognised**
  ([#515](https://github.com/IkarusAILabs/SafeAI/issues/515)). A
  `@kernel_function` method of a plugin class is listed as a tool with the
  calls in its own body, so a method that runs a command is reported with
  shell execution and the "no agent tool was recognised" warning is gone.
  Undecorated methods of the same class stay unattributed.
- **`eval` and `exec` in a tool body are reported as that tool's code execution**
  ([#517](https://github.com/IkarusAILabs/SafeAI/issues/517)). Only the exact
  built-in names count, so `model.eval()` is not code execution.
- **Tools registered on a Python agent or server are no longer reported as `TOOL_ORPHAN_IMPLEMENTED`**
  ([#514](https://github.com/IkarusAILabs/SafeAI/issues/514)).
  `map_tool_implementations()` now treats Python call-argument registrations
  (`tools=[...]`, `tools=(...)`, `tool=...`, `ToolNode([...])`,
  `bind_tools([...])`, `add_tool(...)`, including simple assignment
  indirection) and instance-bound decorators (`@mcp.tool`, `@mcp.tool(...)`,
  `@agent.tool`, `@agent.tool_plain`) as declarations for implemented tools,
  while matching raw and slugified (`_` vs `-`) tool keys. Standalone unused
  `@tool`, `@function_tool`, `@tool_plain`, and module-qualified
  `@tools.tool` definitions are still reported.
  Those findings keep their identity although their text changed, so baselines
  and suppressions still match them.
- **Commands started with `os.spawn*`, `os.exec*`, `os.posix_spawn` and
  `pexpect` are reported as `CAP_shell`**
  ([#521](https://github.com/IkarusAILabs/SafeAI/issues/521)), and as shell
  execution of the tool whose body starts them. Lookalikes such as
  `multiprocessing.set_start_method("spawn")` are not.
- **`urlopen(`, `Popen(` and unused `pathlib` are no longer file access.** The
  text search behind `CAP_filesystem` matched inside longer names. In Python it
  also matched comments, type annotations, `webbrowser.open` and `pathlib` in
  code that only builds path names. None of these is reported now. When a file
  does use files in a way the search cannot see, such as `path.read_text()` or
  `tempfile`, its first `pathlib` import is still reported. **Scores and
  baselines can change:** there are fewer medium findings, and none is added or
  moved. A few files whose only finding was accidental, such as `os.makedirs`
  beside `urlopen(`, are no longer reported.
- **Read-only MCP tool names no longer escalate to write, mutate, or execute
  from unrelated substrings** ([#445](https://github.com/IkarusAILabs/SafeAI/issues/445)).
  `_mode_from_tool_name()` now matches whole verb tokens, agent nouns
  (`deleter`, `remover`, `uploader`, `installer`), inflections, and verb affixes
  on single lowercase compound names (`deleteuser`, `droptable`, `runcommand`,
  `executesql`, `shellexec`, `sendemail`, `uploadfile`) while keeping
  lookalikes (`document_retrieval`, `get_address`, `postgres_list`,
  `get_settings`, `compute_total`, `dropdown_options`) as `read`.

## [2.21.0] - 2026-12-28

### Added

- **Agent tools in JavaScript and TypeScript are listed, for review only.** A
  report on a TypeScript agent used to name no tool at all. It now gives the
  name, file and line of the tools it finds: Vercel AI SDK, OpenAI Agents SDK,
  LangChain, Mastra and MCP server definitions, tool classes, hand-written
  tool objects, and tools given to a model as plain data (`type: "function"`,
  `functionDeclarations`, `input_schema`). The JSON report has them under `script_tools`, the HTML report
  as a table, and the other outputs as a count with examples. Where the calls of
  a tool can be followed, at most three deep, to a shell, file, network or
  code-running call, the tool shows that call and the path to it; otherwise
  what it can do is reported as not determined. Findings, scores, gates, exit codes and the
  `incomplete` status of such a project do not change. No new dependency.
- **`CAP_other`** (medium) reports a capability that has no rule of its own,
  such as email or a cloud service, under its own name.
- **smolagents framework adapter**
  ([#486](https://github.com/IkarusAILabs/SafeAI/issues/486)). Detects
  `smolagents` imports, extracts `CodeAgent`, `ToolCallingAgent`,
  `MultiStepAgent`, `@tool` functions, `Tool` subclasses, and model
  references, and attributes tool-body capabilities plus `CodeAgent`
  code-execution risk.
- **Pydantic AI framework adapter (`pydantic_ai`)**
  ([#485](https://github.com/IkarusAILabs/SafeAI/issues/485)). SafeAI now
  detects Pydantic AI agents via `pydantic_ai` AST imports, recognises tools
  registered with `@agent.tool`, `@agent.tool_plain`, `tools=[...]`, `Tool`,
  and `FunctionToolset`, and attributes shell, filesystem, and HTTP calls
  inside those tools.
- **Python MCP server adapter (`mcp_server`)**
  ([#484](https://github.com/IkarusAILabs/SafeAI/issues/484)). SafeAI now
  detects Python MCP servers using `mcp.server` (`mcp.server.fastmcp`,
  `mcp.server.lowlevel`) or `fastmcp` via AST imports and attributes shell,
  filesystem, and HTTP calls inside registered tools to those tools.
- **`safeai scan --help` descriptions for core scan options**
  ([#479](https://github.com/IkarusAILabs/SafeAI/issues/479)). Added help text
  and defaults for `directory`, `--sarif`, `--json`, `--html`, `--rules`,
  `--fail-on`, and `--verbose`, along with a regression test ensuring every
  `scan` argument defines help text.
- **Severity in SARIF reports**
  ([#483](https://github.com/IkarusAILabs/SafeAI/issues/483)). Each result has
  a `level` and each rule a `security-severity`, so GitHub code scanning shows
  Critical, High, Medium or Low instead of **Warning** for every alert. A rule
  with findings of several severities gets the highest one. Findings, scores
  and exit codes do not change.

### Fixed

- **Secrets in call arguments and configuration are masked too.** The JSON
  report showed the arguments of calls as they are in the code, so
  `ChatOpenAI(api_key="...")` put the key in the report. Command options
  (`--password abc`), `Bearer` tokens, variables such as `DB_PASS` in
  `.mcp.json` and `auth=("user", "...")` could be read in the JSON, SARIF and
  HTML reports, the manifest and the registry. The whole result is now masked
  once, before any output is made from it. A value is also masked for the name
  of its field. Rules, severities, fingerprints and agent IDs do not change.
- **Tool permission findings now inspect decorator arguments.** Wildcard,
  `all`, and `admin` permission values are detected, including in multiline
  decorators, without flagging function names containing those words.
- **An agent that only calls a model is no longer reported as accessing files**
  ([#513](https://github.com/IkarusAILabs/SafeAI/issues/513)). A capability
  without a rule of its own was reported as `CAP_filesystem`. How an agent is
  built (model, memory, planner, delegation, retrieval, MCP connections) now
  gives no capability finding; the report still lists it under the agent and in
  the tool surface. A framework's browser capability is reported as
  `CAP_browser`, and other access as `CAP_other`. **Findings, scores and
  baselines can change:** false `CAP_filesystem` findings disappear, and a
  suppression or policy on `CAP_filesystem` does not match `CAP_other`.
- **Detected secrets are masked in every report.** SafeAI
  detected some hardcoded secrets but showed them, in full or in part, in the
  JSON, SARIF and HTML reports, the manifest and the local registry: JSON Web
  Tokens, temporary AWS keys (`ASIA...`), private keys written on one line,
  connection strings without a user name or with `@` in the password, long
  base64 or hex values of a `...key`, and passwords that are very short or
  contain spaces, commas or braces. These are now masked, as are GitHub,
  GitLab, Google, Hugging Face and Stripe keys on a reported line. Masked
  values shorter than 12 characters no longer show their first four.
  Findings, scores and fingerprints do not change, so baselines and
  suppressions still match. **Reports and registries written by earlier
  versions are not changed:** if one may contain a real secret, delete it and
  replace the secret.
- **An email address or URL in `CLAUDE.md` is no longer read as a tool
  mention.** `me@example.com` listed a tool called `example`.
- **smolagents adapter no longer reports classes imported from other libraries as smolagents agents, models, or web tools** ([#503](https://github.com/IkarusAILabs/SafeAI/issues/503)). Calls such as `from mylib import CodeAgent` in a file that imports `smolagents` no longer trigger `CAP_shell`, while `from smolagents import ...`, `import smolagents as sa`, `from smolagents.agents import ...`, and `from smolagents import *` remain recognised.
- **smolagents `Tool` subclasses now have shell, file, and HTTP calls in their methods attributed to the tool**
  ([#502](https://github.com/IkarusAILabs/SafeAI/issues/502)). Only classes
  inheriting from `smolagents`'s `Tool` are recognised, so unrelated `Tool`
  base classes from other libraries are not misattributed.
- **Check `@mcp.tool`, `@agent.tool`, and `@agent.tool_plain` tools for shell access, dangerous parameters, and missing validation**
  ([#501](https://github.com/IkarusAILabs/SafeAI/issues/501)).
  `_extract_tool_definitions()` in `safeai/analysis/components.py` now checks
  the trailing decorator segment and includes `tool_plain`, so projects using
  attribute tool decorators such as MCP or Pydantic AI tools can receive new
  `TOOL_SHELL_ACCESS`, `TOOL_DANGEROUS_PARAMS`, and `TOOL_MISSING_VALIDATION`
  findings.
- **`mcp_server` adapter no longer flags FastMCP client-only imports (`fastmcp.Client`, `fastmcp.client.*`) as MCP servers**
  ([#504](https://github.com/IkarusAILabs/SafeAI/issues/504)). Files that import
  both `Client` and `FastMCP` or `import fastmcp` are still detected.
- **`SKILL_HARDCODED_SECRET` points at the line of the secret.** It pointed
  at the line that defines the skill, which could be far from the secret.
  Severity, message and fingerprint do not change, so baselines and
  suppressions still match. The fingerprint is still computed from the line
  of the skill.
- **`safeai scan` validates output directories for `--ocsf`, `--ssf-set`, `--digest-file`, and `--experimental-attestation` before scanning.**
  Missing or non-directory parent paths now print a one-line error and exit
  with code 2 before the scan starts instead of failing with a traceback
  afterward.
- **`safeai benchmark` exits with code 2 when `--case` matches no cases or `--corpus` is empty.**
  Previously an unknown `--case` or an empty `--corpus` directory printed
  `all 0 cases hold` and exited 0. It now prints a one-line error naming the
  unmatched value and exits with code 2.
- **A mistyped `--suppressions` or `--exceptions` path is an error.** A file
  that did not exist was read as empty, so the scan ran without it and said
  nothing. The scan now stops before it starts, with exit code 2. The default
  files under `.safeai/` remain optional.
- **`import logging, subprocess` no longer counts as running a shell** when
  only `logging` is used. Using any module from the same import line kept the
  line as a high `CAP_shell` finding. An import stays reported when it is the
  only sign of a call, as in `import logging, subprocess as sp` with
  `sp.run()`. Findings are only removed, so a gate that compares with a
  baseline does not fail. With `--strict-suppressions`, delete a suppression
  whose finding is gone.

## [2.20.0] - 2026-12-28

### Added

- **`safeai scan --all-findings`** prints one terminal entry per finding,
  as earlier versions did.
- **A warning when a project can run commands but no tool was recognised.**
  An agent whose shell tool is written as its own class was reported with an
  empty tool list and nothing to say that tools could be missing. The
  terminal, HTML, scorecard, PR comment and coverage notes now say so and
  name up to three locations, also in the new optional field
  `analysis_completeness.unrecognised_tools` (JSON, manifest, SARIF).
  Findings, scores, status, exit codes and `--strict-analysis` do not change.

### Changed

- **The terminal and HTML reports group repeated findings into review
  items.** Missing governance controls (`GOV_*_MISSING`) share one entry
  per tool, which names each control, its severity and its line. Repeated
  capability findings (`CAP_*`) with the same message and severity share
  one entry per file, which lists every line. Findings with a different
  baseline or suppression status stay apart. The HTML report keeps every
  record, with evidence, in a collapsed table. On three public repositories
  the printed list went from 2,068 to 390 entries, 6,437 to 1,260 and
  39,914 to 6,470. That is still too long to read in full on the larger
  two. The evidence comes from repositories outside the C-2 study, whose
  scanner is pinned.
  **Upgrade note:** finding records are unchanged: rule IDs, fingerprints,
  severity counts, scores, JSON, SARIF, manifest, baselines, suppressions,
  gates and exit codes. A script that reads findings from the terminal
  text should use `--json`, or pass `--all-findings`.

### Fixed

- **A JSON report works as a baseline when a finding contains a secret.**
  SafeAI recomputed each fingerprint from the report's evidence, where
  secrets are already masked. The result could differ from the stored
  fingerprint, so the finding was reported as new and `--fail-on-new`
  failed on unchanged code. The stored fingerprint is now used. Reports
  without one, and manifest baselines, work as before.
- **`PROMPT_INJECTION` reports only text that a model reads.** Any Python
  line with an f-string or `.format()` and the letters "input", "request" or
  "response" was a critical finding, so log lines, exceptions and URLs made
  up most critical findings. The string must now reach a chat message, a
  prompt argument, a model call, or a variable or function named as a
  prompt. In the product code of eight public projects 1,225 findings become
  36. Text that passes through another function before it becomes a prompt is
  no longer reported. Claude Code command files and Python files that do not
  parse are matched as before.
- **`PROMPT_INJECTION` has three severities.** Critical is kept for text
  that looks user-supplied inside system instructions. The same text in
  another prompt is medium, and any other value is low.
  **Upgrade note** for both: findings are only removed or lowered, never
  added or moved, and fingerprints do not change, so a gate that compares
  with a baseline does not fail. The risk score can rise, and a policy that
  blocks on a critical `PROMPT_INJECTION` blocks less often. With
  `--strict-suppressions`, delete a suppression whose finding is gone.
- **Naming `subprocess` no longer counts as running a shell.** Imports, type
  annotations, comments, docstrings and constants such as
  `subprocess.DEVNULL` each gave a high `CAP_shell` finding in Python files.
  Calls, including one inside an annotation, functions handed on
  (`partial(subprocess.run)`) and strings stay reported, and an import
  stays when it is the only sign of a call (`import subprocess as sp`).
- **`exec(` and `eval(` no longer match inside a longer name,** such as
  `updated_noexec(` or `literal_eval(`, in `CAP_code_exec`.
  **Upgrade note** for both: findings are only removed, never added or moved,
  so a gate that compares with a baseline does not fail. The risk score can
  rise. With `--strict-suppressions`, delete a suppression whose finding is
  gone.
- **Calls are no longer reported as tools because their name contains
  "tool".** The OpenAI Agents, LangChain, CrewAI and Microsoft parsers
  matched the letters anywhere in the resolved name, so `itertools.count()`,
  `functools.partial()` and `ToolMessage()` each got a full set of
  `GOV_*_MISSING` findings. A call now counts when it refers to a documented
  tool constructor, factory or decorator, a class derived from a tool base,
  or a function that returns or registers a tool. Unclear cases, such as a
  project's own `SearchTool`, are kept. On three public repositories
  findings went from 2,068 to 2,038, 6,437 to 4,289 and 39,914 to 16,262.
  Tool authority did not change on any of them. The evidence comes from
  repositories outside the C-2 study, whose scanner is pinned.
  **Upgrade note:** some real tools are found for the first time, or under
  their own name instead of their parameter list: LangGraph functions under
  a nested or renamed `@tool`, and classes whose tool base is in another
  file. With an earlier baseline `--fail-on-new` can report their
  `GOV_*_MISSING` findings on unchanged files. Review them once, then
  refresh the baseline. Removed findings do not fail a gate that compares
  with a baseline, and the risk score can rise. With
  `--strict-suppressions` the scan exits 1 while a suppression names the
  fingerprint of a finding that is gone: delete that entry.
- **JSON and YAML files are no longer read as MCP configuration because
  they mention "mcp".** Lockfiles, translations, compiler paths and test
  recordings each got `MCP_AUTH_MISSING`, `MCP_PERMISSIONS_MISSING` and
  `MCP_SCHEMA_REQUIRED`. A file now counts when it defines servers or
  tools, at any depth and whatever its name, or is named like
  `mcp.json`. `docs/reference/MCP_SECURITY.md` lists the shapes. Files of
  other types, and CI workflows, are treated as before. On LibreChat,
  findings went from 3,319 to 791, and on OpenHands from 450 to 394. No
  finding was added except the count of MCP files. The evidence comes from
  repositories outside the C-2 study, whose scanner is pinned.
  **Upgrade note:** removed findings do not fail a gate that compares with
  an earlier baseline, and the risk score can rise. With
  `--strict-suppressions` the scan exits 1 while a suppression names the
  fingerprint of a finding that is gone: delete that entry. A format
  SafeAI does not recognise
  is no longer picked up by a mention alone: name the file `*mcp.json` or
  `*mcp.yaml` to have it checked.
- **A missing `--rules` folder is now an error (exit 2)** instead of
  silently falling back to built-in rules, so CI cannot pass with custom
  rules never loaded. The one-line error names the invalid path.
- **Missing report output directories now fail before scanning (exit 2)**
  ([#444](https://github.com/IkarusAILabs/SafeAI/issues/444)). Passing
  `--json`, `--sarif`, `--html`, `--manifest`, or `--pr-comment` with a
  missing parent directory now prints a one-line error naming the option
  and directory without a traceback or creating the directory. Plain
  filenames and the project's own `.safeai/` directory on fresh projects
  continue to work.
- **A scan no longer reads as complete when most of the source was never
  read.** A TypeScript agent with a shell tool beside a two-field
  `package.json` was reported as `complete` with a score of 100, and
  `--strict-analysis` exited 0. The analysis is now `incomplete` when
  source files in languages SafeAI cannot analyse outnumber the Python
  files read. Any number of them is shown with the score in the terminal,
  HTML and scorecard, in the PR comment and the coverage notes, and in the
  new optional field `analysis_completeness.unread_source` (JSON, manifest,
  SARIF). A scorecard with no findings says `warn`, not `pass`, when the
  analysis is not complete. The user guide lists what counts.
  **Upgrade note:** `--strict-analysis` now exits 2 on a project with more
  unread source files than Python files, such as a TypeScript project, a
  notebook collection, or a small Python service beside a larger web
  frontend. Scan the Python folder on its own, or drop the flag for that
  project. Exit codes without the flag, findings, scores, fingerprints and
  baselines do not change, and the manifest contract stays at 1.4.0.
- **The documentation no longer says SafeAI detects Mastra projects without
  a limit.** The adapter reads `.py` files, and Mastra is a TypeScript
  framework, so a TypeScript Mastra project is not detected.
- **MCP tool names no longer gain capabilities from unrelated words**
  ([#430](https://github.com/IkarusAILabs/SafeAI/issues/430)). Domain terms
  match whole words and product families instead of any substring, so
  `get_report` is no longer `github` and `read_storage` is no longer `rag`.
  A bare `query` tool implies `databases` only when its server names a
  database. More database products are recognised.
  **Upgrade note:** some tools gain a capability they should have had, for
  example `redis_set` (`databases`), `gitStatus` (`github`) and `call-api`
  (`external_apis`). With a baseline from an earlier version,
  `--fail-on-escalation` and `--fail-on-authority-change` can report these
  on unchanged files. Review them once, then refresh the baseline.
- **MCP authentication is checked for each server**
  ([#450](https://github.com/IkarusAILabs/SafeAI/issues/450)). `auth` on an
  individual server was ignored. A server that sets it to `none` is now
  reported even when the file has a top-level `auth`, and a file whose
  servers all have their own `auth` no longer gets `MCP_AUTH_MISSING`.
  **Upgrade note:** when only some servers have `auth`, one
  `MCP_AUTH_MISSING` per remaining server replaces the finding for the
  file. These, and servers with `auth` turned off, count as new findings
  against an earlier baseline. Files with no `auth` anywhere keep the same
  finding.
- **Two documentation examples pinned an old action.** The developer guide
  and the support matrix showed `IkarusAILabs/SafeAI@v2`, a tag that points
  to a commit of 2026-09-27. They now show the README's pin. If you copied
  `@v2` from either page, change it to a release tag or a commit SHA.
- **Three outdated figures in the authority validation report** (cases,
  surface-blind entries, relationship coverage) now match
  `evaluation.json`. No benchmark result changed.

## [2.19.0] - 2026-12-28

### Added

- **`insufficient-evidence` policy outcome for fail-closed gates**
  ([#380](https://github.com/IkarusAILabs/SafeAI/issues/380), roadmap D-2).
  Added `insufficient-evidence` to `POLICY_OUTCOMES` and bumped the
  manifest contract to `1.4.0`
  (`schemas/safeai-manifest/v1.4.0.json`). **Older readers reject a
  manifest that carries the new outcome**; only a refused scan produces
  it, so this is a recorded exception to the version policy
  (`docs/manifest/COMPATIBILITY.md`). The bump comes with optional `reason_code`,
  `reason_codes`, and `message` fields on `summary.policy_decision`.
  Older manifests continue to validate. Fail-closed gate refusals
  (diff-blind baselines from #333 and `--strict-analysis` incomplete
  scans) now record `insufficient-evidence` in the manifest, JSON, SARIF,
  PR-comment, and terminal reports while keeping exit code `2`. See
  `docs/adr/0010-insufficient-evidence-outcome.md`.
- **`report_schema_version` in JSON scan reports** ([#395](https://github.com/IkarusAILabs/SafeAI/issues/395)).
  A top-level field, starting at `1.0.0`, so consumers can identify
  the report schema. Additive changes bump the minor version.
  Removing or renaming a field bumps the major version.
  The KYA manifest and its digest are unchanged.

### Changed

- **Incident replay also reports recall per fix commit (C-3).**
  `scripts/incident_replay.py` adds `recall_per_fix`,
  `fixes_partly_detected` and `largest_fix` to the summary, because 60 of
  the 183 candidates share a fix with another. A fix counts as detected
  only when every scored advisory citing it is. Fixed before any incident
  was verified; study tooling only, the scanner is unchanged.
- Python 3.14 is tested in CI and listed as supported (#397).
- **Package `Development Status` classifier lowered from `5 - Production/Stable`
  to `4 - Beta`** (#413), matching the early-preview status documented in
  `README.md`, `FRAMEWORK_SUPPORT.md`, and the website. This metadata is
  visible on PyPI.
- **Package metadata names Ikarus AI Labs** (#433). The PyPI homepage
  linked to a domain that no longer resolves; it now opens the project
  site. The README says who develops SafeAI and that a separately
  licensed commercial edition is planned, not available.

### Fixed

- **`MCP_TRANSPORT_INSECURE` no longer fires on `wss`-only transports.**
  The rule treated only `https` as encrypted, although its own
  remediation recommends HTTPS/WSS. Lists that mix `wss` with a plaintext
  transport, such as `["ws", "wss"]`, are still flagged.
- **GitHub Actions workflows no longer break analysis or read as MCP
  configuration.** YAML 1.1 reads a workflow's `on:` key as `True`, which
  crashed the model-configuration extractor: every repository with a
  workflow was reported as incompletely analysed, and `--strict-analysis`
  exited 2. A workflow that only mentions MCP also received
  `MCP_AUTH_MISSING` and similar findings. Structured MCP configuration is
  still reported.
- **Authority in a helper function was dropped without a trace.** When a
  tool called a helper in the same file, a shell, file or HTTP call in
  that helper was in most frameworks reported neither for the tool nor as
  unattributed. A comparison then read "no change", and
  `--fail-on-escalation` passed a newly added shell command. Such calls,
  and those in lambdas, are now reported as unattributed, with their
  line, for CrewAI, LangChain, LangGraph, OpenAI Agents, Google ADK,
  LlamaIndex, Haystack, Semantic Kernel and Microsoft Agent Framework
  files that register a tool. Helpers are still not followed, so SafeAI
  does not say which tool holds the authority.
  - **On upgrade**, a baseline made by an earlier version lacks this
    authority. The first comparison can report it as new, and
    `--fail-on-escalation` or `--fail-on-new` can fail on code that did
    not change. Review it once and write a new baseline.
  - `--fail-on-authority-change` acts on named tools only, so it still
    does not fail on unattributed authority. `--unknown-authority block`
    now does (next entry).
  - Benchmark digests unchanged.
- **`--unknown-authority` ignored authority that belongs to no named
  tool.** A shell command added in a helper function, reported as
  unattributed, passed `--unknown-authority block`. New or wider
  unattributed authority is now governed by the flag and by
  `authority.unknown` in a policy file. Unattributed authority the
  baseline already had, and changes made only of inferred or Lane B
  evidence, do not trigger it. **On upgrade**, `block` can fail, and
  `review` can ask for review, where they did not before. The default
  is unchanged.
- **AutoGen tools were missing access modes and HTTP calls.** AutoGen had
  its own attribution code. It reported a file opened for writing as
  `read`, and did not report HTTP calls at all. It now uses the same code
  as the other frameworks. Tools declared with `async def` under a
  `register_for_llm` or `register_for_execution` decorator, and
  `BaseTool` classes, are recognised too. A tool keeps its function name
  as its key, so existing baselines still match. **On upgrade**, the
  first comparison can report this authority as new or wider, and a
  change gate can fail on code that did not change.
- **The scorecard hid a refused gate.** When a requested gate could not
  be evaluated and the scan exited 2, the scorecard still showed the
  status of an ordinary scan. It now shows `fail`, with the reason in
  the Markdown and in the new optional `summary.insufficient_evidence`
  field. The score and the other status values are unchanged.
- **The scorecard hid most failed gates.** A scan that failed on
  `--fail-on-escalation`, `--fail-on-authority-change`, `--fail-on-rule`,
  `--fail-on-category` or `--scorecard-fail-under` alone exited 1 with a
  scorecard status of `warn`. The status is now `fail`, and the gates are
  named in the Markdown and in the new optional `summary.failed_gates`
  field. Exit codes and the score are unchanged.
- **`census.py agreement` dropped answers silently** (research tooling,
  C-5). An `unknown`, empty or misspelt cell left the denominator without
  a trace. `unknown` and `n/a` are now counted next to each attribute's
  scores, and a cell that cannot be read stops the scoring and is listed.
- **`MCP_HARDCODED_SECRET` never fired** (#391). It ran a `key: "value"`
  regex over `json.dumps` of the configuration, where a closing quote
  always sits between a key and its `:`, so no real configuration ever
  matched. The rule now walks the parsed file of an MCP configuration (an
  `mcp`, `mcpServers` or `servers` key, or an `mcp.json` / `mcp.yaml`
  name) and reports literal values under credential-named keys (for
  example `mcpServers.<name>.env`), `Authorization` / `X-API-Key` headers,
  credential arguments (`--api-key=…`, `--token …`, `KEY=…`) and URLs with
  a password or a credential query value. References (`${VAR}`,
  `${input:…}`, `$VAR`, `%VAR%`, `env:`), placeholders, letters-only
  phrases and file paths are not reported. Evidence
  lists key paths only. Repositories with a literal credential in an MCP
  configuration now get this critical finding, which may fail a gate that
  passed before.
- **MCP server secrets were written into the JSON report** (#391). The MCP
  assets in `--json` output (`mcp_assets`, `project_graph.mcp_assets` and
  the `MCP_ASSETS_DISCOVERED` finding) carried each server's `env`,
  header and argument values verbatim. They are now built from a masked
  copy: detected credentials and every literal `env` value read
  `***MASKED***` (URLs keep scheme and host, headers their scheme,
  `${VAR}` references are kept). SARIF, the KYA manifest and the HTML
  report did not contain these values. If you have stored or uploaded
  `--json` reports of repositories with literal MCP credentials, treat
  those credentials as exposed and rotate them.
- **LangGraph matched `open` as a substring for filesystem access** (#391).
  `safeai.frameworks.langgraph.parser` now uses `is_file_call` from
  `safeai.analysis.capabilities`, so `ChatOpenAI`, `AzureChatOpenAI`,
  `openai` calls, and `urllib.request.urlopen` are no longer reported as
  `filesystem_access`, while `open(...)`, `io.open(...)`, `pathlib`,
  `os.remove`, and `os.write` still are. Two authority-benchmark cases
  expected the false positive and were revised with the owner's
  acceptance; see `docs/benchmarks/authority/VALIDATION_REPORT.md`.

## [2.18.0] - 2026-12-07

The agent-to-dependency attribution interface with OpenPulse (ROADMAP
D-3), experimental v0.1: SafeAI writes, per pull request, which agent held
which dependency route and which manifests and lockfiles changed, for
OpenPulse to consume. Also: reports stay valid JSON and are written
atomically, and scans are about twice as fast on large repositories. No
exit code changes for existing usage.

### Added

- **Agent-to-dependency attribution interface schemas, v0.1** (ROADMAP D-3,
  step 1): a pinned byte-for-byte copy of OpenPulse's
  `schemas/agent-interface/v0.1/` (`safeai.agent-dependency-routes` and
  `openpulse.dependency-change-evidence`, with examples) and a cross-check
  test that the route vocabulary accepts every dependency target SafeAI
  emits.
- **`safeai manifest agent-routes`** (ROADMAP D-3, step 2): writes
  `safeai.agent-dependency-routes` v0.1 for a pull request from a verified
  manifest and `git diff <base> HEAD`: each agent's observed dependency
  routes, the changed manifests and lockfiles with the SHA-256 of each side,
  and what could not be stated (shell or unscoped write grants, routes
  inferred from tool names) as unknowns. Offline; validated against the
  adopted schema and accepted by OpenPulse's strict reader.
  `docs/exports/agent-dependency-routes.md`.
- **The Action's `agent-routes` input** (ROADMAP D-3, step 3): on a pull
  request, the Action also writes the routes document to the given path
  (scan with a manifest, then `safeai manifest agent-routes`) and exposes
  it as the `agent-routes-path` output, for OpenPulse's `agent-routes`
  input. `base-sha` defaults to the event's base commit. The checkout must
  be the pull request's head commit: the Action stops with an error when
  it is the merge commit `actions/checkout` uses by default, because
  OpenPulse refuses a document for another head commit. Off by default;
  nothing else changes.

### Fixed

- **Reports stay valid JSON** (#365): a bytes literal in scanned code (for
  example `trimmable_tools=b"search"`) made `json.dump` fail half-way and
  left a truncated report. Such literals are now recorded as unknown, and
  JSON and SARIF reports are serialised first and then moved into place,
  so a failure never leaves a partial file.
- **Atomic report writes on Windows** (#369): the move is retried when
  another process holds the file, then written directly; reports keep the
  permissions a plain write would give (umask), not 0600.

### Changed

- **Faster scans** (#370): each file's semantic document is built once per
  scan instead of once per framework parser. Reports are byte-identical on
  six public repositories; scans are 1.9 to 2.5 times faster.

## [2.17.0] - 2026-11-29

The credibility track's first release: study tooling and protocols,
fail-closed gates, analysis completeness and verifiable provenance.
Exit codes change in three places, all toward refusing: see *Changed*
and *Fixed*. The authority benchmark holds 58/58 with new digests
(tool-body attribution and thirteen owner-reviewed truth revisions).

### Added

- **Release verification is tested against the latest release (G-3).**
  `scripts/verify_release.sh` checks a release's checksums, Cosign
  signatures, Sigstore build-provenance attestation and the PyPI wheel
  hash. The `verify-release` workflow runs it weekly and on any change
  to the script or to `docs/reference/VERIFICATION.md`.

- **A scan now says whether it analysed everything it collected (G-2).**
  The JSON report, the manifest's `assurance_boundary` and the SARIF run
  (`runs[0].properties.analysisCompleteness`) carry
  `analysis_completeness`: a `status` of `complete`, `incomplete` or
  `nothing_analysed`, the number of files collected and read, and each
  failure by file and stage. The record holds no error text, so it is
  the same on any machine; the text stays in `diagnostics`.
  - A file that could not be read (for example, not valid UTF-8) was
    dropped with a debug log and appeared nowhere in the report. It is
    now a `source_read` failure and a coverage note.
  - A failing analyser plugin was a warning log only. It is now an
    `analysis` failure and a coverage note.
  - A component extractor failure now has a coverage note.
  - A scan that read no file reports `nothing_analysed`.
- **`--strict-analysis`** exits 2 when the status is not `complete`,
  after the reports are written, and takes precedence over exit 1.
  Without the flag the exit code is unchanged, and an incomplete scan
  prints a warning on stderr that names the failures and the flag. The
  gate stays opt-in (owner decision, 2026-11-29) so that existing CI
  jobs keep their exit codes.

### Changed

- **Releases ship the signed provenance, not an unsigned statement.**
  Up to v2.16.0 each release carried `safeai-X.Y.Z-slsa-provenance.json`,
  written by hand in `release.yml`: unsigned, with the git commit as its
  subject and the repository's earlier address, so no verifier could
  check it. From v2.17.0 the release carries the Sigstore bundle of the
  build-provenance attestation as `safeai-X.Y.Z-provenance.sigstore.json`,
  and `gh attestation verify --bundle` checks the wheel and the sdist
  against it from the release assets alone. `SHA256SUMS` no longer lists
  a provenance file. `scripts/verify_release_assets.py` refuses an
  unsigned statement and checks the bundle's media type and envelope;
  `scripts/verify_release.sh` verifies the bundle when a release has one.
  `sign-release.yml`, a second attest workflow that pinned an action
  version that no longer resolves and failed on every run since
  September, is removed; the release workflow attests every release.
- **A requested authority gate no longer passes when the baseline
  cannot answer it (fail-closed).** With `--fail-on-authority-change`,
  `--fail-on-escalation`, `--unknown-authority block`, or a policy file
  or profile setting `authority.unknown: deny`, a baseline carrying
  neither `tool_surface` nor `normalized_capabilities` produces no
  `capability_diff`, so those gates had nothing to read and the run
  exited 0. `0` said "checked and clean" about a check that never ran.
  The scan now exits **2** — the code `--strict-registry` and a mistyped
  scan root already use for "a requested control cannot be satisfied",
  distinct from `1`, which means findings at or above the threshold —
  names the gate that could not be evaluated, and says how to fix it.
  This exit takes precedence over `1`: a run with findings at or above
  the threshold and a gate that could not be evaluated exits 2.
  `--allow-diff-blind-baseline` keeps the old behaviour (a warning, exit
  unchanged) for the migration window.

  This is a behaviour change for anyone running those gates against a
  pre-KYA JSON baseline: re-baseline with a scan that writes
  `tool_surface`, or pass the opt-out.
- **`--unknown-authority block` now requires `--baseline`.** Without
  one there is no diff to classify UNKNOWN authority against, so the
  gate could never fire and the run passed silently. It is now a usage
  error (exit 2), matching `--fail-on-authority-change` and
  `--fail-on-escalation`. A policy file or profile that sets
  `authority.unknown: deny` with no baseline **warns** and keeps the
  exit code: a committed policy is a standing rule, and the scan that
  seeds the first baseline must still run with it in place (`#333`).
  Both changes: thanks to [@tyza66](https://github.com/tyza66) (PR #335).
- **Tool functions in Python frameworks now hold their own authority.**
  For CrewAI, LangChain, LangGraph, OpenAI Agents, Google ADK, LlamaIndex,
  Haystack, Semantic Kernel and Microsoft Agent Framework files, the
  shell, file and HTTP calls in the body of a function registered as a
  tool are reported as that tool's capabilities, with their line and an
  explicit access mode:
  - `open(..., "w")` is write, and `os.remove` is mutate;
  - an HTTP POST is write and a GET is read.

  Before, most of these calls were unattributed or not reported at all.
  Registration forms recognised: `@tool`, `@function_tool`,
  `@kernel_function`, `@ai_function`, `Tool(func=f)`,
  `StructuredTool.from_function(f)`, `FunctionTool(fn=f)`,
  `FunctionTool.from_defaults(fn=f)`, `ToolNode([f])`, functions in
  `tools=[...]`, and `BaseTool` subclasses. A literal `name=` names the
  tool. Helpers a tool calls are not followed
  (`safeai/analysis/tool_bodies.py`).

  **13 authority-benchmark expected answers revised by the project
  owner.** They recorded the old gap, and two said so in their notes
  ("known blind spot"). The owner reviewed each case's input
  (`docs/benchmarks/authority/REVIEW_TOOL_BODIES.md`); all 13 are now
  independent annotations.
  - The owner kept `baseline_changes/new_tool` as an authority
    escalation. Shell calls in tool bodies now carry an explicit
    `execute` access mode, not an inferred one, so a new shell tool is
    a critical escalation. On the owner's decision,
    `workflows/langgraph_tools` no longer expects that mode to be
    inferred. All 58 cases hold, and escalation detection reads LANE-A
    CANDIDATE on this corpus (5/5).
  - End-to-end capability attribution: 0.4851 (65/134) → 0.5486
    (79/144). Surface-blind changes: 3 → 1.
  - The harness now reads escalation evidence when matching a change
    to a tool.
  - Digests: `341c36a1…` (committed records) and `d8e3c02f…` (CI path).
    The pending corpus still holds 44/44 (digest `bb58e818…`).

### Fixed

- **The release catalog expected a defect.** `benchmarks/catalog.yml`
  expected `TOOL_ORPHAN_IMPLEMENTED` on the LangGraph fixture; the only
  such finding named the unattributed bucket, which #324 stopped
  reporting. Pull-request CI ran only the catalog's smoke subset, so the
  first v2.17.0 release run stopped at its checklist, before anything
  was built or published. The expectation is removed, and the full
  catalog now runs in the test suite.
- **A Terraform-only project was reported as "nothing analysed".**
  `analysis_completeness` counted only the files the source loader
  reads, so a project the IaC collectors had read (Terraform,
  Kubernetes RBAC, CloudFormation, Serverless, Helm) showed
  `nothing_analysed`, and `--strict-analysis` refused it. IaC files now
  count as collected and read; an IaC file the collectors could not
  parse is an `iac_parsing` failure. Found while preparing this release:
  four authority-benchmark inputs were affected. Benchmark digests are
  unchanged.
- **`docs/reference/VERIFICATION.md` described v2.3.0 under the
  repository's earlier address, and two checks that cannot work.** It is
  rewritten for the current release. The `slsa-verifier` step is
  replaced by `gh attestation verify`: the shipped
  `safeai-X.Y.Z-slsa-provenance.json` is an unsigned statement written
  by the release workflow, and the page now says so. The `git
  verify-tag` step is removed: release tags are not signed. The page
  lists what is not verifiable today.

- **Three more gates that could pass without running now refuse
  (G-1, follow-up to #333).**
  - `--policy PATH` with a path that does not exist was ignored and the
    default policy used. It is now a usage error (exit 2). With no
    `--policy`, an absent `.safeai/policy.yml` is still fine.
  - `--fail-on-rule` with a pattern that matches only escalation rules
    (`ESC_*`) could never fire, because escalations are not findings;
    the help text gave `ESC_*` as an example. It is now a usage error
    (exit 2) that points to `--fail-on-escalation`. A pattern that
    matches no known rule and no finding prints a warning; it is not
    refused, because plugins and some analysers emit rule IDs that no
    rule file declares.
  - `--fail-on-category data_leakage` was accepted and matched nothing.
    It now fails on a `DATA_LEAKAGE` finding.

  This is a behaviour change for a CI job that passes a mistyped
  `--policy` path or `--fail-on-rule ESC_*`: the job now exits 2.
  `tests/test_gate_inputs_fail_closed.py` lists each gate against each
  unusable input.

- **AutoGen tools held no authority of their own.** Every AutoGen
  capability went to `unknown:unattributed`, including a
  `subprocess.run` in the body of a function passed to an agent as a
  tool. A capability is now attributed to the tool when the call that
  confers it is in the body of a function the file registers with
  AutoGen: `AssistantAgent(tools=[...])`, `FunctionTool(f)`,
  `register_function(f, ...)`, or the `register_for_llm` /
  `register_for_execution` decorators. Such functions are also listed
  as tools. Helpers a tool calls are not followed, and their authority
  stays unattributed. Calls now record the function that contains them
  (`function` on semantic-document calls), which other code-framework
  parsers can use the same way; none does yet. Digests unchanged.
- **An OpenAI model client was file access (AutoGen).** The filesystem
  match was the substring `open`, so `OpenAIChatCompletionClient` was
  reported as reading files. AutoGen now matches `open` only as the
  called name. The LangGraph parser has the same match, and two
  authority-benchmark cases encode its result (`ChatOpenAI` in
  `workflows/langgraph_tools`, `urlopen` in `attribution/workflow_chain`
  as file access). It is left unchanged here because correcting it
  changes the benchmark's expected answers and digests.

- **Any JSON file that mentioned "bedrock" was a Bedrock Agent.** The
  C-5 census found a plugin manifest that lists Bedrock as a provider
  reported as a Bedrock Agent configuration; package manifests that
  depend on a Bedrock SDK were reported the same way. Detection now
  needs an agent definition: Bedrock API keys (`foundationModel`,
  `actionGroups`, `agentResourceRoleArn`), `AWS::Bedrock::Agent` in a
  CloudFormation template, or an `actions` list in a configuration whose
  name, description, model or type names Bedrock. Action groups are now
  read as tools, and API agents whose JSON never says "bedrock" are
  detected. CloudFormation in YAML is still not read. Digests unchanged.
- **A framework without a fixture went unnoticed.** The fixture-coverage
  test worked out each parser's framework by parsing empty content, so
  it missed AutoGen, whose parser rightly returns nothing for empty
  content. The test now reads each parser's registered name, and
  AutoGen has a representative fixture. On that fixture SafeAI detects
  AutoGen and the read and execute capabilities, but ties neither to a
  tool: the unattributed-authority gap the census measured (fixed for
  AutoGen above).

- **One parser failure aborted the whole scan.** A JSON file whose top
  level was a list and that mentioned "bedrock" crashed the Bedrock
  Agent parser with `AttributeError`, so the scan wrote no report. Found
  by the C-5 census on a public MCP server repository. The parser now
  skips JSON that is not an object. Any parser error is now recorded as
  a `framework_parsing` diagnostic (`kind: parse_error`), the scan
  continues, and the assurance boundary lists the file as not fully
  analysed. A new test feeds every parser lists, scalars and nulls in
  each file type. Digests unchanged.

- **`safeai scan` on a mistyped path passed as a clean scan.** A path
  that does not exist was created (to hold `.safeai/config.yml`) and
  scanned as an empty project, exit 0: a CI step with a wrong path
  passed its gate. A file path crashed with exit 1. Both now exit 2 with
  `give the project directory to scan`, as `SUPPORT_MATRIX.md` documents.
- **`TOOL_ORPHAN_IMPLEMENTED` was reported for the unattributed bucket.**
  Capabilities SafeAI cannot tie to a tool are not a tool, but were
  reported as an "implemented but undeclared" tool `unknown:unattributed`
  with no evidence. Digests unchanged.
- **Wrong numbers in the README and support matrix:** 20 frameworks (said
  19, and 16 parsers elsewhere), 20 capability categories (said 19), 10
  `GOV_*` rules (said 8), 21 `CAP_*` rules (said 19); the `IAC_*` and
  `SOD_*` rows were missing. `scripts/claims_check.py` now fails CI when
  these drift.

- **AutoGen agents were never inventoried by a real scan.** The AutoGen
  parser was missing from `discover_parsers()`, so it registered only
  when another module happened to import it. `safeai scan` reported no
  AutoGen agents, while pytest workers that had imported the parser for
  another test did report them, which made the pending-corpus test
  depend on test order. The parser is now registered, and
  `tests/test_parser_discovery.py` fails when any
  `safeai/frameworks/<name>/parser.py` is left out. Scans of AutoGen
  code now list AutoGen agents. The 58-case digests are unchanged (no
  published case contains AutoGen code).
- **AutoGen agents are named by their own name.** The parser named every
  agent after its constructor (`AssistantAgent`), so all agents in a
  file collapsed into one. It now uses `name=` or the first positional
  argument when it is a string literal; a name built at run time falls
  back to the constructor name with `name_resolved: false`. The pending
  case `delegation/autogen_teams` now expects its six agents by name.
- **Azure AI Foundry and n8n were reported for files that only mention
  them.** Any YAML file containing "azure" counted as a Foundry agent
  definition (Azure Pipelines and GitHub workflow files, `pnpm-lock.yaml`)
  and added a `cloud_service` capability; any file containing "n8n"
  counted as an n8n project (a `package.json` depending on
  `@n8n/json-schema-to-zod`), with the package name reported as a
  workflow. Foundry YAML now needs the shape of an agent (a top-level
  `tools`, `actions` or `instructions` key; lockfiles are skipped); n8n
  needs a workflow JSON with n8n node types, or Python code naming n8n
  outside comments. Found by the credibility track's target eligibility
  check on three public MCP server repositories. The 58-case digests are
  unchanged and the 44 pending cases hold.

**Credibility track (roadmap C-1 to C-8).** A new roadmap track that
measures SafeAI on code its authors did not write, ahead of new signals.
Plan and pre-registered protocols in
`docs/research/CREDIBILITY_TRACK.md`. Study tooling only, in `scripts/`;
the scanner is unchanged and gains no network path.

- **C-2 targets confirmed (2026-11-14), before any history run.** The
  owner confirmed the six repositories that passed the eligibility
  check, with the suggested ranges (1,599 first-parent commits), and
  excluded three with reasons. The scanner version, a single run and a
  no-peeking rule are fixed with the confirmation. An `excluded` target
  must now carry a `reason`. The track document gains a ten-step work
  series that names who each step needs.
- `scripts/label_kit.py`: review packets and sheets for the pending
  corpus (C-1); blind labelling packets for a history study, with
  SafeAI's change class withheld (C-2); Cohen's kappa between two
  sheets; precision, materiality and miss rate with 95% Wilson
  intervals, *insufficient* below 10 labelled units.
- `scripts/history_study.py` (C-2): replays a repository's first-parent
  history through `--baseline` and records every reported change.
  Trees are exported with `git archive`; target code is never run.
- `scripts/incident_replay.py` (C-3): scans the vulnerable revision of
  disclosed advisories from `research/credibility/incidents.yml` and
  reports recall over statically visible incidents; runtime-only
  incidents are counted apart as expected `unknown`.
- `scripts/incident_search.py` (C-3): runs the recorded GitHub Advisory
  Database search and applies written keyword, flaw-class and
  fix-commit screens. Search of 2026-11-07: 7,657 advisories, 726
  keyword matches, **183 candidate incidents** (none verified); every
  match and the screen that excluded it is in
  `research/credibility/incident_screening.json`.
- `scripts/incident_verify.py` (C-3): verification in a pre-registered
  seeded order; one packet per candidate (advisory, fix diff, SafeAI's
  rule catalogue, never SafeAI's output, so expected rules are chosen
  blind) and a sheet per verifier; `apply` writes only what two
  verifiers agree on, or an adjudicator settles, with `verified_by` and
  `verified_on`. `incident_replay.py --check` refuses a verified or
  rejected entry without two named verifiers.
- **Claims ledger (C-8):** `research/credibility/claims.yml` lists 28
  public claims (README, package and repository descriptions, both
  websites) with what backs each; `scripts/claims_check.py` and
  `tests/test_claims_ledger.py` check quotes, counts and named tests.
  `tests/test_scan_offline_runtime.py` checks at run time that a scan
  opens no socket and starts no process, and that the CLI runs only four
  read-only `git` metadata commands.
- **Authority surface census (C-5):** `scripts/census.py` snapshots the
  official MCP registry, draws a seeded sample of 200 eligible
  repositories pinned to a commit, scans them, and keeps only five
  attributes per repository (surface, execute, write-or-broader,
  approval missing, hardcoded credential). It publishes aggregates with
  Wilson intervals, never repository names, and includes a blind human
  check. The frame and sample are committed before any census scan.
- `scripts/claims_check.py --web` fetches the website and checks every
  web quote. The release version is now a counted fact, so a release
  flags a site that still shows the old version.
- History study export works on Windows for paths Windows cannot hold
  (`config /agents.yaml`): `study_common.portable_name`.
- `scripts/target_check.py` (C-2): records each proposed target's
  licence, flags, first-parent commit count and, at the head commit,
  the frameworks, tools and MCP assets SafeAI finds (no findings), and
  suggests a 300-commit range for the owner to pin.
- `research/credibility/`: nine proposed C-2 targets (none confirmed;
  6 eligible by the check of 2026-11-08) with their eligibility facts, the candidate incident registry and its
  screening record.

### Not yet done

- No study result is published. The C-2 targets are confirmed and the
  history run is under way; nothing has been labelled. No incident has
  been verified (each needs two people), and the C-5 census aggregate
  waits for its 30-repository human check.

## [2.16.0] - 2026-11-06

Ships plans v2.14, v2.15 and v2.16 in one release; there is no 2.14.0
or 2.15.0. Manifest contract 1.3.0 (1.2.0 and 1.3.0 together: new
optional sections and fields only). Attestation predicate
`v0.2-experimental`. The 58-case digests are unchanged; eleven new
pending cases (44 in all).

**Change Coverage (plan v2.14).** Every new signal is review-only
(Lane B) and ships with pending benchmark cases; the 58-case digests are
unchanged. Manifest contract 1.2.0 (two new optional sections).

### Added

- Delegation and workload-identity changes in the manifest and the OCSF
  export (plan 2.14-1; ROADMAP B4). The manifest keeps the baseline
  diff's `delegation_changes` and `workload_identity_changes` blocks
  (null without a baseline; schema `v1.2.0.json`), and `--ocsf` /
  `manifest export --format ocsf` write one IAM Analysis Finding (2008)
  per change with `severity_id` 0, because SafeAI gives these changes
  no severity. They never become SSF SETs. Separation-of-Duties
  conflicts were already exported, as findings.
- LangGraph and AutoGen in the delegation graph (plan 2.14-2; ROADMAP
  B2): LangGraph `create_supervisor` (nested, with compiled supervisors
  as members) and swarm `create_handoff_tool`; AutoGen `AssistantAgent`
  handoffs (a name or `Handoff(target=...)`), `RoundRobinGroupChat`,
  `SelectorGroupChat` and `MagenticOneGroupChat` teams, and 0.2
  `GroupChat` with its `GroupChatManager`. Handoff tools are not counted
  as authority; a name that matches no agent in the file is unresolved.
  The existing delegation change types and Separation of Duties apply to
  the new agents.
- Kubernetes Separation of Duties (plan 2.14-3; ROADMAP B2): each
  ServiceAccount is a holder. Creating and approving
  CertificateSigningRequests is `SOD-REQUEST-APPROVE`; `escalate` /
  `bind` on Roles or ClusterRoles, or `impersonate`, is
  `SOD-SELF-GRANT`; a write verb plus deleting Events is
  `SOD-ACT-ERASE-AUDIT`. Wildcard rules and plain RBAC writes name no
  pair.
- Organisation Separation-of-Duties pairs (plan 2.14-3):
  `separation_of_duties.pairs` in `.safeai/config.yml`, each with
  glob patterns for its two halves, checked against every holder
  (`catalogue: organisation`). A malformed catalogue is skipped whole and
  reported in `separation_of_duties.notes`.
- Implementation plan v2.14–v2.16
  (`docs/releases/IMPLEMENTATION_PLAN_V2_14_TO_V2_16.md`).

**Identity & Governance Evidence (plan v2.15).** Manifest contract 1.3.0
(one new optional section, two new optional fields; no value domain
changes). The attestation predicate moves to `v0.2-experimental`.

- Workload-to-agent identity links (plan 2.15-1; ROADMAP S4). A
  Kubernetes workload annotated `ai.safeai.dev/agent: <name or
  agent_id>` attributes the SPIFFE IDs it is issued to that agent as
  `declared` and `repo-iac-observed` (state `corroborated`). A container
  `command` / `args` that starts the one file defining an agent adds the
  `repo-iac-observed` identifier only, so the state stays `unknown`
  without a declaration. Linked identifiers carry `link: {type,
  workload}`. Ambiguous evidence links nothing, and an annotation that
  names no single agent is reported.
- Governance metadata in the attestation (plan 2.15-2; ROADMAP B3).
  `agent_governance` in `.safeai/config.yml` (owner, lifecycle, purpose,
  OAuth Client ID Metadata Document `client_id`) becomes
  `agents[].governance`. When the repository holds the client metadata
  document, its fields are copied with the file as evidence. The URL is
  never fetched and secrets are never copied. Predicate v0.2 adds
  `declared.governance` per agent, `governance.<field>` unknowns, and a
  crosswalk to Blueprint agent-directory fields and CIMD; v0.1
  Statements still verify.
- Baseline approval (plan 2.15-3; ROADMAP P6). `safeai manifest approve
  M --by X [--owner Y]` writes `M.approval.json`, bound to the
  manifest's integrity digest. A scan with `--baseline` reports
  `baseline_approval.state` (`approved`, `self-approved`, `unrecorded`,
  `digest-mismatch`, `unverifiable`); `--require-approval` now also
  fails when the baseline is not approved. `--baseline-approval PATH`
  names a record elsewhere.
- Capability-level delegation (plan 2.15-4; ROADMAP B2). Python tool
  functions and tool classes defined in the agent's file get the
  capabilities detected inside them (`tool_capabilities`). A delegate's
  tool no longer counts as exceeding its delegator when every capability
  detected in it is one the delegator already holds
  (`exceeds_capability_check`). A tool with no detected capability
  still counts.

**IaC Collectors (plan v2.16).** All three are Lane B; grants feed the
existing IaC correlation, verdicts and Separation of Duties.

- CloudFormation (plan 2.16-1): YAML templates (short-form intrinsic
  tags included) and JSON templates. `AWS::IAM::Role` identities
  (`RoleName`, or the logical ID noted `logical-id-name`); grants from
  inline `Policies` and from `AWS::IAM::Policy` / `ManagedPolicy`
  attached through `Roles`; `ManagedPolicyArns` as bindings. Intrinsic
  functions are never evaluated: they degrade the field
  (`intrinsic-function`). `Deny`, `NotAction` and `NotResource`
  statements are not grants. A CloudFormation YAML file with `!Ref` tags
  was previously listed as unparsed.
- Serverless Framework (plan 2.16-2): `provider.iam.role.statements`,
  `provider.iamRoleStatements` and per-function `iamRoleStatements` as
  grants; a string `provider.iam.role` is a binding to an external role.
  `${...}` variables are never resolved (`serverless-variable`).
- Helm (plan 2.16-3): templates under a chart's `templates/` are parsed
  without rendering. Template-only lines are blanked, other actions
  become placeholders, so one expression stays one token; templated
  verbs and resources are unresolved (`helm-template-value`), templated
  names are shown as the expression (`helm-templated-name`), and
  `if` / `range` are not evaluated (`helm-conditional`).

### Not yet done

- Precision for every new signal: the eleven new pending cases, like the
  thirty-three before them, await human review, so all of them stay
  review-only (Lane B).
- JWT-SVID audience changes (the audience is chosen at run time and is
  in no repository file); signing and delivery of attestations, SETs and
  approval records (outside the Community Edition by design).
- The SSF event type and an OCSF extension have not been proposed to
  OpenID SSF or OCSF.
- Collector limits: CloudFormation nested stacks, SAM `Transform`
  policy templates and `Fn::If` branches; Serverless `${file(...)}`;
  a Helm ServiceAccount in another template than its binding; delegation
  agents and tools defined in another module.

## [2.13.0] - 2026-11-03

**Interoperability Exports (plan v2.13).** File only: nothing is signed
or sent, and `--pr-comment-post` stays the one network path. The
manifest contract stays at 1.1.0.

### Added

- OCSF export (plan 2.13-1; ROADMAP B4). `safeai scan --ocsf PATH`
  writes OCSF 1.9.0 events as JSON Lines: one Application Security
  Posture Finding (2007) per finding and one IAM Analysis Finding (2008)
  per tool authority change other than `NO_CHANGE`, with the tool's
  current capabilities as granted privileges. SafeAI-specific fields
  (rule ID, provenance class, gateability, change types, escalations)
  are under `unmapped.safeai`. The published OCSF 1.9.0 class schemas
  are vendored in `schemas/ocsf/` and every event of a real scan is
  validated against them in CI. See `docs/exports/OCSF.md`.
- SSF Security Event Token payloads (plan 2.13-2; ROADMAP B4).
  `safeai scan --ssf-set PATH` writes one unsigned SET claims set
  (RFC 8417, OpenID SSF 1.0) per `MATERIAL_CHANGE` or `HIGH_RISK_CHANGE`
  tool authority change: `opaque` `sub_id`, one event, no `sub` or
  `exp`, the manifest integrity digest as evidence. `--ssf-issuer` and
  `--ssf-audience` set `iss` and `aud`. The event type is SafeAI's own
  and experimental (no CAEP 1.0 event type fits a static authority
  change); see `docs/exports/ssf-agent-authority-change-v0.1-experimental.md`
  and `schemas/safeai-ssf-set/v0.1.0.json`.
- `safeai manifest export M --format ocsf|ssf-set -o PATH` writes either
  export from an existing manifest, after checking its integrity digest.
  Exports are built from the manifest, so the same manifest gives the
  same bytes.
- Apache-2.0 reference integration (plan 2.13-3; ROADMAP B6) in
  `examples/integrations/ocsf-ssf-consumer/`: a receiver that validates
  both exports against the published schemas, rejects SETs bound to
  another manifest and prints a review queue, with a fixture and a
  `reproduce.py` whose output CI compares with the committed result.

### Fixed

- Manifests no longer contain the scanning machine's paths. Tool-surface
  evidence (`tool_surface[].capabilities[].evidence[].path`) held
  absolute paths for MCP and Claude Code configuration files, so every
  manifest exposed the local directory layout and differed between
  checkouts. Models, MCP assets and components are now made
  repository-relative before anything is derived from them, which also
  fixes the JSON report's tool-implementation map and module paths.
- The component diff no longer reports every component as added and
  removed when the baseline is a manifest. Current components were
  compared by absolute path against the relative paths the manifest
  stores. Fingerprints, agent IDs and tool keys are unchanged.

### Not yet done

- Delegation, Separation of Duties and workload-identity change types
  are not exported to OCSF or SSF yet.
- SET payloads are unsigned and nothing delivers them; signing and
  transmission are outside the Community Edition by design.
- The SSF event type is SafeAI's own and experimental, and the
  `unmapped.safeai` OCSF fields are not a registered OCSF extension;
  neither has been proposed to OpenID SSF or OCSF.

## [2.12.0] - 2026-11-03

**Attestation & Accountability (plan v2.12).** There is no 2.11.0:
the v2.11 items shipped in 2.10.0. The manifest contract
moves to 1.1.0: one new optional section and new optional fields, so a
1.0 reader is unaffected.

### Added

- Experimental Agent Authority Attestation (plan 2.12-1; ROADMAP B3,
  Layer 7). `safeai scan --manifest M --experimental-attestation A`
  writes an unsigned in-toto Statement v1 whose subject is the manifest
  file and whose predicate restates each agent's and the repository's
  authority evidence in three separate groups: `machine_derived`,
  `declared` and `unknown` (each unknown field with its reason). The
  manifest records the predicate digest in a new optional
  `authority_attestation` block covered by its integrity digest, and
  `safeai manifest verify M --attestation A` checks manifest integrity,
  the subject digest and the predicate digest. No schema-stability
  promise; see `docs/attestation/agent-authority-v0.1-experimental.md`.
- SPIFFE / WIMSE identity field on agents (plan 2.12-2; ROADMAP S4).
  `agents[].workload_identity` carries identifiers with provenance:
  `declared` (new `agent_identities` list in `.safeai/config.yml`) and,
  beside a declared one, `repo-iac-observed` when the repository's own
  `ClusterSPIFFEID` issues the same ID. States `corroborated`,
  `declared` and `unknown`; an observed ID is never attached to an
  agent that declared nothing. `runtime-unverified` is reserved for
  externally supplied issuance evidence and never emitted.
- Approval metadata on exceptions and suppressions (plan 2.12-3;
  ROADMAP P6). An optional `approval` block (`approved_by`,
  `approved_at`, `escalation_owner`) is validated on load (no future
  date, not after the expiry) and reported with an `approval_state`
  (`approved`, `self-approved`, `unrecorded`) in the JSON report and the
  manifest. New `--require-approval` fails the scan when an active
  exception or an applied suppression has no approval by someone other
  than its owner.
- Manifest schema `schemas/safeai-manifest/v1.1.0.json`; `v1.0.0.json`
  is kept unchanged.

### Fixed

- Reported paths keep the leading dot of dot-files and dot-directories.
  Path normalization used `lstrip("./")`, which removed every leading
  `.` and `/`, so findings, manifest locations, agent source locations
  and SARIF results named `claude/settings.json` for
  `.claude/settings.json`, `mcp.json` for `.mcp.json` and
  `github/workflows/...` for `.github/workflows/...`. Only the display
  changes: fingerprints and agent IDs still hash the old path form, so
  baselines, suppressions and registry history keep matching. Path globs
  in suppressions and policies match either form, so a glob written
  against the old output (`claude/**`) still applies.

### Not yet done

- The attestation is unsigned (sign it as an external step) and does
  not map Blueprint agent-governance or CIMD fields yet.
- An observed SPIFFE ID is attributed to an agent only when it was
  declared for that agent; workload-to-agent linking does not exist yet.
- Approval records cover exceptions and suppressions only.

## [2.10.0] - 2026-11-01

**Workload Identity, Delegation & Separation of Duties.** Ships plan
items 2.10-1 to 2.10-5 and 2.11-1 to 2.11-3 together. Everything new is
Lane B: reported for review, never failing a gate.

### Added

- Static SPIFFE workload identity (ROADMAP S1, plan items 2.10-1 to
  2.10-3). Repository YAML is read for SPIRE controller manager
  `ClusterSPIFFEID` registrations, `ClusterFederatedTrustDomain`, the
  `ControllerManagerConfig` (as a document or inside a ConfigMap) and
  `Namespace` labels. Each workload matched by a registration's pod and
  namespace selectors gets its SPIFFE ID rendered from the template:
  `resolved`, or `partially-resolved` with the placeholder kept when a
  field such as a generated pod name or an out-of-repository trust
  domain is not static. A selector that cannot be decided from the
  repository creates no identity; the workload stays `unknown` with the
  reason. Istio `AuthorizationPolicy` principals are reported as
  declared callers of the workloads they select. All of it is under
  `iac_correlations.workload_identity` (identity kind `spiffe_id`, link
  type `workload-spiffe-id`). SPIFFE links are kept out of grant
  correlation: a SPIFFE ID holds no RBAC or IAM grant.
- `IAC_STATIC_CREDENTIAL_WITH_WORKLOAD_IDENTITY` (low, review-only; S3,
  plan item 2.10-4): a workload that is issued a SPIFFE ID is also
  handed a static credential (Secret-sourced env, `envFrom`, Secret
  volume, or a literal env value with a credential name). Names only;
  no value is read into any output.
- Evidence metric `unknown_workload_identity_rate`, the share of
  workloads whose SPIFFE identity stays unknown (insufficient evidence
  when a scan has no workload manifests).
- Workload-identity change types against a baseline (ROADMAP S2, plan
  item 2.11-3), under `capability_diff.workload_identity_changes`:
  `IDENTITY_ADDED`, `IDENTITY_REMOVED`, `IDENTITY_BROADENED`,
  `CALLER_ADDED` (dimension `identity`), `FEDERATION_ADDED`
  (`destinations`) and `STATIC_CREDENTIAL_ADDED` (`credential`).
- Static delegation graph (ROADMAP B2, plan item 2.11-1) in
  `report.delegation_graph` and the manifest: the Claude Code session
  delegates to each subagent; OpenAI Agents SDK `handoffs=[...]`
  (including `handoff(agent)` and inline `Agent(...)`); CrewAI agents
  with `allow_delegation=True` and hierarchical crew managers. A handoff
  target built at run time is recorded as unresolved, not guessed.
  Delegation change types under `capability_diff.delegation_changes`:
  `DELEGATE_ADDED`, `DELEGATION_BREADTH_INCREASED`,
  `DELEGATION_DEPTH_INCREASED`, `DELEGATE_EXCEEDS_DELEGATOR` (a delegate
  holds a tool its delegator does not, compared by tool name) and
  `SUBAGENT_TOOLS_WIDENED`. Claude Code subagents are never said to
  exceed the session: their tools restrict the session's.
- Separation of Duties (ROADMAP B2, plan item 2.11-2):
  `SOD_CONFLICTING_AUTHORITY` (low, review-only) when one holder can do
  both halves of a conflicting pair: create and approve the same kind of
  transaction, change code and merge it, act and erase the audit trail
  (IAM), or rewrite its own Claude Code permission settings. Holders are
  the Claude Code session and subagents, MCP servers, OpenAI Agents SDK
  and CrewAI agents (with the tools of agents they can hand work to) and
  AWS IAM roles. Only authority that names the operation counts; broad
  grants (`Bash`, `Write(*)`, IAM `*`) do not. Results in
  `report.separation_of_duties` and the manifest.
- The PR comment has "Workload identity changes" and "Delegation
  changes" sections (review-only).
- 86 rules in all (two new: `IAC_STATIC_CREDENTIAL_WITH_WORKLOAD_IDENTITY`,
  `SOD_CONFLICTING_AUTHORITY`).
- Twenty-four pending benchmark cases (five workload identity, six
  identity change, seven delegation, six Separation of Duties) and harness
  truth sections `workload_identity`, `identity_changes`,
  `delegation_edges`, `delegation_unresolved`, `delegation_changes` and
  `sod_conflicts`. Their truth awaits human review (#300).

### Changed

- The manifest's `iac_correlations` block is present for every scan that
  collects IaC evidence and carries `workload_identity` even when empty;
  `delegation_graph` and `separation_of_duties` are new top-level fields.
  A manifest used as `--baseline` then tells "nothing found" from "not
  collected". All additions are optional fields of Manifest Contract
  1.0.0.
- CI runs the test and benchmark jobs in parallel with lint, runs pytest
  with `pytest-xdist`, caches pip and cancels superseded PR runs; the
  duplicate test job in `action-test.yml` is gone (#302).

### Fixed

- Terraform: an inline policy attached with `role = aws_iam_role.X.id`
  now resolves to the role's name, as `.name` already did (for a role,
  `id` is the name in the AWS provider).

### Not yet measured

- Precision for SPIFFE attribution, the identity and delegation change
  types and `SOD_CONFLICTING_AUTHORITY` is measured only on unreviewed
  pending cases (all holding). It is not a published measurement until
  that truth is reviewed (#300); until then every one of them stays
  review-only.

## [2.9.0] - 2026-11-01

**Package-Manager Authority.**

### Added

- Package-manager authority (ROADMAP E1, plan items 2.9-1 to 2.9-5). A
  Claude Code `Bash(...)` allow grant whose command runs a package
  manager (settings, slash-command `allowed-tools`, subagent tools) adds a
  `package_manager` capability on the same tool: `write` for install
  routes (`npm`/`pnpm`/`yarn` install, add or remove, `pip install`,
  `uv add`, `poetry add`, `cargo add`, `go get`) and `execute` for publish
  routes (`npm publish`, `twine upload`, `cargo publish`, `uv publish`,
  `poetry publish`). It fires the new rule `CAP_package_manager`.
  `Write`/`Edit` grants that name a dependency manifest or lockfile
  (`package.json`, `requirements*.txt`, `go.mod`, `Cargo.lock`, …) carry
  it as a target. Broad grants (`Bash`, `Write(*)`, `*.json`) add nothing:
  their shell or filesystem authority is already reported, and reading a
  dependency route into them would be a guess. SafeAI states *that* the
  agent can change dependencies, never whether a package is safe.
- A `dependency` authority dimension listing each tool's dependency routes
  (`npm:install`, `npm:publish`, `manifest:package.json`, …). The
  `credential` dimension is populated for the first time: registry
  credential names (`NPM_TOKEN`, `TWINE_PASSWORD`, …) set in the same
  settings file's `env` block are bound to the package-manager
  capability. Only names are read; values never enter any output. Other
  tools keep `credential: unknown`, now with `values` alongside `state`
  when names are bound.
- `capability_diff.highest_gating_escalation` and a per-tool
  `review_only` flag: what the two diff gates act on.
- Six benchmark cases for E1 in `tests/benchmarks/authority-pending/`.
  Their truth is AI-assisted and awaits human review, so they stay out of
  the human-reviewed corpus, its measurements and its digests; a test runs
  them on every job, and all hold. `tests/benchmarks/authority-pending/README.md`
  says how to promote them.
- Package-manager authority from two more sources (E1 follow-up).
  Literal `subprocess` / `os.system` commands in LangGraph, CrewAI and
  AutoGen source (`subprocess.run(["npm", "install", pkg])`,
  `os.system("npm publish")`) add a detected `package_manager` capability
  and fire `CAP_package_manager`; a command held in a variable adds
  nothing. Like other Python-source capabilities it is unattributed.
  MCP tools whose *name* names a package operation (`npm_install`,
  `add_dependency`, `publish_package`) add an *inferred* `package_manager`
  capability to the server, with no finding. Three more pending
  benchmark cases cover them (nine in all, review in #296); the 58
  reviewed cases keep their outcomes and digests. The review follow-ups
  (an install-to-publish regression assertion and exact per-workload
  SPIFFE identity-state expectations) are from
  [@WintersCoder](https://github.com/WintersCoder) (PR #307).

### Changed

- `CAP_package_manager` ships in Lane B (ADR-0008): its findings are
  review-only, and a tool change made only of `package_manager` (or
  inferred) evidence is `review_only`, so it never fails
  `--fail-on-authority-change` or `--fail-on-escalation`. Escalations are
  still reported in full; `--fail-on-escalation` now acts on
  `highest_gating_escalation`, which is `highest_escalation` minus
  Lane-B capabilities. This also keeps an upgrade from failing either
  gate against a baseline taken before v2.9, when nothing in the
  repository changed.
- `evidence_metrics.authority_dimensions` gains a `dependency` entry, so
  the unknown authority-dimension rate has one more dimension per tool;
  the existing dimensions' counts are unchanged.
- The MCP tool-name access-mode heuristic counts `install` as a write, so
  `npm_install` is no longer read as a read-only tool.

### Not yet measured

- The precision of `CAP_package_manager` is not published. Its nine
  benchmark cases await human review of their truth (#296); until then
  the rule stays review-only and outside both diff gates.

## [2.8.0] - 2026-11-01

**Evidence Hygiene & Mapping.**

### Added

- Control mappings in the JSON and SARIF output (plan item 2.8-2). Every
  JSON finding carries `control_mappings` (framework, control ID, family,
  title, description); every SARIF result carries `properties.controls`
  as `framework:control_id`, and each SARIF rule tags its control IDs.
  The mappings existed in `safeai/controls/` but reached no output. They
  are added to a copy of the report, so the KYA manifest, its digest and
  the registry record are unchanged. Taxonomy only: no compliance,
  coverage or conformance claim.
- A `blueprint` control framework (plan item 2.8-3, ROADMAP B1): the six
  components of the publicly available Blueprint Alliance reference
  architecture that static authority evidence speaks to (posture
  management, agent directory, agent import, delegation and inheritance,
  permission ceilings and approval, re-attestation against a baseline),
  mapped from MCP, skill, IaC, approval and authority-change rules.
  Runtime components are deliberately absent. Ikarus AI Labs is not an
  Alliance member, and the mapping implies no membership, endorsement or
  conformance.
- A provenance audit over the authority corpus (plan item 2.8-1,
  `tests/test_provenance_audit.py`): every finding, capability and
  per-tool authority statement that a scan of any of the 58 cases emits
  must carry an enum-valid provenance class, an enum-valid gateability
  and a well-formed evidence reference (path and non-negative line). All
  58 cases pass; no detection changed.
- The HTML report's Security Brief shows the v2.7 evidence metrics as an
  *Evidence metrics* card under the KPI row. It reads
  `manifest.summary.evidence_metrics` through the same `summary_lines()`
  the terminal brief uses, so the two cannot word them differently; a
  manifest without metrics shows no card.
  Thanks to [@LetMeSleep8h](https://github.com/LetMeSleep8h) (PR #274).

### Changed

- Access-mode transitions now record their provenance per side. Every
  `access_mode_changes` entry on a capability-diff tool, and every result
  of `escalation.access_changes_for()`, carries `before_inferred` and
  `after_inferred` next to the existing `inferred`. The two new fields
  answer different questions: `before_inferred` is how well the
  *baseline* knew the access mode, `after_inferred` is how well the
  *current* scan knows the one it now reports. A reviewer can now tell
  "the old state was guessed" apart from "the new state is".
  `inferred` itself is unchanged and stays the disjunction ADR-0008
  requires: a verdict may block only when both cited sides carry
  `declared` or `detected` provenance, and inferred authority never
  blocks in any release. Blocking on a "confirmed current, inferred
  baseline" transition is deliberately not enabled, because it would
  fail `--fail-on-authority-change` for every user carrying an older
  baseline as soon as a SafeAI upgrade or a detection refactor improved,
  with nothing about the tool having changed. The detected current state
  is still reported, as its own signal rather than as a change, through
  the `authority` block per-capability `provenance_class`. Gate outcomes,
  severity capping, and exit codes are unchanged.
  Thanks to [@tyza66](https://github.com/tyza66) (PR #257).
- `docs/github-actions-example.md` documents the workflow trust boundary:
  `contents: read` for the minimal scan, the extra `pull-requests: write`
  needed only for `pr-comment-post`, and keeping broad tokens out of
  `extra-args` and the environment.
  Thanks to [@HectorGuerilla](https://github.com/HectorGuerilla) (PR #259).
- `PROVENANCE_CLASSES` and `GATEABILITY_VALUES` are defined once, in
  `safeai/kya/contract.py`; `safeai/kya/enrich.py` re-exports them, so
  existing imports keep working. A test asserts the manifest JSON Schema
  enums equal the contract constants.
  Thanks to [@chiragjangiir](https://github.com/chiragjangiir) (PR #277).
- The per-tool authority dimensions are defined once, as
  `AUTHORITY_DIMENSIONS` in `safeai/kya/contract.py` (plan item 2.8-4);
  `capability_diff` and `evidence_metrics` use it, and a test checks that
  ROADMAP.md names the same list. ROADMAP.md previously listed
  roadmap-only names (`data_reach`, `governance_control`,
  `credential_dependency`, `dependency`) that no output carried. Output
  is unchanged. A `dependency` dimension is deferred to the
  package-manager authority work (E1), when it first carries evidence.
- `docs/github-actions-example.md` installs the published package
  (`SafeAI-Static-Analyzer`) and uses the scan flags the CLI has
  (`--sarif <path>`).
  Thanks to [@yoreva-01](https://github.com/yoreva-01) (PR #270).

### Fixed

- Text files are read and written as UTF-8 regardless of the locale. On
  a non-UTF-8 default locale (for example Windows with a Chinese locale)
  the rule pack failed to decode, the error was swallowed, and scanner
  metadata reported `rule_count: 0`; the JSON and SARIF writers had the
  same latent problem.
  Thanks to [@bfs2021](https://github.com/bfs2021) (PR #269).

- `scan --fail-on-authority-change` / `--fail-on-escalation` /
  `--unknown-authority block` are no longer silent when they cannot fire.
  A baseline carrying neither `tool_surface` nor
  `normalized_capabilities` yields no `capability_diff`, so all three
  passed vacuously with no diagnostic; a warning is now printed to
  stderr naming the gates that cannot fail this run. Exit codes are
  unchanged. `--unknown-authority pass` and `review` cannot fail a run,
  so they are not named.
  Thanks to [@tyza66](https://github.com/tyza66) (PR #258).
- That warning now decides the unknown-authority gate from the
  *effective* policy — a policy file or profile setting
  `authority.unknown: deny` is the same gate as
  `--unknown-authority block`, and only the merged policy says which is
  in force. The check moved from baseline loading to policy evaluation,
  so a `deny` set through `.safeai/policy.yml` or a profile is named
  alongside the flag gates, an explicit `allow`/`require_review` setting
  wins over the flag and is not named, and the warning is labelled by
  whichever source put `deny` in force. Exit codes are unchanged.
  Thanks to [@tyza66](https://github.com/tyza66) (PR #260).

### Tests and documentation

- Every test runs with its own telemetry state directory, so the suite no
  longer reads, writes or removes the real `~/.safeai`.
  Thanks to [@MarioZhang420](https://github.com/MarioZhang420) (PR #287).
- The wheel-build test skips with a named reason when the setuptools
  build backend is unavailable.
  Thanks to [@MarioZhang420](https://github.com/MarioZhang420) (PR #272).
- The good-first-issues index matches the tracker's counts and links.
  Thanks to [@chiragjangiir](https://github.com/chiragjangiir) (PR #276).
- `ROADMAP.md` gains the external developments review (E1–E3, #288);
  `docs/releases/IMPLEMENTATION_PLAN_V2_8_TO_V2_13.md` supersedes the
  v2.7–v2.11 plan (#292).

## [2.7.0] - 2026-10-22

**Evidence Metrology.**

### Added

- Authority evidence metrics (v2.7 Evidence Metrology, ROADMAP Layer 2
  / P0 unknown-rate surfacing): every scan now reports how much of its
  authority picture is evidence-backed, inferred, or unattributed,
  plus evidence completeness, the finding provenance distribution, and
  — when a baseline diff exists — the unknown authority-dimension rate
  (`safeai/analysis/evidence_metrics.py`). Emitted as the optional
  `summary.evidence_metrics` manifest field and as `evidence_metrics`
  in the JSON report; summarised in the security brief coverage
  section. Empty denominators report `insufficient_evidence`, never 0
  or 1. Statement and finding metrics are recomputable from a manifest
  alone. Informational only: no gate, policy, score, or exit code
  consumes them, and no detection changed. Manifest `contract.version`
  stays `1.0.0` (optional field; see `docs/manifest/README.md`).
- `docs/releases/IMPLEMENTATION_PLAN_V2_7_TO_V2_11.md`: versioned
  implementation plan derived from the roadmap.
- ROADMAP external framework alignment: Blueprint Alliance reference
  architecture (B1–B6) and SPIFFE / SPIRE workload identity (S1–S6).

### Changed

- CI: new `authority-benchmark` job (Python 3.11–3.13) runs the full
  authority corpus with determinism checks on every pull request and
  push to `main`; it fails when any case stops holding. Results are
  uploaded as artifacts.
- `docs/benchmarks/authority/VALIDATION_REPORT.md` now documents both
  digests: committed records (`--no-determinism`, `de9cb451…`) and the
  default/CI path with determinism checks (`ee76875d…`).

### Fixed

- `CAP_subprocess_shell` (critical) now fires on multi-line subprocess
  calls such as black/ruff-wrapped `subprocess.run(\n    cmd,
  shell=True, ...)`. The detector matched one source line at a time,
  so `shell=True` on a later line than the call was a silent false
  negative; six authority-benchmark cases
  (`capabilities/shell_tool`, `access_modes/execute_tool`,
  `attribution/{delegation_chain,factory_tools,shared_tool}`,
  `delegation/subagent_chain`) reported `must_fire rule silent`
  against the committed fixtures. An AST pass over `.py` files now
  resolves `import subprocess [as x]` / `from subprocess import ...`
  bindings and reports literal `shell=True` calls at their first line.
  Single-line detections keep their exact line, evidence, and
  fingerprint; non-literal `shell=` values stay unflagged.

## [2.6.0] - 2026-10-04

### Added

- Hardened Authority Evidence Validation benchmark (v2.6, benchmark
  only — no scanner behavior changed): canonical implementation-
  independent gold truth (`truth_schema_version: "2.0"`,
  human-reviewed annotations with `annotation.derivation`) over a 58-case
  corpus (`tests/benchmarks/authority/`); entity discovery P/R/F1 with
  `insufficient_evidence` (never 0/1); 8 attribution levels with
  TP/FP/FN; three-state outcomes (RESOLVED/UNRESOLVED/CONTRADICTED)
  with coverage fields (applicable/resolvable/correct/contradicted/
  unresolved/coverage); material-change and escalation P/R/F1 with
  measured corpus false-escalation and missed-material rates;
  UNKNOWN / UNVERIFIED_LINK / PARTIAL / INFERRED / UNRESOLVED
  preservation checks; per-class Lane-A verdicts (overall RESEARCH /
  NOT LANE-A READY: authority attribution LANE-B at end-to-end 0.4851
  with 69/134 capabilities unattributed, change detection LANE-B at
  model coverage 0.625, escalation detection LANE-B at model coverage
  0.8, plus 17 unknown veto); deterministic digests; 8-area mutation
  tests; gold provenance tracking (21 independent_annotation / 37
  migrated_from_legacy); canonical-vs-legacy consistency checking.
  Measured: 58/58 hold, determinism 58/58, digest
  `de9cb45150bd39da1ba793cc0b44420f32451e2ffbb474408f792fddb515c64b`,
  discovery P/R/F1 1.0, attributable-only 1.0, evidence 1.0, unknown
  preservation 1.0, zero contradicted expectations. Report:
  `docs/benchmarks/authority/`.
- Decision-support HTML reporting backed by a new `security_brief`
  reporting layer (`safeai/report/security_brief.py`): pure
  deterministic scan report → brief transformation (posture, evidence,
  changes, authority, actions, uncertainty, coverage, value) consumed
  by the HTML report. New sections: Security Brief, What SafeAI
  Found, Recommended Review Actions, Capability Changes, Authority
  Review, Evidence Confidence; the assurance boundary moved before
  detailed evidence. Table IDs are now content-derived (deterministic
  renders). No scanner, scoring, or CI behavior changed.

### Fixed

- Release pipeline treats any floating tag (`v2`, `v2.5`, ...) as a
  release-pointer move: the checklist detects the floater and all
  downstream jobs skip neutrally instead of failing red (or worse,
  republishing to PyPI). `check_release.py` floater detection
  generalized from `v2`-only to a version-pattern rule.

## [2.5.0] - 2026-09-27

**IaC Authority Evidence (Lane B).**

### Added — v2.5 IaC Authority Evidence (Lane B)

- Explicit authority graph (`safeai/iac/model.py`, ADR-0009):
  Identity (kind/name/namespace), Grant (per-field
  resolved/partially-resolved/unresolved), GrantBinding chains,
  AgentIdentityLink (workload/config evidence only), and verdicts
  carrying agent, identity, declared, grant, and link evidence refs.
- Terraform relationship extraction: identities, policy statements
  (inline, attached, data-document-inherited), Role → policy →
  statement bindings; attachments are relationships, never fake
  permissions; trust policies excluded; managed/external/module
  content recorded unresolved, never guessed.
- Kubernetes RBAC chains: ServiceAccount → Binding → Role → rule
  with namespace isolation, cluster scope, multi-subject/rule
  support, workload references, and dangling-reference honesty.
- Identity-link resolver: workload `serviceAccountName` and explicit
  config references (role ARNs, identity keys) with file:line
  evidence; string coincidence never links (namespace-aware).
- Semantic matcher: provider/service/operation-class comparison with
  conservative wildcard reasoning; un-normalizable semantics →
  UNKNOWN. Strict verdicts: MATCH (evidenced link + compatible
  resolved grant), EXCESS (linked grant strictly beyond need),
  MISMATCH (authoritatively visible absence only), UNVERIFIED_LINK
  (ambiguous default), UNKNOWN (preferred over false conclusions).
- Orchestrator `collect_iac_evidence()` first-class stage;
  assurance-boundary IaC inspection notes; manifest
  `iac_correlations` schema v2 + summary counts (additive, Contract
  v1 + JSON schema validate verdicts, evidence refs, Lane B);
  PR "Infrastructure authority" Lane-B section inside the 60-line
  cap with control-character sanitization.
- Benchmark corpus (`tests/fixtures/iac/benchmark/catalog.yml`:
  Terraform, Kubernetes, linking, verdict cases) with a
  precision/recall harness, adversarial tests, and invariant
  extensions (IaC never gates; unresolved shadows absence claims).
  Findings `IAC_EXCESS_AUTHORITY` / `IAC_AUTHORITY_MISMATCH` /
  `IAC_UNVERIFIED_LINK` remain `repo-iac-observed` / `review-only`;
  no new gates, no exit-code changes, no new dependencies.

### Added — v2.4.x Security Architecture Hardening

- Release pipeline signs *and* verifies: `cosign verify-blob` against
  the artifact with the expected repository identity and OIDC issuer
  runs before asset preparation; verification failure blocks publish.
  `cosign-release` pinned explicitly to v2.6.1; `tests/test_release_workflow.py`
  statically asserts SHA pins, the verify stage, and fail-closed wiring.
- Governable UNKNOWN authority: policy-file `authority: unknown`
  (`allow | warn | require_review | deny`), `--unknown-authority
  pass|review|block` CLI fallback (explicit file setting wins), and an
  optional `unknown-authority` GitHub Action input. Default behavior
  unchanged: UNKNOWN never fails alone and is never shown as safe.
- Authority dimension block on capability-diff tool entries
  (`capabilities`, `destinations`, `data_scope`, `approval`, `autonomy`,
  `delegation` with per-dimension provenance; `credential`/`identity`
  honestly `unknown`), plus semantic `change_types` derived from
  escalation ids and structural status.
- Manifest evidence: top-level `exception_evaluations` (id, target,
  state, owner, expiry) and `authority_changes` entries plus
  `summary.authority_change_counts` / `summary.highest_change_class`
  (additive; Contract v1 + JSON schema validate the new enums).
- PR comments separate CI-gate escalations from a **Human review**
  Lane-B questions section inside the 60-line cap; data-flow paths
  remain heuristic-labelled and gate-inert.
- Exception model: explicit `target_type` (`finding | policy |
  escalation | authority_change`) + `target_id` with legacy
  `finding_or_policy` back-compat; distinct `scope-mismatch` and
  `invalid` states; review triggers documented as metadata-only.

## [2.4.0] - 2026-09-21

**Agent Authority ChangeGuard precision and evidence hardening.**

### Added — Review decision lanes (WS1)

- Lane A (deterministic gates) vs Lane B (mandatory-review questions):
  `evaluate_policy` publishes canonical outcomes (`pass | warn |
  review-required | block`) mapped from the policy-DSL actions, plus the
  winning `action`, `lane`, per-match lanes, and a `lanes` summary.
  Terminal prints Lane-B matches as review questions; gates print
  verdicts — never blended.
- Review floor: new-or-changed prompt/config-definition findings
  (`PROMPT_*`, `PROMPT_FILE_*`, `SKILL_*`, `TOOL_DEF_*`, `MODEL_CONFIG_*`,
  `WORKFLOW_*`, `CC_*`) resolve to at least `require_review`, never
  `pass` — even with zero other matches.
- Fixed: SafeAI's own manifests failed Contract v1 validation on every
  non-`warn` policy outcome (`deny`/`require_review`/`allow` are not
  contract outcomes). Decisions now publish mapped outcomes, so
  `safeai manifest validate` accepts real scan output.

### Added — Material-change classification and authority gate (WS2)

- Per-tool `change_class` (`NO_CHANGE | LOW_CHANGE | MATERIAL_CHANGE |
  HIGH_RISK_CHANGE | UNKNOWN`, never a score) with `inferred_only`
  tracking, `by_change_class` counts, and `highest_change_class` on the
  capability diff. UNKNOWN (unattributed baselines) never fails a gate.
- New `--fail-on-authority-change material|high-risk` gate (requires
  `--baseline`); inferred-only changes never trip it. Wired through the
  GitHub Action (`fail-on-authority-change` input) and `extra-args`.

### Added — Evidence hardening (WS3)

- Per-finding `provenance_class` (`declared | detected | inferred |
  unknown`) and `gateability` (`deterministic | review-only`) attached
  at normalization, carried in manifests, validated by Contract v1 and
  the manifest JSON schema (optional, backward-compatible enums).
- Registry schema v7 (additive): `scan_findings.provenance_class` and
  `scan_findings.gateability` columns; pre-v2.4 rows read NULL.
- Deterministic report generation covered by double-scan digest test.

### Added — File-backed exception schema (WS4)

- `.safeai/exceptions.yml` records: `exception_id`, `finding_or_policy`,
  scope, named `risk_owner`, `rationale`, `compensating_controls`,
  `expires_at`, `review_trigger`. Expired or stale (nothing live matches)
  exceptions warn on stderr by default; `--strict-exceptions` fails the
  scan (exit 1). Invalid files are hard errors — silent exceptions are
  never permitted.

### Added — Source-to-destination paths in PR output (WS5)

- New-or-regressed `DATAFLOW_*` paths render alongside escalations in
  `--pr-comment` inside the existing 60-line cap, labelled heuristic
  and single-file. No heuristic fails a Lane-A gate on its own.

## [2.3.0] - 2026-09-16

**Plugin SDK and Rule Ecosystem (CE 2.3).**

### Added — CE 2.3 Plugin SDK and Rule Ecosystem

- Analyzer plugin registry (`safeai.analyzers`: `@register_analyzer`,
  `discover_analyzers`, `safeai.analyzers` entry-point group) mirroring
  the parser pattern; built-in run order preserved; third-party
  analyzers run isolated and never fail a scan.
- Per-scan plugin/pack versions: manifest `safeai` block stamps
  `analyzer_versions`, `parser_versions`, and `policy_profile`;
  registry `scans` row carries `plugin_versions_json` (schema v6,
  additive migration); portable imports record NULL for pre-v2.3 exports.
- Pack lifecycle: `registry export` carries pack pins per project,
  `registry import --dry-run` warns on pin drift (advisory, never a gate).
- Lockfile-style component integrity: `registry components --lockfile`
  writes pinned `{type, name, path, content_hash}` pins,
  `--check-lockfile` exits 1 on added/removed/changed components.
- Rule-authoring scaffold: `safeai init` writes `pack_example.yaml`,
  `fixtures/` safe/risky examples, and `tests/test_pack.py`; new
  `safeai rules check [dir]` validates rules and runs expected-findings
  fixtures offline (pack rules act as overrides of built-in rule IDs).
- Community pack contract (`docs/guides/COMMUNITY_PACKS.md`): layout,
  fixture requirements, compatibility policy, pinning, sharing.
- ADR 0005: no `integrations` command namespace yet —
  `--pr-comment-post` stays the single explicit network path.

### Added

- `safeai scan --digest-file PATH` (with `--manifest`) writes a detached sidecar
  `<canonical-sha256>  <manifest-basename>` for independent-channel checks in CI.
  The digest equals the one `safeai manifest verify` reports; the sidecar is
  intentionally not `sha256sum -c` compatible.
  Thanks to [@burakeyler](https://github.com/burakeyler) (PR #148).
- OpenClaw (`.openclaw/` JSON/YAML, root `.openclaw.yaml`) and GitHub Copilot
  (`.github/copilot-instructions.md`, `.copilot/instructions.md`, `.copilot/*.yml`)
  config-file adapters with structured-first parsing, free-text fallback,
  capability scanning, and MCP server references.
  Thanks to [@YaoSong808](https://github.com/YaoSong808) (PR #159).
- Benchmark corpus expanded to 21 fixtures: new `benign-static-subprocess-limitation`
  documents the static-argument precision gap (`CAP_shell:high` fires on safe
  `subprocess.run(["git", "--version"])`).
  Thanks to [@Teachmeplaycode](https://github.com/Teachmeplaycode) (PR #174).
- Policy profile name displayed in terminal and HTML reports alongside policy
  outcome; profile omitted when absent; HTML-escaped to prevent injection.
  Thanks to [@nikitajos7](https://github.com/nikitajos7) (PR #175).

## [2.2.1] - 2026-09-12

**Release-evidence integrity + offline-boundary clarity.**

### Fixed — Release asset scoping
- Release automation uploads only artifacts built for the running tag;
  historical SBOM/provenance can no longer leak into a release.
- New `scripts/verify_release_assets.py` gate fails the release on foreign
  versions, unversioned `provenance.json`, missing Cosign sidecars, or
  SHA256SUMS mismatches; SLSA provenance is version-named.
- Removed committed historical release evidence from `release-artifacts/`
  (generated evidence lives on GitHub Releases, not in-repo).

### Changed — Offline boundary
- Promise sharpened: "Offline and source-private by default. Network
  activity occurs only through explicitly enabled integration commands
  (currently only `--pr-comment-post`)."
- `--pr-comment-post` announces itself on stderr before requesting and
  documents token scope (`pull-requests: write`) and transmitted data
  (rendered redacted comment only) in `docs/guides/REPORTING_GUIDE.md`.

## [2.2.0] - 2026-09-12

**Contract & Proof.** Governance, trust, evidence, and developer-confidence
release: a versioned KYA manifest contract, offline integrity, structured
escalation remediation, a reproducible benchmark corpus, and public
Community/Corporate governance clarity. Offline, static, and backward
compatible throughout.

### Added — Manifest Contract v1
- Published JSON Schema `schemas/safeai-manifest/v1.0.0.json` plus
  `docs/manifest/{README,COMPATIBILITY,EXAMPLES}.md`.
- `contract{}` block on every manifest; `safeai manifest validate` (stdlib-only).

### Added — Offline Manifest Integrity
- Canonical SHA-256 digest on manifests and registry exports;
  `safeai manifest verify`; `registry import --require-integrity`
  (default off); GPG-envelope docs (`docs/manifest/INTEGRITY.md`).

### Added — Escalation Remediation
- Structured remediation for all 14 `ESC_*` rules, rendered in JSON,
  manifest, HTML, terminal, PR comment, and scorecard.

### Added — Benchmarks
- 20-fixture corpus (`benchmarks/catalog.yml`), offline runner
  (`scripts/run_benchmarks.py`), published results (`BENCHMARKS.md`).

### Added — Governance
- `DCO.md` with CI sign-off check; `docs/GOVERNANCE_AND_EDITIONS.md`;
  MCP scope/export-privacy policy; ADRs 0001–0004; re-baselined `ROADMAP.md`.

## [2.1.2] - 2026-09-09

**Cosign signing for OpenSSF Scorecard.** Adds keyless Cosign signatures to
release artifacts to satisfy the Signed-Releases check.

### Added
- Cosign keyless signing of wheel and tarball artifacts in release workflow.

## [2.1.1] - 2026-09-09

**PyPI release fix.** Version 2.1.0 was already published; bumped to 2.1.1.

### Fixed
- Release pipeline: PyPI publish step now uses trusted publishing (OIDC).
- Release pipeline: artifact paths corrected for downloaded attestations.
- Release pipeline: GitHub release created before artifact upload.

## [2.1.0] - 2026-09-09

**CI/CD Hardening & Developer Experience.** Makes SafeAI a true CI gate with
rich developer feedback, brings governance into the IDE, and makes installation
trivial with standalone binaries.

### Added — Quality Gates
- **`--fail-on-rule`** — fail when any finding matches a rule ID pattern
  (glob-style: `GOV_*`, `MCP_*`, `ESC_*`, etc.).
- **`--fail-on-category`** — fail when any finding belongs to a category
  (security, governance, capability, dataflow, prompt, mcp, dependency).

### Added — PR Decoration Auto-Posting
- **`--pr-comment-post`** — post or update the PR comment on GitHub via the
  GitHub API. Uses marker to find and update existing comments.
- GitHub Action input `pr-comment-post` added.

### Added — Extended MCP Tool-Poisoning Detection
- **`MCP_TOOL_SCHEMA_INJECTION`** — detects hidden instructions in input_schema
  property descriptions, titles, and default values.
- **`MCP_RESOURCE_DESCRIPTION_INJECTION`** — detects hidden instructions in MCP
  resource descriptions.

### Added — Standalone Binaries
- PyInstaller spec file and build script for creating standalone binaries.
- No Python installation required for end users.

### Added — VS Code Extension MVP
- Workspace scan and file scan commands.
- Inline diagnostics (problem markers) for findings.

### Added — Test Coverage
- Golden fixtures for 7 new adapters: azure_foundry, bedrock_agent, dify,
  haystack, langchain, mastra, microsoft_agent.
- `TestFixtureCoverageCompleteness` test prevents silent coverage regression.

### Fixed
- **Issue #93** — Claude Code permission precedence correctly implements
  `deny > ask > allow`.
- **Issue #120** — SUPPORT_MATRIX.md now consistent with code.
- **Issue #121** — Fixture coverage completeness check added to release CI.
- **Issue #15** — Trust score category weights differentiated.

### Changed
- Version bumped to 2.1.0.
- 780 tests passing (up from 751 in v2.0.1).

## [2.0.1] - 2026-09-03

**Release hardening.** Consolidated release pipeline with mandatory
verification gates, GPG-signed artifacts, cross-platform verification
instructions, and pre-release checklist.

### Added

- **Consolidated release pipeline** (`.github/workflows/release.yml`) —
  6-job pipeline: checklist → build → attest → sign → publish → release.
  Every gate must pass before the next starts. Builds are pinned to the
  exact release commit SHA.
- **Pre-release checklist** — blocks publication if version string, rules,
  analyzers, compatibility tests, SARIF output, JSON report, Action I/O
  contract, failure-class matrix, or CHANGELOG entry is inconsistent.
- **GPG-signed release artifacts** — wheel, sdist, checksums, provenance,
  and SBOM are all GPG-signed with detached `.asc` signatures.
- **Cross-platform verification instructions** (`VERIFICATION.md`) —
  step-by-step GPG, checksum, and provenance verification for Linux,
  macOS, and Windows (PowerShell). Includes pip hash-checking.
- **Compatibility test suite** (`tests/test_compatibility.py`) — 36 tests
  covering golden fixtures (7 frameworks), JSON/SARIF/CLI/Action contracts,
  and adapter contract (detect/parse for all 17 parsers).
- **Golden fixtures** for Google ADK, OpenAI Agents, Semantic Kernel.
- **Release channels documentation** (`RELEASE_CHANNELS.md`).
- **Security policy** (`SECURITY.md`) with vulnerability reporting and
  response targets.
- **Support matrix** (`SUPPORT_MATRIX.md`) — Python versions, platforms,
  adapters, CI, Action I/O, exit codes, rule coverage.

### Changed

- Version bumped to 2.0.1.
- 731 tests passing (up from 695 in v2.0.0).

## [2.0.0] - 2026-09-03

**Governance Depth & Ecosystem Expansion.** Deepens governance detection with
runaway-loop and recursion-guard rules, adds Windsurf config-file adapter,
and presents governance gaps as a failure-class coverage matrix.

### Added — Runaway-loop / recursion-guard detection

- Two new `GOV_*` rules: `GOV_MAX_ITERATIONS_MISSING` (detects agent loops
  with no max-iteration bound — `while True`, recursive calls without depth
  limit) and `GOV_RECURSION_GUARD_MISSING` (detects recursive tool calls
  without a recursion depth guard).
- Both rules slot into the existing `GovernanceAnalyzer` with per-tool dedup
  and ±10-line source confirmation.
- Mapped to OWASP LLM06, OWASP Agentic AGENTIC08, and NIST AI RMF MANAGE_1.
- Severity: `high` for unbounded loops, `medium` for missing recursion guards.

### Added — Failure-class coverage matrix

- New `failure_class_matrix` section in HTML report and JSON output groups
  `GOV_*` findings by the class of failure they leave the agent unprepared
  for: dependency timeout, dependency unavailable, resource exhaustion,
  cascading failure, unbounded recursion, missing accountability.
- Shifts operator question from "which rules fired?" to "which failure modes
  can this agent survive?"
- Source: Reddit community feedback (2026-09).

### Added — Windsurf config-file adapter

- Framework adapter for `.windsurfrules` (Windsurf IDE config file).
- JSON/YAML/free-text structured-first parsing, capability keyword scanning,
  tool/model extraction, unrestricted grant detection, MCP reference detection.
- 13 tests covering detection, parsing, and integration.

### Added — Evidence type schema (v1.3)

- `evidence_type` field on every finding: `static-config` (parsed fields),
  `static-pattern` (regex matches), or `runtime-observed` (reserved, nothing
  emits it today). KYA manifest bumped to v1.3.

### Changed

- Governance analyzer now checks 10 controls (up from 8): added
  `max_iterations` and `recursion_guard`.
- 695 tests passing (up from 675 in v1.9.1).

## [1.9.1] - 2026-08-30

Post-release fixes for v1.9.0.

### Fixed

- **AGENTIC04 mojibake** — removed CJK fragment from English description in
  `safeai/controls/catalogs.py`.
- **Scoped governance source suppression** — suppression now scoped to tool
  line ±10 window, avoiding masking missing controls in poly-tool modules.
- **Removed unused regex patterns** — `_TOOL_TIMEOUT_RE`, `_TOOL_RETRY_RE`,
  `FUNCTION_PARAM_RE` cleaned up from `safeai/analyzers/governance/analyzer.py`.
- **Hardened LangGraph detection** — `detect()` now requires an import or
  `StateGraph(` call, not a bare substring match.
- **Browser rule enrichment** — added `CAP_browser_playwright`,
  `CAP_browser_selenium`, `CAP_browser_use` to `RULE_MAPPINGS` in
  `safeai/controls/mappings.py`.

### Community contributors

Thank you to the following community members for their contributions to
SafeAI v1.9.1:

- **[@i-safonoff](https://github.com/i-safonoff)** — filled missing entries
  in RULES_REFERENCE.md (PR [#108](https://github.com/ikaruscareer/SafeAI/pull/108))
  and fixed dataflow rule ID casing mismatch (PR
  [#109](https://github.com/ikaruscareer/SafeAI/pull/109)).
- **[@Solarthis](https://github.com/Solarthis)** — added MCP tool
  description injection detection (PR
  [#107](https://github.com/ikaruscareer/SafeAI/pull/107)).
- **[@ARAVIND281](https://github.com/ARAVIND281)** — implemented
  interprocedural data-flow tracking within a single file (PR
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
- **[@mah](https://github.com/mahirhir)** — documented Claude Code deep
  analysis fixtures and detection approach (PR
  [#92](https://github.com/ikaruscareer/SafeAI/pull/92)).

## [1.9.0] - 2026-08-28

**Curated theme — "Component Depth & Ecosystem Foundations."** Carries the
remaining depth items not in v1.8.0: CE 1.6 component-record depth, CE 1.4/1.5
governance and data-flow leftovers, and CE 2.0 ecosystem foundations.

### Added — Component version/hash (WS1)

- Component `content_hash` (SHA-256, truncated to 16 chars) stored in the KYA
  registry's `component_snapshots` table (schema v5).
- `safeai registry components` CLI lists tracked components with deduplication,
  type filtering, and consuming-agent resolution.
- Hash-based `_has_changed()` in `component_diff` replaces data-equality checks.

### Added — `safeai init` + custom rule scaffold (WS2)

- `safeai init [--profile NAME] [--force]` scaffolds `.safeai/` with `config.yml`,
  `policy.yml`, `suppressions.yml`, and `rules/example_rules.yaml`.
- Identity-preserving init: existing `local_project_uuid` and `project_id` are
  never overwritten.
- `load_rules()` auto-discovers `.safeai/rules/` with validation and metadata.

### Added — Governance signal detection (WS3)

- `GovernanceAnalyzer` detects missing operational governance controls:
  timeout, retry, approval (HITL), audit logging, rate limiting, circuit breaker
  pattern, backpressure/concurrency limits, and health check/readiness probes.
- Eight rules: `GOV_TIMEOUT_MISSING`, `GOV_RETRY_MISSING`,
  `GOV_APPROVAL_MISSING`, `GOV_AUDIT_MISSING`, `GOV_RATE_LIMIT_MISSING`,
  `GOV_CIRCUIT_BREAKER_MISSING`, `GOV_BACKPRESSURE_MISSING`,
  `GOV_HEALTH_CHECK_MISSING`.
- Findings carry `risk_category: "Governance"` for scoring and reporting.
- Per-tool deduplication: same tool missing the same control produces one finding.
- Source-level confirmation scoped to tool definition ±10 lines to reduce
  false positives from poly-tool modules.

### Added — Control mappings taxonomy (WS4)

- Structured mapping layer between SafeAI rules and external control
  frameworks: OWASP Top 10 for LLM Applications (2025), OWASP Top 10 for
  Agentic Applications (2025), and NIST AI RMF 1.0.
- `map_rule_to_controls()` and `map_findings_to_controls()` API for
  framework-based filtering and grouping.
- Taxonomy only — never a compliance or coverage claim.

### Added — Adapter completion (WS5)

- AutoGen framework adapter for Microsoft AutoGen multi-agent systems.
  Detection tightened: requires import, class usage, or `register_for_llm`/
  `register_for_exec` — no bare substring match.
- LangGraph parser now detects `add_conditional_edges()` calls; detection
  tightened to require `StateGraph` — no loose `Graph(` match.
- Browser automation rules split: `CAP_browser_playwright`,
  `CAP_browser_selenium`, `CAP_browser_use`.

### Added — Heuristic data-flow depth (WS6)

- `DataFlowAnalyzer` tracks untrusted input propagation into sensitive sinks
  (prompts, tool calls, shell, file writes, HTTP requests, database queries).
- Six new rules: `DATAFLOW_prompt`, `DATAFLOW_tool_call`, `DATAFLOW_shell`,
  `DATAFLOW_file_write`, `DATAFLOW_http_request`, `DATAFLOW_database`.
- Placeholder-aware confidence: variables starting with `test_`, `example_`,
  `dummy_`, `mock_`, `fake_`, `sample_`, `fixture_`, `stub_`, `temp_`, `tmp_`
  are skipped as likely test fixtures.
- `.py`-only file filter eliminates false positives on JSON/YAML configs.

### Fixes (post-review)

- **Governance deduplication** — changed from per-rule-id to per-tool
  `(path, tool_name, rule_id)` granularity; same tool not duplicated.
- **AutoGen detection tightened** — removed loose `"autogen" in content.lower()`
  substring match; now requires import, class usage, or registration pattern.
- **LangGraph detection tightened** — removed loose `Graph(` match that
  false-positived on `networkx.Graph`.
- **DataFlow `.py`-only filter** — non-Python files (JSON, YAML configs) no
  longer produce data-flow false positives.
- **Governance source confirmation scoped** — `_find_governance_controls` now
  checks only within ±10 lines of the tool definition, not the entire file.
- **Orchestrator null guard** — `parse_frameworks` skips `None` returns from
  framework parsers.
- **Mojibake fixed** — removed CJK fragment from `AGENTIC04` description.

### Community contributors

Thank you to the following community members for their contributions to
SafeAI v1.9.0:

- **[@Aming9303](https://github.com/Aming9303)** — `safeai registry components`
  CLI (PR [#82](https://github.com/ikaruscareer/SafeAI/pull/82)) and
  `safeai init` command (PR [#83](https://github.com/ikaruscareer/SafeAI/pull/83)).
- **[@D05TL3](https://github.com/D05TL3)** — GitHub Actions scanning example
  (PR [#84](https://github.com/ikaruscareer/SafeAI/pull/84)).

## [1.7.0] - 2026-08-16

### Added — Multi-source MCP discovery

- IDE-scoped MCP config discovery for Cursor (`.cursor/mcp.json`), Windsurf
  (`.windsurf/mcp.json`), and VS Code (`.vscode/mcp.json`). Out-of-repo scopes
  are behind an explicit `--mcp-ide-scopes` flag and excluded from exports by
  default, preserving the source-private guarantee.

### Added — Named policy profiles

- Five built-in profiles: `developer`, `strict-ci`, `mcp`, `rag`,
  `production-agent`. Each profile is a composable set of policy rules that
  extends (not replaces) the user's `.safeai/policy.yml`.
- `--policy-profile NAME` loads the preset profile plus user overrides.
- Profiles documented in `POLICY.md`.

### Added — Registry freshness indicators

- Agent records now track `last_scan_timestamp` and `scan_count` in the local
  SQLite registry.
- `safeai registry list` surfaces freshness status (fresh / stale / never
  scanned).
- HTML report includes freshness indicators per agent.

### Added — Suppression CI failure

- `--strict-suppressions` fails the scan (exit 1) when expired or moved
  suppressions are detected, enabling CI enforcement of suppression hygiene.
- Expired suppressions already produce warnings; this flag promotes them to
  failures.

### Added — Component registry persistence

- Component snapshots (type, name, path, source, line, and full data JSON) are
  now stored in the local KYA registry in a new schema-v3 `component_snapshots`
  table, alongside agent and tool records, with `first_seen_scan` /
  `last_seen_scan` provenance. (Component *version/hash* columns are deferred;
  the schema records identity and last-seen, not an integrity hash yet.)
- Internal query `get_component_agents` resolves which agents reference a
  given component (via scan co-occurrence); surfaced in `component_diff` output
  and intended for a future `safeai registry components` view (not yet exposed
  as a standalone subcommand).

### Added — Component-change diffs

- When a scan detects a changed, added, or removed component (MCP configuration,
  skill, prompt, tool definition, or model config), the consuming agents are
  flagged via the `component_diff` section in the JSON report and HTML output.
  The diff is computed against the baseline scan; with no baseline, all current
  components are reported as newly added.

### Added — Framework compatibility test fixtures (community)

- LangGraph detection validation test and representative fixture (`tests/test_langgraph_framework.py`, `tests/fixtures/langgraph/representative/graph.py`). [#63]
- LlamaIndex detection validation test and representative fixture (`tests/test_llamaindex_framework.py`, `tests/fixtures/llamaindex/representative/agent.py`). [#61]
- CrewAI detection validation test and representative fixture (`tests/test_crewai_framework.py`, `tests/fixtures/crewai/representative/crew.py`). [#62]
- Claude Code project compatibility test and fixture (`tests/test_claude_code_deep.py`, `tests/fixtures/claude_code/compatibility/`). [#59]

Thanks to @adnqcr7-code for these contributions.

### Changed

- Version bumped to `1.7.0`.

## [1.8.0] - 2026-08-23

**Curated theme — "True Authority & Complete Lifecycle."** This release bundles
the remaining CE 1.4, CE 1.5, and CE 1.8 gaps into four cohesive workstreams
and is the gate for starting CE 2.0.

### Shipped — Workstream 1: Lifecycle & Ownership (CE 1.4 completion)

- **Finding Lifecycle Event Engine** — `finding_lifecycle` table (registry
  schema v4) tracking state transitions on existing fingerprints: `introduced` →
  `persisting` → `resolved` → `reopened`. `ESC_RECURRING_RISK` escalation rule
  fires when a previously resolved finding is reintroduced.
- **Stale Suppression Guard** — `detect_stale_suppressions()` in
  `safeai/kya/suppressions.py` compares a suppression's fingerprint against the
  current AST/location; `--strict-suppressions` fails when a waiver exists but
  the underlying code has materially shifted.
- **Agent Enrichment Schema** — `safeai registry metadata set <agent_id>
  --owner "platform-sec" --env "production"` stored in a dedicated
  `agent_metadata` table, decoupled from automated scan snapshots and rendered in
  the HTML report.

### Shipped — Workstream 2: Code-Level Authority (CE 1.5 completion)

- **Tool ↔ Implementation Mapping** — a correlator in `safeai/analysis/` that
  bridges `tool_def` findings with skill/capabilities and surfaces orphan states
  in reports with full declaration/implementation provenance (path, line, source).
- **Command-Aware MCP Resolution** — extend `safeai/analyzers/mcp/analyzer.py` to
  statically resolve a local MCP server `command` (e.g. `node build/index.js`,
  depth-capped, never executed), attempt static extraction on the target, and
  label output `assurance: resolved` vs `assurance: unresolved-command` vs
  `assurance: external-package` (for `npx`/`uvx`/`docker run`).
- **Target Taxonomy Engine** — extend `safeai/report/html_kit.py` and
  `json_report.py` to aggregate external-network capabilities into explicit
  buckets (Database, Object Storage, SaaS APIs) as a first-class report view.

### Shipped — Workstream 3: Detection Depth (analysis hardening)

- **Prompt risk depth** — move beyond single-line regex in `PROMPT_*` /
  `PROMPT_FILE_*` rules: multi-line prompt concatenation detection, cross-file
  prompt interpolation (prompt file read and interpolated into code), indirect
  injection via tool calls embedded in prompts, XML/HTML tag injection
  (`<system>`, `</system>`) in prompts, template variable injection in `.md`
  files. Heuristic detectors use hedged language to avoid overclaiming.
- **Data leakage depth** — expand `DATA_LEAKAGE` beyond the 4 basic patterns:
  private keys (`-----BEGIN RSA PRIVATE KEY-----`), JWT tokens (`eyJ...`),
  AWS access keys (`AKIA...`), connection strings (`mongodb://`, `postgres://`),
  base64-encoded secrets, hex-encoded secrets. Per-pattern severity
  differentiation (private keys = critical, connection strings = high).
- **Cross-component analysis** — new `safeai/analysis/component_graph.py` that
  analyzes relationships between components with deterministic output (sorted
  edges, adjacency lists, and summary keys).

### Shipped — Workstream 4: Community & Onboarding

- **Community scans expansion** — expanded from 5 to 25 AI tool targets across
  all categories (workflow platforms, LLM frameworks, multi-agent, RAG, stateful
  orchestration).
- **First-time user experience** — `safeai welcome` guided first-run command
  displaying recommended rules, first scan instructions, result interpretation,
  registry commands, and documentation links.

### Definition of done

- All CE 1.4, CE 1.5, and CE 1.8 items in ROADMAP.md can be confidently marked ✅ shipped.
- Prompt injection detection covers multi-line, cross-file, and indirect
  injection patterns; data leakage covers private keys, JWT, AWS keys, and
  connection strings with per-pattern severity.
- Cross-component relationships (skill→tool→workflow→MCP→model) are analyzed
  and surfaced in reports.
- A reviewer can see, for any tool or MCP server, where it is declared and
  where it is implemented, and SafeAI flags mismatches. Suppressions are
  provably valid against the current code, and every finding carries its
  longitudinal history — unblocking CE 2.0 (Plugin SDK & Static IaC
  Correlation).

### Fixes (post-review)

- **Lifecycle provenance** — resolved lifecycle rows now preserve last-known
  `file_path` and `line` from `scan_findings`; `previous_event` uses actual
  history instead of hardcoded value.
- **Tool provenance** — orphan findings now include declaration/implementation
  source path and line when available; summary includes deterministic mappings.
- **Deterministic output** — component graph and target taxonomy output is
  deterministic independent of input ordering (sorted edges, adjacency, buckets).
- **Heuristic wording** — prompt detectors use hedged language ("pattern detected",
  "may enable") to avoid overstating confidence; severity adjusted for
  `PROMPT_INDIRECT_INJECTION` (high→medium) and `PROMPT_XML_INJECTION` (medium→low).

## [1.6.0] - 2026-08-13

### Added — SafeAI Security Scorecard

- **Security Scorecard** (`safeai/scorecard.py`): a deterministic, auditable
  0–10 report that summarises a scan into an overall score, per-category
  scores, and a `pass`/`warn`/`fail` outcome. It is a Scorecard-style report,
  **not** an OpenSSF Scorecard report, and says so in every rendering.
- **Scoring model** (documented in-module): severity weights
  `critical=4.0, high=2.0, medium=0.75, low=0.25, info=0.0`, diminishing
  returns for repeated findings at the same `(rule_id, file, line)`, and
  fingerprint deduplication. Suppressed findings are excluded from the score
  and from gating.
- **Five new scan flags**: `--scorecard`/`--scorecard-md` (Markdown),
  `--scorecard-json` (JSON), `--scorecard-summary` (append to the GitHub
  Actions step summary via `$GITHUB_STEP_SUMMARY`), and
  `--scorecard-fail-under N` (fail the scan when the score is below `N`,
  validated to `[0, 10]`).
- **Machine-readable contract** (`safeai/scorecard-schema.json`,
  `schema_version: 1`) with `additionalProperties: false` on the `policy`,
  `coverage`, and finding objects so producer/consumer drift fails validation.
- **Injection-safe rendering**: all untrusted finding text is Markdown-escaped
  and secret-redacted before it reaches the report or the job summary.
- Robustness: malformed finding input (non-numeric `line`, unknown severity,
  unrecognised `--fail-on`) never crashes the scorecard; an unknown fail-on
  threshold fails closed. ~55 scorecard tests in `tests/test_scorecard.py`.

### Added — Community Scan programme (private pilot)

- **`community-scans/`**: a governed workflow for scanning public third-party
  agent frameworks and disclosing results responsibly. Includes the target
  manifest (`targets.yml` + `targets-schema.json`), `methodology.md`,
  `disclosure-policy.md`, `private-pilot.md`, and a pinned-dependency
  `requirements.txt`.
- **Pipeline scripts** (`community-scans/scripts/`): `validate_targets.py`
  (read-only GitHub API validation, path-traversal-safe refs), `resolve_meta.py`
  (pin a target to a 40-char commit SHA), `build_scan_manifest.py` (provenance
  manifest), `sanitise_report.py` (redact a private report into a public-safe
  summary), and `render_reddit_draft.py` (human-review disclosure drafts).
- **Workflows**: `.github/workflows/community-scan.yml` (SHA-pinned actions,
  `contents: read` only, concurrency group, 30-minute timeout, private/public
  artifact split) and `.github/workflows/validate-community-scan.yml`.
- Nothing is published automatically; every report is private by default and
  requires human review before any external disclosure.

### Added — CLI version support & developer guide

- **`safeai/version.py`**: single source of truth for the version string
  (`SAFEAI_VERSION`) plus `version_requested()`/`print_version()` helpers.
  `safeai --version` / `-V` prints a stable machine-readable line.
- **`DEVELOPER_GUIDE.md`**: local development and GitHub Actions usage guide,
  including the Security Scorecard flags.

### Changed — GitHub Action hardening

- **Version source of truth**: `pyproject.toml` reads the version dynamically
  from `safeai.__version__` (`setuptools` `attr:`), so the package metadata and
  the source can no longer drift.
- **Hermetic install path**: `scripts/safeai-action.py` honours
  `SAFEAI_ACTION_FIND_LINKS` so CI can install a freshly built wheel instead of
  a published PyPI version; dependencies still resolve from PyPI.
- **Output hardening**: `set_output()` strips `\n`/`\r` to prevent
  `$GITHUB_OUTPUT` key injection; path inputs are rejected when they contain
  control characters; `get_safeai_version()` failures surface as `::warning::`.

### Notes

- Version bumped to `1.6.0` (tag `v1.6`). Full suite: 459 tests collected.

## [1.5.0] - 2026-08-11

### Added — GitHub Actions Marketplace action

- **Composite action** (`action.yml` at the repository root): a ready-to-use
  GitHub Actions action with inputs `path`, `version`, `fail-on`, `sarif`,
  `rules`, `baseline`, `fail-on-new`, `fail-on-escalation`, `no-registry`,
  and `extra-args`; a `sarif-path` output; and `shield`/`purple` branding.
- **Pure-Python driver** (`scripts/safeai-action.py`): installs the
  `SafeAI-Static-Analyzer` PyPI distribution into the runner's Python and
  runs `python -m safeai scan`. All inputs arrive as `INPUT_*` environment
  variables and are forwarded to the tool as an argv list — no shell
  evaluation, no `eval`, no interpolation of user input into `run:`.
- **Native exit-code passthrough** (0 = pass, 1 = policy/finding threshold hit,
  2 = operational error), with the SARIF artifact written even on a failing
  scan so downstream uploads keep working. The action prints `::warning::`
  if a failed scan produced no SARIF.
- **Least-privilege design**: the action only needs `contents: read` and runs
  with the runner's default Python 3.11+ (`setup-python@v5` recommended);
  `no-registry: true` is the default so scans stay ephemeral.
- **Self-validating CI** (`.github/workflows/action-test.yml`): runs the
  action itself (`uses: ./`) against clean and risky fixture repositories,
  builds the wheel, installs it into a throwaway venv, and validates SARIF
  2.1.0 output and failure behavior on every commit.
- Local validation helpers: `scripts/run_local_integration.py` (build →
  venv-install → scan → SARIF/exit-code check, with `PYTHONPATH` cleared so
  only the installed package is used) and `scripts/check_wheel.py` (wheel
  entry points, rules data, METADATA name). 24 new tests in
  `tests/test_github_action.py` plus fixtures in `tests/fixtures/action/`.

### Added — Environment Dependency Inventory & Correlation (CE 1.5)

- **Environment and credential dependency inventory**
  (`safeai/analyzers/env_dependency/`): a new analyzer records *references* to
  external configuration and credentials — `os.getenv`/`os.environ`,
  `process.env`, dotenv keys, shell/template interpolation, AWS Secrets
  Manager, Azure Key Vault, GCP Secret Manager, HashiCorp Vault, and Kubernetes
  `secretKeyRef`. **Names and source locations only; values are never read,
  masked, or stored**, preserving the source-private guarantee. Entries are
  flagged `secret: true` when backed by a secret manager or a secret-ish name.
- **Dependency-to-capability correlation**
  (`safeai/analysis/dependency_correlation.py`): the inventory is matched
  against the per-tool capability surface via a reviewable name-family keyword
  model, producing two new findings:
  - `DEP_UNDECLARED_CAPABILITY` (medium) — a referenced credential/config
    family has no declared capability to consume it: a candidate undeclared
    capability.
  - `DEP_ORPHANED_TOOL` (low) — a credential-demanding capability is declared
    with no matching credential/config reference anywhere: a probable dead or
    misconfigured tool.
- Correlation findings feed the severity counts, trust score, SARIF, terminal
  and HTML outputs, and are written to the KYA manifest (`dependency_inventory`
  and `dependency_correlation`, plus a `summary.dependency_count`).
- New rules in `safeai/rules/base_rules.yaml`: `ENV_DEP_INVENTORY`,
  `DEP_UNDECLARED_CAPABILITY`, `DEP_ORPHANED_TOOL`.

### Fixed — CE 1.5 architecture review hardening

- **Family matching is now word-segment based**
  (`safeai/analysis/dependency_correlation.py`): names are split on
  non-alphanumeric boundaries instead of raw substring matching, so short
  tokens no longer false-positive inside unrelated words (e.g. `jdbc` no longer
  maps to the database family via `db`). Provider-specific families
  (`cloud`/`database`/`messaging`) take precedence over the generic `api`
  fallback, keeping `SLACK_TOKEN` aligned with a declared `slack` capability and
  eliminating simultaneous false `DEP_UNDECLARED_CAPABILITY` +
  `DEP_ORPHANED_TOOL` pairs.
- **Single scoring pass** (`safeai/engine/orchestrator.py`): correlation now
  runs before the single count/score/relativize pass so its findings are
  included exactly once; the second `_relativize_report()` call was removed.
- **Payload-carrying findings are never suppressed**
  (`safeai/kya/suppressions.py`): `ENV_DEP_INVENTORY` (and
  `MCP_ASSETS_DISCOVERED`) are exempt from `apply_suppressions`, so a broad
  `rule_id`/`path` suppression cannot blank the dependency-inventory section.

### Notes

- The informational `ENV_DEP_INVENTORY` finding is counted in the severity
  breakdown and baseline; scans of repositories with a declared dependency
  inventory will report one more finding than v1.4 for the same input.

### Changed — first stable release & packaging fixes

- Version bumped to `1.5.0` and the `Development Status :: 4 - Beta`
  classifier replaced with `5 - Production/Stable` (`pyproject.toml`).
- `safeai.cmd.postprocess._safeai_version()` now resolves the installed
  version through `importlib.metadata` using the `SafeAI-Static-Analyzer`
  distribution name (with the previous `safeai` name as fallback).
- `data_files`-free pure-Python wheel confirmed to package
  `safeai/rules/base_rules.yaml` as package data; a wheel check script now
  guards this in CI.

## [1.4.0-beta] - 2026-08-02

### Added — Tool-Centric Capability Model & Escalation Detection

- **Tool identity** (`safeai/analysis/tool_identity.py`): capabilities are now
  attributed to a named tool rather than only to an agent. A tool identity
  carries a `kind` (`agent`, `mcp_server`, `skill`, `tool`, `workflow_node`,
  or `unknown`), a `name`, and a `framework`, and reduces to a deterministic
  `tool_key` (for example `mcp_server:invoice-lookup`, `tool:send_email`).
  The key is stable across scans when a name is available, and falls back to
  a path-derived hash only when a tool is genuinely unnamed. Capabilities
  that cannot be attributed to any tool are grouped under a fixed
  `unknown:unattributed` identity rather than dropped or guessed at.
- **Access modes**: every capability now carries an `access_mode` on an
  ascending scale of `none < read < write < mutate < execute`. Where a
  framework or configuration does not explicitly declare the mode, SafeAI
  infers it conservatively (defaulting to `read`) and marks the capability
  `access_mode_inferred: true`. Inferred access can trigger a rule, but its
  severity is capped below critical, and never on its own claims the same
  certainty as a declared, evidenced access mode. See `LIMITATIONS.md`.
- **Capability diff, schema version 2** (`safeai/analysis/capability_diff.py`):
  the baseline comparison now keys on `(tool_key, capability_name,
  access_mode)` instead of capability name alone, so the diff can tell you
  which tool gained or lost which authority, not just that "shell" appeared
  somewhere in the project. The output adds a `tools` breakdown, `counts`
  (new/escalated/reduced/removed/unchanged tools, plus escalations by
  severity), and a `highest_escalation` summary. The pre-2.0 flat
  added/removed/changed diff is preserved verbatim under a `legacy` key and
  at the top level for existing consumers.
- **Thirteen capability escalation rules** (`safeai/analysis/escalation.py`):
  `ESC_SHELL_ADDED`, `ESC_FILESYSTEM_WRITE_ADDED`,
  `ESC_EXTERNAL_ACCESS_ADDED`, `ESC_MCP_SERVER_ADDED`,
  `ESC_MCP_READ_TO_MUTATE`, `ESC_APPROVAL_GATE_REMOVED`,
  `ESC_MEMORY_SCOPE_EXPANDED`, `ESC_WRITE_TOOL_ADDED`,
  `ESC_NEW_EXTERNAL_DESTINATION`, `ESC_AUTONOMY_INCREASED`, plus three
  combination rules that only fire when two conditions are true of the same
  tool at once — `ESC_COMBO_UNTRUSTED_INPUT_SHELL`,
  `ESC_COMBO_AUTONOMY_BROAD_DATA`, and
  `ESC_COMBO_DELEGATION_EXTERNAL_SIDE_EFFECT`. These exist because a single
  capability rarely tells you whether a change matters: an agent gaining
  shell access is a different story than one that already had it, and an
  agent that gains both autonomy and broad data access at once is riskier
  than the sum of the two changes taken separately.
- **Tool surface** (`safeai/analysis/tool_surface.py`): a per-tool capability
  index, built from data the scan already collected (agent models and MCP
  assets), with no additional file access. It is written into the JSON
  report, the KYA manifest (`tool_surface`, added at manifest schema 1.1),
  and the registry. An MCP configuration that does not name its server is
  recorded under the unattributed tool identity rather than assigned an
  invented name.

### Added — Deep Claude Code Analysis

- The Claude Code adapter moves from presence detection to structural
  analysis of `.claude/settings.json` and `.claude/settings.local.json` (in
  that precedence order), `.mcp.json`, `.claude/commands/*.md` slash
  commands, `.claude/agents/*.md` subagent definitions, and lifecycle hooks.
  See `FRAMEWORK_SUPPORT.md` for the full scope boundary.
- **Ten new rules**, documented with exact severities and OWASP LLM mappings
  in `RULES_REFERENCE.md`: `CC_WILDCARD_PERMISSION`,
  `CC_BYPASS_PERMISSIONS`, `CC_DENY_SHADOWED`, `CC_FS_WRITE_OUTSIDE_ROOT`,
  `CC_SLASH_COMMAND_SHELL`, `CC_SLASH_COMMAND_ARG_INJECTION`,
  `CC_SUBAGENT_PRIVILEGE_ESCALATION`, `CC_HOOK_SHELL_EXEC`,
  `CC_MCP_UNCONSTRAINED`, and `CC_SETTINGS_UNPARSEABLE`. Configuration that
  cannot be parsed is reported as a low-severity finding rather than
  silently skipped or treated as a crash.

### Added — PR Comment, CI Context, and the Assurance Boundary

- **PR comment renderer** (`safeai/report/pr_comment.py`): produces a short,
  reviewer-facing Markdown summary of capability escalations, grouped by
  tool with the worst severity first, capped at 60 lines. With no baseline
  it summarizes the first scan rather than fabricating a diff; with no
  changes it prints a single line. SafeAI only ever writes this file to
  disk or stdout — it never posts it anywhere and makes no network call of
  any kind. Publishing the comment is left entirely to the CI workflow. See
  the "Capability escalation in CI" section in `README.md`.
- **CI context detection** (`safeai/kya/ci_context.py`): reads environment
  variables (and, on GitHub Actions, the pull request event payload) to
  identify the provider, branch, base ref, commit, PR number, and
  repository. It never raises — outside CI it returns an
  all-`unknown`/`None` result — and supports GitHub Actions, GitLab CI, and
  Azure Pipelines.
- **Three new `safeai scan` flags**: `--pr-comment PATH` writes the Markdown
  summary to a file; `--pr-comment-stdout` prints it to stdout; and
  `--fail-on-escalation {critical,high,medium}` fails the scan when a
  capability escalation at or above that severity is found. This is a
  separate gate from `--fail-on`/`--fail-on-new`, which act on findings, not
  capability escalations; the two gates only add to the failing set, never
  subtract from it, and `--fail-on-escalation` requires `--baseline` because
  an escalation is by definition a change relative to something.
- **Assurance boundary** (`safeai/kya/assurance.py`): a short, factual
  statement of what a scan verified statically (declared tools, prompt and
  instruction files, MCP server configuration, workflow structure,
  permission configuration) and what it structurally cannot verify (IAM and
  cloud permissions, runtime identity, deployed network policy, actual
  runtime behaviour, dynamically constructed tool bindings). It is computed
  from real scan data — files actually skipped, configuration that actually
  failed to parse, and the count of access modes that were actually
  inferred rather than declared — never from a fixed template. Written into
  the manifest as `assurance_boundary` (manifest schema 1.2). See
  `KYA_MANIFEST.md` and `LIMITATIONS.md`.

### Added — Registry Schema v2

- **`agent_tool_snapshots` table**: one row per tool per scan, storing the
  tool's identity, kind, framework, its capability list, and a summarized
  access level. `agent_id` is nullable by design — a tool is attributed to
  an agent only when the tool's evidence paths overlap the agent's source
  locations, and a tool with no such overlap is stored unattributed rather
  than assigned a guessed owner or dropped. Uniqueness is enforced by an
  expression index (`IFNULL(agent_id, ''), scan_id, tool_key`) because
  SQLite treats `NULL` as distinct for ordinary `UNIQUE` constraints. See
  `REGISTRY.md`.
- **Automatic migration from schema v1**: existing registries gain the new
  table and indexes in place on the next scan. Migrations are additive and
  forward-only; no existing row in any table is dropped, rewritten, or
  renumbered.

### Changed

- `MANIFEST_SCHEMA_VERSION` is now `1.2`. The `tool_surface` array
  (introduced at 1.1, alongside this release) and the `assurance_boundary`
  object (new at 1.2) are both present in every manifest written by this
  version. `KYA_MANIFEST.md` has been brought up to date to document both.
- Baseline loading accepts a legacy JSON report or a KYA manifest of schema
  1.1 or later as the `--baseline` input, matching the existing baseline
  contract.
- Version bumped to `1.4.0b0` (`pyproject.toml`).

### Compatibility

- **Registries** created under schema v1 migrate automatically on the next
  scan and retain every existing row; nothing is deleted or renumbered by
  the migration.
- **Baselines** captured before v1.4 (no `tool_surface` in the manifest, or
  a legacy JSON report) still work with `--baseline` and
  `--fail-on-escalation`, but because they predate per-tool attribution,
  the diff cannot trust their structural tool status. In that case,
  individual per-tool escalation rules are suppressed and only the three
  combination rules are evaluated, since those depend on conditions within
  a single scan rather than on trusting the baseline's tool structure.
- No new runtime dependency was introduced. PyYAML remains the only
  third-party dependency.

## [1.3.0-beta] - 2026-07-31

### Added — KYA Baseline & Local Registry

- **Canonical KYA manifest** (`safeai-manifest.json`, schema v1.0): the
  portable public contract for scan-derived agent evidence, written via
  `--manifest`. See `KYA_MANIFEST.md`.
- **Local SQLite KYA registry** at `.safeai/registry.db`, created/updated
  automatically on interactive scans (auto-disabled when `CI` is set).
  Historical snapshots are append-only. See `REGISTRY.md`.
- **`safeai registry` command group**: `list`, `show`, `history`, `diff`,
  `export` with `--registry PATH` and `--format table|json`.
- **Deterministic finding fingerprints** (documented SHA-256 algorithm),
  stable `finding_id`s, confidence labels (`high|medium|low`), provenance
  records, and remediation defaults for high-value rules.
- **Baseline comparison** (`--baseline`): classifies findings as
  new/existing/resolved; accepts manifests or legacy JSON reports.
- **`--fail-on-new`**: opt-in gating on new/regressed findings only.
  Existing `--fail-on` semantics are unchanged without it.
- **Suppression workflow** (`.safeai/suppressions.yml`): required
  reason/owner/created, optional expiry and path scope; expired entries
  warn; suppressed findings stay visible and are excluded from gating.
- **Minimal policy-as-code** (`.safeai/policy.yml`): `allow|warn|
  require_review|deny` with rule/severity/capability/framework/agent/path/
  MCP-posture selectors; deterministic evaluation; outcome in terminal,
  manifest, HTML, and JSON. `deny` fails the scan.
- New scan flags: `--manifest`, `--registry`, `--no-registry`,
  `--strict-registry`, `--policy`, `--suppressions`, `--fail-on-new`.
- Terminal/HTML/SARIF output: KYA section, registry status, policy
  outcome, baseline counters, SARIF `partialFingerprints` and rule help
  text.
- Docs: `KYA_MANIFEST.md`, `REGISTRY.md`, `LIMITATIONS.md`; maturity
  categories in `FRAMEWORK_SUPPORT.md`; README/USER_GUIDE KYA sections.
- 66 new tests covering manifest determinism, fingerprints, baseline,
  suppressions, policy, registry persistence/queries/CLI, redaction, and
  CI behavior.

### Changed

- Scan engine skips `.safeai/` and SafeAI-generated artifacts (manifests,
  JSON reports) to prevent findings feedback loops. The JSON report now
  carries a `report_type: safeai.scan` marker (additive).
- JSON report findings gain additive keys (`fingerprint`, `finding_id`,
  `status`, `confidence_label`, `provenance`); no keys removed or retyped.
- `--baseline` still feeds legacy capability diff when given a legacy JSON
  report, and now also drives fingerprint comparison.
- Version bumped to `1.3.0b0` (`safeai/__init__.py` now matches
  `pyproject.toml`).

### Backward compatibility

- Existing CLI usage, exit codes, and JSON/HTML/SARIF shapes are preserved;
  all schema changes are additive. The manifest is a new artifact, versioned
  independently (`schema_version: 1.0`).
- Registry write failures never fail a scan unless `--strict-registry` is
  passed (exit code 2).

## [1.2.0] - 2026-07-26

### Added
- Eight new capability detectors (contributed by @yugaaank):
  - Docker (`CAP_docker`): `import docker`, `DockerClient`, `containers.run`
  - Kubernetes (`CAP_kubernetes`): `import kubernetes`, `kubectl`, `kube_config`, `k8s`
  - Redis (`CAP_redis`): `import redis`, `Redis()`, `StrictRedis`
  - S3 / Cloud Storage (`CAP_s3`): `import boto3`, `boto3.client('s3')`
  - Slack (`CAP_slack`): `import slack`, `slack_sdk`, `SlackClient`
  - Jira (`CAP_jira`): `import jira`, `JIRA()`, `jira.Client`
  - Browser Automation (`CAP_browser`): `playwright`, `selenium`, `webdriver`, `browser_use`
  - Google Cloud (`CAP_gcp`): `google.cloud`, `BigQuery`, `gcsfs`
- New capability categories: `Container` and `Collaboration`
- 20 tests in `tests/test_capability_detection.py` covering detection, false positives, multi-capability, and deduplication

### Changed
- `safeai/analysis/capabilities.py`: added `container` and `collaboration` categories
- `safeai/analyzers/capability/analyzer.py`: 8 new `CAP_PATTERNS`, `RULE_BY_CAP`, and `CATEGORY_BY_CAP` entries
- `safeai/rules/base_rules.yaml`: 8 new capability rules

## [1.1.0-beta] - 2026-07-24

### Added
- AI Component Security: skill, prompt file, tool definition, model config, and workflow template analysis
- Deep MCP analysis: per-tool broad permissions, sensitive resource detection, insecure transport detection
- Seven early-preview framework adapters: Claude Code, Google ADK, Mastra, Haystack, LlamaIndex, Dify, n8n (15 total)
- Capability diff (`--baseline` flag) comparing current scan against a previous JSON report
- Parser registry with `@register_parser` decorator and `safeai.parsers` entry-point group for third-party plugins
- Diagnostics reporting in scan output

### Changed
- Component and integration paths are relativized to scan root in all report formats
- Provider-aware model safety checks (`MODEL_MISSING_CONTENT_FILTER` scoped to Google/Bedrock/Azure)
- Dify and n8n detection tightened to reduce false positives
- Guard against `IndexError` in parser arg extraction

### Security
- Masked credential values in findings evidence across all report formats

## [1.0.0-beta] - 2026-07-18

### Added
- Multi-framework scanning: LangGraph, CrewAI, LangChain, Semantic Kernel,
  OpenAI Agents SDK, Microsoft Agent Framework, Azure AI Foundry, Bedrock Agent
- Prompt injection detection (LLM01): input interpolation, missing delimiters,
  system prompt leakage, role override attempts
- Capability analysis (LLM06): shell, filesystem, HTTP, database, code
  execution, autonomous loops, `subprocess` with `shell=True`, file writes
- Data leakage detection (LLM02): hardcoded API keys, tokens, passwords,
  environment secret references
- MCP analysis: config discovery, schema validation (v1.0/v1.1), missing auth,
  weak auth, missing permissions, exposed endpoints, hardcoded secrets
- Deterministic trust scoring across 7 risk categories (0–100)
- Reports: terminal, JSON, SARIF 2.1.0, HTML
- Custom YAML rules via `--rules`
- CI/CD exit codes via `--fail-on`
- GitHub Actions workflow with self-scan SARIF dogfooding
- Installable package with `safeai` console script and `python -m safeai`

### Security
- Credential values in findings evidence are masked in all report formats
- Scans exclude VCS directories, dependency caches, and oversized files
