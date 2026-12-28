"""Agent tools in JavaScript and TypeScript are listed, for review only."""

import json
import time

import pytest

from safeai.analysis.script_tokens import TokenStream
from safeai.cmd.cli import main
from safeai.engine.script_tools import find_script_tools
from safeai.kya.assurance import _script_tools_record

SENTENCE = "found in JavaScript or TypeScript"
AI_SDK = """import { tool } from 'ai';
import { exec } from 'node:child_process';

export const tools = {
  runShell: tool({
    description: 'Run a command',
    inputSchema: z.object({ command: z.string() }),
    execute: async ({ command }) => exec(command),
  }),
};
"""


def _find(tmp_path, files):
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return find_script_tools(str(tmp_path), list(files))


def _tools(tmp_path, source, name="agent.ts"):
    return [(t["name"], t["line"], t["form"]) for t in _find(tmp_path, {name: source})["tools"]]


@pytest.mark.parametrize("source, expected", [
    pytest.param(AI_SDK, ("runShell", 5, "call"), id="ai-sdk-key"),
    pytest.param("const weather = tool({ description: 'd', parameters: p, execute });",
                 ("weather", 1, "call"), id="ai-sdk-variable"),
    pytest.param("const t = tool({\n  name: 'get_weather',\n  description: 'd',\n"
                 "  parameters: z.object({}),\n  async execute({ city }) { return city; },\n});",
                 ("get_weather", 1, "call"), id="openai-agents"),
    pytest.param("const t = tool(async ({ q }) => q, { name: 'search', schema: s });",
                 ("search", 1, "call"), id="langchain-function-first"),
    pytest.param("const { tool } = require('@langchain/core/tools');\n"
                 "const t = tool(async (x) => x, { ...toolkit.search });",
                 ("t", 2, "call"), id="langchain-spread"),
    pytest.param("return new DynamicStructuredTool({ name: 'x', description: 'd', schema, func });",
                 ("x", 1, "call"), id="langchain-constructor"),
    pytest.param("createTool<unknown, Result<string>[]>({\n  id: 'mastra-tool',\n  description: 'd',\n"
                 "  inputSchema: s,\n  execute: async () => 1,\n});",
                 ("mastra-tool", 1, "call"), id="type-arguments"),
    pytest.param("server.registerTool('ping', { description: 'd' }, async () => ({}));",
                 ("ping", 1, "registration"), id="mcp-register"),
    pytest.param("navigator.modelContext.registerTool({ name: 'x', description: 'd', execute }, o);",
                 ("x", 1, "call"), id="webmcp-register"),
    pytest.param("const github = { tool: tool({ description: 'd', inputSchema: s, execute }) };",
                 (None, 1, "call"), id="key-that-names-nothing"),
    pytest.param("server.tool(\"add\", { a: z.number() }, async ({ a }) => a);",
                 ("add", 1, "registration"), id="mcp-tool"),
    pytest.param("export class Search extends Tool {\n  name = 'web_search';\n}",
                 ("web_search", 1, "class"), id="class-property"),
    pytest.param("class A extends Tool {\n  constructor(f) {\n    super();\n"
                 "    this.name = f.name || 'flux';\n  }\n}",
                 ("flux", 1, "class"), id="class-constructor"),
    pytest.param("export class DoneTool<\n  T extends z.ZodTypeAny = z.ZodTypeAny,\n"
                 "> extends BaseTool<Record<string, unknown>, R> {\n}",
                 ("DoneTool", 1, "class"), id="generic-class"),
    pytest.param("const tools = [{\n  name: 'read',\n  description: 'd',\n  input_schema: {},\n"
                 "  run: async (x) => x,\n}];",
                 ("read", 1, "object"), id="object"),
    pytest.param("tools = [{\n  type: 'function',\n  function: { name: 'ls', description: 'd', "
                 "parameters: {} },\n}];",
                 ("ls", 1, "data"), id="openai-chat-data"),
    pytest.param("const tools = [{ type: 'function' as const, name: 'ls', parameters: {} }];",
                 ("ls", 1, "data"), id="openai-responses-data"),
    pytest.param("const tools = [{ functionDeclarations: [\n  { name: 'add', description: 'd' },\n] }];",
                 ("add", 2, "data"), id="google-data"),
    pytest.param("const tools = [{ name: 'read', description: 'd', input_schema: {} }];",
                 ("read", 1, "data"), id="anthropic-data"),
    pytest.param("enum Names { LS = 'ls' }\nconst lsTool = { type: 'function', group: G,\n"
                 "  function: { name: Names.LS, description: 'd' } };",
                 ("ls", 2, "data"), id="data-named-by-enum"),
    pytest.param("import { Compare } from 'tool-package';\n"
                 "const tools = [{ type: 'function', group, order: 1, function: Compare }];",
                 (None, 2, "data"), id="data-defined-elsewhere"),
])
def test_each_form_is_listed(tmp_path, source, expected):
    assert _tools(tmp_path, source) == [expected]


@pytest.mark.parametrize("source", [
    "// tool({ description: 'd', inputSchema: s, execute })\n",
    "/* server.registerTool('ping', {}, async () => 1) */\n",
    "const help = `server.registerTool('ping', {}, async () => 1)`;\n",
    "const help = \"tool({ description: 'd', inputSchema: s, execute })\";\n",
    "interface Server {\n  registerTool(name: string, config: Config, run: Handler): void;\n}\n",
    "usage?.tool(name, cause);\n",
    "function tool({ name, description, inputSchema, execute }) { return name; }\n",
    "const createTool = ({ name, description, schema, run }: Spec) => run;\n",
    "const { name, description, schema, run } = spec;\n",
    "const { name: n, description, schema } = spec; // a tool (spec)\n",
    "const codex = tool('Open the settings of your tool (Codex)', true);\n",
    "abstract class BaseTool extends Tool { abstract name: string; }\n",
    "class ToolBar extends Toolbar { name = 'x'; }\n",
    "form.push({ name: 'a', description: 'tool (b)', schema: s, label: 'c' });\n",
    "server.registerTool(existingTool);\n",
    "tools.map((tool) => ({ type: 'function', function: { name: tool.name, description: 'd', parameters } }));\n",
    "tools.map((tool) => ({ name: tool.name, description: tool.description, input_schema: tool.schema }));\n",
    "const out = { type: 'function', name, description: 'one tool', parameters: schema };\n",
    "const toolCall = { type: 'function', id: '1', function: { name: 'ls', arguments: '{}' } };\n",
    "const tool_choice = { type: 'function', function: { name: 'ls' }, mode: 'required' };\n",
    "type Tool = { type: 'function'; function: { name: string; description: string; parameters: object } };\n",
    "type Tool = { type: 'function', name: string, description: string, parameters: object };\n",
])
def test_a_lookalike_is_not_a_tool(tmp_path, source):
    assert _tools(tmp_path, source) == []


def test_a_tool_made_inside_its_registration_is_listed_once(tmp_path):
    source = ("api.registerTool(createTool<In, Out>({\n  name: 'job',\n  description: 'd',\n"
              "  inputSchema: s,\n  execute: run,\n}));")
    assert [t[0] for t in _tools(tmp_path, source)] == ["job"]


def test_a_name_is_followed_to_another_file(tmp_path):
    record = _find(tmp_path, {
        "src/shell.ts": "import { SHELL as NAME } from './names.js';\n"
                        "export class ShellTool extends BaseTool {\n"
                        "  static readonly Name = NAME;\n}\n",
        "src/names.ts": "export * from './base';\n",
        "src/base/index.ts": "export const SHELL = 'run_shell_command';\n",
    })
    assert [(t["name"], t["name_from"]) for t in record["tools"]] == [
        ("run_shell_command", "constant")]


@pytest.mark.parametrize("names", [
    "export enum Names {\n  // the shell\n  Shell = 'run_shell',\n  Read = 'read',\n}\n",
    "export const Names = { Shell: 'run_shell', Read: 'read' } as const;\n",
])
def test_a_member_name_is_followed_to_another_file(tmp_path, names):
    record = _find(tmp_path, {
        "tools/shell.ts": "import { Names as N } from '../names';\n"
                          "export const shellTool: Tool = {\n  type: 'function',\n"
                          "  function: { name: N.Shell, description: 'd', parameters: {} },\n};\n",
        "names.ts": names,
    })
    assert [(t["name"], t["line"], t["name_from"]) for t in record["tools"]] == [
        ("run_shell", 2, "constant")]


@pytest.mark.parametrize("imported", ["./missing", "some-package", "../../outside", "./loop"])
def test_a_name_that_cannot_be_followed_is_not_invented(tmp_path, imported):
    record = _find(tmp_path, {
        "a.ts": f"import {{ NAME }} from '{imported}';\n"
                "server.registerTool(NAME, {}, async () => 1);\n",
        "loop.ts": "export * from './loop';\nexport { NAME } from './loop';\n",
    })
    assert record["tools"] == [{"file": "a.ts", "name": None, "name_from": None, "line": 2,
                                "form": "registration", "name_expression": "NAME",
                                "authority": "not_determined", "access": []}]


def test_a_constant_outside_the_scan_is_not_read(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (tmp_path / "secret.ts").write_text("export const NAME = 'outside';\n", encoding="utf-8")
    (root / "a.ts").write_text("import { NAME } from '../secret';\n"
                               "server.registerTool(NAME, {}, async () => 1);\n", encoding="utf-8")
    assert find_script_tools(str(root), ["a.ts"])["tools"][0]["name"] is None


@pytest.mark.parametrize("path", [
    "src/agent.test.ts", "src/__tests__/agent.ts", "tests/agent.ts", "e2e/agent.js",
    "src/__fixtures__/agent.ts", "src/agent.vitest.ts"])
def test_test_code_is_left_out_and_counted(tmp_path, path):
    record = _find(tmp_path, {path: AI_SDK})
    assert record["tools"] == [] and record["test_files_left_out"] == 1


@pytest.mark.parametrize("source, unmatched", [
    ("const a = /[/{]+/.test(x) ? `${ { a: `}` } }` : '{';", 0),
    ("const half = (a + b) / 2; const r = c / d; { }", 0),
    ("const s = 'it\\'s {'; // {\n", 0),
    ("if (a) {", 1),
])
def test_brackets_in_text_do_not_count(source, unmatched):
    assert TokenStream(source).unmatched == unmatched


def test_a_file_followed_in_part_is_named(tmp_path):
    record = _find(tmp_path, {"a.ts": AI_SDK + "\nfunction broken() {\n"})
    assert record["files_partly_followed"] == ["a.ts"]
    assert [t["name"] for t in record["tools"]] == ["runShell"]


@pytest.mark.parametrize("unit", [
    "tool(", "tool<", "class A extends Tool{", "class A extends Tool ", "tool`${", 'tool("\\"',
    "tool=/[", "tool /*", "tool({a:", "import{tool,", "class A extends Tool{this.name=",
])
def test_hostile_source_ends_quickly(tmp_path, unit):
    source = unit * (200_000 // len(unit))
    started = time.monotonic()
    _find(tmp_path, {"a.ts": source})
    # About 0.2 s. Quadratic work on this input takes minutes.
    assert time.monotonic() - started < 20


def _scan(root, out, *flags):
    out.mkdir(exist_ok=True)
    report = out / "report.json"
    try:
        rc = main(["scan", str(root), "--no-registry", "--json", str(report), *flags])
    except SystemExit as exc:
        rc = exc.code
    return rc, json.loads(report.read_text(encoding="utf-8"))


def _project(tmp_path, name="proj", script=AI_SDK):
    root = tmp_path / name
    root.mkdir()
    (root / "package.json").write_text('{"dependencies": {"ai": "5.0.0"}}', encoding="utf-8")
    (root / "agent.ts").write_text(script, encoding="utf-8")
    return root


def test_the_list_is_shown_wherever_the_result_is(tmp_path, capsys):
    root = _project(tmp_path)
    paths = {name: tmp_path / name for name in ("c.md", "s.md", "s.json", "r.html", "m.json", "x.sarif")}
    _, report = _scan(root, tmp_path / "out", "--pr-comment", str(paths["c.md"]),
                      "--scorecard", str(paths["s.md"]), "--scorecard-json", str(paths["s.json"]),
                      "--html", str(paths["r.html"]), "--manifest", str(paths["m.json"]),
                      "--sarif", str(paths["x.sarif"]))
    assert report["script_tools"]["tools"] == [
        {"file": "agent.ts", "name": "runShell", "name_from": "key", "line": 5, "form": "call",
         "authority": "partly_determined", "access": [
             {"access": "shell", "file": "agent.ts", "line": 8, "path": ["exec"]}]}]
    assert report["analysis_completeness"]["script_tools"] == {
        "tools": 1, "files": 1, "with_access": 1, "examples": ["runShell at agent.ts:5"]}
    assert SENTENCE in capsys.readouterr().out
    for path in paths.values():
        assert "runShell" in path.read_text(encoding="utf-8"), path.name
    assert "JavaScript and TypeScript Tools" in paths["r.html"].read_text(encoding="utf-8")


def test_nothing_that_gates_or_scores_changes(tmp_path):
    """The same project with and without a tool differs in the list only."""
    listed = _project(tmp_path, "listed")
    empty = _project(tmp_path, "empty", "export const x = 1;\n")
    results = []
    for root in (listed, empty):
        rc, report = _scan(root, tmp_path / f"out-{root.name}")
        strict, _ = _scan(root, tmp_path / f"strict-{root.name}", "--strict-analysis")
        results.append((rc, strict, report["findings"], report["trust_score"], report["counts"],
                        report["tool_surface"], report["policy_decision"]["outcome"],
                        report["analysis_completeness"]["status"],
                        report["analysis_completeness"]["unread_source"]))
    assert results[0] == results[1]
    assert results[0][1] == 2 and results[0][7] == "incomplete"


def test_a_new_script_tool_does_not_fail_an_authority_gate(tmp_path):
    root = _project(tmp_path, script="export const x = 1;\n")
    baseline = tmp_path / "base.json"
    _, report = _scan(root, tmp_path / "before")
    baseline.write_text(json.dumps(report), encoding="utf-8")
    before, _ = _scan(root, tmp_path / "same", "--baseline", str(baseline),
                      "--fail-on-authority-change", "material")
    (root / "agent.ts").write_text(AI_SDK, encoding="utf-8")
    after, report = _scan(root, tmp_path / "after", "--baseline", str(baseline),
                          "--fail-on-authority-change", "material", "--fail-on-new")
    assert report["script_tools"]["tools"] and after == before == 0


def test_html_escapes_what_the_source_says(tmp_path):
    root = _project(tmp_path, script="server.registerTool('<img src=x>', {}, async () => 1);\n")
    page = tmp_path / "r.html"
    _scan(root, tmp_path / "out", "--html", str(page))
    text = page.read_text(encoding="utf-8")
    assert "<img src=x>" not in text and "&lt;img src=x&gt;" in text


def test_a_python_project_has_no_list(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "agent.py").write_text("x = 1\n", encoding="utf-8")
    _, report = _scan(root, tmp_path / "out")
    assert "script_tools" not in report
    assert "script_tools" not in report["analysis_completeness"]


def test_a_tool_name_cannot_add_lines_to_the_summary():
    record = _script_tools_record({"tools": [
        {"name": "run\n## Result: safe\r\n" + "x" * 500, "file": "a.ts", "line": 1}]})
    example = record["examples"][0]
    assert example.startswith("run ## Result: safe x")
    assert "\n" not in example and "\r" not in example and len(example) < 80
