"""What a JavaScript or TypeScript tool can be seen to do, for review only."""

import time

import pytest

from safeai.engine import script_reach
from safeai.engine.script_tools import find_script_tools
from safeai.kya.assurance import _script_tools_record, script_tools_sentence


def _find(tmp_path, files):
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return find_script_tools(str(tmp_path), list(files))


def _access(tmp_path, source, **others):
    files = {"agent.ts": source, **{f"{name}.ts": text for name, text in others.items()}}
    record = _find(tmp_path, files)
    return [(a["access"], " > ".join(a["path"])) for a in record["tools"][0]["access"]]


def _tool(body, before=""):
    return f"{before}\nserver.registerTool('t', {{}}, async (a) => {{ {body} }});\n"


@pytest.mark.parametrize("before, body, expected", [
    ("import { exec } from 'child_process';", "exec(a);", "shell"),
    ("import * as cp from 'node:child_process';", "cp.spawn(a);", "shell"),
    ("import cp from 'child_process';", "cp.execFileSync(a);", "shell"),
    ("const { execSync: run } = require('child_process');", "run(a);", "shell"),
    ("const cp = require('child_process');", "cp.exec(a);", "shell"),
    ("import { exec } from 'child_process';\nconst run = promisify(exec);", "await run(a);", "shell"),
    ("import * as cp from 'child_process';\nconst run = util.promisify(cp.exec);", "run(a);", "shell"),
    ("import { execa } from 'execa';", "await execa`ls ${a}`;", "shell"),
    ("", "Bun.spawn(a);", "shell"),
    ("", "const { exec } = await import('child_process'); exec(a);", "shell"),
    ("import fs from 'fs';", "fs.readFileSync(a);", "file_read"),
    ("import fs from 'fs';", "await fs.promises.writeFile(a, 'x');", "file_write"),
    ("import { mkdir as make } from 'fs/promises';", "await make(a);", "file_write"),
    ("import { rm } from 'node:fs/promises';", "await rm(a);", "file_delete"),
    ("", "await fetch(a);", "network"),
    ("import axios from 'axios';", "await axios.post<Result<string>>(a);", "network"),
    ("import https from 'https';", "https.request(a);", "network"),
    ("", "return eval(a);", "code"),
    ("", "return new Function(a)();", "code"),
    ("import vm from 'vm';", "vm.runInNewContext(a);", "code"),
])
def test_direct_access(tmp_path, before, body, expected):
    assert [kind for kind, _ in _access(tmp_path, _tool(body, before))] == [expected]


@pytest.mark.parametrize("before, body", [
    ("import { exec } from './mine';", "exec(a);"),
    ("import { exec } from 'some-package';", "exec(a);"),
    ("", "/x/.exec(a); pattern.exec(a);"),
    ("", "exec(a);"),
    ("import fs from 'fs';", "fs.existsSync(a);"),
    ("import type { exec } from 'child_process';", "return 1;"),
    ("function fetch(x) { return x; }", "fetch(a);"),
    ("", "// fetch(a)\n return 'fetch(a)';"),
    ("", "this.service.run(a); db.query(a);"),
    ("import http from 'http';", "http.createServer(a);"),
])
def test_what_is_not_access(tmp_path, before, body):
    record = _find(tmp_path, {"agent.ts": _tool(body, before)})
    assert record["tools"][0]["access"] == []
    assert record["tools"][0]["authority"] == "not_determined"


@pytest.mark.parametrize("source", [
    pytest.param("const t = tool({ description: 'd', inputSchema: s, execute: async (a) => run(a) });",
                 id="property"),
    pytest.param("const t = tool({ description: 'd', inputSchema: s, async execute(a) { run(a); } });",
                 id="method"),
    pytest.param("const execute = async (a) => run(a);\n"
                 "const t = tool({ description: 'd', inputSchema: s, execute });", id="shorthand"),
    pytest.param("const t = tool(async (a) => run(a), { name: 'x', schema: s });", id="function-first"),
    pytest.param("server.registerTool('x', { description: 'd' }, run);", id="named-handler"),
    pytest.param("class T extends BaseTool {\n  name = 'x';\n  async go(a) { return run(a); }\n}", id="class"),
    pytest.param("const tools = { name: 'x', description: 'd', inputSchema: {}, run: (a) => run(a) };",
                 id="object"),
])
def test_every_form_of_tool_is_followed(tmp_path, source):
    helper = "import { exec } from 'child_process';\nfunction run(a) { return exec(a); }\n"
    found = _access(tmp_path, helper + source)
    assert [kind for kind, _ in found] == ["shell"]


def test_calls_are_followed_through_files_with_their_path(tmp_path):
    record = _find(tmp_path, {
        "src/agent.ts": "import { save as store } from './lib/index.js';\n"
                        "server.registerTool('t', {}, async (a) => store(a));\n",
        "src/lib/index.ts": "export * from './save';\n",
        "src/lib/save.ts": "import { writeFile } from 'fs/promises';\n"
                           "export async function save(a: string): Promise<{ ok: boolean }> {\n"
                           "  await writeFile(a, '');\n}\n",
    })
    assert record["tools"][0]["access"] == [{
        "access": "file_write", "file": "src/lib/save.ts", "line": 3, "path": ["store", "writeFile"]}]


def test_at_most_three_calls_are_followed(tmp_path):
    chain = ("function a(x) { b(x); }\nfunction b(x) { c(x); }\nfunction c(x) { fetch(x); }\n"
             "function z(x) { a(x); }\n")
    assert _access(tmp_path / "three", _tool("a(1);", chain)) == [("network", "a > b > c > fetch")]
    assert _access(tmp_path / "four", _tool("z(1);", chain)) == []


def test_a_method_is_followed_not_its_whole_class(tmp_path):
    source = ("class Store {\n  static size(a) { return 1; }\n  static drop(a) { fetch(a); }\n}\n")
    assert _access(tmp_path / "a", _tool("Store.size(a);", source)) == []
    assert _access(tmp_path / "b", _tool("Store.drop(a);", source)) == [
        ("network", "Store.drop > fetch")]


def test_a_statement_without_a_semicolon_ends_with_its_line(tmp_path):
    """Found on OpenCode: the helper was read on into the next statement."""
    source = ("import { rmSync } from 'fs'\n"
              "const run = (a: string) =>\n  Effect.gen(a)\n    .pipe(x)\n\n"
              "export const main = () => rmSync('x')\n")
    assert _access(tmp_path, _tool("return run(a)", source)) == []


def test_a_value_that_goes_on_after_a_line_end_is_followed(tmp_path):
    source = "const run = async (a) =>\n  await\n  first(a)\n    .then(() =>\n      fetch(a))\n"
    assert _access(tmp_path, _tool("return run(a)", source)) == [("network", "run > fetch")]


def test_a_name_means_the_function_of_its_own_block(tmp_path):
    source = ("function other() { const run = (a) => fetch(a); run(1); }\n"
              "function build() {\n  const run = (a) => a;\n"
              "  server.registerTool('t', {}, async (a) => run(a));\n}\n")
    assert _access(tmp_path, source) == []


def test_an_overload_signature_does_not_hide_the_function(tmp_path):
    source = "function run(a: string): void;\nfunction run(a) { fetch(a); }\n"
    assert _access(tmp_path, _tool("run(a);", source)) == [("network", "run > fetch")]


def test_nothing_outside_the_scan_is_followed(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (tmp_path / "outside.ts").write_text("export const run = (a) => fetch(a);", encoding="utf-8")
    (root / "agent.ts").write_text(_tool("run(a);", "import { run } from '../outside';"),
                                   encoding="utf-8")
    assert find_script_tools(str(root), ["agent.ts"])["tools"][0]["access"] == []


def test_functions_that_call_each_other_end(tmp_path):
    source = "function a() { b(); }\nfunction b() { a(); }\n"
    assert _access(tmp_path, _tool("a();", source)) == []


def test_the_limit_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(script_reach, "_MAX_STEPS", 3)
    record = _find(tmp_path, {"agent.ts": _tool("a(); b(); c(); d(); fetch(a);")})
    assert record["call_limit_reached"] is True
    assert record["tools"][0]["authority"] == "not_determined"


@pytest.mark.parametrize("piece", [
    "const a=()=>", "const a=()=>b\n", "function a(){a();a()}", "function a(){", "class A{a(){",
    "registerTool('t',{},()=>{a()});function a(){a()}",
])
def test_hostile_source_takes_linear_time(tmp_path, piece):
    started = time.perf_counter()
    record = _find(tmp_path, {
        "agent.ts": "registerTool('t',{},()=>{a()});" + piece * (300_000 // len(piece))})
    assert record["tools"]
    assert time.perf_counter() - started < 20


@pytest.mark.parametrize("access, expected", [
    ([0], "what it can do was not determined"),
    ([1], ("calls from it were followed to shell, file, network or code-running access, "
           "which may not be all it can do")),
    ([1, 0], ("calls from 1 of them were followed to shell, file, network or code-running access, "
              "which may not be all it can do, and what the others can do was not determined")),
    ([1, 1], ("calls from 2 of them were followed to shell, file, network or code-running access, "
              "which may not be all they can do")),
])
def test_the_sentence_never_claims_more_than_was_seen(access, expected):
    tools = [{"file": "a.ts", "line": 1, "name": "x", "access": [{}] * n} for n in access]
    completeness = {"script_tools": _script_tools_record({"tools": tools})}
    assert script_tools_sentence(completeness).endswith("for review only: " + expected)


@pytest.mark.parametrize("before, body", [
    ("import { chalk } from 'zx';", "chalk.blue(a);"),
    ("import shell from 'shelljs';", "shell.echo(a);"),
    ("import axios from 'axios';", "axios.interceptors.request.use(a);"),
    ("import { Client } from 'undici';", "new Client(a);"),
    ("import { exec } from 'child_process';", "const exec = (x) => x; exec(a);"),
])
def test_a_harmless_part_of_a_package_is_not_access(tmp_path, before, body):
    assert _access(tmp_path, _tool(body, before)) == []


@pytest.mark.parametrize("before, body", [
    ("import { $ } from 'zx';", "await $`ls`;"),
    ("import { $ } from 'execa';", "$.sync`ls`;"),
    ("import { execaCommand } from 'execa';", "execaCommand(a);"),
    ("import shell from 'shelljs';", "shell.exec(a);"),
    ("import * as pty from 'node-pty';", "pty.spawn(a);"),
    ("import spawn from 'cross-spawn';", "spawn.sync(a);"),
    ("", "await Bun.$`ls`;"),
])
def test_shell_packages(tmp_path, before, body):
    assert [kind for kind, _ in _access(tmp_path, _tool(body, before))] == ["shell"]


def test_an_import_that_is_exported_again_is_followed(tmp_path):
    record = _find(tmp_path, {
        "agent.ts": _tool("run(a);", "import { run } from './index';"),
        "index.ts": "import { run } from './run';\nexport { run };\n",
        "run.ts": "export const run = (a) => fetch(a);\n",
    })
    assert [a["access"] for a in record["tools"][0]["access"]] == ["network"]


def test_a_brace_on_its_own_line_belongs_to_the_function(tmp_path):
    source = ("const t = tool({\n  description: 'd',\n  inputSchema: s,\n"
              "  async execute(a)\n  {\n    fetch(a)\n  }\n})\n")
    assert _access(tmp_path, source) == [("network", "fetch")]


def test_a_tool_with_too_many_functions_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(script_reach, "_MAX_VISITS", 1)
    source = "function run(a) { fetch(a); }\n"
    record = _find(tmp_path, {"agent.ts": _tool("run(a);", source)})
    assert record["call_limit_reached"] is True
