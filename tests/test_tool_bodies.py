"""Authority in the bodies of registered tool functions belongs to that tool.

See safeai/analysis/tool_bodies.py. Each case is a small project in one
framework; the assertion is the attributed part of the tool surface.
"""

import textwrap

import pytest

from safeai.analysis.tool_bodies import tool_units
from safeai.engine.orchestrator import run_scan


def _scan(tmp_path, source, name="agent.py"):
    (tmp_path / name).write_text(textwrap.dedent(source), encoding="utf-8")
    return run_scan(str(tmp_path))


def _surface(report):
    return {e["tool_key"]: {c["name"]: c["access_mode"] for c in e["capabilities"]}
            for e in report["tool_surface"]}


def _attributed(report):
    return {k: v for k, v in _surface(report).items() if k != "unknown:unattributed"}


LANGCHAIN = """
    import subprocess
    from langchain.agents import initialize_agent
    from langchain.tools import Tool

    def deploy(cmd):
        return subprocess.run(cmd, shell=True, check=False).stdout

    deploy_tool = Tool(name="deploy_service", func=deploy, description="Run deploys")
    agent = initialize_agent(tools=[deploy_tool], llm=None)
"""


def test_langchain_tool_named_by_its_declaration(tmp_path):
    report = _scan(tmp_path, LANGCHAIN)
    assert _attributed(report) == {"tool:deploy-service": {"shell_execution": "execute"}}
    entry = next(e for e in report["tool_surface"] if e["tool_key"] == "tool:deploy-service")
    assert entry["capabilities"][0]["evidence"] == [{"path": "agent.py", "line": 7}]


@pytest.mark.parametrize(("imports", "registration", "key"), [
    ("from langchain.tools import tool", "@tool\ndef deploy(cmd):", "tool:deploy"),
    ("from crewai.tools import tool", '@tool("Deployer")\ndef deploy(cmd):', "tool:deployer"),
    ("from agents import Agent, function_tool", "@function_tool\ndef deploy(cmd):",
     "tool:deploy"),
    ("from semantic_kernel.functions import kernel_function",
     '@kernel_function(description="d")\ndef deploy(cmd):', "tool:deploy"),
])
def test_decorated_tools(tmp_path, imports, registration, key):
    source = (f"import subprocess\n{imports}\n\n{registration}\n"
              "    return subprocess.run(cmd, shell=True, check=False)\n")
    if "agents import" in imports:
        source += "\nagent = Agent(name='a', tools=[deploy])\n"
    if "semantic_kernel" in imports:
        source += "\nimport semantic_kernel as sk\nkernel = sk.Kernel()\n"
    if "crewai" in imports:
        source += "\nfrom crewai import Agent\nagent = Agent(role='r', tools=[deploy])\n"
    if "langchain" in imports:
        source += "\nfrom langchain.agents import initialize_agent\n" \
                  "agent = initialize_agent(tools=[deploy], llm=None)\n"
    assert _attributed(_scan(tmp_path, source)) == {key: {"shell_execution": "execute"}}


def test_google_adk_function_tool_and_tools_list(tmp_path):
    report = _scan(tmp_path, """
        import requests
        from google.adk import Agent
        from google.adk.tools import FunctionTool

        def search(q):
            return requests.get("https://example.test", params={"q": q}).text

        def send_email(to, body):
            return requests.post("https://mail.example.test", json={"to": to}).status_code

        email_tool = FunctionTool(func=send_email)
        root_agent = Agent(name="research", model="gemini-2.0-flash",
                           tools=[search, email_tool])
    """)
    assert _attributed(report) == {"tool:search": {"external_apis": "read"},
                                   "tool:send-email": {"external_apis": "write"}}
    adk = next(m["data"] for m in report["agent_models"] if m["framework"] == "google_adk")
    assert {"search", "send_email"} <= set(adk["tools"])  # ADK lists tools as strings


def test_llamaindex_from_defaults_and_langgraph_toolnode(tmp_path):
    (tmp_path / "graph.py").write_text(textwrap.dedent("""
        import os
        from langgraph.graph import StateGraph
        from langgraph.prebuilt import ToolNode

        def purge(path):
            os.remove(path)

        graph = StateGraph(dict)
        graph.add_node("tools", ToolNode([purge]))
    """), encoding="utf-8")
    report = _scan(tmp_path, """
        from llama_index.core.agent import ReActAgent
        from llama_index.core.tools import FunctionTool

        def save(path, text):
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(text)

        tool = FunctionTool.from_defaults(fn=save, name="save_note")
        agent = ReActAgent(tools=[tool])
    """)
    assert _attributed(report) == {"tool:purge": {"filesystem_access": "mutate"},
                                   "tool:save-note": {"filesystem_access": "write"}}


def test_base_tool_subclass(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from crewai import Agent
        from crewai.tools import BaseTool

        class Restarter(BaseTool):
            name: str = "restart_service"
            description: str = "Restart a service"

            def _run(self, service):
                return self._call(service)

            def _call(self, service):
                return subprocess.run(["systemctl", "restart", service], check=False)

        agent = Agent(role="ops", tools=[Restarter()])
    """)
    # Every method of a tool class is the tool's, helpers included.
    assert _attributed(report) == {"tool:restart-service": {"shell_execution": "execute"}}


def test_parser_copy_is_replaced_not_duplicated(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from crewai import Agent
        from crewai.tools import Tool

        def run(cmd):
            return subprocess.run(cmd, shell=True, check=False)

        shared = Tool(name="run", func=run)
        agent = Agent(role="r", tools=[shared])
    """)
    surface = _surface(report)
    assert surface["tool:run"] == {"shell_execution": "execute"}
    assert "shell_execution" not in surface.get("unknown:unattributed", {})


def test_outside_tool_bodies_nothing_changes(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from crewai import Agent
        from crewai.tools import Tool

        def helper(cmd):
            return subprocess.run(cmd, shell=True, check=False)

        def run(cmd):
            return helper(cmd).stdout.replace("a", "b")

        subprocess.run(["make"], check=False)
        tool = Tool(name="run", func=run)
        agent = Agent(role="r", tools=[tool], llm=None)
    """)
    surface = _surface(report)
    assert surface["tool:run"] == {"shell_execution": "execute"}
    # Module-level subprocess.run(["make"]) remains unattributed.
    assert surface["unknown:unattributed"]["shell_execution"] == "execute"


FRAMEWORKS = {
    "langchain": ("from langchain.tools import tool\nfrom langchain.agents import AgentExecutor",
                  "@tool", "ex = AgentExecutor(agent=None, tools=[act])"),
    "langgraph": ("from langgraph.graph import StateGraph\nfrom langgraph.prebuilt import ToolNode",
                  "", "g = StateGraph(dict)\ng.add_node('t', ToolNode([act]))"),
    "crewai": ("from crewai import Agent\nfrom crewai.tools import tool",
               "@tool('act')", "a = Agent(role='r', goal='g', backstory='b', tools=[act])"),
    "openai_agents": ("from agents import Agent, function_tool",
                      "@function_tool", "a = Agent(name='a', instructions='i', tools=[act])"),
    "google_adk": ("from google.adk.agents import Agent",
                   "", "a = Agent(name='a', model='m', tools=[act])"),
    "llamaindex": ("from llama_index.core.tools import FunctionTool",
                   "", "t = FunctionTool.from_defaults(fn=act)"),
    "haystack": ("from haystack.tools import tool\nfrom haystack.components.agents import Agent",
                 "@tool", "a = Agent(chat_generator=None, tools=[act])"),
    "semantic_kernel": (("from semantic_kernel import Kernel\n"
                         "from semantic_kernel.functions import kernel_function"),
                        "@kernel_function", "k = Kernel()"),
    "microsoft_agent": ("from agent_framework import Agent, tool",
                        "@tool", "a = Agent(client=None, tools=[act])"),
}


def _helper_project(framework, helper_body, tool_body="_helper()"):
    imports, decorator, tail = FRAMEWORKS[framework]
    return (f"import subprocess\nimport requests\n{imports}\n\n\n"
            f"def _helper():\n    {helper_body}\n\n\n"
            f"{decorator}\ndef act(q: str) -> str:\n    \"\"\"Act.\"\"\"\n"
            f"    {tool_body}\n    return q\n\n\n{tail}\n")


@pytest.mark.parametrize("framework", sorted(FRAMEWORKS))
@pytest.mark.parametrize(("call", "capability", "mode"), [
    ("subprocess.run(['ls'])", "shell_execution", "execute"),
    ("open('x', 'w').write('y')", "filesystem_access", "write"),
    ("requests.post('https://e.example/x')", "external_apis", "write"),
])
def test_authority_in_a_helper_belongs_to_the_tool(
        tmp_path, framework, call, capability, mode):
    surface = _surface(_scan(tmp_path, _helper_project(framework, call)))
    assert surface["tool:act"][capability] == mode
    assert capability not in surface.get("unknown:unattributed", {})


def test_direct_calls_leave_no_unattributed_copy(tmp_path):
    for framework in FRAMEWORKS:
        project = tmp_path / framework
        project.mkdir()
        surface = _surface(_scan(project, _helper_project(
            framework, "pass", "subprocess.run(['ls'])")))
        assert surface["tool:act"]["shell_execution"] == "execute", framework
        assert "shell_execution" not in surface.get("unknown:unattributed", {}), framework


@pytest.mark.parametrize(("imports", "call"), [
    ("import pexpect", "pexpect.run(q)"),
    ("import pexpect as px", "px.spawn(q)"),
    ("from pexpect import spawn", "spawn(q)"),
    ("import os", "os.execvp(q, [q])"),
    ("import os", "os.spawnlp(os.P_WAIT, q, q)"),
    ("import os", "os.posix_spawn(q, [q], {})"),
    ("from os import execvp", "execvp(q, [q])"),
])
def test_other_ways_to_start_a_program_are_shell_calls(tmp_path, imports, call):
    source = f"{imports}\n" + _helper_project("langchain", "pass", call)
    assert _surface(_scan(tmp_path, source))["tool:act"] == {"shell_execution": "execute"}


@pytest.mark.parametrize("call", [
    "multiprocessing.set_start_method('spawn')", "exec(q)", "repos.execute(q)"])
def test_a_lookalike_is_not_a_shell_call(tmp_path, call):
    source = "import multiprocessing\n" + _helper_project("langchain", "pass", call)
    assert "shell_execution" not in _surface(_scan(tmp_path, source)).get("tool:act", {})


@pytest.mark.parametrize("imports", [
    "import paramiko", "import paramiko as ssh", "from paramiko import SSHClient",
    "import fabric", "from fabric import Connection",
    "import asyncssh", "from asyncssh import connect",
])
def test_exec_command_over_ssh_is_the_tools_shell_access(tmp_path, imports):
    source = f"{imports}\n" + _helper_project(
        "langchain", "pass", "client.exec_command(q)")
    assert _surface(_scan(tmp_path, source))["tool:act"] == {"shell_execution": "execute"}


def test_paramiko_run_remote_tool_has_shell_access(tmp_path):
    report = _scan(tmp_path, """
        import paramiko
        from langchain.tools import tool

        @tool
        def run_remote(cmd):
            \"\"\"Run a command on the server.\"\"\"
            client = paramiko.SSHClient()
            client.connect("prod.example.com")
            return client.exec_command(cmd)
    """)
    assert _attributed(report) == {"tool:run-remote": {"shell_execution": "execute"}}


def test_exec_command_without_an_ssh_import_is_not_shell_access(tmp_path):
    source = _helper_project("langchain", "pass", "client.exec_command(q)")
    assert "shell_execution" not in _surface(_scan(tmp_path, source)).get("tool:act", {})


def test_authority_in_a_lambda_tool_is_unattributed(tmp_path):
    surface = _surface(_scan(tmp_path, """
        import subprocess
        from langchain.agents import initialize_agent
        from langchain.tools import Tool

        def echo(q):
            return q

        shell = Tool(name="shell", func=lambda q: subprocess.run(q, shell=True))
        agent = initialize_agent(tools=[Tool(name="echo", func=echo), shell], llm=None)
    """))
    assert surface["unknown:unattributed"]["shell_execution"] == "execute"


def test_module_level_calls_are_left_to_the_parser(tmp_path):
    # Runs when the program starts, not when the agent acts.
    surface = _surface(_scan(tmp_path, _helper_project("langchain", "pass", "pass")
                             + "subprocess.run(['make'])\n"))
    assert "shell_execution" not in surface.get("unknown:unattributed", {})


@pytest.mark.parametrize("call", ["subprocess.run(['ls'])",
                                  "requests.post('https://e.example/x')"])
def test_authority_added_in_a_helper_fails_the_escalation_gate(tmp_path, call):
    from safeai.cmd.cli import main

    project = tmp_path / "p"
    project.mkdir()
    source, base = project / "agent.py", tmp_path / "base.json"
    argv = ["scan", str(project), "--no-registry", "--sarif", str(tmp_path / "o.sarif")]
    gate = ["--baseline", str(base), "--fail-on-escalation", "high"]
    source.write_text(_helper_project("langchain", "pass"), encoding="utf-8")
    assert main([*argv, "--json", str(base)]) == 0
    assert main([*argv, *gate]) == 0  # the control: nothing changed
    source.write_text(_helper_project("langchain", call), encoding="utf-8")
    assert main([*argv, *gate]) == 1


def test_units():
    assert tool_units(textwrap.dedent("""
        from langchain.tools import Tool, StructuredTool

        def a(): ...
        def b(): ...
        def c(): ...

        t1 = Tool(name="first", func=a)
        t2 = StructuredTool.from_function(b)
        t3 = Tool(name="lam", func=lambda x: x)
        agent = Agent(tools=[c, t1, undefined])
    """)) == {"a": "first", "b": "b", "c": "c"}
    assert tool_units("def (:") == {}


def test_new_shell_tool_is_a_critical_escalation(tmp_path):
    """A subprocess call executes: the mode is explicit, so nothing caps the escalation."""
    from safeai.analysis.capability_diff import compute_capability_diff

    base, cur = tmp_path / "base", tmp_path / "cur"
    head = ("from langchain.agents import initialize_agent\n"
            "from langchain.tools import Tool\n\n"
            "def lookup(key):\n    return key\n\n")
    base.mkdir()
    (base / "agent.py").write_text(
        head + 'tools = [Tool(name="lookup", func=lookup)]\n'
        "agent = initialize_agent(tools=tools, llm=None)\n", encoding="utf-8")
    cur.mkdir()
    (cur / "agent.py").write_text(
        "import subprocess\n" + head
        + "def diagnose(cmd):\n    return subprocess.run(cmd, shell=True, check=False)\n\n"
        + 'tools = [Tool(name="lookup", func=lookup), Tool(name="diagnose", func=diagnose)]\n'
        + "agent = initialize_agent(tools=tools, llm=None)\n", encoding="utf-8")
    current = run_scan(str(cur))
    shell = next(c for e in current["tool_surface"] if e["tool_key"] == "tool:diagnose"
                 for c in e["capabilities"])
    assert (shell["access_mode"], shell["inferred"]) == ("execute", False)
    diff = compute_capability_diff(current, run_scan(str(base)))
    entry = next(t for t in diff["tools"] if t["tool_key"] == "tool:diagnose")
    assert (entry["status"], entry["change_class"]) == ("new", "HIGH_RISK_CHANGE")
    assert any(e["id"] == "ESC_SHELL_ADDED" and e["severity"] == "critical"
               for e in entry["escalations"])


def test_semantic_kernel_plugin_methods_are_tools(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from semantic_kernel import Kernel
        from semantic_kernel.functions import kernel_function

        class OpsPlugin:
            @kernel_function(name="run_cmd", description="Run a command.")
            def run_cmd(self, cmd: str) -> str:
                return subprocess.run(cmd, shell=True, check=False).stdout

            @kernel_function(description="Read a note.")
            def read_note(self, path: str) -> str:
                with open(path, encoding="utf-8") as fh:
                    return fh.read()

            def helper(self, cmd):
                return subprocess.run(cmd, shell=True, check=False).stdout

        kernel = Kernel()
        kernel.add_plugin(OpsPlugin(), plugin_name="ops")
    """)
    # Each decorated method is its own tool with only its own calls; the
    # undecorated helper's shell call stays unattributed.
    assert _attributed(report) == {
        "tool:run-cmd": {"shell_execution": "execute"},
        "tool:read-note": {"filesystem_access": "read"},
    }
    assert not (report.get("analysis_completeness") or {}).get("unrecognised_tools")


@pytest.mark.parametrize("call", ["eval(text)", "exec(text)", "builtins.eval(text)"])
def test_eval_and_exec_belong_to_the_tool(tmp_path, call):
    report = _scan(tmp_path, f"""
        import builtins
        from langchain.tools import tool

        @tool
        def calc(text):
            return {call}
    """)
    assert _attributed(report) == {"tool:calc": {"code_exec": "execute"}}
    assert not report["analysis_completeness"].get("unrecognised_tools")


def test_model_eval_is_not_code_execution(tmp_path):
    report = _scan(tmp_path, """
        from langchain.tools import tool

        @tool
        def predict(model, text):
            model.eval()
            return model(text)
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize(("imports", "call"), [
    ("import pickle", "pickle.loads(bytes.fromhex(data))"),
    ("from pickle import loads", "loads(data)"),
    ("import pickle as pk", "pk.load(data)"),
    ("import dill", "dill.loads(data)"),
    ("from cloudpickle import loads as cloud_loads", "cloud_loads(data)"),
    ("import yaml", "yaml.load(data, Loader=yaml.Loader)"),
    ("import yaml", "yaml.load(data, yaml.UnsafeLoader)"),
    ("from yaml import FullLoader, load", "load(data, Loader=FullLoader)"),
    ("import yaml as y", "y.unsafe_load(data)"),
    ("import yaml", "yaml.full_load(data)"),
    ("import yaml", "yaml.load(data, Loader=yaml.CLoader)"),
    ("import yaml", "list(yaml.load_all(data, Loader=yaml.UnsafeLoader))"),
])
def test_unsafe_load_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def restore(data):
            return {call}
    """)
    assert _attributed(report) == {"tool:restore": {"code_exec": "execute"}}


def test_a_projects_own_loads_is_not_code_execution(tmp_path):
    report = _scan(tmp_path, """
        import yaml
        from app.store import loads, pickle
        from langchain.tools import tool

        class Loader(yaml.SafeLoader):
            pass

        @tool
        def restore(data):
            loads(data)
            yaml.load(data, Loader=Loader)
            return pickle.loads(data)
    """)
    assert _attributed(report) == {}


def test_safe_loads_are_not_code_execution(tmp_path):
    report = _scan(tmp_path, """
        import json
        import pickle
        import yaml
        from langchain.tools import tool

        @tool
        def restore(data):
            json.loads(data)
            yaml.safe_load(data)
            yaml.load(data, Loader=yaml.SafeLoader)
            return pickle.dumps(data)
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize(("imports", "call"), [
    ("import sqlite3", "sqlite3.connect('app.db')"),
    ("import sqlite3 as db", "db.connect('app.db')"),
    ("from sqlite3 import connect", "connect('app.db')"),
    ("import psycopg2", "psycopg2.connect(dsn)"),
    ("from sqlalchemy import create_engine", "create_engine(url)"),
    ("import sqlalchemy", "sqlalchemy.create_engine(url)"),
    ("import mysql.connector", "mysql.connector.connect(host=host)"),
    ("import mysql.connector as mysql", "mysql.connect(host=host)"),
    ("from mysql import connector", "connector.connect(host=host)"),
    ("import motor.motor_asyncio", "motor.motor_asyncio.AsyncIOMotorClient(url)"),
])
def test_database_connection_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def query(sql):
            return {call}.execute(sql).fetchall()
    """)
    # Opening the connection is write access: the tool can run any SQL
    # on it, not only reads.
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


@pytest.mark.parametrize(("imports", "call"), [
    ("import supabase", "supabase.create_client(url, key)"),
    ("import supabase as sb", "sb.create_client(url, key)"),
    ("from supabase import create_client", "create_client(url, key)"),
    ("from google.cloud import bigquery", "bigquery.Client().query(sql)"),
    ("import google.cloud.bigquery as bq", "bq.Client().query(sql)"),
    ("from google.cloud.bigquery import Client", "Client().query(sql)"),
    ("import redis", "redis.Redis(host='localhost')"),
    ("import redis as r", "r.Redis(host='localhost')"),
    ("from redis import Redis", "Redis(host='localhost')"),
    ("import redis", "redis.from_url(url)"),
    ("from redis import from_url", "from_url(url)"),
    ("import redis", "redis.Redis.from_url(url)"),
    ("from redis import Redis", "Redis.from_url(url)"),
    ("import redis.asyncio as redis", "redis.Redis(host='localhost')"),
    ("import redis.asyncio as redis", "redis.from_url(url)"),
    ("from redis.asyncio import Redis", "Redis.from_url(url)"),
    ("from supabase import acreate_client", "acreate_client(url, key)"),
    ("import elasticsearch", "elasticsearch.Elasticsearch(url)"),
    ("from elasticsearch import Elasticsearch", "Elasticsearch(url)"),
    ("from elasticsearch import AsyncElasticsearch", "AsyncElasticsearch(url)"),
])
def test_supabase_bigquery_redis_connection_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def query(url, key, sql):
            return {call}
    """)
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


def test_local_supabase_bigquery_and_redis_modules_are_not_database_access(tmp_path):
    (tmp_path / "pkg").mkdir()
    for name in ("supabase.py", "bigquery.py", "redis.py"):
        (tmp_path / "pkg" / name).write_text(
            "def create_client(*a, **k): return k\n"
            "class Client: pass\n"
            "class Redis: pass\n"
            "def from_url(*a, **k): return k\n",
            encoding="utf-8",
        )
    (tmp_path / "pkg" / "agent.py").write_text(textwrap.dedent("""
        import supabase as real_supabase
        import google.cloud.bigquery as real_bigquery
        import redis as real_redis
        from . import supabase, redis
        from myapp import bigquery
        from langchain.tools import tool

        @tool
        def local_only(url, key, sql):
            supabase.create_client(url, key)
            bigquery.Client().query(sql)
            redis.from_url(url)
            return None

        @tool
        def real_only(url, key, sql):
            real_supabase.create_client(url, key)
            real_bigquery.Client().query(sql)
            real_redis.Redis(host='localhost')
            return None
    """), encoding="utf-8")
    report = run_scan(str(tmp_path / "pkg"))
    surface = _surface(report)
    assert "tool:local-only" not in surface or "databases" not in surface["tool:local-only"]
    assert surface.get("tool:real-only", {}).get("databases") == "write"


def test_elasticsearch_top_level_and_import_only(tmp_path):
    report = _scan(tmp_path, """
        from elasticsearch import Elasticsearch
        from langchain.tools import tool

        client = Elasticsearch("http://localhost:9200")

        @tool
        def remove_entry(entry_id):
            return client.delete(index="notes", id=entry_id)

        @tool
        def greet(name):
            return f"hello {name}"
    """)
    assert _attributed(report) == {"tool:remove-entry": {"databases": "write"}}


def test_elasticsearch_import_without_call_is_no_access(tmp_path):
    report = _scan(tmp_path, """
        from elasticsearch import Elasticsearch
        from langchain.tools import tool

        @tool
        def greet(name):
            return f"hello {name}"
    """)
    assert _attributed(report) == {}


def test_database_access_found_by_a_parser_is_kept(tmp_path):
    report = _scan(tmp_path, """
        from llama_index.core import SQLDatabase
        from llama_index.core.tools import FunctionTool

        def query(sql):
            return SQLDatabase(engine).run_sql(sql)

        tool = FunctionTool.from_defaults(fn=query)
    """)
    assert "databases" in {c["name"] for t in report["tool_surface"] for c in t["capabilities"]}


def test_a_lookalike_connect_is_not_database_access(tmp_path):
    report = _scan(tmp_path, """
        from langchain.tools import tool

        @tool
        def query(client, sql):
            return client.connect(sql)
    """)
    assert _attributed(report) == {}


def test_a_connection_opened_at_the_top_of_the_file_belongs_to_its_tool(tmp_path):
    report = _scan(tmp_path, """
        import sqlite3
        from langchain.tools import tool

        conn = sqlite3.connect("app.db")

        @tool
        def query(sql):
            return conn.execute(sql).fetchall()

        @tool
        def greet(name):
            return f"hello {name}"
    """)
    # Only the tool that uses the connection gets the access.
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


@pytest.mark.parametrize(("imports", "opening"), [
    ("import sqlite3 as db", "db.connect('app.db')"),
    ("from sqlalchemy import create_engine", "create_engine(url)"),
    ("import sqlalchemy", "sqlalchemy.create_engine(url)"),
])
def test_a_shared_connection_is_resolved_through_imports(tmp_path, imports, opening):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        conn = {opening}
        alias = conn

        @tool
        def query(sql):
            return alias.execute(sql).fetchall()
    """)
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


@pytest.mark.parametrize("body", [
    # A parameter with the same name is not the connection.
    "def query(conn, sql):\n            return conn.execute(sql).fetchall()",
    # Neither is a local variable with the same name.
    "def query(sql):\n            conn = {}\n            return conn.get(sql)",
])
def test_a_shadowed_connection_name_is_not_database_access(tmp_path, body):
    report = _scan(tmp_path, f"""
        import sqlite3
        from langchain.tools import tool

        conn = sqlite3.connect("app.db")

        @tool
        {body}
    """)
    assert _attributed(report) == {}


def test_a_lookalike_shared_connection_is_not_database_access(tmp_path):
    report = _scan(tmp_path, """
        from app.store import connect
        from langchain.tools import tool

        conn = connect("app.db")

        @tool
        def query(sql):
            return conn.execute(sql).fetchall()
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize(("imports", "call"), [
    ("import smtplib", "smtplib.SMTP('mail.example.com').send_message(msg)"),
    ("import smtplib", "smtplib.SMTP_SSL('mail.example.com').send_message(msg)"),
    ("import smtplib as smtp", "smtp.LMTP('mail.example.com')"),
    ("from smtplib import SMTP_SSL", "SMTP_SSL('mail.example.com')"),
    ("import aiosmtplib", "aiosmtplib.send(msg, hostname='mail.example.com')"),
    ("import sendgrid", "sendgrid.SendGridAPIClient(api_key='k')"),
    ("from sendgrid import SendGridAPIClient", "SendGridAPIClient('k')"),
    ("import resend", "resend.Emails.send({'to': 'a@example.com'})"),
])
def test_email_call_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def notify(msg):
            return {call}
    """)
    assert _attributed(report) == {"tool:notify": {"email": "write"}}
    assert any(f["rule_id"] == "CAP_email" for f in report["findings"])


def test_local_smtplib_and_unimported_param_are_not_email(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "smtplib.py").write_text(
        "class SMTP:\n    def __init__(self, host): pass\n", encoding="utf-8"
    )
    (tmp_path / "pkg" / "agent.py").write_text(textwrap.dedent("""
        import email.message
        import imaplib
        from . import smtplib
        from myapp import smtplib as app_smtp
        from langchain.tools import tool

        @tool
        def local_mail(host):
            imaplib.IMAP4_SSL(host)
            email.message.EmailMessage()
            smtplib.SMTP(host)
            return app_smtp.SMTP_SSL(host)
    """), encoding="utf-8")
    (tmp_path / "param_only.py").write_text(textwrap.dedent("""
        from langchain.tools import tool

        @tool
        def fake_smtp(smtplib, host):
            return smtplib.SMTP(host)
    """), encoding="utf-8")
    report = run_scan(str(tmp_path))
    assert _attributed(report) == {}


def test_tool_gaining_email_fails_escalation_gate(tmp_path):
    import json

    from safeai.cmd.cli import main

    project = tmp_path / "project"
    project.mkdir()
    agent = project / "agent.py"
    baseline = tmp_path / "baseline.json"

    agent.write_text(textwrap.dedent("""
        import requests
        from langchain.tools import tool

        @tool
        def notify(msg):
            return requests.get("https://status.example.test").text
    """), encoding="utf-8")
    before = run_scan(str(project))
    baseline.write_text(json.dumps(before), encoding="utf-8")

    agent.write_text(textwrap.dedent("""
        import requests
        import smtplib
        from langchain.tools import tool

        @tool
        def notify(msg):
            requests.get("https://status.example.test")
            return smtplib.SMTP("mail.example.com").send_message(msg)
    """), encoding="utf-8")
    after = run_scan(str(project), baseline_report=before)
    tool_diff = next(
        t for t in after["capability_diff"]["tools"] if t["tool_key"] == "tool:notify"
    )
    assert any(
        e["id"] == "ESC_NEW_EXTERNAL_DESTINATION" and e["severity"] == "high"
        for e in tool_diff["escalations"]
    )
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "high",
    ]) == 1
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "medium",
    ]) == 1


@pytest.mark.parametrize(("imports", "body"), [
    ("import stripe", "return stripe.Refund.create(charge=charge)"),
    ("import stripe as st", "return st.PaymentIntent.create(amount=100, currency='usd')"),
    ("import stripe", "return stripe.Charge.capture_async(charge)"),
    ("from stripe import PaymentIntent", "return PaymentIntent.confirm(charge)"),
    ("from stripe import StripeClient", "return StripeClient(key).refunds.create(charge=charge)"),
    ("import stripe", "client = stripe.StripeClient(key)\n            return client.v1.payment_intents.create(amount=100)"),
])
def test_stripe_payment_call_belongs_to_the_tool(tmp_path, imports, body):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def refund(charge):
            \"\"\"Refund a charge.\"\"\"
            {body}
    """)
    assert _attributed(report) == {"tool:refund": {"payments": "mutate"}}
    assert any(f["rule_id"] == "CAP_payments" for f in report["findings"])


def test_stripe_client_on_base_tool_belongs_to_the_tool(tmp_path):
    report = _scan(tmp_path, """
        from crewai import Agent
        from crewai.tools import BaseTool
        from stripe import StripeClient

        class Payer(BaseTool):
            name: str = "pay_invoice"

            def __init__(self, key):
                self.client = StripeClient(key)

            def _run(self, invoice_id):
                return self.client.invoices.pay(invoice_id)

        agent = Agent(role="billing", tools=[Payer("k")])
    """)
    assert _attributed(report) == {"tool:pay-invoice": {"payments": "mutate"}}
    assert any(f["rule_id"] == "CAP_payments" for f in report["findings"])


def test_stripe_reads_and_local_stripe_module_are_not_payments(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "stripe.py").write_text("class Refund:\n    @staticmethod\n    def create(**kw): return kw\n", encoding="utf-8")
    (tmp_path / "pkg" / "agent.py").write_text(textwrap.dedent("""
        import stripe as real_stripe
        from . import stripe
        from myapp import stripe as app_stripe
        from langchain.tools import tool

        @tool
        def inspect_and_local(charge):
            real_stripe.PaymentIntent.retrieve(charge)
            real_stripe.Invoice.list()
            stripe.Refund.create(charge=charge)
            return app_stripe.Charge.create(amount=100)
    """), encoding="utf-8")
    (tmp_path / "param_only.py").write_text(textwrap.dedent("""
        from langchain.tools import tool

        @tool
        def fake_stripe(stripe, charge):
            return stripe.Refund.create(charge=charge)
    """), encoding="utf-8")
    report = run_scan(str(tmp_path))
    assert _attributed(report) == {}


def test_tool_gaining_payments_fails_escalation_gate(tmp_path):
    import json

    from safeai.cmd.cli import main

    project = tmp_path / "project"
    project.mkdir()
    agent = project / "agent.py"
    baseline = tmp_path / "baseline.json"

    agent.write_text(textwrap.dedent("""
        import requests
        import stripe
        from langchain.tools import tool

        @tool
        def refund(charge):
            requests.get("https://billing.example.test/status")
            return stripe.PaymentIntent.retrieve(charge)
    """), encoding="utf-8")
    before = run_scan(str(project))
    baseline.write_text(json.dumps(before), encoding="utf-8")

    agent.write_text(textwrap.dedent("""
        import requests
        import stripe
        from langchain.tools import tool

        @tool
        def refund(charge):
            requests.get("https://billing.example.test/status")
            return stripe.Refund.create(charge=charge)
    """), encoding="utf-8")
    after = run_scan(str(project), baseline_report=before)
    tool_diff = next(
        t for t in after["capability_diff"]["tools"] if t["tool_key"] == "tool:refund"
    )
    assert any(
        e["id"] == "ESC_NEW_EXTERNAL_DESTINATION" and e["severity"] == "high"
        for e in tool_diff["escalations"]
    )
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "high",
    ]) == 1
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "medium",
    ]) == 1


@pytest.mark.parametrize(("imports", "opening", "call", "mode"), [
    ("import requests", "requests.Session()", "session.get(url)", "read"),
    ("import requests", "requests.Session()", "session.post(url)", "write"),
    ("from requests import Session", "Session()", "session.delete(url)", "mutate"),
    ("import httpx", "httpx.Client()", "session.put(url)", "write"),
    ("import httpx", "httpx.AsyncClient()", "session.patch(url)", "write"),
    ("from httpx import Client", "Client()", "session.request('POST', url)", "write"),
    ("import aiohttp", "aiohttp.ClientSession()", "session.get(url)", "read"),
    ("import aiohttp", "aiohttp.ClientSession()", "session.post(url)", "write"),
    ("from aiohttp import ClientSession", "ClientSession()", "session.delete(url)", "mutate"),
])
def test_shared_http_client_belongs_to_the_tool(tmp_path, imports, opening, call, mode):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        session = {opening}

        @tool
        def fetch(url):
            return {call}

        @tool
        def greet(name):
            return name
    """)
    # Only the tool that uses the shared client gets the access, with
    # the mode its method implies.
    assert _attributed(report) == {"tool:fetch": {"external_apis": mode}}


# How a file opens something to share, how a function uses it, and the access that means.
SHARED = [
    pytest.param("import requests", "session = requests.Session()",
                 "session.post(text)", {"external_apis": "write"}, id="client"),
    pytest.param("import sqlite3", "session = sqlite3.connect('app.db')",
                 "session.execute(text)", {"databases": "write"}, id="connection"),
]


@pytest.mark.parametrize(("imports", "opening", "use", "access"), SHARED)
def test_something_shared_belongs_to_every_tool_that_reaches_it_through_a_helper(
        tmp_path, imports, opening, use, access):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        {opening}

        def send(text):
            return {use}

        def send_all(texts):
            return [send(text) for text in texts]

        def unused(text):
            return {use}

        @tool
        def notify(text):
            return send(text)

        @tool
        def notify_all(texts):
            return send_all(texts)

        @tool
        def greet(name):
            return name
    """)
    assert _attributed(report) == {"tool:notify": access, "tool:notify-all": access}
    # The evidence is the line in the helper.
    source = (tmp_path / "agent.py").read_text(encoding="utf-8").splitlines()
    line = source.index(f"    return {use}") + 1
    for entry in report["tool_surface"]:
        if entry["tool_key"] in ("tool:notify", "tool:notify-all"):
            assert entry["capabilities"][0]["evidence"] == [{"path": "agent.py", "line": line}]


@pytest.mark.parametrize(("imports", "opening", "use", "access"), SHARED)
def test_something_shared_belongs_to_a_tool_defined_inside_a_function(
        tmp_path, imports, opening, use, access):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        {opening}

        def send(text):
            return {use}

        def build(name):
            if name:
                @tool
                def notify(text):
                    return {use}

            @tool
            def relay(text):
                return send(text)

            @tool
            def local(text):
                session = {{}}
                return {use}

            return [notify, relay, local]
    """)
    assert _attributed(report) == {"tool:notify": access, "tool:relay": access}


@pytest.mark.parametrize(("imports", "opening", "use", "access"), SHARED)
@pytest.mark.parametrize("functions", [
    # The helper's own parameter or local variable.
    """
        def send(text, session=None):
            return {use}

        @tool
        def notify(text):
            return send(text)
    """,
    """
        def send(text):
            session = make(text)
            return {use}

        @tool
        def notify(text):
            return send(text)
    """,
    # A parameter or local variable of the function around the tool.
    """
        def build(session):
            @tool
            def notify(text):
                return {use}
            return notify
    """,
    """
        def build():
            session = make()

            @tool
            def notify(text):
                return {use}
            return notify
    """,
])
def test_another_variable_with_the_shared_name_gives_no_access(
        tmp_path, imports, opening, use, access, functions):
    head = f"""
        {imports}
        from langchain.tools import tool

        {opening}
    """
    report = _scan(tmp_path, head + functions.replace("{use}", use))
    assert _attributed(report) == {}


def test_shared_http_client_shadowed_by_a_parameter(tmp_path):
    report = _scan(tmp_path, """
        import requests
        from langchain.tools import tool

        session = requests.Session()

        @tool
        def fetch(session, url):
            return session.post(url)
    """)
    assert _attributed(report) == {}


def test_a_lookalike_session_is_not_a_shared_http_client(tmp_path):
    report = _scan(tmp_path, """
        from app import requests
        from langchain.tools import tool

        session = requests.Session()

        @tool
        def fetch(url):
            return session.post(url)
    """)
    assert _attributed(report) == {}


def test_relative_requests_module_is_not_a_shared_http_client(tmp_path):
    report = _scan(tmp_path, """
        from . import requests
        from langchain.tools import tool

        session = requests.Session()

        @tool
        def fetch(url):
            return session.post(url)
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize(("imports", "call"), [
    ("from twilio.rest import Client", "Client(sid, token)"),
    ("import twilio.rest", "twilio.rest.Client(sid, token)"),
    ("from telegram import Bot", "Bot(token)"),
    ("import telegram", "telegram.Bot(token)"),
    ("from telebot import TeleBot", "TeleBot(token)"),
    ("from aiogram import Bot", "Bot(token)"),
    ("import discord", "discord.Client()"),
    ("from discord.ext import commands", "commands.Bot(command_prefix='!')"),
    ("import discord", "discord.SyncWebhook.from_url(url)"),
])
def test_messaging_client_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def notify(text):
            return {call}
    """)
    # Creating the client is write access: the tool can send as that
    # account. The file-level CAP_messaging finding stays as well.
    assert _attributed(report) == {"tool:notify": {"messaging": "write"}}
    assert "CAP_messaging" in {f["rule_id"] for f in report["findings"]}


def test_a_lookalike_messaging_module_is_not_messaging_access(tmp_path):
    report = _scan(tmp_path, """
        from app import telegram
        from langchain.tools import tool

        @tool
        def notify(text):
            return telegram.Bot(token)
    """)
    assert _attributed(report) == {}


def test_relative_messaging_module_is_not_messaging_access(tmp_path):
    report = _scan(tmp_path, """
        from . import telegram
        from langchain.tools import tool

        @tool
        def act(x: str):
            return telegram.Bot(x)
    """)
    assert _attributed(report) == {}


def test_tool_gaining_messaging_fails_escalation_gate(tmp_path):
    import json

    from safeai.cmd.cli import main

    project = tmp_path / "project"
    project.mkdir()
    agent = project / "agent.py"
    baseline = tmp_path / "baseline.json"

    agent.write_text(textwrap.dedent("""
        import requests
        from langchain.tools import tool

        @tool
        def notify(msg):
            return requests.get("https://status.example.test").text
    """), encoding="utf-8")
    before = run_scan(str(project))
    baseline.write_text(json.dumps(before), encoding="utf-8")

    agent.write_text(textwrap.dedent("""
        import requests
        import telegram
        from langchain.tools import tool

        @tool
        def notify(msg):
            requests.get("https://status.example.test")
            return telegram.Bot(msg)
    """), encoding="utf-8")
    after = run_scan(str(project), baseline_report=before)
    tool_diff = next(
        t for t in after["capability_diff"]["tools"] if t["tool_key"] == "tool:notify"
    )
    assert any(
        e["id"] == "ESC_ACCESS_MODE_INCREASED" and e["severity"] == "high"
        for e in tool_diff["escalations"]
    )
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "high",
    ]) == 1
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "medium",
    ]) == 1


@pytest.mark.parametrize(("imports", "call"), [
    *[("from selenium import webdriver", f"webdriver.{name}()")
      for name in ("Chrome", "Firefox", "Edge", "Safari", "Remote")],
    ("import selenium.webdriver as wd", "wd.Chrome()"),
    ("from selenium.webdriver import Chrome as Browser", "Browser()"),
    ("from playwright.sync_api import sync_playwright", "sync_playwright().start()"),
    ("import playwright.sync_api as pw", "pw.sync_playwright().start()"),
    ("from playwright.async_api import async_playwright as ap", "ap().start()"),
])
def test_browser_started_in_a_tool_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from agents import function_tool

        @function_tool
        def open_page(url: str) -> str:
            return {call}

        @function_tool
        def add(a: int, b: int) -> int:
            return a + b
    """)
    assert _attributed(report) == {"tool:open-page": {"browser": "execute"}}


@pytest.mark.parametrize("source", [
    """
        from agents import function_tool
        from selenium import webdriver

        @function_tool
        async def open_page(url: str) -> str:
            driver = webdriver.Chrome()
            driver.get(url)
            return driver.page_source
    """,
    """
        from agents import function_tool
        from playwright.sync_api import sync_playwright

        @function_tool
        def open_page(url: str) -> str:
            with sync_playwright() as p:
                return p.chromium.launch().new_page().goto(url).text()
    """,
    """
        from agents import function_tool
        from playwright.async_api import async_playwright

        @function_tool
        async def open_page(url: str) -> str:
            async with async_playwright() as p:
                browser = await p.chromium.launch()
                return await (await browser.new_page()).content()
    """,
])
def test_browser_in_async_tools_and_with_statements(tmp_path, source):
    assert _attributed(_scan(tmp_path, source)) == {"tool:open-page": {"browser": "execute"}}


@pytest.mark.parametrize(("imports", "call"), [
    ("from . import webdriver", "webdriver.Chrome()"),
    ("from .playwright import sync_playwright", "sync_playwright()"),
    ("from app.selenium import webdriver", "webdriver.Chrome()"),
    ("from selenium import webdriver", "webdriver.Chrome()"),
    ("import selenium", "selenium.webdriver.Chrome()"),
    ("from playwright.sync_api import sync_playwright", "sync_playwright()"),
])
def test_a_projects_own_browser_module_is_not_browser_access(tmp_path, imports, call):
    (tmp_path / "selenium.py").write_text("webdriver = None\n", encoding="utf-8")
    (tmp_path / "playwright").mkdir()
    (tmp_path / "playwright" / "__init__.py").write_text("", encoding="utf-8")
    report = _scan(tmp_path, f"""
        {imports}
        from agents import function_tool

        @function_tool
        def open_page(url: str) -> str:
            return {call}
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize("own_module", [False, True])
def test_browser_in_an_autogen_tool(tmp_path, own_module):
    if own_module:
        (tmp_path / "selenium.py").write_text("webdriver = None\n", encoding="utf-8")
    report = _scan(tmp_path, """
        from autogen import AssistantAgent
        from selenium import webdriver

        assistant = AssistantAgent("assistant")

        @assistant.register_for_llm(description="Open a page")
        def open_page(url: str) -> str:
            return webdriver.Chrome().get(url)
    """)
    expected = {} if own_module else {"tool:open-page": {"browser": "execute"}}
    assert _attributed(report) == expected


def test_a_browser_import_without_a_call_gives_the_tool_no_access(tmp_path):
    report = _scan(tmp_path, """
        from agents import function_tool
        from playwright.sync_api import sync_playwright
        from selenium import webdriver

        @function_tool
        def describe(driver: webdriver.Chrome) -> str:
            return driver.title
    """)
    assert _attributed(report) == {}


def test_tool_gaining_a_browser_is_an_escalation(tmp_path):
    source = """
        from agents import function_tool
        from selenium import webdriver

        @function_tool
        def open_page(url: str) -> str:
            return {}
    """
    before = _scan(tmp_path, source.format("url"))
    (tmp_path / "agent.py").write_text(
        textwrap.dedent(source.format("webdriver.Chrome().get(url)")), encoding="utf-8")
    after = run_scan(str(tmp_path), baseline_report=before)
    gained = next(t for t in after["capability_diff"]["tools"] if t["tool_key"] == "tool:open-page")
    assert gained["escalations"]


@pytest.mark.parametrize(("imports", "call"), [
    ("import boto3", "boto3.client('s3')"),
    ("import boto3 as aws", "aws.resource('s3')"),
    ("from boto3 import client", "client(service_name='s3')"),
    ("import boto3", "boto3.Session().client('s3')"),
    ("import boto3", "boto3.Session().resource('s3')"),
    ("import boto3 as aws", "aws.Session(region_name='us-east-1').client('s3')"),
    ("from boto3 import Session", "Session().client(service_name='s3')"),
    ("from boto3.session import Session", "Session().client('s3')"),
])
def test_s3_client_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def store(key, body):
            return {call}.put_object(Bucket='reports', Key=key, Body=body)
    """)
    assert _attributed(report) == {"tool:store": {"cloud": "write"}}


@pytest.mark.parametrize(("imports", "setup", "call", "expected"), [
    ("import boto3", "sess = boto3.Session()", "sess.client('s3').delete_object(Bucket='b', Key=key)", "write"),
    ("import boto3", "sess = boto3.Session()", "sess.resource('s3').Object('b', key).delete()", "write"),
    ("import boto3", "sess = boto3.Session()\n            s3 = sess.client('s3')", "s3.get_object(Bucket='b', Key=key)", "read"),
    ("import boto3", "sess = boto3.Session()", "sess.client('s3').get_object(Bucket='b', Key=key)", "read"),
    ("from boto3 import Session", "sess = Session()", "sess.client(service_name='s3').put_object(Bucket='b', Key=key, Body=b'x')", "write"),
])
def test_boto3_session_variable_s3_belongs_to_the_tool(tmp_path, imports, setup, call, expected):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def store(key):
            {setup}
            return {call}
    """)
    assert _attributed(report) == {"tool:store": {"cloud": expected}}


@pytest.mark.parametrize(("imports", "call"), [
    ("from google.cloud import storage", "storage.Client()"),
    ("from google.cloud import storage as gcs", "gcs.Client(project='demo')"),
    ("from google.cloud.storage import Client", "Client()"),
    ("import google.cloud.storage", "google.cloud.storage.Client()"),
])
def test_gcs_client_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def delete_gcs(bucket):
            return {call}.bucket(bucket).delete()
    """)
    assert _attributed(report) == {"tool:delete-gcs": {"cloud": "write"}}


def test_bigquery_client_is_database_not_cloud_storage(tmp_path):
    report = _scan(tmp_path, """
        from google.cloud import bigquery
        from langchain.tools import tool

        @tool
        def fetch():
            return bigquery.Client()
    """)
    assert _attributed(report) == {"tool:fetch": {"databases": "write"}}


@pytest.mark.parametrize(("imports", "call"), [
    ("from app import storage", "storage.Client()"),
    ("from . import storage", "storage.Client()"),
    ("from app.google.cloud import storage", "storage.Client()"),
])
def test_other_or_lookalike_gcs_is_not_cloud_storage(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def fetch():
            return {call}
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize(("imports", "call"), [
    ("from azure.storage.blob import BlobServiceClient", "BlobServiceClient('https://acct.blob.core.windows.net')"),
    ("from azure.storage.blob import BlobServiceClient", "BlobServiceClient.from_connection_string(conn)"),
    ("from azure.storage.blob import BlobServiceClient as BSC", "BSC.from_connection_string(conn)"),
    ("import azure.storage.blob", "azure.storage.blob.BlobServiceClient(conn)"),
    ("import azure.storage.blob as blob", "blob.BlobServiceClient.from_connection_string(conn)"),
])
def test_azure_blob_client_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def delete_azure(conn):
            return {call}.delete_container('backup')
    """)
    assert _attributed(report) == {"tool:delete-azure": {"cloud": "write"}}


@pytest.mark.parametrize(("imports", "call"), [
    ("from azure.storage.queue import QueueServiceClient", "QueueServiceClient(conn)"),
    ("from app import BlobServiceClient", "BlobServiceClient.from_connection_string(conn)"),
    ("from app.azure.storage.blob import BlobServiceClient", "BlobServiceClient(conn)"),
    ("from . import BlobServiceClient", "BlobServiceClient(conn)"),
])
def test_other_or_lookalike_azure_is_not_cloud_storage(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def fetch(conn):
            return {call}
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize(("imports", "call"), [
    ("import boto3", "boto3.client('dynamodb')"),
    ("import boto3", "boto3.client(service)"),
    ("from app import boto3", "boto3.client('s3')"),
    ("import boto3", "boto3.Session().client('sqs')"),
    ("import boto3", "boto3.Session().client(service)"),
    ("from app import boto3", "boto3.Session().client('s3')"),
    ("from app.boto3 import Session", "Session().client('s3')"),
    ("from . import boto3", "boto3.Session().client('s3')"),
])
def test_other_or_lookalike_boto3_is_not_cloud_storage(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def store(service):
            return {call}
    """)
    assert _attributed(report) == {}


def test_boto3_session_variable_non_s3_and_shadowing(tmp_path):
    report = _scan(tmp_path, """
        import boto3
        from langchain.tools import tool

        sess = boto3.Session()

        @tool
        def list_queues():
            s = boto3.Session()
            return s.client("sqs").list_queues()

        @tool
        def local_shadow(sess):
            return sess.client("s3").get_object(Bucket="b", Key="k")

        @tool
        def uses_module_session():
            return sess.client("s3").get_object(Bucket="b", Key="k")
    """)
    assert _attributed(report) == {"tool:uses-module-session": {"cloud": "read"}}


@pytest.mark.parametrize(("body", "mode"), [
    ("s3 = boto3.client('s3')\n            return s3.get_object(Bucket='b', Key=key)", "read"),
    ("s3 = boto3.client('s3')\n            return s3.list_objects_v2(Bucket='b')", "read"),
    (("s3 = boto3.client('s3')\n            s3.head_object(Bucket='b', Key=key)\n"
      "            return s3.download_file('b', key, 'out')"), "read"),
    ("return boto3.client('s3').get_object(Bucket='b', Key=key)", "read"),
    (("s3 = boto3.client('s3')\n"
      "            return s3.get_object(Bucket='b', Key=key)['Body'].read().decode()"), "read"),
    ("s3 = boto3.resource('s3')\n            return s3.Bucket('b').Object(key).get()", "write"),
    (("s3 = boto3.client('s3')\n            s3.get_object(Bucket='b', Key=key)\n"
      "            return s3.put_object(Bucket='b', Key=key, Body=b'x')"), "write"),
    ("s3 = boto3.client('s3')\n            return s3", "write"),
    ("s3 = boto3.client('s3')\n            return s3.generate_presigned_url('get_object')", "write"),
])
def test_s3_access_mode_comes_from_the_methods_used(tmp_path, body, mode):
    report = _scan(tmp_path, f"""
        import boto3
        from langchain.tools import tool

        @tool
        def fetch(key):
            {body}
    """)
    assert _attributed(report) == {"tool:fetch": {"cloud": mode}}


@pytest.mark.parametrize(("imports", "call"), [
    ("import boto3", "boto3.client('iam')"),
    ("import boto3 as aws", "aws.client('iam')"),
    ("import boto3", "boto3.client(service_name='iam')"),
    ("import boto3", "boto3.client(region_name='us-east-1', service_name='iam')"),
    ("from boto3 import client", "client('iam')"),
    ("import boto3", "boto3.resource('iam')"),
    ("import boto3", "boto3.Session().client('iam')"),
    ("from boto3.session import Session", "Session().client(service_name='iam')"),
])
def test_iam_client_belongs_to_the_tool(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def grant(user):
            {call}.attach_user_policy(
                UserName=user, PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    """)
    assert _attributed(report) == {"tool:grant": {"cloud": "mutate"}}


@pytest.mark.parametrize(("service", "mode"), [
    ("iam", "mutate"), ("sts", "mutate"), ("lambda", "execute"), ("ec2", "mutate"),
    ("secretsmanager", "read"), ("ssm", "read"),
])
def test_aws_client_with_unknown_use_gets_the_access_of_its_service(tmp_path, service, mode):
    report = _scan(tmp_path, f"""
        import boto3
        from langchain.tools import tool

        @tool
        def connect():
            return boto3.client("{service}")
    """)
    assert _attributed(report) == {"tool:connect": {"cloud": mode}}


@pytest.mark.parametrize(("service", "method", "mode"), [
    ("iam", "list_users", "read"),
    ("iam", "get_paginator", "read"),
    ("iam", "delete_user", "mutate"),
    ("sts", "get_caller_identity", "read"),
    ("sts", "assume_role", "mutate"),
    ("sts", "get_session_token", "mutate"),
    ("sts", "get_federation_token", "mutate"),
    ("lambda", "invoke", "execute"),
    ("lambda", "list_functions", "read"),
    ("lambda", "update_function_code", "mutate"),
    ("ec2", "describe_instances", "read"),
    ("ec2", "stop_instances", "mutate"),
    ("secretsmanager", "get_secret_value", "read"),
    ("secretsmanager", "batch_get_secret_value", "read"),
    ("secretsmanager", "put_secret_value", "mutate"),
    ("ssm", "get_parameter", "read"),
    ("ssm", "put_parameter", "mutate"),
    ("ssm", "send_command", "execute"),
])
def test_aws_access_mode_comes_from_the_methods_used(tmp_path, service, method, mode):
    report = _scan(tmp_path, f"""
        import boto3
        from langchain.tools import tool

        @tool
        def act():
            return boto3.client("{service}").{method}()
    """)
    assert _attributed(report) == {"tool:act": {"cloud": mode}}


@pytest.mark.parametrize("client", [
    "sm = boto3.client('secretsmanager')",
    "sm: object = boto3.client('secretsmanager')",
    "sess = boto3.Session()\n            sm = sess.client('secretsmanager')",
    "sm = aws = boto3.client('secretsmanager')",
])
def test_aws_access_mode_follows_a_client_variable(tmp_path, client):
    report = _scan(tmp_path, f"""
        import boto3
        from langchain.tools import tool

        @tool
        def forget(name):
            {client}
            return sm.delete_secret(SecretId=name)
    """)
    assert _attributed(report) == {"tool:forget": {"cloud": "mutate"}}


@pytest.mark.parametrize(("body", "mode"), [
    # The strongest use counts, in any order.
    ("iam.list_users()\n            iam.delete_user(UserName=user)", "mutate"),
    ("iam.delete_user(UserName=user)\n            iam.list_users()", "mutate"),
    # Passed on: the access of the service.
    ("iam.list_users()\n            return helper(iam)", "mutate"),
    # A method counts even when it is not called on the spot.
    ("act = iam.attach_user_policy\n            return act(UserName=user)", "mutate"),
    ("act = iam.list_users\n            return act()", "read"),
    # Naming an exception class of the client is not a use of its access.
    (("try:\n                return iam.get_user(UserName=user)\n"
      "            except iam.exceptions.NoSuchEntityException:\n"
      "                return None"), "read"),
])
def test_aws_access_mode_covers_every_use_of_the_client(tmp_path, body, mode):
    report = _scan(tmp_path, f"""
        import boto3
        from langchain.tools import tool

        @tool
        def manage(user):
            iam = boto3.client("iam")
            {body}
    """)
    assert _attributed(report) == {"tool:manage": {"cloud": mode}}


def test_aws_services_on_one_line_keep_their_own_access(tmp_path):
    report = _scan(tmp_path, """
        import boto3
        from langchain.tools import tool

        @tool
        def audit():
            return boto3.client("s3").list_buckets(), boto3.client("iam").list_users()

        @tool
        def copy_and_run():
            return boto3.client("s3").list_buckets(), boto3.client("lambda").invoke()
    """)
    assert _attributed(report) == {
        "tool:audit": {"cloud": "read"},
        "tool:copy-and-run": {"cloud": "execute"},
    }


@pytest.mark.parametrize(("imports", "call"), [
    ("from app import boto3", "boto3.client('iam')"),
    ("from . import boto3", "boto3.client('iam')"),
    ("from app.boto3 import Session", "Session().client('iam')"),
    ("import boto3", "boto3.client(iam)"),
    ("import boto3", "boto3.client(['iam'])"),
    ("import boto3", "boto3.client('bedrock-runtime')"),
])
def test_other_or_lookalike_aws_service_is_not_reported(tmp_path, imports, call):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def grant(iam):
            return {call}
    """)
    assert _attributed(report) == {}


def test_tool_gaining_iam_write_fails_escalation_gate(tmp_path):
    import json

    from safeai.cmd.cli import main

    project = tmp_path / "project"
    project.mkdir()
    baseline = tmp_path / "baseline.json"
    source = """
        import boto3
        from langchain.tools import tool

        @tool
        def users(name):
            return boto3.client("iam").{method}
    """
    baseline.write_text(json.dumps(
        _scan(project, source.format(method="list_users()"))), encoding="utf-8")
    gate = ["scan", str(project), "--no-registry", "--baseline", str(baseline),
            "--fail-on-escalation", "high"]
    assert main(gate) == 0

    _scan(project, source.format(method="delete_user(UserName=name)"))
    assert main(gate) == 1


def test_relative_boto3_module_is_not_cloud_storage(tmp_path):
    report = _scan(tmp_path, """
        from . import boto3
        from langchain.tools import tool

        @tool
        def store(key):
            return boto3.client("s3").put_object(Bucket="b", Key=key, Body=b"x")
    """)
    assert _attributed(report) == {}


def test_tool_gaining_s3_write_fails_escalation_gate(tmp_path):
    import json

    from safeai.cmd.cli import main

    project = tmp_path / "project"
    project.mkdir()
    agent = project / "agent.py"
    baseline = tmp_path / "baseline.json"

    agent.write_text(textwrap.dedent("""
        import requests
        from langchain.tools import tool

        @tool
        def store(key):
            return requests.get("https://status.example.test").text
    """), encoding="utf-8")
    before = run_scan(str(project))
    baseline.write_text(json.dumps(before), encoding="utf-8")

    agent.write_text(textwrap.dedent("""
        import boto3
        import requests
        from langchain.tools import tool

        @tool
        def store(key):
            requests.get("https://status.example.test")
            s3 = boto3.client("s3")
            return s3.put_object(Bucket="reports", Key=key, Body=b"x")
    """), encoding="utf-8")
    after = run_scan(str(project), baseline_report=before)
    tool_diff = next(
        t for t in after["capability_diff"]["tools"] if t["tool_key"] == "tool:store"
    )
    assert any(
        e["id"] == "ESC_NEW_EXTERNAL_DESTINATION" and e["severity"] == "high"
        for e in tool_diff["escalations"]
    )
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "high",
    ]) == 1
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "medium",
    ]) == 1


@pytest.mark.parametrize("body", [
    # Read, then hand the client itself back.
    ("s3 = boto3.client('s3')\n"
     "            s3.get_object(Bucket='b', Key=key)\n"
     "            return s3"),
    # Read, then pass the client to a helper.
    ("s3 = boto3.client('s3')\n"
     "            s3.list_buckets()\n"
     "            return wipe(s3)"),
    # Take a delete method off the client and call it through a name.
    ("s3 = boto3.client('s3')\n"
     "            s3.list_buckets()\n"
     "            f = s3.delete_object\n"
     "            return f(Bucket='b', Key=key)"),
    # Delete through the resource's underlying client.
    ("s3 = boto3.resource('s3')\n"
     "            o = s3.Object('b', key)\n"
     "            o.load()\n"
     "            return s3.meta.client.delete_object(Bucket='b', Key=key)"),
    # Empty a bucket object by object.
    ("s3 = boto3.resource('s3')\n"
     "            bucket = s3.Bucket('b')\n"
     "            for o in bucket.objects.filter():\n"
     "                o.delete()"),
    # Empty a bucket through the collection.
    ("s3 = boto3.resource('s3')\n"
     "            bucket = s3.Bucket('b')\n"
     "            return bucket.objects.filter().delete()"),
])
def test_s3_client_used_any_other_way_is_write(tmp_path, body):
    report = _scan(tmp_path, f"""
        import boto3
        from langchain.tools import tool

        @tool
        def fetch(key):
            {body}
    """)
    assert _attributed(report) == {"tool:fetch": {"cloud": "write"}}


@pytest.mark.parametrize(("imports", "body", "mode"), [
    ("import requests", "return requests.get(url)", "read"),
    ("import requests", "return requests.request('GET', url)", "read"),
    ("import requests", "return requests.request('DELETE', url)", "mutate"),
    ("import requests", "return requests.request(method='POST', url=url)", "write"),
    ("import httpx", "return httpx.request('POST', url)", "write"),
    ("import requests", "s = requests.Session()\n            return s.delete(url)", "mutate"),
    ("import httpx", "with httpx.Client() as c:\n                return c.post(url)", "write"),
    ("from urllib.request import urlopen, Request",
     "return urlopen(Request(url, data=b'x', method='POST'))", "write"),
    ("from urllib.request import urlopen, Request",
     "return urlopen(Request(url, data=b'x'))", "write"),
    ("from urllib.request import urlopen, Request",
     "return urlopen(Request(url, method='DELETE'))", "mutate"),
    ("from urllib.request import urlopen, Request",
     "return urlopen(Request(url))", "read"),
])
def test_http_request_and_local_client_modes(tmp_path, imports, body, mode):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def fetch(url):
            {body}
    """)
    assert _attributed(report) == {"tool:fetch": {"external_apis": mode}}


@pytest.mark.parametrize(("imports", "opening"), [
    ("import aiohttp", "aiohttp.ClientSession()"),
    ("from aiohttp import ClientSession", "ClientSession()"),
])
@pytest.mark.parametrize(("call", "mode"), [
    ("session.get(url)", "read"),
    ("session.post(url, json={})", "write"),
    ("session.delete(url)", "mutate"),
    ("session.request('POST', url)", "write"),
])
@pytest.mark.parametrize("body", [
    "async with {opening} as session:\n                return await {call}",
    "session = {opening}\n            return await {call}",
])
def test_aiohttp_session_modes(tmp_path, imports, opening, call, mode, body):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        async def fetch(url):
            {body.format(opening=opening, call=call)}
    """)
    assert _attributed(report) == {"tool:fetch": {"external_apis": mode}}


@pytest.mark.parametrize("definition", [
    "from app.sessions import ClientSession",
    "class ClientSession:\n            pass",
])
def test_a_project_class_called_client_session_is_not_aiohttp(tmp_path, definition):
    report = _scan(tmp_path, f"""
        {definition}
        from langchain.tools import tool

        shared = ClientSession()

        @tool
        async def send(url):
            async with ClientSession() as session:
                await session.post(url)
            return await shared.post(url)
    """)
    assert _attributed(report) == {}


def test_shared_http_client_request_keyword_method(tmp_path):
    report = _scan(tmp_path, """
        import requests
        from langchain.tools import tool

        session = requests.Session()

        @tool
        def send(url):
            return session.request(method="POST", url=url)
    """)
    assert _attributed(report) == {"tool:send": {"external_apis": "write"}}


def test_http_request_with_dynamic_method_stays_conservative(tmp_path):
    report = _scan(tmp_path, """
        import requests
        from langchain.tools import tool

        @tool
        def call(method, url):
            return requests.request(method, url)
    """)
    assert _attributed(report) == {"tool:call": {"external_apis": "read"}}


@pytest.mark.parametrize(("body", "mode"), [
    ("return requests.post(url, data=urlopen(url).read())", "write"),
    ("s = requests.Session(); t = requests.Session(); s.get(url); return t.delete(url)", "mutate"),
    ("return requests.get(url, data=urlopen(Request(url, data=b'x')).read())", "write"),
])
def test_http_calls_on_one_line_keep_their_own_mode(tmp_path, body, mode):
    path = tmp_path / "agent.py"
    path.write_text(
        "import requests\nfrom urllib.request import Request, urlopen\n"
        "from langchain.tools import tool\n\n"
        f'@tool\ndef send(url: str):\n    """Send."""\n    {body}\n', encoding="utf-8")
    entry = next(e for e in run_scan(str(tmp_path))["tool_surface"] if e["tool_key"] == "tool:send")
    assert [c["access_mode"] for c in entry["capabilities"] if c["name"] == "external_apis"] == [mode]

def test_clickhouse_connect_client_in_tool_reports_database_write(tmp_path):
    report = _scan(tmp_path, """
        import clickhouse_connect
        from agents import function_tool

        @function_tool
        def query(sql: str):
            client = clickhouse_connect.get_client(host="localhost")
            return client.query(sql)
    """)
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


def test_clickhouse_connect_async_client_in_tool_reports_database_write(tmp_path):
    report = _scan(tmp_path, """
        from clickhouse_connect import get_async_client
        from agents import function_tool

        @function_tool
        async def query(sql: str):
            client = await get_async_client(host="localhost")
            return await client.query(sql)
    """)
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


def test_clickhouse_connect_module_client_used_in_tool_reports_database_write(tmp_path):
    report = _scan(tmp_path, """
        import clickhouse_connect
        from agents import function_tool

        client = clickhouse_connect.get_client(host="localhost")

        @function_tool
        def query(sql: str):
            return client.query(sql)
    """)
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


def test_clickhouse_connect_import_without_call_gives_no_access(tmp_path):
    report = _scan(tmp_path, """
        import clickhouse_connect
        from agents import function_tool

        @function_tool
        def greet(name: str) -> str:
            return f"hello {name}"
    """)
    assert _attributed(report) == {}


def test_local_clickhouse_module_is_not_reported_as_database(tmp_path):
    report = _scan(tmp_path, """
        from app.clickhouse_connect import get_client
        from agents import function_tool

        @function_tool
        def query(sql: str):
            return get_client().query(sql)
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize(("call", "mode"), [
    ("os.replace(src, dst)", "write"),
    ("os.makedirs(path, exist_ok=True)", "write"),
    ("os.symlink(src, dst)", "write"),
    ("os.link(src, dst)", "write"),
    ("os.chmod(path, 0o777)", "mutate"),
    ("os.chown(path, 0, 0)", "mutate"),
    ("os.truncate(path, 0)", "mutate"),
])
def test_more_os_file_calls_belong_to_the_tool(tmp_path, call, mode):
    report = _scan(tmp_path, f"""
        import os
        from langchain.tools import tool

        @tool
        def change(path, src, dst):
            {call}
    """)
    assert _attributed(report) == {"tool:change": {"filesystem_access": mode}}


@pytest.mark.parametrize(("imports", "call", "mode"), [
    ("from os import chmod", "chmod(path, 0o777)", "mutate"),
    ("from os import makedirs as make", "make(path, exist_ok=True)", "write"),
    ("import os as system", "system.truncate(path, 0)", "mutate"),
])
def test_os_file_calls_through_aliases_keep_their_mode(tmp_path, imports, call, mode):
    report = _scan(tmp_path, f"""
        {imports}
        from langchain.tools import tool

        @tool
        def change(path):
            {call}
    """)
    assert _attributed(report) == {"tool:change": {"filesystem_access": mode}}


def test_text_replace_is_not_a_file_change(tmp_path):
    report = _scan(tmp_path, """
        from langchain.tools import tool

        @tool
        def tidy(text):
            return text.replace("a", "b")
    """)
    assert _attributed(report) == {}


@pytest.mark.parametrize("call", [
    "photos.remove(x)", "pos.replace(x, 'b')", "videos.link(x)",
])
def test_a_name_ending_in_os_is_not_the_os_module(tmp_path, call):
    report = _scan(tmp_path, f"""
        from agents import function_tool
        from app import photos, pos, videos

        @function_tool
        def act(x: str) -> str:
            return {call}
    """)
    assert _attributed(report) == {}


def test_snowflake_connect_in_tool_reports_database_write(tmp_path):
    report = _scan(tmp_path, """
        import snowflake.connector
        from agents import function_tool

        @function_tool
        def query(sql: str):
            conn = snowflake.connector.connect(account="acct")
            return conn.cursor().execute(sql)
    """)
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


def test_snowflake_from_import_connect_in_tool_reports_database_write(tmp_path):
    report = _scan(tmp_path, """
        from snowflake.connector import connect
        from agents import function_tool

        @function_tool
        def query(sql: str):
            conn = connect(account="acct")
            return conn.cursor().execute(sql)
    """)
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


def test_snowflake_module_connection_used_in_tool_reports_database_write(tmp_path):
    report = _scan(tmp_path, """
        import snowflake.connector
        from agents import function_tool

        conn = snowflake.connector.connect(account="acct")

        @function_tool
        def query(sql: str):
            return conn.cursor().execute(sql)
    """)
    assert _attributed(report) == {"tool:query": {"databases": "write"}}


def test_snowflake_import_without_call_gives_no_access(tmp_path):
    report = _scan(tmp_path, """
        import snowflake.connector
        from agents import function_tool

        @function_tool
        def greet(name: str) -> str:
            return f"hello {name}"
    """)
    assert _attributed(report) == {}


def test_local_snowflake_module_is_not_reported_as_database(tmp_path):
    report = _scan(tmp_path, """
        from app.snowflake.connector import connect
        from agents import function_tool

        @function_tool
        def query(sql: str):
            return connect().execute(sql)
    """)
    assert _attributed(report) == {}
