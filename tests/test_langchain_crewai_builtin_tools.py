"""Tests for built-in tools in LangChain and CrewAI (#665)."""

import textwrap

from safeai.engine.orchestrator import run_scan


def _scan(tmp_path, source, name="agent.py"):
    (tmp_path / name).write_text(textwrap.dedent(source), encoding="utf-8")
    return run_scan(str(tmp_path))


def _attributed(report):
    return {
        e["tool_key"]: {c["name"]: c["access_mode"] for c in e["capabilities"]}
        for e in report["tool_surface"]
        if e["tool_key"] != "unknown:unattributed"
    }


def test_langchain_builtin_tools_and_middleware(tmp_path):
    report = _scan(tmp_path, """
        from langchain.agents import create_agent
        from langchain.agents.middleware import ShellToolMiddleware
        from langchain_community.tools import (
            DeleteFileTool,
            QuerySQLDatabaseTool,
            ReadFileTool,
            RequestsDeleteTool,
            RequestsPostTool,
            ShellTool,
            WriteFileTool,
        )
        from langchain_experimental.tools import PythonREPLTool

        agent = create_agent(
            "openai:gpt-5",
            tools=[
                ShellTool(),
                PythonREPLTool(),
                WriteFileTool(),
                ReadFileTool(),
                DeleteFileTool(),
                QuerySQLDatabaseTool(),
                RequestsPostTool(),
                RequestsDeleteTool(),
            ],
            middleware=[ShellToolMiddleware()],
        )
    """)
    assert _attributed(report) == {
        "tool:shelltool": {"shell_execution": "execute"},
        "tool:pythonrepltool": {"code_exec": "execute"},
        "tool:writefiletool": {"filesystem_access": "write"},
        "tool:readfiletool": {"filesystem_access": "read"},
        "tool:deletefiletool": {"filesystem_access": "mutate"},
        "tool:querysqldatabasetool": {"databases": "write"},
        "tool:requestsposttool": {"external_apis": "write"},
        "tool:requestsdeletetool": {"external_apis": "mutate"},
        "tool:shelltoolmiddleware": {"shell_execution": "execute"},
    }


def test_langchain_aliased_builtin_tool(tmp_path):
    report = _scan(tmp_path, """
        from langchain.agents import create_agent
        from langchain_community.tools import ShellTool as Bash

        agent = create_agent("openai:gpt-5", tools=[Bash()])
    """)
    assert _attributed(report) == {"tool:shelltool": {"shell_execution": "execute"}}


def test_langchain_local_class_shadowing_ignored(tmp_path):
    report = _scan(tmp_path, """
        from langchain.agents import create_agent

        class ShellTool:
            pass

        agent = create_agent("openai:gpt-5", tools=[ShellTool()])
    """)
    assert "tool:shelltool" not in _attributed(report)


def test_langchain_own_community_package_ignored(tmp_path):
    pkg = tmp_path / "langchain_community" / "tools"
    pkg.mkdir(parents=True)
    (tmp_path / "langchain_community" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__init__.py").write_text("class ShellTool:\n    pass\n", encoding="utf-8")
    report = _scan(tmp_path, """
        from langchain.agents import create_agent
        from langchain_community.tools import ShellTool

        agent = create_agent("openai:gpt-5", tools=[ShellTool()])
    """, name="main.py")
    assert "tool:shelltool" not in _attributed(report)


def test_crewai_builtin_tools(tmp_path):
    report = _scan(tmp_path, """
        from crewai import Agent
        from crewai_tools import (
            E2BExecTool,
            FileReadTool,
            FileWriterTool,
            NL2SQLTool,
            ScrapeWebsiteTool,
        )

        agent = Agent(
            role="r",
            goal="g",
            backstory="b",
            tools=[
                FileWriterTool(),
                FileReadTool(),
                NL2SQLTool(db_uri="postgresql://db/app"),
                ScrapeWebsiteTool(),
                E2BExecTool(),
            ],
        )
    """)
    assert _attributed(report) == {
        "tool:filewritertool": {"filesystem_access": "write"},
        "tool:filereadtool": {"filesystem_access": "read"},
        "tool:nl2sqltool": {"databases": "read"},
        "tool:scrapewebsitetool": {"external_apis": "read"},
        "tool:e2bexectool": {"code_exec": "execute"},
    }


def test_crewai_aliased_builtin_tool(tmp_path):
    report = _scan(tmp_path, """
        from crewai import Agent
        from crewai_tools import FileWriterTool as Writer

        agent = Agent(role="r", goal="g", backstory="b", tools=[Writer()])
    """)
    assert _attributed(report) == {"tool:filewritertool": {"filesystem_access": "write"}}


def test_crewai_local_class_shadowing_ignored(tmp_path):
    report = _scan(tmp_path, """
        from crewai import Agent

        class FileWriterTool:
            pass

        agent = Agent(role="r", goal="g", backstory="b", tools=[FileWriterTool()])
    """)
    assert "tool:filewritertool" not in _attributed(report)


def test_crewai_own_tools_package_ignored(tmp_path):
    pkg = tmp_path / "crewai_tools"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("class FileWriterTool:\n    pass\n", encoding="utf-8")
    report = _scan(tmp_path, """
        from crewai import Agent
        from crewai_tools import FileWriterTool

        agent = Agent(role="r", goal="g", backstory="b", tools=[FileWriterTool()])
    """, name="main.py")
    assert "tool:filewritertool" not in _attributed(report)


def test_langchain_tool_through_its_module(tmp_path):
    report = _scan(tmp_path, """
        from langchain.agents import create_agent
        from langchain_community import tools

        agent = create_agent("m", tools=[tools.ShellTool()])
    """)
    assert _attributed(report)["tool:shelltool"] == {"shell_execution": "execute"}


def test_crewai_sql_tool_that_may_change_data_is_write(tmp_path):
    report = _scan(tmp_path, """
        from crewai import Agent
        from crewai_tools import NL2SQLTool

        agent = Agent(role="r", tools=[NL2SQLTool(db_uri="postgresql://db/app", allow_dml=True)])
    """)
    assert _attributed(report)["tool:nl2sqltool"] == {"databases": "write"}
