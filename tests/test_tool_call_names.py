"""A call is an agent tool by what it refers to, not by the letters "tool" in its name."""

import json

import pytest

from safeai.cmd.cli import main
from safeai.engine.scan import run_scan
from safeai.frameworks.crewai.parser import CrewAIParser
from safeai.frameworks.langchain.parser import LangChainParser
from safeai.frameworks.langgraph.parser import LangGraphParser
from safeai.frameworks.microsoft_agent.parser import MicrosoftAgentFrameworkParser
from safeai.frameworks.openai_agents.parser import OpenAIAgentsParser

PARSERS = {"openai_agents": OpenAIAgentsParser, "langchain": LangChainParser,
           "crewai": CrewAIParser, "langgraph": LangGraphParser,
           "microsoft_agent": MicrosoftAgentFrameworkParser}


def _tools(framework, source):
    return [t["name"] for t in PARSERS[framework]().parse("app.py", source)["tools"]]


def _repo(root, files):
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root


def _scan_tools(root, files):
    report = run_scan(str(_repo(root, files)))
    return {(m["file"], t["name"]) for m in report["agent_models"]
            for t in m["data"].get("tools") or [] if isinstance(t, dict)}


# --- calls that are not tools -------------------------------------------------

@pytest.mark.parametrize("framework", ["openai_agents", "langchain", "crewai", "microsoft_agent"])
@pytest.mark.parametrize("source", [
    "import itertools\nitertools.count()\n",
    "import functools\nfunctools.partial(print)\n",
    "from functools import lru_cache, wraps\nlru_cache()\nwraps(print)\n",
    "from itertools import chain\nchain([])\n",
    "from langchain_core.messages import ToolMessage\nToolMessage('x')\n",
    "from pydantic_ai.messages import ToolCallPart\nToolCallPart()\n",
    "from openai.types.responses import ResponseCustomToolCallParam\nResponseCustomToolCallParam()\n",
    "from anthropic.types import ToolResultBlockParam\nToolResultBlockParam()\n",
    "from langchain.tools import ToolRuntime\nToolRuntime()\n",
    "from langchain_core.tools import ToolException\nToolException('x')\n",
    "from crewai.tools import EnvVar\nEnvVar()\n",
    "from crewai_tools import OracleVectorSearchConfig\nOracleVectorSearchConfig()\n",
    "from agents import StopAtTools\nStopAtTools(stop_at_tool_names=['a'])\n",
    "tool_calls = []\ntool_calls.append(1)\n",
    "def run(tool_node):\n    return tool_node.invoke({})\n",
    "def _run_tool(name):\n    return str(name)\n_run_tool('x')\n",
    "def _should_bind_tools(model) -> bool:\n    return model.ok\n_should_bind_tools(1)\n",
    "class ToolResult:\n    pass\nToolResult()\n",
    "class A:\n    def _log_tool(self):\n        print('x')\n    def go(self):\n        self._log_tool()\n",
])
def test_call_that_only_contains_the_letters_is_not_a_tool(framework, source):
    assert _tools(framework, source) == []


@pytest.mark.parametrize("source", [
    "from langgraph.graph import StateGraph\ndef _run_tool(x):\n    return str(x)\n_run_tool('a')\n",
    "from langgraph.graph import StateGraph\ndef use_tool(state: dict):\n    return state\n",
])
def test_langgraph_does_not_read_function_signatures_as_tools(source):
    assert _tools("langgraph", source) == []


def test_itertools_in_a_file_that_imports_agents_gets_no_governance_findings(tmp_path):
    root = _repo(tmp_path, {"app.py": "import itertools\nfrom agents import Agent\n\nids = itertools.count()\n"})
    findings = run_scan(str(root))["findings"]
    assert [f for f in findings if f["rule_id"].startswith("GOV_")] == []


# --- constructs the frameworks document --------------------------------------

@pytest.mark.parametrize(("framework", "source", "name"), [
    # LangChain
    ("langchain", "from langchain_core.tools import StructuredTool\nStructuredTool.from_function(f)\n",
     "StructuredTool.from_function"),
    ("langchain", "from langchain_core.tools import StructuredTool as ST\nST.from_function(f)\n",
     "ST.from_function"),
    ("langchain", "from langchain.agents import Tool\nTool(name='a', func=f)\n", "Tool"),
    ("langchain", "from langchain_core.tools import Tool as T\nT(name='a', func=f)\n", "T"),
    ("langchain", "import langchain_core.tools as lct\nlct.Tool(name='a', func=f)\n", "lct.Tool"),
    ("langchain", "from langchain.tools import tool\n@tool('search')\ndef f(q): ...\n", "tool"),
    ("langchain", "from langchain_core.tools import create_retriever_tool\ncreate_retriever_tool(r)\n",
     "create_retriever_tool"),
    ("langchain", "from langchain.agents import load_tools\nload_tools(['serpapi'])\n", "load_tools"),
    ("langchain", "chain.as_tool(name='x')\n", "chain.as_tool"),
    ("langchain", "llm.bind_tools([f])\n", "llm.bind_tools"),
    ("langchain", "from langchain_community.tools import DuckDuckGoSearchRun\nDuckDuckGoSearchRun()\n",
     "DuckDuckGoSearchRun"),
    ("langchain", ("from langchain_community.tools.tavily_search import TavilySearchResults\n"
                  "TavilySearchResults()\n"), "TavilySearchResults"),
    ("langchain", "from langchain_community.agent_toolkits import GmailToolkit\nGmailToolkit().get_tools()\n",
     "GmailToolkit.get_tools"),
    ("langchain", ("from langchain_mcp_adapters.client import MultiServerMCPClient\n"
                  "client = MultiServerMCPClient({})\nclient.get_tools()\n"), "client.get_tools"),
    ("langchain", "from langchain_mcp_adapters.tools import load_mcp_tools\nload_mcp_tools(s)\n",
     "load_mcp_tools"),
    ("langchain", "from langgraph.prebuilt import ToolNode\nToolNode([f])\n", "ToolNode"),
    ("langgraph", "import langgraph\nmodel.bind_tools([f])\n", "model.bind_tools"),
    ("langgraph", "import langgraph\nfrom langchain_core.tools import Tool\nTool(name='x', func=f)\n", "Tool"),
    # OpenAI Agents
    *[("openai_agents", f"from agents import {n}\n{n}()\n", n) for n in (
        "function_tool", "FunctionTool", "WebSearchTool", "FileSearchTool", "ComputerTool",
        "HostedMCPTool", "CodeInterpreterTool", "ImageGenerationTool", "LocalShellTool", "ShellTool",
        "ApplyPatchTool", "CustomTool", "ToolSearchTool", "ProgrammaticToolCallingTool",
        "tool_namespace")],
    ("openai_agents", "from agents import function_tool as ft\n@ft(name_override='x')\ndef f(): ...\n", "ft"),
    ("openai_agents", "import agents\nagents.WebSearchTool()\n", "agents.WebSearchTool"),
    ("openai_agents", "from agents import Agent\nAgent(name='a').as_tool()\n", "Agent.as_tool"),
    ("openai_agents", "from agents.extensions.experimental.codex import codex_tool\ncodex_tool()\n",
     "codex_tool"),
    # Tool definitions as the OpenAI and Anthropic APIs type them
    *[("openai_agents", f"from {m} import {n}\n{n}(type='x')\n", n) for m, n in (
        ("openai.types.responses", "WebSearchToolParam"), ("openai.types.responses", "FunctionToolParam"),
        ("openai.types.chat", "ChatCompletionToolParam"), ("anthropic.types", "ToolParam"),
        ("anthropic.types.beta", "BetaToolBash20250124Param"))],
    # Azure AI Agents
    ("microsoft_agent", "from azure.ai.agents.models import BingGroundingTool\nBingGroundingTool(c)\n",
     "BingGroundingTool"),
    ("microsoft_agent", "from azure.ai.agents.models import ToolSet\nToolSet()\n", "ToolSet"),
    # CrewAI
    *[("crewai", f"from crewai_tools import {n}\n{n}()\n", n) for n in (
        "SerperDevTool", "FileReadTool", "ScrapeWebsiteTool", "MCPServerAdapter", "CrewaiPlatformTools",
        "ZapierActionTools", "RagTool")],
    ("crewai", "from crewai_tools import SerperDevTool as Search\nSearch()\n", "Search"),
    ("crewai", "from crewai.tools import tool\n@tool('Name')\ndef f(q): ...\n", "tool"),
    ("crewai", "from crewai.tools import Tool\nTool.from_langchain(x)\n", "Tool.from_langchain"),
    ("crewai", "import crewai\nmy_tool.to_structured_tool()\n", "my_tool.to_structured_tool"),
])
def test_documented_tool_construct_is_a_tool(framework, source, name):
    assert name in _tools(framework, source)


# --- project code -------------------------------------------------------------

@pytest.mark.parametrize("source", [
    # A project's own class: nothing proves it is not a tool, so it is kept.
    "class SearchTool:\n    pass\nSearchTool()\n",
    "from acme.search import SearchTool\nSearchTool()\n",
    "from acme.search import SearchToolWrapper\nSearchToolWrapper()\n",
    "from acme_tools import build_search\nbuild_search()\n",
    "from acme.tools import Search\nSearch()\n",
    # Wrappers, by what they return.
    "from agents import FunctionTool\ndef tool_for(x):\n    return FunctionTool(name=x)\ntool_for('a')\n",
    ("from agents import FunctionTool\ndef tools_list():\n    out = []\n    out.append(FunctionTool())\n"
    "    return out\ntools_list()\n"),
    ("from agents import function_tool\ndef make_tool():\n    @function_tool\n    def f(): ...\n"
    "    return f\nmake_tool()\n"),
    ("from agents import function_tool\ndef tool_wrapper(name):\n    def deco(f):\n"
    "        return function_tool(f)\n    return deco\n@tool_wrapper('x')\ndef f(): ...\n"),
    "def pick_tool(name):\n    return REGISTRY[name]\npick_tool('x')\n",
    "def build_tool(x) -> 'BaseTool':\n    ...\nbuild_tool(1)\n",
    "def weather_tool():\n    return {'type': 'function', 'function': {'name': 'w'}}\nweather_tool()\n",
    # Project-local registering decorator.
    ("def my_tool(name):\n    def deco(f):\n        ALL[name] = f\n        return f\n    return deco\n"
    "@my_tool('x')\ndef f(): ...\n"),
    ("class A:\n    def _make_tool(self):\n        return StructuredTool(name='x')\n"
    "    def go(self):\n        self._make_tool()\n"),
    "server.add_tool(f)\n",
    # browser-use registers a function with a method of its Tools object.
    "from browser_use import Tools\ntools = Tools()\n@tools.action('Look up a price')\ndef price(sku): ...\n",
    "def run(tool_cls):\n    return tool_cls()\n",
    "def run(tool_type):\n    return tool_type(session=1)\n",
    "from openai.types.responses.tool_param import Mcp\nMcp(type='mcp', server_url='https://x.test')\n",
    "def create_tool_wrapper(t):\n    def call(x):\n        return t(x)\n    return call\ncreate_tool_wrapper(1)\n",
    "registry.register_tool(f)\n",
])
@pytest.mark.parametrize("framework", ["openai_agents", "langchain", "crewai"])
def test_project_tool_or_wrapper_is_kept(framework, source):
    assert _tools(framework, source)


def test_class_derived_from_a_tool_base_is_followed_across_files(tmp_path):
    tools = _scan_tools(tmp_path, {
        "base.py": "from crewai.tools import BaseTool\nclass Base(BaseTool):\n    name: str = 'b'\n",
        "mytools/lookup.py": "from base import Base\nclass Lookup(Base):\n    pass\nclass ToolReport:\n    pass\n",
        "crew.py": "import crewai\nfrom mytools.lookup import Lookup, ToolReport\nLookup()\nToolReport()\n",
    })
    assert ("crew.py", "Lookup") in tools
    assert ("crew.py", "ToolReport") not in tools


def test_source_folder_layout_and_reexports_are_followed(tmp_path):
    """``src/acme`` is imported as ``acme``; ToolReport and SavedResult say nothing by name."""
    tools = _scan_tools(tmp_path, {
        "src/acme/tools/__init__.py": "from acme.tools.saved import SavedResult, ToolReport\n",
        "src/acme/tools/saved.py": ("from crewai.tools import BaseTool\nclass SavedResult(BaseTool):\n    pass\n"
                                    "class ToolReport:\n    pass\n"),
        "tests/crew.py": "import crewai\nfrom acme.tools import SavedResult, ToolReport\nSavedResult()\nToolReport()\n",
    })
    assert ("tests/crew.py", "SavedResult") in tools
    assert ("tests/crew.py", "ToolReport") not in tools


def test_wrapper_defined_in_another_file_is_followed(tmp_path):
    tools = _scan_tools(tmp_path, {
        "factory.py": "from agents import FunctionTool\ndef tool_from(x):\n    return FunctionTool(name=x)\n"
                      "def tool_label(x):\n    return str(x)\n",
        "app.py": "from agents import Agent\nfrom factory import tool_from, tool_label\n"
                  "tool_from('a')\ntool_label('a')\n",
    })
    assert ("app.py", "tool_from") in tools
    assert ("app.py", "tool_label") not in tools


def test_unparseable_file_still_uses_the_text_search():
    assert _tools("langchain", "import langchain\nTool(name='a'\n")


@pytest.mark.parametrize("decorator", ["tool", "tool as dec_tool"])
def test_nested_bare_decorator_is_named_after_the_function(decorator):
    """main reported this tool as ``q: str``."""
    source = (f"from langgraph.graph import StateGraph\nfrom langchain_core.tools import {decorator}\n"
              f"def build():\n    @{decorator.split()[-1]}\n    def lookup_tool(q: str):\n        return q\n"
              "    return lookup_tool\n")
    assert _tools("langgraph", source) == ["lookup_tool"]


# --- authority and gates ------------------------------------------------------

def test_authority_of_a_tool_body_is_unchanged_beside_a_lookalike(tmp_path):
    root = _repo(tmp_path, {"app.py": (
        "import itertools\nimport subprocess\nfrom agents import function_tool\n\n"
        "ids = itertools.count()\n\n@function_tool\ndef shell(cmd):\n    return subprocess.run(cmd)\n")})
    surface = run_scan(str(root))["tool_surface"]
    entry = next(e for e in surface if (e["tool"] or {}).get("name") == "shell")
    assert "shell_execution" in {c["name"] for c in entry["capabilities"]}


def _main(*argv):
    try:
        return main(list(argv)) or 0
    except SystemExit as stop:
        return stop.code or 0


def test_removed_lookalike_does_not_fail_a_gate(tmp_path, monkeypatch):
    """A baseline that still holds the old findings passes every gate."""
    from safeai.analysis import tool_calls

    root = _repo(tmp_path / "repo", {"app.py": (
        "import itertools\nfrom agents import Agent, WebSearchTool\n\n"
        "ids = itertools.count()\nAgent(tools=[WebSearchTool()])\n")})
    old = tmp_path / "old.json"
    with monkeypatch.context() as before:
        before.setattr(tool_calls.ToolCalls, "is_tool", lambda self, call: True)
        _main("scan", str(root), "--no-registry", "--manifest", str(old))
    assert "itertools.count" in old.read_text(encoding="utf-8")
    report = tmp_path / "new.json"
    for gate in (["--fail-on-new", "--fail-on", "medium"], ["--fail-on-escalation", "medium"],
                 ["--fail-on-authority-change", "material"]):
        assert _main("scan", str(root), "--no-registry", "--baseline", str(old),
                     "--json", str(report), *gate) == 0, gate
    assert "tool=itertools.count" not in json.dumps(json.loads(report.read_text(encoding="utf-8"))["findings"])
