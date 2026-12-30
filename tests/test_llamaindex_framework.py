import os

import pytest

from safeai.engine.scan import run_scan
from safeai.frameworks.llamaindex.parser import LlamaIndexParser

FIXTURE = os.path.join(
    os.path.dirname(__file__), "fixtures", "llamaindex", "representative"
)


def test_representative_llamaindex_project_is_detected_and_parsed():
    report = run_scan(FIXTURE)

    assert "llamaindex" in report["detected_frameworks"]
    model = next(
        model
        for model in report["unified_models"]
        if "llamaindex" in model.get("frameworks", [])
    )
    artifacts = model["artifacts"]

    assert "Support agent" in {agent["name"] for agent in artifacts["agents"]}
    assert "lookup_ticket" in {tool["name"] for tool in artifacts["tools"]}
    assert "synthetic-model" in {
        model_entry["name"] for model_entry in artifacts["models"]
    }

    capability_names = {
        capability["name"] for capability in model["capabilities"]
    }
    assert {"rag", "external_model_api", "databases"}.issubset(capability_names)


def _agents(code):
    return [(a["name"], a["declared_name"], a["declared_name_status"])
            for a in LlamaIndexParser().parse("app.py", code)["agents"]]


@pytest.mark.parametrize(("code", "expected"), [
    (("from llama_index.core.agent.workflow import FunctionAgent\n"
     'a = FunctionAgent(name="ops", tools=[run], llm=llm)\n'), ("ops", "ops", "literal")),
    (("from llama_index.core.agent.workflow import FunctionAgent\n"
     "a = FunctionAgent(tools=[run], llm=llm)\n"), ("FunctionAgent", None, "absent")),
    (("from llama_index.core.agent.workflow import FunctionAgent\n"
     "a = FunctionAgent(name=NAME, tools=[run])\n"), ("FunctionAgent", None, "unresolved")),
    (("from llama_index.core.agent import ReActAgent\n"
     'a = ReActAgent(name="ops", tools=[run])\n'), ("ops", "ops", "literal")),
    (("from llama_index.core.agent import ReActAgent\n"
     'a = ReActAgent.from_tools([run], name="ops")\n'), ("ops", "ops", "literal")),
    # The first positional argument holds the tools, not a name.
    (("from llama_index.core.agent import ReActAgent\n"
     "a = ReActAgent.from_tools(tools)\n"), ("ReActAgent", None, "absent")),
    (("from llama_index.core.agent import workflow\n"
     'a = workflow.CodeActAgent(name="ops")\n'), ("ops", "ops", "literal")),
    (("import llama_index.core.agent.workflow as wf\n"
     'a = wf.FunctionAgent(name="ops")\n'), ("ops", "ops", "literal")),
    (("from llama_index.core.agent.workflow import FunctionAgent as Worker\n"
     'a = Worker(name="ops")\n'), ("ops", "ops", "literal")),
    (("from llama_index.core.agent import AgentRunner\n"
     "a = AgentRunner(worker)\n"), ("AgentRunner", None, "absent")),
    # Imports that are not at the top of the file.
    (("def make():\n    from llama_index.core.agent import ReActAgent\n"
     '    return ReActAgent(name="ops")\n'), ("ops", "ops", "literal")),
    (("try:\n    from llama_index.core.agent import ReActAgent\n"
     "except ImportError:\n    from llama_index.agent import ReActAgent\n"
     'a = ReActAgent.from_tools([run], name="ops")\n'), ("ops", "ops", "literal")),
    (("from llama_index.core.agent import *\n"
     'a = ReActAgent(name="ops")\n'), ("ops", "ops", "literal")),
])
def test_agent_is_listed_with_the_name_in_the_code(code, expected):
    assert _agents(code) == [expected]


@pytest.mark.parametrize("line", [
    'from agents import Agent\na = Agent(name="ops")',
    'from mylib import FunctionAgent\na = FunctionAgent(name="ops")',
    'from mylib import ReActAgent\na = ReActAgent.from_tools([run], name="ops")',
    'class FunctionAgent:\n    pass\na = FunctionAgent(name="ops")',
    'from llama_index.core.agent import ReActAgent\nx = isinstance(a, ReActAgent)',
    'from llama_index.core.agent import *\nclass OpsAgent:\n    pass\na = OpsAgent()',
    'from llama_index.core.agent import *\na = client.create.Agent()',
    'from mylib import OpsAgent\nfrom llama_index.core.agent import *\na = OpsAgent()',
])
def test_a_call_that_creates_no_llamaindex_agent_is_not_listed(line):
    assert _agents(f"from llama_index.core.tools import FunctionTool\n{line}\n") == []


def test_scan_reports_one_agent(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from llama_index.core.agent.workflow import FunctionAgent\n"
        "def run(cmd):\n    return cmd\n"
        'agent = FunctionAgent(name="ops", tools=[run], llm=llm)\n', encoding="utf-8")
    agents = [a for m in run_scan(str(tmp_path))["agent_models"] for a in m["data"]["agents"]]
    assert [(a["name"], a["declared_name"]) for a in agents] == [("ops", "ops")]
