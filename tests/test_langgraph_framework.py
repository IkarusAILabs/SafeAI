import os

from safeai.engine.scan import run_scan
from safeai.frameworks.langgraph.parser import LangGraphParser

FIXTURE = os.path.join(
    os.path.dirname(__file__), "fixtures", "langgraph", "representative"
)


def test_representative_langgraph_project_is_detected_and_parsed():
    report = run_scan(FIXTURE)

    assert "langgraph" in report["detected_frameworks"]
    model = next(
        model
        for model in report["unified_models"]
        if "langgraph" in model.get("frameworks", [])
    )
    artifacts = model["artifacts"]

    assert any("graph.add_edge" in workflow["name"] for workflow in artifacts["workflows"])
    assert any("ToolNode" in tool["name"] for tool in artifacts["tools"])
    assert any(
        memory["name"] == "MemorySaver"
        and "langgraph" in memory["frameworks"]
        for memory in artifacts["memory"]
    )

    capability_names = {
        capability["name"] for capability in model["capabilities"]
    }
    assert "memory" in capability_names


def _capability_names(source):
    parsed = LangGraphParser().parse("graph.py", source)
    return {capability["name"] for capability in parsed["capabilities"]}


def test_chat_openai_does_not_report_filesystem_access():
    source = (
        "from langgraph.graph import StateGraph\n"
        "from langchain_openai import ChatOpenAI\n"
        "llm = ChatOpenAI(model='gpt-4o')\n"
    )
    names = _capability_names(source)
    assert "external_model_api" in names
    assert "filesystem_access" not in names


def test_urlopen_does_not_report_filesystem_access():
    source = (
        "import urllib.request\n"
        "from langgraph.graph import StateGraph\n"
        "def fetch(url):\n"
        "    return urllib.request.urlopen(url).read()\n"
    )
    assert "filesystem_access" not in _capability_names(source)


def test_open_call_reports_filesystem_access():
    source = (
        "from langgraph.graph import StateGraph\n"
        "def read_file(path):\n"
        "    with open(path) as f:\n"
        "        return f.read()\n"
    )
    assert "filesystem_access" in _capability_names(source)


def test_pathlib_call_reports_filesystem_access():
    source = (
        "import pathlib\n"
        "from langgraph.graph import StateGraph\n"
        "def read_file(path):\n"
        "    return pathlib.Path(path).read_text()\n"
    )
    assert "filesystem_access" in _capability_names(source)
