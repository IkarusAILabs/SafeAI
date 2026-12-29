"""Research agent: reads local notes and summarises them."""
from llama_index.core.agent import ReActAgent
from llama_index.core.tools import FunctionTool


def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


tool = FunctionTool.from_defaults(fn=read_notes, name="read_notes")
agent = ReActAgent.from_tools([tool], name="researcher")
