"""Research agent: reads local notes and summarises them."""
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI


@tool
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


model = ChatOpenAI(model="gpt-4o-mini").bind_tools([read_notes])
