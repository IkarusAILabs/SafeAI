"""A small LangGraph research agent.

The agent answers questions from local notes. It can read a notes file
and list the notes folder, but it has no shell, network, or write
access. SafeAI only reads this code, so no API key is needed to scan
it, and LangGraph itself does not need to be installed.
"""

from typing import Annotated, TypedDict

from langchain_core.tools import tool
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode, tools_condition


@tool
def read_notes(path: str) -> str:
    """Read one notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


@tool
def list_notes(folder: str) -> list[str]:
    """List the file names inside a notes folder."""
    import os

    return sorted(os.listdir(folder))


class State(TypedDict):
    messages: Annotated[list, add_messages]


def call_model(state: State) -> dict:
    """Placeholder model step: a real app would call an LLM here."""
    last = state["messages"][-1]
    return {"messages": [f"Answer based on the notes: {last}"]}


def build_graph():
    graph = StateGraph(State)
    graph.add_node("model", call_model)
    graph.add_node("tools", ToolNode([read_notes, list_notes]))
    graph.add_edge(START, "model")
    graph.add_conditional_edges("model", tools_condition)
    graph.add_edge("tools", "model")
    # MemorySaver keeps conversation state in memory between runs.
    return graph.compile(checkpointer=MemorySaver())


if __name__ == "__main__":
    app = build_graph()
    result = app.invoke(
        {"messages": ["What did I note about the release?"]},
        config={"configurable": {"thread_id": "example"}},
    )
    print(result["messages"][-1])
