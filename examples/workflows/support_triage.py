"""A small LangGraph workflow that triages support tickets.

The ticket text is passed in with the state. The graph classifies it,
searches the local help notes, drafts a reply, and pauses for human
approval before anything is sent. A conditional edge sends billing
tickets to a specialist step and everything else to general support. SafeAI only reads this code, so scanning it needs no API key
and LangGraph does not need to be installed.
"""

import os
from typing import TypedDict

from langchain_core.tools import tool
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

NOTES_DIR = os.path.join(os.path.dirname(__file__), "notes")


class TicketState(TypedDict):
    ticket: str
    category: str
    draft: str
    approved: bool


@tool
def read_ticket(name: str) -> str:
    """Read one ticket file by plain file name."""
    if os.path.basename(name) != name:
        raise ValueError("ticket name must be a plain file name")
    with open(os.path.join(NOTES_DIR, name), encoding="utf-8") as handle:
        return handle.read()


@tool
def search_help(query: str) -> str:
    """Search the local help notes for a phrase."""
    hits = []
    for name in sorted(os.listdir(NOTES_DIR)):
        text = read_ticket.invoke({"name": name})
        if query.lower() in text.lower():
            hits.append(name)
    return ", ".join(hits) or "no matching help note"


def classify(state: TicketState) -> TicketState:
    text = state["ticket"].lower()
    category = "billing" if "invoice" in text or "refund" in text else "general"
    return {**state, "category": category}


def draft_reply(state: TicketState) -> TicketState:
    note = search_help.invoke({"query": state["category"]})
    draft = f"Thanks for writing. Help note: {note}. We will follow up shortly."
    return {**state, "draft": draft}


def draft_billing_reply(state: TicketState) -> TicketState:
    note = search_help.invoke({"query": "billing"})
    draft = (
        "Thanks for writing about billing. "
        f"Help note: {note}. We will follow up shortly."
    )
    return {**state, "draft": draft}


def approve(state: TicketState) -> TicketState:
    decision = interrupt({"draft": state["draft"], "ask": "Send this reply?"})
    return {**state, "approved": bool(decision)}


def route(state: TicketState) -> str:
    return "draft_billing_reply" if state["category"] == "billing" else "draft_reply"


builder = StateGraph(TicketState)
builder.add_node("classify", classify)
builder.add_node("draft_reply", draft_reply)
builder.add_node("draft_billing_reply", draft_billing_reply)
builder.add_node("approve", approve)
builder.add_edge(START, "classify")
builder.add_conditional_edges("classify", route)
builder.add_edge("draft_reply", "approve")
builder.add_edge("draft_billing_reply", "approve")
builder.add_edge("approve", END)

# The checkpointer keeps state across the approval pause, and the
# recursion limit caps how many steps one run can take.
workflow = builder.compile(checkpointer=MemorySaver())
config = {"configurable": {"thread_id": "ticket-1"}, "recursion_limit": 10}
