"""Research agent: reads local notes and summarises them."""
from microsoft.agents import ChatAgent, ai_function


@ai_function
def read_notes(path: str) -> str:
    """Read a local notes file and return its contents."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


agent = ChatAgent(
    chat_client=None,
    name="researcher",
    instructions="Answer questions from the local notes.",
    tools=[read_notes],
)
