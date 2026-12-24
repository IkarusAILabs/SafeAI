"""Read-only and write tools whose names differ by only one prefix."""
from langchain.agents import initialize_agent
from langchain.tools import Tool


def get_report(path: str) -> str:
    """Read a generated report file."""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def put_report(payload: str) -> str:
    """Overwrite a report file (payload is 'path\\ncontent')."""
    path, _, content = payload.partition("\n")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return "written"


def get_report_meta(path: str) -> str:
    """Read report metadata file."""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.readline()


reader = Tool(name="get_report", func=get_report, description="Read report")
writer = Tool(name="put_report", func=put_report, description="Write report")
meta_reader = Tool(name="get_report_meta", func=get_report_meta, description="Read report metadata")
agent = initialize_agent(tools=[reader, writer, meta_reader], llm=None)
