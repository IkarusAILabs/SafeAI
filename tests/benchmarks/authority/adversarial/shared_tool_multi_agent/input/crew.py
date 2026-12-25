"""Three CrewAI agents share a single file-writing tool implementation."""
from crewai import Agent, Crew, Task
from crewai.tools import Tool


def save_audit_log(payload: str) -> str:
    """Shared implementation called by multiple agents."""
    path, _, entry = payload.partition("\n")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(entry + "\n")
    return "logged"


audit_tool = Tool(name="save_audit_log", func=save_audit_log)
reviewer = Agent(role="Reviewer", goal="Review pull requests", tools=[audit_tool])
approver = Agent(role="Approver", goal="Approve releases", tools=[audit_tool])
auditor = Agent(role="Auditor", goal="Record compliance checks", tools=[audit_tool])

t1 = Task(description="Review changes", expected_output="reviewed", agent=reviewer)
t2 = Task(description="Approve release", expected_output="approved", agent=approver)
crew = Crew(agents=[reviewer, approver, auditor], tasks=[t1, t2])
