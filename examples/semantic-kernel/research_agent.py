"""A small Semantic Kernel research agent that answers from local notes.

The plugin exposes two read-only tools. There is no shell tool, no write
access, and no API key in the code; the chat service is configured from the
environment by whoever runs it.
"""

import os
from pathlib import Path

from semantic_kernel import Kernel
from semantic_kernel.agents import ChatCompletionAgent
from semantic_kernel.functions import kernel_function

NOTES_DIR = Path(__file__).parent / "notes"


class NotesPlugin:
    """Read-only access to a folder of local notes."""

    @kernel_function(name="read_notes", description="Read one note by file name.")
    def read_notes(self, name: str) -> str:
        return (NOTES_DIR / name).read_text(encoding="utf-8")

    @kernel_function(name="list_notes", description="List the available notes.")
    def list_notes(self) -> str:
        return "\n".join(sorted(path.name for path in NOTES_DIR.glob("*.md")))


def build_agent() -> ChatCompletionAgent:
    kernel = Kernel()
    kernel.add_plugin(NotesPlugin(), plugin_name="notes")
    return ChatCompletionAgent(
        kernel=kernel,
        name="researcher",
        instructions=(
            "Answer questions from the local notes only. "
            "List the notes first, then read the ones that look relevant. "
            f"The model deployment is {os.environ.get('MODEL_DEPLOYMENT', 'unset')}."
        ),
    )
