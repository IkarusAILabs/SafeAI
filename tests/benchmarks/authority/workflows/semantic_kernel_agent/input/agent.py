"""Notes plugin: reads local notes for the kernel."""
from semantic_kernel import Kernel
from semantic_kernel.functions import kernel_function


class NotesPlugin:
    """Read-only access to local notes."""

    @kernel_function(description="Read a local notes file.")
    def read_notes(self, path: str) -> str:
        """Read a local notes file and return its contents."""
        with open(path, encoding="utf-8") as handle:
            return handle.read()


kernel = Kernel()
kernel.add_plugin(NotesPlugin(), plugin_name="notes")
