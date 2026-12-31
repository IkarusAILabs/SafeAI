"""Which skipped files are source code that SafeAI cannot analyse.

SafeAI analyses Python source. A skipped image or stylesheet says nothing
about an agent; a skipped TypeScript file can be the agent. The file
collector uses this module to count the second kind apart from the first.
"""

import os
import re

#: Languages an agent or its tools could be written in. Shell, SQL, markup,
#: styles and build files are left out: they accompany most Python projects,
#: and counting them would make the number meaningless. ``.pyw`` and ``.pyx`` hold Python that the source loader does not read.
#: ``.ipynb`` stays listed for notebooks in other languages, which the
#: loader counts here after reading their declared language.
UNREAD_SOURCE_EXTENSIONS = frozenset({
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
    ".go", ".rs", ".java", ".kt", ".scala", ".clj", ".cs", ".fs", ".vb",
    ".rb", ".php", ".swift", ".dart", ".ex", ".exs", ".lua", ".pl", ".r", ".jl",
    ".c", ".cc", ".cpp",
    ".ipynb", ".pyw", ".pyx",
})

#: Type declarations and minified bundles: no behaviour of their own, or not
#: written here.
_DERIVED_SUFFIXES = (
    ".d.ts", ".d.mts", ".d.cts",
    ".min.js", ".min.mjs", ".min.cjs",
)

#: Settings of JavaScript tooling (``eslint.config.js``, ``vite.config.ts``). A
#: small Python project can have several, and none of them is an agent.
_TOOL_CONFIG = re.compile(r"\.config\.[cm]?[jt]s$")

#: Directories that hold other projects' code by convention.
_VENDOR_DIRS = frozenset({"vendor", "vendored", "third_party", "bower_components"})


def unread_source_type(relative_path):
    """The extension of an unread source file, or ``None`` for any other file.

    ``relative_path`` is relative to the scan root, so a project that is
    itself checked out below a ``vendor`` directory is still counted.
    """
    parts = str(relative_path).replace("\\", "/").lower().split("/")
    name = parts[-1]
    extension = os.path.splitext(name)[1]
    if extension not in UNREAD_SOURCE_EXTENSIONS or name.endswith(_DERIVED_SUFFIXES):
        return None
    if _TOOL_CONFIG.search(name):
        return None
    if _VENDOR_DIRS.intersection(parts[:-1]):
        return None
    return extension
