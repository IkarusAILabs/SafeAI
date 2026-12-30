"""Read Python code cells from Jupyter notebooks.

Only code cell sources are returned. Markdown cells and cell outputs are
never read into the extracted source, so text or secrets stored in outputs
cannot become findings. Magic and shell lines are blanked, keeping the
line count of each cell, and every cell is preceded by a comment naming
its position so a finding line can be traced back to a cell.
"""

import json


class NotebookError(ValueError):
    """A notebook that cannot be read as Python, with a short reason."""


def _language(notebook):
    metadata = notebook.get("metadata") or {}
    if not isinstance(metadata, dict):
        return None
    language_info = metadata.get("language_info") or {}
    if isinstance(language_info, dict) and language_info.get("name"):
        return str(language_info["name"]).lower()
    kernelspec = metadata.get("kernelspec") or {}
    if isinstance(kernelspec, dict):
        for key in ("language", "name"):
            if kernelspec.get(key):
                return str(kernelspec[key]).lower()
    return None


def _is_python_language(language):
    return language is None or language.startswith("python") or language in {
        "ipython",
        "python3",
    }


def _clean_line(line):
    stripped = line.lstrip()
    # Shell escapes and line/cell magics are not Python. Blank them rather
    # than dropping them, so later lines keep their position in the cell.
    if stripped.startswith(("!", "%", "?")):
        return ""
    return line.rstrip("\n").rstrip("\r")


def notebook_python_source(content):
    """Return Python source from a notebook JSON string.

    Raises :class:`NotebookError` for invalid JSON, a notebook without a
    cell list, or a notebook whose declared language is not Python.
    """
    try:
        notebook = json.loads(content)
    except (TypeError, ValueError) as exc:
        raise NotebookError("invalid notebook JSON") from exc
    if not isinstance(notebook, dict) or not isinstance(notebook.get("cells"), list):
        raise NotebookError("notebook has no cell list")
    language = _language(notebook)
    if not _is_python_language(language):
        raise NotebookError(f"notebook language is {language}, not Python")

    parts = []
    for index, cell in enumerate(notebook["cells"], start=1):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        source = cell.get("source", "")
        if isinstance(source, list):
            lines = []
            for chunk in source:
                if isinstance(chunk, str):
                    lines.extend(chunk.splitlines())
        elif isinstance(source, str):
            lines = source.splitlines()
        else:
            continue
        parts.append(f"# notebook cell {index}")
        parts.extend(_clean_line(line) for line in lines)
        parts.append("")
    return "\n".join(parts) + ("\n" if parts else "")
