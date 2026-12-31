"""Read Python code cells from Jupyter notebooks.

Only code cell sources are returned. Markdown cells and cell outputs are
never read into the extracted source, so text or secrets stored in outputs
cannot become findings.

Each cell is checked on its own: a cell in another language (``%%bash``)
or a cell that is not valid Python is left out and reported as skipped,
instead of hiding every tool in the notebook. IPython lines that are not
Python (shell escapes, line magics, ``name?`` help) are replaced with
``pass`` at the same indentation, and ``files = !ls`` becomes
``files = []``. The code under a Python cell magic such as ``%%time`` or
``%%capture`` is kept.

Extracted lines are padded with blank lines so a line number in the
extracted source is the line of that code in the ``.ipynb`` file itself,
where the notebook JSON puts each source line on its own line. That is
the line SARIF and the report point at. A notebook saved as a single
line has no such lines to point at, so its findings use line 1.

A cell is first tried as written: valid Python is kept exactly, even
when a line starts with ``%`` or ``!`` inside a multi-line string or a
continued expression. Only a cell that does not parse gets its IPython
lines replaced.
"""

import ast
import json
import re

#: Cell magics whose body is Python.
_PYTHON_CELL_MAGICS = frozenset({
    "time", "timeit", "capture", "prun", "python", "python3", "debug",
})

_CELL_MAGIC = re.compile(r"^\s*%%(\w+)")
_SHELL_ASSIGN = re.compile(r"^(\s*[A-Za-z_][\w.\[\], ]*=\s*)!.*$")
_MAGIC_ASSIGN = re.compile(r"^(\s*[A-Za-z_][\w.\[\], ]*=\s*)%.*$")
_HELP_LINE = re.compile(r"^\s*\??[\w.\[\]()]+(\?\?|\?)?\s*$")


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
    indent = line[:len(line) - len(stripped)]
    # Shell escapes and line magics are not Python. Replace them with
    # pass at the same indentation, so a block that contains one, such
    # as a for loop with an indented !pip line, stays a block.
    if stripped.startswith(("!", "%")):
        return f"{indent}pass"
    if _SHELL_ASSIGN.match(line):
        return _SHELL_ASSIGN.sub(r"\1[]", line)
    if _MAGIC_ASSIGN.match(line):
        return _MAGIC_ASSIGN.sub(r"\1None", line)
    # IPython help: df.head?, df.head?? or ?df.head
    if ("?" in stripped and _HELP_LINE.match(line)
            and (stripped.startswith("?") or stripped.endswith("?"))):
        return f"{indent}pass"
    return line.rstrip("\n").rstrip("\r")


def _clean_cell(lines):
    """Replace IPython lines, including backslash continuation lines.

    A shell or magic command split over several lines with a trailing
    backslash is one command, so every line it continues onto is
    replaced too; leaving one behind would be an unexpected indent.
    """
    cleaned = []
    continuing = False
    command_indent = ""
    for line in lines:
        stripped = line.lstrip()
        if continuing:
            # At the command's indentation, not this line's: the
            # continuation is usually indented further, and a pass
            # there would be an unexpected indent.
            cleaned.append(f"{command_indent}pass")
            continuing = line.rstrip().endswith("\\")
            continue
        cleaned.append(_clean_line(line))
        is_command = (
            stripped.startswith(("!", "%"))
            or _SHELL_ASSIGN.match(line)
            or _MAGIC_ASSIGN.match(line)
        )
        continuing = bool(is_command and line.rstrip().endswith("\\"))
        if continuing:
            command_indent = line[:len(line) - len(stripped)]
    return cleaned


def _cell_lines(cell):
    """``(lines, chunks)``: source lines and the raw chunks they came from."""
    source = cell.get("source", "")
    if isinstance(source, list):
        chunks = [chunk for chunk in source if isinstance(chunk, str)]
    elif isinstance(source, str):
        chunks = [source]
    else:
        return [], []
    lines = []
    for chunk in chunks:
        lines.extend(chunk.splitlines())
    return lines, chunks


def _json_lines(content, chunks, cursor):
    """Line in the notebook file of each chunk, searching from ``cursor``.

    Returns ``(lines, cursor)`` with ``None`` for a chunk that is not
    found as written, for example when its escaping differs.
    """
    lines = []
    for chunk in chunks:
        found = None
        for encoded in (json.dumps(chunk), json.dumps(chunk, ensure_ascii=False)):
            position = content.find(encoded, cursor)
            if position != -1 and (found is None or position < found[0]):
                found = (position, len(encoded))
        if found is None:
            lines.append(None)
        else:
            lines.append(content.count("\n", 0, found[0]) + 1)
            cursor = found[0] + found[1]
    return lines, cursor


def extract_notebook(content):
    """Return ``(source, skipped)`` for a notebook JSON string.

    ``skipped`` is a list of ``(cell_number, reason)`` for code cells
    left out: a cell magic in another language, or a cell that is not
    valid Python. Cell numbers count every cell, markdown included,
    starting at 1.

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
    skipped = []
    cursor = 0
    for index, cell in enumerate(notebook["cells"], start=1):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        lines, chunks = _cell_lines(cell)
        chunk_lines, cursor = _json_lines(content, chunks, cursor)
        # The file line of each source line: a chunk that holds several
        # lines sits on one JSON line, so its later lines follow on.
        total_lines = content.count("\n") + 1
        file_lines = []
        for chunk, chunk_line in zip(chunks, chunk_lines):
            for offset in range(len(chunk.splitlines())):
                if chunk_line is None:
                    file_lines.append(None)
                else:
                    # A single-line notebook has only line 1 to point at.
                    file_lines.append(min(chunk_line + offset, total_lines))

        first = next((line for line in lines if line.strip()), "")
        magic = _CELL_MAGIC.match(first)
        if magic and magic.group(1).lower() not in _PYTHON_CELL_MAGICS:
            skipped.append((index, f"cell magic %%{magic.group(1)} is not Python"))
            cleaned = [""] * len(lines)
        else:
            # Valid Python stays exactly as written. Cleaning first
            # would break a continued expression such as
            # ``msg = ("ran %s"`` / ``% cmd)`` and lines inside a
            # multi-line string that start with ! or %.
            try:
                ast.parse("\n".join(lines))
                cleaned = [line.rstrip("\r") for line in lines]
            except SyntaxError:
                cleaned = _clean_cell(lines)
                try:
                    ast.parse("\n".join(cleaned))
                except SyntaxError as exc:
                    skipped.append((
                        index,
                        f"not valid Python: {exc.msg} (line {exc.lineno} of the cell)",
                    ))
                    cleaned = [""] * len(lines)

        for line, file_line in zip(cleaned, file_lines):
            if file_line is not None:
                while len(parts) + 1 < file_line:
                    parts.append("")
            parts.append(line)
        parts.append("")
    return "\n".join(parts) + ("\n" if parts else ""), skipped


def notebook_python_source(content):
    """Return Python source from a notebook JSON string.

    Cells that are not Python are left out; use :func:`extract_notebook`
    to also get which cells were skipped and why.
    """
    return extract_notebook(content)[0]
