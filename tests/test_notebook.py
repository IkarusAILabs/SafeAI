import json

import pytest

from safeai.engine.notebook import (
    NotebookError,
    extract_notebook,
    notebook_python_source,
)
from safeai.engine.orchestrator import run_scan


def write_notebook(path, cells, language="python"):
    notebook = {
        "cells": cells,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": language, "name": "python3"},
            "language_info": {"name": language},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    path.write_text(json.dumps(notebook), encoding="utf-8")


def code_cell(source, outputs=None):
    return {
        "cell_type": "code",
        "execution_count": None,
        "metadata": {},
        "outputs": outputs or [],
        "source": source,
    }


def test_extracts_code_cells_only():
    notebook = json.dumps({
        "cells": [
            {"cell_type": "markdown", "metadata": {}, "source": ["# subprocess.run"]},
            code_cell(
                ["import subprocess\n", "!pip install example\n", "%cd /tmp\n",
                 "subprocess.run('ls', shell=True)\n"],
                outputs=[{"output_type": "stream", "name": "stdout", "text": "secret"}],
            ),
        ],
        "metadata": {"language_info": {"name": "python"}},
    })
    source = notebook_python_source(notebook)
    assert "subprocess.run('ls', shell=True)" in source
    assert "pip install" not in source
    assert "secret" not in source
    assert source.count("# subprocess.run") == 0


def test_broken_and_non_python_notebooks_raise_with_reason():
    with pytest.raises(NotebookError, match="invalid notebook JSON"):
        notebook_python_source("{not json")
    notebook = json.dumps({
        "cells": [code_cell("println(1)")],
        "metadata": {"language_info": {"name": "julia"}},
    })
    with pytest.raises(NotebookError, match="julia, not Python"):
        notebook_python_source(notebook)


def test_notebook_tool_with_shell_is_reported(tmp_path):
    write_notebook(tmp_path / "agent.ipynb", [
        {"cell_type": "markdown", "metadata": {}, "source": ["# demo"]},
        code_cell([
            "import subprocess\n",
            "from langchain.tools import tool\n",
            "\n",
            "@tool\n",
            "def run(cmd: str):\n",
            '    """Run a command."""\n',
            "    return subprocess.run(cmd, shell=True)\n",
        ]),
    ])
    report = run_scan(str(tmp_path))
    shell = [f for f in report["findings"] if f.get("rule_id") == "CAP_shell"]
    assert shell
    assert shell[0]["file"] == "agent.ipynb"
    surface = {entry["tool_key"]: entry for entry in report["tool_surface"]}
    assert "tool:run" in surface
    capabilities = {c["name"]: c["access_mode"] for c in surface["tool:run"]["capabilities"]}
    assert capabilities.get("shell_execution") == "execute"


def test_markdown_and_outputs_are_not_scanned(tmp_path):
    write_notebook(tmp_path / "notes.ipynb", [
        {"cell_type": "markdown", "metadata": {},
         "source": ["import subprocess\nsubprocess.run('x', shell=True)"]},
        code_cell(
            ["value = 1\n"],
            outputs=[{"output_type": "stream", "name": "stdout",
                      "text": "subprocess.run('x', shell=True)"}],
        ),
    ])
    report = run_scan(str(tmp_path))
    assert not [f for f in report["findings"] if f.get("rule_id") == "CAP_shell"]


def test_broken_notebook_is_skipped_with_reason(tmp_path):
    (tmp_path / "broken.ipynb").write_text("{not json", encoding="utf-8")
    (tmp_path / "ok.py").write_text("value = 1\n", encoding="utf-8")
    report = run_scan(str(tmp_path))
    assert any(
        "broken.ipynb" in reason and "invalid notebook JSON" in reason
        for reason in report["skipped_files"]
    )


def test_non_python_notebook_counts_as_unread(tmp_path):
    write_notebook(
        tmp_path / "analysis.ipynb",
        [code_cell(["println(1)\n"])],
        language="julia",
    )
    report = run_scan(str(tmp_path))
    assert any("analysis.ipynb" in reason for reason in report["skipped_files"])
    completeness = report["analysis_completeness"]
    assert ".ipynb" in json.dumps(completeness)


TOOL_CELL = [
    "import subprocess\n",
    "from langchain.tools import tool\n",
    "\n",
    "@tool\n",
    "def run(cmd: str):\n",
    '    """Run a command."""\n',
    "    return subprocess.run(cmd, shell=True)\n",
]


@pytest.mark.parametrize(("first_cell", "skipped"), [
    (["%%bash\n", "ls -la | grep x\n"], True),
    (["%%html\n", "<p>hi</p>\n"], True),
    (["%%javascript\n", "console.log(1)\n"], True),
    (["df.head?\n"], False),
    (["files = !ls\n"], False),
    (["for i in x:\n", "    !pip install y\n"], False),
    (["def (\n"], True),
    (["%%time\n", "value = 1\n"], False),
    (["%%capture\n", "value = 1\n"], False),
])
def test_one_non_python_cell_does_not_hide_the_tool(tmp_path, first_cell, skipped):
    write_notebook(tmp_path / "agent.ipynb", [code_cell(first_cell), code_cell(TOOL_CELL)])
    report = run_scan(str(tmp_path))
    surface = {entry["tool_key"]: entry for entry in report["tool_surface"]}
    assert "tool:run" in surface
    capabilities = {c["name"]: c["access_mode"] for c in surface["tool:run"]["capabilities"]}
    assert capabilities.get("shell_execution") == "execute"
    if skipped:
        assert any(
            "agent.ipynb cell 1" in reason for reason in report["skipped_files"]
        )
        assert report["analysis_completeness"]["status"] != "complete"
    else:
        assert not [
            reason for reason in report["skipped_files"] if "cell" in reason
        ]


def test_skipped_cells_are_named_with_their_number():
    notebook = json.dumps({
        "cells": [
            {"cell_type": "markdown", "metadata": {}, "source": ["# demo"]},
            code_cell(["%%bash\n", "ls\n"]),
            code_cell(["def (\n"]),
            code_cell(["value = 1\n"]),
        ],
        "metadata": {"language_info": {"name": "python"}},
    })
    source, skipped = extract_notebook(notebook)
    assert [number for number, _reason in skipped] == [2, 3]
    assert "%%bash" in skipped[0][1]
    assert "not valid Python" in skipped[1][1]
    assert "value = 1" in source


def test_finding_line_is_the_line_in_the_notebook_file(tmp_path):
    path = tmp_path / "agent.ipynb"
    notebook = {
        "cells": [
            {"cell_type": "markdown", "metadata": {}, "source": ["# demo\n"]},
            code_cell(["value = 1\n"]),
            code_cell(["value = 2\n"]),
            code_cell(["value = 3\n"]),
            code_cell(TOOL_CELL),
        ],
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python",
                           "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    text = json.dumps(notebook, indent=1)
    path.write_text(text, encoding="utf-8")
    call_line = next(
        number for number, line in enumerate(text.splitlines(), start=1)
        if "subprocess.run(cmd" in line
    )
    report = run_scan(str(tmp_path))
    shell = [f for f in report["findings"]
             if f.get("rule_id") == "CAP_shell" and f.get("file") == "agent.ipynb"]
    assert shell
    assert call_line in {f["line"] for f in shell}
    surface = {entry["tool_key"]: entry for entry in report["tool_surface"]}
    evidence = [
        item["line"]
        for capability in surface["tool:run"]["capabilities"]
        for item in capability.get("evidence") or []
        if isinstance(item, dict)
    ]
    assert call_line in evidence


def test_valid_python_starting_a_line_with_percent_is_kept(tmp_path):
    write_notebook(tmp_path / "agent.ipynb", [
        code_cell([
            "cmd = 'ls'\n",
            "msg = (\"ran %s\"\n",
            "       % cmd)\n",
            "text = '''\n",
            "!not a shell line\n",
            "%not a magic\n",
            "'''\n",
        ]),
        code_cell(TOOL_CELL),
    ])
    report = run_scan(str(tmp_path))
    surface = {entry["tool_key"]: entry for entry in report["tool_surface"]}
    assert "tool:run" in surface
    assert not [r for r in report["skipped_files"] if "cell" in r]
    source, skipped = extract_notebook(
        (tmp_path / "agent.ipynb").read_text(encoding="utf-8"))
    assert skipped == []
    assert "% cmd)" in source
    assert "!not a shell line" in source


def test_shell_command_continued_with_backslash_is_left_out(tmp_path):
    write_notebook(tmp_path / "agent.ipynb", [
        code_cell([
            "!pip install -q \\\n",
            "    langchain\n",
            "value = 1\n",
        ]),
        code_cell(TOOL_CELL),
    ])
    report = run_scan(str(tmp_path))
    surface = {entry["tool_key"]: entry for entry in report["tool_surface"]}
    assert "tool:run" in surface
    assert not [r for r in report["skipped_files"] if "cell" in r]


def test_skipped_cell_means_read_in_part_not_unread(tmp_path):
    write_notebook(tmp_path / "agent.ipynb", [
        code_cell(["%%bash\n", "ls -la\n"]),
        code_cell(TOOL_CELL),
    ])
    report = run_scan(str(tmp_path))
    completeness = report["analysis_completeness"]
    assert completeness["status"] == "incomplete"
    assert completeness["files_read"] >= 1
    assert any(
        failure["stage"] == "source_partial"
        for failure in completeness["failures"]
    )
    notes = report["assurance_boundary"]["coverage_notes"]
    assert any("read in part" in note for note in notes)
    assert not any("no file was read" in note for note in notes)


def test_checkpoint_copies_are_not_scanned(tmp_path):
    write_notebook(tmp_path / "agent.ipynb", [code_cell(TOOL_CELL)])
    checkpoints = tmp_path / ".ipynb_checkpoints"
    checkpoints.mkdir()
    write_notebook(checkpoints / "agent-checkpoint.ipynb", [code_cell(TOOL_CELL)])
    report = run_scan(str(tmp_path))
    files = {f.get("file") for f in report["findings"]}
    assert not any("checkpoint" in str(name) for name in files)
    shell = [f for f in report["findings"] if f.get("rule_id") == "CAP_shell"]
    assert shell
    assert {f["file"] for f in shell} == {"agent.ipynb"}


def test_single_line_notebook_findings_use_line_1(tmp_path):
    # write_notebook uses json.dumps without indent: one line.
    write_notebook(tmp_path / "agent.ipynb", [code_cell(TOOL_CELL)])
    text = (tmp_path / "agent.ipynb").read_text(encoding="utf-8")
    assert "\n" not in text
    report = run_scan(str(tmp_path))
    shell = [f for f in report["findings"]
             if f.get("rule_id") == "CAP_shell" and f.get("file") == "agent.ipynb"]
    assert shell
    assert {f["line"] for f in shell} == {1}


def test_notebook_in_another_language_beside_python_is_no_gap(tmp_path):
    """Like other unread source, it is counted and does not fail a strict gate."""
    (tmp_path / "agent.py").write_text("x = 1\n", encoding="utf-8")
    write_notebook(tmp_path / "stats.ipynb", [code_cell(["x <- 1\n"])], language="R")
    completeness = run_scan(str(tmp_path))["analysis_completeness"]
    assert completeness["status"] == "complete"
    assert completeness["unread_source"]["by_type"] == {".ipynb": 1}
