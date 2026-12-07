"""Tests for c2_evidence.py on a throwaway repository (no network, no SafeAI)."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import c2_evidence

URL = "https://github.com/example/target"


def commit(path, files, message):
    for name, text in files.items():
        full = path / name
        full.parent.mkdir(parents=True, exist_ok=True)
        if text is None:
            full.unlink()
        else:
            full.write_text(text, encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(path),
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-q",
            "-m",
            message,
        ],
        check=True,
    )
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


@pytest.fixture()
def history(tmp_path):
    repo = tmp_path / "target"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    base = commit(
        repo,
        {
            "src/main.ts": (
                "const a = { name: 'kv_get', inputSchema: {} }\n"
                "const r = await fetch(url, { headers: { Authorization: token } })\n"
            )
        },
        "base",
    )
    moved = commit(
        repo,
        {
            "src/main.ts": "import { a } from './kv'\n",
            "src/kv.ts": (
                "export const a = { name: 'kv_get', inputSchema: {} }\n"
                "const r = await fetch(url, { headers: { Authorization: token } })\n"
            ),
        },
        "move",
    )
    added = commit(
        repo,
        {
            "src/shell.ts": (
                "const b = { name: 'run_shell', inputSchema: {} }\nexecSync(cmd)\n"
            ),
            "package.json": '{\n  "private": true,\n  "dependencies": {\n    "zod": "^3.23.8"\n  }\n}\n',
        },
        "add",
    )
    return str(repo), base, moved, added


def run(history, tmp_path, sha):
    repo = history[0]
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    path = c2_evidence.build(
        "t",
        URL,
        sha,
        [{"item": f"silent:t:{sha[:12]}", "kind": "silent"}],
        repo,
        str(out),
        None,
        "0" * 64,
    )
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    with open(path.replace(".md", ".citations.json"), encoding="utf-8") as fh:
        return text, json.load(fh)


def test_pure_move_pairs_lines_and_keeps_name_set(history, tmp_path):
    text, _side = run(history, tmp_path, history[2])
    assert "Appeared: **0**. Disappeared: **0**." in text
    assert "| network call | 1 | 1 | 1 | 0 | 0 |" in text
    assert "**network call**: lines only on one side" not in text


def test_new_tool_and_process_call_are_listed_with_citations(history, tmp_path):
    text, side = run(history, tmp_path, history[3])
    assert "`run_shell`" in text
    assert "| process or shell call | 1 | 0 | 0 | 1 | 0 |" in text
    assert "execSync(cmd)" in text
    cited = {(c["path"], c["start"]) for c in side["citations"]}
    assert ("src/shell.ts", 2) in cited and ("src/shell.ts", 1) in cited


def test_new_manifest_lists_only_dependency_lines(history, tmp_path):
    text, _ = run(history, tmp_path, history[3])
    section = text.split("## 5.")[1].split("## 6.")[0]
    assert "was added" in section
    assert '"zod": "^3.23.8"' in section
    assert '"private": true' not in section


def test_dossier_passes_text_checks_of_the_gate(history, tmp_path):
    import qa_gate

    text, _ = run(history, tmp_path, history[3])
    problems, _ = qa_gate.check_text(text, qa_gate.safeai_rule_ids(), set())
    assert problems == []


@pytest.mark.parametrize("name", ["key.jsonl", "commits.jsonl", "changes.jsonl"])
def test_refuses_safeai_output_as_sheet(tmp_path, name):
    sheet = tmp_path / name
    sheet.write_text("", encoding="utf-8")
    assert (
        c2_evidence.main(
            [
                "--sheet",
                str(sheet),
                "--targets",
                "x",
                "--cache",
                str(tmp_path),
                "--out",
                str(tmp_path / "o"),
            ]
        )
        == 2
    )


def test_docs_only_commit_is_flagged_and_passes_gate(history, tmp_path):
    import qa_gate
    from prep_common import NO_EVIDENCE_NOTE

    docs = commit(
        __import__("pathlib").Path(history[0]), {"README.md": "# hi\n"}, "docs"
    )
    text, side = run(history, tmp_path, docs)
    assert side["no_line_evidence"] is True and side["citations"] == []
    assert NO_EVIDENCE_NOTE in text
    assert (
        qa_gate.main(
            [
                str(tmp_path / "out" / "t__") + docs[:12] + ".md",
                "--cache",
                str(tmp_path / "cache"),
            ]
        )
        == 0
    )


def test_unmatched_code_change_is_listed_in_4b(history, tmp_path):
    from pathlib import Path

    sha = commit(
        Path(history[0]),
        {
            "src/shell.ts": (
                "const b = { name: 'run_shell', inputSchema: {} }\n"
                "execSync(cmd)\n"
                "return { content: result }\n"
            )
        },
        "result shape",
    )
    text, side = run(history, tmp_path, sha)
    section = text.split("## 4b.")[1].split("## 5.")[0]
    assert "return { content: result }" in section
    assert ("src/shell.ts", 3) in {(c["path"], c["start"]) for c in side["citations"]}
    assert side["no_line_evidence"] is False


def test_4b_lists_only_lines_no_pattern_matched(history, tmp_path):
    text, _ = run(history, tmp_path, history[2])
    section = text.split("## 4b.")[1].split("## 5.")[0]
    assert "import { a } from './kv'" in section  # matches no pattern
    assert "export const a" not in section  # matches the registration pattern: §4 only
    assert "fetch(url" not in section
