"""``PROMPT_INJECTION`` needs the text to reach a model, and grades what is inserted."""

import textwrap
from pathlib import Path

import pytest

from safeai.analysis.prompt_reach import prompt_strings
from safeai.analyzers.prompt.analyzer import analyze_prompt_text
from safeai.benchmark import runner

CASES = Path(__file__).parent / "benchmarks" / "prompt-injection"


def _found(source, path="app.py", rule_map=None):
    findings = analyze_prompt_text(path, textwrap.dedent(source), rule_map)
    return [(f["line"], f["severity"]) for f in findings if f["rule_id"] == "PROMPT_INJECTION"]


@pytest.mark.parametrize("line", [
    'log.error(f"HTTP {response.status_code}: {response.text}")',
    'print(f"Response: {response}")',
    'raise ValueError(f"bad input {user_input}")',
    'assert ok, f"failed: {response.text}"',
    'url = f"{base}/v1/{request.id}"',
    'response.headers["Content-Disposition"] = f"attachment; filename={name}"',
    'headers = {"Authorization": f"Bearer {request.token}"}',
    'key = "{}:{}".format(tenant, request_id)',
    'session.run(f"SELECT {input_column}")',
    'prompt_tokens = f"input {usage.total}"',
    'prompt_path = f"{folder}/{request.name}.txt"',
    'messages.append({"role": "tool", "content": f"{response}"})',
    'answer = input(f"{question} [Y/n] ")',
    '"""Docstring: f"{user_input}"."""',
])
def test_text_no_model_reads_is_not_reported(line):
    assert _found(line) == []


@pytest.mark.parametrize("source, severity", [
    # Outside text in system instructions.
    ('system_prompt = f"Help with {user_input}"', "critical"),
    ('messages = [{"role": "system", "content": f"Help with {user_input}"}]', "critical"),
    ('SystemMessage(content=f"Help with {user_input}")', "critical"),
    ('Agent(instructions=f"Help with {user_input}")', "critical"),
    ('def build_system_prompt(x):\n    return f"Help with {x.user_input}"', "critical"),
    # Outside text in another prompt.
    ('prompt = f"Answer {user_input}"', "medium"),
    ('prompt = TEMPLATE.format(user_input)', "medium"),
    ('messages.append({"role": "user", "content": f"Answer {user_input}"})', "medium"),
    ('UserPromptMessage(content=f"User request: {message}")', "medium"),
    ('Runner.run(agent, f"Summarise this input: {article.body}")', "medium"),
    ('llm.invoke(f"Summarise {response.text}")', "medium"),
    ('client.responses.create(model=m, input=f"Answer {user_input}")', "medium"),
    # A value the program chose itself.
    ('prompt = f"Pick one input from {max_number}"', "low"),
    ('prompt = f"Input has {len(user_input)} letters"', "low"),
])
def test_text_a_model_reads_is_graded(source, severity):
    assert [found[1] for found in _found(source)] == [severity]


@pytest.mark.parametrize("source, expected", [
    ("""
     def ask(user_input):
         text = f"Answer {user_input}"
         return llm.invoke(text)
     """, [(3, "medium")]),
    ("""
     def ask(message):
         parts = []
         parts.append(f"User request: {message}")
         prompt = "\\n".join(parts)
     """, [(4, "medium")]),
    ("""
     prompt = (
         "Answer briefly. "
         f"{user_input}"
     )
     """, [(4, "medium")]),
    ("""
     def log_it(user_input):
         text = f"Got {user_input}"
         log.info(text)
     def ask(text):
         return llm.invoke(text)
     """, []),
])
def test_text_is_followed_inside_one_function(source, expected):
    assert _found(source) == expected


def test_the_more_serious_string_on_a_line_decides():
    line = 'ask(prompt=f"input {count}", system=f"{user_input}")'
    assert _found(line) == [(1, "critical")]


def test_the_reason_names_the_place():
    finding, = (f for f in analyze_prompt_text("app.py", 'prompt = f"Answer {user_input}"')
                if f["rule_id"] == "PROMPT_INJECTION")
    assert finding["reason"] == (
        "Text that may come from outside is inserted into a prompt: variable prompt.")
    assert (finding["score_contribution"], finding["evidence"]) == (
        10, 'prompt = f"Answer {user_input}"')


@pytest.mark.parametrize("source, path", [
    ('def broken(:\n    print(f"{user_input}")', "app.py"),
    ('Run `f"{user_input}"` first', ".claude/commands/ask.md"),
])
def test_text_that_cannot_be_followed_is_matched_as_before(source, path):
    assert [severity for _, severity in _found(source, path)] == ["critical"]


def test_a_rule_file_can_lower_the_severity_but_not_raise_a_grade():
    system, user = 'system_prompt = f"{user_input}"', 'prompt = f"{user_input}"'
    for limit, expected in (("high", ["high", "medium"]), ("low", ["low", "low"])):
        rules = {"PROMPT_INJECTION": {"severity": limit}}
        assert [_found(line, rule_map=rules)[0][1] for line in (system, user)] == expected


def test_a_file_that_cannot_be_read_is_told_apart_from_a_clean_one():
    assert prompt_strings("def broken(:") is None
    assert prompt_strings("value = 1\n") == []
    assert prompt_strings('x = 1\n\x0cprompt = f"{user_input}"\n') is None


@pytest.mark.parametrize("source", [
    "class A(B, prompt=f'{user_input}'): pass",
    "x = f'{user_input}'\nx = f'{x}'\nx += f'{x}'",
    "prompt = lambda user_input: f'{user_input}'",
    "[f'{user_input}' for user_input in f'{prompt}']",
    "f'{user_input}'.format(f'{response}').strip",
    "prompt: str = (y := f'{user_input}')",
    "d = {**f'{user_input}', 'content': f'{user_input}'}",
    "return_ = {'role': role, 'content': f'{user_input}'}",
])
def test_unusual_code_does_not_fail(source):
    assert prompt_strings(source) is not None


def test_the_benchmark_cases_hold(tmp_path):
    result = runner.run_corpus(str(CASES), str(tmp_path), determinism=False)
    assert {case["id"]: case.get("failures") for case in result["cases"]} == {
        "adversarial/lookalikes": [], "adversarial/reaches_a_model": []}
