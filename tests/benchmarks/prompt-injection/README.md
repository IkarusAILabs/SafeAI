# Prompt-injection cases

Two cases for `PROMPT_INJECTION`, with truth written with AI assistance and
not reviewed by a person. They are not part of the authority corpus or its
published measurements. They are also not in `authority-pending/`, because
study C-1 is defined over the cases in that folder.

`tests/test_prompt_reach.py` runs them on every test job. By hand:

```bash
python -m safeai benchmark --corpus tests/benchmarks/prompt-injection
```

| Case | What it checks |
|---|---|
| `adversarial/reaches_a_model` | User text in system instructions, and in a chat message through a variable, is reported |
| `adversarial/lookalikes` | A log line, an exception, a URL and a returned value are not |
