# Prompt example

`support_reply.py` drafts a support reply from a customer ticket. The
instructions are a constant system message that never contains ticket
text. The ticket itself is untrusted, so it goes in a separate user
message, wrapped in `[ticket]` markers, with any markers inside the
ticket escaped first and the length capped. The system message also
tells the model to treat the marked text as data, not instructions.
There is no API key in the code; the client reads it from the
environment.

SafeAI only reads the code, so you do not need the OpenAI package
installed or an API key to scan it:

```bash
python -m safeai scan examples/prompts --no-registry --all-findings
```

## What to expect

At the time of writing the scan reports a risk score of 98, with
0 critical, 0 high, 1 medium, 0 low and 2 info findings.

The one medium finding is the point of the example: untrusted input
interpolated into a prompt, on the line that builds the user message.
The delimiters, escaping, and role separation reduce the risk, but the
ticket text still reaches the model, so a static scan cannot call it
safe. That is why it is medium rather than critical: the input lands
in the user message, not in the system instructions.

There are no missing-delimiter, system-leak, or role-override
findings, and no hardcoded-secret finding. A production version should
still have a person review each draft before it is sent, since prompt
delimiters are a mitigation, not a guarantee.
