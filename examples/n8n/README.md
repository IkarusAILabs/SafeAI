# n8n Examples

`support-triage-workflow.json` is an exported n8n workflow that drafts a
support reply. A webhook receives the ticket, an HTTP Request node
searches a help-docs API for related articles, and an AI Agent node
backed by a chat model writes a draft from the ticket and the articles.
The draft is returned to the caller. Nothing is sent to the customer,
so a person still reviews every reply. The OpenAI credential is
referenced by name only, with no key in the file, and the docs API is
an `example.com` placeholder.

## Scan it

```bash
python -m safeai scan examples/n8n --no-registry --all-findings
```

## Expected findings

SafeAI recognises the export as an n8n workflow, with the five nodes
listed as tools and `gpt-4o-mini` as the model. The scan reports
0 critical, 0 high, 4 medium, 0 low, and 2 info findings.

The medium findings are the two discovered capabilities,
`external_apis` from the webhook and HTTP Request nodes and
`external_model_api` from the agent and chat model nodes, plus two
workflow warnings: the steps have no input validation, and the
five-step workflow has no approval or gate step. The info findings
note the referenced credential name and that no MCP assets were found.
There are no hardcoded-secret findings, because the credential is a
name reference with a null id.

A production version should put authentication on the webhook,
validate the ticket fields before they reach the prompt, and keep the
draft-only design or add a human approval step before anything is
sent.
