# MCP Examples

`mcp.json` is a small MCP client configuration with two servers: a local
filesystem server scoped to a `./notes` folder, started over stdio with
`npx`, and a remote docs server over HTTPS whose bearer token comes from
the `DOCS_API_TOKEN` environment variable rather than being written into
the file.

## Scan it

```bash
python -m safeai scan examples/mcp --no-registry --all-findings
```

## Expected findings

The scan finds one MCP asset, with a risk score of 89: 0 critical,
2 high, 7 medium, 0 low, 2 info.

The high findings are that the configuration does not define
authentication or least-privilege permissions. The medium findings are
the missing `auth`, `permissions`, `resources`, `tools`, and
`transports` declarations, the `npx` server command that could not be
resolved to a known package, and the referenced `DOCS_API_TOKEN`
credential having no matching declared capability. There are no
hardcoded-secret findings, because the token is an environment
placeholder, and no shell findings. A production version should pin the
filesystem server package instead of fetching it with `npx -y`, and
declare which tools each server may expose.
