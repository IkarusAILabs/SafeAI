"""Per-tool capability surface: the unit the v1.4 diff compares.

``normalized_capabilities`` answers *what can this repository do?*. It
cannot answer *which tool gained that authority?*, because it collapses
every source into one ``(name, category)`` bucket. The tool surface keeps
the attribution: one entry per tool / MCP server / skill, each holding
its own capabilities and their access modes.

The surface is built from data already present in the scan report — no
new parsing, no file access, no execution — and is fully sorted so that
serialising it is byte-deterministic.
"""

import json
import re

from safeai.analysis import package_managers
from safeai.analysis.capabilities import (
    access_mode_rank,
    max_access_mode,
    normalize_access_mode,
    resolve_access_mode,
)
from safeai.analysis.tool_identity import (
    UNATTRIBUTED,
    identity_summary,
    make_tool_identity,
    tool_key,
)

TOOL_SURFACE_SCHEMA_VERSION = 1

# Split identifiers and prose on non-alphanumeric separators and camelCase /
# acronym boundaries so terms match whole tokens rather than arbitrary
# substrings (e.g. "repo" does not match "get_report").
_TOKEN_SPLIT_RE = re.compile(
    r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"
)
# Strip version/index suffixes such as postgres16 -> postgres or sqlite3 -> sqlite
# while leaving short numbered names like s3 intact.
_TRAILING_DIGITS_RE = re.compile(r"^([a-z]{2,})\d+$")

# Domain inference for MCP tool names. Data, not branches, so it stays
# reviewable and can move to YAML later without a code change.
# Multi-word entries (containing "_") match contiguous token sequences;
# single-word entries match whole tokens (including adjacent-token joins so
# CamelCase acronyms like SQLite / WebHook still match).
_DOMAIN_TERMS = (
    ("filesystem", "Filesystem", (
        "file", "files", "filepath", "filepaths", "filename", "filenames",
        "filesystem", "readfile", "writefile", "editfile", "deletefile",
        "listfiles", "openfile", "savefile", "copyfile", "movefile",
        "directory", "directories", "subdirectory", "subdirectories",
        "mkdir", "readdir", "path", "paths", "fs",
    )),
    ("shell", "Shell", (
        "shell", "shells", "powershell", "pwsh", "bash", "zsh", "cmd",
        "exec", "execute", "executes", "executing", "executed", "execution",
        "executor", "executors", "command", "commands", "terminal",
        "terminals", "subprocess", "subprocesses",
    )),
    ("databases", "Databases", (
        "sql", "runsql", "db", "dbquery", "database", "databases", "table",
        "tables", "postgres", "postgresql", "pg", "psql", "mysql", "mariadb",
        "sqlite", "mssql", "sqlserver", "tsql", "nosql", "bigquery",
        "snowflake", "mongodb", "mongo", "redis", "duckdb", "clickhouse",
        "dynamodb", "supabase", "cockroachdb", "cassandra", "neo4j", "oracle",
        "redshift", "firestore", "influxdb", "elasticsearch", "opensearch",
        "spanner", "athena", "trino", "presto",
    )),
    ("cloud", "Cloud", (
        "aws", "azure", "gcp", "s3", "blob", "blobs", "bucket", "buckets",
        "cloud", "cloudwatch", "cloudfront", "cloudformation", "cloudrun",
        "cloudsql",
    )),
    ("github", "GitHub", (
        "github", "git", "pull_request", "pull_requests",
        "repo", "repos", "repository", "repositories",
    )),
    ("slack", "Slack", ("slack", "channel", "channels")),
    ("email", "Email", (
        "email", "emails", "mail", "mails", "mailer", "mailbox",
        "sendmail", "gmail", "webmail", "smtp", "imap",
    )),
    ("browser", "Browser", ("browser", "browsers", "playwright", "selenium", "puppeteer")),
    ("memory", "Memory", (
        "memory", "memories", "embed", "embeds", "embedded", "embedding",
        "embeddings", "vector", "vectors", "vectorstore", "vectorstores",
        "recall", "recalls",
    )),
    ("rag", "RAG", (
        "rag", "retrieve", "retrieves", "retrieved", "retrieving",
        "retrieval", "retriever", "retrievers", "index", "indexes",
        "indices", "indexed", "indexing", "reindex", "reindexing",
        "knowledge",
    )),
    ("external_apis", "External APIs", (
        "http", "https", "request", "requests",
        "webhook", "webhooks", "fetch_url", "fetch_urls",
    )),
    ("human_approval", "Human Approval", (
        "approval", "approvals", "approve", "approved", "approves",
        "approving", "confirm", "confirms", "confirmed", "confirming",
        "confirmation",
    )),
)

# Identifier-only terms that carry high false-positive risk in prose
# descriptions (e.g. "Add a note through the notes API"), so they are matched
# only against the tool name.
_TOOL_NAME_DOMAIN_TERMS = {
    "external_apis": ("api", "apis"),
}

# Generic tool terms that only imply a domain when the surrounding server /
# provider context (name, command/cmd, args/arguments, endpoint/url,
# resources, description, env key names) independently references that domain.
_CONTEXT_DOMAIN_TERMS = {
    "databases": ("query", "queries"),
}

_WRITE_VERBS = ("create", "write", "update", "insert", "upsert", "add", "send", "post", "put", "patch", "upload", "publish", "set", "install")
_MUTATE_VERBS = ("delete", "remove", "drop", "destroy", "purge", "revoke", "truncate", "overwrite", "cancel", "terminate")
_EXECUTE_VERBS = ("exec", "run", "shell", "command", "invoke", "eval", "spawn")


def _mode_from_tool_name(text):
    """Infer an access mode from an MCP/tool name or description."""
    low = str(text or "").lower()
    if any(verb in low for verb in _EXECUTE_VERBS):
        return "execute"
    if any(verb in low for verb in _MUTATE_VERBS):
        return "mutate"
    if any(verb in low for verb in _WRITE_VERBS):
        return "write"
    return "read"


def _strip_trailing_digits(token):
    match = _TRAILING_DIGITS_RE.match(token)
    return match.group(1) if match else token


def _tokens_of(text):
    """Return ``(tokens, token_set)`` for an identifier or prose string.

    ``token_set`` includes raw tokens, digit-stripped variants (``postgres16``
    -> ``postgres``, preserving short names like ``s3``), and adjacent-token
    joins so CamelCase splits such as ``SQLite`` (``sq`` + ``lite``) and
    ``WebHook`` (``web`` + ``hook``) still match whole terms.
    """
    raw = [t.lower() for t in _TOKEN_SPLIT_RE.split(str(text or "")) if t]
    norm = [_strip_trailing_digits(t) for t in raw]
    token_set = set(raw) | set(norm)
    for seq in (raw, norm):
        for i in range(len(seq) - 1):
            token_set.add(seq[i] + seq[i + 1])
    return norm, token_set


def _matches_terms(tokens, token_set, terms):
    for term in terms:
        if "_" in term:
            parts = term.split("_")
            width = len(parts)
            if any(tokens[i:i + width] == parts for i in range(len(tokens) - width + 1)):
                return True
        elif term in token_set:
            return True
    return False


def _append_resources(parts, resources):
    if isinstance(resources, (list, tuple)):
        for res in resources:
            if isinstance(res, dict):
                for key in ("uri", "name", "description"):
                    if res.get(key):
                        parts.append(str(res[key]))
            elif res:
                parts.append(str(res))
    elif resources:
        parts.append(str(resources))


def _append_values(parts, value):
    if isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, dict):
                for key in ("url", "uri", "endpoint", "name", "description"):
                    if item.get(key):
                        parts.append(str(item[key]))
            elif item:
                parts.append(str(item))
    elif value:
        parts.append(str(value))


def _server_context_text(name, payload, asset=None, include_asset=False):
    """Build non-secret server/provider context text for disambiguating generic tool names.

    Reads server aliases (`command`/`cmd`, `args`/`arguments`, `endpoints`) and
    `env` variable *names* (never values), plus asset-level `resources` and
    `endpoints` when `include_asset` is set.
    """
    parts = []
    if name:
        parts.append(str(name))
    if isinstance(payload, dict):
        for field in ("command", "cmd", "url", "endpoint", "description"):
            val = payload.get(field)
            if val:
                parts.append(str(val))
        for field in ("args", "arguments", "endpoints"):
            _append_values(parts, payload.get(field))
        _append_resources(parts, payload.get("resources"))
        env = payload.get("env")
        if isinstance(env, dict):
            parts.extend(str(k) for k in env if k)
    if include_asset and isinstance(asset, dict):
        _append_resources(parts, asset.get("resources"))
        _append_values(parts, asset.get("endpoints"))
    return " ".join(parts)


def _domains_for(text, context=None, tool_name=None):
    tokens, token_set = _tokens_of(text)
    if tool_name is not None:
        name_tokens, name_set = _tokens_of(tool_name)
    else:
        raw_text = str(text or "").strip()
        head = raw_text.split(None, 1)[0] if raw_text else ""
        name_tokens, name_set = _tokens_of(head)
    ctx_tokens, ctx_set = _tokens_of(context) if context else ([], set())
    matched = []
    for name, label, terms in _DOMAIN_TERMS:
        if _matches_terms(tokens, token_set, terms):
            matched.append((name, label))
            continue
        name_terms = _TOOL_NAME_DOMAIN_TERMS.get(name)
        if name_terms and _matches_terms(name_tokens, name_set, name_terms):
            matched.append((name, label))
            continue
        ctx_terms = _CONTEXT_DOMAIN_TERMS.get(name)
        if (
            ctx_terms
            and _matches_terms(tokens, token_set, ctx_terms)
            and ctx_tokens
            and _matches_terms(ctx_tokens, ctx_set, terms)
        ):
            matched.append((name, label))
    return matched


def _evidence_entry(path, line):
    return {"path": str(path).replace("\\", "/") if path else None, "line": int(line or 0)}


def _sorted_evidence(entries):
    unique = {(e.get("path"), int(e.get("line") or 0)) for e in entries if e}
    return [{"path": p, "line": ln} for p, ln in sorted(unique, key=lambda x: (x[0] or "", x[1]))]


class _ToolAccumulator:
    """Mutable builder for one tool's surface entry."""

    def __init__(self, identity):
        self.identity = identity
        self.key = tool_key(identity)
        self.capabilities = {}

    def add(self, name, category, access_mode, confidence, evidence, inferred=False,
            targets=None, credentials=None):
        cap_name = str(name or "capability").strip().lower()
        entry = self.capabilities.get(cap_name)
        mode = normalize_access_mode(access_mode)
        if entry is None:
            self.capabilities[cap_name] = {
                "name": cap_name,
                "category": category or "Capability",
                "access_mode": mode,
                "confidence": round(float(confidence or 0.6), 4),
                "inferred": bool(inferred),
                "evidence": list(evidence or []),
                "targets": set(targets or ()),
                "credentials": set(credentials or ()),
            }
            return
        # Keep the strongest observed authority and the highest confidence;
        # accumulate evidence. Inference only survives if every contributor
        # was inferred.
        if access_mode_rank(mode) > access_mode_rank(entry["access_mode"]):
            entry["access_mode"] = mode
        entry["confidence"] = round(max(entry["confidence"], float(confidence or 0.6)), 4)
        entry["inferred"] = bool(entry["inferred"] and inferred)
        entry["evidence"].extend(evidence or [])
        entry["targets"].update(targets or ())
        entry["credentials"].update(credentials or ())

    def finalize(self):
        capabilities = []
        for cap in self.capabilities.values():
            cap = dict(cap)
            cap["evidence"] = _sorted_evidence(cap["evidence"])[:5]
            # v2.9: present only when non-empty, so existing surfaces are unchanged.
            for key in ("targets", "credentials"):
                if cap[key]:
                    cap[key] = sorted(cap[key])
                else:
                    del cap[key]
            capabilities.append(cap)
        capabilities.sort(key=lambda c: (c["name"], c["access_mode"]))
        return {
            "tool_key": self.key,
            "tool": identity_summary(self.identity),
            "capabilities": capabilities,
            "access_summary": max_access_mode(c["access_mode"] for c in capabilities),
        }


def _identity_from_capability(capability):
    identity = capability.get("tool_identity")
    return identity if isinstance(identity, dict) else None


def _collect_from_agent_models(report, accumulators):
    for model in report.get("agent_models") or []:
        path = model.get("file")
        data = model.get("data") or {}
        for capability in data.get("capabilities") or []:
            if not isinstance(capability, dict):
                continue
            identity = _identity_from_capability(capability) or UNATTRIBUTED
            mode = resolve_access_mode(capability)
            key = tool_key(identity)
            acc = accumulators.get(key)
            if acc is None:
                acc = accumulators[key] = _ToolAccumulator(identity)
            acc.add(
                capability.get("name"),
                capability.get("category"),
                mode,
                capability.get("confidence", 0.7),
                [_evidence_entry(path, capability.get("line"))],
                inferred=bool(capability.get("access_mode_inferred")),
                targets=capability.get("targets"),
                credentials=capability.get("credentials"),
            )


def _server_entries(asset):
    """Yield ``(server_name, server_payload)`` pairs from an MCP asset."""
    servers = asset.get("servers") or []
    if isinstance(servers, dict):
        servers = [{"name": k, **(v if isinstance(v, dict) else {})} for k, v in servers.items()]
    for server in servers:
        if isinstance(server, dict):
            name = server.get("name") or server.get("id") or server.get("server")
            yield (str(name) if name else None), server
        elif server:
            yield str(server), {}


def _tool_texts(payload, asset):
    tools = payload.get("tools")
    if tools is None:
        tools = asset.get("tools") or []
    if isinstance(tools, dict):
        tools = [{"name": k, **(v if isinstance(v, dict) else {})} for k, v in tools.items()]
    texts = []
    for tool in tools or []:
        if isinstance(tool, dict):
            name = tool.get("name") or tool.get("id") or ""
            desc = tool.get("description") or ""
            texts.append((str(name), f"{name} {desc}".strip()))
        elif tool:
            texts.append((str(tool), str(tool)))
    return texts


def _collect_from_mcp_assets(report, accumulators):
    for asset in report.get("mcp_assets") or []:
        if not isinstance(asset, dict):
            continue
        path = asset.get("file")
        servers = list(_server_entries(asset))
        if not servers:
            # A config that declares no named server tells us nothing about
            # which server holds the authority. Naming one after the file
            # would invent a server that does not exist, so the capability
            # is recorded as unattributed instead.
            servers = [(None, {})]
        for name, payload in servers:
            identity = (
                make_tool_identity("mcp_server", name, "mcp", source_path=path)
                if name else UNATTRIBUTED
            )
            key = tool_key(identity)
            acc = accumulators.get(key)
            if acc is None:
                acc = accumulators[key] = _ToolAccumulator(identity)

            include_asset = payload.get("tools") is None or len(servers) == 1
            server_context = _server_context_text(
                name, payload, asset=asset, include_asset=include_asset,
            )
            tool_texts = _tool_texts(payload, asset)
            modes = []
            for tool_name, text in tool_texts:
                mode = _mode_from_tool_name(text)
                modes.append(mode)
                for domain, label in _domains_for(
                    text, context=server_context, tool_name=tool_name,
                ):
                    acc.add(domain, label, mode, 0.8, [_evidence_entry(path, 0)])
                acc.add(
                    f"mcp_tool:{tool_name.lower()}",
                    "MCP",
                    mode,
                    0.85,
                    [_evidence_entry(path, 0)],
                )
                # v2.9 (E1): a tool *name* such as npm_install suggests
                # dependency authority; a name is not a command, so inferred.
                targets = package_managers.tool_name_targets(tool_name)
                if targets:
                    acc.add("package_manager", "Package Manager",
                            package_managers.access_mode_for(targets), 0.6,
                            [_evidence_entry(path, 0)], inferred=True, targets=targets)
            acc.add("mcp", "MCP", max_access_mode(modes) if modes else "read", 0.85,
                    [_evidence_entry(path, 0)])

            command = payload.get("command") or payload.get("args")
            if command:
                acc.add("shell", "Shell", "execute", 0.75, [_evidence_entry(path, 0)])


def build_tool_surface(report):
    """Return the sorted per-tool capability surface for ``report``."""
    accumulators = {}
    _collect_from_agent_models(report, accumulators)
    _collect_from_mcp_assets(report, accumulators)
    entries = [acc.finalize() for acc in accumulators.values()]
    entries.sort(key=lambda e: e["tool_key"])
    return entries


def surface_index(surface):
    """Index a tool surface by ``tool_key`` for diffing."""
    return {entry["tool_key"]: entry for entry in surface or []}


def serialize_surface(surface):
    """Deterministic JSON serialisation, used for registry persistence."""
    return json.dumps(surface, sort_keys=True, separators=(",", ":"), default=str)
