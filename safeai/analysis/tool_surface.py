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

import itertools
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
# CamelCase acronyms like SQLite / WebHook still match). These terms apply to
# tool names and descriptions alike.
_DOMAIN_TERMS = (
    ("filesystem", "Filesystem", (
        "file", "files", "filepath", "filepaths", "filename", "filenames",
        "filesystem", "readfile", "writefile", "editfile", "deletefile",
        "listfiles", "openfile", "savefile", "copyfile", "movefile",
        "directory", "subdirectory",
        "path", "paths", "filesystems",
    )),
    ("shell", "Shell", (
        "shell", "shells", "powershell", "bash",
        "exec", "execute", "executes", "executing", "executed", "execution",
        "executor", "executors", "command", "commands", "commandline", "terminal",
        "terminals", "subprocess", "subprocesses",
    )),
    ("databases", "Databases", (
        "sql", "runsql", "dbquery", "database", "databases", "table",
        "tables", "datatable", "datatables", "airtable", "postgres",
        "postgresql", "psql", "mysql", "sqlite", "mssql", "sqlserver",
        "tsql", "nosql", "bigquery",
    )),
    ("cloud", "Cloud", (
        "aws", "azure", "gcp", "s3", "blob", "blobs", "bucket", "buckets",
        "cloud", "cloudwatch", "cloudfront", "cloudformation", "cloudrun",
        "cloudsql",
    )),
    ("github", "GitHub", (
        "github", "repo", "repos", "repository", "repositories",
    )),
    ("slack", "Slack", ("slack", "channel", "channels")),
    ("email", "Email", (
        "email", "emails", "emailed", "emailing", "mail", "mails", "mailer", "mailbox",
        "sendmail", "gmail", "webmail", "smtp",
    )),
    ("browser", "Browser", ("browser", "browsers", "playwright", "selenium", "puppeteer")),
    ("memory", "Memory", (
        "memory", "embed", "embeds", "embedded", "embedding",
        "embeddings", "vector", "vectors", "vectorstore", "vectorstores",
        "recall", "recalls", "recalled", "recalling",
    )),
    ("rag", "RAG", (
        "rag", "retrieve", "retrieves", "retrieved", "retrieving",
        "retrieval", "retriever", "retrievers", "index", "indexes",
        "indexed", "indexing", "reindex", "reindexing",
        "knowledge",
    )),
    ("external_apis", "External APIs", (
        "http", "https", "request", "requests",
        "webhook", "webhooks",
    )),
    ("human_approval", "Human Approval", (
        "approval", "approvals", "approve", "approved", "approves",
        "confirm", "confirms", "confirmed", "confirming",
        "confirmation", "confirmations", "disapprove", "disapproval",
    )),
)

# Product families whose names extend a distinctive stem (cloudflare,
# browserbase, mailgun) or end in one (pgvector, execsql, dockerfile). Each
# entry is (prefixes, suffixes). Listing every product would keep missing some.
_DOMAIN_AFFIXES = {
    "filesystem": ((), ("file", "files")),
    "shell": (("shell", "bash", "exec"), ()),
    "databases": (("sql", "mysql", "postgres", "database"), ("sql",)),
    "cloud": (("cloud", "awscli"), ()),
    "github": (("github",), ()),
    "slack": (("slack",), ()),
    "email": (("mail",), ("mail",)),
    "browser": (("browser",), ()),
    "memory": (("memory", "vector"), ("vector",)),
    "rag": (("knowledge",), ()),
    "external_apis": (("http",), ()),
}

# Ordinary words that only look like members of the families above.
_AFFIX_EXCEPTIONS = frozenset((
    "profile", "profiles", "executive", "executives", "shellfish", "slacks",
    "cloudy", "knowledgeable", "blackmail", "imdb", "tmdb", "adb", "gdb",
))

# Terms matched against the tool name only. In a description they are too often
# ordinary words ("the notes API", "in the db", "recent git activity"), and a
# domain read from prose fails baseline gates on unchanged files.
_TOOL_NAME_DOMAIN_TERMS = {
    "filesystem": ("fs", "mkdir", "readdir", "directories", "subdirectories"),
    "shell": ("cmd", "pwsh", "zsh"),
    "databases": (
        "db", "pg", "mariadb", "mongodb", "mongo", "redis", "clickhouse",
        "supabase", "cassandra", "neo4j", "oracle", "snowflake", "redshift",
        "firestore", "elasticsearch", "opensearch", "spanner", "athena",
        "trino", "presto",
    ),
    "github": ("git", "pull_request", "pull_requests"),
    "email": ("imap",),
    "memory": ("memories",),
    "rag": ("indices",),
    "external_apis": ("api", "apis", "fetch_url", "fetch_urls"),
    "human_approval": ("approving",),
}

# Suffixes matched against the tool name only (couchdb_get, githubapi_call).
_TOOL_NAME_DOMAIN_SUFFIXES = {
    "databases": ("db",),
    "external_apis": ("api",),
}

# Database products that count only as server context for a generic tool: their
# names are too ambiguous, or their tools too varied, to infer from alone.
_CONTEXT_PROVIDER_TERMS = {
    "databases": (
        "databricks", "neon", "planetscale", "turso", "couchbase", "prisma",
        "motherduck", "singlestore",
    ),
}

# Generic tool terms that only imply a domain when the surrounding server /
# provider context (name, command/cmd, args/arguments, endpoint/url,
# resources, description, env key names) independently references that domain.
_CONTEXT_DOMAIN_TERMS = {
    "databases": ("query", "queries"),
}

_WRITE_VERBS = (
    "create", "creates", "created", "creating", "creation", "creator", "creators", "recreate", "recreates",
    "write", "writes", "writing", "written", "writer", "writers", "rewrite", "rewrites", "rewriting", "writefile",
    "update", "updates", "updated", "updating", "updater", "updaters",
    "insert", "inserts", "inserted", "inserting", "insertion",
    "upsert", "upserts", "upserted", "upserting",
    "add", "adds", "added", "adding",
    "send", "sends", "sending", "sender", "senders", "resend", "resends", "resending", "sendmail",
    "post", "posts", "posted", "posting", "poster", "posters", "repost", "reposting",
    "put", "puts", "putting",
    "patch", "patches", "patched", "patching",
    "upload", "uploads", "uploaded", "uploading", "uploader", "uploaders",
    "publish", "publishes", "published", "publishing", "publisher", "publishers", "republish", "unpublish",
    "set", "sets", "reset", "resets", "resetting", "unset", "unsets", "unsetting",
    "install", "installs", "installed", "installing", "installer", "installers", "reinstall", "uninstall",
)
_MUTATE_VERBS = (
    "delete", "deletes", "deleted", "deleting", "deletion", "deletions", "deleter", "deleters", "deletefile",
    "remove", "removes", "removed", "removing", "removal", "remover", "removers",
    "drop", "drops", "dropped", "dropping",
    "destroy", "destroys", "destroyed", "destroying", "destruction", "destroyer", "destroyers",
    "purge", "purges", "purged", "purging",
    "revoke", "revokes", "revoked", "revoking", "revocation",
    "truncate", "truncates", "truncated", "truncating", "truncation",
    "overwrite", "overwrites", "overwrote", "overwritten", "overwriting", "overwriter", "overwriters",
    "cancel", "cancels", "canceled", "cancelled", "canceling", "cancelling", "cancellation", "canceler", "canceller",
    "terminate", "terminates", "terminated", "terminating", "termination", "terminator", "terminators",
)
_EXECUTE_VERBS = (
    "exec", "execs", "execed", "execing", "execute", "executes", "executed", "executing",
    "execution", "executions", "executor", "executors", "execsql",
    "run", "runs", "running", "runner", "runners", "rerun", "reruns", "rerunning", "runsql",
    "shell", "shells", "powershell",
    "command", "commands", "commanded", "commanding", "commandline",
    "invoke", "invokes", "invoked", "invoking", "invocation", "invocations",
    "eval", "evals", "evaluate", "evaluates", "evaluated", "evaluating",
    "evaluation", "evaluations", "evaluator", "evaluators",
    "spawn", "spawns", "spawned", "spawning",
)

_WRITE_VERB_TOKENS = frozenset(_WRITE_VERBS)
_MUTATE_VERB_TOKENS = frozenset(_MUTATE_VERBS)
_EXECUTE_VERB_TOKENS = frozenset(_EXECUTE_VERBS)

# Base verb stems recognised at the start or end of single lowercase compounds
# (e.g. "deleteuser", "droptable", "shellexec", "runcommand") so compounds do not
# fall back to "read".
_VERB_AFFIXES = (
    ("execute", (
        "exec", "execute", "run", "shell", "command", "invoke", "eval", "spawn",
    )),
    ("mutate", (
        "delete", "remove", "drop", "destroy", "purge", "revoke",
        "truncate", "overwrite", "cancel", "terminate",
    )),
    ("write", (
        "create", "write", "update", "insert", "upsert", "add", "send",
        "post", "put", "patch", "upload", "publish", "set", "install",
    )),
)

# Ordinary words that start or end with a verb stem above while remaining read-only.
_VERB_AFFIX_EXCEPTIONS = frozenset((
    "address", "addressed", "addressee", "addressees", "addresses", "addressing",
    "addendum", "addenda",
    "asset", "assets", "backdrop", "backdrops", "bitset", "bitsets", "bombshell",
    "changeset", "changesets", "charset", "charsets", "closet", "closets",
    "coeval", "commandment", "commandments", "compost", "computation", "computations",
    "compute", "computed", "computer", "computers", "computes", "computing",
    "dataset", "datasets", "dropdown", "dropdowns", "droplet", "droplets",
    "dropoff", "dropoffs", "eavesdrop", "eavesdropped", "eavesdropping", "eavesdrops",
    "eggshell", "eggshells", "executive", "executives",
    "fieldset", "fieldsets", "input", "inputs",
    "medieval", "nutshell", "offset", "offsets", "output", "outputs",
    "outpost", "outposts", "postage", "postcard", "postcards", "postcode", "postcodes",
    "postgre", "postgres", "postgresql", "postman", "postmark", "postmortem",
    "posture", "postures", "preset", "presets", "primeval",
    "raindrop", "raindrops", "resultset", "resultsets", "retrieval", "retrievals",
    "ruleset", "rulesets", "runtime", "runtimes", "runway", "runways",
    "seashell", "seashells", "setting", "settings", "settle", "settled",
    "settlement", "settlements", "settles", "settling", "shellfish",
    "signpost", "signposts", "subset", "subsets", "teardrop", "teardrops",
    "throughput", "throughputs", "toolset", "toolsets", "upheaval",
))


def _mode_from_tool_name(text):
    """Infer an access mode from an MCP/tool name or description."""
    tokens, token_set = _tokens_of(text, prose=True)
    if token_set & _EXECUTE_VERB_TOKENS:
        return "execute"
    if token_set & _MUTATE_VERB_TOKENS:
        return "mutate"
    if token_set & _WRITE_VERB_TOKENS:
        return "write"
    for mode, stems in _VERB_AFFIXES:
        if _matches_affixes(tokens, stems, stems, exceptions=_VERB_AFFIX_EXCEPTIONS):
            return mode
    return "read"


def _strip_trailing_digits(token):
    match = _TRAILING_DIGITS_RE.match(token)
    return match.group(1) if match else token


def _tokens_of(text, prose=False):
    """Return ``(tokens, token_set)`` for an identifier or prose string.

    ``token_set`` includes raw tokens, digit-stripped variants (``postgres16``
    -> ``postgres``, preserving short names like ``s3``), and adjacent-token
    joins so CamelCase splits such as ``SQLite`` (``sq`` + ``lite``) and
    ``WebHook`` (``web`` + ``hook``) still match whole terms. With ``prose``,
    tokens join only inside one word, so separate words never form a term.
    """
    text = str(text or "")
    tokens, token_set = [], set()
    for chunk in re.split(r"[^A-Za-z0-9]+", text) if prose else (text,):
        raw = [t.lower() for t in _TOKEN_SPLIT_RE.split(chunk) if t]
        norm = [_strip_trailing_digits(t) for t in raw]
        token_set.update(raw, norm)
        for seq in (raw, norm):
            token_set.update(a + b for a, b in itertools.pairwise(seq))
        tokens.extend(norm)
    return tokens, token_set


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


def _matches_affixes(tokens, prefixes, suffixes, exceptions=_AFFIX_EXCEPTIONS):
    """Whether a single token starts or ends with one of the given stems."""
    return any(
        token not in exceptions
        and (token.startswith(prefixes) or token.endswith(suffixes))
        for token in tokens
    )


def _matches_domain(domain, terms, tokens, token_set, is_name):
    """Whether tokens imply ``domain``; ``is_name`` adds identifier-only terms."""
    if _matches_terms(tokens, token_set, terms):
        return True
    if _matches_affixes(tokens, *_DOMAIN_AFFIXES.get(domain, ((), ()))):
        return True
    return is_name and (
        _matches_terms(tokens, token_set, _TOOL_NAME_DOMAIN_TERMS.get(domain, ()))
        or _matches_affixes(tokens, (), _TOOL_NAME_DOMAIN_SUFFIXES.get(domain, ()))
    )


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
    """Infer ``(domain, label)`` pairs from a tool's name and description.

    ``text`` is the name followed by the description; without ``tool_name``
    its first word is taken as the name. ``context`` describes the server and
    only disambiguates generic terms such as ``query``.
    """
    text = str(text or "").strip()
    if tool_name is None:
        tool_name = text.split(None, 1)[0] if text else ""
    name_tokens, name_set = _tokens_of(tool_name)
    description = text.removeprefix(tool_name)
    desc_tokens, desc_set = _tokens_of(description, prose=True)
    ctx_tokens, ctx_set = _tokens_of(context)
    matched = []
    for domain, label, terms in _DOMAIN_TERMS:
        if (
            _matches_domain(domain, terms, name_tokens, name_set, True)
            or _matches_domain(domain, terms, desc_tokens, desc_set, False)
        ):
            matched.append((domain, label))
            continue
        generic = _CONTEXT_DOMAIN_TERMS.get(domain)
        if (
            generic
            and _matches_terms(name_tokens + desc_tokens, name_set | desc_set, generic)
            and (
                _matches_domain(domain, terms, ctx_tokens, ctx_set, True)
                or _matches_terms(ctx_tokens, ctx_set, _CONTEXT_PROVIDER_TERMS.get(domain, ()))
            )
        ):
            matched.append((domain, label))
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
        framework = "codex" if asset.get("framework") == "codex" else "mcp"
        servers = list(_server_entries(asset))
        if not servers:
            # A config that declares no named server tells us nothing about
            # which server holds the authority. Naming one after the file
            # would invent a server that does not exist, so the capability
            # is recorded as unattributed instead.
            servers = [(None, {})]
        for name, payload in servers:
            identity = (
                make_tool_identity("mcp_server", name, framework, source_path=path)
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
