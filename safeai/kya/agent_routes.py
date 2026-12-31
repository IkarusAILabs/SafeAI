"""Agent dependency routes for one pull request (ROADMAP D-3, step 2).

Writes ``safeai.agent-dependency-routes`` v0.1, the SafeAI side of the
agent-to-dependency attribution interface agreed with OpenPulse
(``schemas/agent-interface/v0.1/``, OpenPulse
``docs/AGENT_ATTRIBUTION_INTERFACE.md``):

* ``agents``: which agent held which dependency route, read from a verified
  manifest's ``tool_surface`` (the v2.9 ``dependency`` dimension). Routes are
  ``observed``: what configuration lets the agent do, never what it ran.
* ``changed_dependency_files``: the manifests and lockfiles that differ
  between the base commit and the checked-out head, with the SHA-256 of
  each side as a checkout holds it, so OpenPulse can bind the document to
  its own checkout.
* ``unknowns``: what SafeAI could not state, never a default that reads as
  safe: a shell or unscoped file-write grant (dependency reach not
  inferred), routes inferred from a tool name, routes on a tool no agent
  is attributed, files that could not be hashed.

SafeAI states only that an agent could and did change dependencies;
judging the packages is OpenPulse's. Nothing here executes scanned code
or reaches the network: the only process run is ``git`` on the local
checkout.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess

from safeai.analysis.package_managers import is_dependency_manifest
from safeai.kya.enrich import tools_note

ROUTES_DOCUMENT = "safeai.agent-dependency-routes"
VERSION = "0.1"

# Schema limits (agent-dependency-routes.schema.json).
MAX_AGENTS = 200
MAX_ROUTES = 500
MAX_FILES = 1000
MAX_UNKNOWNS = 500

#: Patterns exactly as the v0.1 schema writes them; a test holds them equal.
ROUTE_PATTERN = (
    "^(?:[a-z0-9][a-z0-9_.-]{0,30}:(?:install|publish)|manifest:(?!/)(?!\\.\\.(?:/|$))"
    "(?!.*/\\.\\.(?:/|$))[^\\u0000-\\u001f\\u007f\\\\]{1,500})$"
)
PATH_PATTERN = "^(?!/)(?!.*(?:^|/)\\.\\.(?:/|$))[^\\u0000-\\u001f\\u007f\\\\]+$"
REPOSITORY_PATTERN = "^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$"
AGENT_ID_PATTERN = "^[^\\u0000-\\u001f\\u007f]+$"

_ROUTE = re.compile(ROUTE_PATTERN)
_PATH = re.compile(PATH_PATTERN)
_REPOSITORY = re.compile(REPOSITORY_PATTERN)
_AGENT_ID = re.compile(AGENT_ID_PATTERN)
_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

#: git modes that are not regular files: a symlink and a submodule.
_NOT_A_FILE = {"120000", "160000"}
_GIT_TIMEOUT = 60


class AgentRoutesError(ValueError):
    """The document cannot be built: bad input, an unusable checkout, or a limit."""


def _unknown(field, reason):
    return {"field": field[:200], "reason": reason[:500]}


# --- agents and routes, from the manifest ----------------------------------------------


def _tool_belongs(agent, tool):
    return (str(tool.get("framework") or "") == str(agent.get("framework") or "")
            and str(tool.get("name") or "") in {str(t) for t in agent.get("tools") or []})


def agent_routes(manifest):
    """``(agents, unknowns)`` from a manifest's agents and tool surface.

    A tool is attributed to an agent when the agent's record lists the
    tool's name under the same framework. A tool can be attributed to more
    than one agent; each is said to hold its routes.
    """
    records = sorted(manifest.get("agents") or [], key=lambda a: str(a.get("agent_id")))
    surface = sorted(manifest.get("tool_surface") or [], key=lambda t: str(t.get("tool_key")))
    agents, unknowns = [], []
    attributed = set()
    for record in records:
        agent_id = str(record.get("agent_id") or "")
        if not (_AGENT_ID.match(agent_id) and len(agent_id) <= 300):
            unknowns.append(_unknown("agents", "an agent whose identifier cannot be written "
                                               "was left out"))
            continue
        index = len(agents)
        routes = set()
        note = tools_note(record)
        if note:
            unknowns.append(_unknown(f"agents[{index}].routes",
                                     f"routes can be missing: {note}"))
        for entry in surface:
            tool = entry.get("tool") or {}
            if not _tool_belongs(record, tool):
                continue
            key = str(entry.get("tool_key") or tool.get("name") or "")
            attributed.add(key)
            field = f"agents[{index}].routes"
            for cap in entry.get("capabilities") or []:
                name = str(cap.get("name") or "")
                targets = [str(t) for t in cap.get("targets") or []]
                if targets and cap.get("inferred"):
                    unknowns.append(_unknown(field, f"{key}: routes inferred from a tool name, "
                                                    f"not listed: {', '.join(sorted(targets))}"))
                    continue
                for target in targets:
                    if _ROUTE.match(target):
                        routes.add(target)
                    else:
                        unknowns.append(_unknown(field, f"{key}: a route outside the v0.1 "
                                                        "vocabulary was left out"))
                if name == "shell":
                    unknowns.append(_unknown(field, f"{key}: a shell grant; dependency "
                                                    "authority through it is not inferred "
                                                    "beyond the routes listed"))
                elif (name == "filesystem" and not targets
                      and cap.get("access_mode") in ("write", "execute")):
                    unknowns.append(_unknown(field, f"{key}: a file-write grant that names no "
                                                    "manifest; dependency authority not "
                                                    "inferred"))
        if len(routes) > MAX_ROUTES:
            raise AgentRoutesError(f"agent {agent_id} holds more than {MAX_ROUTES} routes")
        agents.append({"agent_id": agent_id, "routes": sorted(routes),
                       "route_status": "observed"})
    if len(agents) > MAX_AGENTS:
        raise AgentRoutesError(f"more than {MAX_AGENTS} agents")
    for entry in surface:
        key = str(entry.get("tool_key") or (entry.get("tool") or {}).get("name") or "")
        if key in attributed:
            continue
        targets = sorted({str(t) for cap in entry.get("capabilities") or []
                          for t in cap.get("targets") or []})
        if targets:
            unknowns.append(_unknown("agents", f"{key}: holds dependency routes "
                                               f"({', '.join(targets)}) but no agent is "
                                               "attributed it"))
    return agents, unknowns


# --- changed dependency files, from git ----------------------------------------------


def _git(root, *args, binary=False):
    try:
        done = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotePath=false", *args],
            capture_output=True, timeout=_GIT_TIMEOUT, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AgentRoutesError(f"git could not be run: {exc}") from exc
    if done.returncode != 0:
        message = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise AgentRoutesError(f"git {args[0]} failed: {message[-1] if message else done.returncode}")
    return done.stdout if binary else done.stdout.decode("utf-8", "surrogateescape")


def _commit(root, rev):
    sha = _git(root, "rev-parse", "--verify", "--quiet", "--end-of-options",
               f"{rev}^{{commit}}").strip()
    if not _COMMIT.match(sha):
        raise AgentRoutesError(f"{rev!r} is not a commit")
    return sha


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _raw_diff(root, base):
    """``[(old_mode, new_mode, status, path)]`` between ``base`` and HEAD."""
    out = _git(root, "diff", "--raw", "-z", "--no-renames", "--no-ext-diff", "--no-textconv",
               "--abbrev=40", base, "HEAD", "--")
    fields = out.split("\0")
    entries = []
    i = 0
    while i + 1 < len(fields) and fields[i].startswith(":"):
        meta = fields[i][1:].split(" ")
        entries.append((meta[0], meta[1], meta[4][:1], fields[i + 1]))
        i += 2
    return entries


def _working_file(root, path):
    """Bytes of ``path`` in the checkout; None when it is not a plain file inside it."""
    real_root = os.path.realpath(root)
    full = os.path.join(root, *path.split("/"))
    if os.path.islink(full) or not os.path.isfile(full):
        return None
    if os.path.commonpath([os.path.realpath(full), real_root]) != real_root:
        return None
    with open(full, "rb") as fh:
        return fh.read()


def changed_dependency_files(root, base):
    """``(files, unknowns)``: manifests and lockfiles that differ between ``base`` and HEAD.

    Hashes are of the bytes a checkout holds: the head side is read from
    the working tree (what OpenPulse recomputes), the base side through
    git's checkout filters. A dependency file whose working copy differs
    from HEAD makes the document unbuildable rather than stale.
    """
    files, unknowns = [], []
    entries = [e for e in _raw_diff(root, base) if is_dependency_manifest(e[3])]
    if len(entries) > MAX_FILES:
        raise AgentRoutesError(f"more than {MAX_FILES} dependency files changed")
    if entries:
        dirty = _git(root, "diff", "--name-only", "-z", "--no-ext-diff", "HEAD", "--",
                     *[":(literal)" + e[3] for e in entries]).strip("\0")
        if dirty:
            raise AgentRoutesError("dependency files in the checkout differ from HEAD: "
                                   + ", ".join(sorted(dirty.split("\0"))[:5]))
    for old_mode, new_mode, status, path in sorted(entries, key=lambda e: e[3]):
        if not (_PATH.match(path) and len(path) <= 500):
            unknowns.append(_unknown("changed_dependency_files",
                                     "a changed dependency file whose path cannot be written "
                                     "was left out"))
            continue
        if old_mode in _NOT_A_FILE or new_mode in _NOT_A_FILE:
            unknowns.append(_unknown("changed_dependency_files",
                                     f"{path}: a symlink or submodule; not hashed"))
            continue
        base_sha = None
        if status != "A":
            base_sha = _sha256(_git(root, "cat-file", "--filters", f"{base}:{path}",
                                    binary=True))
        head_sha = None
        if status != "D":
            data = _working_file(root, path)
            if data is None:
                unknowns.append(_unknown("changed_dependency_files",
                                         f"{path}: not a plain file in the checkout; not "
                                         "hashed"))
                continue
            head_sha = _sha256(data)
        files.append({"path": path, "base_sha256": base_sha, "head_sha256": head_sha})
    return files, unknowns


# --- the document --------------------------------------------------------------------


def build_routes_document(manifest, manifest_digest, *, root, base, repository, pull_request):
    """The v0.1 routes document for the checkout at ``root`` against ``base``."""
    if not isinstance(repository, str) or not _REPOSITORY.match(repository):
        raise AgentRoutesError("repository must be owner/name")
    if isinstance(pull_request, bool) or not isinstance(pull_request, int) or pull_request < 1:
        raise AgentRoutesError("pull request must be a positive integer")
    if not re.match(r"^[0-9a-f]{64}$", str(manifest_digest)):
        raise AgentRoutesError("manifest digest must be 64 hex characters")
    base_commit = _commit(root, base)
    head_commit = _commit(root, "HEAD")
    agents, agent_unknowns = agent_routes(manifest)
    files, file_unknowns = changed_dependency_files(root, base_commit)
    unknowns = agent_unknowns + file_unknowns
    if len(unknowns) > MAX_UNKNOWNS:
        dropped = len(unknowns) - (MAX_UNKNOWNS - 1)
        unknowns = unknowns[:MAX_UNKNOWNS - 1] + [
            _unknown("unknowns", f"{dropped} more not listed (the v0.1 limit is "
                                 f"{MAX_UNKNOWNS})")]
    return {
        "document": ROUTES_DOCUMENT,
        "version": VERSION,
        "repository": repository,
        "pull_request": pull_request,
        "base_commit": base_commit,
        "head_commit": head_commit,
        "agents": agents,
        "changed_dependency_files": files,
        "unknowns": unknowns,
        "safeai_manifest_digest": f"sha256:{manifest_digest}",
    }


def serialize(document):
    """Deterministic bytes: sorted keys, two-space indent, ASCII, trailing newline."""
    return (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode(
        "utf-8")


__all__ = [
    "ROUTES_DOCUMENT",
    "VERSION",
    "AgentRoutesError",
    "agent_routes",
    "build_routes_document",
    "changed_dependency_files",
    "serialize",
]
