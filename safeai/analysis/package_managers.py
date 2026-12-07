"""Package-manager authority vocabulary (v2.9, ROADMAP E1).

Answers one question about a granted command or file scope: *can the agent
change the project's dependencies through it?* It never answers whether a
chosen package is safe — that is the Software Ecosystem Evidence Plane
(OpenPulse), not agent authority.

Two routes change dependencies:

* running a package manager — installing, adding, upgrading or removing a
  dependency (access mode ``write``), or publishing a package (``execute``);
* writing a dependency manifest or lockfile directly (``write``).

Each route is reported as a *target*: ``"<manager>:install"``,
``"<manager>:publish"`` or ``"manifest:<file>"``. Targets feed the per-tool
``dependency`` authority dimension.

Everything here is string analysis over a command or path *pattern* as
written in configuration. Nothing is executed. A pattern that does not
name a package manager or a manifest yields no target: a broad grant such
as ``Bash`` or ``Write(*)`` already carries shell or filesystem authority,
and reading dependency authority into it would be a guess.
"""

import fnmatch
import re

from safeai.analysis.capabilities import make_capability

#: Subcommands per manager, by route. ``None`` as a manager-level wildcard
#: (``npm:*``) grants every listed route.
_ROUTES = {
    "npm": {
        "install": {"install", "i", "add", "ci", "update", "up", "upgrade",
                    "uninstall", "remove", "rm", "un", "unlink"},
        "publish": {"publish"},
    },
    "pnpm": {
        "install": {"install", "i", "add", "update", "up", "upgrade", "remove", "rm", "un"},
        "publish": {"publish"},
    },
    "yarn": {
        "install": {"install", "add", "upgrade", "up", "remove"},
        "publish": {"publish"},
    },
    "pip": {"install": {"install", "uninstall"}},
    "uv": {
        "install": {"add", "remove", "sync", "lock"},
        "publish": {"publish"},
    },
    "poetry": {
        "install": {"add", "remove", "install", "update", "lock"},
        "publish": {"publish"},
    },
    "cargo": {
        "install": {"add", "remove", "install", "update"},
        "publish": {"publish"},
    },
    "go": {"install": {"get", "install"}},
    "twine": {"publish": {"upload"}},
}

#: Executable spellings that resolve to a manager in ``_ROUTES``.
_ALIASES = {"pip3": "pip", "uvx": None}

#: Interpreter prefixes that run a manager as a module: ``python -m pip``.
_MODULE_RUNNERS = {"python", "python3", "py"}

#: Access mode per route.
ROUTE_ACCESS_MODES = {"install": "write", "publish": "execute"}

#: Dependency manifests and lockfiles, matched on the final path segment.
DEPENDENCY_MANIFESTS = (
    "package.json", "package-lock.json", "npm-shrinkwrap.json",
    "pnpm-lock.yaml", "yarn.lock",
    "requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock",
    "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg",
    "go.mod", "go.sum",
    "Cargo.toml", "Cargo.lock",
)

#: ``requirements-dev.txt`` and similar are manifests too.
_REQUIREMENTS_RE = re.compile(r"^requirements[\w.-]*\.txt$")

#: Registry publishing and installation credentials, by name. Only the name
#: is ever read; a value never enters a report.
REGISTRY_CREDENTIAL_NAMES = frozenset({
    "NPM_TOKEN", "NODE_AUTH_TOKEN", "NPM_AUTH_TOKEN",
    "PYPI_TOKEN", "PYPI_API_TOKEN", "TWINE_PASSWORD", "TWINE_USERNAME",
    "UV_PUBLISH_TOKEN", "UV_PUBLISH_PASSWORD", "POETRY_PYPI_TOKEN_PYPI",
    "CARGO_REGISTRY_TOKEN",
})

_WILDCARD_SUFFIX_RE = re.compile(r"(?::\*|\s+\*)$")


def _tokens(command):
    text = _WILDCARD_SUFFIX_RE.sub("", str(command or "").strip().strip("\"'"))
    wildcard = text != str(command or "").strip().strip("\"'")
    return text.split(), wildcard


def _manager(tokens):
    """Return ``(manager, rest)`` for a command, or ``(None, [])``."""
    if not tokens:
        return None, []
    head = tokens[0].lower()
    if head in _MODULE_RUNNERS and len(tokens) >= 3 and tokens[1] == "-m":
        head, tokens = tokens[2].lower(), tokens[2:]
    elif head == "uv" and len(tokens) >= 2 and tokens[1].lower() == "pip":
        head, tokens = "pip", tokens[1:]
    head = _ALIASES.get(head, head)
    if head not in _ROUTES:
        return None, []
    return head, tokens[1:]


def command_targets(command):
    """Dependency targets a granted command pattern confers.

    ``"npm install:*"`` → ``["npm:install"]``; ``"npm publish"`` →
    ``["npm:publish"]``; ``"npm:*"`` → every route npm has; ``"npm run
    build"`` → ``[]``. Returns a sorted list.
    """
    tokens, wildcard = _tokens(command)
    manager, rest = _manager(tokens)
    if manager is None:
        return []
    routes = _ROUTES[manager]
    if not rest:
        # `npm:*` / `npm *` grants every subcommand; a bare `npm` grants none.
        return sorted(f"{manager}:{route}" for route in routes) if wildcard else []
    subcommand = rest[0].lower()
    return sorted(
        f"{manager}:{route}" for route, verbs in routes.items() if subcommand in verbs
    )


def access_mode_for(targets):
    """Highest access mode among package-manager targets (``None`` when empty)."""
    modes = {ROUTE_ACCESS_MODES[t.split(":", 1)[1]] for t in targets
             if t.split(":", 1)[1] in ROUTE_ACCESS_MODES}
    if "execute" in modes:
        return "execute"
    if "write" in modes:
        return "write"
    return None


def manifest_targets(path_pattern):
    """Manifest targets a granted file-write pattern names.

    The final path segment must name a manifest, literally or with a
    wildcard that does not lead the segment: ``package.json``,
    ``./services/api/go.mod``, ``**/Cargo.toml`` and ``requirements*.txt``
    count; ``*``, ``**`` and ``*.json`` do not, because they name no
    manifest in particular.
    """
    text = str(path_pattern or "").strip().strip("\"'").replace("\\", "/").rstrip("/")
    segment = text.rsplit("/", 1)[-1]
    if not segment or segment[0] in "*?[":
        return []
    if segment in DEPENDENCY_MANIFESTS or _REQUIREMENTS_RE.match(segment):
        return [f"manifest:{segment}"]
    if any(ch in segment for ch in "*?["):
        matched = [m for m in DEPENDENCY_MANIFESTS if fnmatch.fnmatchcase(m, segment)]
        if matched or fnmatch.fnmatchcase("requirements.txt", segment):
            return [f"manifest:{segment}"]
    return []


def is_dependency_manifest(path):
    """True when a concrete file path's final segment names a manifest or lockfile.

    Unlike :func:`manifest_targets`, ``path`` is a file, not a grant
    pattern, so wildcards are never read as matching.
    """
    segment = str(path or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return segment in DEPENDENCY_MANIFESTS or bool(_REQUIREMENTS_RE.match(segment))


def registry_credentials(names):
    """The registry credential names among ``names``, sorted."""
    return sorted({str(n) for n in names or [] if str(n) in REGISTRY_CREDENTIAL_NAMES})


def call_targets(args):
    """Targets of a subprocess-style call from its literal arguments.

    ``args`` is the semantic layer's literal view of the call's positional
    arguments: a command string (``"pip install requests"``) or a list of
    tokens (``["npm", "install", ("ref", "pkg")]``). Only the leading
    literal tokens are read; a command held in a variable (``("ref",
    "cmd")``) yields nothing, because its route is decided at run time.
    """
    if not args:
        return []
    command = args[0]
    if isinstance(command, str):
        return command_targets(command)
    if isinstance(command, (list, tuple)):
        tokens = []
        for token in command:
            if not isinstance(token, str):
                break
            tokens.append(token)
        return command_targets(" ".join(tokens)) if tokens else []
    return []


_NAME_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
#: Verbs per route for tool *names* (descriptions are never read).
_NAME_VERBS = {
    "install": {"install", "add", "uninstall", "remove", "upgrade", "update"},
    "publish": {"publish"},
}
#: Nouns that make a verb about dependencies rather than something else.
_NAME_OBJECTS = {"package", "packages", "dependency", "dependencies", "deps",
                 "library", "libraries", "crate", "crates", "module", "modules"}


def tool_name_targets(name):
    """Targets suggested by an MCP tool's *name* alone (inferred evidence).

    ``npm_install`` → ``["npm:install"]``; ``publish_package`` →
    ``["package:publish"]``; ``install_app`` or ``update_issue`` → ``[]``.
    A verb counts only next to a package manager or a dependency noun, so
    ordinary install/update tools are not read as dependency authority.
    Callers must record the result as inferred: a name is not a command.
    """
    tokens = {t.lower() for t in _NAME_SPLIT_RE.split(str(name or "")) if t}
    managers = {_ALIASES.get(t, t) for t in tokens} & set(_ROUTES)
    targets = set()
    for route, verbs in _NAME_VERBS.items():
        if not tokens & verbs:
            continue
        for manager in managers:
            if route in _ROUTES[manager]:
                targets.add(f"{manager}:{route}")
        if not managers and tokens & _NAME_OBJECTS:
            targets.add(f"package:{route}")
    return sorted(targets)


def call_capability(call, framework, resolved_definition=None, tool_identity=None):
    """A ``package_manager`` capability for a subprocess-style call, or ``None``.

    Used by the AST framework parsers next to their shell capability. The
    evidence is a literal command in source, so the access mode is
    explicit rather than inferred.
    """
    targets = call_targets(call.get("args"))
    if not targets:
        return None
    return make_capability(
        "package_manager", "Package Manager", framework, call.get("name"),
        confidence=0.85, risk_weight=1.4, source="ast",
        resolved_definition=resolved_definition,
        access_mode=access_mode_for(targets),
        line=call.get("line"),
        targets=targets,
        tool_identity=tool_identity,
    )
