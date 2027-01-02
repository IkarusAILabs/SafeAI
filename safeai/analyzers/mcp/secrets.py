"""Hardcoded credentials in a parsed MCP configuration.

``MCP_HARDCODED_SECRET`` used to run a ``key: "value"`` regex over
``json.dumps`` of the configuration. In serialised JSON a closing quote
always sits between a key and its ``:``, so the pattern could not match a
key/value pair, and the rule never fired on a real configuration (#391).

This module walks the parsed configuration instead. A secret is a literal
value held by:

* a key whose name ends in a credential word (``GITHUB_TOKEN``,
  ``OPENAI_API_KEY``, ``client_secret``, ``password`` ...), at any depth,
  for example ``mcpServers.<name>.env``;
* an ``Authorization`` / ``X-Api-Key`` style header;
* a command-line argument, ``--api-key=VALUE``, ``--token VALUE`` or
  ``TOKEN=VALUE`` (``docker run -e``);
* the user-info or a credential query parameter of a URL.

A value is not a secret when it is a reference the client resolves at run
time (``${VAR}``, ``${input:id}``, ``${env:VAR}``, ``$VAR``, ``%VAR%``,
``env:VAR``), a placeholder (``<token>``, ``your-api-key``, ``changeme``,
``xxxx``, ``***``) or too short to be a credential (under 8 characters).

:func:`find_hardcoded_secrets` returns key paths, never values: callers
must not put the value into evidence, messages or fingerprints.
:func:`mask_hardcoded_secrets` returns a copy safe to put in a report: the
MCP assets in the JSON report used to carry server ``env``, header and
argument values verbatim (#391).
"""

import re
from urllib.parse import parse_qsl, urlsplit

# The key's last word must be a credential word: ``max_tokens``,
# ``token_url`` and ``secret_name`` are not credentials.
_SECRET_KEY = re.compile(
    r"(?:^|_)(?:"
    r"api_?key|apikey|token|access_?token|refresh_?token|auth_?token|bearer"
    r"|secret|client_?secret|secret_?key|private_?key|signing_?key|encryption_?key"
    r"|access_?key|master_?key|password|passwd|pwd|credentials?"
    r")$"
)
_AUTH_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "api-key",
                 "x-auth-token", "x-access-token"}
_AUTH_SCHEMES = re.compile(r"^(?:bearer|basic|token|apikey)\s+", re.IGNORECASE)

_REFERENCE = re.compile(
    r"\$\{[^}]*\}"          # ${VAR}, ${input:id}, ${env:VAR}
    r"|^\$[A-Za-z_]\w*$"    # $VAR
    r"|^%[A-Za-z_]\w*%$"    # %VAR%
    r"|^env:"               # env:VAR
    r"|\{\{.*\}\}"          # {{ template }}
)
_PLACEHOLDER = re.compile(
    r"^<[^>]*>$"
    r"|^(?:your|my|insert|replace|enter|put|add|paste|set)[-_ ]"
    r"|(?:^|[-_ ])(?:your|here)(?:[-_ ]|$)"
    r"|x{4,}|\*{3,}|\.{3,}"
    r"|^(?:changeme|change_me|placeholder|redacted|example|dummy|todo|tbd|none|null"
    r"|secret|token|password|api_?key|test|sample)$",
    re.IGNORECASE,
)
_FILE_PATH = re.compile(r"^(?:/|\./|\.\./|~[/\\]|[A-Za-z]:[/\\])|\.(?:json|pem|key|crt|p12|pfx|ya?ml|env)$",
                        re.IGNORECASE)
_MIN_LENGTH = 8
# Letters and separators only, no digit: a phrase, not key material. Real
# credentials carry digits or random characters; a letters-only password
# is a blind spot, documented in RULES_REFERENCE.md.
_WORDS_ONLY = re.compile(r"^[A-Za-z]+(?:[-_ .][A-Za-z]+)*$")


def _norm_key(key):
    return re.sub(r"[^a-z0-9]+", "_", str(key).lower()).strip("_")


def is_secret_key(key):
    return bool(_SECRET_KEY.search(_norm_key(key)))


def is_literal_secret(value):
    """A literal credential value rather than a reference or placeholder."""
    if not isinstance(value, str):
        return False
    value = value.strip()
    if len(value) < _MIN_LENGTH or _REFERENCE.search(value) or _PLACEHOLDER.search(value):
        return False
    if _FILE_PATH.search(value):
        return False  # a path to a credential file is not the credential
    if _WORDS_ONLY.match(value):
        return False  # "fake-for-tests", "not-a-real-key": words, no key material
    return len(set(value)) > 2  # "aaaaaaaa", "--------"


def _url_secret(value):
    """Whether a URL string embeds a credential (user-info or query)."""
    if not isinstance(value, str) or "://" not in value:
        return False
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return False
    if parts.password and is_literal_secret(parts.password):
        return True
    return any(is_secret_key(k) and is_literal_secret(v)
               for k, v in parse_qsl(parts.query, keep_blank_values=False))


MASK = "***MASKED***"
_ENV_KEYS = {"env", "environment"}
_ARGS_KEYS = {"args", "arguments", "argv"}


def _mask_url(value):
    """The URL with its user-info password and credential query values masked."""
    parts = urlsplit(value.strip())
    netloc = parts.netloc
    if parts.password:
        netloc = f"{parts.username or ''}:{MASK}@{parts.hostname or ''}"
        try:
            port = parts.port
        except ValueError:
            port = None
        if port:
            netloc += f":{port}"
    query = "&".join(f"{k}={MASK if is_secret_key(k) else v}"
                     for k, v in parse_qsl(parts.query, keep_blank_values=True))
    return parts._replace(netloc=netloc, query=query).geturl()


def _visit_args(args, path, found):
    out = list(args)
    for i, arg in enumerate(args):
        if not isinstance(arg, str):
            out[i] = _visit(arg, f"{path}[{i}]", found)
            continue
        match = re.match(r"^--?([A-Za-z][\w.-]*)=(.*)$", arg) or re.match(r"^([A-Za-z_]\w*)=(.*)$", arg)
        if match and is_secret_key(match.group(1)) and is_literal_secret(match.group(2)):
            found.append(f"{path}[{i}]")
            out[i] = arg[: match.start(2)] + MASK
            continue
        bare = re.match(r"^--?([A-Za-z][\w.-]*)$", arg)
        nxt = args[i + 1] if i + 1 < len(args) else None
        if (bare and is_secret_key(bare.group(1)) and isinstance(nxt, str)
                and not nxt.startswith("-") and is_literal_secret(nxt)):
            found.append(f"{path}[{i + 1}]")
            out[i + 1] = MASK
            continue
        if out[i] == arg and _url_secret(arg):
            found.append(f"{path}[{i}]")
            out[i] = _mask_url(arg)
    return out


def _visit_string(key, value, path, found):
    lower = str(key).lower()
    if lower in _AUTH_HEADERS:
        if is_literal_secret(_AUTH_SCHEMES.sub("", value.strip())):
            found.append(path)
            scheme = _AUTH_SCHEMES.match(value.strip())
            return (scheme.group(0) if scheme else "") + MASK
        return value
    if is_secret_key(key) and is_literal_secret(value):
        found.append(path)
        return MASK
    if _url_secret(value):
        found.append(path)
        return _mask_url(value)
    return value


def _visit(data, path, found, in_env=False):
    if isinstance(data, dict):
        out = {}
        for key, value in data.items():
            sub = f"{path}.{key}" if path else str(key)
            lower = str(key).lower()
            if isinstance(value, str):
                masked = _visit_string(key, value, sub, found)
                # Any other literal environment value is masked in the copy
                # too (it is not reported): a name such as GH_PAT is not a
                # credential word, and a report never needs the value.
                if in_env and masked == value and value and not _REFERENCE.search(value):
                    masked = MASK
                out[key] = masked
            elif isinstance(value, list) and lower in _ARGS_KEYS:
                out[key] = _visit_args(value, sub, found)
            else:
                out[key] = _visit(value, sub, found, in_env=lower in _ENV_KEYS)
        return out
    if isinstance(data, list):
        out = []
        for i, item in enumerate(data):
            sub = f"{path}[{i}]"
            if isinstance(item, str) and _url_secret(item):
                found.append(sub)
                out.append(_mask_url(item))
            else:
                out.append(_visit(item, sub, found) if not isinstance(item, str) else item)
        return out
    return data


def find_hardcoded_secrets(data):
    """Sorted key paths in ``data`` that hold a literal credential."""
    found = []
    _visit(data, "", found)
    return sorted(set(found))


def mask_hardcoded_secrets(data):
    """A copy of ``data`` safe to put in a report.

    Every value :func:`find_hardcoded_secrets` reports is replaced by
    ``***MASKED***`` (URLs keep scheme and host, headers their scheme), and
    so is every other literal value under an ``env`` mapping. References
    such as ``${VAR}`` are kept: they name the variable, not its value.
    """
    return _visit(data, "", [])
