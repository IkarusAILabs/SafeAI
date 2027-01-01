"""Capability analyzer — detects dangerous agent capabilities.

Operates in two passes:
  1. **Framework arbitration pass** — aggregates capabilities reported by
     framework parsers, merges duplicates via confidence arbitration.
  2. **Regex fallback pass** — scans raw file content with patterns for
     shell, filesystem, HTTP, database, and code execution capabilities.
     Also detects autonomous agent loop patterns.
"""

import ast
import os
import re

from safeai.analysis.capabilities import (
    PROCESS_CALLS,
    STRIPE_CLIENT_SERVICES,
    STRIPE_MONEY_CALLS,
)
from safeai.analysis.file_mentions import uses_no_file
from safeai.analysis.shell_mentions import starts_no_process
from safeai.analyzers import register_analyzer
from safeai.frameworks.gemini_cli.instructions import (
    is_gemini_instruction_file,
    shell_ignored_lines,
)

CAP_PATTERNS = {
    # An import of ``pexpect`` counts too: in ``import pexpect as px`` it is the
    # only sign of a later ``px.run()``. The package name alone does not.
    # The same goes for the SSH clients ``paramiko``, ``fabric`` and
    # ``asyncssh``, which run commands on other machines. ``fabric`` is also a
    # common word, so ``from app import fabric`` does not count.
    "shell": re.compile(
        r"subprocess|os\.system|popen|" + PROCESS_CALLS
        + r"|\bimport[ \t][^\n#]*\bpexpect\b|\bfrom[ \t]+pexpect\b[\w.]*[ \t]+import\b"
        + r"|^[ \t]*import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*"
        + r"(?:paramiko|fabric|asyncssh)\b"
        + r"|^[ \t]*from[ \t]+(?:paramiko|fabric|asyncssh)\b[\w.]*[ \t]+import\b",
        re.IGNORECASE | re.MULTILINE),
    # Whole names only: not ``urlopen(`` or ``Popen(``. The four longer names open files.
    "filesystem": re.compile(
        r"(?<!\w)(?:(?:fd|f|safe_|smart_)?open\(|os\.remove|os\.write|pathlib)", re.IGNORECASE),
    "external_apis": re.compile(r"requests|httpx|urllib", re.IGNORECASE),
    # The newer clients match imports and typical calls only, not the bare
    # word: a comment or string naming MongoDB, or a name such as
    # ``motor_speed``, is not database access. Anchoring the import forms
    # to the start of a line keeps ``# import duckdb`` and
    # ``"import duckdb"`` out; the call forms need a code position before
    # them for the same reason. ``psycopg`` is version 3; ``psycopg2``
    # stays with the older names, reported once per line either way.
    "databases": re.compile(
        r"sqlite3|psycopg2|mysql|postgres|sqlalchemy"
        r"|^\s*import\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*"
        r"(?:asyncpg|psycopg|pymongo|motor|duckdb)\b"
        r"|^\s*from\s+(?:asyncpg|psycopg|pymongo|motor|duckdb)\b[\w.]*\s+import\b"
        r"|(?:^\s*|=\s*|return\s+|await\s+|\(\s*|,\s*)"
        r"(?:asyncpg|psycopg|duckdb)\."
        r"(?:connect|create_pool|sql|execute|AsyncConnection|Connection)\b"
        r"|(?:^\s*|=\s*|return\s+|await\s+|\(\s*|,\s*)"
        r"(?:pymongo\.MongoClient|motor\.motor_asyncio\.AsyncIOMotorClient)\b",
        re.IGNORECASE | re.MULTILINE),
    # Not inside a longer name: ``noexec(`` and ``literal_eval(`` run no code.
    "code_exec": re.compile(r"(?<!\w)(?:exec|eval)\(", re.IGNORECASE),
    "docker": re.compile(r"import docker|from docker|DockerClient|docker\.run|containers\.run", re.IGNORECASE),
    "kubernetes": re.compile(r"import kubernetes|from kubernetes|kubectl|kube_config|KubeConfig|k8s", re.IGNORECASE),
    "redis": re.compile(r"import redis|from redis|Redis\(|redis\.StrictRedis|redis\.Redis", re.IGNORECASE),
    "s3": re.compile(
        r"\b(?:client|resource)\(\s*['\"]s3['\"]|\bservice_name\s*=\s*['\"]s3['\"]"
        r"|\bS3Client\b|(?:\b|_)s3\.(?:put|get|upload|download)",
        re.IGNORECASE,
    ),
    "slack": re.compile(r"import slack|from slack|SlackClient|slack_sdk|slack\.WebClient|slack\.SocketModeClient", re.IGNORECASE),
    "ms_teams": re.compile(r"(?:\bimport\s+teams\b|\bfrom\s+teams\s+import\b|\bTeamsClient\b|\bteams_sdk\b|\bimport\s+pymsteams\b|\bfrom\s+pymsteams\b|\bpymsteams\.(?:connectorcard|cardsection)\b)", re.IGNORECASE),
    # SharePoint and OneDrive through the Office365 Python client. Anchor the
    # imports so a comment, prompt string or plain mention of the service name
    # does not count. ``GraphClient`` also sends mail and reads calendars, so
    # it counts as OneDrive only when the file uses a drive.
    "sharepoint": re.compile(
        r"^[ \t]*(?:import|from)[ \t]+office365\.sharepoint\b"
        r"|^[ \t]*from[ \t]+office365[ \t]+import[ \t]+sharepoint\b"
        r"|\bClientContext\s*\([^\n]*sharepoint\.com"
        r"|^[ \t]*[^#'\"\s][^#'\"\n]*\bSharePointClient[ \t]*\(",
        re.MULTILINE),
    "onedrive": re.compile(
        r"^[ \t]*(?:import|from)[ \t]+office365\.onedrive\b"
        r"|^[ \t]*from[ \t]+office365[ \t]+import[ \t]+onedrive\b"
        r"|^[ \t]*(?:(?:import|from)[ \t]+office365\.|from[ \t]+office365[ \t]+import[ \t]+)"
        r"graph_client\b"
        r"|^[ \t]*[^#'\"\s][^#'\"\n]*\bOneDriveClient[ \t]*\(",
        re.MULTILINE),
    # Imports and sending calls only: ``resend`` is also a common word, as in
    # ``resend_count`` or ``from app.codes import resend``.
    "email": re.compile(
        r"^\s*import\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*(?:(?:aio)?smtplib|sendgrid|resend)\b"
        r"|\bfrom\s+(?:(?:aio)?smtplib|sendgrid|resend)\b[\w.]*\s+import\b"
        r"|\bsmtplib\.(?:SMTP|LMTP)|\bSendGridAPIClient\b|\bresend\.(?:Emails|Batch)\b"
        # JavaScript packages of the same two services.
        r"|(?:\bfrom|\brequire\()\s*[\"'](?:@sendgrid/mail|resend)[\"']"
        # Gmail API: the call that sends, and the scope that allows only that.
        r"|\.messages\(\)\.send\(|googleapis\.com/auth/gmail\.send\b"),
    # Discord, Telegram, and Twilio (SMS/WhatsApp) imports and client calls only.
    "messaging": re.compile(
        r"^\s*import\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*(?:discord|telegram|telebot|aiogram|twilio)\b"
        r"|^\s*from\s+(?:discord|telegram|telebot|aiogram|twilio)\b[\w.]*\s+import\b"
        r"|\b(?:discord\.(?:Client|Bot)|twilio\.rest\.Client|telegram\.Bot|telebot\.TeleBot)\("
        r"|\bdiscord\.(?:Sync)?Webhook\."
        r"|(?:\bfrom|\brequire\()\s*[\"'](?:discord\.js|node-telegram-bot-api|telegraf|twilio)[\"']"
        r"|api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/"),
    "jira": re.compile(r"import jira|from jira|JIRA\(|jira\.Client|jira\.JIRA", re.IGNORECASE),
    "browser_playwright": re.compile(r"import playwright|from playwright|Playwright", re.IGNORECASE),
    "browser_selenium": re.compile(r"import selenium|from selenium|webdriver|WebDriver", re.IGNORECASE),
    "browser_use": re.compile(r"from browser_use|import browser_use|browser_use\.Agent", re.IGNORECASE),
    "gcp": re.compile(r"import google\.cloud|from google\.cloud|google\.cloud\.\w+|GCP|gcsfs|BigQuery", re.IGNORECASE),
}

# Higher-risk variants detected in addition to the base capability patterns.
SUBPROCESS_SHELL_RE = re.compile(r"subprocess[\s\S]{0,200}?shell\s*=\s*True", re.IGNORECASE)

# subprocess entry points that accept ``shell=``.
SUBPROCESS_SHELL_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}


def _graph_imports_without_drive(content):
    """Lines that import the Graph client in a file that never uses a drive."""
    if re.search(r"\.drives?\b", content):
        return frozenset()
    return frozenset(i for i, line in enumerate(content.splitlines(), 1)
                     if "graph_client" in line)


def _subprocess_shell_calls(content):
    """Return ``(lineno, evidence)`` for subprocess calls passing ``shell=True``.

    The per-line regex cannot see a call whose ``shell=True`` sits on a
    later line than ``subprocess.run(`` — the usual black/ruff wrapping of
    long calls. This AST pass resolves ``import subprocess [as x]`` and
    ``from subprocess import run [as y]`` bindings and reports each call at
    its first line. Only a literal ``True`` counts; ``**kwargs`` or
    computed values stay unresolved. Unparseable sources yield nothing.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return []
    modules, functions = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    modules.add(alias.asname or "subprocess")
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                if alias.name in SUBPROCESS_SHELL_FUNCS:
                    functions.add(alias.asname or alias.name)
    if not modules and not functions:
        return []

    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_subprocess = (
            isinstance(func, ast.Attribute)
            and func.attr in SUBPROCESS_SHELL_FUNCS
            and isinstance(func.value, ast.Name)
            and func.value.id in modules
        ) or (isinstance(func, ast.Name) and func.id in functions)
        if not is_subprocess:
            continue
        if any(
            kw.arg == "shell"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        ):
            segment = ast.get_source_segment(content, node) or ""
            calls.append((node.lineno, " ".join(segment.split())[:200]))
    return sorted(calls)
FILE_WRITE_RE = re.compile(r"\bopen\([^)]*[\"'](?:w|a|x)[bt+]?[\"']", re.IGNORECASE)


def _stripe_payment_calls(content):
    """Return ``(lineno, evidence)`` for Stripe calls that move money.

    Resolves ``import stripe [as x]``, ``from stripe import PaymentIntent``
    and ``from stripe import StripeClient`` bindings, so the word stripe
    in a comment, a string or a name such as ``striped_rows`` never
    counts. A client made inline, ``StripeClient(key).refunds.create()``,
    and the ``client.v1.payment_intents`` form count too. Unparseable
    sources yield nothing.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return []
    modules, resources, client_classes, clients = set(), {}, set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "stripe":
                    modules.add(alias.asname or "stripe")
        elif isinstance(node, ast.ImportFrom) and node.module == "stripe":
            for alias in node.names:
                if alias.name in STRIPE_MONEY_CALLS:
                    resources[alias.asname or alias.name] = alias.name
                elif alias.name == "StripeClient":
                    client_classes.add(alias.asname or alias.name)
    if not modules and not resources and not client_classes:
        return []
    # Names bound to a client: ``client = StripeClient(key)``,
    # ``client = stripe.StripeClient(key)`` or ``self.client = ...``.
    for node in ast.walk(tree):
        if (not isinstance(node, (ast.Assign, ast.AnnAssign))
                or not isinstance(node.value, ast.Call)):
            continue
        func = node.value.func
        is_client = (isinstance(func, ast.Name) and func.id in client_classes) or (
            isinstance(func, ast.Attribute) and func.attr == "StripeClient"
            and isinstance(func.value, ast.Name) and func.value.id in modules)
        if is_client:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    clients.add(target.id)
                elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                    clients.add(f"{target.value.id}.{target.attr}")

    def chain(node):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
            return list(reversed(parts))
        if isinstance(node, ast.Call):  # StripeClient(key).refunds.create()
            func = node.func
            if (isinstance(func, ast.Name) and func.id in client_classes) or (
                isinstance(func, ast.Attribute) and func.attr == "StripeClient"
                and isinstance(func.value, ast.Name) and func.value.id in modules):
                return ["<client>"] + list(reversed(parts))
        return None

    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        parts = chain(node.func)
        if not parts or len(parts) < 2:
            continue
        method, hit = parts[-1].removesuffix("_async"), False
        if parts[0] in modules and len(parts) == 3:
            hit = method in STRIPE_MONEY_CALLS.get(parts[1], ())
        elif parts[0] in resources and len(parts) == 2:
            hit = method in STRIPE_MONEY_CALLS[resources[parts[0]]]
        elif parts[0] in clients or ".".join(parts[:2]) in clients or parts[0] == "<client>":
            service = parts[-2]
            hit = method in STRIPE_CLIENT_SERVICES.get(service, ())
        if hit:
            segment = ast.get_source_segment(content, node) or ""
            calls.append((node.lineno, " ".join(segment.split())[:200]))
    return sorted(calls)

RULE_BY_CAP = {
    "shell": "CAP_shell",
    "filesystem": "CAP_filesystem",
    "external_apis": "CAP_http",
    "databases": "CAP_db",
    "code_exec": "CAP_code_exec",
    "docker": "CAP_docker",
    "kubernetes": "CAP_kubernetes",
    "redis": "CAP_redis",
    "s3": "CAP_s3",
    "slack": "CAP_slack",
    "ms_teams": "CAP_ms_teams",
    "sharepoint": "CAP_sharepoint",
    "onedrive": "CAP_onedrive",
    "email": "CAP_email",
    "messaging": "CAP_messaging",
    "jira": "CAP_jira",
    "browser": "CAP_browser",
    "browser_playwright": "CAP_browser_playwright",
    "browser_selenium": "CAP_browser_selenium",
    "browser_use": "CAP_browser_use",
    "gcp": "CAP_gcp",
    "package_manager": "CAP_package_manager",
    "payments": "CAP_payments",
}

#: How an agent is built, not what it may touch. These are listed in the tool
#: surface and the agent record, and get no finding of their own.
DESCRIPTIVE_CAPABILITIES = frozenset({
    "cloud_model", "delegation", "external_model_api", "human_approval", "mcp",
    "mcp_integration", "memory", "multi_agent", "multi_agent_or_delegation", "planner",
    "planner_chain", "planner_kernel", "rag",
})
#: A capability with neither a rule nor an entry above: shown as what it is.
OTHER_RULE = "CAP_other"


def capability_rule(name):
    """The rule for a capability a framework parser found, or ``None`` for no finding."""
    name = str(name).lower()
    if name in DESCRIPTIVE_CAPABILITIES:
        return None
    return RULE_BY_CAP.get(name) or RULE_BY_CAP.get(name.split("_", 1)[0], OTHER_RULE)


CATEGORY_BY_CAP = {
    "shell": "Shell",
    "filesystem": "Filesystem",
    "external_apis": "External APIs",
    "databases": "Databases",
    "code_exec": "Capability",
    "docker": "Container",
    "kubernetes": "Container",
    "redis": "Databases",
    "s3": "Cloud",
    "slack": "Collaboration",
    "ms_teams": "Collaboration",
    "sharepoint": "Collaboration",
    "onedrive": "Collaboration",
    "email": "Email",
    "messaging": "Messaging",
    "jira": "Collaboration",
    "browser_playwright": "Browser",
    "browser_selenium": "Browser",
    "browser_use": "Browser",
    "gcp": "Cloud",
    "package_manager": "Package Manager",
    "payments": "Payments",
}


def _finding(rule_id, rule, message, path, line, capability, framework="generic", evidence=None, confidence=0.6, score_contribution=8):
    return {
        "rule_id": rule_id,
        "evidence_type": "static-pattern",  # #94 - regex fallback pass over raw file content
        "severity": rule.get("severity", "medium"),
        "message": message,
        "file": path,
        "line": line,
        "owasp_llm": rule.get("owasp_llm", "LLM06"),
        "evidence": evidence or message,
        "reason": f"Capability inference indicates {capability} behavior.",
        "risk_category": "Capability",
        "affected_framework": framework,
        "affected_capability": capability,
        "score_contribution": score_contribution,
        "remediation": "Constrain tool permissions and apply least privilege for this capability.",
        "confidence": confidence,
    }


def _iter_evidence(value):
    if isinstance(value, list):
        for item in value:
            if item is not None:
                yield str(item)
        return
    if value is not None:
        yield str(value)


@register_analyzer
class CapabilityAnalyzer:
    name = "capability"

    def run(self, file_cache, rules, agent_models=None):
        findings = []
        rule_map = {r.get("id"): r for r in (rules or [])}
        seen = set()

        arbitration = {}
        for model in agent_models or []:
            path = model.get("file")
            framework = model.get("framework") or "generic"
            data = model.get("data", {})
            capabilities = data.get("capabilities") or []
            for cap in capabilities:
                cap_name = cap.get("name", "capability")
                cap_category = cap.get("category", "Capability")
                key = (path, str(cap_name).lower(), str(cap_category).lower())
                entry = arbitration.setdefault(key, {
                    "path": path,
                    "cap_name": cap_name,
                    "cap_category": cap_category,
                    "frameworks": set(),
                    "evidence": set(),
                    "confidence": 0.0,
                    "risk_weight": 1.0,
                    "sources": set(),
                    "resolved_definitions": set(),
                })
                entry["frameworks"].add(framework)
                if cap.get("source_framework"):
                    for fw in _iter_evidence(cap.get("source_framework")):
                        entry["frameworks"].add(fw)
                for ev in _iter_evidence(cap.get("evidence") or cap_name):
                    entry["evidence"].add(ev)
                for rv in _iter_evidence(cap.get("resolved_definition") or cap.get("resolved_definitions")):
                    entry["resolved_definitions"].add(rv)
                for src in _iter_evidence(cap.get("source") or cap.get("sources")):
                    entry["sources"].add(src)
                entry["confidence"] = max(entry["confidence"], float(cap.get("confidence", 0.7)))
                entry["risk_weight"] = max(entry["risk_weight"], float(cap.get("risk_weight", 1.0)))

        for entry in arbitration.values():
            path = entry["path"]
            cap_name = entry["cap_name"]
            cap_category = entry["cap_category"]
            rule_id = capability_rule(cap_name)
            if rule_id is None:
                continue
            rule = rule_map.get(rule_id, {})
            key = (path, cap_name, cap_category)
            if key in seen:
                continue
            seen.add(key)

            frameworks = sorted(entry["frameworks"])
            # An unsandboxed executor must not be hidden behind a sandboxed one.
            evidence_all = sorted(
                entry["evidence"], key=lambda e: ("(local, unsandboxed)" not in str(e), e)
            ) or [cap_name]
            sources = sorted(entry["sources"])
            resolved_values = sorted(entry["resolved_definitions"])

            findings.append({
                "rule_id": rule_id,
                "evidence_type": "static-pattern",  # #94 - regex fallback pass over raw file content
                "severity": rule.get("severity", "medium"),
                "message": f"Capability discovered: {cap_name}",
                "file": path,
                "line": 1,
                "owasp_llm": rule.get("owasp_llm", "LLM06"),
                "evidence": evidence_all[0],
                "reason": "Capability derived from confidence-arbitrated framework semantic discovery.",
                "risk_category": "Capability",
                "affected_framework": ", ".join(frameworks) if frameworks else "generic",
                "affected_capability": cap_category,
                "score_contribution": int(8 * entry["risk_weight"]),
                "remediation": "Review this capability and restrict access paths where possible.",
                "confidence": entry["confidence"],
                "source": ", ".join(sources) if sources else "ast",
                "resolved_definition": ", ".join(resolved_values) if resolved_values else None,
                "evidence_all": evidence_all,
                "provenance_frameworks": frameworks,
            })

        for path, content in file_cache.items():
            # AGENTS.md is free-text coding-agent guidance handled by AgentsMdParser;
            # skip raw code-fallback regexes so build docs or anti-pattern notes
            # mentioning subprocess/command/exec( do not fire CAP_shell.
            if os.path.basename(path).lower() == "agents.md":
                continue
            try:
                lines = content.splitlines()
                # Gemini instructions can quote Python process calls as examples
                # or name them in a prohibition. Keep the other fallback rules.
                ignored_shell_lines = shell_ignored_lines(lines) if is_gemini_instruction_file(path) else set()
                mentions = {}
                if path.endswith(".py"):
                    for cap, find_mentions in (("shell", starts_no_process),
                                               ("filesystem", uses_no_file)):
                        if CAP_PATTERNS[cap].search(content):
                            mentions[cap] = find_mentions(content, CAP_PATTERNS[cap])
                    mentions["onedrive"] = _graph_imports_without_drive(content)
                for i, line in enumerate(lines, 1):
                    # Escalated variant: subprocess invoked with shell=True.
                    if i not in ignored_shell_lines and SUBPROCESS_SHELL_RE.search(line):
                        key = (path, "subprocess_shell", i)
                        if key not in seen:
                            seen.add(key)
                            rule = rule_map.get("CAP_subprocess_shell", {})
                            findings.append(_finding(
                                "CAP_subprocess_shell",
                                rule,
                                "subprocess invoked with shell=True",
                                path,
                                i,
                                "Shell",
                                evidence=line.strip(),
                                confidence=0.7,
                                score_contribution=15,
                            ))

                    # Escalated variant: file opened for writing/appending.
                    if FILE_WRITE_RE.search(line):
                        key = (path, "file_write", i)
                        if key not in seen:
                            seen.add(key)
                            rule = rule_map.get("CAP_file_write", {})
                            findings.append(_finding(
                                "CAP_file_write",
                                rule,
                                "File opened in write mode",
                                path,
                                i,
                                "Filesystem",
                                evidence=line.strip(),
                                confidence=0.55,
                                score_contribution=7,
                            ))

                    for cap, pattern in CAP_PATTERNS.items():
                        if cap == "shell" and i in ignored_shell_lines:
                            continue
                        if not pattern.search(line) or i in mentions.get(cap, ()):
                            continue
                        key = (path, cap, i)
                        if key in seen:
                            continue
                        seen.add(key)
                        rule_id = RULE_BY_CAP[cap]
                        rule = rule_map.get(rule_id, {})
                        findings.append(_finding(
                            rule_id,
                            rule,
                            f"Capability detected by fallback pattern: {cap}",
                            path,
                            i,
                            CATEGORY_BY_CAP.get(cap, "Capability"),
                            evidence=line.strip(),
                            confidence=0.45,
                            score_contribution=6,
                        ))

                    low = line.lower()
                    if ("while true" in low or "for _ in range(" in low) and "agent" in content.lower():
                        key = (path, "autonomy", i)
                        if key in seen:
                            continue
                        seen.add(key)
                        rule = rule_map.get("CAP_AUTONOMY", {})
                        findings.append({
                            "rule_id": "CAP_AUTONOMY",
                            "evidence_type": "static-pattern",  # #94 - regex fallback pass over raw file content
                            "severity": rule.get("severity", "high"),
                            "message": "Potential autonomous agent loop detected",
                            "file": path,
                            "line": i,
                            "owasp_llm": rule.get("owasp_llm", "LLM06"),
                            "evidence": line.strip(),
                            "reason": "Long-running autonomous loops can increase unchecked action risk.",
                            "risk_category": "Autonomy",
                            "affected_framework": "generic",
                            "affected_capability": "Planner",
                            "score_contribution": 12,
                            "remediation": "Introduce iteration limits and human approval checkpoints.",
                        })

                # An S3 call with the service name on a later line than the
                # call itself. Matches on one line are already in ``seen``.
                for match in CAP_PATTERNS["s3"].finditer(content):
                    if "\n" not in match.group():
                        continue
                    lineno = content.count("\n", 0, match.start()) + 1
                    key = (path, "s3", lineno)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(_finding(
                        "CAP_s3",
                        rule_map.get("CAP_s3", {}),
                        "Capability detected by fallback pattern: s3",
                        path,
                        lineno,
                        CATEGORY_BY_CAP.get("s3", "Capability"),
                        evidence=" ".join(match.group().split()),
                        confidence=0.45,
                        score_contribution=6,
                    ))

                # Multi-line subprocess calls the per-line regex missed.
                # Single-line hits are already in ``seen`` (same key), so
                # their line, evidence, and fingerprint are unchanged.
                if path.endswith(".py"):
                    for lineno, evidence in _subprocess_shell_calls(content):
                        key = (path, "subprocess_shell", lineno)
                        if key in seen:
                            continue
                        seen.add(key)
                        rule = rule_map.get("CAP_subprocess_shell", {})
                        findings.append(_finding(
                            "CAP_subprocess_shell",
                            rule,
                            "subprocess invoked with shell=True",
                            path,
                            lineno,
                            "Shell",
                            evidence=evidence,
                            confidence=0.7,
                            score_contribution=15,
                        ))
                    # Stripe calls that move money. Reads and the import
                    # alone are not reported.
                    for lineno, evidence in _stripe_payment_calls(content):
                        key = (path, "payments", lineno)
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(_finding(
                            "CAP_payments",
                            rule_map.get("CAP_payments", {}),
                            "Stripe call that moves money",
                            path,
                            lineno,
                            "Payments",
                            evidence=evidence,
                            confidence=0.85,
                            score_contribution=12,
                        ))
            except Exception:
                continue

        return findings
