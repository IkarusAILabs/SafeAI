"""Data leakage analyzer — detects hardcoded secrets in source files.

Scans all files (Python, JSON, YAML) for patterns matching API keys,
tokens, passwords, environment variable references, private keys,
JWT tokens, AWS access keys, connection strings, and encoded secrets
that could indicate credentials are embedded in source code.

Evidence included in findings is masked so that reports never contain
full secret values.
"""

import re

from safeai.analyzers import register_analyzer
from safeai.kya.util import mask_value

# Real keys mix upper case, lower case and digits. Ordinary hyphenated
# names and placeholders do not, so they are not reported as keys.
_MIXED = r"(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[0-9])"

PATTERNS = {
    "API_KEY": re.compile(r"(api[_-]?key)\s*=\s*[\"']?[A-Za-z0-9_-]{16,}" , re.IGNORECASE),
    "TOKEN": re.compile(r"(token)\s*=\s*[\"']?[A-Za-z0-9._-]{16,}", re.IGNORECASE),
    "PASSWORD": re.compile(r"(password|passwd)\s*=\s*[\"']?.+", re.IGNORECASE),
    "ENV_SECRET": re.compile(r"os\.environ\[.*\]", re.IGNORECASE),
    # v1.8 deepened patterns
    "RSA_PRIVATE_KEY": re.compile(
        r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH)?\s*PRIVATE\s*KEY-----",
        re.IGNORECASE,
    ),
    "JWT_TOKEN": re.compile(
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}",
    ),
    "AWS_ACCESS_KEY": re.compile(
        r"(?:AKIA|ASIA)[A-Z0-9]{16}",
    ),
    "CONNECTION_STRING": re.compile(
        r"(?:mongodb|postgres|postgresql|mysql|redis|mssql|amqp|smtp|ftp)"
        r"://[^\s\"']+",
        re.IGNORECASE,
    ),
    "BASE64_SECRET": re.compile(
        r"""(?:secret|key|token|password)\s*[:=]\s*["']?[A-Za-z0-9+/]{40,}={0,2}["']?""",
        re.IGNORECASE,
    ),
    "HEX_SECRET": re.compile(
        r"""(?:secret|key|token|password)\s*[:=]\s*["']?[0-9a-fA-F]{32,}["']?""",
        re.IGNORECASE,
    ),
    # Well-known key formats, found whatever the variable is called.
    # Formats per provider docs: Anthropic/OpenAI sk- keys, GitHub
    # ghp_/github_pat_ tokens, GitLab glpat-, Google AIza, Hugging
    # Face hf_, Slack xox*/xapp-, Stripe sk_live_/rk_live_.
    "ANTHROPIC_API_KEY": re.compile(
        r"(?<![A-Za-z0-9])sk-ant-" + _MIXED + r"[A-Za-z0-9_-]{20,}"
    ),
    "OPENAI_API_KEY": re.compile(
        r"(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-)?" + _MIXED + r"[A-Za-z0-9_-]{20,}"
    ),
    "GITHUB_TOKEN": re.compile(
        r"(?:gh[opusr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"
    ),
    "GITLAB_TOKEN": re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    "GOOGLE_API_KEY": re.compile(r"AIza[A-Za-z0-9_-]{35}"),
    "HUGGINGFACE_TOKEN": re.compile(r"hf_[A-Za-z0-9]{34,}"),
    "SLACK_TOKEN": re.compile(
        # Numeric ids, then a random part that has a digit in it. User tokens
        # (xoxp-) end in lower-case hex, so upper case can't be required.
        r"(?<![A-Za-z0-9])(?:xox[baprs]-(?:[0-9]+-)+|xapp-[0-9]+-[A-Z0-9]+-[0-9]+-)"
        r"(?=[A-Za-z]*[0-9])[A-Za-z0-9]{10,}"
    ),
    "STRIPE_SECRET_KEY": re.compile(
        r"(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    ),
}

_KNOWN_KEY_NAMES = (
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN",
    "GITLAB_TOKEN", "GOOGLE_API_KEY", "HUGGINGFACE_TOKEN",
    "SLACK_TOKEN", "STRIPE_SECRET_KEY",
)

_KNOWN_KEY_RE = re.compile(
    "|".join(PATTERNS[name].pattern for name in _KNOWN_KEY_NAMES)
)

# Matches ``key = value`` style assignments for credential-like names so the
# value portion can be masked in report evidence.
_SECRET_VALUE_RE = re.compile(
    r"((?:api[_-]?key|token|password|passwd|secret)[\"']?\s*[:=]\s*[\"']?)([^\s\"',}]+)",
    re.IGNORECASE,
)

# Severity weights per pattern type (for per-pattern differentiation)
_SEVERITY_WEIGHTS = {
    "RSA_PRIVATE_KEY": "critical",
    "JWT_TOKEN": "high",
    "AWS_ACCESS_KEY": "critical",
    "CONNECTION_STRING": "high",
    "BASE64_SECRET": "medium",
    "HEX_SECRET": "medium",
    "API_KEY": "high",
    "TOKEN": "high",
    "PASSWORD": "critical",
    "ENV_SECRET": "medium",
    "ANTHROPIC_API_KEY": "critical",
    "OPENAI_API_KEY": "critical",
    "GITHUB_TOKEN": "critical",
    "GITLAB_TOKEN": "critical",
    "GOOGLE_API_KEY": "high",
    "HUGGINGFACE_TOKEN": "high",
    "SLACK_TOKEN": "high",
    "STRIPE_SECRET_KEY": "critical",
}


def mask_secret_evidence(line):
    """Mask credential values in a source line for safe inclusion in reports.

    Keeps the first four characters of a long value for identification and
    replaces the remainder with ``***MASKED***``. Every other secret format
    is masked by ``redact_secrets`` before a report is written.
    """
    def _repl(match):
        return f"{match.group(1)}{mask_value(match.group(2))}"

    masked = _SECRET_VALUE_RE.sub(_repl, line.strip())
    return _KNOWN_KEY_RE.sub(lambda m: mask_value(m.group(0)), masked)


@register_analyzer
class DataLeakageAnalyzer:
    name = "data_leakage"

    def run(self, file_cache, rules, agent_models=None):
        findings = []
        rule_map = {r.get("id"): r for r in (rules or [])}

        for path, content in file_cache.items():
            for i, line in enumerate(content.splitlines(), 1):
                matched = [
                    key for key, pattern in PATTERNS.items()
                    if pattern.search(line)
                ]
                # A known format already identifies the secret on this
                # line; the generic name-based patterns would report the
                # same value again with the same fingerprint.
                if any(key in _KNOWN_KEY_NAMES for key in matched):
                    matched = [
                        key for key in matched
                        if key not in ("API_KEY", "TOKEN", "BASE64_SECRET",
                                       "HEX_SECRET")
                    ]
                for key in matched:
                    rule = rule_map.get("DATA_LEAKAGE", {})
                    severity = _SEVERITY_WEIGHTS.get(
                        key, rule.get("severity", "high")
                    )
                    findings.append({
                        "rule_id": "DATA_LEAKAGE",
                        "evidence_type": "static-pattern",  # #94 - regex patterns over source text
                        "severity": severity,
                        "message": f"Potential secret exposure: {key}",
                        "file": path,
                        "line": i,
                        "owasp_llm": rule.get("owasp_llm", "LLM02"),
                        "evidence": mask_secret_evidence(line),
                        "reason": "Static pattern indicates potential credential leakage.",
                        "risk_category": "Identity",
                        "affected_framework": "generic",
                        "affected_capability": "Identity",
                        "score_contribution": 16,
                        "remediation": "Remove hardcoded secrets and use secure secret storage.",
                    })
        return findings
