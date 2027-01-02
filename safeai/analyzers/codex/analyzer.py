"""Report explicit Codex approval and sandbox settings independently."""

from safeai.analyzers import register_analyzer

_SETTINGS = {
    "approval_policy": (
        "CODEX_APPROVAL_DISABLED",
        'approval_policy = "never"',
        "Codex is configured to run without command approval prompts",
        "Commands that require an exception to the active sandbox are denied when approval is unavailable.",
        'Set approval_policy to "on-request" when command approval is needed.',
        "Human Approval",
    ),
    "sandbox_mode": (
        "CODEX_SANDBOX_DISABLED",
        'sandbox_mode = "danger-full-access"',
        "Codex command sandbox is disabled",
        "Commands can use the filesystem and network access available to the Codex process.",
        'Use "read-only" or "workspace-write" for sandboxed command execution.',
        "Sandbox",
    ),
}


@register_analyzer
class CodexConfigAnalyzer:
    """Translate structured, source-safe Codex settings into scan findings."""

    name = "codex"

    def run(self, file_cache: dict, rules: list, agent_models: list | None = None) -> list[dict]:
        """Emit a static configuration finding for each explicit unsafe setting."""
        rule_map = {rule["id"]: rule for rule in rules}
        findings = []
        for model in agent_models or []:
            if model.get("framework") != self.name:
                continue
            for key, line in model["data"].get("risky_settings", {}).items():
                rule_id, evidence, message, reason, remediation, capability = _SETTINGS[key]
                rule = rule_map.get(rule_id, {})
                findings.append({
                    "rule_id": rule_id,
                    "severity": rule.get("severity", "high"),
                    "evidence_type": "static-config",
                    "message": message,
                    "file": model["file"],
                    "line": line,
                    "owasp_llm": rule.get("owasp_llm", "LLM06"),
                    "evidence": evidence,
                    "reason": reason,
                    "risk_category": "Configuration",
                    "affected_framework": self.name,
                    "affected_capability": capability,
                    "score_contribution": 15,
                    "remediation": remediation,
                })
        return findings
