"""Post-scan processing pipeline.

Extracted from ``safeai.cmd.cli._run_scan_command`` so the scan command's
stages are individually testable and the CLI stays a thin argument-parsing
shell. :class:`ScanPostProcessor` runs normalize -> suppress -> baseline ->
policy -> identity -> manifest -> registry -> outputs -> exit code.
"""

import json
import logging
import os
import sys

from safeai.engine.scan import run_scan
from safeai.kya.assurance import unread_source_sentence

# Rule-ID prefixes behind each ``--fail-on-category`` name. The parser's
# choices are these keys (``cli.py``), so a category cannot be accepted
# and then match nothing.
FAIL_ON_CATEGORY_PREFIXES = {
    "security": {"DATA_LEAKAGE", "DATAFLOW", "PROMPT", "PROMPT_FILE"},
    "governance": {"GOV_"},
    "capability": {"CAP_", "ESC_"},
    "dataflow": {"DATAFLOW", "TOXIC_FLOW"},
    "prompt": {"PROMPT", "PROMPT_FILE"},
    # Was accepted by the parser but had no entry here, so the
    # gate could never fire.
    "data_leakage": {"DATA_LEAKAGE"},
    "mcp": {"MCP_"},
    "dependency": {"DEP_"},
}


def _safeai_version():
    # The PyPI distribution is named ``SafeAI-Static-Analyzer`` while the
    # import package is ``safeai``; try both so the version resolves whether
    # the project was installed from PyPI, from an editable checkout, or is
    # being run straight from the source tree.
    for dist_name in ("SafeAI-Static-Analyzer", "safeai"):
        try:
            from importlib.metadata import version
            return version(dist_name)
        except Exception:
            continue
    import safeai
    return getattr(safeai, "__version__", "unknown")


def _ruleset_version(rules):
    from safeai.kya.util import sha256_text
    canonical = json.dumps(rules or [], sort_keys=True, default=str)
    return f"sha256:{sha256_text(canonical)[:16]}"


#: Exception evaluation states that --strict-exceptions refuses.
GATED_EXCEPTION_STATES = ("expired", "stale", "scope-mismatch", "invalid")


def gated_exception_evaluations(evaluations):
    """Exception evaluations that ``--strict-exceptions`` must refuse.

    State is not sufficient on its own. An entry whose declared repository
    scope could not be checked stays ``active`` and suppresses, so it reaches
    no gate by state alone; an operator asking for strict exceptions is asking
    not to be suppressed by something unverified. ``scope_verified is False``
    is therefore gated alongside the non-active states (#196).
    """
    return [
        evaluation for evaluation in evaluations
        if evaluation["state"] in GATED_EXCEPTION_STATES
        or evaluation.get("scope_verified") is False
    ]


class ScanPostProcessor:
    """Runs the post-scan pipeline for ``safeai scan`` and returns the exit code.

    Stages:
      1. :meth:`_run_scan`           — invoke the engine, capture timings
      2. :meth:`_normalize`          — fingerprints, confidence, provenance
      3. :meth:`_apply_suppressions` — YAML suppressions (never silent)
      4. :meth:`_compare_baseline`   — KYA fingerprint diff
      5. :meth:`_evaluate_policy`    — policy-as-code outcome
      6. :meth:`_resolve_identity`   — project/agent identity + agent records
      7. :meth:`_build_manifest`     — canonical KYA manifest document
      8. :meth:`_persist_registry`   — shared SQLite registry (CI-aware)
      9. :meth:`_write_outputs`      — manifest/SARIF/JSON/HTML/PR-comment
     10. :meth:`_compute_exit_code`  — fail-on thresholds + policy deny
    """

    def __init__(self, args, parser):
        self.args = args
        self.parser = parser
        self.directory = os.path.abspath(args.directory)
        self.started_at = None
        self.completed_at = None
        self.baseline_fps = None
        self.baseline_report = None
        self.baseline_diff_blind = False
        #: Set by ``_evaluate_policy`` / ``_check_strict_analysis`` when a
        #: requested gate could not evaluate its required input; the exit
        #: step prefers it.
        self.diff_gate_blind_code = None
        self.strict_analysis_code = None
        self.strict_analysis_error = None
        self.report = {}
        self.policy_decision = {}
        self.project_id = None
        self.remote_fp = None
        self.git_meta = {}
        self.agents = []
        self.rules = []
        self.scan_id = None
        self.safeai_meta = {}
        self.project_meta = {}
        self.scan_meta = {}
        self.manifest = {}
        self.scorecard = None
        self.registry_status = {"state": "skipped", "path": None, "reason": None, "stats": None}

    _OUTPUT_DIR_OPTIONS = (
        ("--json", "json_path"),
        ("--csv", "csv_path"),
        ("--markdown", "markdown_path"),
        ("--sarif", "sarif"),
        ("--html", "html_path"),
        ("--manifest", "manifest_path"),
        ("--pr-comment", "pr_comment_path"),
        ("--ocsf", "ocsf_path"),
        ("--ssf-set", "ssf_set_path"),
        ("--digest-file", "digest_file"),
        ("--experimental-attestation", "attestation_path"),
    )

    @staticmethod
    def _is_same_or_ancestor(candidate, target):
        """Return whether ``candidate`` equals ``target`` or is an ancestor of it."""
        candidate = os.path.normcase(os.path.abspath(candidate))
        target = os.path.normcase(os.path.abspath(target))
        try:
            return os.path.commonpath([candidate, target]) == candidate
        except ValueError:
            return False

    def _registry_plan(self):
        """Return ``(enabled, path, disabled_reason)`` for registry persistence."""
        from safeai.kya import registry as kya_registry

        in_ci = os.environ.get("CI", "").lower() in {"1", "true", "yes"}
        # An explicit registry configuration (--registry or SAFEAI_REGISTRY)
        # overrides CI auto-disable; a bare CI job never writes local state.
        registry_explicit = bool(
            self.args.registry or os.environ.get(kya_registry.SAFEAI_REGISTRY_ENV)
        )
        if self.args.no_registry:
            return False, None, "disabled by --no-registry"
        if in_ci and not registry_explicit:
            return False, None, (
                "CI environment detected; use --registry PATH or the SAFEAI_REGISTRY "
                "environment variable to enable explicitly"
            )
        registry_path = self.args.registry or kya_registry.shared_registry_path()
        return True, registry_path, None

    def _will_create_project_safeai_dir(self):
        """Return whether ``_resolve_identity`` will create ``<scan-root>/.safeai/``."""
        from safeai.kya.identity import _git_remote_fingerprint, load_local_config

        config = load_local_config(self.directory)
        return (
            not config.get("project_id")
            and not config.get("local_project_uuid")
            and not _git_remote_fingerprint(self.directory)
        )

    def _validate_output_dirs(self):
        """Ensure parent directories for requested report outputs exist.

        Two directories may be created before reports are written:
          * ``<scan-root>/.safeai/`` during identity resolution when a project
            has no configured/persisted ID and no Git remote.
          * The effective registry database's parent directory (and its
            ancestors) during ``_persist_registry()`` when registry
            persistence is enabled.

        Returns ``2`` on error, or ``None`` when all paths are usable.
        """
        project_safeai = os.path.normcase(os.path.join(self.directory, ".safeai"))
        will_create_safeai = None
        registry_parent = None
        registry_checked = False
        for option, attr in self._OUTPUT_DIR_OPTIONS:
            path = getattr(self.args, attr, None)
            if not path:
                continue
            parent = os.path.dirname(path)
            if not parent or os.path.isdir(parent):
                continue
            if not os.path.exists(parent):
                if os.path.normcase(os.path.abspath(parent)) == project_safeai:
                    if will_create_safeai is None:
                        will_create_safeai = self._will_create_project_safeai_dir()
                    if will_create_safeai:
                        continue
                if not registry_checked:
                    registry_checked = True
                    enabled, registry_path, _reason = self._registry_plan()
                    if enabled and registry_path:
                        registry_parent = os.path.dirname(os.path.abspath(registry_path))
                if registry_parent and self._is_same_or_ancestor(parent, registry_parent):
                    continue
            what = "a file" if os.path.exists(parent) else "not found"
            print(f"safeai scan: {option} {parent}: {what}; create the output directory first",
                  file=sys.stderr)
            return 2
        return None

    def run(self):
        """Execute all stages in order; returns ``None`` normally or an int
        exit code for an early failure (e.g. --strict-registry)."""
        self._configure_logging()
        if not os.path.isdir(self.directory):
            # A mistyped path must not pass a CI gate as an empty, clean scan
            # (or create the directory to persist a project id into).
            what = "a file" if os.path.exists(self.directory) else "not found"
            print(f"safeai scan: {self.args.directory}: {what}; give the project directory "
                  "to scan", file=sys.stderr)
            return 2
        if getattr(self.args, "rules", None) and not os.path.isdir(self.args.rules):
            what = "a file" if os.path.exists(self.args.rules) else "not found"
            print(f"safeai scan: --rules {self.args.rules}: {what}; give a rules directory "
                  "to load", file=sys.stderr)
            return 2
        # Only paths the user typed are checked; the default .safeai/ files
        # are optional. /dev/null and pipes stay usable.
        for option, attr in (("--suppressions", "suppressions"), ("--exceptions", "exceptions")):
            path = getattr(self.args, attr, None)
            if path and (not os.path.exists(path) or os.path.isdir(path)):
                what = "a directory" if os.path.isdir(path) else "not found"
                print(f"safeai scan: {option} {path}: {what}; give a YAML file to load",
                      file=sys.stderr)
                return 2
        if getattr(self.args, "digest_file", None) and not self.args.manifest_path:
            self.parser.error("--digest-file requires --manifest")
        if getattr(self.args, "attestation_path", None) and not self.args.manifest_path:
            self.parser.error("--experimental-attestation requires --manifest")
        if ((getattr(self.args, "ssf_issuer", None) or getattr(self.args, "ssf_audience", None))
                and not getattr(self.args, "ssf_set_path", None)):
            self.parser.error("--ssf-issuer and --ssf-audience require --ssf-set")
        output_dir_error = self._validate_output_dirs()
        if output_dir_error is not None:
            return output_dir_error
        self._load_baseline()
        self._run_scan()
        self._normalize()
        early = self._apply_suppressions()
        if early is not None:
            return early
        self._compare_baseline()
        self._evaluate_policy()
        self._check_strict_analysis()
        self._resolve_identity()
        early = self._evaluate_exceptions()
        if early is not None:
            return early
        early = self._check_approvals()
        if early is not None:
            return early
        self._mask_secrets()
        self._build_manifest()
        early = self._persist_registry()
        if early is not None:
            return early
        from safeai.report.failure_matrix import build_failure_class_matrix
        self.report["failure_class_matrix"] = build_failure_class_matrix(
            self.report.get("findings", [])
        )
        self._write_outputs()
        return self._compute_exit_code()

    def _configure_logging(self):
        logging.basicConfig(
            level=logging.DEBUG if self.args.verbose else logging.WARNING,
            format="[%(levelname)s] %(name)s: %(message)s",
        )

    def _load_baseline(self):
        from safeai.kya import baseline as kya_baseline

        if not self.args.baseline:
            return
        try:
            self.baseline_fps, baseline_doc = kya_baseline.load_baseline(self.args.baseline)
        except (TypeError, ValueError) as exc:
            self.parser.error(str(exc))
        # A legacy JSON report supplies ``normalized_capabilities``; a KYA
        # manifest (v1.1+) supplies ``tool_surface``. Either enables a diff.
        if isinstance(baseline_doc, dict) and (
            "normalized_capabilities" in baseline_doc or "tool_surface" in baseline_doc
        ):
            self.baseline_report = baseline_doc
        else:
            # No diff will be computed, so diff-dependent gates pass
            # vacuously. The warning is emitted from ``_evaluate_policy``
            # once the effective policy is known: ``--unknown-authority
            # block`` and a policy file or profile setting
            # ``authority.unknown: deny`` are the same gate, and only the
            # merged policy says which one is in force (#258 follow-up).
            self.baseline_diff_blind = True

    def _diff_blind_gates(self, policy_doc, unknown_from_cli):
        """Name the requested gates that need a capability diff to act on."""
        gates = []
        if getattr(self.args, "fail_on_authority_change", None):
            gates.append("--fail-on-authority-change")
        if getattr(self.args, "fail_on_escalation", None):
            gates.append("--fail-on-escalation")
        if (policy_doc.get("authority") or {}).get("unknown") == "deny":
            gates.append(
                "--unknown-authority block" if unknown_from_cli
                else "authority.unknown: deny"
            )
        return gates

    def _record_insufficient_evidence(self, reason_code, message, detail=None):
        """Record an ``insufficient-evidence`` policy decision on the report.

        Called when a requested fail-closed gate cannot evaluate its required
        input. Preserves any prior ``reasons``/``matches`` for auditability
        while surfacing the machine-readable ``reason_code`` (and all
        accumulated ``reason_codes`` when multiple gates fail) and one-line
        ``message`` in the manifest and all report formats. The policy-DSL
        ``action`` and its ``lane`` are omitted because they describe the
        replaced outcome; each entry in ``matches`` keeps its own.
        """
        prior = dict(self.policy_decision or {})
        reason_codes = list(prior.get("reason_codes") or [])
        if not reason_codes and prior.get("reason_code"):
            reason_codes.append(prior["reason_code"])
        if reason_code and reason_code not in reason_codes:
            reason_codes.append(reason_code)

        if prior.get("outcome") == "insufficient-evidence" and prior.get("reason_code"):
            primary_code = prior["reason_code"]
            primary_message = prior.get("message") or message
        else:
            primary_code = reason_code
            primary_message = message

        reasons = []
        if prior.get("outcome") == "insufficient-evidence":
            for existing in prior.get("reasons") or []:
                if existing not in reasons:
                    reasons.append(existing)
            for item in (message, detail):
                if item and item not in reasons:
                    reasons.append(item)
        else:
            for item in (message, detail):
                if item and item not in reasons:
                    reasons.append(item)
            for existing in prior.get("reasons") or []:
                if existing not in reasons:
                    reasons.append(existing)

        decision = dict(prior)
        decision.pop("action", None)
        decision.pop("lane", None)
        decision.update({
            "outcome": "insufficient-evidence",
            "reason_code": primary_code,
            "reason_codes": reason_codes,
            "message": primary_message,
            "reasons": reasons,
        })
        self.policy_decision = decision
        self.report["policy_decision"] = decision

    def _check_diff_gates_blind(self, policy_doc, unknown_from_cli):
        """Refuse to pass a requested gate that cannot evaluate the baseline.

        Without ``tool_surface`` or ``normalized_capabilities`` in the
        baseline no ``capability_diff`` is computed, so the gates below
        pass vacuously. ``--unknown-authority block`` belongs here for the
        same reason: the ``authority:unknown`` policy match is built from
        ``capability_diff["tools"]`` filtered on ``change_class ==
        "UNKNOWN"``, so with no diff there are no UNKNOWN tools for it to
        act on. ``allow`` and ``require_review`` cannot fail a run, so
        only a ``deny`` outcome is named.

        Fail-closed (#333): a gate the operator asked for, which has
        nothing to read, is not evidence of safety, so the run exits 2
        rather than reporting a pass the gate never earned. ``2`` is the
        code the other "requested control cannot be satisfied" cases use
        (``--strict-registry``, a mistyped scan root), not ``1``, which
        means findings at or above the threshold. A crash-free migration
        for older baselines is kept behind ``--allow-diff-blind-baseline``,
        which downgrades this to the warning it used to be and says so.

        The gate is decided from the *effective* policy — a policy file or
        profile setting ``authority.unknown: deny`` is the same gate as
        ``--unknown-authority block`` — so this runs from
        ``_evaluate_policy`` after profile merge and the CLI fallback, and
        names whichever source put ``deny`` in force.

        @return: ``None`` when nothing to report or the operator opted out,
            otherwise the exit code to stop on.
        """
        gates = self._diff_blind_gates(policy_doc, unknown_from_cli)
        if not gates:
            return None
        cannot = f"and {' and '.join(gates)} cannot fail this run"
        reason = (
            f"baseline {self.args.baseline} carries neither 'tool_surface' nor "
            f"'normalized_capabilities', so no capability diff was computed {cannot}"
        )
        if getattr(self.args, "allow_diff_blind_baseline", False):
            print(f"warning: {reason}.", file=sys.stderr)
            return None
        gate_list = " and ".join(gates)
        self._record_insufficient_evidence(
            "baseline-diff-unavailable",
            f"Baseline lacks 'tool_surface' and 'normalized_capabilities'; cannot evaluate {gate_list}.",
            detail=reason,
        )
        print(
            f"error: {reason}; the gate was requested, so passing it would "
            "report safety that was never checked. Re-baseline with a scan "
            "that writes 'tool_surface', or pass --allow-diff-blind-baseline "
            "to accept that this baseline cannot satisfy these gates.",
            file=sys.stderr,
        )
        return 2

    def _incomplete_analysis_facts(self):
        """Why the analysis is not complete, in one line; ``""`` when it is."""
        completeness = self.report.get("analysis_completeness") or {}
        status = completeness.get("status")
        if not completeness or status == "complete":
            return ""
        failures = completeness.get("failures") or []
        read = completeness.get("files_read", 0)
        parts = [f"{read} of {completeness.get('files_collected', 0)} collected files read"]
        unread = unread_source_sentence(completeness)
        if unread:
            parts.append(unread)
        parts.extend(f"{f['file'] or f['component']} ({f['stage']})" for f in failures[:5])
        if len(failures) > 5:
            parts.append(f"and {len(failures) - 5} more")
        return (
            f"analysis is {status} ({'; '.join(parts)}). "
            "See analysis_completeness and diagnostics in the JSON report."
        )

    def _check_strict_analysis(self):
        """Record ``insufficient-evidence`` for ``--strict-analysis`` before outputs.

        Runs before ``_build_manifest`` and ``_write_outputs`` so the
        manifest, JSON, SARIF, PR comment, and terminal summary all show
        the ``insufficient-evidence`` outcome when analysis is incomplete
        and ``--strict-analysis`` is enabled.
        """
        completeness = self.report.get("analysis_completeness") or {}
        facts = self._incomplete_analysis_facts()
        if not facts:
            return
        if getattr(self.args, "strict_analysis", False):
            self.strict_analysis_code = 2
            self.strict_analysis_error = f"safeai: error: --strict-analysis: {facts}"
            read = completeness.get("files_read", 0)
            collected = completeness.get("files_collected", 0)
            unread = unread_source_sentence(completeness)
            self._record_insufficient_evidence(
                "incomplete-analysis",
                f"Analysis is {completeness['status']} ({read} of {collected} collected files read"
                + (f"; {unread}" if unread else "") + ").",
                detail=facts,
            )

    def _run_scan(self):
        from safeai.kya.util import utc_now_iso

        self.started_at = utc_now_iso()
        excluded_paths = [
            self.args.manifest_path,
            self.args.json_path,
            getattr(self.args, "csv_path", None),
            getattr(self.args, "markdown_path", None),
            self.args.html_path,
            self.args.sarif,
            self.args.pr_comment_path,
            self.args.scorecard_path,
            self.args.scorecard_json_path,
            self.args.scorecard_md_path,
        ]
        self.report = run_scan(
            self.args.directory,
            self.args.rules,
            baseline_report=self.baseline_report,
            excluded_paths=excluded_paths,
            mcp_ide_scopes=getattr(self.args, "mcp_ide_scopes", False),
        )
        self.completed_at = utc_now_iso()

    def _normalize(self):
        from safeai.kya.enrich import normalize_findings

        normalize_findings(self.report["findings"])

    def _apply_suppressions(self):
        from safeai.kya import suppressions as kya_suppressions

        suppressions_path = self.args.suppressions or kya_suppressions.default_suppressions_path(self.directory)
        try:
            suppression_entries, suppression_warnings = kya_suppressions.load_suppressions(suppressions_path)
        except kya_suppressions.SuppressionError as exc:
            self.parser.error(str(exc))
        suppression_summary = kya_suppressions.apply_suppressions(self.report["findings"], suppression_entries)
        for warning in suppression_warnings:
            print(f"warning: {warning}", file=sys.stderr)
        self.report["suppressions"] = {
            "path": suppressions_path if suppression_entries else None,
            **suppression_summary,
        }
        # Stale suppression guard: fingerprint-bound suppressions whose
        # fingerprint no longer matches any current finding indicate that the
        # underlying code has materially shifted.
        stale = kya_suppressions.detect_stale_suppressions(
            suppression_entries, self.report["findings"]
        )
        if stale:
            self.report["suppressions"]["stale"] = stale
            for s in stale:
                print(
                    f"warning: suppression for {s.get('fingerprint', '?')} "
                    f"(rule {s.get('rule_id', '?')}) no longer matches any "
                    f"current finding — the code has shifted",
                    file=sys.stderr,
                )
        if getattr(self.args, "strict_suppressions", False) and (suppression_warnings or stale):
            print("error: --strict-suppressions is set; expired or stale suppressions detected", file=sys.stderr)
            self.report["suppressions"]["strict_failure"] = True
            return 1
        return None

    def _compare_baseline(self):
        from safeai.kya import baseline as kya_baseline

        if self.baseline_fps is not None:
            baseline_summary = kya_baseline.compare_with_baseline(self.report["findings"], self.baseline_fps)
            self.report["baseline"] = baseline_summary

    def _evaluate_policy(self):
        from safeai.kya import policy as kya_policy

        # A policy file the operator named must exist. ``load_policy``
        # returns ``None`` for an absent path, which is right for the
        # default location (most projects have no policy file) and wrong
        # for ``--policy``: a mistyped path silently fell back to the
        # default policy, so the rules in the file never ran and the scan
        # still reported a policy outcome. Same refusal as an unreadable
        # baseline: exit 2, the requested control cannot be satisfied.
        if self.args.policy and not os.path.isfile(self.args.policy):
            self.parser.error(f"Policy file not found: {self.args.policy}")
        policy_path = self.args.policy or kya_policy.default_policy_path(self.directory)
        try:
            policy_doc = kya_policy.load_policy(policy_path)
        except kya_policy.PolicyError as exc:
            self.parser.error(str(exc))
        profile_name = getattr(self.args, "policy_profile", None)
        if profile_name:
            profile = kya_policy.load_profile(profile_name)
            if profile is None:
                self.parser.error(f"Unknown policy profile: {profile_name!r}")
            policy_doc = kya_policy.merge_profile(profile, policy_doc)
        # CLI fallback for UNKNOWN authority governance: an explicit policy
        # file (or profile) setting always wins; the flag only fills the gap.
        if policy_doc is None:
            policy_doc = {"version": "1", "default_action": "warn", "policies": []}
        unknown_cli = getattr(self.args, "unknown_authority", None)
        if unknown_cli and not (policy_doc.get("authority") or {}).get("unknown"):
            policy_doc = dict(policy_doc)
            policy_doc["authority"] = {
                "unknown": {"pass": "allow", "review": "require_review",
                            "block": "deny"}[unknown_cli],
            }
            unknown_from_cli = True
        else:
            unknown_from_cli = False
        # A deny gate with no baseline has nothing to compare against at
        # all (#333). Asked for on the command line, that is a usage error,
        # as it is for the other flags that read the diff. Set by a policy
        # file or profile it is a standing rule, not a request about this
        # run: the scan that seeds the first baseline, and any local scan,
        # must still work with the policy committed. So it warns that the
        # gate cannot act yet and leaves the exit code alone.
        if ((policy_doc.get("authority") or {}).get("unknown") == "deny"
                and not self.args.baseline):
            if unknown_cli == "block":
                self.parser.error("--unknown-authority block requires --baseline")
            print(
                "warning: authority.unknown: deny is in force but no --baseline "
                "was given, so there is no capability diff and the gate cannot "
                "fail this run. Pass --baseline to enforce it.",
                file=sys.stderr,
            )
        self.policy_decision = kya_policy.evaluate_policy(policy_doc, self.report)
        self.report["policy_decision"] = self.policy_decision
        self.report["policy_profile"] = profile_name
        self.policy_profile_name = profile_name
        # Diff-dependent gates are resolved here rather than in
        # ``_load_baseline``: the unknown-authority gate is decided by the
        # effective policy resolved above, not by the CLI flag alone. The
        # code is carried to the exit step rather than returned, so the
        # SARIF and JSON the scan already produced are still written for
        # the CI job that has to read them.
        if self.baseline_diff_blind:
            self.diff_gate_blind_code = self._check_diff_gates_blind(
                policy_doc, unknown_from_cli
            )

    def _evaluate_exceptions(self):
        from safeai.kya import exceptions as kya_exceptions

        exceptions_path = getattr(self.args, "exceptions", None)
        if not exceptions_path:
            exceptions_path = kya_exceptions.default_exceptions_path(self.directory)
        try:
            entries, load_warnings = kya_exceptions.load_exceptions(exceptions_path)
        except kya_exceptions.ExceptionError as exc:
            self.parser.error(str(exc))
        for warning in load_warnings:
            print(f"warning: {warning}", file=sys.stderr)
        if not entries:
            self.report["exception_evaluations"] = []
            return None
        escalations = []
        diff_tools = ((self.report.get("capability_diff") or {}).get("tools") or [])
        for tool in diff_tools:
            escalations.extend(tool.get("escalations") or [])
        policy_ids = [
            m.get("policy_id")
            for m in (self.policy_decision.get("matches") or [])
            if m.get("policy_id")
        ]
        changed_tool_keys = [
            t.get("tool_key") for t in diff_tools
            if t.get("change_class") in ("MATERIAL_CHANGE", "HIGH_RISK_CHANGE")
        ]
        identities = {
            self.project_id,
            os.path.basename(self.directory) or None,
            self.remote_fp,
        } - {None}
        evaluations = kya_exceptions.evaluate_exceptions(
            entries, self.report.get("findings"), escalations,
            policy_ids=policy_ids, changed_tool_keys=changed_tool_keys,
            project_identities=identities)
        for evaluation in evaluations:
            for warning in evaluation.get("warnings") or []:
                print(f"warning: {warning}", file=sys.stderr)
        self.report["exception_evaluations"] = evaluations
        bad = gated_exception_evaluations(evaluations)
        if getattr(self.args, "strict_exceptions", False) and bad:
            print("error: --strict-exceptions is set; expired, stale or "
                  "unverified-scope exceptions detected",
                  file=sys.stderr)
            return 1
        return None

    def _check_approvals(self):
        """``--require-approval``: refuse active decisions nobody else approved (v2.12).

        v2.15: the ``--baseline`` manifest is a decision too (plan 2.15-3).
        """
        if self.args.baseline:
            from safeai.kya.baseline_approval import BaselineApprovalError, evaluate
            try:
                self.report["baseline_approval"] = evaluate(
                    self.args.baseline, self.baseline_report,
                    getattr(self.args, "baseline_approval_path", None))
            except BaselineApprovalError as exc:
                self.parser.error(str(exc))
        elif getattr(self.args, "baseline_approval_path", None):
            self.parser.error("--baseline-approval requires --baseline")
        missing = [
            f"exception {e['exception_id']} ({e.get('approval_state', 'unrecorded')})"
            for e in self.report.get("exception_evaluations") or []
            if e.get("state") == "active" and e.get("approval_state") != "approved"
        ]
        seen = set()
        for applied in (self.report.get("suppressions") or {}).get("applied") or []:
            label = applied.get("fingerprint") or applied.get("rule_id")
            if applied.get("approval_state") != "approved" and label not in seen:
                seen.add(label)
                missing.append(f"suppression {label} "
                               f"({applied.get('approval_state', 'unrecorded')})")
        baseline = self.report.get("baseline_approval")
        if baseline and baseline["state"] != "approved":
            missing.append(f"baseline {self.args.baseline} ({baseline['state']})")
        self.report["approval_check"] = {
            "required": bool(getattr(self.args, "require_approval", False)),
            "unapproved": missing,
        }
        if getattr(self.args, "require_approval", False) and missing:
            print("error: --require-approval is set; decisions without an independent "
                  "approval: " + "; ".join(missing), file=sys.stderr)
            return 1
        return None

    def _resolve_identity(self):
        from safeai.analysis.agent_names import possible_agents
        from safeai.kya.enrich import build_agent_records
        from safeai.kya.identity import git_metadata, resolve_project_id

        self.project_id, self.remote_fp = resolve_project_id(self.directory)
        self.git_meta = git_metadata(self.directory)
        self.agents = build_agent_records(self.report, self.project_id)
        self.report["possible_agents"] = possible_agents(self.report.get("agent_models"))
        # v2.12: declared / repository-observed SPIFFE or WIMSE identity.
        from safeai.kya.agent_identity import (
            AgentIdentityError,
            attach_identities,
            load_declared_identities,
        )
        try:
            declared = load_declared_identities(self.directory)
        except AgentIdentityError as exc:
            self.parser.error(str(exc))
        notes = attach_identities(
            self.agents, declared,
            (self.report.get("iac_correlations") or {}).get("workload_identity"))
        for note in notes:
            print(f"warning: {note}", file=sys.stderr)
        # v2.15: declared governance metadata (owner, lifecycle, purpose,
        # CIMD client_id) and the client metadata document when in the repo.
        from safeai.kya.governance import (
            GovernanceError,
            attach_governance,
            collect_client_metadata_documents,
            load_declared_governance,
        )
        try:
            governance = load_declared_governance(self.directory)
        except GovernanceError as exc:
            self.parser.error(str(exc))
        documents = (collect_client_metadata_documents(self.directory)
                     if any(item.get("client_id") for item in governance) else {})
        for note in attach_governance(self.agents, governance, documents):
            print(f"warning: {note}", file=sys.stderr)
        self.report["kya_agents"] = self.agents

    def _mask_secrets(self):
        """Mask every secret in the results, before anything is built from them.

        The manifest, the registry record and all output formats are made
        after this step. Finding fingerprints and agent IDs exist already, so
        they do not change.
        """
        from safeai.kya.util import redact_document

        self.report = redact_document(self.report)
        self.agents = self.report["kya_agents"]
        self.policy_decision = redact_document(self.policy_decision)

    def _build_manifest(self):
        from safeai.kya.manifest import build_manifest, config_hash
        from safeai.kya.util import new_scan_id
        from safeai.rules.loader import load_rules

        self.rules, self.rule_pack_metadata = load_rules(
            self.args.rules, scan_root=self.directory
        )
        self.scan_id = new_scan_id()
        safeai_version = _safeai_version()

        # CE 2.3: per-scan plugin/pack versions. Built-ins resolve to the
        # SafeAI version; entry-point plugins carry their dist version.
        from safeai.analyzers import analyzer_records
        from safeai.frameworks import parser_records

        analyzer_versions = {
            rec["name"]: rec["version"] or safeai_version
            for rec in analyzer_records()
        }
        parser_versions = {
            rec["name"]: rec["version"] or safeai_version
            for rec in parser_records()
        }

        effective_config = {
            "rules_dir": os.path.abspath(self.args.rules) if self.args.rules else None,
            "safeai_version": _safeai_version(),
            "fail_on": self.args.fail_on,
        }
        self.safeai_meta = {
            "version": _safeai_version(),
            "ruleset_version": _ruleset_version(self.rules),
            "config_hash": config_hash(effective_config),
            "custom_rules_dir": self.rule_pack_metadata.get("custom_rules_dir"),
            "custom_rules_count": self.rule_pack_metadata.get("custom_rules_count", 0),
            "builtin_rules_count": self.rule_pack_metadata.get("builtin_rules_count", 0),
            "rule_pack_ids": self.rule_pack_metadata.get("rule_pack_ids", []),
            "analyzer_versions": analyzer_versions,
            "parser_versions": parser_versions,
            "policy_profile": getattr(self, "policy_profile_name", None),
        }
        try:
            source_root = os.path.relpath(self.directory, os.getcwd())
        except ValueError:
            source_root = "."
        self.project_meta = {
            "project_id": self.project_id,
            "name": os.path.basename(self.directory) or self.directory,
            "source_root": source_root.replace("\\", "/"),
            "repository": {
                "remote_fingerprint": self.remote_fp,
                "commit_sha": self.git_meta.get("commit_sha"),
                "branch": self.git_meta.get("branch"),
                "tag": self.git_meta.get("tag"),
            },
        }
        self.scan_meta = {
            "scan_id": self.scan_id,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }

        manifest_decision = {
            "outcome": self.policy_decision["outcome"],
            "reasons": self.policy_decision["reasons"],
            "matches": self.policy_decision.get("matches") or [],
        }
        for field in ("reason_code", "reason_codes", "message"):
            if self.policy_decision.get(field) is not None:
                manifest_decision[field] = self.policy_decision[field]
        self.manifest = build_manifest(
            self.report,
            project=self.project_meta,
            scan_meta=self.scan_meta,
            safeai_meta=self.safeai_meta,
            agents=self.agents,
            policy_decision=manifest_decision,
        )
        # v2.12 (experimental): the predicate is built from the manifest, and
        # its digest is recorded in the manifest before integrity is stamped,
        # so the manifest digest covers it.
        self.attestation_predicate = None
        if getattr(self.args, "attestation_path", None):
            from safeai.kya.attestation import attestation_section, build_predicate
            from safeai.kya.integrity import stamp_integrity
            self.attestation_predicate = build_predicate(self.manifest)
            self.manifest["authority_attestation"] = attestation_section(
                self.attestation_predicate)
            stamp_integrity(self.manifest)
        # v2.7: one computation, two surfaces (manifest summary + report).
        self.report["evidence_metrics"] = self.manifest["summary"]["evidence_metrics"]

    def _persist_registry(self):
        """Persist the manifest to the shared SQLite registry (CI-aware).

        Returns ``None`` normally, or an int exit code for an early
        ``--strict-registry`` failure (mirrors the historical CLI behavior
        of failing before any output artifacts are written).
        """
        from safeai.kya import registry as kya_registry

        self.registry_status = {"state": "skipped", "path": None, "reason": None, "stats": None}
        enabled, registry_path, disabled_reason = self._registry_plan()

        if enabled:
            self.registry_status["path"] = registry_path
            try:
                conn, created = kya_registry.init_registry(registry_path)
                try:
                    stats = kya_registry.persist_scan(conn, self.manifest)
                finally:
                    conn.close()
                self.registry_status["state"] = "initialized" if created else "updated"
                self.registry_status["stats"] = stats
                for note in stats.get("notes") or []:
                    print(f"Registry note: {note}", file=sys.stderr)
                if created:
                    print(f"Initialized KYA registry at {registry_path}")
                    print(
                        "Tip: scans from all projects accumulate here; point SAFEAI_REGISTRY "
                        "at a team-shared path to unify registries across machines."
                    )
            except kya_registry.RegistryError as exc:
                self.registry_status["state"] = "failed"
                self.registry_status["reason"] = str(exc)
                print(f"warning: registry persistence failed: {exc}", file=sys.stderr)
                if self.args.strict_registry:
                    print("error: --strict-registry is set; failing scan", file=sys.stderr)
                    self.report["registry"] = self.registry_status
                    return 2
        else:
            self.registry_status["reason"] = disabled_reason

        self.report["registry"] = self.registry_status
        return None

    def _write_outputs(self):
        from safeai.kya.manifest import write_digest_sidecar, write_manifest

        if self.args.manifest_path:
            write_manifest(self.manifest, self.args.manifest_path)
            if getattr(self.args, "digest_file", None):
                write_digest_sidecar(self.manifest, self.args.manifest_path,
                                     self.args.digest_file)
            if getattr(self, "attestation_predicate", None) is not None:
                from safeai.kya.attestation import build_statement, write_statement
                with open(self.args.manifest_path, "rb") as fh:
                    manifest_bytes = fh.read()
                write_statement(build_statement(
                    self.attestation_predicate,
                    os.path.basename(self.args.manifest_path), manifest_bytes,
                    (self.project_meta.get("repository") or {}).get("commit_sha")),
                    self.args.attestation_path)

        # v2.13: file-only exports, built from the manifest (relative paths,
        # integrity digest included). Nothing is signed or sent.
        from safeai.report.exports import write_export
        if getattr(self.args, "ocsf_path", None):
            write_export("ocsf", self.manifest, self.args.ocsf_path)
        if getattr(self.args, "ssf_set_path", None):
            write_export("ssf-set", self.manifest, self.args.ssf_set_path,
                         issuer=self.args.ssf_issuer, audience=self.args.ssf_audience)

        # Control mappings (taxonomy only) go into the JSON and SARIF files.
        # They are added to a copy, so the manifest, its digest and the
        # registry record are unchanged.
        if self.args.sarif or self.args.json_path:
            from safeai.controls.mappings import map_rule_to_controls
            mapped_report = dict(self.report, findings=[
                dict(f, control_mappings=map_rule_to_controls(f.get("rule_id", "")))
                for f in self.report.get("findings") or []
            ])

        if self.args.sarif:
            from safeai.report.sarif import write_sarif
            write_sarif(mapped_report, self.args.sarif)

        if self.args.json_path:
            from safeai.report.json_report import REPORT_SCHEMA_VERSION, write_json
            mapped_report = dict(mapped_report)
            mapped_report["report_schema_version"] = REPORT_SCHEMA_VERSION
            write_json(mapped_report, self.args.json_path)

        if getattr(self.args, "csv_path", None):
            from safeai.report.csv_report import write_csv
            write_csv(self.report, self.args.csv_path)

        if getattr(self.args, "markdown_path", None):
            from safeai.report.markdown_report import write_markdown
            write_markdown(self.report, self.args.markdown_path)

        if self.args.html_path:
            from safeai.report.html import write_html
            write_html(
                self.report,
                self.args.html_path,
                include_architecture=getattr(self.args, "architecture", True),
                include_mermaid=getattr(self.args, "architecture_mermaid", False),
            )

        # --- Reviewer-facing PR comment (written locally; never posted) ---
        if self.args.pr_comment_path or self.args.pr_comment_stdout or self.args.pr_comment_post:
            from safeai.kya.ci_context import detect_ci_context
            from safeai.report.pr_comment import render_pr_comment

            ci_context = detect_ci_context()
            comment = render_pr_comment(self.report, ci_context=ci_context)
            if self.args.pr_comment_path:
                with open(self.args.pr_comment_path, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(comment)
            if self.args.pr_comment_stdout:
                sys.stdout.write(comment)
            if self.args.pr_comment_post:
                from safeai.report.pr_comment import post_pr_comment
                url = post_pr_comment(self.report, ci_context=ci_context)
                if url:
                    sys.stderr.write(f"safeai: PR comment posted: {url}\n")
                else:
                    sys.stderr.write("safeai: failed to post PR comment (check GITHUB_TOKEN "
                                     "and CI context)\n")

        # --- SafeAI Security Scorecard ---
        scorecard_requested = any([
            self.args.scorecard_path,
            self.args.scorecard_json_path,
            self.args.scorecard_md_path,
            self.args.scorecard_summary_path,
            self.args.scorecard_fail_under is not None,
        ])
        if scorecard_requested:
            from safeai.scorecard import (
                build_scorecard,
                write_scorecard_json,
                write_scorecard_md,
                write_scorecard_summary,
            )
            self.scorecard = build_scorecard(
                self.report,
                self.scan_meta,
                self.policy_decision,
                scan_args={
                    "directory": self.args.directory,
                    "fail_on": self.args.fail_on,
                    "fail_on_new": self.args.fail_on_new,
                    "fail_on_escalation": self.args.fail_on_escalation,
                    "scorecard_fail_under": self.args.scorecard_fail_under,
                },
                failed_gates=self._failed_gates(),
            )
            # --scorecard PATH: Markdown report (the canonical scorecard path).
            # --scorecard-md PATH: explicit Markdown alias.
            # --scorecard-json PATH: JSON report.
            # --scorecard-summary PATH: GitHub Actions job summary.
            if self.args.scorecard_path:
                write_scorecard_md(self.scorecard, self.args.scorecard_path)
            if self.args.scorecard_md_path:
                write_scorecard_md(self.scorecard, self.args.scorecard_md_path)
            if self.args.scorecard_json_path:
                write_scorecard_json(self.scorecard, self.args.scorecard_json_path)
            if self.args.scorecard_summary_path is not None:
                summary_path = self.args.scorecard_summary_path or None
                write_scorecard_summary(self.scorecard, path=summary_path)

        from safeai.report.terminal import print_summary
        print_summary(self.report, all_findings=getattr(self.args, "all_findings", False))

    def _check_rule_patterns(self, patterns):
        """Refuse or flag ``--fail-on-rule`` patterns that cannot fire.

        ``--fail-on-rule`` reads finding rule IDs. Two kinds of pattern
        match nothing, and a gate that matches nothing passes every run:

        * A pattern that matches only escalation rule IDs (``ESC_*``).
          Escalations live in the capability diff, never in the findings,
          so the pattern can never fire. That is certain, so it is a usage
          error (exit 2) that names ``--fail-on-escalation``.
        * A pattern that matches no rule SafeAI knows and no finding in
          this run. It may be a typo, or a rule ID that a plugin or an
          analyser emits without declaring it in a rule file; the rule
          catalogue cannot tell the two apart, so this is a warning on
          stderr, not a refusal.
        """
        import fnmatch

        from safeai.analysis.escalation import ESCALATION_RULES

        known = {str(rule.get("id") or "") for rule in (self.rules or [])}
        known.update(str(f.get("rule_id") or "") for f in self.report["findings"])
        escalation_ids = {rule["id"] for rule in ESCALATION_RULES}
        for pattern in patterns:
            if any(fnmatch.fnmatch(rule_id, pattern) for rule_id in known):
                continue
            if any(fnmatch.fnmatch(rule_id, pattern) for rule_id in escalation_ids):
                self.parser.error(
                    f"--fail-on-rule {pattern}: matches only escalation rules, "
                    "which are not findings, so this gate can never fire. "
                    "Use --fail-on-escalation with --baseline."
                )
            print(
                f"safeai: warning: --fail-on-rule {pattern} matches no rule "
                "SafeAI knows and no finding in this scan. If the pattern is "
                "mistyped, this gate can never fire.",
                file=sys.stderr,
            )

    def _failed_gates(self):
        """Name the requested gates, other than the severity threshold, that trip.

        Reads the report only, so the scorecard can be told before the exit
        code is computed. Usage errors stay in ``_compute_exit_code``: a
        diff gate without a baseline is not named here. The score gate is
        the scorecard's own, because it needs the score.
        """
        import fnmatch

        from safeai.analysis.capability_diff import authority_gate_tripped
        from safeai.severity import SEVERITIES

        levels = list(SEVERITIES)
        diff = self.report.get("capability_diff") or {}
        gates = []

        threshold = self.args.fail_on_escalation
        # Lane-B capabilities are reported but never fail this gate (v2.9).
        highest = diff.get("highest_gating_escalation", diff.get("highest_escalation"))
        if (threshold and self.args.baseline and highest in levels
                and levels.index(highest) >= levels.index(threshold)):
            gates.append("--fail-on-escalation")

        threshold = getattr(self.args, "fail_on_authority_change", None)
        if (threshold and self.args.baseline
                and authority_gate_tripped(diff.get("tools") or [], threshold)):
            gates.append("--fail-on-authority-change")

        candidates = [f for f in self.report["findings"] if f.get("status") != "suppressed"]
        if self.args.fail_on_new:
            candidates = [f for f in candidates if f.get("status") in {"new", "regressed"}]
        rule_ids = {str(f.get("rule_id") or "") for f in candidates}

        patterns = getattr(self.args, "fail_on_rule", None) or []
        if any(fnmatch.fnmatch(rule, pattern) for rule in rule_ids for pattern in patterns):
            gates.append("--fail-on-rule")

        categories = getattr(self.args, "fail_on_category", None) or []
        prefixes = tuple(p for c in categories for p in FAIL_ON_CATEGORY_PREFIXES.get(c, ()))
        if prefixes and any(rule.startswith(prefixes) for rule in rule_ids):
            gates.append("--fail-on-category")
        return gates

    def _compute_exit_code(self):
        from safeai.severity import SEVERITIES

        LEVELS = list(SEVERITIES)

        # A gate that could not read the baseline is not a pass. Checked
        # before the finding thresholds so the refusal is not reported as
        # "no findings at or above the threshold"; ``2`` says "the control
        # you asked for cannot be satisfied", which is a different failure
        # from findings (#333).
        if self.diff_gate_blind_code is not None:
            return self.diff_gate_blind_code

        # --strict-analysis (G-2): a pass over files that were not analysed
        # is not a pass. Same code and same precedence as the refusal above.
        # Without the flag an incomplete analysis is still said on stderr,
        # so a run that exits 0 over unanalysed files is never silent; the
        # exit code is unchanged, because making the gate the default would
        # change the exit code of existing CI jobs.
        if self.strict_analysis_code is not None:
            print(self.strict_analysis_error, file=sys.stderr)
            return self.strict_analysis_code
        facts = self._incomplete_analysis_facts()
        if facts:
            print(f"safeai: warning: {facts} The exit code does not reflect this; "
                  "pass --strict-analysis to fail an incomplete scan.", file=sys.stderr)

        # Suppressed findings never trigger failure. --fail-on-new restricts
        # the failing set to new/regressed findings (requires --baseline). A
        # policy 'block' outcome always fails the scan; documented behavior.
        active = [f for f in self.report["findings"] if f.get("status") != "suppressed"]
        threshold_index = LEVELS.index(self.args.fail_on)

        if self.args.fail_on_new:
            if not self.args.baseline:
                self.parser.error("--fail-on-new requires --baseline")
            candidates = [f for f in active if f.get("status") in {"new", "regressed"}]
        else:
            candidates = active

        fail = any(LEVELS.index(f["severity"]) >= threshold_index for f in candidates)
        if self.policy_decision["outcome"] == "block":
            fail = True

        # --fail-on-escalation is a separate axis from finding severity: a
        # change can add no new findings while still handing a named tool new
        # authority. It never relaxes the existing thresholds, only adds to
        # them, so default exit semantics are unchanged.
        if self.args.fail_on_escalation and not self.args.baseline:
            self.parser.error("--fail-on-escalation requires --baseline")

        # --fail-on-authority-change gates on material authority change
        # classes (Lane A deterministic). Inferred-only changes print as
        # review questions and never fail this gate; UNKNOWN never fails.
        if getattr(self.args, "fail_on_authority_change", None) and not self.args.baseline:
            self.parser.error("--fail-on-authority-change requires --baseline")

        # The same list the scorecard was given, so the two cannot disagree.
        if self._failed_gates():
            fail = True

        # --scorecard-fail-under is an additional score-based gate. It never
        # relaxes the existing thresholds, only adds to them. The score is
        # not changed by this gate; only the exit code is affected.
        scorecard_fail_under = self.args.scorecard_fail_under
        if scorecard_fail_under is not None:
            # Validate: numeric and in [0, 10]. The scorecard was built in
            # _write_outputs, so it exists when this gate is requested.
            if self.scorecard is None:
                # Should not happen, but fail safely as operational error.
                self.parser.error("--scorecard-fail-under requires a scorecard output")
            if not (0.0 <= scorecard_fail_under <= 10.0):
                self.parser.error(
                    f"--scorecard-fail-under must be between 0 and 10; got {scorecard_fail_under}"
                )
            score = self.scorecard["safeai_security_scorecard"]["summary"]["score"]
            if score < scorecard_fail_under:
                fail = True

        # --fail-on-rule: fail when any finding matches a rule ID pattern.
        # Patterns are glob-style (fnmatch): GOV_*, MCP_*, CAP_SHELL_*, etc.
        # Multiple patterns are OR'd (any match triggers failure).
        fail_on_rule = getattr(self.args, "fail_on_rule", None) or []
        if fail_on_rule:
            self._check_rule_patterns(fail_on_rule)

        return 1 if fail else 0
