"""Assurance boundary: what a SafeAI scan did and did not verify.

v1.4 makes stronger claims than earlier releases. It names a tool and
says its authority increased. That is exactly when a tool must be
clearest about the edge of its own knowledge, because a confident
statement with an unstated boundary is how static analysis gets mistaken
for runtime assurance.

Everything here is derived from the scan that just ran — real skipped
file types, real parse failures, real inference counts. Nothing is a
fixed disclaimer string, because a fixed string stops being read.
"""

#: How a finding was arrived at (#94).
#:
#: The assurance boundary below says what a static scan can and cannot claim.
#: These values put the same distinction on each individual finding, so a
#: consumer such as AgentKey can tell what was *declared* from what was
#: *matched* from what was actually *executed*, rather than inferring it from
#: the analyzer's name.
#:
#: * ``static-config``  — read out of source or configuration the project
#:   declares: a permission entry, a model kwarg, an MCP server block.
#: * ``static-pattern`` — matched by a pattern against text. Carries the
#:   false-positive profile of a regex, not the certainty of a parsed field.
#: * ``runtime-observed`` — recorded from an execution. Nothing emits this
#:   today; it exists so a future runtime integration does not have to widen
#:   the schema, and so its absence is visible rather than implied.
EVIDENCE_STATIC_CONFIG = "static-config"
EVIDENCE_STATIC_PATTERN = "static-pattern"
EVIDENCE_RUNTIME_OBSERVED = "runtime-observed"

EVIDENCE_TYPES = (
    EVIDENCE_STATIC_CONFIG,
    EVIDENCE_STATIC_PATTERN,
    EVIDENCE_RUNTIME_OBSERVED,
)


#: Claims a static scan can support. Stable across runs; these describe
#: the analysis SafeAI performs, not the contents of any one repository.
VERIFIED_STATICALLY = (
    "declared tools",
    "prompt and instruction files",
    "MCP server configuration",
    "workflow structure",
    "permission configuration",
)

#: Claims a static scan can never support, however complete the parse.
NOT_VERIFIABLE_STATICALLY = (
    "IAM and cloud permissions",
    "runtime identity",
    "deployed network policy",
    "actual runtime behaviour",
    "dynamically constructed tool bindings",
)

#: One-line summary reused by the terminal, HTML and PR-comment footers.
BOUNDARY_SENTENCE = (
    "Static analysis of repository configuration and source. SafeAI cannot "
    "verify deployed IAM permissions, runtime identity, or network policy."
)

#: Findings that mean "SafeAI could not read this", as opposed to
#: "SafeAI read this and found a problem". They bound coverage.
_PARSE_FAILURE_RULES = ("CC_SETTINGS_UNPARSEABLE",)

_SCHEMA_VERSION = 1


def _plural(count, noun):
    return noun if count == 1 else noun + "s"


def _skipped_notes(report):
    notes = []
    skipped = report.get("skipped_files") or {}
    if isinstance(skipped, dict):
        for reason, count in sorted(skipped.items()):
            if not count:
                continue
            notes.append(f"{count} {_plural(count, 'file')} not read: {reason}")
    return notes


def _parse_failure_notes(report):
    notes = []
    failures = {}
    for finding in report.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        if finding.get("rule_id") in _PARSE_FAILURE_RULES:
            path = finding.get("file") or "(unknown file)"
            failures[path] = failures.get(path, 0) + 1
    for diagnostic in report.get("diagnostics") or []:
        if not isinstance(diagnostic, dict):
            continue
        if diagnostic.get("stage") == "configuration_parsing":
            continue  # Report partial configuration coverage separately.
        kind = str(diagnostic.get("kind") or diagnostic.get("type") or "")
        if kind in _NON_PARSE_KINDS:
            continue
        if "parse" in kind.lower() or "error" in kind.lower():
            path = diagnostic.get("file") or "(unknown file)"
            failures[path] = failures.get(path, 0) + 1
    if failures:
        count = len(failures)
        listed = ", ".join(sorted(failures)[:3])
        suffix = ", …" if count > 3 else ""
        verb = "was" if count == 1 else "were"
        notes.append(
            f"{count} configuration {_plural(count, 'file')} could not be parsed "
            f"and {verb} not analysed: {listed}{suffix}"
        )
    return notes


#: Diagnostic kinds that are not a configuration parse failure; each has
#: its own coverage note.
_NON_PARSE_KINDS = ("read_error", "extractor_error", "analyzer_error")

COMPLETE = "complete"
INCOMPLETE = "incomplete"
NOTHING_ANALYSED = "nothing_analysed"


def _iac_files(report):
    """(read, unparsed) IaC file paths from the IaC collectors' record."""
    iac = report.get("iac_correlations")
    files = (iac or {}).get("files") if isinstance(iac, dict) else None
    if not isinstance(files, dict):
        return set(), set()
    unparsed = {str(p) for p in files.get("unparsed") or []}
    read = {str(p) for kind, paths in files.items() if kind != "unparsed"
            for p in paths or []} - unparsed
    return read, unparsed


def _unread_source_is_material(unread):
    """True when unread source files outnumber the Python files read.

    A few JavaScript files beside a Python agent do not make its analysis
    incomplete; a TypeScript project with two Python scripts is one SafeAI
    has not analysed.
    """
    return unread["files"] > unread["python_files_read"]


def unread_source_sentence(completeness):
    """One sentence on source code left unread, or ``""`` when there is none."""
    unread = (completeness or {}).get("unread_source") or {}
    count = unread.get("files") or 0
    if not count:
        return ""
    types = sorted((unread.get("by_type") or {}).items(), key=lambda kv: (-kv[1], kv[0]))
    listed = ", ".join(f"{extension} {n}" for extension, n in types[:4])
    more = ", \u2026" if len(types) > 4 else ""
    read = unread.get("python_files_read") or 0
    return (
        f"{count} source {_plural(count, 'file')} not analysed: SafeAI's rules do not "
        f"cover {'this file type' if len(types) == 1 else 'these file types'} ({listed}{more}); "
        f"{read} Python {_plural(read, 'file')} read"
    )


def unrecognised_tools_sentence(completeness):
    """One sentence on execution no recognised tool accounts for, or ``""``."""
    record = (completeness or {}).get("unrecognised_tools") or {}
    calls = record.get("calls") or 0
    if not calls:
        return ""
    files = record.get("files") or 0
    more = ", \u2026" if calls > len(record.get("examples") or []) else ""
    return (
        f"no agent tool was recognised, but {calls} {_plural(calls, 'call')} in "
        f"{files} {_plural(files, 'file')} can run commands or code "
        f"({', '.join(record.get('examples') or [])}{more}); if this project defines "
        "its own tools, they are missing from the tool list"
    )


def script_tools_sentence(completeness):
    """One sentence on the tools listed from script files, or ``""`` for none."""
    record = (completeness or {}).get("script_tools") or {}
    count = record.get("tools") or 0
    if not count:
        return ""
    more = ", \u2026" if count > len(record.get("examples") or []) else ""
    return (
        f"{count} agent {_plural(count, 'tool')} found in JavaScript or TypeScript "
        f"({', '.join(record.get('examples') or [])}{more}), for review only: {_reached(record)}"
    )


def _reached(record):
    """How many listed script tools were followed to a call that matters."""
    count, reached = record["tools"], record.get("with_access") or 0
    if not reached:
        return f"what {'it' if count == 1 else 'they'} can do was not determined"
    who = "it" if count == 1 else f"{reached} of them"
    rest = "" if reached == count else ", and what the others can do was not determined"
    return (f"calls from {who} were followed to shell, file, network or code-running access, "
            f"which may not be all {'it' if reached == 1 else 'they'} can do{rest}")


#: Tools named in :func:`script_tools_sentence`; the report lists them all.
_SCRIPT_TOOL_EXAMPLES = 3


def _one_line(name, limit=60):
    """A name from scanned source, unable to add lines to a report."""
    text = " ".join(str(name or "").split())
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


def _script_tools_record(script_tools):
    """Count and first examples of ``report["script_tools"]``, or ``None``."""
    tools = (script_tools or {}).get("tools") or []
    if not tools:
        return None
    return {
        "tools": len(tools),
        "files": len({tool["file"] for tool in tools}),
        "with_access": sum(bool(tool.get("access")) for tool in tools),
        "examples": [
            f"{_one_line(tool.get('name')) or 'unnamed'} at {tool['file']}:{tool['line']}"
            for tool in tools[:_SCRIPT_TOOL_EXAMPLES]
        ],
    }


def analysis_gap(completeness):
    """What a score or status must be qualified with, or ``""`` for no gap."""
    if not completeness:
        return ""
    parts = []
    if completeness.get("status") != COMPLETE:
        parts.append(f"analysis is {completeness.get('status')}")
    unread = unread_source_sentence(completeness)
    if unread:
        parts.append(unread)
    unrecognised = unrecognised_tools_sentence(completeness)
    if unrecognised:
        parts.append(unrecognised)
    scripts = script_tools_sentence(completeness)
    if scripts:
        parts.append(scripts)
    return "; ".join(parts)


def build_analysis_completeness(report, unread_source=None, python_files_read=0,
                                unrecognised_tools=None, script_tools=None):
    """Say whether every collected file was read and analysed.

    ``complete`` means no stage failed on any file and unread source code
    does not outnumber the Python files read. It does not mean the
    analysis found everything: files of unsupported types are skipped by
    design (``skipped_files``), and static analysis has the limits the
    assurance boundary lists. ``incomplete`` means a file could not be
    read, a parser, component extractor or analyser plugin raised, a
    configuration file could not be parsed, or more source files were left
    unread, in languages SafeAI cannot analyse, than Python files were
    read. ``nothing_analysed`` means no file was read at all, so an
    absence of findings says nothing.

    ``unread_source`` (``extension -> count``) and ``python_files_read``
    come from the scan. They are recorded under ``unread_source`` whatever
    the status, so a smaller gap is stated too. A caller that passes no
    ``unread_source`` did not measure it, and the field is left out.

    ``unrecognised_tools`` (see :mod:`safeai.engine.unrecognised_tools`) is
    recorded when the scan passes one. It never changes the status: the
    files were read, and the calls may belong to no agent.

    ``script_tools`` (see :mod:`safeai.engine.script_tools`) is recorded as a
    count with examples when it lists a tool. It never changes the status
    either: listing a tool is not analysing it.

    Infrastructure-as-code files (Terraform, Kubernetes RBAC,
    CloudFormation, Serverless, Helm) are read by the IaC collectors, not
    the source loader, so they are counted from
    ``iac_correlations["files"]``: a Terraform-only project is analysed,
    not empty. An IaC file the collectors could not read or parse
    (``unparsed``) is collected but not read, as an ``iac_parsing``
    failure.

    Files intentionally withheld before being read (``source_excluded``)
    count as collected inputs, but not as files read.

    Deterministic: failures are sorted and carry no error text, which can
    hold host paths. The full text stays in ``report["diagnostics"]``.
    """
    report = report or {}
    failures = set()
    unread = set()
    excluded = set()
    for diagnostic in report.get("diagnostics") or []:
        if not isinstance(diagnostic, dict):
            continue
        stage = str(diagnostic.get("stage") or "unknown")
        path = diagnostic.get("file") or ""
        component = str(
            diagnostic.get("parser") or diagnostic.get("extractor")
            or diagnostic.get("analyzer") or ""
        )
        failures.add((path, stage, component))
        if stage == "source_read":
            unread.add(path)
        elif stage == "source_excluded":
            excluded.add(path)
    for finding in report.get("findings") or []:
        if isinstance(finding, dict) and finding.get("rule_id") in _PARSE_FAILURE_RULES:
            failures.add((finding.get("file") or "", "configuration_parsing",
                          finding["rule_id"]))

    iac_read, iac_unparsed = _iac_files(report)
    for path in iac_unparsed:
        failures.add((path, "iac_parsing", "iac"))

    collected = int(report.get("files_scanned") or 0) + len(iac_read) + len(iac_unparsed) + len(excluded)
    files_read = max(collected - len(unread) - len(iac_unparsed) - len(excluded), 0)
    unread_record = None
    if unread_source is not None:
        unread_record = {
            "files": sum(unread_source.values()),
            "by_type": dict(sorted(unread_source.items())),
            "python_files_read": python_files_read,
        }
    if files_read == 0:
        status = NOTHING_ANALYSED
    elif failures or (unread_record and _unread_source_is_material(unread_record)):
        status = INCOMPLETE
    else:
        status = COMPLETE
    completeness = {
        "status": status,
        "files_collected": collected,
        "files_read": files_read,
        "failures": [
            {"file": path, "stage": stage, "component": component}
            for path, stage, component in sorted(failures)
        ],
    }
    if unread_record is not None:
        completeness["unread_source"] = unread_record
    if unrecognised_tools:
        completeness["unrecognised_tools"] = unrecognised_tools
    script_record = _script_tools_record(script_tools)
    if script_record:
        completeness["script_tools"] = script_record
    return completeness


def _completeness_notes(report):
    completeness = report.get("analysis_completeness") or build_analysis_completeness(report)
    notes = []
    if completeness["status"] == NOTHING_ANALYSED:
        notes.append(
            "no file was read, so nothing was analysed; an absence of findings "
            "says nothing about this project"
        )
    unread = unread_source_sentence(completeness)
    if unread:
        notes.append(unread)
    unrecognised = unrecognised_tools_sentence(completeness)
    if unrecognised:
        notes.append(unrecognised)
    scripts = script_tools_sentence(completeness)
    if scripts:
        notes.append(scripts)
    by_stage = {}
    for failure in completeness["failures"]:
        by_stage.setdefault(failure["stage"], []).append(failure)
    wording = {
        "source_read": "could not be read and {verb} not analysed",
        "source_partial": "{verb} read in part: a notebook cell was skipped",
        "source_excluded": "{verb} skipped because the other hard-link paths could not be classified",
        "configuration_parsing": "{verb} analysed in part: invalid configuration fields were skipped",
        "component_extraction": "{verb} only partly analysed: a component extractor failed",
    }
    for stage, template in wording.items():
        files = sorted({f["file"] for f in by_stage.get(stage, [])})
        if not files:
            continue
        count = len(files)
        listed = ", ".join(files[:3]) + (", \u2026" if count > 3 else "")
        verb = "was" if count == 1 else "were"
        notes.append(f"{count} {_plural(count, 'file')} {template.format(verb=verb)}: {listed}")
    plugins = sorted({f["component"] for f in by_stage.get("analysis", [])})
    if plugins:
        notes.append(
            f"{len(plugins)} analyser {_plural(len(plugins), 'plugin')} failed and "
            f"reported nothing: {', '.join(plugins)}"
        )
    return notes


def _inferred_capabilities(report):
    """Return ``(count, sorted tool keys)`` for inferred access modes.

    An inferred access mode is a heuristic reading of what a tool can do,
    not a declared fact. Counting them tells a reader how much of the
    escalation output rests on inference.
    """
    count = 0
    tools = set()
    for entry in report.get("tool_surface") or []:
        if not isinstance(entry, dict):
            continue
        for capability in entry.get("capabilities") or []:
            if isinstance(capability, dict) and capability.get("inferred"):
                count += 1
                if entry.get("tool_key"):
                    tools.add(str(entry["tool_key"]))
    return count, sorted(tools)


def _inference_notes(report, count, tools):
    if not count:
        return []
    listed = ", ".join(tools[:3])
    suffix = ", …" if len(tools) > 3 else ""
    detail = f" on {listed}{suffix}" if listed else ""
    note = (
        f"{count} access {_plural(count, 'mode')} inferred from naming or usage "
        f"patterns rather than declared configuration{detail}; treat as "
        "indicative, not confirmed"
    )
    return [note]


def _attribution_notes(report):
    notes = []
    diff = report.get("capability_diff") or {}
    if diff and not diff.get("baseline_tool_attribution", True):
        notes.append(
            "the baseline predates per-tool attribution, so only combination "
            "escalations could be evaluated for this comparison"
        )
    unattributed = diff.get("unattributed") if isinstance(diff, dict) else None
    if isinstance(unattributed, dict):
        orphaned = len(unattributed.get("capabilities_added") or [])
        if orphaned:
            notes.append(
                f"{orphaned} {_plural(orphaned, 'capability')} could not be "
                "attributed to a named tool and are reported as unattributed"
            )
    return notes


def _mcp_assurance_notes(report):
    """Note MCP servers whose assurance level is lower than fully resolved."""
    notes = []
    servers = report.get("mcp_assets") or []
    external = []
    unresolved = []
    for srv in servers:
        if not isinstance(srv, dict):
            continue
        assurance = srv.get("assurance", "")
        name = srv.get("name") or srv.get("server") or "unknown"
        if assurance == "external-package":
            external.append(name)
        elif assurance == "unresolved-command":
            unresolved.append(name)
    if external:
        listed = ", ".join(sorted(external)[:3])
        suffix = ", …" if len(external) > 3 else ""
        notes.append(
            f"{len(external)} MCP {_plural(len(external), 'server')} reference"
            f" external packages (not scanned): {listed}{suffix}; capability "
            "surface is reported from configuration only, not from source"
        )
    if unresolved:
        listed = ", ".join(sorted(unresolved)[:3])
        suffix = ", …" if len(unresolved) > 3 else ""
        notes.append(
            f"{len(unresolved)} MCP {_plural(len(unresolved), 'server')} command"
            f" could not be resolved locally: {listed}{suffix}; capability "
            "surface may be incomplete"
        )
    return notes


def _iac_assurance_notes(report):
    """State what IaC authority evidence was (and was not) inspected.

    Repository IaC is declared-grant evidence, never proof of deployed
    permission — the note says which files fed the correlation, what
    was skipped, and that all IaC output is review-only.
    """
    iac = report.get("iac_correlations")
    if not isinstance(iac, dict):
        return []
    files = iac.get("files") or {}
    inspected = sorted({rel for key in ("terraform", "kubernetes_rbac", "cloudformation",
                                        "serverless", "helm")
                        for rel in files.get(key) or []})
    unparsed = sorted(set(files.get("unparsed") or []))
    counts = iac.get("counts") or {}
    if not inspected and not unparsed and not counts.get("grants"):
        return []
    notes = []
    if inspected:
        notes.append(
            f"IaC authority evidence read from {len(inspected)} "
            f"{_plural(len(inspected), 'file')} "
            f"({counts.get('grants', 0)} grants); repository grants are "
            "declared-grant evidence only, not proof of deployed permission, "
            "and all IaC output is review-only")
    if unparsed:
        notes.append(
            f"{len(unparsed)} {_plural(len(unparsed), 'file')} with IaC "
            "content could not be parsed and were excluded from authority "
            "correlation")
    return notes


def build_assurance_boundary(report):
    """Return the assurance boundary for ``report``.

    The result is deterministic: every list is ordered, and no value
    derives from wall-clock time, iteration order, or the host machine.
    """
    report = report or {}
    inferred_count, inferred_tools = _inferred_capabilities(report)

    coverage_notes = []
    coverage_notes.extend(_completeness_notes(report))
    coverage_notes.extend(_skipped_notes(report))
    coverage_notes.extend(_parse_failure_notes(report))
    coverage_notes.extend(_inference_notes(report, inferred_count, inferred_tools))
    coverage_notes.extend(_attribution_notes(report))
    coverage_notes.extend(_mcp_assurance_notes(report))
    coverage_notes.extend(_iac_assurance_notes(report))
    if not coverage_notes:
        coverage_notes.append(
            "no files were skipped, no configuration failed to parse, and no "
            "access mode was inferred in this scan"
        )

    # Telemetry transparency: reflect whether opt-in telemetry was active
    try:
        from safeai.telemetry.config import is_telemetry_enabled
        telemetry_active = is_telemetry_enabled()
    except Exception:
        telemetry_active = False

    return {
        "schema_version": _SCHEMA_VERSION,
        "verified_statically": list(VERIFIED_STATICALLY),
        "not_verifiable_statically": list(NOT_VERIFIABLE_STATICALLY),
        "coverage_notes": coverage_notes,
        "analysis_completeness": (
            report.get("analysis_completeness") or build_analysis_completeness(report)
        ),
        "inferred_value_count": inferred_count,
        "summary": BOUNDARY_SENTENCE,
        "telemetry_active": telemetry_active,
    }
