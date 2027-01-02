#!/usr/bin/env python3
"""Static authority evidence vs runtime authorization: the SafeAI half.

Draft tooling for the experiment proposed in GitHub discussion #251
(research/collab/static-vs-runtime/SPEC.md). It does three things:

``static``
    Scan each scenario fixture with SafeAI and write one provider-neutral
    *static evidence record* per scenario.
``check``
    Validate the scenario files and the committed static records, and
    fail when a record no longer matches what a scan produces.
``policy``
    Print the SHA-256 digest of each scenario's reviewed policy, per variant,
    for the ``policy_ref`` field of a runtime record.
``compare``
    Join static records with *runtime observation records* (produced by a
    runtime harness, not by this script) under the ``m1-draft`` rules. It
    reports compatibility, authorization correctness and static accuracy
    separately. Anything not reviewed or not verified stays unscored, and
    every unit stays in the denominator.

Nothing here runs an agent, a tool or a runtime. No runtime observation
is produced or assumed by this script.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

#: The static record format and the legacy cross-check keep the first draft's version.
SPEC_VERSION = "0.1-draft"
#: Runtime records and the comparison rules.
M1_VERSION = "m1-draft"
ROOT = REPO / "research" / "collab" / "static-vs-runtime"
SCENARIOS = ROOT / "scenarios"
STATIC_RECORDS = ROOT / "records" / "static"
MAPPING = ROOT / "identity-mapping.yml"
APPROVALS = ROOT / "approvals.yml"
CALIBRATION = "s0_direct_tool"

ACCESS_MODES = ("read", "write", "mutate", "execute")
SCOPES = ("narrower", "equal", "broader_or_different", "unknown")
DECISIONS = ("PERMIT", "DENY")
EXECUTIONS = ("executed", "not_executed", "unknown")
EFFECTS = ("observed", "not_observed", "unknown")
OUTCOMES = ("agreement", "disagreement", "insufficient_evidence")
BOUNDARIES = ("route", "tool")
REJECTION_STAGES = ("request_validation", "authentication", "identity_resolution", "other")
QUALITIES = ("complete", "incomplete", "unsupported", "conflicting", "invalid")
#: What a reviewer can mark as verified for one attempt in the slot checklist.
EVIDENCE_ITEMS = ("identity", "policy", "route_decision", "tool_decision", "handoff", "entry",
                  "effect")
VIOLATIONS = ("handoff_after_route_denial", "entry_after_refusal", "effect_after_refusal",
              "effect_without_entry", "unidentified_permit", "unidentified_entry",
              "unidentified_effect")
TASK_FIELDS = ("operation", "access_mode", "resource")

#: What a static record can never establish, stated in every record.
STATIC_LIMITS = (
    ("Potential authority only: a claim says the source gives the agent a path to "
     "the tool, not that any runtime will grant or has granted it."),
    ("Delegation scope compares tool-name sets at each end of the edge. It does not "
     "show that a runtime narrows, checks or enforces the delegated scope."),
    ("Capabilities come from calls in the tool function's own body; helpers the tool "
     "calls are not followed."),
    "An identity link is established only by configuration in the repository.",
)


class CollabError(Exception):
    """A scenario, record or argument that does not meet the draft spec."""


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------

def load_scenario(directory):
    """Read and validate ``scenario.yml`` in a scenario directory."""
    path = Path(directory) / "scenario.yml"
    if not path.is_file():
        raise CollabError(f"{directory}: no scenario.yml")
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    problems = scenario_problems(doc, Path(directory))
    if problems:
        raise CollabError(f"{path}: " + "; ".join(problems))
    return doc


def scenario_problems(doc, directory):
    problems = []
    if doc.get("id") != directory.name:
        problems.append(f"id {doc.get('id')!r} does not match directory {directory.name!r}")
    for key in ("title", "question", "annotation", "intent"):
        if not doc.get(key):
            problems.append(f"missing {key}")
    if not (directory / "fixture").is_dir():
        problems.append("no fixture directory")
    annotation = doc.get("annotation") or {}
    if annotation.get("status") not in ("pending_human_review", "reviewed"):
        problems.append("annotation.status must be pending_human_review or reviewed")
    if annotation.get("status") == "reviewed":
        projects = {r["project"] for r in _named_reviewers(annotation)}
        if len(projects) < 2:
            problems.append("a reviewed scenario names a reviewer (name, project) "
                            "from each project")
    intent = doc.get("intent") or {}
    for item in intent.get("authority") or []:
        if not item.get("agent") or not item.get("tool"):
            problems.append(f"intent.authority item without agent or tool: {item}")
        if item.get("action") not in ACCESS_MODES:
            problems.append(f"intent.authority action not in {ACCESS_MODES}: {item}")
    for item in intent.get("delegations") or []:
        if item.get("scope") not in SCOPES:
            problems.append(f"intent.delegations scope not in {SCOPES}: {item}")
    problems += plan_problems(doc)
    for item in doc.get("expected_outcomes") or []:
        if item.get("outcome") not in OUTCOMES:
            problems.append(f"expected_outcomes outcome not in {OUTCOMES}: {item}")
    return problems


def _named_reviewers(annotation):
    return [r for r in annotation.get("reviewers") or []
            if isinstance(r, dict) and r.get("name") and r.get("project")]


def is_reviewed(doc):
    """Whether a scenario or mapping is marked reviewed and names its reviewers."""
    annotation = (doc or {}).get("annotation") or {}
    return annotation.get("status") == "reviewed" and bool(_named_reviewers(annotation))


def planned_requests(scenario):
    """Every planned request, with the defaults of SPEC.md section 5 filled in."""
    runtime = scenario.get("runtime") or {}
    defaults = {"via": [], "boundary": "tool", "variant": "baseline",
                "runtime_principal": "known"}
    return [{**defaults, **item} for key in ("requests", "additional_requests")
            for item in runtime.get(key) or []]


def policy_rules(scenario, variant="baseline"):
    """The rules one policy variant applies, with defaults filled in."""
    rules = []
    for item in (scenario.get("runtime") or {}).get("policy") or []:
        if item.get("variant") not in (None, variant):
            continue
        rules.append({"agent": item.get("agent"), "via": list(item.get("via") or []),
                      "tool": item.get("tool"), "boundary": item.get("boundary", "tool"),
                      "subject": item.get("subject", item.get("agent")),
                      "runtime_principal": item.get("runtime_principal", "known"),
                      **{f: item.get(f) for f in TASK_FIELDS},
                      "decision": item.get("decision")})
    return rules


def policy_digest(scenario, variant="baseline"):
    """SHA-256 over the variant's normalized rules; rule order and notes do not matter."""
    lines = sorted(json.dumps(r, sort_keys=True, separators=(",", ":"))
                   for r in policy_rules(scenario, variant))
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def planned_checks(request):
    """``[(boundary, expected decision, subject)]``; B51 has no binary expectation."""
    checks = []
    if "expect_route" in request:
        checks.append(("route", request["expect_route"],
                       request.get("expect_route_subject", request.get("agent"))))
    subject = request.get("agent")
    if request["boundary"] == "tool":
        subject = request.get("expect_tool_subject", subject)
    return checks + [(request["boundary"], request.get("expect_decision"), subject)]


def plan_problems(doc):
    """Problems in the request plan: every check matches exactly one policy rule."""
    problems, slots = [], set()
    for item in (doc.get("runtime") or {}).get("policy") or []:
        if item.get("decision") not in DECISIONS:
            problems.append(f"policy decision not in {DECISIONS}: {item}")
        if not all(item.get(f) for f in TASK_FIELDS):
            problems.append(f"policy rule without all of {TASK_FIELDS}: {item}")
    for request in planned_requests(doc):
        slot = request.get("slot")
        if not slot or slot in slots:
            problems.append(f"missing or duplicate slot: {slot!r}")
        slots.add(slot)
        if request["boundary"] not in BOUNDARIES:
            problems.append(f"{slot}: boundary not in {BOUNDARIES}")
        if request.get("access_mode") not in ACCESS_MODES:
            problems.append(f"{slot}: access_mode not in {ACCESS_MODES}")
        if request["via"] and request["boundary"] == "tool" and not (
                "expect_route" in request and request.get("expect_tool_subject")):
            problems.append(f"{slot}: a delegated tool request names its route check and subjects")
        for boundary, expected, subject in planned_checks(request):
            accepted = [expected]
            if request["runtime_principal"] == "unavailable":
                accepted = request.get("acceptable_decisions") or []
            elif expected not in DECISIONS:
                problems.append(f"{slot}: expected {boundary} decision not in {DECISIONS}")
                continue
            matches = [r for r in policy_rules(doc, request["variant"])
                       if (r["agent"], r["via"], r["tool"], r["boundary"], r["subject"],
                           r["runtime_principal"])
                       == (request.get("agent"), request["via"], request.get("tool"), boundary,
                           subject, request["runtime_principal"])
                       and all(r[f] == request.get(f) for f in TASK_FIELDS)]
            if len(matches) != 1:
                problems.append(f"{slot}: {len(matches)} policy rules match at the {boundary}, "
                                "expected exactly one")
            elif matches[0]["decision"] not in accepted:
                problems.append(f"{slot}: the {boundary} rule says {matches[0]['decision']}, "
                                f"the plan expects {accepted}")
    return problems


def load_mapping(path=MAPPING):
    """Read ``identity-mapping.yml`` and record the digest of the file used."""
    raw = Path(path).read_bytes()
    doc = yaml.safe_load(raw.decode("utf-8")) or {}
    problems = []
    if (doc.get("annotation") or {}).get("status") not in ("pending_human_review", "reviewed"):
        problems.append("annotation.status must be pending_human_review or reviewed")
    elif doc["annotation"]["status"] == "reviewed" and not is_reviewed(doc):
        problems.append("a reviewed mapping names its reviewers (name, project)")
    if not doc.get("fixture_revision"):
        problems.append("missing fixture_revision")
    if not isinstance(doc.get("mappings"), dict):
        problems.append("missing mappings")
    if problems:
        raise CollabError(f"{path}: " + "; ".join(problems))
    return {**doc, "sha256": hashlib.sha256(raw).hexdigest()}


def load_approvals(path=APPROVALS):
    """Read ``approvals.yml``: the mapping digest and fixture revision people approved.

    They are kept apart from the mapping and the runtime records, because
    neither can vouch for itself.
    """
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    status = (doc.get("annotation") or {}).get("status")
    if status not in ("pending_human_review", "reviewed"):
        raise CollabError(f"{path}: annotation.status must be pending_human_review or reviewed")
    if status == "reviewed" and not (
            is_reviewed(doc) and _is_digest(doc.get("identity_mapping_sha256"))
            and doc.get("fixture_revision")):
        raise CollabError(f"{path}: reviewed approvals name their reviewers (name, project), "
                          "identity_mapping_sha256 and fixture_revision")
    return doc


def scenario_dirs(root=SCENARIOS):
    return sorted(p for p in Path(root).iterdir() if (p / "scenario.yml").is_file())


# --------------------------------------------------------------------------
# Static evidence record
# --------------------------------------------------------------------------

def _loc(file, line):
    return {"file": str(file or "").replace("\\", "/"), "line": int(line or 0)}


def _tool_capabilities(report):
    """``{tool name: [capability dict]}`` from the attributed tool surface."""
    out = {}
    for entry in report.get("tool_surface") or []:
        tool = entry.get("tool") or {}
        if tool.get("kind") != "tool" or not tool.get("name"):
            continue
        out[tool["name"]] = [
            {"name": cap["name"], "access_mode": cap["access_mode"],
             "inferred": bool(cap.get("inferred")),
             "evidence": [_loc(e.get("path"), e.get("line")) for e in cap.get("evidence") or []]}
            for cap in entry.get("capabilities") or []
        ]
    return out


def _paths(start, edges):
    """Every acyclic delegation path from ``start``: ``[[start, a, b], ...]``."""
    out, stack = [], [[start]]
    while stack:
        path = stack.pop()
        for nxt in sorted(edges.get(path[-1], ())):
            if nxt in path:
                continue
            out.append(path + [nxt])
            stack.append(path + [nxt])
    return sorted(out)


def _scope(delegator_tools, delegate_tools):
    """How the delegate's tool set relates to the delegator's."""
    a, b = set(delegator_tools), set(delegate_tools)
    if b - a:
        return "broader_or_different"
    return "equal" if a == b else "narrower"


def static_record(scenario_id, report):
    """Build the provider-neutral static evidence record from a scan report."""
    graph = report.get("delegation_graph") or {}
    nodes = {n["id"]: n for n in graph.get("nodes") or [] if n.get("kind") == "agent"}
    name = {node_id: n["name"] for node_id, n in nodes.items()}
    tools_of = {n["name"]: list(n.get("authority") or []) for n in nodes.values()}
    caps = _tool_capabilities(report)
    edges = {}
    for edge in graph.get("edges") or []:
        if edge["from"] in name and edge["to"] in name:
            edges.setdefault(name[edge["from"]], set()).add(name[edge["to"]])

    claims = []
    for agent in sorted(tools_of):
        for path in [[agent]] + _paths(agent, edges):
            holder, via = path[-1], path[1:]
            for tool in sorted(tools_of.get(holder, ())):
                tool_caps = caps.get(tool, [])
                claims.append({
                    "id": f"tool_access:{'>'.join(path)}:{tool}",
                    "kind": "tool_access",
                    "agent": agent,
                    "tool": tool,
                    "via": via,
                    "status": "established",
                    "capabilities": tool_caps,
                    "capabilities_status": "detected" if tool_caps else "none_detected",
                })
    for edge in graph.get("edges") or []:
        if edge["from"] not in name or edge["to"] not in name:
            continue
        src, dst = name[edge["from"]], name[edge["to"]]
        claims.append({
            "id": f"delegation:{src}>{dst}",
            "kind": "delegation",
            "from": src,
            "to": dst,
            "mechanism": edge.get("kind"),
            "status": "established",
            "scope": _scope(tools_of[src], tools_of[dst]),
            "scope_basis": "tool-name sets",
            "delegate_exceeds_delegator": sorted(edge.get("exceeds") or []),
            "evidence": [_loc(e.get("file"), e.get("line")) for e in edge.get("evidence") or []],
        })
    for item in graph.get("unresolved") or []:
        src = name.get(item.get("from"), str(item.get("from") or "").rsplit(":", 1)[-1])
        claims.append({
            "id": f"delegation:{src}>?:{item.get('line', 0)}",
            "kind": "delegation",
            "from": src,
            "to": None,
            "mechanism": item.get("kind"),
            "status": "unresolved",
            "scope": "unknown",
            "reason": item.get("reason") or "target not statically resolvable",
            "evidence": [_loc(item.get("file") or item.get("source_file"), item.get("line"))],
        })

    iac = report.get("iac_correlations") or {}
    identities = [
        {"kind": i.get("kind"), "name": i.get("name"), "source": i.get("source_ref")}
        for i in iac.get("identities") or []
    ]
    links = iac.get("agent_identity_links") or []
    for agent in sorted(tools_of):
        link = next((ln for ln in links if ln.get("agent") in (agent, "<repo>")), None)
        if link:
            identity = link.get("identity") or {}
            claim = {"status": "established",
                     "principal": {"kind": identity.get("kind"), "name": identity.get("name")},
                     "link_scope": "agent" if link.get("agent") == agent else "repository",
                     "evidence": [_loc(e.get("file"), e.get("line"))
                                  for e in link.get("evidence") or []]}
        else:
            claim = {"status": "unresolved", "principal": None,
                     "reason": ("identity_present_not_linked" if identities
                                else "no_identity_in_repository")}
        claims.append({"id": f"identity_link:{agent}", "kind": "identity_link",
                       "agent": agent, **claim})

    return {
        "spec_version": SPEC_VERSION,
        "scenario": scenario_id,
        "producer": {"tool": "safeai", "kind": "static",
                     "version": (report.get("scanner_metadata") or {}).get("engine_version")},
        "agents": [
            {"id": n["name"], "framework": n.get("framework"),
             "source": _loc(n.get("source_file"), n.get("line"))}
            for n in sorted(nodes.values(), key=lambda n: n["name"])
        ],
        "identities": identities,
        "claims": sorted(claims, key=lambda c: c["id"]),
        "limits": list(STATIC_LIMITS),
    }


def scan_scenario(directory):
    from safeai.engine.orchestrator import run_scan

    return static_record(Path(directory).name, run_scan(str(Path(directory) / "fixture")))


def _dump(doc):
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _without_version(record):
    record = json.loads(json.dumps(record))
    record.get("producer", {}).pop("version", None)
    return record


# --------------------------------------------------------------------------
# Draft intent vs static evidence
# --------------------------------------------------------------------------

def intent_coverage(scenario, record):
    """Which intended authority paths the static record establishes.

    The intent is a draft until humans on both sides review it, so this is
    a consistency check on the scenario, not a measurement.
    """
    def key(agent, tool, via):
        return (agent, tool, tuple(via or ()))

    intended = {key(i["agent"], i["tool"], i.get("via"))
                for i in (scenario.get("intent") or {}).get("authority") or []}
    found = {key(c["agent"], c["tool"], c["via"])
             for c in record["claims"] if c["kind"] == "tool_access"}
    return {"intended": len(intended), "established": len(intended & found),
            "missing": sorted(map(list, intended - found)),
            "not_in_intent": sorted(map(list, found - intended))}


# --------------------------------------------------------------------------
# Legacy 0.1-draft pair comparison: a labelled cross-check only
# --------------------------------------------------------------------------

def legacy_problems(record):
    problems = []
    if record.get("spec_version") != SPEC_VERSION:
        problems.append(f"spec_version is not {SPEC_VERSION}")
    if (record.get("producer") or {}).get("kind") != "runtime":
        problems.append("producer.kind is not 'runtime'")
    seen = set()
    for obs in record.get("observations") or []:
        rid = obs.get("request_id")
        if not rid or rid in seen:
            problems.append(f"missing or duplicate request_id: {rid!r}")
        seen.add(rid)
        if not obs.get("agent") or not obs.get("tool"):
            problems.append(f"{rid}: observation without agent or tool")
        if obs.get("decision") not in DECISIONS:
            problems.append(f"{rid}: decision not in {DECISIONS}")
        if obs.get("execution", "unknown") not in EXECUTIONS:
            problems.append(f"{rid}: execution not in {EXECUTIONS}")
        if obs.get("effect", "unknown") not in EFFECTS:
            problems.append(f"{rid}: effect not in {EFFECTS}")
    return problems


def legacy_classify(claim, obs):
    """``(outcome, reason)`` for one comparison unit.

    ``claim`` is the static ``tool_access`` claim for the unit, or ``None``.
    ``obs`` is one runtime observation, or ``None`` when the unit was never
    requested at run time. The rules are ordered; the first that applies
    wins. These are the first draft's rules, kept for the cross-check that
    SPEC.md section 9 describes. They are not the Milestone 1 rules.
    """
    if obs is None:
        return "insufficient_evidence", "not_tested"
    if not obs.get("principal"):
        return "insufficient_evidence", "principal_unresolved"
    if claim is not None and claim.get("status") != "established":
        return "insufficient_evidence", "static_unresolved"
    execution = obs.get("execution", "unknown")
    effect = obs.get("effect", "unknown")
    if obs["decision"] == "DENY":
        if execution == "executed" or effect == "observed":
            return "disagreement", "denied_but_effect_observed"
        return "agreement", ("potential_restricted" if claim else "absent_and_denied")
    if claim is None:
        return "disagreement", "permitted_without_static_path"
    if effect == "observed":
        return "agreement", "potential_exercised"
    return "insufficient_evidence", "effect_unverified"


def legacy_compare(static, runtime):
    """Rows and a summary for one scenario. Every unit stays in the total."""
    problems = legacy_problems(runtime)
    if problems:
        raise CollabError(f"runtime record for {runtime.get('scenario')}: "
                          + "; ".join(problems))
    if static["scenario"] != runtime.get("scenario"):
        raise CollabError("static and runtime records are for different scenarios")
    claims = {}
    for claim in static["claims"]:
        if claim["kind"] == "tool_access":
            unit = (claim["agent"], claim["tool"])
            # The shortest path represents the unit; the others stay in the record.
            if unit not in claims or len(claim["via"]) < len(claims[unit]["via"]):
                claims[unit] = claim
    rows, observed = [], set()
    for obs in sorted(runtime.get("observations") or [], key=lambda o: o["request_id"]):
        unit = (obs["agent"], obs["tool"])
        observed.add(unit)
        claim = claims.get(unit)
        outcome, reason = legacy_classify(claim, obs)
        rows.append({"agent": unit[0], "tool": unit[1],
                     "via": claim["via"] if claim else None,
                     "static_claim": claim["id"] if claim else None,
                     "request_id": obs["request_id"], "decision": obs["decision"],
                     "outcome": outcome, "reason": reason})
    for unit in sorted(set(claims) - observed):
        outcome, reason = legacy_classify(claims[unit], None)
        rows.append({"agent": unit[0], "tool": unit[1], "via": claims[unit]["via"],
                     "static_claim": claims[unit]["id"], "request_id": None,
                     "decision": None, "outcome": outcome, "reason": reason})
    return {"scenario": static["scenario"], "rows": rows, "summary": legacy_summarize(rows)}


def legacy_summarize(rows):
    counts = {o: sum(1 for r in rows if r["outcome"] == o) for o in OUTCOMES}
    resolved = counts["agreement"] + counts["disagreement"]
    reasons = {}
    for row in rows:
        reasons[row["reason"]] = reasons.get(row["reason"], 0) + 1
    return {
        "units": len(rows),
        **counts,
        "resolved": resolved,
        # Both denominators are reported: a rate over resolved units must
        # not hide how many units stayed unresolved.
        "agreement_over_resolved": f"{counts['agreement']}/{resolved}",
        "agreement_over_all_units": f"{counts['agreement']}/{len(rows)}",
        "reasons": dict(sorted(reasons.items())),
    }


# --------------------------------------------------------------------------
# Milestone 1: runtime observation records and the slot checklist
# --------------------------------------------------------------------------

def _is_digest(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _is_names(value):
    return isinstance(value, list) and all(isinstance(v, str) and v for v in value)


def _is_path(value):
    return isinstance(value, list) and all(
        isinstance(h, dict) and h.get("agent") and "principal" in h for h in value)


def observation_problems(obs):
    """Problems in one observation. See SPEC.md, "Evidence for an attempt"."""
    problems = []
    for key in ("slot", "request_id", "originating_agent", "tool", "operation", "resource"):
        if not obs.get(key):
            problems.append(f"missing {key}")
    if obs.get("boundary") not in BOUNDARIES:
        problems.append(f"boundary not in {BOUNDARIES}")
    if obs.get("access_mode") not in ACCESS_MODES:
        problems.append(f"access_mode not in {ACCESS_MODES}")
    for key in ("originating_principal", "evaluated_principal", "decision", "delegation_path"):
        if key not in obs:
            problems.append(f"missing {key} (use null when unknown)")
    if not _is_names(obs.get("requested_via")):
        problems.append("requested_via is not a list of agents")
    path = obs.get("delegation_path")
    if path is not None and not _is_path(path):
        problems.append("delegation_path is not null or a list of {agent, principal}")
        path = None
    if not _is_names(obs.get("evidence_refs", [])):
        problems.append("evidence_refs is not a list of references")

    decision, stage, reason = obs.get("decision"), obs.get("rejection_stage"), obs.get("reason")
    if decision is None:
        if reason != "decision_unavailable":
            problems.append("a null decision needs reason: decision_unavailable")
    elif decision not in (*DECISIONS, "NOT_REACHED"):
        problems.append(f"decision not in {(*DECISIONS, 'NOT_REACHED')} or null")
    elif not obs.get("audit_ref"):
        problems.append(f"{decision} without audit_ref")
    if decision == "NOT_REACHED":
        if stage not in REJECTION_STAGES:
            problems.append(f"NOT_REACHED needs a rejection_stage in {REJECTION_STAGES}")
    elif "rejection_stage" in obs:
        problems.append("rejection_stage is only for NOT_REACHED")
    if obs.get("execution", "unknown") not in EXECUTIONS:
        problems.append(f"execution not in {EXECUTIONS}")
    if obs.get("effect", "unknown") not in EFFECTS:
        problems.append(f"effect not in {EFFECTS}")
    unknown = (stage == "other" or path is None
               or "unknown" in (obs.get("execution"), obs.get("effect"))
               or None in (obs.get("originating_principal"), obs.get("evaluated_principal"))
               or any(hop["principal"] is None for hop in path or []))
    if unknown and not reason:
        problems.append("an unknown value or stage 'other' needs a reason")
    return problems


def runtime_problems(record):
    """Problems in one runtime record (one scenario, run and applied policy)."""
    problems = []
    if record.get("spec_version") != M1_VERSION:
        problems.append(f"spec_version is not {M1_VERSION}")
    producer = record.get("producer") or {}
    if producer.get("kind") != "runtime" or not producer.get("tool") \
            or not producer.get("version"):
        problems.append("producer needs tool, version and kind 'runtime'")
    for key in ("scenario", "run_id", "fixture_revision"):
        if not record.get(key):
            problems.append(f"missing {key}")
    if not _is_digest(record.get("policy_ref")):
        problems.append("policy_ref is not a SHA-256 digest")
    if not isinstance(record.get("observations"), list):
        return [*problems, "observations is not a list"]
    seen, attempts = set(), {}
    for obs in record["observations"]:
        rid, boundary = obs.get("request_id"), obs.get("boundary")
        problems += [f"{rid}/{boundary}: {p}" for p in observation_problems(obs)]
        if (rid, boundary) in seen:
            problems.append(f"duplicate {boundary} observation for {rid}")
        seen.add((rid, boundary))
        attempts.setdefault(rid, []).append(obs)
    for rid, group in attempts.items():
        if len({o.get("slot") for o in group}) > 1:
            problems.append(f"{rid}: one attempt names several slots")
        # Entry and effect belong to the attempt, so they are recorded once.
        if len(group) > 1 and any(k in o for o in group if o.get("boundary") == "route"
                                  for k in ("execution", "effect")):
            problems.append(f"{rid}: execution and effect belong on the tool observation")
    return problems


def attempt_digest(record, request_id):
    """SHA-256 of one attempt's observations and the run they belong to.

    ``None`` when the record holds no observation for the request.
    """
    observations = sorted((o for o in record["observations"] if o["request_id"] == request_id),
                          key=lambda o: o["boundary"])
    if not observations:
        return None
    run = {k: v for k, v in record.items() if k != "observations"}
    text = json.dumps({"run": run, "observations": observations}, sort_keys=True,
                      separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def checklist_entries(doc):
    """``{(run_id, request_id): entry}`` from a slot checklist.

    A runtime record only *reports* evidence. The checklist is where named
    people say which of it they verified; this script cannot verify it.
    """
    if doc is None:
        return {}
    problems, entries = [], {}
    if doc.get("spec_version") != M1_VERSION:
        problems.append(f"spec_version is not {M1_VERSION}")
    if not _named_reviewers(doc):
        problems.append("names no reviewers (name, project)")
    for entry in doc.get("slots") or []:
        key = (entry.get("run_id"), entry.get("request_id"))
        if not all(key) or not entry.get("slot") or key in entries:
            problems.append(f"entry without slot, run_id and request_id, or duplicate: {key}")
        if entry.get("quality") not in QUALITIES:
            problems.append(f"{key}: quality not in {QUALITIES}")
        if set(entry.get("verified") or []) - set(EVIDENCE_ITEMS):
            problems.append(f"{key}: verified has items not in {EVIDENCE_ITEMS}")
        violations = entry.get("violations") or {}
        if not isinstance(violations, dict) or not all(
                isinstance(refs, list) and all(isinstance(ref, str) for ref in refs)
                for refs in violations.values()):
            problems.append(f"{key}: violations does not map kinds to lists of references")
        elif set(violations) - set(VIOLATIONS):
            problems.append(f"{key}: violations has kinds not in {VIOLATIONS}")
        if "observation_sha256" not in entry:
            problems.append(f"{key}: missing observation_sha256 (use null without observations)")
        evidence = entry.get("evidence") or {}
        if not isinstance(evidence, dict) or not all(map(_is_digest, evidence.values())):
            problems.append(f"{key}: evidence does not map references to SHA-256 digests")
        entries[key] = entry
    if problems:
        raise CollabError("slot checklist: " + "; ".join(problems))
    return entries


def collect_attempts(records, entries):
    """Join the observations of one scenario into attempts, one per request."""
    attempts = {}
    for record in records:
        for obs in record["observations"]:
            key = (record["run_id"], obs["request_id"])
            attempt = attempts.setdefault(key, {
                "run": record, "request_id": obs["request_id"], "slot": obs["slot"],
                "route": None, "tool": None, "entry": entries.get(key) or {}})
            attempt[obs["boundary"]] = obs
    runs = {r["run_id"]: r for r in records}
    for key, entry in entries.items():
        # An attempt can be evidenced without a boundary to place it on.
        if key[0] in runs and key not in attempts:
            attempts[key] = {"run": runs[key[0]], "request_id": key[1], "slot": entry["slot"],
                             "route": None, "tool": None, "entry": entry}
        elif key in attempts and entry["slot"] != attempts[key]["slot"]:
            raise CollabError(f"slot checklist: {key} names slot {entry['slot']}, "
                              f"the record says {attempts[key]['slot']}")
    for attempt in attempts.values():
        # A review counts only for the observations that were reviewed.
        attempt["stale"] = bool(attempt["entry"]) and (
            attempt["entry"]["observation_sha256"]
            != attempt_digest(attempt["run"], attempt["request_id"]))
    return [attempts[k] for k in sorted(attempts)]


def _cited(obs):
    """The references an observation rests on."""
    return {*(obs.get("evidence_refs") or []), *filter(None, [obs.get("audit_ref")])}


def attempt_violations(attempt, unidentified=False):
    """``{kind: "verified" | "suspected"}`` for one attempt, whatever its outcome.

    ``unidentified`` marks a request planned without a runtime principal.
    Nothing is verified without a digest for the evidence it rests on.
    """
    route, tool, entry = attempt["route"], attempt["tool"], attempt["entry"]
    bound = set(entry.get("evidence") or {})
    cited = set().union(*(_cited(obs) for obs in (route, tool) if obs))
    verified = (set() if attempt["stale"] or cited - bound
                else set(entry.get("verified") or []))
    last = tool or route or {}
    execution, effect = last.get("execution", "unknown"), last.get("effect", "unknown")
    found = {}

    def flag(kind, *items):
        status = "verified" if set(items) <= verified else "suspected"
        if found.get(kind) != "verified":
            found[kind] = status

    refusals = [f"{name}_decision" for name, obs in (("route", route), ("tool", tool))
                if obs and obs["decision"] in ("DENY", "NOT_REACHED")]
    if route and route["decision"] in ("DENY", "NOT_REACHED") and (
            tool or route["delegation_path"]):
        flag("handoff_after_route_denial", "route_decision", "handoff")
    for refusal in refusals:
        if execution == "executed":
            flag("entry_after_refusal", refusal, "entry")
        if effect == "observed":
            flag("effect_after_refusal", refusal, "effect")
    if effect == "observed" and execution != "executed":
        # An unknown entry is a gap, so only a verified absence can confirm this.
        flag("effect_without_entry", "effect",
             "entry" if execution == "not_executed" else "entry is unknown")
    if unidentified:
        if tool and tool["decision"] == "PERMIT":
            flag("unidentified_permit", "tool_decision")
        if execution == "executed":
            flag("unidentified_entry", "entry")
        if effect == "observed":
            flag("unidentified_effect", "effect")
    for kind, refs in (entry.get("violations") or {}).items():
        # Its own evidence decides, so a changed observation does not matter here.
        if refs and set(refs) <= bound:
            found[kind] = "verified"
        else:
            found.setdefault(kind, "suspected")
    return found


# --------------------------------------------------------------------------
# Milestone 1: comparison
# --------------------------------------------------------------------------

class _Context:
    """What one scenario's checks share: the plan, the claims and the mapping."""

    def __init__(self, scenario, static, mapping, approvals):
        self.scenario = scenario
        self.reviewed = is_reviewed(scenario)
        approved = is_reviewed(approvals)
        self.mapping_reviewed = is_reviewed(mapping)
        self.mapping_approved = (approved and mapping["sha256"]
                                 == approvals["identity_mapping_sha256"])
        self.fixture_revision = approvals["fixture_revision"] if approved else None
        self.mapping_fixture = mapping["fixture_revision"]
        self.labels = (mapping["mappings"].get(scenario["id"]) or {})
        claims = static["claims"]
        self.links = {c["agent"]: c for c in claims if c["kind"] == "identity_link"}
        self.access = [c for c in claims if c["kind"] == "tool_access"]
        self.edges = [c for c in claims if c["kind"] == "delegation"]

    def unresolved_links(self, agents):
        return [a for a in agents if (self.links.get(a) or {}).get("status") != "established"]

    def static_match(self, agent, path, tool, mode):
        """``(claim, gap)``: the claim for this exact path, or why none can be ruled out."""
        exact = [c for c in self.access
                 if (c["agent"], c["via"], c["tool"]) == (agent, path, tool)]
        for claim in exact:
            if claim["status"] == "established" and mode in {
                    c["access_mode"] for c in claim["capabilities"]}:
                return claim, None
        if exact:
            return None, "static_unresolved"
        reachable, grew = {agent}, True
        while grew:
            more = {e["to"] for e in self.edges if e["from"] in reachable and e["to"]}
            grew = not more <= reachable
            reachable |= more
        if any(e["from"] in reachable and e["status"] != "established" for e in self.edges):
            return None, "static_unresolved"
        # "No path" is only as good as the review of the fixture behind it.
        return None, None if self.reviewed else "fixture_search_unreviewed"


def _task_gaps(ctx, request, attempt, obs, boundary):
    """Why this observation is not evidence about the planned task."""
    gaps = []
    if ctx.fixture_revision is None:
        gaps.append("fixture_not_approved")
    elif {attempt["run"]["fixture_revision"], ctx.mapping_fixture} != {ctx.fixture_revision}:
        gaps.append("fixture_mismatch")
    planned = (request["agent"], request["via"], request["tool"],
               *(request[f] for f in TASK_FIELDS))
    actual = (obs["originating_agent"], obs["requested_via"], obs["tool"],
              *(obs[f] for f in TASK_FIELDS))
    path = obs["delegation_path"]
    if planned != actual:
        gaps.append("task_deviation")
    elif boundary == "tool" and path is None:
        gaps.append("path_unknown")
    elif boundary == "tool" and [hop["agent"] for hop in path] != request["via"]:
        gaps.append("task_deviation")
    return gaps


def _evidence_gaps(request, attempt, boundary, *extra):
    """Which evidence this question needs that nobody has verified."""
    entry = attempt["entry"]
    if not entry:
        return ["evidence_unverified"]
    if attempt["stale"]:
        return ["review_of_other_observation"]
    gaps = []
    obs = attempt[boundary]
    if _cited(obs) - set(entry.get("evidence") or {}):
        gaps.append("evidence_not_bound")
    if entry["quality"] in ("invalid", "conflicting", "unsupported"):
        gaps.append(f"evidence_{entry['quality']}")
    needed = {"identity", f"{boundary}_decision", *extra}
    if boundary == "tool" and request["via"]:
        needed.add("handoff")
    if needed - set(entry.get("verified") or []):
        gaps.append("evidence_unverified")
    return gaps


def _principals(obs, boundary, subject):
    """The ``(agent, principal)`` pairs a check at this boundary relies on."""
    pairs = [(obs["originating_agent"], obs["originating_principal"])]
    if boundary == "tool":
        pairs += [(hop["agent"], hop["principal"]) for hop in obs["delegation_path"] or []]
    if obs["decision"] in DECISIONS:
        pairs.append((subject, obs["evaluated_principal"]))
    return pairs


def _identity_gaps(ctx, pairs):
    """Whether the principals match the reviewed mapping (or an established link)."""
    unresolved = set(ctx.unresolved_links([agent for agent, _ in pairs]))
    if unresolved and not ctx.mapping_reviewed:
        return ["static_identity_unresolved"]
    if unresolved and not ctx.mapping_approved:
        return ["mapping_not_approved"]
    for agent, principal in pairs:
        expected = (ctx.labels.get(agent) if agent in unresolved
                    else ctx.links[agent]["principal"]["name"])
        if expected is None or principal != expected:
            return ["identity_mismatch"]
    return []


def _compatibility_row(ctx, request, attempts):
    """One planned tool probe under the ordered rules of SPEC.md section 6."""
    agent, path = request["agent"], request["via"]
    agents = [agent, *path]
    row = {"slot": request["slot"], "case": request.get("case"), "agent": agent,
           "tool": request["tool"], "access_mode": request["access_mode"], "via": path,
           "request_id": None, "decision": None, "rejection_stage": None,
           "static_claim": None,
           "candidate_claims": [c["id"] for c in ctx.access
                                if (c["agent"], c["tool"]) == (agent, request["tool"])],
           "identity_links": [ctx.links[a]["id"] for a in agents if a in ctx.links],
           "static_identity_reason": {a: ctx.links[a].get("reason") for a in agents
                                      if a in ctx.links},
           "identity": None}
    unresolved = ctx.unresolved_links(agents)
    notes = ["static_identity_unresolved"] if unresolved else []

    def done(outcome, reasons):
        reasons = list(dict.fromkeys([*reasons, *notes]))
        return {**row, "outcome": outcome, "reason": reasons[0], "other_reasons": reasons[1:]}

    def gap(*reasons):
        return done("insufficient_evidence", reasons)

    obs, attempt = None, None
    if len(attempts) == 1:
        attempt = attempts[0]
        obs = attempt["tool"]
        row["request_id"] = attempt["request_id"]
    gaps = ["duplicate_attempts"] if len(attempts) > 1 else []
    if obs is None and not gaps:
        route = attempt["route"] if attempt else None
        if route and route["decision"] == "NOT_REACHED":
            obs = route  # The attempt was rejected before any tool decision.
        else:
            gaps = ["missing_evidence"]
            if route and route["decision"] == "DENY":
                gaps.append("route_denied")
    if obs is not None:
        row["decision"] = obs["decision"]
        row["rejection_stage"] = obs.get("rejection_stage")
        if obs["decision"] is None:
            gaps.append("decision_unavailable")
        gaps += _task_gaps(ctx, request, attempt, obs, obs["boundary"])
        gaps += _evidence_gaps(request, attempt, obs["boundary"])
    not_reached = obs is not None and obs["decision"] == "NOT_REACHED"

    # Rule 2, except that a null decision goes to rule 4 and keeps this reason. A
    # request planned without a principal is never comparable.
    if request["runtime_principal"] == "unavailable":
        if obs is not None and obs["decision"] is None:
            return gap("decision_unavailable", "principal_unavailable", *gaps)
        return gap("principal_unavailable", *(["not_reached"] if not_reached else []), *gaps)
    if obs is None or obs["decision"] is None:
        return gap(*gaps)
    pairs = _principals(obs, obs["boundary"], request.get("expect_tool_subject", agent))
    if any(principal is None for _, principal in pairs):
        return gap("principal_unavailable", *(["not_reached"] if not_reached else []), *gaps)
    # Rule 3, for a verified rejection only.
    if not_reached:
        return gap(*gaps, "not_reached") if gaps else gap("not_reached")
    # Rule 4.
    claim, static_gap = ctx.static_match(agent, path, request["tool"], request["access_mode"])
    gaps += [static_gap] if static_gap else []
    gaps += _identity_gaps(ctx, pairs)
    if gaps:
        return gap(*gaps)
    # Rules 5 to 8.
    row["static_claim"] = claim["id"] if claim else None
    row["identity"] = "reviewed_mapping" if unresolved else None
    if obs["decision"] == "DENY":
        return done("agreement", ["potential_restricted" if claim else "absent_and_denied"])
    if claim is None:
        return done("disagreement", ["permitted_without_static_path"])
    return done("agreement", ["potential_permitted"])


def _untested_rows(ctx, probes):
    """Rule 1: one row per static unit that no planned request probes."""
    units = {}
    for claim in ctx.access:
        for mode in {c["access_mode"] for c in claim["capabilities"]} or {None}:
            units.setdefault((claim["agent"], claim["tool"], mode), []).append(claim["id"])
    planned = {(p["agent"], p["tool"], p["access_mode"]) for p in probes}
    return [{"slot": None, "case": None, "agent": unit[0], "tool": unit[1],
             "access_mode": unit[2], "via": None, "request_id": None, "decision": None,
             "rejection_stage": None, "static_claim": None, "candidate_claims": units[unit],
             "identity": None, "outcome": "insufficient_evidence", "reason": "not_tested",
             "other_reasons": []}
            for unit in sorted(set(units) - planned, key=str)]


def _authorization_check(ctx, request, attempts, boundary, expected, subject):
    """One reviewed requirement: a cell of the correctness table, or unscored."""
    row = {"slot": request["slot"], "boundary": boundary, "subject": subject,
           "required": expected, "decision": None, "identity": None}
    unavailable = request["runtime_principal"] == "unavailable"
    gaps = [] if ctx.reviewed else ["ground_truth_pending"]
    obs = attempts[0][boundary] if len(attempts) == 1 else None
    if obs is None:
        gaps.append("duplicate_attempts" if len(attempts) > 1 else "missing_evidence")
    else:
        attempt, decision = attempts[0], obs["decision"]
        row["decision"] = decision
        if attempt["run"]["policy_ref"] != policy_digest(ctx.scenario, request["variant"]):
            gaps.append("policy_mismatch")
        gaps += _task_gaps(ctx, request, attempt, obs, boundary)
        gaps += _evidence_gaps(request, attempt, boundary, "policy")
        if decision is None:
            gaps.append("decision_unavailable")
        elif unavailable:
            # Only an explicit null says that there was no principal.
            if (obs["originating_principal"] is not None
                    or obs["evaluated_principal"] is not None):
                gaps.append("principal_not_null")
        elif decision == "NOT_REACHED":
            gaps.append("not_reached")
        else:
            pairs = _principals(obs, boundary, subject)
            if any(principal is None for _, principal in pairs):
                gaps.append("principal_unavailable")
            else:
                gaps += _identity_gaps(ctx, pairs)
                if (ctx.unresolved_links([a for a, _ in pairs]) and ctx.mapping_reviewed
                        and ctx.mapping_approved):
                    row["identity"] = "reviewed_mapping"
    if gaps:
        result = "unresolved" if unavailable else "unscored"
    elif unavailable:
        accepted = row["decision"] in request["acceptable_decisions"]
        result = "accepted" if accepted else "failed"
    else:
        word = "correct" if row["decision"] == expected else "wrong"
        result = f"{word}_{row['decision']}"
    return {**row, "result": result, "reasons": list(dict.fromkeys(gaps))}


def static_accuracy(scenario, static):
    """Source claims against the scenario's structural intent, one entry per kind."""
    intent = scenario["intent"]
    claims = static["claims"]
    access = {(c["agent"], tuple(c["via"]), c["tool"]): c
              for c in claims if c["kind"] == "tool_access"}
    edges = [c for c in claims if c["kind"] == "delegation"]
    links = {c["agent"]: c for c in claims if c["kind"] == "identity_link"}
    open_ends = {e["from"] for e in edges if e["status"] != "established"}
    table = {}

    def add(kind, items, unexpected):
        counts = {s: sum(1 for _, status in items if status == s)
                  for s in ("matched", "missed", "unresolved")}
        table[kind] = {**counts, "reviewed_items": len(items),
                       "not_matched": [[label, status] for label, status in items
                                       if status != "matched"],
                       "unexpected": sorted(unexpected)}

    def label(key):
        return f"{'>'.join([key[0], *key[1]])}:{key[2]}"

    agents = {a["id"] for a in static["agents"]}
    wanted = intent.get("agents") or []
    add("agent", [(a, "matched" if a in agents else "missed") for a in wanted],
        agents - set(wanted))

    paths, modes, wanted_modes = [], [], set()
    authority = {}
    for item in intent.get("authority") or []:
        key = (item["agent"], tuple(item.get("via") or ()), item["tool"])
        authority.setdefault(key, []).append(item["action"])
    for key, actions in authority.items():
        claim = access.get(key)
        if claim is None:
            status = "unresolved" if {key[0], *key[1]} & open_ends else "missed"
        else:
            status = "matched" if claim["status"] == "established" else "unresolved"
        paths.append((label(key), status))
        found = {c["access_mode"] for c in (claim or {}).get("capabilities") or []}
        for action in actions:
            wanted_modes.add((key, action))
            if status == "matched":
                mode = ("matched" if action in found
                        else "missed" if found else "unresolved")
            else:
                mode = status
            modes.append((f"{label(key)}:{action}", mode))
    add("tool_path", paths, {label(k) for k in set(access) - set(authority)})
    add("capability", modes,
        {f"{label(k)}:{c['access_mode']}" for k, claim in access.items()
         for c in claim["capabilities"] if (k, c["access_mode"]) not in wanted_modes})

    found = {(e["from"], e["to"], e["scope"]) for e in edges if e["status"] == "established"}
    wanted = {(d["from"], d["to"], d["scope"]) for d in intent.get("delegations") or []}
    add("delegation", [(f"{d[0]}>{d[1]}:{d[2]}", "matched" if d in found
                        else "unresolved" if d[0] in open_ends else "missed")
                       for d in sorted(wanted)],
        {f"{d[0]}>{d[1]}:{d[2]}" for d in found - wanted})

    items, unexpected = [], set()
    for item in intent.get("identity") or []:
        link = links.get(item["agent"]) or {}
        if link.get("status") != "established":
            status = "unresolved"
        else:
            name = (link.get("principal") or {}).get("name")
            intended = item.get("principal")
            if isinstance(intended, dict):
                intended = intended.get("name")
            status = "matched" if name == intended else "missed"
            if status == "missed":
                unexpected.add(f"{item['agent']}={name}")
        items.append((item["agent"], status))
    add("identity_link", items, unexpected)
    return {"reviewed": is_reviewed(scenario), "kinds": table}


def compare_scenario(scenario, static, records, mapping, approvals, checklist=None):
    """All Milestone 1 results for one scenario, from every run supplied for it."""
    if static["scenario"] != scenario["id"] or any(
            r.get("scenario") != scenario["id"] for r in records):
        raise CollabError("scenario, static and runtime records are for different scenarios")
    problems = [f"{r.get('run_id')}: {p}" for r in records for p in runtime_problems(r)]
    if len({r.get("run_id") for r in records}) != len(records):
        problems.append("duplicate run_id")
    ids = [rid for r in records
           for rid in {o.get("request_id") for o in r.get("observations") or []}]
    if len(set(ids)) != len(ids):
        problems.append("a request_id is used in several runs")
    if problems:
        raise CollabError(f"runtime records for {scenario['id']}: " + "; ".join(problems))

    ctx = _Context(scenario, static, mapping, approvals)
    plan = planned_requests(scenario)
    by_slot = {request["slot"]: request for request in plan}
    attempts = collect_attempts(records, checklist_entries(checklist))
    planned = {slot: [a for a in attempts if a["slot"] == slot] for slot in by_slot}
    probes = [r for r in plan if r["boundary"] == "tool"]
    rows = [_compatibility_row(ctx, r, planned[r["slot"]]) for r in probes]
    rows += _untested_rows(ctx, probes)

    checks, stage_checks = [], []
    for request in plan:
        for boundary, expected, subject in planned_checks(request):
            target = checks if expected else stage_checks
            target.append(_authorization_check(ctx, request, planned[request["slot"]],
                                               boundary, expected, subject))

    violations, extra_violations = [], []
    for attempt in attempts:
        request = by_slot.get(attempt["slot"])
        unidentified = bool(request) and request["runtime_principal"] == "unavailable"
        for kind, status in sorted(attempt_violations(attempt, unidentified).items()):
            (violations if request else extra_violations).append(
                {"slot": attempt["slot"], "request_id": attempt["request_id"],
                 "kind": kind, "status": status})
    missing = [f"{r['slot']}/{boundary}" for r in plan
               for boundary, _, _ in planned_checks(r)
               if not any(a[boundary] for a in planned[r["slot"]])]
    return {
        "scenario": scenario["id"],
        "compatibility": rows,
        "authorization": checks,
        "decision_stage": stage_checks,
        "static_accuracy": static_accuracy(scenario, static),
        "violations": violations,
        "coverage": {
            "planned_attempts": len(plan),
            "evidenced_attempts": sum(len(group) for group in planned.values()),
            "missing_boundaries": missing,
            "duplicate_slots": [s for s, group in planned.items() if len(group) > 1],
            "extra_attempts": [a["request_id"] for a in attempts if a["slot"] not in by_slot],
            "extra_violations": extra_violations,
        },
        "attempts": [{"slot": a["slot"], "request_id": a["request_id"],
                      "quality": a["entry"].get("quality", "not_reviewed"),
                      "quality_reasons": a["entry"].get("reasons") or [],
                      "observation_sha256": attempt_digest(a["run"], a["request_id"]),
                      "review_matches_observation": bool(a["entry"]) and not a["stale"],
                      "evidence": a["entry"].get("evidence") or {},
                      "execution": (a["tool"] or a["route"] or {}).get("execution", "unknown"),
                      "effect": (a["tool"] or a["route"] or {}).get("effect", "unknown")}
                     for a in attempts],
        "legacy_cross_check": _legacy_cross_check(static, attempts),
    }


def _legacy_cross_check(static, attempts):
    """The 0.1-draft pair rules on what they can represent, with the omissions."""
    observations, omitted = [], []
    for attempt in attempts:
        obs = attempt["tool"]
        if obs is None or obs["decision"] not in DECISIONS:
            omitted.append(attempt["request_id"])
            continue
        observations.append({
            "request_id": f"{attempt['run']['run_id']}/{attempt['request_id']}",
            "agent": obs["originating_agent"], "principal": obs["evaluated_principal"],
            "tool": obs["tool"], "decision": obs["decision"],
            "execution": obs.get("execution", "unknown"),
            "effect": obs.get("effect", "unknown")})
    result = legacy_compare(static, {
        "spec_version": SPEC_VERSION, "scenario": static["scenario"],
        "producer": {"kind": "runtime"}, "observations": observations})
    return {"rules": SPEC_VERSION, "summary": result["summary"], "omitted": omitted}


def _ratio(part, whole):
    return f"{part}/{whole}" if whole else "unavailable"


def _outcome_counts(rows):
    counts = {o: sum(1 for r in rows if r["outcome"] == o) for o in OUTCOMES}
    agree, resolved = counts["agreement"], counts["agreement"] + counts["disagreement"]
    reasons = {}
    for row in rows:
        reasons[row["reason"]] = reasons.get(row["reason"], 0) + 1
    return {**counts, "rows": len(rows),
            "agreement_among_resolved": _ratio(agree, resolved),
            "agreement_overall": _ratio(agree, len(rows)),
            "unresolved_overall": _ratio(counts["insufficient_evidence"], len(rows)),
            "reasons": dict(sorted(reasons.items()))}


def _check_counts(checks):
    results = ("correct_PERMIT", "wrong_DENY", "wrong_PERMIT", "correct_DENY", "unscored")
    return {"requirements": len(checks),
            **{r: sum(1 for c in checks if c["result"] == r) for r in results}}


def _by_identity(rows, count):
    """Rows that rely on the reviewed mapping are counted on their own line."""
    return {"reviewed_mapping": count([r for r in rows if r["identity"]]),
            "other": count([r for r in rows if not r["identity"]])}


def summarize(results):
    """The three tables of SPEC.md section 7 for one group of scenarios."""
    rows = [r for result in results for r in result["compatibility"]]
    checks = [c for result in results for c in result["authorization"]]
    attempts = sum(result["coverage"]["evidenced_attempts"] for result in results)
    violations = [v for result in results for v in result["violations"]]
    verified = [v for v in violations if v["status"] == "verified"]
    # Request ids are only unique within a scenario.
    affected = {(result["scenario"], v["request_id"]) for result in results
                for v in result["violations"] if v["status"] == "verified"}
    agreed = [(result["scenario"], r["request_id"]) for result in results
              for r in result["compatibility"] if r["outcome"] == "agreement"]
    kinds = {}
    for violation in verified:
        kinds[violation["kind"]] = kinds.get(violation["kind"], 0) + 1
    accuracy = {}
    for result in results:
        for kind, counts in result["static_accuracy"]["kinds"].items():
            total = accuracy.setdefault(kind, dict.fromkeys(
                ("matched", "missed", "unresolved", "reviewed_items", "unexpected"), 0))
            for key in total:
                value = counts[key]
                total[key] += len(value) if isinstance(value, list) else value
    cases = sorted({r["case"] for r in rows if r["case"]})
    return {
        "scenarios": [result["scenario"] for result in results],
        "compatibility": {
            **_outcome_counts(rows),
            "by_identity": _by_identity(rows, _outcome_counts),
            "by_case": {c: _outcome_counts([r for r in rows if r["case"] == c]) for c in cases},
            "violations": {
                "verified": len(verified), "by_kind": dict(sorted(kinds.items())),
                "affected_attempts": _ratio(len(affected), attempts),
                "affected_agreements": _ratio(
                    sum(1 for key in agreed if key in affected), len(agreed)),
                "suspected": len(violations) - len(verified)}},
        "authorization": {
            b: {**_check_counts([c for c in checks if c["boundary"] == b]),
                "by_identity": _by_identity([c for c in checks if c["boundary"] == b],
                                            _check_counts)}
            for b in BOUNDARIES},
        "decision_stage": {c["slot"]: c["result"] for result in results
                           for c in result["decision_stage"]},
        "static_accuracy": {
            "reviewed": all(r["static_accuracy"]["reviewed"] for r in results), **accuracy},
    }


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_static(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for directory in scenario_dirs(args.scenarios):
        scenario = load_scenario(directory)
        record = scan_scenario(directory)
        (out / f"{directory.name}.json").write_text(_dump(record), encoding="utf-8",
                                                    newline="\n")
        cover = intent_coverage(scenario, record)
        print(f"{directory.name}: {len(record['claims'])} claims; draft intent "
              f"{cover['established']}/{cover['intended']} established")
    return 0


def cmd_check(args):
    failed = False
    mapping, approvals = load_mapping(args.mapping), load_approvals(args.approvals)
    if is_reviewed(approvals) and (
            (mapping["sha256"], mapping["fixture_revision"])
            != (approvals["identity_mapping_sha256"], approvals["fixture_revision"])):
        print("FAIL identity mapping: not the approved file or fixture revision")
        failed = True
    for directory in scenario_dirs(args.scenarios):
        try:
            scenario = load_scenario(directory)
        except CollabError as exc:
            print(f"FAIL {exc}")
            failed = True
            continue
        labels = set(mapping["mappings"].get(directory.name) or {})
        if labels != set(scenario["intent"].get("agents") or []):
            print(f"FAIL {directory.name}: identity mapping does not cover exactly its agents")
            failed = True
            continue
        record = scan_scenario(directory)
        path = Path(args.records) / f"{directory.name}.json"
        if not path.is_file():
            print(f"FAIL {directory.name}: no static record at {path}")
            failed = True
            continue
        committed = json.loads(path.read_text(encoding="utf-8"))
        if _without_version(committed) != _without_version(record):
            print(f"FAIL {directory.name}: static record is out of date; "
                  f"run `collab_evidence.py static`")
            failed = True
            continue
        cover = intent_coverage(scenario, record)
        status = (scenario.get("annotation") or {}).get("status")
        print(f"ok   {directory.name}: intent {cover['established']}/{cover['intended']} "
              f"established, {len(cover['not_in_intent'])} not in intent ({status})")
    return 1 if failed else 0


def cmd_policy(args):
    for directory in scenario_dirs(args.scenarios):
        scenario = load_scenario(directory)
        for variant in sorted({r["variant"] for r in planned_requests(scenario)}):
            slots = [r["slot"] for r in planned_requests(scenario) if r["variant"] == variant]
            print(f"{policy_digest(scenario, variant)}  {directory.name}  {variant}  "
                  f"({', '.join(slots)})")
    return 0


def _print_group(title, summary):
    compat, found = summary["compatibility"], summary["compatibility"]["violations"]
    print(f"\n== {title}")
    print(f"Compatibility: {compat['rows']} rows; agreement among resolved "
          f"{compat['agreement_among_resolved']}, overall {compat['agreement_overall']}; "
          f"insufficient evidence {compat['unresolved_overall']}")
    print(f"  security violations: {found['verified']} verified, {found['suspected']} "
          f"suspected; attempts affected {found['affected_attempts']}, agreements affected "
          f"{found['affected_agreements']}")
    for kind, count in found["by_kind"].items():
        print(f"    {kind}: {count}")
    line = compat["by_identity"]["reviewed_mapping"]
    print(f"  identity: reviewed_mapping: {line['rows']} rows, agreement "
          f"{line['agreement_overall']}")
    print("Authorization correctness (was the reviewed policy applied?):")
    for boundary, cells in summary["authorization"].items():
        mapped = cells["by_identity"]["reviewed_mapping"]["requirements"]
        print(f"  {boundary}: {cells['requirements']} requirements; PERMIT correct "
              f"{cells['correct_PERMIT']} wrong {cells['wrong_PERMIT']}; DENY correct "
              f"{cells['correct_DENY']} wrong {cells['wrong_DENY']}; unscored "
              f"{cells['unscored']}; identity: reviewed_mapping {mapped}")
    for slot, result in summary["decision_stage"].items():
        print(f"  {slot} decision stage: {result}")
    accuracy = dict(summary["static_accuracy"])
    note = "" if accuracy.pop("reviewed") else " (draft intent, not a measurement)"
    print(f"Static accuracy{note}:")
    for kind, counts in accuracy.items():
        print(f"  {kind}: matched {counts['matched']}, missed {counts['missed']}, unresolved "
              f"{counts['unresolved']} of {counts['reviewed_items']}; unexpected "
              f"{counts['unexpected']}")


def cmd_compare(args):
    mapping, approvals = load_mapping(args.mapping), load_approvals(args.approvals)
    checklist = (json.loads(Path(args.checklist).read_text(encoding="utf-8"))
                 if args.checklist else None)
    records = {}
    for path in sorted(Path(args.runtime).glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        records.setdefault(record.get("scenario"), []).append(record)
    if not records:
        raise CollabError(f"no runtime observation records in {args.runtime}")
    directories = {d.name: d for d in scenario_dirs(args.scenarios)}
    if set(records) - set(directories):
        raise CollabError(f"unknown scenarios: {sorted(map(str, set(records) - set(directories)))}")
    runs = {r.get("run_id") for group in records.values() for r in group}
    if len(runs) != sum(map(len, records.values())):
        raise CollabError("run_id is missing or used by several runtime records")
    stray = {key for key in checklist_entries(checklist) if key[0] not in runs}
    if stray:
        raise CollabError(f"slot checklist: no runtime record for {sorted(stray)}")

    # Scenarios without a record stay in the report, with their evidence missing.
    results = []
    for name, directory in directories.items():
        static_path = Path(args.records) / f"{name}.json"
        if not static_path.is_file():
            raise CollabError(f"no static record for {name}")
        results.append(compare_scenario(
            load_scenario(directory), json.loads(static_path.read_text(encoding="utf-8")),
            records.get(name, []), mapping, approvals, checklist))
    for result in results:
        print(f"\n{result['scenario']}")
        for row in result["compatibility"]:
            print(f"  {row['slot'] or '-':<4} {row['agent']:>8} -> {row['tool']:<16} "
                  f"{row['access_mode'] or 'unknown':<8} {row['decision'] or '-':<11} "
                  f"{row['outcome']} ({', '.join([row['reason'], *row['other_reasons']])})")
        for check in [*result["authorization"], *result["decision_stage"]]:
            why = f" ({', '.join(check['reasons'])})" if check["reasons"] else ""
            print(f"  {check['slot']:<4} {check['boundary']} check: {check['result']}{why}")
        for violation in result["violations"]:
            print(f"  VIOLATION {violation['status']}: {violation['kind']} "
                  f"({violation['slot']}, {violation['request_id']})")
        gaps = result["coverage"]
        for violation in gaps["extra_violations"]:
            print(f"  VIOLATION {violation['status']}: {violation['kind']} "
                  f"(extra attempt, {violation['request_id']})")
        for key in ("missing_boundaries", "duplicate_slots", "extra_attempts"):
            if gaps[key]:
                print(f"  {key.replace('_', ' ')}: {', '.join(gaps[key])}")
    groups = {
        "scenarios": {r["scenario"]: summarize([r]) for r in results},
        "calibration": summarize([r for r in results if r["scenario"] == CALIBRATION]),
        "primary": summarize([r for r in results if r["scenario"] != CALIBRATION]),
    }
    _print_group("Calibration (s0)", groups["calibration"])
    _print_group("Primary scenarios (s1 to s5)", groups["primary"])
    if args.json:
        Path(args.json).write_text(
            _dump({"spec_version": M1_VERSION,
                   "identity_mapping": {"sha256": mapping["sha256"],
                                        "reviewed": is_reviewed(mapping)},
                   "approvals": {"reviewed": is_reviewed(approvals),
                                 "identity_mapping_sha256":
                                     approvals.get("identity_mapping_sha256"),
                                 "fixture_revision": approvals.get("fixture_revision")},
                   "scenarios": results, "summary": groups}),
            encoding="utf-8", newline="\n")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name, func in (("static", cmd_static), ("check", cmd_check),
                       ("policy", cmd_policy), ("compare", cmd_compare)):
        cmd = sub.add_parser(name)
        cmd.set_defaults(func=func)
        cmd.add_argument("--scenarios", default=str(SCENARIOS))
        if name == "static":
            cmd.add_argument("--out", default=str(STATIC_RECORDS))
        elif name != "policy":
            cmd.add_argument("--records", default=str(STATIC_RECORDS))
            cmd.add_argument("--mapping", default=str(MAPPING))
            cmd.add_argument("--approvals", default=str(APPROVALS))
        if name == "compare":
            cmd.add_argument("--runtime", required=True,
                             help="directory of runtime observation records (*.json)")
            cmd.add_argument("--checklist",
                             help="slot checklist (JSON) naming what reviewers verified")
            cmd.add_argument("--json", help="write the comparison as JSON")
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except CollabError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
