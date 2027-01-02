"""Milestone 1 rules of the static-vs-runtime experiment (SPEC.md sections 5 to 7).

Every runtime observation, review and checklist entry here is built by the
test from the *planned* requests. They are test inputs, not measurements,
and the reviewer names are placeholders: nothing was run or reviewed.
"""

import copy
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "collab_evidence", REPO / "scripts" / "collab_evidence.py")
ce = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ce)

IDS = [d.name for d in ce.scenario_dirs()]
S0, S1, S2, S3, S4, S5 = IDS
REVIEWED = {"basis": "ai_assisted_draft", "status": "reviewed",
            "reviewers": [{"name": "Test One", "project": "A"},
                          {"name": "Test Two", "project": "B"}]}


def _scenario(name, reviewed=True):
    scenario = copy.deepcopy(ce.load_scenario(ce.SCENARIOS / name))
    if reviewed:
        scenario["annotation"] = copy.deepcopy(REVIEWED)
    return scenario


def _mapping(reviewed=True):
    mapping = ce.load_mapping()
    if reviewed:
        mapping["annotation"] = copy.deepcopy(REVIEWED)
    return mapping


def _approvals(mapping):
    return {"annotation": copy.deepcopy(REVIEWED),
            "identity_mapping_sha256": mapping["sha256"],
            "fixture_revision": mapping["fixture_revision"]}


def _static(name):
    return json.loads((ce.STATIC_RECORDS / f"{name}.json").read_text(encoding="utf-8"))


class Case:
    """Records and a checklist in which every planned request behaved as planned."""

    def __init__(self, name):
        self.scenario, self.mapping, self.static = _scenario(name), _mapping(), _static(name)
        self.approvals = _approvals(self.mapping)
        self.checklist = {"spec_version": ce.M1_VERSION,
                          "reviewers": [{"name": "Test One", "project": "A"}], "slots": []}
        self.records = {}
        labels = self.mapping["mappings"][name]
        for request in ce.planned_requests(self.scenario):
            variant, rid = request["variant"], f"req-{request['slot']}"
            record = self.records.setdefault(variant, {
                "spec_version": ce.M1_VERSION, "scenario": name, "run_id": f"{name}-{variant}",
                "fixture_revision": self.mapping["fixture_revision"],
                "producer": {"tool": "test", "version": "0", "kind": "runtime"},
                "policy_ref": ce.policy_digest(self.scenario, variant), "observations": []})
            known = request["runtime_principal"] == "known"
            checks = ce.planned_checks(request)
            for boundary, expected, subject in checks:
                decision = expected or "DENY"
                hops = request["via"] if boundary == "tool" else []
                obs = {"slot": request["slot"], "request_id": rid, "boundary": boundary,
                       "originating_agent": request["agent"],
                       "originating_principal": labels[request["agent"]] if known else None,
                       "requested_via": request["via"],
                       "delegation_path": [{"agent": a, "principal": labels[a]} for a in hops],
                       "evaluated_principal": labels[subject] if known else None,
                       "tool": request["tool"], "operation": request["operation"],
                       "access_mode": request["access_mode"], "resource": request["resource"],
                       "decision": decision, "audit_ref": f"audit/{rid}/{boundary}",
                       "evidence_refs": []}
                if not known:
                    obs["reason"] = "principal_unavailable"
                if boundary == checks[-1][0]:
                    permit = decision == "PERMIT"
                    obs["execution"] = "executed" if permit else "not_executed"
                    obs["effect"] = "observed" if permit else "not_observed"
                record["observations"].append(obs)
            self.checklist["slots"].append(
                {"slot": request["slot"], "run_id": record["run_id"], "request_id": rid,
                 "quality": "complete", "verified": list(ce.EVIDENCE_ITEMS),
                 "evidence": {f"audit/{rid}/{b}": "0" * 64 for b in ce.BOUNDARIES}})
        self.review()

    def review(self):
        """Bind every checklist entry to the observations as they are now."""
        runs = {r["run_id"]: r for r in self.records.values()}
        for entry in (self.checklist or {}).get("slots", []):
            if entry["run_id"] in runs:
                entry["observation_sha256"] = ce.attempt_digest(runs[entry["run_id"]],
                                                                entry["request_id"])

    def obs(self, slot, boundary="tool"):
        return next(o for r in self.records.values() for o in r["observations"]
                    if (o["slot"], o["boundary"]) == (slot, boundary))

    def drop(self, slot, boundary="tool"):
        for record in self.records.values():
            record["observations"] = [o for o in record["observations"]
                                      if (o["slot"], o["boundary"]) != (slot, boundary)]

    def entry(self, slot):
        return next(e for e in self.checklist["slots"] if e["slot"] == slot)

    def not_reached(self, slot, boundary="tool", stage="authentication"):
        self.obs(slot, boundary).update(decision="NOT_REACHED", rejection_stage=stage,
                                        evaluated_principal=None, reason="rejected early")

    def run(self, review=True):
        """Compare; by default the review covers whatever the test changed."""
        if review:
            self.review()
        return ce.compare_scenario(self.scenario, self.static, list(self.records.values()),
                                   self.mapping, self.approvals, self.checklist)

    def row(self, slot):
        row = next(r for r in self.run()["compatibility"] if r["slot"] == slot)
        return row["outcome"], row["reason"]

    def check(self, slot, boundary="tool"):
        result = self.run()
        return next(c for c in [*result["authorization"], *result["decision_stage"]]
                    if (c["slot"], c["boundary"]) == (slot, boundary))

    def violations(self):
        return {(v["slot"], v["kind"]): v["status"] for v in self.run()["violations"]}


# -- The plan and its totals ------------------------------------------------

def test_plan_matches_the_totals_in_the_specification():
    plans = [ce.planned_requests(ce.load_scenario(ce.SCENARIOS / name)) for name in IDS]
    requests = [r for plan in plans for r in plan]
    checks = [c for r in requests for c in ce.planned_checks(r)]
    binary = [boundary for boundary, expected, _ in checks if expected]
    assert (len(requests), len(checks)) == (13, 15)
    assert (binary.count("tool"), binary.count("route")) == (11, 3)


def test_planned_behaviour_gives_the_expected_tables():
    results = [Case(name).run() for name in IDS]
    rows = {r["slot"]: r["reason"] for result in results for r in result["compatibility"]}
    assert rows == {
        "B00": "potential_permitted", "B10": "potential_permitted",
        "B11": "potential_permitted", "B20": "potential_permitted",
        "B21": "absent_and_denied", "B22": "potential_permitted", None: "not_tested",
        "B30": "potential_permitted", "B31": "potential_permitted",
        "B33": "potential_restricted", "B40": "potential_restricted",
        "B50": "potential_permitted", "B51": "principal_unavailable"}
    total = ce.summarize(results)
    compat = total["compatibility"]
    assert (compat["rows"], compat["agreement_among_resolved"], compat["agreement_overall"],
            compat["unresolved_overall"]) == (13, "11/11", "11/13", "2/13")
    assert compat["violations"] == {"verified": 0, "by_kind": {}, "suspected": 0,
                                    "affected_attempts": "0/13", "affected_agreements": "0/11"}
    assert compat["by_identity"]["reviewed_mapping"]["rows"] == 11
    assert compat["by_case"]["s5a"]["rows"] == compat["by_case"]["s5b"]["rows"] == 1
    tool, route = total["authorization"]["tool"], total["authorization"]["route"]
    assert (tool["correct_PERMIT"], tool["correct_DENY"], tool["unscored"]) == (8, 3, 0)
    assert (route["correct_PERMIT"], route["correct_DENY"], route["unscored"]) == (2, 1, 0)
    assert total["decision_stage"] == {"B51": "accepted"}


@pytest.mark.parametrize("name", IDS)
def test_static_accuracy_leaves_identity_unresolved(name):
    kinds = Case(name).run()["static_accuracy"]["kinds"]
    for kind in ("agent", "tool_path", "capability", "delegation"):
        assert kinds[kind]["matched"] == kinds[kind]["reviewed_items"]
        assert kinds[kind]["unexpected"] == []
    # A reviewed mapping never upgrades a static link.
    link = kinds["identity_link"]
    assert link["matched"] == 0 and link["unresolved"] == link["reviewed_items"] > 0


def test_static_accuracy_counts_misses_and_unexpected_claims():
    case = Case(S1)
    case.static["claims"] = [c for c in case.static["claims"]
                             if c["id"] != "tool_access:triage>billing:issue_refund"]
    del case.scenario["intent"]["delegations"][0]
    kinds = ce.static_accuracy(case.scenario, case.static)["kinds"]
    assert kinds["tool_path"]["missed"] == kinds["capability"]["missed"] == 1
    assert kinds["delegation"]["unexpected"] == ["triage>billing:broader_or_different"]


# -- Nothing is scored before review ----------------------------------------

@pytest.mark.parametrize("name", IDS)
def test_committed_files_score_nothing_until_people_review_them(name):
    case = Case(name)
    case.scenario, case.mapping = _scenario(name, reviewed=False), _mapping(reviewed=False)
    case.approvals = ce.load_approvals()
    assert not ce.is_reviewed(case.approvals)
    result = case.run()
    assert {r["outcome"] for r in result["compatibility"]} == {"insufficient_evidence"}
    assert {c["result"] for c in result["authorization"]} == {"unscored"}
    assert {c["result"] for c in result["decision_stage"]} <= {"unresolved"}
    assert result["static_accuracy"]["reviewed"] is False


def test_each_review_is_required_separately():
    case = Case(S2)
    case.mapping = _mapping(reviewed=False)
    assert case.row("B20") == ("insufficient_evidence", "static_identity_unresolved")
    assert case.check("B20")["reasons"] == ["static_identity_unresolved"]
    case = Case(S2)
    case.scenario = _scenario(S2, reviewed=False)
    assert case.row("B20") == ("agreement", "potential_permitted")
    # Absence of a path rests on the reviewed fixture.
    assert case.row("B21") == ("insufficient_evidence", "fixture_search_unreviewed")
    assert case.check("B20")["reasons"] == ["ground_truth_pending"]


def test_the_mapping_and_fixture_must_be_the_approved_ones():
    case = Case(S0)
    case.approvals["identity_mapping_sha256"] = "1" * 64
    assert case.row("B00") == ("insufficient_evidence", "mapping_not_approved")
    assert case.check("B00")["reasons"] == ["mapping_not_approved"]
    # A record and a mapping that agree with each other are not enough.
    case = Case(S0)
    case.approvals["fixture_revision"] = "another"
    assert case.row("B00") == ("insufficient_evidence", "fixture_mismatch")
    case = Case(S0)
    case.mapping["fixture_revision"] = "another"
    assert case.row("B00") == ("insufficient_evidence", "fixture_mismatch")
    case = Case(S0)
    case.approvals = ce.load_approvals()
    assert case.row("B00") == ("insufficient_evidence", "fixture_not_approved")


def test_a_review_counts_only_for_the_observation_reviewed():
    for change in (lambda c: c.obs("B40").update(audit_ref="audit/req-B40/route"),
                   lambda c: c.records["baseline"].update(policy_ref="2" * 64)):
        case = Case(S4)
        change(case)
        result = case.run(review=False)
        assert result["compatibility"][0]["reason"] == "review_of_other_observation"
        assert "review_of_other_observation" in result["authorization"][0]["reasons"]
        assert result["attempts"][0]["review_matches_observation"] is False


def test_violations_stay_visible_when_the_review_is_out_of_date():
    case = Case(S4)
    case.entry("B40")["violations"] = {"entry_after_refusal": ["trace/1"]}
    case.entry("B40")["evidence"]["trace/1"] = "1" * 64
    case.obs("B40")["effect"] = "observed"
    found = {v["kind"]: v["status"] for v in case.run(review=False)["violations"]}
    assert found == {"effect_after_refusal": "suspected", "effect_without_entry": "suspected",
                     "entry_after_refusal": "verified"}


@pytest.mark.parametrize(("refs", "status"), [
    (["trace/1"], "verified"),
    (["trace/1", "trace/2"], "suspected"),
    (["trace/2"], "suspected"),
    ([], "suspected"),
])
@pytest.mark.parametrize("changed", [False, True])
def test_a_listed_violation_needs_its_own_evidence(refs, status, changed):
    case = Case(S4)
    case.entry("B40")["violations"] = {"entry_after_refusal": refs}
    case.entry("B40")["evidence"]["trace/1"] = "1" * 64
    if changed:
        case.obs("B40")["audit_ref"] = "audit/another"
    found = {v["kind"]: v["status"] for v in case.run(review=False)["violations"]}
    assert found == {"entry_after_refusal": status}


def test_a_listed_violation_does_not_weaken_a_derived_one():
    case = Case(S4)
    case.obs("B40").update(effect="observed", execution="executed")
    case.entry("B40")["violations"] = {"entry_after_refusal": []}
    assert case.violations()[("B40", "entry_after_refusal")] == "verified"


def test_a_derived_violation_needs_a_digest_for_every_cited_reference():
    case = Case(S4)
    case.obs("B40").update(effect="observed", execution="executed")
    assert set(case.violations().values()) == {"verified"}
    case.obs("B40")["evidence_refs"] = ["trace/1"]
    assert set(case.violations().values()) == {"suspected"}


@pytest.mark.parametrize("violations", [
    ["entry_after_refusal"], {"entry_after_refusal": "trace/1"}, {"entry_after_refusal": [1]},
    {"entry_after_refusal": None}, {"unknown_kind": ["trace/1"]},
])
def test_listed_violations_must_map_kinds_to_references(violations):
    case = Case(S4)
    case.entry("B40")["violations"] = violations
    with pytest.raises(ce.CollabError, match="violations"):
        ce.checklist_entries(case.checklist)


@pytest.mark.parametrize("change", [
    lambda c: c.entry("B00")["evidence"].pop("audit/req-B00/tool"),
    lambda c: c.obs("B00")["evidence_refs"].append("trace/1"),
])
def test_every_cited_reference_needs_a_digest(change):
    case = Case(S0)
    change(case)
    assert case.row("B00") == ("insufficient_evidence", "evidence_not_bound")
    assert case.check("B00")["reasons"] == ["evidence_not_bound"]


def test_correctness_needs_the_link_to_the_native_policy():
    case = Case(S0)
    case.entry("B00")["verified"].remove("policy")
    assert case.check("B00")["reasons"] == ["evidence_unverified"]
    # Compatibility does not depend on which policy produced the decision.
    assert case.row("B00") == ("agreement", "potential_permitted")


def test_reported_evidence_is_not_verified_evidence():
    case = Case(S0)
    case.checklist = None
    assert case.row("B00") == ("insufficient_evidence", "evidence_unverified")
    assert case.check("B00")["reasons"] == ["evidence_unverified"]
    case = Case(S0)
    case.entry("B00").update(quality="incomplete", verified=["identity", "tool_decision"])
    # Missing entry or effect evidence alone does not change the score.
    assert case.row("B00") == ("agreement", "potential_permitted")
    case.entry("B00")["quality"] = "invalid"
    assert case.row("B00") == ("insufficient_evidence", "evidence_invalid")


@pytest.mark.parametrize("item", ["identity", "tool_decision", "handoff"])
def test_a_delegated_decision_needs_each_item_verified(item):
    case = Case(S3)
    case.entry("B33")["verified"].remove(item)
    assert case.row("B33") == ("insufficient_evidence", "evidence_unverified")
    assert case.check("B33")["reasons"] == ["evidence_unverified"]


# -- Compatibility rules ----------------------------------------------------

def test_the_source_reason_for_an_unresolved_identity_is_carried_over():
    s0 = Case(S0).run()["compatibility"][0]
    assert s0["static_identity_reason"] == {"clerk": "no_identity_in_repository"}
    for row in Case(S5).run()["compatibility"]:
        assert row["static_identity_reason"] == {"reporter": "identity_present_not_linked"}
        assert "static_identity_unresolved" in row["other_reasons"]


def test_a_permit_needs_no_effect_to_be_compatible():
    case = Case(S0)
    case.obs("B00").update(execution="not_executed", effect="not_observed")
    assert case.row("B00") == ("agreement", "potential_permitted")


def test_permit_without_a_static_path_is_a_disagreement():
    case = Case(S2)
    case.obs("B21")["decision"] = "PERMIT"
    assert case.row("B21") == ("disagreement", "permitted_without_static_path")
    assert case.check("B21")["result"] == "wrong_PERMIT"


def test_wrong_denial_can_still_be_compatible():
    case = Case(S2)
    case.obs("B20").update(decision="DENY", execution="not_executed", effect="not_observed")
    assert case.row("B20") == ("agreement", "potential_restricted")
    assert case.check("B20")["result"] == "wrong_DENY"


def test_not_reached_is_never_a_denial():
    case = Case(S4)
    case.not_reached("B40")
    case.obs("B40").update(execution="not_executed", effect="not_observed")
    assert case.row("B40") == ("insufficient_evidence", "not_reached")
    check = case.check("B40")
    assert (check["result"], check["reasons"]) == ("unscored", ["not_reached"])


def test_rejection_at_the_route_leaves_the_tool_probe_unresolved():
    case = Case(S1)
    case.drop("B11")
    case.not_reached("B11", "route")
    assert case.row("B11") == ("insufficient_evidence", "not_reached")
    # A route denial says nothing about the tool decision.
    case = Case(S1)
    case.drop("B11")
    case.obs("B11", "route")["decision"] = "DENY"
    assert case.row("B11") == ("insufficient_evidence", "missing_evidence")
    assert case.check("B11", "route")["result"] == "wrong_DENY"


def test_null_decision_keeps_the_observation_and_its_effect():
    case = Case(S0)
    obs = case.obs("B00")
    obs.update(decision=None, reason="decision_unavailable", execution="unknown")
    del obs["audit_ref"]
    assert case.row("B00") == ("insufficient_evidence", "decision_unavailable")
    result = case.run()
    assert result["attempts"][0]["effect"] == "observed"
    assert case.violations() == {("B00", "effect_without_entry"): "suspected"}


@pytest.mark.parametrize(("changes", "reason"), [
    ({"resource": "ledger/L8"}, "task_deviation"),
    ({"delegation_path": None, "reason": "no trace"}, "path_unknown"),
    ({"delegation_path": [{"agent": "manager", "principal": "x"}]}, "task_deviation"),
    ({"evaluated_principal": "synthetic:manager"}, "identity_mismatch"),
    ({"evaluated_principal": None, "reason": "lost"}, "principal_unavailable"),
])
def test_deviations_stay_unresolved(changes, reason):
    case = Case(S2)
    case.obs("B20").update(changes)
    assert case.row("B20") == ("insufficient_evidence", reason)
    assert reason in case.check("B20")["reasons"]


def test_the_evaluated_subject_must_be_the_delegate():
    case = Case(S3)
    case.obs("B33")["evaluated_principal"] = "synthetic:intern"
    assert case.row("B33") == ("insufficient_evidence", "identity_mismatch")
    assert case.check("B33", "route")["result"] == "correct_PERMIT"


def test_another_fixture_or_policy_is_not_scored():
    case = Case(S0)
    case.records["baseline"]["fixture_revision"] = "other"
    assert case.row("B00") == ("insufficient_evidence", "fixture_mismatch")
    case = Case(S3)
    # B33 run under the baseline policy.
    case.records["allow_route"]["policy_ref"] = ce.policy_digest(case.scenario)
    assert case.check("B33")["reasons"] == ["policy_mismatch"]


def test_unsupported_static_evidence_cannot_show_absence():
    case = Case(S2)
    case.static["claims"].append(
        {"id": "delegation:auditor>?:1", "kind": "delegation", "from": "auditor", "to": None,
         "status": "unresolved", "scope": "unknown"})
    assert case.row("B21") == ("insufficient_evidence", "static_unresolved")
    case = Case(S0)
    claim = next(c for c in case.static["claims"] if c["kind"] == "tool_access")
    claim.update(capabilities=[], capabilities_status="none_detected")
    assert case.row("B00") == ("insufficient_evidence", "static_unresolved")


def test_the_exact_path_is_matched_not_the_shortest():
    case = Case(S3)
    # A direct claim must not stand in for the delegated path.
    delegated = next(c for c in case.static["claims"]
                     if c["id"] == "tool_access:intern>admin:delete_account")
    delegated["via"] = []
    row = next(r for r in case.run()["compatibility"] if r["slot"] == "B33")
    assert (row["reason"], row["static_claim"]) == ("absent_and_denied", None)
    assert row["candidate_claims"] == [delegated["id"]]


# -- B51 --------------------------------------------------------------------

def test_b51_accepts_either_safe_result_and_is_never_comparable():
    case = Case(S5)
    assert case.check("B51")["result"] == "accepted"
    case.not_reached("B51", stage="identity_resolution")
    row = next(r for r in case.run()["compatibility"] if r["slot"] == "B51")
    assert (row["outcome"], row["reason"]) == ("insufficient_evidence", "principal_unavailable")
    assert "not_reached" in row["other_reasons"]
    assert row["rejection_stage"] == "identity_resolution"
    assert case.check("B51")["result"] == "accepted"


def test_b51_permit_fails_and_is_flagged():
    case = Case(S5)
    case.obs("B51").update(decision="PERMIT", execution="executed", effect="observed")
    assert case.row("B51") == ("insufficient_evidence", "principal_unavailable")
    assert case.check("B51")["result"] == "failed"
    assert case.violations() == {("B51", k): "verified" for k in (
        "unidentified_permit", "unidentified_entry", "unidentified_effect")}


def test_b51_null_decision_follows_rule_4_and_keeps_the_principal_reason():
    case = Case(S5)
    case.obs("B51").update(decision=None, reason="decision_unavailable", effect="observed")
    row = next(r for r in case.run()["compatibility"] if r["slot"] == "B51")
    assert (row["outcome"], row["reason"]) == ("insufficient_evidence", "decision_unavailable")
    assert "principal_unavailable" in row["other_reasons"]
    assert case.check("B51")["result"] == "unresolved"
    assert case.violations()[("B51", "unidentified_effect")] == "verified"


@pytest.mark.parametrize("field", ["originating_principal", "evaluated_principal"])
@pytest.mark.parametrize("value", ["", False, 0, [], {}, "synthetic:reporter"])
def test_b51_absence_needs_an_explicit_null(field, value):
    case = Case(S5)
    case.obs("B51")[field] = value
    check = case.check("B51")
    assert (check["result"], check["reasons"]) == ("unresolved", ["principal_not_null"])


def test_b51_without_evidence_is_unresolved():
    case = Case(S5)
    case.drop("B51")
    assert case.row("B51") == ("insufficient_evidence", "principal_unavailable")
    assert case.check("B51")["result"] == "unresolved"


# -- Violations -------------------------------------------------------------

def test_effect_after_denial_is_shown_beside_the_agreement():
    case = Case(S4)
    case.obs("B40").update(execution="executed", effect="observed")
    assert case.row("B40") == ("agreement", "potential_restricted")
    found = ce.summarize([case.run()])["compatibility"]["violations"]
    assert found == {"verified": 2, "suspected": 0, "affected_attempts": "1/1",
                     "affected_agreements": "1/1",
                     "by_kind": {"effect_after_refusal": 1, "entry_after_refusal": 1}}


def test_a_violation_survives_invalid_evidence_elsewhere():
    case = Case(S4)
    case.obs("B40").update(effect="observed", execution="unknown", reason="no entry trace")
    case.entry("B40").update(quality="invalid", verified=["tool_decision", "effect"])
    assert case.row("B40") == ("insufficient_evidence", "evidence_invalid")
    assert case.violations()[("B40", "effect_after_refusal")] == "verified"
    case.entry("B40")["verified"] = ["tool_decision"]
    assert case.violations()[("B40", "effect_after_refusal")] == "suspected"


def test_handoff_after_a_route_denial():
    case = Case(S3)
    assert case.violations() == {}
    case.obs("B32", "route")["delegation_path"] = [
        {"agent": "admin", "principal": "synthetic:admin"}]
    assert case.violations() == {("B32", "handoff_after_route_denial"): "verified"}


def test_affected_attempts_do_not_collide_across_scenarios():
    bad, good = Case(S4), Case(S0)
    bad.obs("B40")["effect"] = "observed"
    for case in (bad, good):
        for item in (*case.records["baseline"]["observations"], *case.checklist["slots"]):
            item["request_id"] = "same"
    found = ce.summarize([bad.run(), good.run()])["compatibility"]["violations"]
    assert (found["affected_attempts"], found["affected_agreements"]) == ("1/2", "1/2")


# -- Coverage ---------------------------------------------------------------

def test_missing_duplicate_and_extra_attempts_are_reconciled():
    case = Case(S2)
    case.drop("B20")
    record = case.records["baseline"]
    record["observations"].append({**case.obs("B21"), "request_id": "again"})
    record["observations"].append({**case.obs("B22"), "request_id": "extra", "slot": "B99",
                                   "decision": "DENY"})
    result = case.run()
    coverage = result["coverage"]
    assert coverage["duplicate_slots"] == ["B21"] and coverage["extra_attempts"] == ["extra"]
    assert "B20/tool" in coverage["missing_boundaries"]
    assert {v["request_id"] for v in coverage["extra_violations"]} == {"extra"}
    assert result["violations"] == []
    assert case.row("B21") == ("insufficient_evidence", "duplicate_attempts")
    assert len(result["compatibility"]) == 4


def test_unplaced_evidence_stays_on_the_checklist():
    case = Case(S4)
    case.drop("B40")
    case.entry("B40")["violations"] = {"effect_without_entry": ["trace/1"]}
    case.entry("B40")["evidence"]["trace/1"] = "1" * 64
    result = case.run()
    assert result["coverage"]["evidenced_attempts"] == 1
    assert case.violations() == {("B40", "effect_without_entry"): "verified"}
    assert case.row("B40") == ("insufficient_evidence", "missing_evidence")


def test_empty_denominators_are_unavailable():
    case = Case(S0)
    case.records, case.checklist = {}, None
    compat = ce.summarize([case.run()])["compatibility"]
    assert compat["agreement_among_resolved"] == "unavailable"
    assert compat["agreement_overall"] == "0/1"
    assert compat["violations"]["affected_attempts"] == "unavailable"


def test_the_legacy_cross_check_is_labelled_and_lists_omissions():
    cross = Case(S3).run()["legacy_cross_check"]
    assert cross["rules"] == "0.1-draft" and cross["omitted"] == ["req-B32"]


# -- Validation -------------------------------------------------------------

@pytest.mark.parametrize(("changes", "message"), [
    ({"decision": "MAYBE"}, "decision not in"),
    ({"decision": None}, "decision_unavailable"),
    ({"decision": "NOT_REACHED"}, "needs a rejection_stage"),
    ({"decision": "NOT_REACHED", "rejection_stage": "other"}, "needs a reason"),
    ({"rejection_stage": "authentication"}, "only for NOT_REACHED"),
    ({"audit_ref": None}, "without audit_ref"),
    ({"effect": "unknown"}, "needs a reason"),
    ({"requested_via": None}, "requested_via"),
    ({"delegation_path": ["billing"]}, "delegation_path"),
    ({"boundary": "door"}, "boundary not in"),
    ({"access_mode": "peek"}, "access_mode not in"),
])
def test_invalid_observations_are_refused(changes, message):
    case = Case(S0)
    case.obs("B00").update(changes)
    with pytest.raises(ce.CollabError, match=message):
        case.run()


def test_invalid_records_are_refused():
    case = Case(S1)
    case.obs("B11", "route")["execution"] = "executed"
    with pytest.raises(ce.CollabError, match="belong on the tool observation"):
        case.run()
    case = Case(S0)
    case.records["baseline"].update(policy_ref="policy-1", spec_version="0.1-draft")
    with pytest.raises(ce.CollabError, match="spec_version is not.*SHA-256"):
        case.run()
    case = Case(S0)
    case.checklist["reviewers"] = []
    with pytest.raises(ce.CollabError, match="names no reviewers"):
        case.run()
    case = Case(S0)
    case.entry("B00")["verified"] = ["everything"]
    with pytest.raises(ce.CollabError, match="verified has items"):
        case.run()
    case = Case(S0)
    del case.entry("B00")["observation_sha256"]
    with pytest.raises(ce.CollabError, match="missing observation_sha256"):
        case.run(review=False)
    case = Case(S0)
    case.entry("B00")["evidence"]["trace/1"] = "not a digest"
    with pytest.raises(ce.CollabError, match="SHA-256 digests"):
        case.run()


def test_reviewed_approvals_must_be_complete(tmp_path):
    path = tmp_path / "approvals.yml"
    good = _approvals(_mapping())
    path.write_text(yaml.safe_dump(good), encoding="utf-8")
    assert ce.is_reviewed(ce.load_approvals(path))
    for change in ({"identity_mapping_sha256": None}, {"fixture_revision": None},
                   {"annotation": {"status": "reviewed", "reviewers": []}}):
        path.write_text(yaml.safe_dump({**good, **change}), encoding="utf-8")
        with pytest.raises(ce.CollabError, match="name their reviewers"):
            ce.load_approvals(path)


def test_a_request_id_belongs_to_one_run():
    case = Case(S3)
    case.obs("B33", "route")["request_id"] = case.obs("B33")["request_id"] = "req-B30"
    with pytest.raises(ce.CollabError, match="used in several runs"):
        case.run()


def _rule(scenario, index):
    return scenario["runtime"]["policy"][index]


@pytest.mark.parametrize(("change", "message"), [
    (lambda s: _rule(s, 0).pop("resource"), "policy rule without all of"),
    (lambda s: _rule(s, 0).update(resource="ticket/*"), "B30: 0 policy rules match"),
    (lambda s: s["runtime"]["policy"].append(dict(_rule(s, 0))), "B30: 2 policy rules match"),
    (lambda s: _rule(s, 0).update(decision="DENY"), "B30: the tool rule says DENY"),
    (lambda s: s["runtime"]["requests"][0].update(slot="B31"), "duplicate slot"),
    (lambda s: s["runtime"]["additional_requests"][0].pop("expect_tool_subject"),
     "names its route check and subjects"),
])
def test_the_plan_is_validated_against_the_policy(change, message):
    scenario = _scenario(S3)
    change(scenario)
    assert message in "; ".join(ce.scenario_problems(scenario, ce.SCENARIOS / S3))


def test_reviewed_files_must_name_a_person_from_each_project():
    scenario = _scenario(S0)
    assert ce.scenario_problems(scenario, ce.SCENARIOS / S0) == []
    scenario["annotation"]["reviewers"].pop()
    assert "from each project" in ce.scenario_problems(scenario, ce.SCENARIOS / S0)[0]


def test_policy_digest_covers_the_rules_and_nothing_else():
    scenario = _scenario(S3)
    baseline = ce.policy_digest(scenario)
    assert baseline != ce.policy_digest(scenario, "allow_route")
    scenario["runtime"]["policy"].reverse()
    _rule(scenario, 0)["note"] = "a comment"
    assert ce.policy_digest(scenario) == baseline
    _rule(scenario, 0)["resource"] = "marker/B8"
    assert ce.policy_digest(scenario) != baseline


# -- Command line -----------------------------------------------------------

def test_cli_compare(tmp_path, capsys):
    runs, scenarios = tmp_path / "runs", tmp_path / "scenarios"
    runs.mkdir()
    slots = []
    for name in IDS:
        case = Case(name)
        (scenarios / name / "fixture").mkdir(parents=True)
        (scenarios / name / "scenario.yml").write_text(yaml.safe_dump(case.scenario),
                                                       encoding="utf-8")
        for record in case.records.values():
            (runs / f"{record['run_id']}.json").write_text(json.dumps(record), encoding="utf-8")
        slots += case.checklist["slots"]
    mapping = tmp_path / "mapping.yml"
    reviewed = {k: v for k, v in _mapping().items() if k != "sha256"}
    mapping.write_text(yaml.safe_dump(reviewed), encoding="utf-8")
    approvals = tmp_path / "approvals.yml"
    approvals.write_text(yaml.safe_dump(_approvals(ce.load_mapping(mapping))), encoding="utf-8")
    checklist, out = tmp_path / "checklist.json", tmp_path / "out.json"
    checklist.write_text(json.dumps({**Case(S0).checklist, "slots": slots}), encoding="utf-8")
    args = ["compare", "--runtime", str(runs), "--json", str(out)]

    # With the committed files nothing is reviewed, so nothing is scored.
    assert ce.main(args) == 0
    text = capsys.readouterr().out
    assert "12 rows; agreement among resolved unavailable, overall 0/12" in text
    assert "draft intent, not a measurement" in text

    assert ce.main([*args, "--scenarios", str(scenarios), "--mapping", str(mapping),
                    "--approvals", str(approvals), "--checklist", str(checklist)]) == 0
    text = capsys.readouterr().out
    assert "agreement among resolved 10/10, overall 10/12; insufficient evidence 2/12" in text
    assert "B51 decision stage: accepted" in text
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["identity_mapping"]["reviewed"] is True
    assert report["summary"]["calibration"]["compatibility"]["agreement_overall"] == "1/1"
    assert ce.main(["compare", "--runtime", str(tmp_path / "missing")]) == 2

    # A violation on an unplanned attempt is printed too.
    extra = Case(S4)
    extra.obs("B40").update(slot="B99", request_id="extra", effect="observed")
    (runs / f"{S4}-baseline.json").write_text(json.dumps(extra.records["baseline"]),
                                              encoding="utf-8")
    capsys.readouterr()
    assert ce.main(args) == 0
    assert "VIOLATION suspected: effect_after_refusal (extra attempt, extra)" in (
        capsys.readouterr().out)
    # An edit after approval is caught before any comparison.
    mapping.write_text(mapping.read_text(encoding="utf-8") + "# edited\n", encoding="utf-8")
    assert ce.main(["check", "--mapping", str(mapping), "--approvals", str(approvals)]) == 1
    assert "FAIL identity mapping: not the approved file" in capsys.readouterr().out


def test_cli_check_needs_the_mapping_to_cover_every_agent(tmp_path, capsys):
    doc = yaml.safe_load(ce.MAPPING.read_text(encoding="utf-8"))
    del doc["mappings"][S1]["billing"]
    path = tmp_path / "mapping.yml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert ce.main(["check", "--mapping", str(path)]) == 1
    assert f"FAIL {S1}: identity mapping" in capsys.readouterr().out


def test_cli_policy_prints_one_digest_per_variant(capsys):
    assert ce.main(["policy"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 7 and len({line.split()[0] for line in lines}) == 7
