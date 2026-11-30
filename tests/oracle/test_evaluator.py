"""Synthetic tests: the 15 required oracle cases (deterministic-oracle-development skill).

All rules here are SYNTHETIC fixtures, not spec-derived rules.
"""

import io
import os

from Oracle import evaluate, error_report
from Oracle.adapters import TraceError, normalize_semfuzz_line

RSP = {"received": {"packet": "pairing_response_pkt", "at": 0}}
FAILED = {"received": {"packet": "pairing_failed_pkt", "at": 0}}


# ORC-01 valid expected behaviour -> PASS
def test_orc01_valid_behaviour_passes(make_rule, make_trace):
    r = evaluate(make_trace([["pairing_response_pkt"]]), [make_rule()])
    assert r["verdict"] == "PASS"
    assert r["passed_rule_ids"] == ["RULE-TEST-001"]
    assert r["evidence"] and r["evidence"][0]["step"] == 0


# ORC-02 explicit violation -> FAIL with evidence
def test_orc02_violation_fails_with_evidence(make_rule, make_trace):
    r = evaluate(make_trace([["pairing_failed_pkt"]]), [make_rule()])
    assert r["verdict"] == "FAIL"
    assert r["failed_rule_ids"] == ["RULE-TEST-001"]
    ev = r["evidence"][0]
    assert ev["rule_id"] == "RULE-TEST-001" and ev["received"] == ["pairing_failed_pkt"]


# ORC-03 missing required event -> INCONCLUSIVE
def test_orc03_missing_required_event(make_rule, make_trace):
    rule = make_rule(required_events=[{"received": {"packet": "pairing_random_pkt"}}])
    r = evaluate(make_trace([["pairing_response_pkt"]]), [rule])
    assert r["verdict"] == "INCONCLUSIVE"
    assert r["inconclusive_rule_ids"] == ["RULE-TEST-001"]


# ORC-04 incomplete trace for an absence-based rule -> INCONCLUSIVE ("empty" is not silence)
def test_orc04_incomplete_trace(make_rule, make_trace):
    rule = make_rule(verdict_conditions={"pass": {"no_response": {"at": 0}}, "fail": RSP})
    assert evaluate(make_trace([[]]), [rule])["verdict"] == "INCONCLUSIVE"
    assert evaluate(make_trace([[]], complete=True), [rule])["verdict"] == "PASS"


def test_orc04b_complete_window_requirement(make_rule, make_trace):
    rule = make_rule(observation_requirements=["complete_window"])
    r = evaluate(make_trace([["pairing_response_pkt"]]), [rule])
    assert r["verdict"] == "INCONCLUSIVE"


# ORC-05 malformed trace -> INCONCLUSIVE, never PASS
def test_orc05_malformed_trace(make_rule, make_trace):
    t = make_trace()
    t["steps"][0]["received"] = "pairing_response_pkt"      # not a list
    r = evaluate(t, [make_rule()])
    assert r["verdict"] == "INCONCLUSIVE" and r["errors"]


def test_orc05b_unparseable_input_gives_error_report(make_rule):
    try:
        normalize_semfuzz_line("{broken", "f", 1)
    except TraceError as exc:
        r = error_report("f:1", [str(exc)], "recorded")
    assert r["verdict"] == "INCONCLUSIVE" and r["errors"]


# ORC-06 unexpected event
def test_orc06_unexpected_event_fails(make_rule, make_trace):
    terminate = {"received": {"packet": "ll_terminate_ind_pkt", "at": 0}}
    rule = make_rule(verdict_conditions={
        "pass": {"all": [RSP, {"not": terminate}]},
        "fail": terminate})
    r = evaluate(make_trace([["pairing_response_pkt", "ll_terminate_ind_pkt"]]), [rule])
    assert r["verdict"] == "FAIL"
    # without the unexpected packet, "not seen" on an incomplete window stays UNKNOWN
    assert evaluate(make_trace([["pairing_response_pkt"]]), [rule])["verdict"] == "INCONCLUSIVE"


# ORC-07 duplicate event
def test_orc07_duplicate_event_fails(make_rule, make_trace):
    rule = make_rule(verdict_conditions={
        "pass": {"count": {"received": "pairing_response_pkt", "at": 0, "op": "==", "value": 1}},
        "fail": {"count": {"received": "pairing_response_pkt", "at": 0, "op": ">", "value": 1}}})
    r = evaluate(make_trace([["pairing_response_pkt", "pairing_response_pkt"]]), [rule])
    assert r["verdict"] == "FAIL"
    # a single response on an incomplete window cannot prove "exactly one"
    assert evaluate(make_trace([["pairing_response_pkt"]]), [rule])["verdict"] == "INCONCLUSIVE"


# ORC-08 incorrect event ordering
def test_orc08_wrong_order_fails(make_rule, make_trace):
    rule = make_rule(verdict_conditions={
        "pass": {"order": {"sequence": ["ll_enc_rsp_pkt", "ll_start_enc_req_pkt"]}},
        "fail": {"order": {"sequence": ["ll_start_enc_req_pkt", "ll_enc_rsp_pkt"]}}})
    good = make_trace([["ll_enc_rsp_pkt", "ll_start_enc_req_pkt"]])
    bad = make_trace([["ll_start_enc_req_pkt", "ll_enc_rsp_pkt"]])
    assert evaluate(good, [rule])["verdict"] == "PASS"
    assert evaluate(bad, [rule])["verdict"] == "FAIL"


# ORC-09 non-applicable rule is excluded
def test_orc09_non_applicable_rule(make_rule, make_trace):
    rule = make_rule(preconditions=[{"mutation": {"packet": "pairing_request_pkt"}}])
    r = evaluate(make_trace([["pairing_failed_pkt"]]), [rule])      # no mutation in trace
    assert r["verdict"] == "INCONCLUSIVE"
    assert r["applicable_rule_ids"] == []
    assert r["explanation"] == "no applicable approved rules"


# ORC-10 conflicting evidence -> INCONCLUSIVE with error
def test_orc10_conflict(make_rule, make_trace):
    r = evaluate(make_trace([["pairing_response_pkt", "pairing_failed_pkt"]]), [make_rule()])
    assert r["verdict"] == "INCONCLUSIVE"
    assert any("conflict" in e for e in r["errors"])


# ORC-11 multiple applicable rules, mixed -> FAIL
def test_orc11_multiple_rules_mixed(make_rule, make_trace):
    passing = make_rule(rule_id="RULE-TEST-002")
    failing = make_rule(rule_id="RULE-TEST-003", verdict_conditions={
        "pass": {"received": {"packet": "pairing_failed_pkt", "at": 0}},
        "fail": {"received": {"packet": "pairing_response_pkt", "at": 0}}})
    r = evaluate(make_trace([["pairing_response_pkt"]]), [failing, passing])
    assert r["verdict"] == "FAIL"
    assert r["passed_rule_ids"] == ["RULE-TEST-002"]
    assert r["failed_rule_ids"] == ["RULE-TEST-003"]
    assert all(e["rule_id"] == "RULE-TEST-003" for e in r["evidence"])


def test_orc11b_all_pass(make_rule, make_trace):
    rules = [make_rule(rule_id="RULE-TEST-002"), make_rule(rule_id="RULE-TEST-003")]
    assert evaluate(make_trace(), rules)["verdict"] == "PASS"


# ORC-12 empty rule set -> INCONCLUSIVE
def test_orc12_empty_rule_set(make_trace):
    r = evaluate(make_trace(), [])
    assert r["verdict"] == "INCONCLUSIVE" and r["explanation"] == "no applicable approved rules"


# ORC-13 unapproved rule never evaluated (defence in depth beyond the loader)
def test_orc13_unapproved_rule_refused(make_rule, make_trace):
    r = evaluate(make_trace([["pairing_failed_pkt"]]), [make_rule(status="pending_review")])
    assert r["verdict"] == "INCONCLUSIVE"
    assert r["failed_rule_ids"] == [] and r["applicable_rule_ids"] == []
    assert any("refused" in e for e in r["errors"])


# ORC-14 determinism: see test_determinism.py

# ORC-15 recorded semfuzz lines through the full pipeline
def test_orc15_recorded_lines_end_to_end(make_rule, fixtures_dir):
    rule = make_rule(
        preconditions=[{"mutation": {"kind": "field", "packet": "pairing_dhkey_check_pkt"}}],
        verdict_conditions={
            "pass": {"received": {"packet": "pairing_failed_pkt", "at": "mutated_step"}},
            "fail": {"received": {"packet": "ll_enc_rsp_pkt", "at": "mutated_step"}}})
    with io.open(os.path.join(fixtures_dir, "semfuzz_sample.jsonl"), encoding="utf-8") as fh:
        lines = [l for l in fh.read().split("\n") if l.strip()]
    verdicts = [evaluate(normalize_semfuzz_line(l, "semfuzz_sample.jsonl", i), [rule],
                         "recorded")["verdict"] for i, l in enumerate(lines, 1)]
    # line 2 is the dhkey_check mutation answered by pairing_failed; others not applicable
    assert verdicts == ["INCONCLUSIVE", "PASS", "INCONCLUSIVE", "INCONCLUSIVE"]


def test_rule_evaluation_error_is_inconclusive_not_pass(make_rule, make_trace):
    rule = make_rule(verdict_conditions={"pass": RSP, "fail": FAILED})
    t = make_trace(mutation={"kind": "field", "packet": "pairing_request_pkt",
                             "value": "not-hex", "step": 0})
    rule["preconditions"] = [{"mutation": {"op": "<", "value": "07"}}]
    r = evaluate(t, [rule])
    assert r["verdict"] == "INCONCLUSIVE" and any("evaluation error" in e for e in r["errors"])


def test_invalid_evidence_type_raises(make_trace):
    import pytest
    with pytest.raises(ValueError):
        evaluate(make_trace(), [], evidence_type="simulated")
