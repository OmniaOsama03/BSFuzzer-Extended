"""Stage 4.1 synthetic regression tests; not Bluetooth compliance tests."""
import pytest
from Oracle.expr import Context, evaluate_condition, TRUE, FALSE, UNKNOWN
from Oracle.evaluator import evaluate
from Oracle.schema import validate_condition
from Oracle.cli import main
from Oracle.adapters.semfuzz import _safe_response_details, normalize_semfuzz_record, TraceError


def ev(condition, trace):
    return evaluate_condition(condition, Context(trace))[0]


@pytest.mark.parametrize("reverse", [False, True])
def test_conjunctive_preconditions(make_rule, make_trace, reverse):
    conditions = [{"received": {"packet": "missing_pkt"}}, {"not": {"received": {"packet": "pairing_response_pkt"}}}]
    if reverse:
        conditions.reverse()
    report = evaluate(make_trace(), [make_rule(preconditions=conditions)])
    assert report["rule_results"][0]["verdict"] == "NOT_APPLICABLE"


@pytest.mark.parametrize("packets, complete, expected", [
    (["b_pkt", "a_pkt", "b_pkt"], False, TRUE),
    (["b_pkt", "a_pkt"], False, UNKNOWN),
    (["b_pkt", "a_pkt"], True, FALSE),
    (["a_pkt", "b_pkt"], False, TRUE),
])
def test_existential_order(make_trace, packets, complete, expected):
    assert ev({"order": {"sequence": ["a_pkt", "b_pkt"], "mode": "exists"}}, make_trace([packets], complete=complete)) == expected


def test_distinct_occurrences(make_trace):
    cond = {"order": {"sequence": ["a_pkt", "a_pkt"], "mode": "exists"}}
    assert ev(cond, make_trace([["a_pkt"]], complete=True)) == FALSE
    assert ev(cond, make_trace([["a_pkt", "a_pkt"]])) == TRUE


def test_legacy_order_explicit(make_trace):
    assert ev({"order": {"sequence": ["a_pkt", "b_pkt"], "mode": "first_observed"}}, make_trace([["b_pkt", "a_pkt", "b_pkt"]])) == FALSE
    assert validate_condition({"order": {"sequence": ["a_pkt", "b_pkt"], "mode": "round"}})


def test_partial_fields_even_in_complete_window(make_trace):
    t = make_trace([["pairing_failed_pkt", "pairing_failed_pkt"]], complete=True)
    t["steps"][0]["received_details"] = [
        {"packet": "pairing_failed_pkt", "fields": {"reason": 5}, "source": "fuzz_result"},
        {"packet": "pairing_failed_pkt", "fields": {}, "source": "fuzz_result"}]
    cond = {"received_field": {"packet": "pairing_failed_pkt", "field": "reason", "op": "==", "value": 6}}
    assert ev(cond, t) == UNKNOWN
    t["steps"][0]["received_details"][1]["fields"]["reason"] = 5
    assert ev(cond, t) == FALSE
    t["steps"][0]["received_details"][1]["fields"]["reason"] = 6
    assert ev(cond, t) == TRUE


@pytest.mark.parametrize("actual, expected", [(None, UNKNOWN), ("sc", FALSE), ("sc_passkey", TRUE), ("unknown", UNKNOWN)])
def test_configured_pairing(make_trace, actual, expected):
    t = make_trace()
    t["metadata"]["pairing_type"] = actual
    assert ev({"configured_pairing": {"value": "sc_passkey"}}, t) == expected


def test_empty_strict_gate(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    out = tmp_path / "out.jsonl"
    assert main(["--rules", str(rules), "--semfuzz", str(tmp_path / "absent"), "--evidence-type", "recorded", "--out", str(out), "--require-approved-rules"]) == 2
    assert not out.exists()


def test_contradictory_field_report():
    report = "Total response packets number: 1\n\nThe 1 packet name: SM_Failed\n  reason: 5\n  reason: 6"
    assert _safe_response_details(report, ["pairing_failed_pkt"]) is None


def test_noninteger_mutation_index():
    record = {"base_path": "(pairing_request_pkt)", "outputs": "(empty)", "mutation": "pairing_request_pkt,SM_Pairing_Request,max_key_size,06", "mutation_step": 0.0}
    with pytest.raises(TraceError):
        normalize_semfuzz_record(record, "synthetic", 1)


def test_malformed_rule_and_metadata(make_trace):
    assert evaluate(make_trace(), [None])["verdict"] == "INCONCLUSIVE"
    t = make_trace()
    t["metadata"] = None
    assert evaluate(t, [])["errors"]
