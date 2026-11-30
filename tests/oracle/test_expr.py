"""Synthetic tests: three-valued condition evaluation."""

import pytest

from Oracle.expr import FALSE, TRUE, UNKNOWN, Context, EvalError, compare, evaluate_condition


def ev(cond, trace):
    return evaluate_condition(cond, Context(trace))[0]


FIELD_MUT = {"kind": "field", "packet": "pairing_request_pkt", "layer": "SM_Pairing_Request",
             "field": "max_key_size", "value": "06", "step": 0}


@pytest.mark.parametrize("left,op,right,expected", [
    (6, "<", "07", True), (7, "<", "07", False), (7, "<=", 7, True), (8, ">", "07", True),
    (7, ">=", "08", False), (6, "==", "0x06", True), (6, "!=", 6, False),
    (6, "in", ["05", "06"], True), (9, "in", ["05", "06"], False),
])
def test_compare_ops(left, op, right, expected):
    assert compare(left, op, right) is expected


def test_compare_rejects_non_hex():
    with pytest.raises(EvalError):
        compare(1, "==", "xyz")


def test_received_seen_is_true(make_trace):
    assert ev({"received": {"packet": "pairing_response_pkt", "at": 0}}, make_trace()) == TRUE


def test_received_not_seen_incomplete_is_unknown(make_trace):
    assert ev({"received": {"packet": "pairing_failed_pkt", "at": 0}}, make_trace()) == UNKNOWN


def test_received_not_seen_complete_is_false(make_trace):
    t = make_trace(complete=True)
    assert ev({"received": {"packet": "pairing_failed_pkt", "at": 0}}, t) == FALSE


def test_smp_prefix_is_normalized(make_trace):
    t = make_trace([["smp_pairing_failed_pkt"]])
    assert ev({"received": {"packet": "pairing_failed_pkt", "at": 0}}, t) == TRUE


def test_no_response_empty_incomplete_is_unknown(make_trace):
    assert ev({"no_response": {"at": 0}}, make_trace([[]])) == UNKNOWN


def test_no_response_empty_complete_is_true(make_trace):
    assert ev({"no_response": {"at": 0}}, make_trace([[]], complete=True)) == TRUE


def test_no_response_with_packet_is_false(make_trace):
    assert ev({"no_response": {"at": 0}}, make_trace()) == FALSE


def test_mutation_field_comparison(make_trace):
    t = make_trace(mutation=FIELD_MUT)
    assert ev({"mutation": {"field": "max_key_size", "op": "<", "value": "07"}}, t) == TRUE
    assert ev({"mutation": {"field": "max_key_size", "op": ">=", "value": "07"}}, t) == FALSE
    assert ev({"mutation": {"field": "other"}}, t) == FALSE


def test_mutation_none(make_trace):
    t = make_trace()
    assert ev({"mutation": {"kind": "none"}}, t) == TRUE
    assert ev({"mutation": {"packet": "pairing_request_pkt"}}, t) == FALSE


def test_mutated_step_unknown_when_ambiguous(make_trace):
    t = make_trace(mutation=dict(FIELD_MUT, step=None))
    assert ev({"received": {"packet": "pairing_response_pkt", "at": "mutated_step"}}, t) == UNKNOWN


def test_three_valued_logic(make_trace):
    t = make_trace()
    seen = {"received": {"packet": "pairing_response_pkt", "at": 0}}
    unseen = {"received": {"packet": "pairing_failed_pkt", "at": 0}}
    assert ev({"all": [seen, unseen]}, t) == UNKNOWN
    assert ev({"any": [seen, unseen]}, t) == TRUE
    assert ev({"not": unseen}, t) == UNKNOWN
    assert ev({"not": seen}, t) == FALSE
    assert ev({"all": [{"not": seen}, unseen]}, t) == FALSE


def test_received_field_is_always_unknown(make_trace):
    cond = {"received_field": {"packet": "pairing_failed_pkt", "field": "reason",
                               "op": "==", "value": "06"}}
    assert ev(cond, make_trace([["pairing_failed_pkt"]])) == UNKNOWN


def test_order(make_trace):
    t = make_trace([["a_pkt", "b_pkt"]])
    assert ev({"order": {"sequence": ["a_pkt", "b_pkt"]}}, t) == TRUE
    assert ev({"order": {"sequence": ["b_pkt", "a_pkt"]}}, t) == FALSE
    assert ev({"order": {"sequence": ["a_pkt", "c_pkt"]}}, t) == UNKNOWN


def test_count_with_incomplete_observation(make_trace):
    t = make_trace([["x_pkt", "x_pkt"]])
    assert ev({"count": {"received": "x_pkt", "op": ">", "value": 1}}, t) == TRUE
    assert ev({"count": {"received": "x_pkt", "op": "==", "value": 1}}, t) == FALSE
    assert ev({"count": {"received": "x_pkt", "op": "<", "value": 3}}, t) == UNKNOWN
    assert ev({"count": {"received": "x_pkt", "op": "<", "value": 2}}, t) == FALSE
    assert ev({"count": {"received": "y_pkt", "op": "==", "value": 1}}, t) == UNKNOWN
