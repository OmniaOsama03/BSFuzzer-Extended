"""Synthetic evidence tests, not approved Bluetooth rules."""
import pytest
from Oracle.expr import Context, evaluate_condition, TRUE, FALSE, UNKNOWN
from Oracle.schema import validate_condition, validate_trace
from Oracle.evaluator import evaluate


def condition(position=0, at=0):
    return {"observed_received_field": {"packet": "pairing_response_pkt", "field": "max_key_size", "op": ">=", "value": 7, "at": at, "position": position}}


@pytest.mark.parametrize("value, expected", [(6, FALSE), (7, TRUE), (None, UNKNOWN)])
def test_specific_observation(make_trace, value, expected):
    trace = make_trace()
    fields = {} if value is None else {"max_key_size": value}
    trace["steps"][0]["received_details"] = [{"packet": "pairing_response_pkt", "fields": fields, "source": "fuzz_result"}]
    assert not validate_trace(trace)
    result, evidence, _ = evaluate_condition(condition(), Context(trace))
    assert result == expected
    if value is not None:
        assert evidence[0]["received_position"] == 0
        assert evidence[0]["observed_value"] == value


@pytest.mark.parametrize("position, at", [(-1, 0), (True, 0), (0, "any"), (0, None), (0, "after_mutated")])
def test_invalid_selector(position, at):
    assert validate_condition(condition(position, at))


def test_occurrence_not_present(make_trace):
    trace = make_trace()
    assert evaluate_condition(condition(1), Context(trace))[0] == UNKNOWN


def test_boolean_index(make_trace):
    trace = make_trace()
    trace["steps"][0]["index"] = False
    assert validate_trace(trace)


def test_event_rule_on_incomplete_window(make_trace, make_rule):
    trace = make_trace()
    trace["steps"][0]["received_details"] = [{"packet": "pairing_response_pkt", "fields": {"max_key_size": 6}, "source": "fuzz_result"}]
    rule = make_rule(verdict_conditions={"pass": condition(), "fail": {"not": condition()}})
    assert evaluate(trace, [rule])["verdict"] == "FAIL"
